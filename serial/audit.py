#! /usr/bin/env python
#
# Optional local audit store for the single-port RFC 2217 observer gateway.
#
# This file is part of pySerial. https://github.com/pyserial/pyserial
# SPDX-License-Identifier:    BSD-3-Clause
"""
Persistent, position-ordered audit library for the observer gateway.

The store records only facts observed by the gateway:

* bytes actually accepted by the serial port (``tx``), with the baud rate
  that was in effect when those bytes were delivered;
* bytes read from the instrument (``rx``);
* baud-rate query/set execution results (``baudrate``);
* accepted control-session openings and their closing diagnostics
  (``session_open`` / ``session_close``);
* other gateway diagnostics that were published on the real-time observer
  stream.

The observer's own ``observer_attached`` greeting is handled by the network
layer and is deliberately never passed to this store.

Every durable audit record has a monotonic, never-reused integer
``position``.  Positions remain stable across process restarts and ordinary
history trimming.  A sealed review copies its closed position interval into
immutable review records, so later trimming of ordinary history or later line
activity cannot change a handoff package.

The implementation uses SQLite with synchronous commits.  A record is
therefore either completely present after a successful call or absent after
recovery from a killed process; a trailing partial write is never exposed as
a complete record.  Recovery only opens the database: it never replays bytes
to the serial port.
"""

from __future__ import absolute_import

import argparse
import hashlib
import json
import logging
import os
import secrets
import sqlite3
import struct
import sys
import threading
import time
import uuid
from pathlib import Path

try:  # pragma: no cover - Python 3.10 is the project minimum, but keep imports simple
    from collections.abc import Mapping as AbcMapping
except ImportError:  # pragma: no cover
    from collections import Mapping as AbcMapping  # type: ignore

__all__ = [
    'AuditStore',
    'AuditLog',
    'AuditLogger',
    'AuditLibrary',
    'AuditDatabase',
    'ReviewReader',
    'AuditError',
    'AuditClosedError',
    'InvalidPositionError',
    'InvalidReviewCursorError',
    'HistoryExpiredError',
    'ReviewNotFoundError',
    'directory_disk_usage',
    'main',
    'cli_main',
]

LOGGER = logging.getLogger('serial.audit')

SCHEMA_VERSION = 1
DEFAULT_PAGE_SIZE = 100
MAX_PAGE_SIZE = 100000
REVIEW_ID_PREFIX = 'RV-'

_SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS runs (
    run_id TEXT PRIMARY KEY,
    started_at REAL NOT NULL,
    started_iso TEXT NOT NULL,
    pid INTEGER,
    hostname TEXT,
    serial_port TEXT,
    initial_baudrate INTEGER,
    note TEXT
);

CREATE TABLE IF NOT EXISTS records (
    position INTEGER PRIMARY KEY,
    run_id TEXT NOT NULL REFERENCES runs(run_id),
    observer_seq INTEGER,
    event TEXT NOT NULL,
    session_id INTEGER,
    session_uid TEXT,
    occurred_at REAL NOT NULL,
    baudrate INTEGER,
    payload BLOB,
    length INTEGER NOT NULL DEFAULT 0,
    record_json TEXT NOT NULL,
    created_at REAL NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_records_event_position
    ON records(event, position);
CREATE INDEX IF NOT EXISTS idx_records_run_position
    ON records(run_id, position);
CREATE INDEX IF NOT EXISTS idx_records_session_position
    ON records(session_id, position);

CREATE TABLE IF NOT EXISTS reviews (
    review_id TEXT PRIMARY KEY,
    start_position INTEGER NOT NULL,
    end_position INTEGER NOT NULL,
    created_at REAL NOT NULL,
    created_iso TEXT NOT NULL,
    note TEXT,
    record_count INTEGER NOT NULL,
    payload_bytes INTEGER NOT NULL,
    sha256 TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_reviews_created ON reviews(created_at);

CREATE TABLE IF NOT EXISTS review_records (
    review_id TEXT NOT NULL REFERENCES reviews(review_id) ON DELETE CASCADE,
    ordinal INTEGER NOT NULL,
    position INTEGER NOT NULL,
    record_json TEXT NOT NULL,
    payload BLOB,
    PRIMARY KEY (review_id, ordinal)
);

CREATE INDEX IF NOT EXISTS idx_review_records_position
    ON review_records(review_id, position);
"""

_META_DEFAULTS = {
    'schema_version': str(SCHEMA_VERSION),
    'next_position': '0',
    'trim_target': '0',
    'trimmed_through': '0',
}


class AuditError(Exception):
    """Base class for local audit library errors."""


class AuditClosedError(AuditError):
    """The audit store has been closed."""


class InvalidPositionError(AuditError):
    """A requested record position is invalid or is not fully available."""


class InvalidReviewCursorError(AuditError):
    """A review resume cursor is outside the sealed interval."""


class ReviewNotFoundError(AuditError):
    """The requested handoff/review number does not exist."""


class HistoryExpiredError(AuditError):
    """Ordinary history at a resumed position was removed by trimming."""

    def __init__(self, cursor, boundary):
        self.cursor = cursor
        self.boundary = boundary
        super().__init__(
            'ordinary history at position {} has expired; the confirmed '
            'trim boundary is {} (历史已过期，不能从该普通历史位置继续读)'.format(
                cursor, boundary))


def _as_position(value, name='position'):
    if isinstance(value, bool):
        raise InvalidPositionError('{} must be an integer'.format(name))
    if isinstance(value, int):
        result = value
    elif isinstance(value, str):
        text = value.strip()
        try:
            result = int(text, 10)
        except ValueError as exc:
            raise InvalidPositionError(
                '{} must be an integer position, got {!r}'.format(name, value)) from exc
    else:
        raise InvalidPositionError(
            '{} must be an integer position, got {!r}'.format(name, type(value)))
    if result < 0:
        raise InvalidPositionError('{} must be non-negative'.format(name))
    return result


def _as_page_size(value, default=DEFAULT_PAGE_SIZE):
    if value is None:
        return default
    if isinstance(value, bool):
        raise AuditError('page size must be a positive integer')
    try:
        result = int(value)
    except (TypeError, ValueError) as exc:
        raise AuditError('page size must be a positive integer') from exc
    if result <= 0:
        raise AuditError('page size must be a positive integer')
    return min(result, MAX_PAGE_SIZE)


def _json_default(value):
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value).hex()
    return str(value)


def _safe_hostname():
    try:
        import socket
        return socket.gethostname()
    except Exception:  # pragma: no cover - hostname is diagnostic only
        return ''


def directory_disk_usage(path, include_deleted_open=True):
    """Return allocated bytes used by an audit directory.

    Regular files are counted using ``st_blocks`` (actual disk allocation).
    On Linux, files that were unlinked while a process still has them open
    are also counted when their ``/proc/<pid>/fd`` symlink points into the
    directory and is marked deleted.
    """
    root = Path(path)
    total = 0
    if root.exists():
        for current_root, _dirs, files in os.walk(str(root)):
            for name in files:
                try:
                    stat_result = os.stat(os.path.join(current_root, name))
                except FileNotFoundError:
                    continue
                total += max(stat_result.st_blocks * 512, stat_result.st_size)

    if include_deleted_open and os.path.isdir('/proc'):
        root_path = Path(root)
        root_text = str(root_path)
        for fd_glob in ('/proc/[0-9]*/fd/*',):
            for fd_path in _glob(fd_glob):
                try:
                    target = os.readlink(fd_path)
                except OSError:
                    continue
                if '(deleted)' not in target:
                    continue
                deleted_path = target.split(' (deleted)', 1)[0]
                try:
                    Path(deleted_path).relative_to(root_path)
                except ValueError:
                    # Also accept the exact directory itself, although open
                    # directories do not normally contribute file blocks.
                    if deleted_path != root_text:
                        continue
                try:
                    stat_result = os.stat(fd_path)
                except OSError:
                    continue
                total += max(stat_result.st_blocks * 512, stat_result.st_size)
    return total


def _glob(pattern):
    import glob
    return glob.glob(pattern)


class ReviewReader(object):
    """Stateful batch reader for one sealed review number."""

    def __init__(self, store, review_id, cursor=None, page_size=DEFAULT_PAGE_SIZE):
        self.store = store
        self.review_id = review_id
        self.page_size = _as_page_size(page_size)
        review = store.get_review(review_id)
        self.start_position = review['start_position']
        self.end_position = review['end_position']
        if cursor is None:
            self.cursor = self.start_position - 1
        else:
            self.cursor = _as_position(cursor, 'cursor')
            if self.cursor < self.start_position - 1 or self.cursor > self.end_position:
                raise InvalidReviewCursorError(
                    'cursor {} is outside review {} [{}, {}]'.format(
                        self.cursor, review_id, self.start_position, self.end_position))
        self.records_read = 0

    def read_page(self, limit=None):
        page_size = _as_page_size(limit, self.page_size) if limit is not None else self.page_size
        page = self.store.read_review_page(
            self.review_id, cursor=self.cursor, limit=page_size)
        self.cursor = page['next_cursor']
        self.records_read += len(page['records'])
        return page['records']

    def read_all(self):
        records = []
        while True:
            batch = self.read_page()
            if not batch:
                break
            records.extend(batch)
            if len(batch) < self.page_size:
                break
        return records

    def __iter__(self):
        while True:
            batch = self.read_page()
            if not batch:
                return
            for record in batch:
                yield record


class AuditStore(object):
    """Durable position-ordered audit database in a local directory.

    Parameters
    ----------
    path:
        A directory containing ``audit.db``, or a direct path to a SQLite
        database file (any ``.db``/``.sqlite`` suffix or existing file).
    directory / db_path:
        Explicit alternatives to ``path``.
    """

    def __init__(self, path=None, *, directory=None, db_path=None,
                 db_filename='audit.db', timeout=60.0, logger=None):
        if db_path is not None:
            self.db_path = Path(db_path)
            self.directory = self.db_path.parent
        elif directory is not None:
            self.directory = Path(directory)
            self.db_path = self.directory / db_filename
        elif path is not None:
            candidate = Path(path)
            if candidate.suffix.lower() in ('.db', '.sqlite', '.sqlite3') or candidate.is_file():
                self.db_path = candidate
                self.directory = candidate.parent
            else:
                self.directory = candidate
                self.db_path = self.directory / db_filename
        else:
            raise AuditError('an audit directory or database path is required')

        try:
            self.directory.mkdir(parents=True, exist_ok=True)
        except OSError as error:
            raise AuditError(
                'cannot create audit directory {}: {}'.format(self.directory, error)) from error

        self.timeout = float(timeout)
        self.logger = logger or LOGGER
        self._lock = threading.RLock()
        self._trim_lock = threading.Lock()
        self._closed = False
        self.run_id = None
        self._conn = self._connect(self.db_path)
        self._initialize()

    # - connection and schema --------------------------------------------

    def _connect(self, path):
        try:
            conn = sqlite3.connect(
                str(path), timeout=self.timeout, isolation_level=None,
                check_same_thread=False)
        except sqlite3.Error as error:
            raise AuditError('cannot open audit database {}: {}'.format(path, error)) from error
        conn.row_factory = sqlite3.Row
        try:
            conn.execute('PRAGMA busy_timeout = {}'.format(int(self.timeout * 1000)))
            # WAL gives atomic commits and good throughput for the many small
            # serial read records produced by a PTY/real UART.  NORMAL is safe
            # against process termination: committed WAL frames are recovered
            # when the library is opened again.  FULL would add an fsync per
            # record and is unnecessary for the force-kill/restart semantics
            # required here.
            conn.execute('PRAGMA journal_mode = WAL')
            conn.execute('PRAGMA synchronous = NORMAL')
            conn.execute('PRAGMA temp_store = MEMORY')
            conn.execute('PRAGMA foreign_keys = ON')
        except sqlite3.Error as error:
            conn.close()
            raise AuditError('cannot configure audit database {}: {}'.format(path, error)) from error
        return conn

    def _initialize(self):
        try:
            self._conn.executescript(_SCHEMA)
            for key, value in _META_DEFAULTS.items():
                self._conn.execute(
                    'INSERT OR IGNORE INTO meta(key, value) VALUES (?, ?)',
                    (key, value))
        except sqlite3.Error as error:
            raise AuditError('cannot initialize audit schema: {}'.format(error)) from error

    def close(self):
        """Close the store connection.  Review data remains on disk."""
        with self._lock:
            if self._closed:
                return
            self._closed = True
            try:
                self._conn.close()
            except sqlite3.Error:
                pass

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        self.close()
        return False

    @property
    def closed(self):
        return self._closed

    def disk_usage(self, include_deleted_open=True):
        """Return allocated bytes occupied by this audit library."""
        return directory_disk_usage(self.directory, include_deleted_open)

    # - metadata and runs -------------------------------------------------

    @staticmethod
    def _meta_value(conn, key, default='0'):
        row = conn.execute('SELECT value FROM meta WHERE key = ?', (key,)).fetchone()
        return default if row is None else row[0]

    def _meta_int(self, key, default=0):
        return int(self._meta_value(self._conn, key, str(default)))

    @staticmethod
    def _set_meta(conn, key, value):
        conn.execute(
            'INSERT INTO meta(key, value) VALUES (?, ?) '
            'ON CONFLICT(key) DO UPDATE SET value = excluded.value',
            (key, str(value)))

    def watermarks(self):
        """Return ``(trim_target, trimmed_through, next_position)``."""
        with self._lock:
            target = self._meta_int('trim_target')
            through = self._meta_int('trimmed_through')
            next_position = self._meta_int('next_position')
        return target, through, next_position

    def start_run(self, *, run_id=None, serial_port=None, baudrate=None,
                  pid=None, hostname=None, note=None):
        """Record that one gateway process/start owns subsequent records.

        A new random ``run_id`` is created unless one is supplied.  Session
        numbers remain compatible with the live gateway's per-process numbering;
        the durable ``session_uid`` is ``run_id:session_number``.
        """
        with self._lock:
            if self._closed:
                raise AuditClosedError('audit store is closed')
            run_id = run_id or uuid.uuid4().hex
            now = time.time()
            hostname = hostname if hostname is not None else _safe_hostname()
            pid = os.getpid() if pid is None else int(pid)
            try:
                self._conn.execute('BEGIN IMMEDIATE')
                self._conn.execute(
                    '''INSERT OR IGNORE INTO runs
                       (run_id, started_at, started_iso, pid, hostname,
                        serial_port, initial_baudrate, note)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?)''',
                    (run_id, now, time.strftime('%Y-%m-%dT%H:%M:%S%z',
                                                time.localtime(now)),
                     pid, hostname, serial_port,
                     None if baudrate is None else int(baudrate), note))
                self._conn.commit()
            except (sqlite3.Error, ValueError) as error:
                try:
                    self._conn.rollback()
                except sqlite3.Error:
                    pass
                raise AuditError('cannot record audit run: {}'.format(error)) from error
            self.run_id = run_id
            return {
                'run_id': run_id,
                'started_at': now,
                'pid': pid,
                'hostname': hostname,
                'serial_port': serial_port,
                'initial_baudrate': baudrate,
                'note': note,
            }

    def list_runs(self):
        with self._lock:
            rows = self._conn.execute(
                'SELECT * FROM runs ORDER BY started_at ASC, rowid ASC').fetchall()
            return [dict(row) for row in rows]

    # - writing records ---------------------------------------------------

    def append_record(self, record):
        """Persist one observer record and return it with durable position.

        The input is normally the exact JSON-serializable record published by
        :class:`serial.rfc2217_observer.ObserverHub`.  A successful return
        means the SQLite transaction and its commit are durable.
        """
        if not isinstance(record, AbcMapping):
            raise AuditError('audit record must be a mapping')

        with self._lock:
            if self._closed:
                raise AuditClosedError('audit store is closed')
            if self.run_id is None:
                self.start_run()

            original = dict(record)
            event = str(original.get('event') or 'unknown')

            payload = None
            data = original.get('data')
            if isinstance(data, (bytes, bytearray, memoryview)):
                payload = bytes(data)
            elif isinstance(data, str):
                try:
                    payload = bytes.fromhex(data)
                except ValueError as error:
                    raise AuditError(
                        'record {} has invalid hex data'.format(event)) from error

            # The binary payload is stored in BLOB form; record_json keeps all
            # remaining fields exactly as published.
            fields = {key: value for key, value in original.items()
                      if key not in ('data', 'position', 'run_id',
                                     'session_uid', 'persisted_at')}
            record_json = json.dumps(
                fields, ensure_ascii=False, sort_keys=True,
                separators=(',', ':'), default=_json_default)

            now = time.time()
            session = original.get('session')
            session_id = None
            if session is not None:
                try:
                    session_id = int(session)
                except (TypeError, ValueError):
                    session_id = None
            session_uid = '{}:{}'.format(self.run_id, session) if session is not None else None

            baudrate = original.get('baudrate')
            if baudrate is not None:
                try:
                    baudrate = int(baudrate)
                except (TypeError, ValueError):
                    baudrate = None

            length = original.get('length')
            try:
                length = int(length) if length is not None else len(payload or b'')
            except (TypeError, ValueError):
                length = len(payload or b'')

            observer_seq = original.get('seq')
            try:
                observer_seq = int(observer_seq) if observer_seq is not None else None
            except (TypeError, ValueError):
                observer_seq = None

            try:
                self._conn.execute('BEGIN IMMEDIATE')
                row = self._conn.execute(
                    "SELECT value FROM meta WHERE key = 'next_position'").fetchone()
                position = int(row[0]) + 1 if row is not None else 1
                self._set_meta(self._conn, 'next_position', position)
                self._conn.execute(
                    '''INSERT INTO records (
                           position, run_id, observer_seq, event, session_id,
                           session_uid, occurred_at, baudrate, payload, length,
                           record_json, created_at)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)''',
                    (position, self.run_id, observer_seq, event, session_id,
                     session_uid, now, baudrate, payload, length,
                     record_json, now))
                self._conn.commit()
            except sqlite3.Error as error:
                try:
                    self._conn.rollback()
                except sqlite3.Error:
                    pass
                raise AuditError('cannot persist audit record: {}'.format(error)) from error

            result = dict(original)
            if payload is not None:
                result['data'] = payload.hex()
            result['position'] = position
            result['run_id'] = self.run_id
            result['session_uid'] = session_uid
            return result

    # Convenience aliases used by callers that build records directly.
    append = append_record
    add_record = append_record
    record = append_record

    def append_event(self, event, **fields):
        """Build and persist a record with ``event`` plus keyword fields."""
        record = {'event': event}
        record.update(fields)
        return self.append_record(record)

    write_event = append_event

    # - ordinary history reads -------------------------------------------

    @staticmethod
    def _record_from_row(row):
        record = json.loads(row['record_json'])
        payload = row['payload']
        if payload is not None:
            record['data'] = bytes(payload).hex()
            record.setdefault('length', len(payload))
        record['position'] = row['position']
        record['run_id'] = row['run_id']
        record['session_uid'] = row['session_uid']
        return record

    def read_records_page(self, *, cursor=None, limit=DEFAULT_PAGE_SIZE,
                          event=None, run_id=None):
        """Read one ordered page of ordinary confirmed records.

        ``cursor`` is the last position delivered by a previous page (the next
        query uses ``position > cursor``).  When omitted, reading starts after
        the current trim boundary.  Resuming from a position at or below the
        confirmed trim boundary raises :class:`HistoryExpiredError`.
        """
        page_size = _as_page_size(limit)
        with self._lock:
            if self._closed:
                raise AuditClosedError('audit store is closed')
            target, through, _next = self.watermarks()
            expired_boundary = max(target, through)

            if cursor is None:
                after = through
            else:
                after = _as_position(cursor, 'cursor')
                if after <= expired_boundary:
                    raise HistoryExpiredError(after, expired_boundary)

            where = ['position > ?']
            params = [after]
            if event is not None:
                where.append('event = ?')
                params.append(str(event))
            if run_id is not None:
                where.append('run_id = ?')
                params.append(str(run_id))

            sql = (
                'SELECT position, run_id, observer_seq, event, session_id, '
                'session_uid, occurred_at, baudrate, payload, length, '
                'record_json, created_at FROM records WHERE '
                + ' AND '.join(where) + ' ORDER BY position ASC LIMIT ?')
            params.append(page_size + 1)
            rows = self._conn.execute(sql, params).fetchall()

            has_more = len(rows) > page_size
            page_rows = rows[:page_size]
            records = [self._record_from_row(row) for row in page_rows]
            next_cursor = records[-1]['position'] if records else after
            return {
                'kind': 'history',
                'records': records,
                'cursor': after,
                'next_cursor': next_cursor,
                'has_more': has_more,
                'limit': page_size,
                'returned': len(records),
                'trim_target': target,
                'trimmed_through': through,
                'expired_boundary': expired_boundary,
            }

    def list_records(self, limit=DEFAULT_PAGE_SIZE, after=None,
                     event=None, run_id=None):
        """Return a list of confirmed ordinary records (one page)."""
        page = self.read_records_page(
            cursor=after, limit=limit, event=event, run_id=run_id)
        return page['records']

    def iter_records(self, page_size=DEFAULT_PAGE_SIZE, event=None, run_id=None):
        """Yield all currently surviving ordinary records in position order."""
        cursor = None
        while True:
            page = self.read_records_page(
                cursor=cursor, limit=page_size, event=event, run_id=run_id)
            for record in page['records']:
                yield record
            if not page['has_more']:
                return
            cursor = page['next_cursor']

    def read_history(self, after_position=None, limit=DEFAULT_PAGE_SIZE,
                     event=None, run_id=None):
        """Page through ordinary history using a last-read position cursor."""
        return self.read_records_page(
            cursor=after_position, limit=limit, event=event, run_id=run_id)

    get_records = list_records
    query_records = read_records_page
    fetch_history = read_history

    def get_record(self, position):
        """Return one durable record by position, or ``None`` if absent."""
        position = _as_position(position)
        with self._lock:
            row = self._conn.execute(
                'SELECT * FROM records WHERE position = ?', (position,)).fetchone()
            return self._record_from_row(row) if row is not None else None

    def history_stats(self):
        with self._lock:
            row = self._conn.execute(
                'SELECT COUNT(*) AS count, COALESCE(SUM(length), 0) AS bytes, '
                'COALESCE(MIN(position), 0) AS first_position, '
                'COALESCE(MAX(position), 0) AS last_position '
                'FROM records').fetchone()
            target, through, next_position = self.watermarks()
            return {
                'record_count': row['count'],
                'payload_bytes': row['bytes'],
                'first_position': row['first_position'],
                'last_position': row['last_position'],
                'next_position': next_position,
                'trim_target': target,
                'trimmed_through': through,
            }

    # - sealed review intervals ------------------------------------------

    def seal_range(self, start_position, end_position, *, note=None, review_id=None):
        """Seal the closed interval ``[start_position, end_position]``.

        The interval must currently be present in ordinary history.  All
        records are copied into review-specific storage in one transaction.
        The returned review number is the stable handoff identifier.
        """
        start = _as_position(start_position, 'start_position')
        end = _as_position(end_position, 'end_position')
        if start == 0 or end == 0:
            raise InvalidPositionError('record positions start at 1')
        if start > end:
            raise InvalidPositionError(
                'start_position {} is after end_position {}'.format(start, end))

        with self._lock:
            if self._closed:
                raise AuditClosedError('audit store is closed')
            target, through, _ = self.watermarks()
            boundary = max(target, through)

            if review_id is None:
                review_id = REVIEW_ID_PREFIX + secrets.token_hex(12)
            else:
                review_id = str(review_id)
                if not review_id or any(ch.isspace() for ch in review_id):
                    raise AuditError('review_id must be a non-empty token without spaces')
            if self._conn.execute(
                    'SELECT 1 FROM reviews WHERE review_id = ?',
                    (review_id,)).fetchone() is not None:
                raise AuditError('review number {} already exists'.format(review_id))

            summary = self._conn.execute(
                'SELECT COUNT(*) AS count FROM records '
                'WHERE position BETWEEN ? AND ?', (start, end)).fetchone()
            available = int(summary['count'])
            expected = end - start + 1
            if available != expected:
                if start <= boundary:
                    raise HistoryExpiredError(start, boundary)
                raise InvalidPositionError(
                    'interval [{}, {}] contains {} of {} required records; '
                    'positions may be invalid or already trimmed'.format(
                        start, end, available, expected))

            now = time.time()
            digest = hashlib.sha256()
            payload_bytes = 0
            record_count = 0
            try:
                self._conn.execute('BEGIN IMMEDIATE')
                self._conn.execute(
                    '''INSERT INTO reviews (
                           review_id, start_position, end_position, created_at,
                           created_iso, note, record_count, payload_bytes, sha256)
                       VALUES (?, ?, ?, ?, ?, ?, 0, 0, '')''',
                    (review_id, start, end, now,
                     time.strftime('%Y-%m-%dT%H:%M:%S%z', time.localtime(now)),
                     note))

                rows = self._conn.execute(
                    '''SELECT position, record_json, payload FROM records
                       WHERE position BETWEEN ? AND ? ORDER BY position ASC''',
                    (start, end)).fetchall()
                for ordinal, row in enumerate(rows, 1):
                    record_json = row['record_json']
                    payload = row['payload'] or b''
                    payload_bytes += len(payload)
                    record_count += 1
                    json_bytes = record_json.encode('utf-8')
                    digest.update(struct.pack('>QQ', row['position'], len(json_bytes)))
                    digest.update(json_bytes)
                    digest.update(struct.pack('>Q', len(payload)))
                    digest.update(payload)
                    self._conn.execute(
                        '''INSERT INTO review_records
                               (review_id, ordinal, position, record_json, payload)
                           VALUES (?, ?, ?, ?, ?)''',
                        (review_id, ordinal, row['position'], record_json, payload))

                self._conn.execute(
                    '''UPDATE reviews SET record_count = ?, payload_bytes = ?,
                           sha256 = ? WHERE review_id = ?''',
                    (record_count, payload_bytes, digest.hexdigest(), review_id))
                self._conn.commit()
            except sqlite3.Error as error:
                try:
                    self._conn.rollback()
                except sqlite3.Error:
                    pass
                raise AuditError('cannot seal review interval: {}'.format(error)) from error

            return self.get_review(review_id)

    seal = seal_range
    create_review = seal_range
    freeze_interval = seal_range

    def list_reviews(self):
        with self._lock:
            rows = self._conn.execute(
                'SELECT * FROM reviews ORDER BY created_at ASC, rowid ASC').fetchall()
            reviews = [dict(row) for row in rows]
        for review in reviews:
            review['id'] = review['review_id']
        return reviews

    def get_review(self, review_id):
        review_id = str(review_id)
        with self._lock:
            row = self._conn.execute(
                'SELECT * FROM reviews WHERE review_id = ?', (review_id,)).fetchone()
        if row is None:
            raise ReviewNotFoundError('unknown review number: {}'.format(review_id))
        review = dict(row)
        review['id'] = review['review_id']
        return review

    def read_review_page(self, review_id, *, cursor=None,
                         limit=DEFAULT_PAGE_SIZE, verify=False):
        """Read a batch from an immutable sealed interval.

        ``cursor`` is the last position returned by the previous batch.  The
        first call uses ``None`` and starts at ``start_position``.
        """
        page_size = _as_page_size(limit)
        review = self.get_review(review_id)
        start = int(review['start_position'])
        end = int(review['end_position'])

        if cursor is None:
            after = start - 1
        else:
            after = _as_position(cursor, 'cursor')
            if after < start - 1 or after > end:
                raise InvalidReviewCursorError(
                    'cursor {} is outside review {} [{}, {}]'.format(
                        after, review_id, start, end))

        with self._lock:
            if self._closed:
                raise AuditClosedError('audit store is closed')
            rows = self._conn.execute(
                '''SELECT position, record_json, payload FROM review_records
                   WHERE review_id = ? AND position > ?
                   ORDER BY ordinal ASC LIMIT ?''',
                (str(review_id), after, page_size + 1)).fetchall()

            has_more = len(rows) > page_size
            page_rows = rows[:page_size]
            records = [self._record_from_stored_row(row) for row in page_rows]
            next_cursor = records[-1]['position'] if records else after

            page = {
                'kind': 'review',
                'id': str(review_id),
                'review_id': str(review_id),
                'start_position': start,
                'end_position': end,
                'records': records,
                'cursor': after,
                'next_cursor': next_cursor,
                'has_more': has_more,
                'limit': page_size,
                'returned': len(records),
                'record_count': int(review['record_count']),
                'payload_bytes': int(review['payload_bytes']),
                'sha256': review['sha256'],
            }
            if verify:
                page['verified'] = self.verify_review(review_id)['valid']
            return page

    @staticmethod
    def _record_from_stored_row(row):
        record = json.loads(row['record_json'])
        payload = row['payload']
        if payload is not None:
            record['data'] = bytes(payload).hex()
            record.setdefault('length', len(payload))
        record['position'] = row['position']
        return record

    def read_review(self, review_id, cursor=None, limit=DEFAULT_PAGE_SIZE, **kwargs):
        """Return one page of review records as a plain list."""
        page = self.read_review_page(
            review_id, cursor=cursor, limit=limit, **kwargs)
        return page['records']

    fetch_review = read_review_page
    get_review_page = read_review_page
    read_review_batch = read_review

    def open_review(self, review_id, cursor=None, page_size=DEFAULT_PAGE_SIZE):
        """Return a stateful :class:`ReviewReader` for batch resume."""
        return ReviewReader(self, review_id, cursor=cursor, page_size=page_size)

    def verify_review(self, review_id):
        """Recompute the sealed interval hash and compare it with metadata."""
        review = self.get_review(review_id)
        digest = hashlib.sha256()
        payload_bytes = 0
        count = 0
        with self._lock:
            rows = self._conn.execute(
                '''SELECT position, record_json, payload FROM review_records
                   WHERE review_id = ? ORDER BY ordinal ASC''',
                (str(review_id),)).fetchall()
        for row in rows:
            json_bytes = row['record_json'].encode('utf-8')
            payload = row['payload'] or b''
            payload_bytes += len(payload)
            count += 1
            digest.update(struct.pack('>QQ', row['position'], len(json_bytes)))
            digest.update(json_bytes)
            digest.update(struct.pack('>Q', len(payload)))
            digest.update(payload)
        valid = (
            digest.hexdigest() == review['sha256']
            and count == int(review['record_count'])
            and payload_bytes == int(review['payload_bytes']))
        return {
            'review_id': str(review_id),
            'valid': valid,
            'sha256': digest.hexdigest(),
            'record_count': count,
            'payload_bytes': payload_bytes,
        }

    # - ordinary history trimming -----------------------------------------

    def trim_to(self, position, *, batch_size=1024, vacuum=True):
        """Delete ordinary records at and before a confirmed position.

        Sealed review copies are never deleted.  The trim boundary is monotonic
        and durable before deletion begins, so an interrupted trim can simply
        be retried.  Deletion is committed in batches while new records may
        continue to be appended by the gateway.  A final ``VACUUM`` returns
        freed SQLite pages to the filesystem.
        """
        target_requested = _as_position(position, 'position')
        if target_requested == 0:
            raise InvalidPositionError('trim position must be a confirmed record position >= 1')
        batch_size = int(batch_size)
        if batch_size <= 0:
            raise AuditError('batch_size must be positive')

        # A separate connection is used for trimming so that the gateway's
        # long-lived writer connection is not blocked for the whole garbage
        # collection.  SQLite locks coordinate the two connections/processes.
        with self._trim_lock:
            if self._closed:
                raise AuditClosedError('audit store is closed')
            trim_conn = self._connect(self.db_path)
            try:
                current_target = int(self._meta_value(trim_conn, 'trim_target', '0'))
                current_through = int(self._meta_value(trim_conn, 'trimmed_through', '0'))
                target = max(current_target, target_requested)

                if target_requested > current_target:
                    confirmed = trim_conn.execute(
                        'SELECT 1 FROM records WHERE position = ?',
                        (target_requested,)).fetchone()
                    if confirmed is None:
                        # It may already have been removed by a concurrent trim
                        # whose durable boundary reached at least this point.
                        if target_requested > max(current_target, current_through):
                            raise InvalidPositionError(
                                'trim position {} is not a confirmed record'.format(
                                    target_requested))
                    self._set_meta(trim_conn, 'trim_target', target)

                deleted_total = 0
                while True:
                    batch = trim_conn.execute(
                        '''SELECT MIN(position) AS lo, MAX(position) AS hi
                           FROM (
                               SELECT position FROM records
                               WHERE position <= ?
                               ORDER BY position ASC
                               LIMIT ?
                           )''',
                        (target, batch_size)).fetchone()
                    if batch is None or batch['lo'] is None:
                        break
                    lo = int(batch['lo'])
                    hi = int(batch['hi'])
                    trim_conn.execute('BEGIN IMMEDIATE')
                    try:
                        cursor = trim_conn.execute(
                            'DELETE FROM records WHERE position BETWEEN ? AND ?',
                            (lo, hi))
                        deleted_total += max(cursor.rowcount or 0, 0)
                        self._set_meta(trim_conn, 'trimmed_through', hi)
                        trim_conn.commit()
                    except sqlite3.Error:
                        try:
                            trim_conn.rollback()
                        except sqlite3.Error:
                            pass
                        raise

                    if hi >= target:
                        break

                trim_conn.execute('BEGIN IMMEDIATE')
                try:
                    self._set_meta(trim_conn, 'trim_target', target)
                    self._set_meta(
                        trim_conn, 'trimmed_through',
                        max(current_through, target,
                            int(self._meta_value(trim_conn, 'trimmed_through', '0'))))
                    trim_conn.commit()
                except sqlite3.Error:
                    try:
                        trim_conn.rollback()
                    except sqlite3.Error:
                        pass
                    raise

                if vacuum:
                    # VACUUM cannot run inside a transaction; the explicit
                    # batches above are all committed.  Checkpoint first so
                    # deleted pages are rebuilt from the main database and the
                    # WAL cannot retain a second 64 MiB copy.
                    try:
                        trim_conn.execute('PRAGMA wal_checkpoint(TRUNCATE)')
                    except sqlite3.Error:
                        self.logger.debug('pre-vacuum WAL checkpoint failed', exc_info=True)
                    trim_conn.execute('VACUUM')
                    try:
                        trim_conn.execute('PRAGMA wal_checkpoint(TRUNCATE)')
                    except sqlite3.Error:
                        self.logger.debug('post-vacuum WAL checkpoint failed', exc_info=True)

                usage = directory_disk_usage(self.directory)
                return {
                    'ok': True,
                    'requested_position': target_requested,
                    'boundary': target,
                    'deleted_records': deleted_total,
                    'vacuumed': bool(vacuum),
                    'disk_usage_bytes': usage,
                    'directory': str(self.directory),
                }
            except sqlite3.Error as error:
                raise AuditError('trim failed: {}'.format(error)) from error
            finally:
                try:
                    trim_conn.close()
                except sqlite3.Error:
                    pass

    # Aliases for administrative callers.
    trim = trim_to
    prune_to = trim_to
    prune_history = trim_to


# Backwards/exploratory names for the same library entry point.
AuditLog = AuditStore
AuditLogger = AuditStore
AuditLibrary = AuditStore
AuditDatabase = AuditStore


# - command line interface -------------------------------------------------

def _add_common_arguments(parser, *, suppress_defaults=False):
    # Subparsers use SUPPRESS defaults so that an option placed before the
    # subcommand is not overwritten by the subparser's own default.
    dir_default = argparse.SUPPRESS if suppress_defaults else os.environ.get('SERIAL_AUDIT_DIR')
    db_default = argparse.SUPPRESS if suppress_defaults else None
    json_default = argparse.SUPPRESS if suppress_defaults else False
    parser.add_argument('--dir', '-d', default=dir_default,
                        help='audit library directory (default: $SERIAL_AUDIT_DIR)')
    parser.add_argument('--db', default=db_default,
                        help='direct path to audit.db instead of --dir')
    parser.add_argument('--json', action='store_true', default=json_default,
                        help='write machine-readable JSON')
    return parser


def build_parser():
    parser = argparse.ArgumentParser(
        prog='python -m serial.audit',
        description='Read, seal and trim the optional RFC 2217 observer audit library.')
    _add_common_arguments(parser)

    common_sub = argparse.ArgumentParser(add_help=False)
    _add_common_arguments(common_sub, suppress_defaults=True)

    subparsers = parser.add_subparsers(dest='command', required=True)

    p_list = subparsers.add_parser(
        'list', aliases=['records', 'ls'], parents=[common_sub],
        help='list confirmed ordinary records')
    p_list.add_argument('--after', type=int, help='last position already read (exclusive resume)')
    p_list.add_argument('--limit', type=int, default=DEFAULT_PAGE_SIZE)
    p_list.add_argument('--event', help='filter by event name')
    p_list.add_argument('--run-id', dest='run_id', help='filter by gateway run id')

    p_runs = subparsers.add_parser(
        'runs', parents=[common_sub], help='list gateway starts')

    p_seal = subparsers.add_parser(
        'seal', aliases=['seal-range', 'freeze'], parents=[common_sub],
        help='seal a closed position interval')
    p_seal.add_argument('--start', type=int, required=True)
    p_seal.add_argument('--end', type=int, required=True)
    p_seal.add_argument('--note', default=None)
    p_seal.add_argument('--review-id', default=None)

    p_reviews = subparsers.add_parser(
        'reviews', aliases=['list-reviews'], parents=[common_sub],
        help='list sealed review numbers')

    p_review = subparsers.add_parser(
        'review', aliases=['read', 'read-review', 'fetch'], parents=[common_sub],
        help='read a sealed review in batches')
    p_review.add_argument('--id', required=True, help='review number')
    p_review.add_argument('--cursor', type=int, default=None,
                         help='last position returned by the previous page')
    p_review.add_argument('--limit', type=int, default=DEFAULT_PAGE_SIZE)
    p_review.add_argument('--verify', action='store_true')

    p_verify = subparsers.add_parser(
        'verify-review', aliases=['verify'], parents=[common_sub],
        help='verify a sealed review hash')
    p_verify.add_argument('--id', required=True)

    p_trim = subparsers.add_parser(
        'trim', aliases=['trim-history', 'prune'], parents=[common_sub],
        help='trim ordinary history through a position')
    p_trim.add_argument('--position', type=int, required=True)
    p_trim.add_argument('--batch-size', type=int, default=1024)
    p_trim.add_argument('--no-vacuum', action='store_true')

    p_usage = subparsers.add_parser(
        'disk-usage', aliases=['usage'], parents=[common_sub],
        help='show audit directory disk usage')

    return parser


def _emit_json(value):
    print(json.dumps(value, ensure_ascii=False, indent=2, sort_keys=False))


def _human_record(record):
    event = record.get('event', '?')
    position = record.get('position')
    run = str(record.get('run_id') or '')[:8]
    session = record.get('session')
    extra = ''
    if event in ('tx', 'rx'):
        data = record.get('data', '')
        extra = '{} bytes baud={} data={}'.format(
            record.get('length', len(data) // 2), record.get('baudrate'), data[:64])
    elif event == 'baudrate':
        extra = 'requested={} actual={} applied={} query={}'.format(
            record.get('requested'), record.get('baudrate'),
            record.get('applied'), record.get('query'))
    elif event == 'session_open':
        extra = 'peer={} accepted={} baud={}'.format(
            record.get('peer'), record.get('accepted'), record.get('baudrate'))
    elif event == 'session_close':
        extra = 'reason={} offset={} detail={}'.format(
            record.get('reason'), record.get('offset'), record.get('detail', ''))
    return '{:>8} {} session={} {:<16} {}'.format(
        position, run, session if session is not None else '-', event, extra)


def cli_main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.dir and not args.db:
        parser.error('one of --dir/--directory or --db is required')

    store = AuditStore(directory=args.dir, db_path=args.db)
    try:
        command = args.command
        if command in ('list', 'records', 'ls'):
            page = store.read_records_page(
                cursor=args.after, limit=args.limit,
                event=args.event, run_id=args.run_id)
            if args.json:
                _emit_json(page)
            else:
                for record in page['records']:
                    print(_human_record(record))
                print(
                    '# next_cursor={} has_more={} trimmed_through={} expired_boundary={}'.format(
                        page['next_cursor'], page['has_more'],
                        page['trimmed_through'], page['expired_boundary']),
                    file=sys.stderr)
            return 0

        if command == 'runs':
            runs = store.list_runs()
            if args.json:
                _emit_json(runs)
            else:
                for run in runs:
                    print('{}  {}  pid={}  port={}  baud={}'.format(
                        run['run_id'], run['started_iso'], run['pid'],
                        run['serial_port'], run['initial_baudrate']))
            return 0

        if command in ('seal', 'seal-range', 'freeze'):
            review = store.seal_range(
                args.start, args.end, note=args.note, review_id=args.review_id)
            if args.json:
                _emit_json(review)
            else:
                print('复核编号 (review number): {}'.format(review['review_id']))
                print('区间 positions [{}, {}]；记录 {} 条；载荷 {} 字节；哈希 {}'.format(
                    review['start_position'], review['end_position'],
                    review['record_count'], review['payload_bytes'],
                    review['sha256']))
                if review.get('note'):
                    print('备注: {}'.format(review['note']))
            return 0

        if command in ('reviews', 'list-reviews'):
            reviews = store.list_reviews()
            if args.json:
                _emit_json(reviews)
            else:
                for review in reviews:
                    print('{}  [{}, {}]  records={} payload={} bytes  {}'.format(
                        review['review_id'], review['start_position'],
                        review['end_position'], review['record_count'],
                        review['payload_bytes'], review['created_iso']))
            return 0

        if command in ('review', 'read', 'read-review', 'fetch'):
            page = store.read_review_page(
                args.id, cursor=args.cursor, limit=args.limit)
            if args.json:
                _emit_json(page)
            else:
                for record in page['records']:
                    print(json.dumps(record, ensure_ascii=False, sort_keys=True))
                print(
                    '# review={} next_cursor={} has_more={} returned={}/{}'.format(
                        page['review_id'], page['next_cursor'], page['has_more'],
                        page['returned'], page['record_count']),
                    file=sys.stderr)
            return 0

        if command in ('verify-review', 'verify'):
            result = store.verify_review(args.id)
            if args.json:
                _emit_json(result)
            else:
                print('{} {} ({} records, {} payload bytes)'.format(
                    result['review_id'], 'VALID' if result['valid'] else 'INVALID',
                    result['record_count'], result['payload_bytes']))
            return 0 if result['valid'] else 1

        if command in ('trim', 'trim-history', 'prune'):
            result = store.trim_to(
                args.position, batch_size=args.batch_size, vacuum=not args.no_vacuum)
            if args.json:
                _emit_json(result)
            else:
                print('trim boundary confirmed at position {}; deleted {} records; '
                      'audit disk usage {} bytes'.format(
                          result['boundary'], result['deleted_records'],
                          result['disk_usage_bytes']))
            return 0

        if command in ('disk-usage', 'usage'):
            usage = store.disk_usage()
            if args.json:
                _emit_json({'directory': str(store.directory), 'disk_usage_bytes': usage})
            else:
                print('{} bytes ({:.3f} MiB) under {}'.format(
                    usage, usage / (1024 * 1024), store.directory))
            return 0

        parser.error('unknown command')  # pragma: no cover
    except HistoryExpiredError as error:
        LOGGER.error('%s', error)
        print('AUDIT_HISTORY_EXPIRED: {}'.format(error), file=sys.stderr)
        return 3
    except ReviewNotFoundError as error:
        print('AUDIT_REVIEW_NOT_FOUND: {}'.format(error), file=sys.stderr)
        return 2
    except AuditError as error:
        print('AUDIT_ERROR: {}'.format(error), file=sys.stderr)
        return 1
    finally:
        store.close()


def main(argv=None):
    return cli_main(argv)


if __name__ == '__main__':  # pragma: no cover
    raise SystemExit(main())
