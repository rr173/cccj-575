#! /usr/bin/env python
#
# Central, station-aware archive for ordinary RFC 2217 observer audit records.
#
# This file is part of pySerial. https://github.com/pyserial/pyserial
# SPDX-License-Identifier:    BSD-3-Clause
"""
Central archive and online hand-off support for gateway audit libraries.

Two independent gateway processes (test stations) keep their own local
:class:`serial.audit.AuditStore`.  This module forwards the ordinary records
that are already durable in those local libraries to one or more central
archives and gives the central archive a station-aware view:

* every archived record keeps the station it belongs to, its original local
  ``position``, its complete content and the station-local order;
* the same local position from two different stations is two different
  records;
* a record that is retransmitted because its sender never received the
  acknowledgement is stored exactly once.  Retransmission is idempotent
  before, during and after a hand-off, and it never overwrites another
  station's record;
* ordinary records can be fetched in pages per station.

The archive is meant to survive the retirement of an old archive.  A hand-off
coordinator copies the old archive's existing ordinary history to the target
archive (ordinary sealed reviews are deliberately not migrated), keeps copying
while both stations keep reporting, and reports when the old archive can be
stopped.  "Can be stopped" means that every old record is durable in the
target, that both stations have obtained a *new* durable acknowledgement from
the target after the hand-off started, and that the old archive has become
quiescent.

Nothing in this module resets a serial port, replays records to a device, or
trims a local audit library.  A local library remains the only local audit
library for its station during a hand-off.

HTTP protocol (all bodies are UTF-8 JSON; responses are sent only after the
archive committed the corresponding transaction)::

    POST /v1/ingest
        {"station": "A", "local_tail": 42, "batch_id": "...",
         "records": [{"position": 1, "record": {...}, "data": "<hex>",
                      "length": 4096}, ...]}
        -> {"ok": true, "station": "A", "through": 42, "ack_seq": 7,
            "ack_token": "...", "received_at": 1234.5, ...}

    GET  /v1/stations
    GET  /v1/stations/<station>/records?cursor=<position>&limit=<n>
    GET  /v1/stations/<station>/watermark
    GET  /v1/health
"""

from __future__ import absolute_import

import argparse
import hashlib
import json
import logging
import os
import sqlite3
import sys
import threading
import time
import uuid
from pathlib import Path

try:  # pragma: no cover - Python 3.10 is the project minimum
    from collections.abc import Mapping as AbcMapping
except ImportError:  # pragma: no cover
    from collections import Mapping as AbcMapping  # type: ignore

__all__ = [
    'ArchiveStore',
    'ArchiveServer',
    'ArchiveHTTPClient',
    'ArchiveReader',
    'ArchiveForwarder',
    'ArchiveConfig',
    'ArchiveConfigError',
    'ArchiveError',
    'ArchiveConflictError',
    'ArchiveUnavailableError',
    'HandoffManager',
    'HandoffCoordinator',
    'HandoffError',
    'DEFAULT_PAGE_SIZE',
    'DEFAULT_ARCHIVE_RATE',
    'main',
    'cli_main',
]

LOGGER = logging.getLogger('serial.archive')

ARCHIVE_SCHEMA_VERSION = 1
DEFAULT_PAGE_SIZE = 100
MAX_PAGE_SIZE = 100000
DEFAULT_ARCHIVE_RATE = 4 * 1024 * 1024  # old-archive outbound budget, bytes/s

_SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS stations (
    station_id TEXT PRIMARY KEY,
    created_at REAL NOT NULL,
    last_seen_at REAL NOT NULL,
    last_local_tail INTEGER NOT NULL DEFAULT 0,
    watermark INTEGER NOT NULL DEFAULT 0,
    record_count INTEGER NOT NULL DEFAULT 0,
    payload_bytes INTEGER NOT NULL DEFAULT 0,
    chain TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS records (
    station_id TEXT NOT NULL,
    position INTEGER NOT NULL,
    event TEXT NOT NULL,
    record_json TEXT NOT NULL,
    payload BLOB,
    length INTEGER NOT NULL DEFAULT 0,
    content_sha256 TEXT NOT NULL,
    handoff_id TEXT,
    received_at REAL NOT NULL,
    PRIMARY KEY (station_id, position)
);

CREATE INDEX IF NOT EXISTS idx_archive_records_event
    ON records(station_id, event, position);

CREATE TABLE IF NOT EXISTS acks (
    ack_seq INTEGER PRIMARY KEY AUTOINCREMENT,
    station_id TEXT NOT NULL,
    through_position INTEGER NOT NULL,
    local_tail INTEGER NOT NULL DEFAULT 0,
    accepted INTEGER NOT NULL DEFAULT 0,
    duplicates INTEGER NOT NULL DEFAULT 0,
    batch_id TEXT,
    handoff_id TEXT,
    source TEXT NOT NULL DEFAULT 'sender',
    received_at REAL NOT NULL,
    received_iso TEXT NOT NULL,
    token TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_archive_acks_station
    ON acks(station_id, received_at);

CREATE TABLE IF NOT EXISTS handoffs (
    handoff_id TEXT PRIMARY KEY,
    started_at REAL NOT NULL,
    started_iso TEXT NOT NULL,
    stations_json TEXT NOT NULL,
    source_url TEXT,
    status TEXT NOT NULL,
    state_json TEXT NOT NULL DEFAULT '{}',
    ready_at REAL,
    completed_at REAL
);
"""


class ArchiveError(Exception):
    """Base class for central archive errors."""


class ArchiveConfigError(ArchiveError):
    """An archive or station configuration is not valid."""


class ArchiveConflictError(ArchiveError):
    """A station/position pair was resent with different content."""


class ArchiveUnavailableError(ArchiveError):
    """An archive endpoint could not be reached or answered with 5xx."""


class HandoffError(ArchiveError):
    """A hand-off cannot be started or completed in the current state."""


def _as_position(value, name='position'):
    if isinstance(value, bool):
        raise ArchiveError('{} must be an integer'.format(name))
    if isinstance(value, int):
        result = value
    elif isinstance(value, str):
        try:
            result = int(value.strip(), 10)
        except ValueError as exc:
            raise ArchiveError(
                '{} must be an integer, got {!r}'.format(name, value)) from exc
    else:
        raise ArchiveError('{} must be an integer, got {!r}'.format(name, type(value)))
    if result < 0:
        raise ArchiveError('{} must be non-negative'.format(name))
    return result


def _as_page_size(value, default=DEFAULT_PAGE_SIZE):
    if value is None:
        return default
    if isinstance(value, bool):
        raise ArchiveError('page size must be a positive integer')
    try:
        result = int(value)
    except (TypeError, ValueError) as exc:
        raise ArchiveError('page size must be a positive integer') from exc
    if result <= 0:
        raise ArchiveError('page size must be a positive integer')
    return min(result, MAX_PAGE_SIZE)


def _station_id(value):
    if not isinstance(value, str):
        raise ArchiveError('station must be a string')
    station = value.strip()
    if not station or any(ch.isspace() for ch in station) or '/' in station:
        raise ArchiveError(
            'station must be a non-empty token without whitespace or "/"')
    return station


def _json_default(value):
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value).hex()
    return str(value)


def _canonical_json(value):
    return json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(',', ':'),
        default=_json_default)


def _split_record(record):
    """Split a local audit record into stored JSON, payload and hash.

    ``record_json`` deliberately excludes the binary payload (which is stored
    as a BLOB) while the content hash covers the complete record, including
    the ``data`` hex string.  Two senders may use different wire encodings for
    the same record and still produce the same hash.
    """
    if not isinstance(record, AbcMapping):
        raise ArchiveError('archive record must be a mapping')
    original = dict(record)
    position = _as_position(original.get('position'))
    payload = None
    data = original.get('data')
    if isinstance(data, (bytes, bytearray, memoryview)):
        payload = bytes(data)
    elif isinstance(data, str):
        try:
            payload = bytes.fromhex(data)
        except ValueError as exc:
            raise ArchiveError(
                'record {}/{} has invalid hex data'.format(
                    original.get('station'), position)) from exc
    if payload is not None:
        # Normalise the encoded form used for hashing, but keep the payload
        # itself byte-exact.
        original['data'] = payload.hex()
        original.setdefault('length', len(payload))
        record_json_value = {
            key: value for key, value in original.items() if key != 'data'}
    else:
        record_json_value = dict(original)

    length = original.get('length')
    try:
        length = int(length) if length is not None else len(payload or b'')
    except (TypeError, ValueError):
        length = len(payload or b'')

    digest = hashlib.sha256(
        _canonical_json(original).encode('utf-8')).hexdigest()
    return {
        'position': position,
        'event': str(original.get('event') or 'unknown'),
        'record_json': _canonical_json(record_json_value),
        'payload': payload,
        'length': length,
        'content_sha256': digest,
    }


def _encoded_record_size(row):
    """Exact size of a stored record once exported over the wire."""
    record = json.loads(row['record_json'])
    payload = row['payload']
    if payload is not None:
        record['data'] = bytes(payload).hex()
        record.setdefault('length', len(payload))
    record['position'] = row['position']
    return len(_canonical_json(record).encode('utf-8'))


def _record_from_row(row):
    record = json.loads(row['record_json'])
    payload = row['payload']
    if payload is not None:
        record['data'] = bytes(payload).hex()
        record.setdefault('length', len(payload))
    record['position'] = row['position']
    record['station'] = row['station_id']
    record['station_position'] = row['position']
    record['sequence'] = row['position']
    record['content_sha256'] = row['content_sha256']
    record['received_at'] = row['received_at']
    return record


class ArchiveStore(object):
    """Durable, station-aware archive of ordinary audit records.

    The primary key is ``(station, position)``.  The same position from two
    stations is therefore never confused and one station can never overwrite
    another station's record.  An ingest of an already stored
    ``(station, position)`` with identical content is an idempotent duplicate
    and does not add, remove or modify anything.
    """

    def __init__(self, path=None, *, directory=None, db_path=None,
                 db_filename='archive.db', timeout=60.0, logger=None):
        if db_path is not None:
            self.db_path = Path(db_path)
            self.directory = self.db_path.parent
        elif directory is not None:
            self.directory = Path(directory)
            self.db_path = self.directory / db_filename
        elif path is not None:
            candidate = Path(path)
            if (candidate.suffix.lower() in ('.db', '.sqlite', '.sqlite3')
                    or candidate.is_file()):
                self.db_path = candidate
                self.directory = candidate.parent
            else:
                self.directory = candidate
                self.db_path = self.directory / db_filename
        else:
            raise ArchiveError('an archive directory or database path is required')

        try:
            self.directory.mkdir(parents=True, exist_ok=True)
        except OSError as error:
            raise ArchiveError(
                'cannot create archive directory {}: {}'.format(
                    self.directory, error)) from error

        self.timeout = float(timeout)
        self.logger = logger or LOGGER
        self._lock = threading.RLock()
        self._closed = False
        self._conn = self._connect(self.db_path)
        self._initialize()

    # - connection and schema --------------------------------------------

    def _connect(self, path):
        try:
            conn = sqlite3.connect(
                str(path), timeout=self.timeout, isolation_level=None,
                check_same_thread=False)
        except sqlite3.Error as error:
            raise ArchiveError(
                'cannot open archive database {}: {}'.format(path, error)) from error
        conn.row_factory = sqlite3.Row
        try:
            conn.execute('PRAGMA busy_timeout = {}'.format(int(self.timeout * 1000)))
            conn.execute('PRAGMA journal_mode = WAL')
            conn.execute('PRAGMA synchronous = NORMAL')
            conn.execute('PRAGMA temp_store = MEMORY')
            conn.execute('PRAGMA foreign_keys = ON')
        except sqlite3.Error as error:
            conn.close()
            raise ArchiveError(
                'cannot configure archive database {}: {}'.format(path, error)) from error
        return conn

    def _initialize(self):
        try:
            self._conn.executescript(_SCHEMA)
            self._conn.execute(
                'INSERT OR IGNORE INTO meta(key, value) VALUES (?, ?)',
                ('schema_version', str(ARCHIVE_SCHEMA_VERSION)))
            self._conn.execute(
                'INSERT OR IGNORE INTO meta(key, value) VALUES (?, ?)',
                ('next_archive_seq', '0'))
        except sqlite3.Error as error:
            raise ArchiveError(
                'cannot initialize archive schema: {}'.format(error)) from error

    def close(self):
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

    @staticmethod
    def _meta_value(conn, key, default='0'):
        row = conn.execute('SELECT value FROM meta WHERE key = ?', (key,)).fetchone()
        return default if row is None else row[0]

    @staticmethod
    def _set_meta(conn, key, value):
        conn.execute(
            'INSERT INTO meta(key, value) VALUES (?, ?) '
            'ON CONFLICT(key) DO UPDATE SET value = excluded.value',
            (key, str(value)))

    def _next_archive_seq(self, conn):
        row = conn.execute(
            "SELECT value FROM meta WHERE key = 'next_archive_seq'").fetchone()
        value = int(row[0]) + 1 if row is not None else 1
        self._set_meta(conn, 'next_archive_seq', value)
        return value

    # - ingest ------------------------------------------------------------

    def ingest(self, station, records, *, local_tail=None, batch_id=None,
               handoff_id=None, require_contiguous=False, source='sender'):
        """Durably add ordinary records for one station and return an ack.

        The returned acknowledgement is only produced after the SQLite
        transaction that stores the records and the acknowledgement itself
        has committed.  Re-sending an identical record is counted as a
        duplicate and leaves the stored record unchanged.  Re-sending
        different content for an existing ``(station, position)`` raises
        :class:`ArchiveConflictError` and changes nothing.
        """
        station = _station_id(station)
        source = str(source or 'sender')
        if source not in ('sender', 'copy'):
            raise ArchiveError('unknown acknowledgement source {!r}'.format(source))
        if records is None:
            records = []
        if not isinstance(records, (list, tuple)):
            raise ArchiveError('records must be a list')
        if local_tail is not None:
            local_tail = _as_position(local_tail, 'local_tail')

        prepared = []
        for record in records:
            item = _split_record(record)
            prepared.append(item)
        prepared.sort(key=lambda item: item['position'])
        # A retransmission normally resends a whole batch.  Collapsing equal
        # positions inside one batch keeps the acknowledgement and the
        # accepted/duplicate counters meaningful without ever dropping a
        # distinct record.
        collapsed = []
        collapsed_duplicates = 0
        for item in prepared:
            if collapsed and collapsed[-1]['position'] == item['position']:
                if collapsed[-1]['content_sha256'] != item['content_sha256']:
                    raise ArchiveConflictError(
                        'batch for station {} contains two different records '
                        'at position {}'.format(station, item['position']))
                collapsed_duplicates += 1
                continue
            collapsed.append(item)
        prepared = collapsed

        with self._lock:
            if self._closed:
                raise ArchiveError('archive store is closed')
            now = time.time()
            accepted = 0
            duplicates = collapsed_duplicates
            try:
                self._conn.execute('BEGIN IMMEDIATE')
                row = self._conn.execute(
                    'SELECT * FROM stations WHERE station_id = ?',
                    (station,)).fetchone()
                if row is None:
                    self._conn.execute(
                        '''INSERT INTO stations
                               (station_id, created_at, last_seen_at,
                                last_local_tail, watermark, record_count,
                                payload_bytes, chain)
                           VALUES (?, ?, ?, 0, 0, 0, 0, '')''',
                        (station, now, now))
                    watermark = 0
                    count = 0
                    payload_bytes = 0
                else:
                    watermark = int(row['watermark'])
                    count = int(row['record_count'])
                    payload_bytes = int(row['payload_bytes'])

                for item in prepared:
                    position = item['position']
                    if position <= 0:
                        raise ArchiveError(
                            'archive positions start at 1, got {}'.format(position))
                    existing = self._conn.execute(
                        '''SELECT content_sha256 FROM records
                           WHERE station_id = ? AND position = ?''',
                        (station, position)).fetchone()
                    if existing is not None:
                        if existing['content_sha256'] != item['content_sha256']:
                            raise ArchiveConflictError(
                                'station {} position {} already archived with '
                                'different content'.format(station, position))
                        duplicates += 1
                        continue
                    self._conn.execute(
                        '''INSERT INTO records
                               (station_id, position, event, record_json,
                                payload, length, content_sha256, handoff_id,
                                received_at)
                           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)''',
                        (station, position, item['event'], item['record_json'],
                         item['payload'], item['length'],
                         item['content_sha256'], handoff_id, now))
                    accepted += 1
                    count += 1
                    payload_bytes += len(item['payload'] or b'')
                    if position > watermark:
                        watermark = position

                # A station's records are normally contiguous because the
                # forwarder reads ordinary history in order.  When the caller
                # asserts continuity, a hole means the acknowledgement must
                # not claim the reported tail.
                if require_contiguous and watermark and count != watermark:
                    raise ArchiveError(
                        'station {} has {} records but watermark {}; refusing '
                        'to acknowledge a non-contiguous history'.format(
                            station, count, watermark))

                if local_tail is not None and local_tail > watermark:
                    # Do not claim confirmation beyond what is stored.
                    through = watermark
                else:
                    through = watermark
                self._conn.execute(
                    '''UPDATE stations SET last_seen_at = ?, last_local_tail = ?,
                           watermark = ?, record_count = ?, payload_bytes = ?
                       WHERE station_id = ?''',
                    (now, local_tail if local_tail is not None else through,
                     watermark, count, payload_bytes, station))
                token = uuid.uuid4().hex
                received_iso = time.strftime(
                    '%Y-%m-%dT%H:%M:%S%z', time.localtime(now))
                cursor = self._conn.execute(
                    '''INSERT INTO acks
                           (station_id, through_position, local_tail, accepted,
                            duplicates, batch_id, handoff_id, source,
                            received_at, received_iso, token)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)''',
                    (station, through,
                     local_tail if local_tail is not None else through,
                     accepted, duplicates, batch_id, handoff_id, source, now,
                     received_iso, token))
                ack_seq = int(cursor.lastrowid)
                self._conn.commit()
            except ArchiveError:
                try:
                    self._conn.rollback()
                except sqlite3.Error:
                    pass
                raise
            except sqlite3.Error as error:
                try:
                    self._conn.rollback()
                except sqlite3.Error:
                    pass
                raise ArchiveError('cannot archive records: {}'.format(error)) from error

            return {
                'ok': True,
                'station': station,
                'through': through,
                'watermark': watermark,
                'local_tail': local_tail if local_tail is not None else through,
                'accepted': accepted,
                'duplicates': duplicates,
                'record_count': count,
                'payload_bytes': payload_bytes,
                'ack_seq': ack_seq,
                'ack_token': token,
                'received_at': now,
                'received_iso': time.strftime(
                    '%Y-%m-%dT%H:%M:%S%z', time.localtime(now)),
                'durable': True,
            }

    # - station state -----------------------------------------------------

    def stations(self):
        with self._lock:
            rows = self._conn.execute(
                '''SELECT station_id, created_at, last_seen_at,
                          last_local_tail, watermark, record_count,
                          payload_bytes
                   FROM stations ORDER BY station_id ASC''').fetchall()
            result = []
            for row in rows:
                record = dict(row)
                record['station'] = record.pop('station_id')
                latest = self._conn.execute(
                    '''SELECT ack_seq, through_position, local_tail,
                              handoff_id, received_at, received_iso
                       FROM acks WHERE station_id = ?
                       ORDER BY ack_seq DESC LIMIT 1''',
                    (record['station'],)).fetchone()
                record['last_ack'] = dict(latest) if latest is not None else None
                live = self._conn.execute(
                    '''SELECT ack_seq, through_position, local_tail,
                              handoff_id, received_at, received_iso
                       FROM acks WHERE station_id = ? AND source = 'sender'
                       ORDER BY ack_seq DESC LIMIT 1''',
                    (record['station'],)).fetchone()
                record['last_live_ack'] = dict(live) if live is not None else None
                result.append(record)
            return result

    def station_info(self, station):
        station = _station_id(station)
        with self._lock:
            row = self._conn.execute(
                'SELECT * FROM stations WHERE station_id = ?',
                (station,)).fetchone()
            if row is None:
                return {
                    'station': station,
                    'watermark': 0,
                    'record_count': 0,
                    'payload_bytes': 0,
                    'last_local_tail': 0,
                    'created_at': None,
                    'last_seen_at': None,
                    'last_ack': None,
                }
            result = dict(row)
            result['station'] = result.pop('station_id')
            result.pop('chain', None)
            latest = self._conn.execute(
                '''SELECT ack_seq, through_position, local_tail,
                          handoff_id, received_at, received_iso
                   FROM acks WHERE station_id = ?
                   ORDER BY ack_seq DESC LIMIT 1''',
                (station,)).fetchone()
            result['last_ack'] = dict(latest) if latest is not None else None
            live = self._conn.execute(
                '''SELECT ack_seq, through_position, local_tail,
                          handoff_id, received_at, received_iso
                   FROM acks WHERE station_id = ? AND source = 'sender'
                   ORDER BY ack_seq DESC LIMIT 1''',
                (station,)).fetchone()
            result['last_live_ack'] = dict(live) if live is not None else None
            return result

    def watermark(self, station):
        with self._lock:
            row = self._conn.execute(
                'SELECT watermark FROM stations WHERE station_id = ?',
                (_station_id(station),)).fetchone()
            return 0 if row is None else int(row['watermark'])

    def history_stats(self, station=None):
        with self._lock:
            if station is None:
                row = self._conn.execute(
                    'SELECT COUNT(*) AS count, COALESCE(SUM(length), 0) AS bytes '
                    'FROM records').fetchone()
                return {
                    'record_count': int(row['count']),
                    'payload_bytes': int(row['bytes']),
                }
            info = self.station_info(station)
            return {
                'station': info['station'],
                'record_count': info['record_count'],
                'payload_bytes': info['payload_bytes'],
                'watermark': info['watermark'],
                'last_local_tail': info['last_local_tail'],
            }

    # - acknowledgements --------------------------------------------------

    def latest_ack(self, station, *, live_only=False):
        """Return the newest acknowledgement for a station.

        ``live_only`` excludes acknowledgements produced by a hand-off copy.
        Only a live acknowledgement proves that the sending station itself
        reached this archive after the hand-off started.
        """
        with self._lock:
            sql = 'SELECT * FROM acks WHERE station_id = ?'
            if live_only:
                sql += " AND source = 'sender'"
            sql += ' ORDER BY ack_seq DESC LIMIT 1'
            row = self._conn.execute(sql, (_station_id(station),)).fetchone()
            return dict(row) if row is not None else None

    def ack_baseline(self, station, *, live_only=False):
        """Return the highest acknowledgement number currently issued."""
        ack = self.latest_ack(station, live_only=live_only)
        return 0 if ack is None else int(ack['ack_seq'])

    def list_acks(self, station=None, *, after_seq=0, limit=DEFAULT_PAGE_SIZE):
        limit = _as_page_size(limit)
        with self._lock:
            params = [int(after_seq)]
            where = ['ack_seq > ?']
            if station is not None:
                where.append('station_id = ?')
                params.append(_station_id(station))
            params.append(limit)
            rows = self._conn.execute(
                'SELECT * FROM acks WHERE ' + ' AND '.join(where) +
                ' ORDER BY ack_seq ASC LIMIT ?', params).fetchall()
            return [dict(row) for row in rows]

    # - reading archived records -----------------------------------------

    def read_records_page(self, station, *, cursor=None,
                          limit=DEFAULT_PAGE_SIZE, event=None,
                          after_received_at=None):
        """Read one station-ordered page of archived ordinary records.

        ``cursor`` is a position of *this station* returned by the previous
        page.  A position from another station is never used as a cursor, so
        reading station A's position 1 cannot make station B's position 1
        disappear.
        """
        station = _station_id(station)
        page_size = _as_page_size(limit)
        after = 0 if cursor is None else _as_position(cursor, 'cursor')

        with self._lock:
            if self._closed:
                raise ArchiveError('archive store is closed')
            where = ['station_id = ?', 'position > ?']
            params = [station, after]
            if event is not None:
                where.append('event = ?')
                params.append(str(event))
            if after_received_at is not None:
                where.append('received_at >= ?')
                params.append(float(after_received_at))
            params.append(page_size + 1)
            rows = self._conn.execute(
                '''SELECT station_id, position, event, record_json, payload,
                          length, content_sha256, received_at
                   FROM records WHERE ''' + ' AND '.join(where) +
                ' ORDER BY position ASC LIMIT ?', params).fetchall()
            has_more = len(rows) > page_size
            page_rows = rows[:page_size]
            records = [_record_from_row(row) for row in page_rows]
            info = self.station_info(station)
            next_cursor = records[-1]['position'] if records else after
            return {
                'ok': True,
                'kind': 'archive',
                'station': station,
                'records': records,
                'cursor': after,
                'next_cursor': next_cursor,
                'has_more': has_more,
                'limit': page_size,
                'returned': len(records),
                'watermark': info['watermark'],
                'record_count': info['record_count'],
            }

    def read_raw_page(self, station, *, cursor=None, limit=DEFAULT_PAGE_SIZE,
                      max_bytes=None):
        """Read a page including the raw payload blobs (for copying).

        ``rows`` contain the stored JSON and the payload as ``bytes``.  The
        page stops early when ``max_bytes`` would be exceeded.  The size that
        is compared against ``max_bytes`` is the record's encoded wire size,
        which covers the payload, its hex expansion and the JSON envelope, so
        a page can never exceed the intended egress budget.
        """
        station = _station_id(station)
        page_size = _as_page_size(limit)
        after = 0 if cursor is None else _as_position(cursor, 'cursor')

        with self._lock:
            if self._closed:
                raise ArchiveError('archive store is closed')
            sql = (
                '''SELECT station_id, position, event, record_json, payload,
                          length, content_sha256, received_at
                   FROM records WHERE station_id = ? AND position > ?
                   ORDER BY position ASC LIMIT ?''')
            params = [station, after, page_size]
            rows = self._conn.execute(sql, params).fetchall()

            selected = []
            payload_bytes = 0
            encoded_bytes = 0
            has_more = len(rows) >= page_size
            for row in rows:
                size = len(row['payload'] or b'')
                encoded = _encoded_record_size(row)
                if (max_bytes is not None and selected
                        and encoded_bytes + encoded > max_bytes):
                    has_more = True
                    break
                selected.append(row)
                payload_bytes += size
                encoded_bytes += encoded
            records = [_record_from_row(row) for row in selected]
            next_cursor = records[-1]['position'] if records else after
            return {
                'ok': True,
                'station': station,
                'records': records,
                'rows': [dict(row) for row in selected],
                'cursor': after,
                'next_cursor': next_cursor,
                'has_more': has_more,
                'payload_bytes': payload_bytes,
                'encoded_bytes': encoded_bytes,
                'watermark': self.watermark(station),
            }

    def export_page(self, station, *, cursor=None, limit=DEFAULT_PAGE_SIZE,
                    max_bytes=None):
        """Return a copy-safe page of a station's archived records.

        The records are the original stored content (no archive-added fields
        such as ``received_at``), so re-ingesting them produces exactly the
        same content hash.  The page stops early when ``max_bytes`` of raw
        payload would be exceeded; callers use that to bound egress.
        """
        station = _station_id(station)
        page = self.read_raw_page(
            station, cursor=cursor, limit=limit, max_bytes=max_bytes)
        exported = []
        payload_bytes = 0
        for row in page['rows']:
            record = json.loads(row['record_json'])
            payload = row['payload']
            if payload is not None:
                record['data'] = bytes(payload).hex()
                record.setdefault('length', len(payload))
            record['position'] = row['position']
            exported.append(record)
            payload_bytes += len(payload or b'')
        page['records'] = exported
        page['payload_bytes'] = payload_bytes
        page.pop('rows', None)
        return page

    def list_records(self, station, limit=DEFAULT_PAGE_SIZE, after=None,
                     event=None):
        return self.read_records_page(
            station, cursor=after, limit=limit, event=event)['records']

    def iter_records(self, station, page_size=DEFAULT_PAGE_SIZE, event=None):
        cursor = None
        while True:
            page = self.read_records_page(
                station, cursor=cursor, limit=page_size, event=event)
            for record in page['records']:
                yield record
            if not page['has_more']:
                return
            cursor = page['next_cursor']

    def get_record(self, station, position):
        station = _station_id(station)
        position = _as_position(position)
        with self._lock:
            row = self._conn.execute(
                '''SELECT station_id, position, event, record_json, payload,
                          length, content_sha256, received_at
                   FROM records WHERE station_id = ? AND position = ?''',
                (station, position)).fetchone()
            return _record_from_row(row) if row is not None else None

    def digest(self, station, through=None):
        """Return count and XOR of per-record content hashes up to ``through``.

        The XOR of fixed-size per-position hashes is order-independent, so it
        can be compared between a source archive and a target archive even if
        the target also holds later records.  It proves that the complete
        prefix ``[1, through]`` is byte-for-byte the same set of records.
        """
        station = _station_id(station)
        with self._lock:
            params = [station]
            where = ['station_id = ?']
            if through is not None:
                where.append('position <= ?')
                params.append(_as_position(through, 'through'))
            rows = self._conn.execute(
                'SELECT content_sha256 FROM records WHERE ' +
                ' AND '.join(where), params).fetchall()
            value = 0
            for row in rows:
                value ^= int(row['content_sha256'], 16)
            return {
                'station': station,
                'through': self.watermark(station) if through is None else int(through),
                'count': len(rows),
                'xor': '{:064x}'.format(value),
            }

    def count_through(self, station, through):
        station = _station_id(station)
        through = _as_position(through, 'through')
        with self._lock:
            row = self._conn.execute(
                '''SELECT COUNT(*) AS count FROM records
                   WHERE station_id = ? AND position <= ?''',
                (station, through)).fetchone()
            return int(row['count'])

    # - handoff bookkeeping ----------------------------------------------

    def create_handoff(self, *, stations, source_url=None, state=None,
                       handoff_id=None):
        handoff_id = handoff_id or ('HO-' + uuid.uuid4().hex[:16])
        stations = [_station_id(item) for item in stations]
        now = time.time()
        with self._lock:
            self._conn.execute(
                '''INSERT INTO handoffs
                       (handoff_id, started_at, started_iso, stations_json,
                        source_url, status, state_json)
                   VALUES (?, ?, ?, ?, ?, 'running', ?)''',
                (handoff_id, now,
                 time.strftime('%Y-%m-%dT%H:%M:%S%z', time.localtime(now)),
                 _canonical_json(stations), source_url,
                 _canonical_json(state or {})))
            return self.get_handoff(handoff_id)

    def update_handoff(self, handoff_id, *, status=None, state=None,
                       ready_at=None, completed_at=None):
        with self._lock:
            current = self._conn.execute(
                'SELECT * FROM handoffs WHERE handoff_id = ?',
                (str(handoff_id),)).fetchone()
            if current is None:
                raise HandoffError('unknown handoff: {}'.format(handoff_id))
            values = {}
            if status is not None:
                values['status'] = str(status)
            if state is not None:
                values['state_json'] = _canonical_json(state)
            if ready_at is not None:
                values['ready_at'] = float(ready_at)
            if completed_at is not None:
                values['completed_at'] = float(completed_at)
            if values:
                assignments = ', '.join('{} = ?'.format(key) for key in values)
                self._conn.execute(
                    'UPDATE handoffs SET ' + assignments +
                    ' WHERE handoff_id = ?',
                    list(values.values()) + [str(handoff_id)])
            return self.get_handoff(handoff_id)

    def get_handoff(self, handoff_id):
        with self._lock:
            row = self._conn.execute(
                'SELECT * FROM handoffs WHERE handoff_id = ?',
                (str(handoff_id),)).fetchone()
            if row is None:
                raise HandoffError('unknown handoff: {}'.format(handoff_id))
            return self._handoff_from_row(row)

    def list_handoffs(self):
        with self._lock:
            rows = self._conn.execute(
                'SELECT * FROM handoffs ORDER BY started_at ASC, rowid ASC'
            ).fetchall()
            return [self._handoff_from_row(row) for row in rows]

    @staticmethod
    def _handoff_from_row(row):
        result = dict(row)
        try:
            result['stations'] = json.loads(result.pop('stations_json'))
        except (TypeError, ValueError):
            result['stations'] = []
        try:
            result['state'] = json.loads(result.pop('state_json') or '{}')
        except (TypeError, ValueError):
            result['state'] = {}
        return result

    # - verification helpers ---------------------------------------------

    def verify(self):
        with self._lock:
            integrity = self._conn.execute('PRAGMA quick_check').fetchone()[0]
            duplicates = self._conn.execute(
                '''SELECT COUNT(*) FROM (
                       SELECT station_id, position FROM records
                       GROUP BY station_id, position HAVING COUNT(*) > 1)''').fetchone()[0]
            stations = self._conn.execute(
                'SELECT COUNT(*) FROM stations').fetchone()[0]
            records = self._conn.execute(
                'SELECT COUNT(*) FROM records').fetchone()[0]
            return {
                'ok': integrity == 'ok' and int(duplicates) == 0,
                'integrity': integrity,
                'duplicate_keys': int(duplicates),
                'stations': int(stations),
                'records': int(records),
                'schema_version': int(self._meta_value(
                    self._conn, 'schema_version', '0')),
            }


# === CHUNK MARKER ===
class ArchiveConfig(object):
    """Validated description of one station's archive connection.

    The configuration can be replaced at runtime: validation happens before
    anything is swapped, so an invalid configuration never interrupts an
    already running forwarder.
    """

    ROLE_PRIMARY = 'primary'
    ROLE_SECONDARY = 'secondary'
    ROLES = (ROLE_PRIMARY, ROLE_SECONDARY)
    MODE_SINGLE = 'single'
    MODE_DUAL = 'dual'
    MODE_NEW = 'new'
    MODE_NEW_AND_OLD = 'new_and_old'
    MODES = (MODE_SINGLE, MODE_DUAL, MODE_NEW, MODE_NEW_AND_OLD)

    def __init__(self, data):
        if isinstance(data, (str, bytes, os.PathLike)):
            raise ArchiveConfigError(
                'config data must be a mapping, not a file path')
        if not isinstance(data, AbcMapping):
            raise ArchiveConfigError('config must be a JSON object/mapping')

        problems = []
        station = data.get('station')
        try:
            station = _station_id(station)
        except ArchiveError as error:
            problems.append(str(error))
            station = None

        targets = data.get('targets')
        if targets is None:
            archive = data.get('archive')
            targets = [] if archive is None else [archive]
        if not isinstance(targets, (list, tuple)) or not targets:
            problems.append('at least one archive target is required')
            targets = []
        parsed_targets = []
        seen_names = set()
        for index, target in enumerate(targets):
            if not isinstance(target, AbcMapping):
                problems.append('target {} must be an object'.format(index))
                continue
            name = target.get('name') or 'target-{}'.format(index)
            url = target.get('url')
            role = target.get('role') or self.ROLE_PRIMARY
            if not isinstance(name, str) or not name.strip():
                problems.append('target {} has an invalid name'.format(index))
                continue
            if name in seen_names:
                problems.append('duplicate target name {!r}'.format(name))
                continue
            seen_names.add(name)
            if not isinstance(url, str) or not url.strip():
                problems.append('target {!r} requires a url'.format(name))
                continue
            if role not in self.ROLES:
                problems.append(
                    'target {!r} has invalid role {!r}'.format(name, role))
                continue
            parsed_targets.append({
                'name': name,
                'url': url.strip().rstrip('/'),
                'role': role,
                'station': target.get('station'),
            })

        handoff = data.get('handoff') or {}
        if not isinstance(handoff, AbcMapping):
            problems.append('handoff must be an object')
            handoff = {}
        mode = handoff.get('mode')
        if mode is None:
            mode = data.get('mode', self.MODE_SINGLE)
        if mode not in self.MODES:
            problems.append('handoff mode must be one of {}, got {!r}'.format(
                ', '.join(self.MODES), mode))
        new_target = handoff.get('target')
        if new_target is not None:
            if not isinstance(new_target, AbcMapping):
                problems.append('handoff.target must be an object')
            else:
                name = new_target.get('name') or 'new'
                url = new_target.get('url')
                if not isinstance(url, str) or not url.strip():
                    problems.append('handoff.target requires a url')
                else:
                    url = url.strip().rstrip('/')
                    existing = next(
                        (item for item in parsed_targets if item['name'] == name),
                        None)
                    if existing is None:
                        parsed_targets.append({
                            'name': name,
                            'url': url,
                            'role': self.ROLE_SECONDARY,
                            'station': new_target.get('station'),
                        })
                    elif existing['url'] != url:
                        problems.append(
                            'handoff.target {!r} conflicts with another target'
                            .format(name))

        local = data.get('local_audit_dir') or data.get('audit_dir')
        if local is not None and not isinstance(local, str):
            problems.append('local_audit_dir must be a string')

        batch_raw = data.get('batch_size', 32)
        try:
            batch_size = int(batch_raw)
            if batch_size <= 0:
                raise ValueError
        except (TypeError, ValueError):
            problems.append('batch_size must be a positive integer')
            batch_size = 32
        interval_raw = data.get('poll_interval', 0.05)
        try:
            poll_interval = float(interval_raw)
            if poll_interval < 0:
                raise ValueError
        except (TypeError, ValueError):
            problems.append('poll_interval must be a non-negative number')
            poll_interval = 0.05
        timeout_raw = data.get('timeout', 10.0)
        try:
            timeout = float(timeout_raw)
            if timeout <= 0:
                raise ValueError
        except (TypeError, ValueError):
            problems.append('timeout must be a positive number')
            timeout = 10.0

        if problems:
            raise ArchiveConfigError(
                'invalid archive configuration: ' + '; '.join(problems))

        self.station = station
        self.targets = parsed_targets
        self.mode = mode
        self.handoff_mode = handoff.get('mode')
        self.handoff_id = handoff.get('id') or handoff.get('handoff_id')
        self.local_audit_dir = local
        self.batch_size = batch_size
        self.poll_interval = poll_interval
        self.timeout = timeout
        self.state_path = data.get('state_path')
        self.raw = dict(data)

    @classmethod
    def from_file(cls, path):
        try:
            with open(path, 'r', encoding='utf-8') as stream:
                data = json.load(stream)
        except OSError as error:
            raise ArchiveConfigError(
                'cannot read archive configuration {}: {}'.format(path, error)) from error
        except ValueError as error:
            raise ArchiveConfigError(
                'archive configuration {} is not valid JSON: {}'.format(
                    path, error)) from error
        return cls(data)

    @property
    def required_targets(self):
        """Return the target names that must acknowledge each batch."""
        primary = [target['name'] for target in self.targets
                   if target['role'] == self.ROLE_PRIMARY]
        secondary = [target['name'] for target in self.targets
                     if target['role'] == self.ROLE_SECONDARY]
        if self.mode == self.MODE_DUAL:
            return primary + secondary
        if self.mode == self.MODE_NEW_AND_OLD:
            # Sender hand-off: the target is authoritative, but the old
            # archive keeps receiving until it is retired.
            return secondary + primary
        if self.mode == self.MODE_NEW:
            return secondary or primary
        return primary

    def target_by_name(self, name):
        for target in self.targets:
            if target['name'] == name:
                return target
        return None

    def primary_url(self):
        for target in self.targets:
            if target['role'] == self.ROLE_PRIMARY:
                return target['url']
        return None

    def secondary_url(self):
        for target in self.targets:
            if target['role'] == self.ROLE_SECONDARY:
                return target['url']
        return None

    def to_dict(self):
        return dict(self.raw)


class RateLimiter(object):
    """Thread-safe token bucket used to bound archive egress.

    ``rate`` is in bytes per second; a small burst is allowed so short pages
    do not pay an artificial per-page latency penalty.  Waiting never holds a
    database lock, so an ingest acknowledgement is not delayed by a large
    history copy.
    """

    def __init__(self, rate, burst=None):
        self.rate = None if rate in (None, 0) else float(rate)
        if self.rate is not None and self.rate < 0:
            raise ArchiveError('rate must be non-negative')
        self.burst = float(burst) if burst is not None else (
            max(self.rate * 0.25, 64 * 1024) if self.rate else 0.0)
        self._tokens = self.burst
        self._updated = time.monotonic()
        self._lock = threading.Lock()

    @property
    def enabled(self):
        return self.rate is not None

    def consume(self, amount):
        """Wait until ``amount`` bytes may be sent; return the waited seconds."""
        if self.rate is None or amount <= 0:
            return 0.0
        amount = float(amount)
        with self._lock:
            now = time.monotonic()
            elapsed = max(now - self._updated, 0.0)
            self._updated = now
            self._tokens = min(self.burst, self._tokens + elapsed * self.rate)
            if self._tokens >= amount:
                self._tokens -= amount
                return 0.0
            missing = amount - self._tokens
            self._tokens = 0.0
            delay = missing / self.rate
            self._updated = now + delay
        time.sleep(delay)
        return delay


class ArchiveHTTPClient(object):
    """Small JSON-over-HTTP client for one archive base URL."""

    def __init__(self, base_url, timeout=10.0):
        if not isinstance(base_url, str) or not base_url.strip():
            raise ArchiveConfigError('archive url must be a non-empty string')
        self.base_url = base_url.strip().rstrip('/')
        if '://' not in self.base_url:
            self.base_url = 'http://' + self.base_url
        self.timeout = float(timeout)

    def _request(self, method, path, body=None, timeout=None):
        from urllib import error as urlerror
        from urllib import request as urlrequest

        url = self.base_url + path
        data = None
        headers = {'Accept': 'application/json'}
        if body is not None:
            data = json.dumps(
                body, ensure_ascii=False, separators=(',', ':'),
                default=_json_default).encode('utf-8')
            headers['Content-Type'] = 'application/json; charset=utf-8'
        request = urlrequest.Request(url, data=data, headers=headers, method=method)
        try:
            with urlrequest.urlopen(
                    request, timeout=self.timeout if timeout is None else timeout) as response:
                raw = response.read()
                status = response.status
        except urlerror.HTTPError as error:
            raw = error.read()
            try:
                payload = json.loads(raw.decode('utf-8')) if raw else {}
            except (ValueError, UnicodeDecodeError):
                payload = {'error': raw.decode('utf-8', 'replace')}
            if error.code >= 500:
                raise ArchiveUnavailableError(
                    'archive {} returned HTTP {}: {}'.format(
                        self.base_url, error.code,
                        payload.get('error') or payload)) from error
            if error.code == 409:
                raise ArchiveConflictError(payload.get('error') or str(payload))
            raise ArchiveError(
                'archive {} returned HTTP {}: {}'.format(
                    self.base_url, error.code, payload.get('error') or payload)) from error
        except (urlerror.URLError, OSError) as error:
            raise ArchiveUnavailableError(
                'archive {} is unavailable: {}'.format(self.base_url, error)) from error
        try:
            payload = json.loads(raw.decode('utf-8')) if raw else {}
        except (ValueError, UnicodeDecodeError) as error:
            raise ArchiveError(
                'archive {} returned invalid JSON'.format(self.base_url)) from error
        if isinstance(payload, dict):
            payload.setdefault('http_status', status)
        return payload

    def health(self, timeout=None):
        return self._request('GET', '/v1/health', timeout=timeout)

    def ingest(self, payload, timeout=None):
        return self._request('POST', '/v1/ingest', body=payload, timeout=timeout)

    def stations(self, timeout=None):
        return self._request('GET', '/v1/stations', timeout=timeout)

    def records(self, station, cursor=None, limit=DEFAULT_PAGE_SIZE,
                timeout=None):
        from urllib.parse import quote
        query = 'limit={}'.format(int(limit))
        if cursor is not None:
            query += '&cursor={}'.format(int(cursor))
        return self._request(
            'GET', '/v1/stations/{}/records?{}'.format(quote(station), query),
            timeout=timeout)

    def watermark(self, station, timeout=None):
        from urllib.parse import quote
        return self._request(
            'GET', '/v1/stations/{}/watermark'.format(quote(station)),
            timeout=timeout)


class _ArchiveRequestHandler(object):
    """Request handler mixin; combined with BaseHTTPRequestHandler below."""

    server_version = 'pyserial-archive/1'
    protocol_version = 'HTTP/1.1'
    archive_server = None

    # -- helpers ---------------------------------------------------------

    def log_message(self, format, *args):  # noqa: A002 - stdlib signature
        logger = self.archive_server.logger if self.archive_server else LOGGER
        logger.debug('archive http: ' + format, *args)

    def _read_json(self):
        try:
            length = int(self.headers.get('Content-Length') or 0)
        except (TypeError, ValueError):
            length = 0
        if length > 64 * 1024 * 1024:
            raise ArchiveError('request body too large')
        raw = self.rfile.read(length) if length > 0 else b''
        if not raw:
            return {}
        try:
            payload = json.loads(raw.decode('utf-8'))
        except (ValueError, UnicodeDecodeError) as error:
            raise ArchiveError('request body is not valid JSON') from error
        if not isinstance(payload, dict):
            raise ArchiveError('request body must be a JSON object')
        return payload

    def _send_json(self, status, payload, throttle_bytes=0):
        server = self.archive_server
        body = json.dumps(
            payload, ensure_ascii=False, separators=(',', ':'),
            default=_json_default).encode('utf-8')
        try:
            self.send_response(status)
            self.send_header('Content-Type', 'application/json; charset=utf-8')
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Connection', 'close')
            self.end_headers()
            if throttle_bytes and server is not None:
                # Charge the exact bytes that leave the archive, not just the
                # decoded payload, so the configured egress budget is a true
                # upper bound on outbound bandwidth.
                server.rate_limiter.consume(len(body))
            self.wfile.write(body)
            self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass
        finally:
            self.close_connection = True

    def _error(self, status, message):
        self._send_json(status, {'ok': False, 'error': str(message)})

    # -- routing ---------------------------------------------------------

    def do_GET(self):  # noqa: N802 - stdlib naming
        from urllib.parse import parse_qs, unquote, urlparse

        server = self.archive_server
        if server is None:
            self._error(503, 'archive server is not configured')
            return
        parsed = urlparse(self.path)
        parts = [unquote(part) for part in parsed.path.split('/') if part]
        try:
            if parts == ['v1', 'health']:
                self._send_json(200, {
                    'ok': True,
                    'service': 'archive',
                    'ingest_in_flight': server.ingest_in_flight,
                    'verify': server.store.verify(),
                })
                return
            if parts == ['v1', 'stations']:
                self._send_json(200, {
                    'ok': True,
                    'stations': server.store.stations(),
                })
                return
            if (len(parts) == 4 and parts[0] == 'v1'
                    and parts[1] == 'stations' and parts[3] == 'watermark'):
                self._send_json(200, {
                    'ok': True,
                    'station': server.store.station_info(parts[2]),
                })
                return
            if (len(parts) == 4 and parts[0] == 'v1'
                    and parts[1] == 'stations' and parts[3] == 'records'):
                query = parse_qs(parsed.query) if parsed.query else {}
                cursor = None
                if query.get('cursor'):
                    cursor = _as_position(query['cursor'][-1], 'cursor')
                limit = query['limit'][-1] if query.get('limit') else DEFAULT_PAGE_SIZE
                page = server.store.read_records_page(
                    parts[2], cursor=cursor, limit=limit)
                # Records read through HTTP carry no precomputed size; use
                # their serialised length for the egress charge.
                size = len(json.dumps(
                    page, ensure_ascii=False, separators=(',', ':')).encode('utf-8'))
                self._send_json(200, page, throttle_bytes=size)
                return
            self._error(404, 'not found')
        except ArchiveError as error:
            self._error(400, error)
        except Exception as error:  # pragma: no cover - unexpected
            LOGGER.exception('archive GET failed')
            self._error(500, error)

    def do_POST(self):  # noqa: N802 - stdlib naming
        from urllib.parse import urlparse

        server = self.archive_server
        if server is None:
            self._error(503, 'archive server is not configured')
            return
        path = urlparse(self.path).path.rstrip('/')
        try:
            if path != '/v1/ingest':
                self._error(404, 'not found')
                return
            payload = self._read_json()
            records = payload.get('records') or []
            if not isinstance(records, list):
                self._error(400, 'records must be a list')
                return
            flattened = []
            for item in records:
                if isinstance(item, dict) and 'record' in item:
                    record = dict(item['record'])
                    if record.get('position') is None:
                        record['position'] = item.get('position')
                    if 'data' not in record and item.get('data') is not None:
                        record['data'] = item['data']
                    if 'length' not in record and item.get('length') is not None:
                        record['length'] = item['length']
                    flattened.append(record)
                elif isinstance(item, dict):
                    flattened.append(item)
                else:
                    raise ArchiveError('each record must be an object')
            with server._ingest_lock:
                result = server.store.ingest(
                    payload.get('station'),
                    flattened,
                    local_tail=payload.get('local_tail'),
                    batch_id=payload.get('batch_id'),
                    handoff_id=payload.get('handoff_id'),
                    require_contiguous=bool(payload.get('require_contiguous')),
                    source=payload.get('source') or 'sender')
            self._send_json(200, result)
        except ArchiveConflictError as error:
            self._error(409, error)
        except ArchiveError as error:
            self._error(400, error)
        except Exception as error:  # pragma: no cover - unexpected
            LOGGER.exception('archive POST failed')
            self._error(500, error)


def _make_handler_class():
    from http.server import BaseHTTPRequestHandler
    return type(
        'ArchiveRequestHandler',
        (_ArchiveRequestHandler, BaseHTTPRequestHandler), {})


class ArchiveServer(object):
    """Threaded HTTP archive endpoint.

    Ingest transactions are short and never wait for history reads, so a large
    hand-off copy cannot delay the acknowledgement of a live station batch.
    The outbound rate limiter applies only to history page bodies.
    """

    def __init__(self, store, host='127.0.0.1', port=0,
                 outbound_rate=None, logger=None):
        self.store = store
        self.host = host
        self.port = int(port)
        self.logger = logger or LOGGER
        self.rate_limiter = RateLimiter(outbound_rate)
        self._httpd = None
        self._thread = None
        self._ingest_lock = threading.Lock()

    @property
    def ingest_in_flight(self):
        """Number of ingest transactions currently being committed."""
        return 1 if self._ingest_lock.locked() else 0

    def start(self):
        from http.server import ThreadingHTTPServer

        handler = _make_handler_class()
        handler.archive_server = self
        self._httpd = ThreadingHTTPServer((self.host, self.port), handler)
        self._httpd.daemon_threads = True
        self.port = self._httpd.server_address[1]
        self._thread = threading.Thread(
            target=self._httpd.serve_forever,
            name='archive-http-{}'.format(self.port))
        self._thread.daemon = True
        self._thread.start()
        return self

    @property
    def url(self):
        host = self.host or '127.0.0.1'
        if host in ('0.0.0.0', '::', ''):
            host = '127.0.0.1'
        return 'http://{}:{}'.format(host, self.port)

    def stop(self, timeout=5):
        if self._httpd is not None:
            try:
                self._httpd.shutdown()
            except Exception:
                pass
            try:
                self._httpd.server_close()
            except Exception:
                pass
        if self._thread is not None:
            self._thread.join(timeout)
        self._httpd = None
        self._thread = None

    def __enter__(self):
        return self.start()

    def __exit__(self, exc_type, exc, tb):
        self.stop()
        return False


class ArchiveReader(object):
    """Read archived ordinary records for one station.

    Works with either an in-process :class:`ArchiveStore` (tests and
    single-host deployments) or an :class:`ArchiveHTTPClient` (the normal
    deployment, where the old and target archives are separate containers).
    """

    def __init__(self, endpoint, station, *, page_size=DEFAULT_PAGE_SIZE,
                 max_bytes=None):
        self.endpoint = endpoint
        self.station = _station_id(station)
        self.page_size = _as_page_size(page_size)
        self.max_bytes = max_bytes
        self.cursor = None

    def read_page(self, cursor=None):
        if cursor is None:
            cursor = self.cursor
        if isinstance(self.endpoint, ArchiveStore):
            page = self.endpoint.export_page(
                self.station, cursor=cursor, limit=self.page_size,
                max_bytes=self.max_bytes)
        else:
            page = self.endpoint.records(
                self.station, cursor=cursor, limit=self.page_size)
        self.cursor = page['next_cursor']
        return page

    def read_all(self):
        records = []
        cursor = None
        while True:
            page = self.read_page(cursor)
            records.extend(page['records'])
            if not page['has_more']:
                return records
            cursor = page['next_cursor']


class ArchiveForwarder(object):
    """Forward a station's local ordinary audit records to archives.

    The forwarder only reads the station's own :class:`serial.audit.AuditStore`
    and never trims, rewrites or reuses it.  A local cursor advances only
    after every archive required by the current configuration has committed
    and acknowledged the complete batch.  Losing an acknowledgement (or a
    process restart before the cursor is saved) therefore causes an idempotent
    retransmission, never a duplicate archive record and never a loss.

    The configuration can be reloaded while the forwarder is running with
    :meth:`reload`.  Reload validates the new configuration first and swaps it
    atomically; a batch that is in flight is simply retransmitted under the new
    required-target set before the cursor moves.
    """

    def __init__(self, local_store=None, config=None, *, station=None,
                 local_audit_dir=None, state_path=None, logger=None,
                 read_page_size=None):
        if local_store is not None and local_audit_dir is not None:
            raise ArchiveError('pass either local_store or local_audit_dir, not both')
        self.logger = logger or LOGGER
        self._owns_store = False
        if local_store is None:
            if local_audit_dir is None:
                raise ArchiveError('a local audit store or directory is required')
            from serial.audit import AuditStore
            local_store = AuditStore(local_audit_dir)
            self._owns_store = True
        self.local_store = local_store

        if config is None:
            raise ArchiveError('an archive configuration is required')
        if not isinstance(config, ArchiveConfig):
            config = ArchiveConfig(config)
        if station is not None and _station_id(station) != config.station:
            raise ArchiveConfigError(
                'station {!r} does not match configuration station {!r}'.format(
                    station, config.station))
        self.station = config.station

        self._config = config
        self._config_version = 1
        self._config_lock = threading.RLock()
        self._clients = {}
        self._client_lock = threading.Lock()

        self.state_path = state_path or config.state_path
        self.read_page_size = read_page_size or config.batch_size
        self.cursor = 0
        self.pending_count = 0
        # A local library trims ordinary history independently of this
        # forwarder.  Positions at or below this confirmed boundary can never
        # be read again; the forwarder restarts from the surviving tail
        # instead of retrying an expired cursor forever.
        self._expired_boundary = 0
        if self.state_path:
            self._load_state()

        self.handoff_id = None
        self.acks = {}
        self.last_error = None
        self._confirmed = []
        self._confirmed_lock = threading.Lock()
        self._stop = threading.Event()
        self._wake = threading.Event()
        self._thread = None
        self._running = False
        self._consecutive_failures = 0

    # - configuration ----------------------------------------------------

    @property
    def config(self):
        with self._config_lock:
            return self._config

    @property
    def config_version(self):
        with self._config_lock:
            return self._config_version

    def reload(self, config):
        """Validate and atomically replace the ingest configuration.

        Invalid configuration raises :class:`ArchiveConfigError` and leaves
        the running forwarder untouched.  A valid reload takes effect before
        the method returns; the forwarder never asks a sender to pause.
        """
        if isinstance(config, (str, os.PathLike)):
            config = ArchiveConfig.from_file(config)
        elif not isinstance(config, ArchiveConfig):
            config = ArchiveConfig(config)
        if config.station != self.station:
            raise ArchiveConfigError(
                'reload changed the station from {!r} to {!r}'.format(
                    self.station, config.station))
        with self._config_lock:
            self._config = config
            self._config_version += 1
            version = self._config_version
        self.logger.info(
            'archive ingest configuration reloaded for station %s: mode=%s '
            'required=%s', self.station, config.mode,
            ','.join(config.required_targets))
        self._wake.set()
        return version

    def _client(self, target):
        with self._client_lock:
            client = self._clients.get(target['name'])
            if client is None or client.base_url != target['url']:
                client = ArchiveHTTPClient(
                    target['url'], timeout=self.config.timeout)
                self._clients[target['name']] = client
            return client

    # - cursor state -----------------------------------------------------

    def _load_state(self):
        try:
            with open(self.state_path, 'r', encoding='utf-8') as stream:
                state = json.load(stream)
        except (OSError, ValueError):
            return
        cursor = state.get('cursor')
        if isinstance(cursor, int) and cursor >= 0:
            self.cursor = cursor
        boundary = state.get('expired_boundary')
        if isinstance(boundary, int) and boundary >= 0:
            self._expired_boundary = boundary

    def _save_state(self):
        if not self.state_path:
            return
        directory = os.path.dirname(os.path.abspath(self.state_path))
        try:
            os.makedirs(directory, exist_ok=True)
            temporary = '{}.tmp-{}'.format(self.state_path, os.getpid())
            with open(temporary, 'w', encoding='utf-8') as stream:
                json.dump({
                    'station': self.station,
                    'cursor': self.cursor,
                    'expired_boundary': self._expired_boundary,
                }, stream, sort_keys=True)
                stream.write('\n')
            os.replace(temporary, self.state_path)
        except OSError:
            self.logger.warning(
                'cannot persist archive forwarder cursor to %s',
                self.state_path, exc_info=True)

    # - lifecycle --------------------------------------------------------

    def start(self):
        if self._running:
            return self
        self._stop.clear()
        self._running = True
        self._thread = threading.Thread(
            target=self._run, name='archive-forward-{}'.format(self.station))
        self._thread.daemon = True
        self._thread.start()
        return self

    def stop(self, timeout=10):
        self._stop.set()
        self._wake.set()
        if self._thread is not None:
            self._thread.join(timeout)
        self._running = False
        self._thread = None
        if self._owns_store:
            try:
                self.local_store.close()
            except Exception:
                pass

    def __enter__(self):
        return self.start()

    def __exit__(self, exc_type, exc, tb):
        self.stop()
        return False

    # - reading the station's local library ------------------------------

    def _read_pending(self, limit=None):
        limit = limit or self.read_page_size
        if self.cursor <= self._expired_boundary:
            cursor = None
        else:
            cursor = self.cursor if self.cursor > 0 else None
        try:
            page = self.local_store.read_records_page(cursor=cursor, limit=limit)
        except Exception as error:
            # Ordinary history that was trimmed before the forwarder started
            # (or before this cursor was restored) can never be re-read.
            # Continue from the surviving tail once instead of retrying the
            # expired cursor forever.  Records inside the hand-off scope are
            # never trimmed by this module; the archive's idempotent ingest
            # also protects anything already delivered.
            boundary = getattr(error, 'boundary', None)
            if boundary is None:
                raise
            boundary = int(boundary)
            if boundary <= self._expired_boundary:
                raise
            self._expired_boundary = boundary
            self.cursor = max(self.cursor, boundary)
            self.pending_count = 0
            self._save_state()
            self.logger.warning(
                'station %s forwarder continued after trimmed boundary %s',
                self.station, boundary)
            page = self.local_store.read_records_page(cursor=None, limit=limit)
        return page['records']

    def pending(self):
        """Return the number of unconfirmed local records (best effort).

        This is a cheap cached counter: it is updated when a batch is read,
        not recomputed from a database query on every status poll.
        """
        return self.pending_count

    def _refresh_pending(self):
        try:
            tail = int(self.local_store.history_stats()['last_position'])
        except Exception:
            return
        self.pending_count = max(tail - int(self.cursor), 0)
        if self.pending_count:
            self._wake.set()

    def flush(self, timeout=10.0):
        """Wait until every locally durable record has been acknowledged."""
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                tail = int(self.local_store.history_stats()['last_position'])
            except Exception:
                return False
            if self.cursor >= tail and self.last_error is None:
                self.pending_count = 0
                return True
            self.pending_count = max(tail - int(self.cursor), 0)
            self._wake.set()
            time.sleep(0.01)
        try:
            return self.cursor >= int(
                self.local_store.history_stats()['last_position'])
        except Exception:
            return False

    # - forwarding loop --------------------------------------------------

    def _run(self):
        while not self._stop.is_set():
            try:
                advanced = self._forward_once()
            except Exception:
                self._consecutive_failures += 1
                self.logger.warning(
                    'archive forwarding for station %s failed (attempt %d)',
                    self.station, self._consecutive_failures, exc_info=True)
                self.last_error = 'forwarding failed'
                if self._stop.wait(min(0.1 * self._consecutive_failures, 2.0)):
                    break
                self._wake.set()
                self._wake.clear()
                continue
            self.last_error = None
            self._consecutive_failures = 0
            if not advanced:
                self._refresh_pending()
                self._wake.wait(self.config.poll_interval)
                self._wake.clear()

    def _forward_once(self):
        config = self.config
        version = self.config_version
        records = self._read_pending(config.batch_size)
        if not records:
            self.pending_count = 0
            return False
        self.pending_count = len(records)

        positions = [int(record['position']) for record in records]
        local_tail = positions[-1]
        required = config.required_targets
        if not required:
            raise ArchiveConfigError(
                'configuration selects no required archive targets')

        acks = {}
        batch_id = '{}:{}:{}'.format(self.station, positions[0], positions[-1])
        for name in required:
            target = config.target_by_name(name)
            if target is None:
                raise ArchiveConfigError(
                    'required archive target {!r} is not configured'.format(name))
            client = self._client(target)
            payload = {
                'station': self.station,
                'local_tail': local_tail,
                'batch_id': batch_id,
                'records': records,
            }
            if self.handoff_id:
                payload['handoff_id'] = self.handoff_id
            ack = client.ingest(payload, timeout=config.timeout)
            if not ack.get('ok') or int(ack.get('through', 0)) < local_tail:
                raise ArchiveError(
                    'archive {!r} did not confirm through position {} (got {!r})'
                    .format(name, local_tail, ack.get('through')))
            acks[name] = ack

        # A reload may have added a required target while this batch was in
        # flight.  Do not move the cursor: the next iteration resends the same
        # records (idempotently) under the new configuration.
        if self.config_version != version:
            return True
        current_required = self.config.required_targets
        if any(name not in acks for name in current_required):
            return True

        for name, ack in acks.items():
            self.acks[name] = ack
            self._remember_ack(name, ack)
        self.cursor = local_tail
        self.pending_count = max(self.pending_count - len(records), 0)
        self._save_state()
        return True

    def _remember_ack(self, target_name, ack):
        entry = {
            'target': target_name,
            'ack_seq': ack.get('ack_seq'),
            'through': ack.get('through'),
            'local_tail': ack.get('local_tail'),
            'received_at': ack.get('received_at'),
            'received_iso': ack.get('received_iso'),
            'accepted': ack.get('accepted'),
            'duplicates': ack.get('duplicates'),
        }
        with self._confirmed_lock:
            self._confirmed.append(entry)
            if len(self._confirmed) > 1000:
                del self._confirmed[:500]

    def confirmed_acks(self):
        with self._confirmed_lock:
            return list(self._confirmed)

    def latest_ack(self, target_name):
        return self.acks.get(target_name)

    def status(self):
        return {
            'station': self.station,
            'running': self._running,
            'cursor': self.cursor,
            'pending': self.pending(),
            'mode': self.config.mode,
            'required_targets': self.config.required_targets,
            'config_version': self.config_version,
            'acks': dict(self.acks),
            'last_error': self.last_error,
        }


class HandoffManager(object):
    """Coordinates an online hand-off between an old and a target archive.

    The manager copies the old archive's *ordinary* records for each station
    into the target archive, in station order, through the same idempotent
    ingest path used by live senders.  Sealed review intervals are explicitly
    not migrated.  It then proves, by digest, that the target holds the
    complete old prefix.

    It is ready to retire the old archive only when all of the following hold
    for every station:

    * the target has acknowledged a position at or beyond the old archive's
      final watermark for that station;
    * the target holds the old archive's complete ``[1, final]`` prefix
      (verified by an order-independent content digest);
    * a *new* durable acknowledgement from the target exists with an
      ``ack_seq`` greater than the one that existed when the hand-off started
      (this is what proves both sending stations are still reporting);
    * the old archive has been quiescent for ``quiet_seconds`` (no new
      records, no new acknowledgements).

    Copying continues while live senders keep reporting; the old-archive
    outbound budget is enforced by the target-side reader only for history
    pages, never for ingest acknowledgements.
    """

    def __init__(self, source, target, stations, *, handoff_id=None,
                 source_url=None, quiet_seconds=0.5, page_size=64,
                 max_page_bytes=None, copy_interval=0.02,
                 source_rate=None, logger=None):
        self.source = source
        self.target = target
        self.stations = [_station_id(item) for item in stations]
        if not self.stations:
            raise HandoffError('a hand-off requires at least one station')
        if len(set(self.stations)) != len(self.stations):
            raise HandoffError('station names must be unique')
        self.source_url = source_url
        self.quiet_seconds = float(quiet_seconds)
        self.page_size = _as_page_size(page_size)
        self.max_page_bytes = max_page_bytes
        self.copy_interval = float(copy_interval)
        self.logger = logger or LOGGER
        # The hand-off copy itself is bounded to the old archive's outbound
        # budget even when the source is read in-process.  Page reads are
        # additionally sized by max_page_bytes so a single page never
        # overshoots the budget by much.
        self.source_limiter = RateLimiter(
            source_rate,
            burst=max(float(max_page_bytes or 0), 64 * 1024) if source_rate else None)

        self.handoff_id = handoff_id or 'HO-' + uuid.uuid4().hex[:16]
        started = time.time()
        self.started_at = started
        self.started_iso = time.strftime(
            '%Y-%m-%dT%H:%M:%S%z', time.localtime(started))
        self.cursors = {station: 0 for station in self.stations}
        self.baselines = {}
        self.final_watermarks = {}
        self.copied_counts = {station: 0 for station in self.stations}
        # Opening local tail reported by each station's last live
        # acknowledgement.  It never falls, so a later live acknowledgement
        # can be compared against it even before a copy has happened.
        self.opening_local_tails = {}
        self.state = 'running'
        self.ready = False
        self.ready_at = None
        self.completed_at = None
        self.result = None
        self._lock = threading.RLock()
        self._stop = threading.Event()
        self._thread = None
        self._verified = {}

        # Baselines are read before the first record is copied so that an
        # acknowledgement made only for copied history cannot be mistaken for
        # a fresh acknowledgement from a live sending station.
        for station in self.stations:
            self.baselines[station] = self._ack_baseline(station)

        self._register()
        # A fresh acknowledgement must be newer than anything that existed
        # when the hand-off was first registered, even across a coordinator
        # restart.  The registered state is authoritative when available.
        registered = self._registered_state()
        if registered:
            stored = registered.get('ack_baselines') or {}
            for station in self.stations:
                baseline = int(stored.get(station) or 0)
                if baseline > self.baselines.get(station, 0):
                    self.baselines[station] = baseline
            stored_tails = registered.get('opening_local_tails') or {}
            for station in self.stations:
                self.opening_local_tails[station] = int(
                    stored_tails.get(station) or 0)
        for station in self.stations:
            raw = self._live_ack(station).get('local_tail')
            if raw is not None:
                self.opening_local_tails[station] = max(
                    int(raw), self.opening_local_tails.get(station, 0))
        self._persist()

    def _registered_state(self):
        target = self.target
        if not isinstance(target, ArchiveStore):
            return None
        try:
            handoff = target.get_handoff(self.handoff_id)
        except ArchiveError:
            return None
        return handoff.get('state') or {}

    # - helpers ----------------------------------------------------------

    def _ack_baseline(self, station):
        if isinstance(self.target, ArchiveStore):
            return self.target.ack_baseline(station, live_only=True)
        response = self.target.watermark(station)
        info = response.get('station') or {}
        ack = info.get('last_live_ack') or {}
        return int(ack.get('ack_seq') or 0)

    def _station_info(self, endpoint, station):
        if isinstance(endpoint, ArchiveStore):
            return endpoint.station_info(station)
        return endpoint.watermark(station).get('station') or {}

    def _register(self):
        target = self.target
        if isinstance(target, ArchiveStore):
            try:
                target.create_handoff(
                    stations=self.stations,
                    source_url=self.source_url,
                    state={
                        'schema': ARCHIVE_SCHEMA_VERSION,
                        'ack_baselines': {
                            station: int(self.baselines.get(station, 0))
                            for station in self.stations
                        },
                    },
                    handoff_id=self.handoff_id)
            except ArchiveError:
                # Idempotent restart of the same logical hand-off.
                target.update_handoff(
                    self.handoff_id, status='running')

    def _persist(self):
        target = self.target
        if isinstance(target, ArchiveStore):
            targets = []
            for station in self.stations:
                baseline = int(self.baselines.get(station, 0))
                current = self._latest_ack_seq(station)
                targets.append({
                    'station': station,
                    'baseline_ack_seq': baseline,
                    'latest_ack_seq': current,
                    'opening_local_tail': int(
                        self.opening_local_tails.get(station, 0)),
                    'fresh_ack': self._station_fresh_ack(station),
                })
            target.update_handoff(
                self.handoff_id, status=self.state,
                state={
                    'schema': ARCHIVE_SCHEMA_VERSION,
                    'ack_baselines': {
                        station: int(self.baselines.get(station, 0))
                        for station in self.stations
                    },
                    'opening_local_tails': {
                        station: int(self.opening_local_tails.get(station, 0))
                        for station in self.stations
                    },
                    'cursors': dict(self.cursors),
                    'copied': dict(self.copied_counts),
                    'final_watermarks': dict(self.final_watermarks),
                    'ack_targets': targets,
                    'ready': self.ready,
                },
                ready_at=self.ready_at,
                completed_at=self.completed_at)

    def _live_ack(self, station):
        if isinstance(self.target, ArchiveStore):
            return self.target.latest_ack(station, live_only=True) or {}
        info = self._station_info(self.target, station)
        return info.get('last_live_ack') or {}

    def _latest_ack_seq(self, station):
        """Newest *live* acknowledgement number from the target archive."""
        if isinstance(self.target, ArchiveStore):
            ack = self.target.latest_ack(station, live_only=True)
            return 0 if ack is None else int(ack['ack_seq'])
        info = self._station_info(self.target, station)
        ack = info.get('last_live_ack') or {}
        return int(ack.get('ack_seq') or 0)

    def _fresh_ack(self, station):
        return self._station_fresh_ack(station)

    # - copy -------------------------------------------------------------

    def _station_tail(self, station):
        return int(self._station_info(self.source, station).get('watermark') or 0)

    def _copy_station_once(self, station):
        """Copy at most one page of the old station history into the target."""
        cursor = self.cursors.get(station, 0)
        tail = self._station_tail(station)
        if cursor >= tail:
            return 0
        reader = ArchiveReader(
            self.source, station, page_size=self.page_size,
            max_bytes=self.max_page_bytes)
        page = reader.read_page(cursor)
        records = page.get('records') or []
        if not records:
            return 0
        if isinstance(self.source, ArchiveStore) and self.source_limiter.enabled:
            copied_bytes = sum(
                len(record.get('data') or '') // 2 for record in records)
            # Charge the actual payload bytes of the page; the encoded
            # envelope is bounded by max_page_bytes and small relative to it.
            self.source_limiter.consume(copied_bytes)
        target_records = []
        for record in records:
            item = dict(record)
            # Archive-added metadata is not part of the original content.
            for key in ('station', 'station_position', 'sequence',
                        'content_sha256', 'received_at'):
                item.pop(key, None)
            target_records.append(item)
        response = self.target_ingest(station, target_records)
        through = int(response.get('through') or 0)
        position = int(records[-1]['position'])
        if through < position:
            raise HandoffError(
                'target did not confirm copied records for station {} '
                'through {} (got {})'.format(station, position, through))
        if position > cursor:
            self.cursors[station] = position
            self.copied_counts[station] = self.copied_counts.get(station, 0) + len(records)
        return len(records)

    def target_ingest(self, station, records):
        if isinstance(self.target, ArchiveStore):
            return self.target.ingest(
                station, records, handoff_id=self.handoff_id, source='copy')
        return self.target.ingest({
            'station': station,
            'records': records,
            'handoff_id': self.handoff_id,
            'source': 'copy',
            # A copy must not move the target's ``last_local_tail``: that
            # column is evidence supplied by a live sending station, not by
            # the old archive.
            'local_tail': None,
        })

    def _copy_all_once(self):
        copied = 0
        for station in self.stations:
            copied += self._copy_station_once(station)
        return copied

    # - readiness --------------------------------------------------------

    def _required_through(self, station):
        """The position the target must cover for this station.

        The old archive's final position and the station's own confirmed
        local tail are both required.  The tail comes from a live
        acknowledgement, so it reflects records the sending station had
        already persisted even when the old archive never saw them.
        """
        source_watermark = self._station_tail(station)
        live_tail = self._live_ack(station).get('local_tail')
        opening_tail = self.opening_local_tails.get(station, 0)
        if live_tail is None:
            live_tail = 0
        return max(source_watermark, int(live_tail), int(opening_tail))

    def _verify_station(self, station):
        source_watermark = self._station_tail(station)
        target_info = self._station_info(self.target, station)
        target_watermark = int(target_info.get('watermark') or 0)
        required = self._required_through(station)
        live_tail = int(self._live_ack(station).get('local_tail') or 0)
        signature = (source_watermark, target_watermark, required, live_tail)
        cached = self._verified.get(station)
        if cached is not None and cached[0] == signature and cached[1]:
            return True, ''
        ok, reason = self._verify_station_uncached(
            station, source_watermark, target_watermark, required)
        if ok:
            self._verified[station] = (signature, True)
        else:
            self._verified.pop(station, None)
        return ok, reason

    def _verify_station_uncached(self, station, source_watermark,
                                 target_watermark, required):
        """Check one station's readiness.

        The old archive may hold only part of a station's history (for
        example, the station that already reports to the target).  The target
        must therefore cover both the old archive's final position for this
        station and the station's own last confirmed local tail.  The
        overlapping prefix that the old archive does hold is compared by
        content digest, so a copy can never silently drop, duplicate or mix up
        a station's records.
        """
        if target_watermark < required:
            return False, (
                'station {} target watermark {} < required {}'.format(
                    station, target_watermark, required))
        if isinstance(self.target, ArchiveStore):
            covered = self.target.count_through(station, required)
            if covered != required:
                return False, (
                    'station {} target has {} of {} required records'.format(
                        station, covered, required))
        if source_watermark > 0:
            source_digest = None
            if isinstance(self.source, ArchiveStore):
                source_digest = self.source.digest(station, source_watermark)
                if source_digest['count'] != source_watermark:
                    return False, (
                        'old archive has {} of {} records for station {}'.format(
                            source_digest['count'], source_watermark, station))
            if source_digest is not None and \
                    isinstance(self.target, ArchiveStore):
                target_digest = self.target.digest(station, source_watermark)
                if source_digest['count'] != target_digest['count'] or \
                        source_digest['xor'] != target_digest['xor']:
                    return False, (
                        'content digest mismatch for station {} through {}'.format(
                            station, source_watermark))
        return True, ''

    def _station_fresh_ack(self, station):
        """True when the station itself obtained a *new* durable target ack.

        Two conditions must both hold:

        * the target issued a live acknowledgement numbered after the
          hand-off opened (a copy acknowledgement does not count);
        * that acknowledgement confirms a local tail the station had not
          reached when the hand-off opened.  A mere opening handshake for
          already-archived content is not evidence that the station kept
          reporting during the hand-off.
        """
        ack = self._live_ack(station)
        if not ack:
            return False
        if int(ack.get('ack_seq') or 0) <= int(self.baselines.get(station, 0)):
            return False
        tail = ack.get('local_tail')
        if tail is None:
            tail = ack.get('through_position')
        opening = int(self.opening_local_tails.get(station, 0))
        return int(tail or 0) > opening

    def _quiescent(self):
        hashes = []
        for station in self.stations:
            info = self._station_info(self.source, station)
            hashes.append((
                int(info.get('watermark') or 0),
                int(info.get('record_count') or 0),
                int(info.get('last_local_tail') or 0),
            ))
        # Confidence is based on the old archive only: new live
        # acknowledgements in the target are a separate readiness condition.
        source_acks = []
        for station in self.stations:
            info = self._station_info(self.source, station)
            ack = info.get('last_ack') or {}
            source_acks.append(int(ack.get('ack_seq') or 0))
        # Only the old archive's own activity is relevant here: the target
        # is expected to keep changing while live stations report to it.
        # ``poll`` copies the source first, so once the source is unchanged
        # the copy is caught up as well.
        snapshot = (tuple(hashes), tuple(source_acks))
        now = time.time()
        previous = getattr(self, '_last_snapshot', None)
        if previous is None or previous[0] != snapshot:
            self._last_snapshot = (snapshot, now)
            return False
        return (now - previous[1]) >= self.quiet_seconds

    def poll(self):
        """Copy pending history, update readiness, return the status dict."""
        with self._lock:
            self._copy_all_once()
            reasons = []
            if not self._quiescent():
                reasons.append('old archive is still receiving')
            for station in self.stations:
                ok, reason = self._verify_station(station)
                if not ok:
                    reasons.append(reason)
                if not self._station_fresh_ack(station):
                    reasons.append(
                        'station {} has no new durable acknowledgement from '
                        'the target (baseline {})'.format(
                            station, self.baselines.get(station, 0)))
            ready = not reasons
            if ready and not self.ready:
                self.ready = True
                self.ready_at = time.time()
                self.state = 'ready'
                self.logger.info(
                    'hand-off %s is ready: old archive can be stopped',
                    self.handoff_id)
            elif not ready and not self.ready:
                self.state = 'running'
            self.final_watermarks = {
                station: self._station_tail(station) for station in self.stations
            }
            self._persist()
            return self.status(reasons=reasons)

    def status(self, reasons=None):
        stations = []
        for station in self.stations:
            stations.append({
                'station': station,
                'copied': self.copied_counts.get(station, 0),
                'cursor': self.cursors.get(station, 0),
                'source_watermark': self._station_tail(station),
                'target_watermark': int(
                    self._station_info(self.target, station).get('watermark') or 0),
                'baseline_ack_seq': int(self.baselines.get(station, 0)),
                'latest_ack_seq': self._latest_ack_seq(station),
                'opening_local_tail': int(
                    self.opening_local_tails.get(station, 0)),
                'required_through': self._required_through(station),
                'fresh_ack': self._fresh_ack(station),
            })
        return {
            'handoff_id': self.handoff_id,
            'state': self.state,
            'ready': self.ready,
            'ready_at': self.ready_at,
            'started_at': self.started_at,
            'started_iso': self.started_iso,
            'stations': stations,
            'reasons': list(reasons or []),
            'source_url': self.source_url,
        }

    def wait_ready(self, timeout=60.0, poll_interval=None):
        """Poll until the old archive can be stopped, or ``timeout`` elapses."""
        deadline = time.time() + timeout
        interval = poll_interval if poll_interval is not None else self.copy_interval
        status = self.status()
        while time.time() < deadline:
            status = self.poll()
            if status['ready']:
                return status
            if self.copy_interval:
                time.sleep(max(float(interval), 0.001))
        return status

    def current_status(self):
        if isinstance(self.target, ArchiveStore):
            try:
                return self.target.get_handoff(self.handoff_id)
            except HandoffError:
                pass
        return self.status()

    # - background running -----------------------------------------------

    def start(self):
        if self._thread is not None:
            return self
        self._stop.clear()
        self._thread = threading.Thread(
            target=self._run, name='archive-handoff-{}'.format(self.handoff_id))
        self._thread.daemon = True
        self._thread.start()
        return self

    def _run(self):
        while not self._stop.is_set():
            try:
                self.poll()
            except Exception:
                self.logger.warning(
                    'hand-off %s poll failed', self.handoff_id, exc_info=True)
            self._stop.wait(max(self.copy_interval, 0.001))

    def stop(self, timeout=10):
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout)
            self._thread = None


class HandoffCoordinator(HandoffManager):
    """Alias with the more explicit name used by administrative tooling."""




# - command line interface -------------------------------------------------

def build_parser():
    parser = argparse.ArgumentParser(
        prog='python -m serial.archive',
        description='Serve, read, forward and hand off station-aware audit archives.')
    subparsers = parser.add_subparsers(dest='command', required=True)

    p_serve = subparsers.add_parser(
        'serve', help='run an archive HTTP endpoint')
    p_serve.add_argument('--dir', '-d', required=True)
    p_serve.add_argument('--host', default='127.0.0.1')
    p_serve.add_argument('--port', type=int, default=8710)
    p_serve.add_argument(
        '--outbound-rate', type=int, default=None,
        help='history page egress limit in bytes/second')

    p_list = subparsers.add_parser(
        'list', aliases=['records'], help='list archived records for a station')
    p_list.add_argument('--dir', '-d', required=True)
    p_list.add_argument('--station', required=True)
    p_list.add_argument('--after', type=int, default=None)
    p_list.add_argument('--limit', type=int, default=DEFAULT_PAGE_SIZE)
    p_list.add_argument('--event')
    p_list.add_argument('--json', action='store_true')

    p_stations = subparsers.add_parser(
        'stations', help='list archived stations')
    p_stations.add_argument('--dir', '-d', required=True)
    p_stations.add_argument('--json', action='store_true')

    p_forward = subparsers.add_parser(
        'forward', help='forward one station audit library to archives')
    p_forward.add_argument('--config', required=True)
    p_forward.add_argument('--audit-dir')
    p_forward.add_argument('--state')

    p_handoff = subparsers.add_parser(
        'handoff', help='copy an old archive into a target and report readiness')
    p_handoff.add_argument('--source-dir', required=True)
    p_handoff.add_argument('--target-dir', required=True)
    p_handoff.add_argument('--station', action='append', dest='stations',
                           required=True)
    p_handoff.add_argument('--quiet-seconds', type=float, default=0.5)
    p_handoff.add_argument('--page-size', type=int, default=64)
    p_handoff.add_argument(
        '--source-rate', type=int, default=DEFAULT_ARCHIVE_RATE,
        help='maximum old-archive history egress in bytes/second '
             '(default: 4 MiB/s)')
    p_handoff.add_argument('--timeout', type=float, default=60.0)
    p_handoff.add_argument('--json', action='store_true')

    p_verify = subparsers.add_parser(
        'verify', help='check archive integrity')
    p_verify.add_argument('--dir', '-d', required=True)
    p_verify.add_argument('--json', action='store_true')

    return parser


def _emit_json(value):
    print(json.dumps(value, ensure_ascii=False, indent=2, sort_keys=False))


def cli_main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    command = args.command

    if command == 'serve':
        store = ArchiveStore(args.dir)
        server = ArchiveServer(
            store, host=args.host, port=args.port,
            outbound_rate=args.outbound_rate)
        try:
            server.start()
            print(server.url, file=sys.stderr)
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            pass
        finally:
            server.stop()
            store.close()
        return 0

    if command in ('list', 'records'):
        store = ArchiveStore(args.dir)
        try:
            page = store.read_records_page(
                args.station, cursor=args.after, limit=args.limit,
                event=args.event)
            if args.json:
                _emit_json(page)
            else:
                for record in page['records']:
                    print('{} {:>8} {:<16} {}'.format(
                        record['station'], record['position'],
                        record['event'], record.get('data', '')[:64]))
                print('# next_cursor={} has_more={}'.format(
                    page['next_cursor'], page['has_more']), file=sys.stderr)
            return 0
        finally:
            store.close()

    if command == 'stations':
        store = ArchiveStore(args.dir)
        try:
            stations = store.stations()
            if args.json:
                _emit_json(stations)
            else:
                for station in stations:
                    print('{}  records={} watermark={} payload={} bytes'.format(
                        station['station'], station['record_count'],
                        station['watermark'], station['payload_bytes']))
            return 0
        finally:
            store.close()

    if command == 'verify':
        store = ArchiveStore(args.dir)
        try:
            result = store.verify()
            if args.json:
                _emit_json(result)
            else:
                print('archive {}: integrity={} records={} duplicate_keys={}'.format(
                    store.db_path, result['integrity'], result['records'],
                    result['duplicate_keys']))
            return 0 if result['ok'] else 1
        finally:
            store.close()

    if command == 'forward':
        from serial.audit import AuditStore as LocalAuditStore
        config = ArchiveConfig.from_file(args.config)
        audit_dir = args.audit_dir or config.local_audit_dir
        if not audit_dir:
            parser.error('--audit-dir or local_audit_dir is required')
        local = LocalAuditStore(audit_dir)
        forwarder = ArchiveForwarder(
            local_store=local, config=config, state_path=args.state)
        forwarder.start()
        try:
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            pass
        finally:
            forwarder.stop()
            local.close()
        return 0

    if command == 'handoff':
        source = ArchiveStore(args.source_dir)
        target = ArchiveStore(args.target_dir)
        try:
            manager = HandoffManager(
                source, target, args.stations,
                quiet_seconds=args.quiet_seconds, page_size=args.page_size,
                source_rate=args.source_rate)
            result = manager.wait_ready(timeout=args.timeout)
            if args.json:
                _emit_json(result)
            else:
                print('hand-off {}: {}'.format(
                    result['handoff_id'],
                    'old archive can be stopped' if result['ready']
                    else 'still running'))
                for station in result['stations']:
                    print('  {} copied={} cursor={} fresh_ack={}'.format(
                        station['station'], station['copied'],
                        station['cursor'], station['fresh_ack']))
                for reason in result['reasons']:
                    print('  waiting: {}'.format(reason))
            return 0 if result['ready'] else 1
        finally:
            target.close()
            source.close()

    parser.error('unknown command')  # pragma: no cover
    return 2


def main(argv=None):
    return cli_main(argv)


if __name__ == '__main__':  # pragma: no cover
    raise SystemExit(main())
