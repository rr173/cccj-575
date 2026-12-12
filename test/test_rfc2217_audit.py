#! /usr/bin/env python
#
# Tests for the optional persistent audit library attached to the RFC 2217
# observer gateway.
#
# This file is part of pySerial. https://github.com/pyserial/pyserial
# SPDX-License-Identifier:    BSD-3-Clause

import io
import json
import os
import pty
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout

try:
    import termios
except ImportError:  # pragma: no cover
    termios = None

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import serial  # noqa: E402
from serial.audit import (  # noqa: E402
    AuditError,
    AuditStore,
    HistoryExpiredError,
    ReviewNotFoundError,
    cli_main,
)
from serial.rfc2217_observer import ObserverGateway  # noqa: E402

IAC = b'\xff'
SB = b'\xfa'
SE = b'\xf0'
COM_PORT = b'\x2c'
NEGOTIATE = b'\xff\xfb\x00\xff\xfb\x2c'


def baud_set(value):
    import struct
    return IAC + SB + COM_PORT + b'\x01' + struct.pack('!I', value) + IAC + SE


class JSONRecordStream(object):
    """Small JSON line reader for the real-time observer port."""

    def __init__(self, port):
        self.sock = socket.create_connection(('127.0.0.1', port), timeout=5)
        self.sock.settimeout(0.1)
        self.buffer = b''
        self.records = []

    def pump(self, timeout=0.2):
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                chunk = self.sock.recv(65536)
            except socket.timeout:
                continue
            if not chunk:
                break
            self.buffer += chunk
            while b'\n' in self.buffer:
                line, self.buffer = self.buffer.split(b'\n', 1)
                if line.strip():
                    self.records.append(json.loads(line.decode('utf-8')))
        return self.records

    def wait_for(self, predicate, timeout=5.0):
        deadline = time.time() + timeout
        while time.time() < deadline:
            for record in self.records:
                if predicate(record):
                    return record
            self.pump(0.1)
        return None

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass


class ControlClient(object):
    def __init__(self, port):
        self.sock = socket.create_connection(('127.0.0.1', port), timeout=5)
        self.sock.settimeout(0.2)
        self.buffer = b''
        self.sock.sendall(NEGOTIATE)
        self.wait_for(b'\xff\xfd\x2c')

    def send(self, data):
        self.sock.sendall(data)

    def wait_for(self, marker, timeout=5.0):
        deadline = time.time() + timeout
        while time.time() < deadline:
            if marker in self.buffer:
                return True
            try:
                chunk = self.sock.recv(65536)
            except socket.timeout:
                continue
            if not chunk:
                break
            self.buffer += chunk
        return marker in self.buffer

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass


class TestAuditStore(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.directory = self.tempdir.name
        self.store = AuditStore(self.directory)

    def tearDown(self):
        try:
            self.store.close()
        finally:
            self.tempdir.cleanup()

    def test_positions_are_stable_and_runs_are_distinguishable(self):
        first_run = self.store.start_run(run_id='run-one', serial_port='/dev/ttyX')
        self.assertEqual(first_run['run_id'], 'run-one')
        first = self.store.append_event(
            'rx', session=None, baudrate=9600, data=b'AAAA'.hex(), length=4)
        second = self.store.append_event(
            'tx', session=1, baudrate=9600, data=b'BBBB'.hex(), length=4)
        self.assertEqual((first['position'], second['position']), (1, 2))
        self.assertEqual(second['run_id'], 'run-one')
        self.assertEqual(second['session_uid'], 'run-one:1')

        self.store.close()
        self.store = AuditStore(self.directory)
        second_run = self.store.start_run(run_id='run-two')
        third = self.store.append_event(
            'rx', session=None, baudrate=19200, data=b'CCCC'.hex(), length=4)
        self.assertEqual(third['position'], 3)
        self.assertEqual(third['run_id'], 'run-two')

        records = self.store.list_records(limit=100)
        self.assertEqual([r['position'] for r in records], [1, 2, 3])
        self.assertEqual([r['run_id'] for r in records],
                         ['run-one', 'run-one', 'run-two'])
        self.assertEqual(bytes.fromhex(records[1]['data']), b'BBBB')
        self.assertEqual([run['run_id'] for run in self.store.list_runs()],
                         ['run-one', 'run-two'])
        self.assertEqual(second_run['run_id'], 'run-two')

    def test_seal_pagination_overlap_and_restart(self):
        for index in range(8):
            self.store.append_event(
                'rx', session=None, baudrate=9600,
                data=bytes([65 + index]) * 32, length=32)

        review_a = self.store.seal_range(2, 5, note='first handoff')
        review_b = self.store.seal_range(4, 7, note='overlapping handoff')
        self.assertTrue(review_a['review_id'].startswith('RV-'))
        self.assertNotEqual(review_a['review_id'], review_b['review_id'])
        self.assertEqual((review_a['start_position'], review_a['end_position']), (2, 5))
        self.assertEqual(review_a['record_count'], 4)
        self.assertEqual(review_a['payload_bytes'], 128)

        page1 = self.store.read_review_page(review_a['review_id'], limit=2)
        self.assertEqual([r['position'] for r in page1['records']], [2, 3])
        self.assertTrue(page1['has_more'])
        self.assertEqual(page1['next_cursor'], 3)

        page2 = self.store.read_review_page(
            review_a['review_id'], cursor=page1['next_cursor'], limit=2)
        self.assertEqual([r['position'] for r in page2['records']], [4, 5])
        self.assertFalse(page2['has_more'])

        reader = self.store.open_review(review_b['review_id'], page_size=3)
        first_batch = reader.read_page()
        self.assertEqual([r['position'] for r in first_batch], [4, 5, 6])
        rest = reader.read_all()
        self.assertEqual([r['position'] for r in rest], [7])
        self.assertEqual(
            b''.join(bytes.fromhex(r['data'])
                     for r in first_batch + rest),
            b''.join(bytes([65 + index]) * 32 for index in range(3, 7)))
        self.assertTrue(self.store.verify_review(review_a['review_id'])['valid'])
        self.assertTrue(self.store.verify_review(review_b['review_id'])['valid'])

        # Later activity does not alter sealed content.
        self.store.append_event('rx', data=b'LATER'.hex(), length=5)
        review_after = self.store.read_review(
            review_a['review_id'], limit=100)
        self.assertEqual(len(review_after), 4)
        self.assertEqual(
            b''.join(bytes.fromhex(r['data']) for r in review_after),
            b''.join(bytes([65 + index]) * 32 for index in range(1, 5)))

        self.store.close()
        self.store = AuditStore(self.directory)
        reopened = self.store.read_review(
            review_a['review_id'], cursor=1, limit=100)
        self.assertEqual([r['position'] for r in reopened], [2, 3, 4, 5])
        with self.assertRaises(ReviewNotFoundError):
            self.store.get_review('RV-does-not-exist')

    def test_trim_expires_ordinary_cursor_but_keeps_reviews_and_new_records(self):
        for index in range(12):
            self.store.append_event(
                'rx', data=('{:04d}'.format(index)).encode().hex(), length=4)
        review = self.store.seal_range(3, 8)

        result = self.store.trim_to(9, batch_size=3)
        self.assertEqual(result['boundary'], 9)
        self.assertEqual(result['deleted_records'], 9)
        self.assertEqual(self.store.history_stats()['record_count'], 3)
        self.assertEqual(
            [r['position'] for r in self.store.list_records(limit=100)],
            [10, 11, 12])

        with self.assertRaises(HistoryExpiredError) as context:
            self.store.read_records_page(cursor=5, limit=10)
        self.assertEqual(context.exception.boundary, 9)
        with self.assertRaises(HistoryExpiredError):
            self.store.list_records(after=9)

        # A new record is visible from the current tail even though the old
        # boundary position itself can no longer be used as a resume cursor.
        self.store.append_event('rx', data=b'NEW'.hex(), length=3)
        page = self.store.read_records_page(limit=10)
        self.assertEqual([r['position'] for r in page['records']], [10, 11, 12, 13])
        page_from_surviving = self.store.read_records_page(cursor=12, limit=10)
        self.assertEqual([r['position'] for r in page_from_surviving['records']], [13])

        # The sealed interval is independent of ordinary trimming.
        sealed = self.store.read_review(review['review_id'], limit=100)
        self.assertEqual([r['position'] for r in sealed], list(range(3, 9)))
        self.assertEqual(
            b''.join(bytes.fromhex(r['data']) for r in sealed),
            b''.join('{:04d}'.format(i).encode() for i in range(2, 8)))

        # The confirmed boundary never moves backwards.
        retry = self.store.trim_to(4)
        self.assertEqual(retry['boundary'], 9)
        self.store.close()
        self.store = AuditStore(self.directory)
        target, through, _ = self.store.watermarks()
        self.assertEqual((target, through), (9, 9))
        with self.assertRaises(HistoryExpiredError):
            self.store.list_records(after=2)
        self.assertEqual(
            [r['position'] for r in self.store.read_review(
                review['review_id'], limit=100)],
            list(range(3, 9)))

    def test_seal_rejects_missing_or_trimmed_interval(self):
        for index in range(5):
            self.store.append_event('rx', data=b'x', length=1)
        self.store.trim_to(2)
        with self.assertRaises(HistoryExpiredError):
            self.store.seal_range(1, 3)
        with self.assertRaises(AuditError):
            self.store.seal_range(4, 99)
        with self.assertRaises(AuditError):
            self.store.seal_range(5, 4)


class TestAuditCLI(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.directory = self.tempdir.name
        store = AuditStore(self.directory)
        store.start_run(run_id='cli-test-run')
        for index in range(4):
            store.append_event(
                'rx', session=None, baudrate=9600,
                data=bytes([65 + index]) * 8, length=8)
        store.close()

    def tearDown(self):
        self.tempdir.cleanup()

    def run_cli(self, argv):
        output = io.StringIO()
        error = io.StringIO()
        with redirect_stdout(output), redirect_stderr(error):
            rc = cli_main(argv)
        return rc, output.getvalue(), error.getvalue()

    def test_cli_seal_review_resume_trim_and_expired_message(self):
        rc, output, error = self.run_cli([
            '--dir', self.directory, 'seal', '--start', '1', '--end', '3', '--json'])
        self.assertEqual(rc, 0, error)
        review = json.loads(output)
        review_id = review['review_id']

        rc, output, error = self.run_cli([
            'review', '--dir', self.directory, '--id', review_id,
            '--cursor', '0', '--limit', '2', '--json'])
        self.assertEqual(rc, 0, error)
        page = json.loads(output)
        self.assertEqual([r['position'] for r in page['records']], [1, 2])
        self.assertEqual(page['next_cursor'], 2)

        rc, output, error = self.run_cli([
            '--dir', self.directory, 'review', '--id', review_id,
            '--cursor', str(page['next_cursor']), '--limit', '2', '--json'])
        self.assertEqual(rc, 0, error)
        page = json.loads(output)
        self.assertEqual([r['position'] for r in page['records']], [3])

        rc, output, error = self.run_cli([
            '--dir', self.directory, 'trim', '--position', '2', '--json'])
        self.assertEqual(rc, 0, error)
        trim_result = json.loads(output)
        self.assertEqual(trim_result['boundary'], 2)

        rc, output, error = self.run_cli([
            '--dir', self.directory, 'list', '--after', '1'])
        self.assertEqual(rc, 3)
        self.assertIn('历史已过期', error)

        rc, output, error = self.run_cli([
            '--dir', self.directory, 'review', '--id', review_id,
            '--limit', '10', '--json'])
        self.assertEqual(rc, 0, error)
        review_page = json.loads(output)
        self.assertEqual(review_page['record_count'], 3)
        self.assertEqual([r['position'] for r in review_page['records']], [1, 2, 3])


@unittest.skipIf(pty is None or termios is None, 'Linux PTY/termios required')
class TestGatewayAuditIntegration(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.audit_dir = os.path.join(self.tempdir.name, 'audit')
        self.master, self.slave = pty.openpty()
        os.set_blocking(self.master, False)
        self.serial = serial.serial_for_url(
            os.ttyname(self.slave), baudrate=9600, timeout=0.05)
        self.gateway = ObserverGateway(
            self.serial, control_port=0, observer_port=0,
            audit_dir=self.audit_dir)
        self.gateway.start()
        self.audit = self.gateway.audit
        self.observer = JSONRecordStream(self.gateway.observer_port)
        self.observer.pump(0.2)

    def tearDown(self):
        try:
            self.observer.close()
        except Exception:
            pass
        try:
            self.gateway.stop()
        except Exception:
            pass
        for fd in (self.master, self.slave):
            try:
                os.close(fd)
            except OSError:
                pass
        self.tempdir.cleanup()

    def wait_audit(self, predicate, timeout=5.0):
        deadline = time.time() + timeout
        while time.time() < deadline:
            records = self.audit.list_records(limit=10000)
            for record in records:
                if predicate(record):
                    return record
            time.sleep(0.02)
        return None

    def test_gateway_records_facts_and_sealed_interval_survives_stop(self):
        instrument_payload = b'AUDIT-GATEWAY-RX-PAYLOAD'
        os.write(self.master, instrument_payload)
        rx = self.wait_audit(
            lambda r: r.get('event') == 'rx'
            and bytes.fromhex(r['data']) == instrument_payload)
        self.assertIsNotNone(rx, 'instrument RX must be audited')
        self.assertEqual(rx['baudrate'], 9600)

        control = ControlClient(self.gateway.control_port)
        try:
            opened = self.wait_audit(
                lambda r: r.get('event') == 'session_open'
                and r.get('accepted') is True and r.get('session') == 1)
            self.assertIsNotNone(opened)
            run_id = opened['run_id']
            self.assertEqual(opened['session_uid'], '{}:1'.format(run_id))

            downstream = b'gateway-audit-tx'
            control.send(downstream)
            tx = self.wait_audit(
                lambda r: r.get('event') == 'tx'
                and bytes.fromhex(r['data']) == downstream)
            self.assertIsNotNone(tx)
            self.assertEqual(tx['session'], 1)
            self.assertEqual(tx['baudrate'], 9600)
            self.assertEqual(tx['run_id'], run_id)

            control.send(baud_set(19200))
            baud = self.wait_audit(
                lambda r: r.get('event') == 'baudrate'
                and r.get('requested') == 19200)
            self.assertIsNotNone(baud)
            self.assertTrue(baud['applied'])
            self.assertEqual(baud['baudrate'], 19200)
            # Drain the RFC 2217 acknowledgement so closing the test socket
            # is a clean FIN rather than an RST from unread receive data.
            self.assertTrue(control.wait_for(b'\xff\xfa\x2ce', timeout=5.0))

            control.close()
            closed = self.wait_audit(
                lambda r: r.get('event') == 'session_close'
                and r.get('session') == 1, timeout=8.0)
            self.assertIsNotNone(closed)
            self.assertEqual(closed['reason'], 'control_disconnected')
            self.assertEqual(closed['run_id'], run_id)
            # Drain the real-time observer socket so its in-memory stream has
            # the same records even though audit polling used the store API.
            self.observer.pump(0.5)
        finally:
            control.close()

        records = self.audit.list_records(limit=10000)
        events = [r['event'] for r in records]
        for required in ('session_open', 'tx', 'baudrate', 'rx', 'session_close'):
            self.assertIn(required, events)
        self.assertNotIn('observer_attached', events)
        positions = [r['position'] for r in records]
        self.assertEqual(positions, sorted(positions))
        self.assertEqual(len(positions), len(set(positions)))
        self.assertTrue(all(r['run_id'] == run_id for r in records))

        # The live observer entry still works and still receives its greeting.
        live_events = [r['event'] for r in self.observer.records]
        self.assertIn('observer_attached', live_events)
        self.assertIn('tx', live_events)
        self.assertIn('session_close', live_events)

        start_position = records[0]['position']
        end_position = records[-1]['position']
        review = self.audit.seal_range(start_position, end_position, note='e2e')
        review_id = review['review_id']
        self.assertEqual(review['record_count'], len(records))

        # Graceful gateway stop closes the owned store; a fresh library handle
        # must still read the sealed handoff without touching the instrument.
        self.gateway.stop()
        reopened = AuditStore(self.audit_dir)
        try:
            page = reopened.read_review_page(review_id, limit=10000)
            self.assertEqual(page['record_count'], len(records))
            self.assertEqual([r['position'] for r in page['records']], positions)
            self.assertTrue(reopened.verify_review(review_id)['valid'])
            self.assertEqual(len(reopened.list_runs()), 1)
        finally:
            reopened.close()


class TestKillRecovery(unittest.TestCase):
    def test_killed_writer_does_not_expose_partial_record(self):
        tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(tempdir.cleanup)
        directory = tempdir.name
        source_root = ROOT

        child_code = r'''
import os, sys, time
sys.path.insert(0, os.environ["AUDIT_SOURCE_ROOT"])
from serial.audit import AuditStore
store = AuditStore(os.environ["AUDIT_DIR"])
store.start_run(run_id="kill-writer")
i = 0
while True:
    store.append_event("rx", session=None, baudrate=9600,
                       data=os.urandom(4096).hex(), length=4096, seq=i)
    i += 1
'''
        env = dict(os.environ)
        env['AUDIT_SOURCE_ROOT'] = source_root
        env['AUDIT_DIR'] = directory
        child = subprocess.Popen(
            [sys.executable, '-I', '-c', child_code],
            env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            observer = AuditStore(directory)
            deadline = time.time() + 15
            while time.time() < deadline:
                if observer.history_stats()['record_count'] >= 20:
                    break
                time.sleep(0.02)
            observer.close()
            child.kill()
            child.wait(timeout=10)
        finally:
            if child.poll() is None:
                child.kill()
                child.wait(timeout=10)

        recovery = AuditStore(directory)
        try:
            integrity = recovery._conn.execute('PRAGMA quick_check').fetchone()[0]
            self.assertEqual(integrity, 'ok')
            records = recovery.list_records(limit=100000)
            self.assertGreaterEqual(len(records), 20)
            positions = [r['position'] for r in records]
            self.assertEqual(positions, sorted(positions))
            self.assertEqual(len(positions), len(set(positions)))
            for record in records:
                if record['event'] == 'rx':
                    self.assertEqual(len(bytes.fromhex(record['data'])), 4096)
        finally:
            recovery.close()


if __name__ == '__main__':
    unittest.main(verbosity=2)
