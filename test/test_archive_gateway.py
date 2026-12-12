#! /usr/bin/env python
#
# Gateway integration test for online archive ingest reload.
#
# This file is part of pySerial. https://github.com/pyserial/pyserial
# SPDX-License-Identifier:    BSD-3-Clause
"""\
The gateway keeps its hardware control path and its local audit library
exactly as before.  With ``archive_config`` it additionally forwards already
durable local records to a central archive, and its admin port can reload the
ingest configuration while the serial path and observers keep running.
"""

import json
import os
import socket
import sys
import tempfile
import time
import unittest

try:
    import pty
    import termios
except ImportError:  # pragma: no cover - non-POSIX
    pty = None
    termios = None

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import serial  # noqa: E402
from serial.archive import (  # noqa: E402
    ArchiveServer,
    ArchiveStore,
)
from serial.audit import AuditStore  # noqa: E402
from serial.rfc2217_observer import ObserverGateway  # noqa: E402

NEGOTIATE = b'\xff\xfb\x00\xff\xfb\x2c'


def admin_request(port, request, timeout=5.0):
    sock = socket.create_connection(('127.0.0.1', port), timeout=timeout)
    try:
        sock.sendall(json.dumps(request).encode('utf-8') + b'\n')
        data = b''
        while b'\n' not in data:
            chunk = sock.recv(65536)
            if not chunk:
                break
            data += chunk
    finally:
        sock.close()
    return json.loads(data.split(b'\n', 1)[0].decode('utf-8'))


@unittest.skipIf(pty is None or termios is None, 'Linux PTY/termios required')
class TestGatewayArchiveReload(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        root = self.tempdir.name
        self.old_store = ArchiveStore(os.path.join(root, 'old'))
        self.old_server = ArchiveServer(self.old_store, outbound_rate=0).start()
        self.target_store = ArchiveStore(os.path.join(root, 'target'))
        self.target_server = ArchiveServer(self.target_store, outbound_rate=0).start()

        self.master, self.slave = pty.openpty()
        os.set_blocking(self.master, False)
        self.serial = serial.serial_for_url(
            os.ttyname(self.slave), baudrate=9600, timeout=0.05)
        self.audit_dir = os.path.join(root, 'audit')
        config = {
            'station': 'A',
            'targets': [{'name': 'old', 'url': self.old_server.url}],
            'mode': 'single',
            'batch_size': 16,
            'poll_interval': 0.01,
        }
        self.gateway = ObserverGateway(
            self.serial, control_port=0, observer_port=0,
            audit_dir=self.audit_dir, archive_config=config,
            archive_admin_port=0)
        self.gateway.start()
        self.admin_port = self.gateway._archive_admin_port

    def tearDown(self):
        try:
            self.gateway.stop()
        except Exception:
            pass
        self.old_server.stop()
        self.target_server.stop()
        self.old_store.close()
        self.target_store.close()
        for fd in (self.master, self.slave):
            try:
                os.close(fd)
            except OSError:
                pass
        self.tempdir.cleanup()

    def wait_archive(self, store, station, count, timeout=5.0):
        deadline = time.time() + timeout
        while time.time() < deadline:
            if store.history_stats(station)['record_count'] >= count:
                return True
            time.sleep(0.01)
        return False

    def test_reload_keeps_hardware_and_local_audit_unchanged(self):
        instrument = b'RELOAD-INSTRUMENT'
        os.write(self.master, instrument)
        deadline = time.time() + 5
        local_rx = None
        while time.time() < deadline and local_rx is None:
            for record in self.gateway.audit.list_records(limit=1000):
                if (record['event'] == 'rx'
                        and bytes.fromhex(record['data']) == instrument):
                    local_rx = record
                    break
            time.sleep(0.01)
        self.assertIsNotNone(local_rx)

        # A controller is connected across the reload.
        controller = socket.create_connection(
            ('127.0.0.1', self.gateway.control_port), timeout=5)
        controller.settimeout(0.2)
        try:
            controller.sendall(NEGOTIATE)
            deadline = time.time() + 5
            seen = b''
            while time.time() < deadline and b'\xff\xfd\x2c' not in seen:
                try:
                    seen += controller.recv(4096)
                except socket.timeout:
                    continue
            self.assertIn(b'\xff\xfd\x2c', seen)
            session_before = self.gateway.current_session_id()
            self.assertEqual(session_before, 1)

            # The pre-hand-off record is durable in the old archive.
            self.assertTrue(self.wait_archive(self.old_store, 'A', 1))

            response = admin_request(self.admin_port, {
                'action': 'reload',
                'config': {
                    'station': 'A',
                    'targets': [{'name': 'target',
                                 'url': self.target_server.url}],
                    'mode': 'single',
                    'batch_size': 16,
                    'poll_interval': 0.01,
                },
            })
            self.assertTrue(response['ok'], response)
            self.assertTrue(response['reloaded'])
            self.assertEqual(response['required_targets'], ['target'])

            # The in-flight controller and the serial path still work.
            controller.sendall(b'DOWNSTREAM')
            deadline = time.time() + 5
            tx = None
            while time.time() < deadline and tx is None:
                for record in self.gateway.audit.list_records(limit=1000):
                    if (record['event'] == 'tx'
                            and bytes.fromhex(record['data']) == b'DOWNSTREAM'):
                        tx = record
                        break
                time.sleep(0.01)
            self.assertIsNotNone(tx)
            self.assertEqual(self.gateway.current_session_id(), session_before)

            # The new record reaches the target, and the local library still
            # has its own stable positions: nothing was trimmed or rewritten.
            position = tx['position']
            deadline = time.time() + 5
            copy = None
            while time.time() < deadline and copy is None:
                copy = self.target_store.get_record('A', position)
                time.sleep(0.01)
            self.assertIsNotNone(copy)
            self.assertEqual(bytes.fromhex(copy['data']), b'DOWNSTREAM')
            self.assertEqual(
                [r['position'] for r in self.gateway.audit.list_records(limit=1000)],
                list(range(1, self.gateway.audit.history_stats()['last_position'] + 1)))
            reopened = AuditStore(self.audit_dir)
            try:
                self.assertEqual(reopened.history_stats()['last_position'],
                                 self.gateway.audit.history_stats()['last_position'])
            finally:
                reopened.close()
        finally:
            controller.close()

    def test_invalid_reload_is_rejected_and_forwarding_continues(self):
        response = admin_request(self.admin_port, {
            'action': 'reload',
            'config': {'station': 'A', 'targets': []},
        })
        self.assertFalse(response['ok'])
        self.assertFalse(response['reloaded'])
        self.assertIn('target', response['error'])

        self.assertEqual(self.gateway.forwarder.config_version, 1)
        self.assertEqual(self.gateway.forwarder.config.required_targets, ['old'])
        self.assertEqual(
            self.gateway.forwarder.config.primary_url(), self.old_server.url)

        os.write(self.master, b'AFTER-BAD-RELOAD')
        deadline = time.time() + 5
        found = False
        while time.time() < deadline and not found:
            found = any(
                bytes.fromhex(r.get('data') or b'') == b'AFTER-BAD-RELOAD'
                for r in self.old_store.list_records('A', limit=1000))
            time.sleep(0.01)
        self.assertTrue(found)

    def test_status_and_mark_handoff(self):
        response = admin_request(self.admin_port, {'action': 'status'})
        self.assertTrue(response['ok'])
        self.assertEqual(response['forwarder']['station'], 'A')
        marked = admin_request(
            self.admin_port,
            {'action': 'mark-handoff', 'handoff_id': 'HO-test'})
        self.assertTrue(marked['ok'])
        self.assertEqual(marked['handoff_id'], 'HO-test')


if __name__ == '__main__':
    unittest.main(verbosity=2)
