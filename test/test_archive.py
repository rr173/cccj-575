#! /usr/bin/env python
#
# Tests for the station-aware central archive.
#
# This file is part of pySerial. https://github.com/pyserial/pyserial
# SPDX-License-Identifier:    BSD-3-Clause

import io
import json
import logging
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stdout

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from serial.archive import (  # noqa: E402
    ArchiveConfig,
    ArchiveConfigError,
    ArchiveConflictError,
    ArchiveError,
    ArchiveForwarder,
    ArchiveHTTPClient,
    ArchiveServer,
    ArchiveStore,
    cli_main,
)
from serial.audit import AuditStore as LocalAuditStore  # noqa: E402


def record_bytes(record):
    return bytes.fromhex(record['data']) if record.get('data') else b''


class TestArchiveStore(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.directory = os.path.join(self.tempdir.name, 'archive')
        self.store = ArchiveStore(self.directory)

    def tearDown(self):
        try:
            self.store.close()
        finally:
            self.tempdir.cleanup()

    @staticmethod
    def make_records(station, start, count, tag=None):
        records = []
        for index in range(start, start + count):
            records.append({
                'event': 'rx',
                'session': None,
                'baudrate': 9600,
                'data': ('{}-{:03d}'.format(tag or station, index)).encode().hex(),
                'length': 6,
                'position': index,
            })
        return records

    def test_same_position_from_two_stations_is_two_records(self):
        self.store.ingest('A', self.make_records('A', 1, 3))
        self.store.ingest('B', self.make_records('B', 1, 2))

        page_a = self.store.read_records_page('A')
        page_b = self.store.read_records_page('B')
        self.assertEqual([r['position'] for r in page_a['records']], [1, 2, 3])
        self.assertEqual([r['position'] for r in page_b['records']], [1, 2])
        self.assertTrue(all(r['station'] == 'A' for r in page_a['records']))
        self.assertTrue(all(r['station'] == 'B' for r in page_b['records']))
        self.assertEqual(record_bytes(page_a['records'][0]), b'A-001')
        self.assertEqual(record_bytes(page_b['records'][0]), b'B-001')
        self.assertEqual(self.store.watermark('A'), 3)
        self.assertEqual(self.store.watermark('B'), 2)

    def test_resend_is_stored_once_and_never_overwrites_another_station(self):
        batch = self.make_records('A', 1, 4)
        first = self.store.ingest('A', batch, local_tail=4, batch_id='one')
        self.assertEqual(first['accepted'], 4)
        self.assertEqual(first['duplicates'], 0)

        # The sender lost the acknowledgement: it resends the same batch.
        second = self.store.ingest('A', batch, local_tail=4, batch_id='two')
        self.assertEqual(second['accepted'], 0)
        self.assertEqual(second['duplicates'], 4)
        self.assertEqual(second['record_count'], 4)
        self.assertGreater(second['ack_seq'], first['ack_seq'])

        # None of that touches station B, whose positions overlap.
        self.store.ingest('B', self.make_records('B', 1, 4), local_tail=4)
        self.assertEqual(
            [record_bytes(r) for r in self.store.list_records('A')],
            [b'A-001', b'A-002', b'A-003', b'A-004'])
        self.assertEqual(
            [record_bytes(r) for r in self.store.list_records('B')],
            [b'B-001', b'B-002', b'B-003', b'B-004'])
        self.assertEqual(self.store.verify()['records'], 8)

    def test_same_key_with_different_content_is_a_conflict(self):
        self.store.ingest('A', self.make_records('A', 1, 2))
        conflicting = self.make_records('A', 1, 2, tag='X')
        with self.assertRaises(ArchiveConflictError):
            self.store.ingest('A', conflicting)
        # A conflict changes nothing.
        self.assertEqual(
            [record_bytes(r) for r in self.store.list_records('A')],
            [b'A-001', b'A-002'])

    def test_duplicate_positions_inside_one_batch_are_collapsed(self):
        batch = self.make_records('A', 1, 1)
        result = self.store.ingest('A', batch + list(batch))
        self.assertEqual(result['accepted'], 1)
        self.assertEqual(result['duplicates'], 1)
        self.assertEqual(self.store.history_stats('A')['record_count'], 1)

    def test_pages_are_per_station_and_resume_independently(self):
        self.store.ingest('A', self.make_records('A', 1, 10))
        self.store.ingest('B', self.make_records('B', 1, 10))

        page1 = self.store.read_records_page('A', limit=4)
        self.assertEqual([r['position'] for r in page1['records']], [1, 2, 3, 4])
        self.assertTrue(page1['has_more'])
        # Reading station B does not disturb station A's cursor.
        self.store.read_records_page('B', limit=7)
        page2 = self.store.read_records_page(
            'A', cursor=page1['next_cursor'], limit=4)
        self.assertEqual([r['position'] for r in page2['records']], [5, 6, 7, 8])
        page3 = self.store.read_records_page(
            'A', cursor=page2['next_cursor'], limit=4)
        self.assertEqual([r['position'] for r in page3['records']], [9, 10])
        self.assertFalse(page3['has_more'])

    def test_reopen_preserves_positions_and_acknowledgements(self):
        self.store.ingest('A', self.make_records('A', 1, 5), local_tail=5)
        ack = self.store.latest_ack('A')
        self.store.close()
        self.store = ArchiveStore(self.directory)
        self.assertEqual(self.store.watermark('A'), 5)
        self.assertEqual(self.store.latest_ack('A')['ack_seq'], ack['ack_seq'])
        self.assertEqual(self.store.verify()['integrity'], 'ok')

    def test_rejects_invalid_station_and_positions(self):
        with self.assertRaises(ArchiveError):
            self.store.ingest('', [])
        with self.assertRaises(ArchiveError):
            self.store.ingest('a b', [])
        with self.assertRaises(ArchiveError):
            self.store.ingest('A', [{'event': 'rx', 'position': 0}])


class TestArchiveHTTP(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.store = ArchiveStore(os.path.join(self.tempdir.name, 'archive'))
        self.server = ArchiveServer(self.store, outbound_rate=0).start()
        self.client = ArchiveHTTPClient(self.server.url)

    def tearDown(self):
        self.server.stop()
        self.store.close()
        self.tempdir.cleanup()

    def test_http_ingest_dedup_and_separation(self):
        batch = [
            {'position': 1, 'event': 'rx', 'data': '41', 'length': 1},
            {'position': 2, 'event': 'rx', 'data': '42', 'length': 1},
        ]
        first = self.client.ingest({
            'station': 'A', 'local_tail': 2, 'records': batch})
        self.assertTrue(first['ok'])
        self.assertEqual(first['through'], 2)
        self.assertTrue(first['durable'])
        duplicate = self.client.ingest({
            'station': 'A', 'local_tail': 2, 'records': batch})
        self.assertEqual(duplicate['duplicates'], 2)
        self.assertEqual(duplicate['record_count'], 2)
        other = self.client.ingest({
            'station': 'B',
            'records': [{'position': 1, 'event': 'rx', 'data': '43', 'length': 1}]})
        self.assertTrue(other['ok'])

        page_a = self.client.records('A', limit=10)
        page_b = self.client.records('B', limit=10)
        self.assertEqual([r['position'] for r in page_a['records']], [1, 2])
        self.assertEqual(record_bytes(page_a['records'][0]), b'A')
        self.assertEqual(record_bytes(page_b['records'][0]), b'C')
        self.assertEqual(self.client.health()['verify']['ok'], True)

    def test_http_conflict_returns_409(self):
        self.client.ingest({
            'station': 'A',
            'records': [{'position': 1, 'event': 'rx', 'data': '41', 'length': 1}]})
        with self.assertRaises(ArchiveConflictError):
            self.client.ingest({
                'station': 'A',
                'records': [{'position': 1, 'event': 'rx', 'data': '42', 'length': 1}]})


class TestArchiveConfig(unittest.TestCase):
    def test_single_target_configuration(self):
        config = ArchiveConfig({
            'station': 'A',
            'targets': [{'name': 'old', 'url': 'http://old:8710/'}],
            'mode': 'single',
        })
        self.assertEqual(config.station, 'A')
        self.assertEqual(config.required_targets, ['old'])
        self.assertEqual(config.primary_url(), 'http://old:8710')

    def test_handoff_target_is_added_as_secondary(self):
        config = ArchiveConfig({
            'station': 'A',
            'targets': [{'name': 'old', 'url': 'http://old:8710'}],
            'handoff': {'mode': 'new',
                        'target': {'name': 'target', 'url': 'http://target:8710'}},
        })
        self.assertEqual(config.required_targets, ['target'])
        self.assertEqual(config.secondary_url(), 'http://target:8710')

    def test_dual_mode_requires_both(self):
        config = ArchiveConfig({
            'station': 'A',
            'targets': [
                {'name': 'old', 'url': 'http://old:8710'},
                {'name': 'target', 'url': 'http://target:8710', 'role': 'secondary'},
            ],
            'mode': 'new_and_old',
        })
        self.assertEqual(config.required_targets, ['target', 'old'])

    def test_invalid_configuration_is_rejected(self):
        for payload in (
                {'station': '', 'targets': [{'url': 'http://x'}]},
                {'station': 'A'},
                {'station': 'A', 'targets': [{'name': 'x'}]},
                {'station': 'A', 'targets': [{'name': 'x', 'url': 'http://x'}],
                 'handoff': {'mode': 'bogus'}},
                {'station': 'A', 'targets': [{'name': 'x', 'url': 'http://x'}],
                 'batch_size': 0}):
            with self.assertRaises(ArchiveConfigError):
                ArchiveConfig(payload)


class TestArchiveForwarder(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.archive = ArchiveStore(os.path.join(self.tempdir.name, 'archive'))
        self.server = ArchiveServer(self.archive, outbound_rate=0).start()
        self.local = LocalAuditStore(os.path.join(self.tempdir.name, 'local'))
        self.local.start_run(run_id='run-A')
        self.forwarder = None

    def tearDown(self):
        if self.forwarder is not None:
            self.forwarder.stop()
        self.server.stop()
        self.local.close()
        self.archive.close()
        self.tempdir.cleanup()

    def config(self, **extra):
        payload = {
            'station': 'A',
            'targets': [{'name': 'old', 'url': self.server.url}],
            'mode': 'single',
            'batch_size': 4,
            'poll_interval': 0.01,
        }
        payload.update(extra)
        return ArchiveConfig(payload)

    def test_forwarder_ships_every_local_record_once(self):
        for index in range(9):
            self.local.append_event(
                'rx', session=None, baudrate=9600,
                data=('L{:03d}'.format(index)).encode().hex(), length=4)
        self.forwarder = ArchiveForwarder(
            local_store=self.local, config=self.config()).start()
        self.assertTrue(self.forwarder.flush(10))
        self.assertEqual(self.archive.watermark('A'), 9)
        self.assertEqual(self.archive.history_stats('A')['record_count'], 9)
        self.assertEqual(
            [record_bytes(r) for r in self.archive.list_records('A')],
            [('L{:03d}'.format(i)).encode() for i in range(9)])

    def test_reload_validation_keeps_old_configuration(self):
        self.forwarder = ArchiveForwarder(
            local_store=self.local, config=self.config()).start()
        self.local.append_event('rx', data=b'x', length=1)
        self.assertTrue(self.forwarder.flush(10))
        with self.assertRaises(ArchiveConfigError):
            self.forwarder.reload({'station': 'A', 'targets': []})
        self.assertEqual(self.forwarder.config.required_targets, ['old'])
        self.assertEqual(self.forwarder.config_version, 1)
        # The forwarder still works after the rejected reload.
        self.local.append_event('rx', data=b'y', length=1)
        self.assertTrue(self.forwarder.flush(10))
        self.assertEqual(self.archive.watermark('A'), 2)

    def test_lost_acknowledgement_retransmits_without_duplicate(self):
        for index in range(3):
            self.local.append_event('rx', data=b'z', length=1)
        # A target whose response never reaches the sender the first time.
        real_ingest = self.archive.ingest
        calls = {'count': 0}

        def lossy_ingest(payload, timeout=None):
            result = real_ingest(
                payload['station'], payload['records'],
                local_tail=payload.get('local_tail'),
                batch_id=payload.get('batch_id'))
            calls['count'] += 1
            if calls['count'] == 1:
                raise ConnectionResetError('acknowledgement lost in transit')
            return result

        self.forwarder = ArchiveForwarder(
            local_store=self.local, config=self.config(),
            logger=logging.getLogger('serial.archive.lossy-test'))
        self.forwarder._client = lambda target: type(
            'Client', (), {'ingest': staticmethod(lossy_ingest),
                           'base_url': target['url']})()
        with self.assertLogs('serial.archive.lossy-test', level='WARNING'):
            self.forwarder.start()
            self.assertTrue(self.forwarder.flush(10))
        self.assertEqual(self.archive.history_stats('A')['record_count'], 3)
        self.assertGreaterEqual(calls['count'], 2)
        self.assertEqual(self.archive.verify()['duplicate_keys'], 0)


class TestArchiveCLI(unittest.TestCase):
    def test_cli_lists_one_station(self):
        tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(tempdir.cleanup)
        directory = tempdir.name
        store = ArchiveStore(directory)
        store.ingest('A', [
            {'position': 1, 'event': 'rx', 'data': '41', 'length': 1}])
        store.ingest('B', [
            {'position': 1, 'event': 'tx', 'data': '42', 'length': 1}])
        store.close()

        output = io.StringIO()
        with redirect_stdout(output):
            rc = cli_main(['list', '--dir', directory, '--station', 'A',
                           '--json'])
        self.assertEqual(rc, 0)
        page = json.loads(output.getvalue())
        self.assertEqual(len(page['records']), 1)
        self.assertEqual(page['records'][0]['station'], 'A')
        self.assertEqual(page['records'][0]['event'], 'rx')


if __name__ == '__main__':
    unittest.main(verbosity=2)
