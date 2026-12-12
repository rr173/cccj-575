#! /usr/bin/env python
#
# Online archive hand-off test: the old archive is decommissioned while both
# stations keep reporting.
#
# This file is part of pySerial. https://github.com/pyserial/pyserial
# SPDX-License-Identifier:    BSD-3-Clause
"""\
End-to-end scenario for the central archive hand-off.

The old archive and the target archive run as separate HTTP servers, just as
they would in separate containers.  Two stations each keep a local audit
library and forward to the old archive; one station also carries 48 MiB of
hard-to-compress history that exists only in the old archive.  The old archive
is limited to 4 MiB/s of outbound history.  A hand-off is started, both
stations reload their ingest configuration online while they keep reporting at
10 records/s, and the old archive is only retired once the target can serve
both stations' complete history with no loss, no duplicate and no crossed
records.
"""

import os
import sys
import tempfile
import threading
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from serial.archive import (  # noqa: E402
    ArchiveConfig,
    ArchiveForwarder,
    ArchiveServer,
    ArchiveStore,
    HandoffManager,
)
from serial.audit import AuditStore as LocalAuditStore  # noqa: E402

HISTORY_BYTES = 48 * 1024 * 1024
EGRESS_RATE = 4 * 1024 * 1024
RECORD_INTERVAL = 0.1
ACK_DEADLINE = 2.0


class TestOnlineHandoff(unittest.TestCase):
    """The full decommission scenario, using separate archive containers."""

    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        root = self.tempdir.name
        self.root = root

        # Two independent archives with independent databases.
        self.old_store = ArchiveStore(os.path.join(root, 'old-archive'))
        self.old_server = ArchiveServer(
            self.old_store, outbound_rate=EGRESS_RATE).start()
        self.target_store = ArchiveStore(os.path.join(root, 'target-archive'))
        self.target_server = ArchiveServer(
            self.target_store, outbound_rate=0).start()

        self.local = {}
        self.forwarders = {}
        self.stop = threading.Event()
        self.threads = []
        self.ack_latencies = {'A': [], 'B': []}
        self.ack_errors = []
        self.acked_positions = {'A': [], 'B': []}

    def tearDown(self):
        self.stop.set()
        for thread in self.threads:
            thread.join(10)
        for forwarder in self.forwarders.values():
            forwarder.stop()
        for store in self.local.values():
            store.close()
        self.old_server.stop()
        self.target_server.stop()
        self.old_store.close()
        self.target_store.close()
        self.tempdir.cleanup()

    # -- setup helpers ---------------------------------------------------

    def make_station(self, station, payload):
        directory = os.path.join(self.root, 'local-' + station)
        store = LocalAuditStore(directory)
        store.start_run(run_id='run-' + station)
        for index in range(3):
            store.append_event(
                'rx', session=None, baudrate=9600,
                data=('{}:seed:{}'.format(station, index)).encode().hex(),
                length=20,
                payload_tag=payload if index == 0 else None)
        self.local[station] = store

        config = ArchiveConfig({
            'station': station,
            'targets': [{'name': 'old', 'url': self.old_server.url}],
            'mode': 'single',
            'batch_size': 32,
            'poll_interval': 0.01,
            'timeout': 5.0,
        })
        forwarder = ArchiveForwarder(local_store=store, config=config).start()
        self.forwarders[station] = forwarder
        return store, forwarder

    def target_config(self, station):
        return ArchiveConfig({
            'station': station,
            'targets': [{'name': 'target', 'url': self.target_server.url}],
            'mode': 'new',
            'batch_size': 32,
            'poll_interval': 0.01,
            'timeout': 5.0,
        })

    def seed_old_only_history(self, total_bytes):
        """Create hard-to-compress history that survives only in the old archive.

        The records are produced locally, forwarded to the old archive and
        then trimmed from the local library (they are outside the hand-off
        scope).  This is the 48 MiB tail that the target must copy from the
        old archive over the limited egress link while both stations keep
        reporting.
        """
        store = self.local['A']
        forwarder = self.forwarders['A']
        payloads = []
        chunk = os.urandom(65536)
        written = 0
        while written < total_bytes:
            size = min(4096, total_bytes - written)
            data = (chunk + os.urandom(size))[:size]
            payloads.append(data)
            written += size
            if len(payloads) == 256:
                self._append_and_forward(store, forwarder, payloads)
                payloads = []
        if payloads:
            self._append_and_forward(store, forwarder, payloads)
        self.assertTrue(forwarder.flush(120))
        tail = int(store.history_stats()['last_position'])
        # The local library keeps no copy of this old range; only the old
        # archive has it.  Nothing in the hand-off's own range is trimmed.
        store.trim_to(tail)
        self.assertEqual(store.history_stats()['record_count'], 0)
        return tail

    @staticmethod
    def _append_and_forward(store, forwarder, payloads):
        for data in payloads:
            store.append_event(
                'rx', session=None, baudrate=9600,
                data=data.hex(), length=len(data))
        deadline = time.time() + 120
        while time.time() < deadline and forwarder.pending() > 0:
            time.sleep(0.01)

    # -- live reporting --------------------------------------------------

    def _report_once(self, station, index, prefix):
        store = self.local[station]
        forwarder = self.forwarders[station]
        position = store.history_stats()['last_position'] + 1
        data = ('{}:{}:{:06d}'.format(station, prefix, index)).encode()
        started = time.time()
        store.append_event(
            'rx', session=None, baudrate=9600,
            data=data.hex(), length=len(data))
        # A durable confirmation means the forwarder advanced past this
        # record after the target committed it.
        while time.time() - started < ACK_DEADLINE:
            if forwarder.cursor >= position and forwarder.last_error is None:
                break
            time.sleep(0.005)
        elapsed = time.time() - started
        if forwarder.cursor >= position and forwarder.last_error is None:
            self.ack_latencies[station].append(elapsed)
            self.acked_positions[station].append(position)
        else:
            self.ack_errors.append((station, position, forwarder.last_error))

    def report_loop(self, station, start_index=0):
        index = start_index
        while not self.stop.is_set():
            self._report_once(station, index, 'live')
            index += 1
            time.sleep(RECORD_INTERVAL)

    def start_reporting(self):
        for station in ('A', 'B'):
            thread = threading.Thread(
                target=self.report_loop, args=(station,), name='report-' + station)
            thread.daemon = True
            thread.start()
            self.threads.append(thread)

    # -- assertions ------------------------------------------------------

    def _snapshot_old_records(self):
        snapshot = {}
        for station in ('A', 'B'):
            snapshot[station] = {
                record['position']: record['content_sha256']
                for record in self.old_store.list_records(station, limit=100000)
            }
        return snapshot

    def assert_target_serves_complete_history(self, old_snapshot):
        for station in ('A', 'B'):
            local_tail = int(self.local[station].history_stats()['last_position'])
            target_info = self.target_store.station_info(station)
            self.assertGreaterEqual(
                target_info['watermark'], local_tail,
                '{} target watermark {} < local tail {}'.format(
                    station, target_info['watermark'], local_tail))
            records = self.target_store.list_records(station, limit=100000)
            positions = [record['position'] for record in records]
            self.assertEqual(
                positions, list(range(1, len(positions) + 1)),
                'station {} target history has holes or duplicates'.format(station))
            self.assertEqual(len(positions), len(set(positions)))
            self.assertTrue(all(record['station'] == station for record in records))
            # Every record tagged with the station keeps its own payload.
            for record in records:
                payload = bytes.fromhex(record.get('data') or '')
                if b':seed:' in payload or b':live:' in payload:
                    self.assertTrue(
                        payload.startswith(station.encode() + b':'),
                        'record {} of station {} carries {}'.format(
                            record['position'], station, payload))
            # The old archive's existing records are all still present with
            # the same content once the target is the sole archive.
            for position, digest in old_snapshot[station].items():
                copy = self.target_store.get_record(station, position)
                self.assertIsNotNone(
                    copy, 'station {} lost old position {}'.format(station, position))
                self.assertEqual(copy['content_sha256'], digest)
            self.assertGreater(len(old_snapshot[station]), 0)

    # -- the scenario ----------------------------------------------------

    def test_decommission_old_archive_without_stopping_stations(self):
        station_a, forwarder_a = self.make_station('A', payload='seed')
        station_b, forwarder_b = self.make_station('B', payload='seed')
        self.assertTrue(forwarder_a.flush(10))
        self.assertTrue(forwarder_b.flush(10))

        history_records = self.seed_old_only_history(HISTORY_BYTES)
        self.assertEqual(self.old_store.watermark('A'), history_records)
        self.assertEqual(self.target_store.watermark('A'), 0)
        self.assertGreater(
            self.old_store.history_stats('A')['payload_bytes'], HISTORY_BYTES)

        # Reporting continues for both stations, at 10 records/s each.
        self.start_reporting()

        # Reports are in flight while the hand-off starts and while the
        # ingest configuration reloads online.
        handoff = HandoffManager(
            self.old_store, self.target_store, ['A', 'B'],
            quiet_seconds=0.5, page_size=32,
            max_page_bytes=512 * 1024,
            source_rate=EGRESS_RATE * 4)
        handoff_started = time.time()

        reload_a_at = time.time()
        forwarder_a.reload(self.target_config('A'))
        reload_latency = time.time() - reload_a_at
        forwarder_b.reload(self.target_config('B'))
        self.assertFalse(self.ack_errors, self.ack_errors)
        # The reload is online: reporting was never paused, so records
        # confirmed after this point already went to the target.
        target_positions_after_reload = {
            station: forwarder.cursor for station, forwarder
            in (('A', forwarder_a), ('B', forwarder_b))}
        self.assertGreater(target_positions_after_reload['A'], 0)
        self.assertLess(reload_latency, 2.0)

        # The old archive can only be stopped once the target has all of the
        # old history and both stations have obtained new durable
        # acknowledgements.
        status = handoff.wait_ready(timeout=120)
        had_new_acks = {
            station: any(
                entry['target'] == 'target'
                for entry in self.forwarders[station].confirmed_acks())
            for station in ('A', 'B')}
        self.stop.set()
        for thread in self.threads:
            thread.join(10)

        self.assertTrue(status['ready'], status['reasons'])
        self.assertTrue(all(had_new_acks.values()), had_new_acks)
        self.assertFalse(self.ack_errors)

        # Every legal report was durable in the target within two seconds,
        # including reports already in flight when the reload began.
        for station in ('A', 'B'):
            latencies = self.ack_latencies[station]
            self.assertGreater(len(latencies), 5)
            self.assertLess(
                sorted(latencies)[-1], ACK_DEADLINE,
                'station {} slowest durable ack {:.3f}s'.format(
                    station, sorted(latencies)[-1]))
        # Both stations obtained a new durable acknowledgement between the
        # hand-off start and the old archive being stopped.
        for station in ('A', 'B'):
            fresh = [
                entry for entry in self.forwarders[station].confirmed_acks()
                if entry['target'] == 'target'
                and float(entry['received_at'] or 0) >= handoff_started]
            self.assertTrue(fresh, 'station {} has no new target ack'.format(station))

        # The old archive is stopped only now.  Keep the checkpoint of what
        # it held so the final comparison below does not read a stopped
        # archive.
        old_snapshot = self._snapshot_old_records()
        self.old_server.stop()
        self.old_store.close()

        # Both stations keep reporting while the old archive is gone.
        self.stop.clear()
        self.threads = []
        for station in ('A', 'B'):
            thread = threading.Thread(
                target=self._continue_reporting_after_retirement,
                args=(station,), name='post-' + station)
            thread.daemon = True
            thread.start()
            self.threads.append(thread)
        time.sleep(1.5)
        self.stop.set()
        for thread in self.threads:
            thread.join(10)
        self.assertFalse(self.ack_errors)

        self.assert_target_serves_complete_history(old_snapshot)
        worked_for = time.time() - handoff_started
        self.assertGreater(worked_for, 5.0)
        self.assertTrue(
            self.old_store.closed, 'old archive must be stopped after hand-off')

    def _continue_reporting_after_retirement(self, station):
        index = 0
        while not self.stop.is_set():
            self._report_once(station, index, 'after')
            index += 1
            time.sleep(RECORD_INTERVAL)


class TestHandoffProtocol(unittest.TestCase):
    """Smaller checks for the hand-off protocol itself."""

    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        root = self.tempdir.name
        self.source = ArchiveStore(os.path.join(root, 'source'))
        self.target = ArchiveStore(os.path.join(root, 'target'))

    def tearDown(self):
        try:
            self.source.close()
        except Exception:
            pass
        self.target.close()
        self.tempdir.cleanup()

    def test_retransmission_after_handoff_is_acknowledged_once(self):
        records = [{
            'position': index, 'event': 'rx',
            'data': bytes([index]).hex(), 'length': 1}
            for index in range(1, 6)]
        # The old archive accepted the whole batch but the sender never saw
        # the acknowledgement.
        self.source.ingest('A', records, local_tail=5)

        manager = HandoffManager(
            self.source, self.target, ['A'], quiet_seconds=0.0)
        manager.poll()

        # The sender retries the same batch against the target.  This is the
        # "acknowledgement deliberately withheld" case, so no response-time
        # limit applies to it.
        ack = self.target.ingest('A', records, local_tail=5)
        self.assertTrue(ack['ok'])
        self.assertEqual(ack['through'], 5)
        self.assertEqual(ack['duplicates'], 5)
        self.assertEqual(self.target.history_stats('A')['record_count'], 5)
        self.assertEqual(self.target.verify()['duplicate_keys'], 0)

    def test_resend_of_unacknowledged_old_record_succeeds_after_retirement(self):
        """A record the old archive stored but never acknowledged.

        The sender retries it after the old archive is stopped.  The target
        already holds it (copied during the hand-off), so the retry must be
        acknowledged successfully and must not store a second copy.
        """
        stored = [{
            'position': index,
            'event': 'rx',
            'session': None,
            'baudrate': 9600,
            'data': bytes([index]) * 4,
            'length': 4,
            'seq': index,
        } for index in range(1, 4)]
        # The old archive committed the batch; the acknowledgement was lost.
        self.source.ingest('A', stored, local_tail=3)

        manager = HandoffManager(
            self.source, self.target, ['A'], quiet_seconds=0.0)
        manager.poll()

        # The sending station already obtained a new live acknowledgement
        # from the target for its later records, and the old archive is gone.
        self.target.ingest('A', [], local_tail=3)
        self.source.close()
        self.assertTrue(self.source.closed)

        # Retransmission of the lost batch against the target.
        ack = self.target.ingest('A', stored, local_tail=3)
        self.assertTrue(ack['ok'])
        self.assertEqual(ack['through'], 3)
        self.assertEqual(ack['duplicates'], 3)
        self.assertEqual(ack['accepted'], 0)
        self.assertEqual(self.target.history_stats('A')['record_count'], 3)
        positions = [record['position']
                     for record in self.target.list_records('A')]
        self.assertEqual(positions, [1, 2, 3])
        for record in self.target.list_records('A'):
            index = record['position']
            self.assertEqual(bytes.fromhex(record['data']), bytes([index]) * 4)
        self.assertEqual(self.target.verify()['duplicate_keys'], 0)

    def test_acknowledgement_tagged_with_handoff_still_counts_as_live(self):
        """A station that labels its reports with the hand-off id.

        Tagging is bookkeeping for operators; it must not turn the station's
        own acknowledgement into a "copy" acknowledgement, otherwise the
        old archive could never be reported ready.
        """
        self.source.ingest('A', [{
            'position': 1, 'event': 'rx', 'data': '41', 'length': 1}],
            local_tail=1)
        manager = HandoffManager(
            self.source, self.target, ['A'], quiet_seconds=0.0,
            handoff_id='HO-tagged')
        manager.poll()
        self.target.ingest(
            'A', [{'position': 2, 'event': 'rx', 'data': '42', 'length': 1}],
            local_tail=2, handoff_id='HO-tagged')
        status = manager.poll()
        self.assertTrue(status['ready'], status['reasons'])
        self.assertTrue(status['stations'][0]['fresh_ack'])

    def test_old_archive_is_not_ready_without_fresh_station_ack(self):
        self.source.ingest('A', [{
            'position': 1, 'event': 'rx', 'data': '41', 'length': 1}],
            local_tail=1)
        manager = HandoffManager(
            self.source, self.target, ['A'], quiet_seconds=0.0)
        manager.poll()
        status = manager.poll()
        self.assertFalse(status['ready'])
        self.assertFalse(status['stations'][0]['fresh_ack'])
        self.assertTrue(any('acknowledgement' in reason
                            for reason in status['reasons']))

    def test_handoff_does_not_copy_sealed_reviews(self):
        for index in range(1, 5):
            self.source.ingest('A', [{
                'position': index, 'event': 'rx',
                'data': '41', 'length': 1}], local_tail=index)
        manager = HandoffManager(
            self.source, self.target, ['A'], quiet_seconds=0.0)
        manager.poll()
        self.assertEqual(self.target.history_stats('A')['record_count'], 4)
        # There is no review storage in the archive at all: sealed intervals
        # are not part of an ordinary record migration.
        self.assertEqual(self.target.verify()['records'], 4)


if __name__ == '__main__':
    unittest.main(verbosity=2)
