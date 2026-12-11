#! /usr/bin/env python
#
# This file is part of pySerial - Cross platform serial port support for Python
# SPDX-License-Identifier:    BSD-3-Clause
"""\
Tests for the RFC 2217 gateway with an observer seat.

These tests use a pseudo terminal as the instrument.  The PTY master is held
by the test, which makes it possible to withhold downstream data, play the
instrument and check exactly which bytes were delivered at which baud rate.

The Linux PTY does not pace data according to the termios baud rate, so the
"old rate before the new rate" ordering is checked through the record order
*and* by withholding the downstream data: the baud rate record must not show
up before the earlier bytes were accepted by the instrument.
"""

import json
import os
import socket
import sys
import time
import unittest

try:
    import pty
except ImportError:  # pragma: no cover - Windows
    pty = None

try:
    import termios
except ImportError:  # pragma: no cover - Windows
    termios = None

# make sure the source tree is tested, not an installed copy
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import serial  # noqa: E402

from serial.rfc2217_observer import (  # noqa: E402
    ObserverGateway, TelnetFilter, ProtocolError,
)

IAC = b'\xff'
SB = b'\xfa'
SE = b'\xf0'
COM_PORT = b'\x2c'


def baud_set(value):
    import struct
    return IAC + SB + COM_PORT + b'\x01' + struct.pack('!I', value) + IAC + SE


BAUD_QUERY = IAC + SB + COM_PORT + b'\x01' + IAC + SE

NEGOTIATE = (
    b'\xff\xfb\x00'      # WILL BINARY
    b'\xff\xfb\x2c'      # WILL COM-PORT-OPTION
)


class Observer(object):
    """Read the observer's JSON record stream."""

    def __init__(self, port):
        self.sock = socket.create_connection(('127.0.0.1', port), timeout=5)
        self.sock.settimeout(0.2)
        self.buffer = b''
        self.records = []

    def close(self):
        self.sock.close()

    def read_records(self, count=None, timeout=2.0):
        deadline = time.time() + timeout
        while time.time() < deadline:
            if count is not None and len(self.records) >= count:
                break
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

    def records_of(self, event):
        return [r for r in self.records if r['event'] == event]


class Controller(object):
    """Minimal RFC 2217 control connection for exact byte-level control."""

    def __init__(self, port, negotiate=True):
        self.sock = socket.create_connection(('127.0.0.1', port), timeout=5)
        self.sock.settimeout(0.2)
        self.buffer = b''
        # Byte positions reported by the gateway count every byte of the
        # control input stream, including the negotiation handshake.
        self.start_offset = 0
        if negotiate:
            self.send(NEGOTIATE)
            self.wait_for(b'\xff\xfd\x2c')
            self.start_offset = len(NEGOTIATE)

    def send(self, data):
        self.sock.sendall(data)

    def recv_some(self, timeout=0.2):
        self.sock.settimeout(timeout)
        try:
            return self.sock.recv(65536)
        except socket.timeout:
            return b''

    def wait_for(self, marker, timeout=3.0):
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
        self.sock.close()


@unittest.skipIf(pty is None, "pty module not supported on platform")
@unittest.skipIf(termios is None, "termios module not supported on platform")
class TestTelnetFilter(unittest.TestCase):
    """Byte level parser tests; no serial port needed."""

    def parse(self, *chunks):
        parser = TelnetFilter()
        events = []
        for chunk in chunks:
            try:
                events.extend(parser.feed(chunk))
            except ProtocolError as error:
                events.extend(error.events)
                return events, error
        return         events, parser.incomplete()

    def test_split_at_any_point_keeps_order(self):
        stream = b'A' + baud_set(19200) + b'B'
        for split in range(len(stream) + 1):
            events, error = self.parse(stream[:split], stream[split:])
            self.assertIsNone(error)
            # the tuple carries the negotiation bytes for offset bookkeeping
            self.assertEqual(
                [(e[0],) + e[1:2] if e[0] == 'data' else e[:2]
                 for e in events],
                [('data', b'A'), ('baud_set', 19200), ('data', b'B')])

    def test_escaped_iac_is_literal(self):
        events, error = self.parse(b'X\xff\xffY')
        self.assertIsNone(error)
        self.assertEqual(events, [('data', b'X\xffY')])

    def test_bad_baud_length_is_fatal_with_position(self):
        bad = IAC + SB + COM_PORT + b'\x01\x00\x01' + IAC + SE
        events, error = self.parse(b'AB' + bad + b'CD')
        self.assertIsNotNone(error)
        self.assertEqual(error.reason, 'invalid_baudrate_subnegotiation')
        self.assertEqual(error.offset, 2)
        self.assertEqual(error.input_bytes, bad)
        self.assertEqual(events, [('data', b'AB')])
        # nothing after the bad subnegotiation may pass
        self.assertNotIn(('data', b'CD'), events)

    def test_illegal_escape(self):
        events, error = self.parse(b'X\xff\x00Y')
        self.assertIsNotNone(error)
        self.assertEqual(error.reason, 'invalid_escape')
        self.assertEqual(error.offset, 1)
        self.assertEqual(error.input_bytes, b'\xff\x00')
        self.assertEqual(events, [('data', b'X')])

    def test_incomplete_subnegotiation_at_eof(self):
        bad = IAC + SB + COM_PORT + b'\x01\x00\x00'
        events, error = self.parse(b'X' + bad)
        self.assertIsNotNone(error)
        self.assertEqual(error.reason, 'incomplete_subnegotiation')
        self.assertEqual(error.offset, 1)
        self.assertEqual(events, [('data', b'X')])


@unittest.skipIf(pty is None, "pty module not supported on platform")
@unittest.skipIf(termios is None, "termios module not supported on platform")
class TestGateway(unittest.TestCase):
    """End to end tests over a pseudo terminal."""

    def setUp(self):
        self.master, self.slave = pty.openpty()
        self.port_name = os.ttyname(self.slave)
        os.set_blocking(self.master, False)
        self.serial = serial.serial_for_url(
            self.port_name, baudrate=9600, timeout=0.05)
        self.gateway = ObserverGateway(
            self.serial, control_port=0, observer_port=0)
        self.gateway.start()
        self.observer = Observer(self.gateway.observer_port)
        self.observer.read_records(count=1)     # observer_attached

    def tearDown(self):
        try:
            self.observer.close()
        except Exception:
            pass
        self.gateway.stop()
        try:
            os.close(self.master)
        except OSError:
            pass
        try:
            os.close(self.slave)
        except OSError:
            pass

    # - helpers ----------------------------------------------------------

    def serial_baud(self):
        return termios.tcgetattr(self.serial.fd)[4]

    def read_master(self, size=65536):
        try:
            return os.read(self.master, size)
        except (BlockingIOError, OSError):
            return b''

    def all_tx(self):
        data = b''.join(bytes.fromhex(r['data'])
                        for r in self.observer.records_of('tx'))
        return data

    def all_rx(self, session=None):
        return b''.join(bytes.fromhex(r['data'])
                        for r in self.observer.records_of('rx')
                        if session is None or r['session'] == session)

    def wait_for_text(self, event, text, timeout=3.0):
        deadline = time.time() + timeout
        while time.time() < deadline:
            if text in b''.join(bytes.fromhex(r['data'])
                                for r in self.observer.records_of(event)):
                return True
            self.observer.read_records(timeout=0.1)
        return False

    def wait_record(self, event, timeout=3.0, **fields):
        deadline = time.time() + timeout
        while time.time() < deadline:
            for record in self.observer.records_of(event):
                if all(record.get(k) == v for k, v in fields.items()):
                    return record
            self.observer.read_records(timeout=0.1)
        return None

    # - tests ------------------------------------------------------------

    def test_deployment_baud_and_query(self):
        controller = Controller(self.gateway.control_port)
        self.assertIsNotNone(self.wait_record('session_open', session=1))
        controller.send(BAUD_QUERY)
        self.assertTrue(controller.wait_for(b'\xff\xfa\x2ce'))
        record = self.wait_record('baudrate', query=True)
        self.assertEqual(record['baudrate'], 9600)
        self.assertEqual(record['session'], 1)
        answer = controller.buffer[controller.buffer.index(b'\xff\xfa\x2ce'):]
        self.assertEqual(answer[4:8], (9600).to_bytes(4, 'big'))
        controller.close()

    def test_split_baud_change_keeps_byte_order(self):
        controller = Controller(self.gateway.control_port)
        self.assertIsNotNone(self.wait_record('session_open', session=1))
        # one network write: pre-change byte, baud change, post-change byte
        stream = b'A' + baud_set(19200) + b'B'
        controller.send(stream[:5])
        time.sleep(0.1)
        controller.send(stream[5:])
        self.assertTrue(controller.wait_for(b'\xff\xfa\x2ce'))
        self.observer.read_records(timeout=0.3)
        tx = self.observer.records_of('tx')
        by_data = [(bytes.fromhex(r['data']), r['baudrate']) for r in tx]
        self.assertIn((b'A', 9600), by_data)
        self.assertIn((b'B', 19200), by_data)
        self.assertLess(by_data.index((b'A', 9600)), by_data.index((b'B', 19200)))
        self.assertEqual(self.read_master(), b'AB')
        self.assertEqual(self.serial_baud(), getattr(termios, 'B19200'))
        controller.close()

    def test_baud_change_waits_for_downlink(self):
        """The rate change record may not precede the earlier delivery."""
        controller = Controller(self.gateway.control_port)
        self.assertIsNotNone(self.wait_record('session_open', session=1))
        # Fill more than the PTY accepts; the rest stays queued in the pump.
        big = b'Q' * 30000
        controller.send(big)
        controller.send(baud_set(19200))
        # give the pump time to try to write
        time.sleep(0.3)
        self.observer.read_records(timeout=0.3)
        self.assertEqual(self.observer.records_of('baudrate'), [])
        self.assertLess(len(self.all_tx()), len(big))
        # The instrument starts accepting; only then may the rate change.
        received = b''
        deadline = time.time() + 5
        while len(received) < len(big) and time.time() < deadline:
            received += self.read_master()
        self.assertEqual(received, big)
        record = self.wait_record('baudrate', requested=19200)
        self.assertIsNotNone(record)
        self.assertTrue(record['applied'])
        # every delivered byte is attributed to the old rate
        for r in self.observer.records_of('tx'):
            self.assertEqual(r['baudrate'], 9600)
        self.assertTrue(controller.wait_for(b'\xff\xfa\x2ce'))
        controller.close()

    def test_escaped_iac_delivered_verbatim(self):
        controller = Controller(self.gateway.control_port)
        self.assertIsNotNone(self.wait_record('session_open', session=1))
        controller.send(b'\xff\xff')
        received = b''
        deadline = time.time() + 3
        while time.time() < deadline and received != b'\xff':
            received += self.read_master()
        self.assertEqual(received, b'\xff')
        record = self.wait_record('tx')
        self.assertIsNotNone(record)
        self.assertEqual(bytes.fromhex(record['data']), b'\xff')
        self.assertEqual(self.all_tx(), b'\xff')
        controller.close()

    def test_observer_does_not_follow_controller(self):
        controller = Controller(self.gateway.control_port)
        self.assertIsNotNone(self.wait_record('session_open', session=1))
        controller.send(b'hi')
        self.read_master()
        controller.close()
        self.assertIsNotNone(self.wait_record('session_close', session=1,
                                              reason='control_disconnected'))
        self.observer.read_records(timeout=0.2)
        # instrument speaks in the gap
        os.write(self.master, b'idle')
        self.assertTrue(self.wait_for_text('rx', b'idle'))
        for record in self.observer.records_of('rx'):
            self.assertIsNone(record['session'])
        # a new controller gets a new number and the old observer keeps going
        controller2 = Controller(self.gateway.control_port)
        self.assertIsNotNone(self.wait_record('session_open', session=2))
        controller2.send(BAUD_QUERY)
        self.assertTrue(controller2.wait_for(b'\xff\xfa\x2ce'))
        self.assertIsNotNone(self.wait_record('baudrate', session=2, query=True))
        controller2.send(b'Z')
        self.assertIsNotNone(self.wait_record('tx', session=2, data='5a'))
        controller2.close()

    def test_bad_request_ends_session_with_details(self):
        controller = Controller(self.gateway.control_port)
        self.assertIsNotNone(self.wait_record('session_open', session=1))
        controller.send(b'ok')
        self.wait_record('tx', data='6f6b')
        bad = IAC + SB + COM_PORT + b'\x01\x00' + IAC + SE
        controller.send(bad + b'after')
        record = self.wait_record('session_close', session=1, timeout=5)
        self.assertIsNotNone(record)
        self.assertEqual(record['reason'], 'invalid_baudrate_subnegotiation')
        self.assertEqual(record['offset'], controller.start_offset + 2)
        self.assertEqual(bytes.fromhex(record['input']), bad)
        # data received after the fault is not handed to the serial port
        self.assertEqual(self.all_tx(), b'ok')
        # the baud rate did not change and the gateway keeps serving
        self.assertEqual(self.serial_baud(), getattr(termios, 'B9600'))
        self.assertEqual(self.gateway.baudrate, 9600)
        self.assertIsNotNone(self.wait_record('session_close'))
        controller2 = Controller(self.gateway.control_port)
        self.assertIsNotNone(self.wait_record('session_open', session=2))
        controller2.send(b'!')
        self.assertIsNotNone(self.wait_record('tx', session=2, data='21'))
        controller2.close()

    def test_incomplete_subnegotiation_at_disconnect(self):
        controller = Controller(self.gateway.control_port)
        self.assertIsNotNone(self.wait_record('session_open', session=1))
        bad = IAC + SB + COM_PORT + b'\x01\x00\x00'
        controller.send(b'first' + bad)
        self.wait_record('tx', data='6669727374')
        controller.close()
        record = self.wait_record('session_close', session=1)
        self.assertIsNotNone(record)
        self.assertEqual(record['reason'], 'incomplete_subnegotiation')
        self.assertEqual(record['offset'], controller.start_offset + 5)
        self.assertEqual(bytes.fromhex(record['input']), bad)
        self.assertEqual(self.all_tx(), b'first')

    def test_illegal_escape_ends_session(self):
        controller = Controller(self.gateway.control_port)
        self.assertIsNotNone(self.wait_record('session_open', session=1))
        controller.send(b'a\xff\x01')
        record = self.wait_record('session_close', session=1)
        self.assertIsNotNone(record)
        self.assertEqual(record['reason'], 'invalid_escape')
        self.assertEqual(record['offset'], controller.start_offset + 1)
        self.assertEqual(bytes.fromhex(record['input']), b'\xff\x01')
        self.assertEqual(self.all_tx(), b'a')

    def test_rfc2217_client_library(self):
        client = serial.serial_for_url(
            'rfc2217://127.0.0.1:{}'.format(self.gateway.control_port),
            baudrate=9600, timeout=1)
        try:
            client.write(b'from-client')
            self.assertTrue(client.read(0) == b'')
            deadline = time.time() + 3
            data = b''
            while time.time() < deadline and not data:
                data = self.read_master()
            self.assertEqual(data, b'from-client')
            os.write(self.master, b'up')
            self.assertEqual(client.read(2), b'up')
            client.baudrate = 115200
            self.assertEqual(client.baudrate, 115200)
            self.assertIsNotNone(self.wait_record(
                'baudrate', requested=115200, applied=True))
            self.assertEqual(self.serial_baud(), getattr(termios, 'B115200'))
        finally:
            client.close()


if __name__ == '__main__':
    unittest.main()
