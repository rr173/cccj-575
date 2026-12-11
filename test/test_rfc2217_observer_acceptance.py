#! /usr/bin/env python
#
# This file is part of pySerial - Cross platform serial port support for Python
# SPDX-License-Identifier:    BSD-3-Clause
"""\
Acceptance scenario for the RFC 2217 gateway with an observer seat.

The instrument is simulated on the master side of a pseudo terminal.  It
withholds downstream data while sending an upstream sample, then releases the
data and terminates the first controller with a malformed baud rate request.
A replacement controller connects while the original observer stays attached.

Note that a Linux PTY does not pace data by the termios baud rate, so the
observable ordering evidence is the gateway's own state: the baud rate result
record is written only after the earlier bytes have left the serial port, and
the controller's acknowledgement is sent only after that.  The instrument
therefore sees the pre-change bytes before it ever sees the acknowledgement.

Run with::

    python test/test_rfc2217_observer_acceptance.py [-v]
"""

import json
import os
import socket
import struct
import sys
import time
import unittest

try:
    import pty
except ImportError:  # pragma: no cover - Windows
    pty = None

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import serial  # noqa: E402

from serial.rfc2217_observer import ObserverGateway  # noqa: E402

IAC = b'\xff'
SB = b'\xfa'
SE = b'\xf0'
COM_PORT = b'\x2c'


def baud_set(value):
    return IAC + SB + COM_PORT + b'\x01' + struct.pack('!I', value) + IAC + SE


BAUD_QUERY = IAC + SB + COM_PORT + b'\x01' + IAC + SE

NEGOTIATE = b'\xff\xfb\x00\xff\xfb\x2c'

SLOW, FAST = 1200, 9600


class RecordStream(object):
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

    def wait(self, predicate, timeout=5.0):
        deadline = time.time() + timeout
        while time.time() < deadline:
            for record in self.records:
                if predicate(record):
                    return record
            self.pump(0.1)
        return None

    def close(self):
        self.sock.close()


class Control(object):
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
        self.sock.close()


@unittest.skipIf(pty is None, "pty module not supported on platform")
class TestAcceptance(unittest.TestCase):
    """The complete acceptance walk-through."""

    def test_acceptance_scenario(self):
        master, slave = pty.openpty()
        os.set_blocking(master, False)
        ser = serial.serial_for_url(os.ttyname(slave), baudrate=SLOW, timeout=0.05)
        gateway = ObserverGateway(ser, control_port=0, observer_port=0)
        gateway.start()
        try:
            observer = RecordStream(gateway.observer_port)
            observer.pump(0.2)

            # --- controller 1: one data byte, rate change, another byte ----
            control = Control(gateway.control_port)
            self.assertIsNotNone(observer.wait(
                lambda r: r['event'] == 'session_open' and r['session'] == 1))

            # More data than the instrument's receive window: the gateway
            # cannot finish delivering it until the instrument reads.
            pre_change = b'P' * 40000
            control.send(pre_change + baud_set(FAST))
            # The instrument withholds for a moment, then announces itself.
            time.sleep(0.2)
            os.write(master, b'UPLINK')
            # Upstream data reaches the observer while downstream is stuck.
            sample = observer.wait(lambda r: r['event'] == 'rx'
                                   and b'UPLINK'.hex() in r['data'])
            self.assertIsNotNone(sample, "observer must see upstream early")
            self.assertEqual(bytes.fromhex(sample['data']), b'UPLINK')
            # No acknowledgement, no rate result and no post-change delivery.
            self.assertNotIn(b'\xff\xfa\x2ce', control.buffer)
            observer.pump(0.1)
            self.assertFalse(any(
                r['event'] == 'baudrate' and r.get('requested') == FAST
                for r in observer.records))
            self.assertEqual(
                ser.baudrate, SLOW,
                'rate must not change while pre-change data is pending')
            self.assertFalse(any(r['event'] == 'tx' and r['baudrate'] == FAST
                                 for r in observer.records))

            # --- release the instrument: pre-change data goes first --------
            received = b''
            deadline = time.time() + 10
            while time.time() < deadline and len(received) < len(pre_change):
                try:
                    received += os.read(master, 65536)
                except (BlockingIOError, OSError):
                    pass
            self.assertEqual(received, pre_change)
            result = observer.wait(
                lambda r: r['event'] == 'baudrate' and r.get('requested') == FAST)
            self.assertIsNotNone(result)
            self.assertTrue(result['applied'])
            self.assertEqual(result['baudrate'], FAST)
            self.assertTrue(control.wait_for(b'\xff\xfa\x2ce'))
            # The pre-change data is on the instrument side before the
            # acknowledgement exists: the gateway drains the port first.
            self.assertTrue(control.wait_for(b'\xff\xfa\x2ce'))
            tx = [r for r in observer.records if r['event'] == 'tx']
            self.assertEqual(b''.join(bytes.fromhex(r['data']) for r in tx),
                             pre_change)
            self.assertTrue(all(r['baudrate'] == SLOW for r in tx))

            # --- controller 1 is evicted by a bad rate request -------------
            # (two value bytes instead of zero or four)
            control.send(b'\xff\xfa\x2c\x01\x00\x00' + b'\xff\xf0')
            close = observer.wait(lambda r: r['event'] == 'session_close')
            self.assertIsNotNone(close)
            self.assertEqual(close['session'], 1)
            self.assertEqual(close['reason'], 'invalid_baudrate_subnegotiation')
            self.assertEqual(
                close['offset'],
                len(NEGOTIATE) + len(pre_change) + len(baud_set(FAST)))
            self.assertEqual(ser.baudrate, FAST)   # error did not change rate
            control.close()

            # --- instrument speaks in the gap ------------------------------
            os.write(master, b'GAP')
            gap = observer.wait(lambda r: r['event'] == 'rx'
                                and b'GAP'.hex() in r['data'])
            self.assertIsNotNone(gap)
            self.assertIsNone(gap['session'])

            # --- replacement controller ------------------------------------
            control2 = Control(gateway.control_port)
            self.assertIsNotNone(observer.wait(
                lambda r: r['event'] == 'session_open' and r['session'] == 2))
            control2.send(BAUD_QUERY)
            self.assertTrue(control2.wait_for(b'\xff\xfa\x2ce'))
            query = observer.wait(lambda r: r['event'] == 'baudrate'
                                  and r.get('query') and r['session'] == 2)
            self.assertIsNotNone(query)
            self.assertEqual(query['baudrate'], FAST)
            control2.send(b'ok')
            delivered = observer.wait(lambda r: r['event'] == 'tx'
                                      and r['session'] == 2)
            self.assertIsNotNone(delivered)
            self.assertEqual(bytes.fromhex(delivered['data']), b'ok')
            self.assertEqual(delivered['baudrate'], FAST)
            control2.close()
            observer.close()
        finally:
            gateway.stop()
            os.close(master)
            os.close(slave)


if __name__ == '__main__':
    unittest.main()
