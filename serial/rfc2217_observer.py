#! python
#
# An RFC 2217 gateway for a single serial port with an independent observer
# connection.
#
# This file is part of pySerial. https://github.com/pyserial/pyserial
# SPDX-License-Identifier:    BSD-3-Clause
"""\
RFC 2217 gateway with an observer seat.

The gateway exposes one control connection (RFC 2217, one controller at a
time) and any number of read-only observer connections.  Observers receive
newline-delimited JSON records describing what actually happened at the
serial port:

* every control connection (with a new session number for each connection),
* every byte handed to the serial port together with the baud rate that was
  in effect for it,
* the result of every baud rate change (query or set),
* every byte received from the instrument,
* why a control connection ended, including protocol errors and their byte
  position in the control input stream.

With ``--audit-dir`` (or ``audit_dir=...``) the same facts are also committed
to an optional local :mod:`serial.audit` library.  The library assigns stable
record positions across restarts, can seal a closed position interval into an
immutable review number, supports batched review resume, and can trim ordinary
history through a confirmed position while preserving sealed reviews.  The
audit path never replays history to the serial port and does not change the
real-time observer stream.

The gateway deliberately does not change the baud rate when a controller
disconnects.  A serial port opened with the deployment baud rate keeps that
setting until a controller changes it.
"""

from __future__ import absolute_import

import json
import logging
import os
import select
import socket
import struct
import threading
import time

try:
    import queue
except ImportError:  # pragma: no cover - Python 2 compatibility
    import Queue as queue

import serial
from serial.audit import AuditStore
from serial.rfc2217 import (
    IAC, IAC_DOUBLED, SB, SE, DO, DONT, WILL, WONT,
    BINARY, ECHO, SGA, COM_PORT_OPTION,
    SET_BAUDRATE, SERVER_SET_BAUDRATE,
    SET_DATASIZE, SERVER_SET_DATASIZE,
    SET_PARITY, SERVER_SET_PARITY,
    SET_STOPSIZE, SERVER_SET_STOPSIZE,
    SET_CONTROL, SERVER_SET_CONTROL,
    NOTIFY_LINESTATE, SERVER_NOTIFY_LINESTATE,
    NOTIFY_MODEMSTATE, SERVER_NOTIFY_MODEMSTATE,
    FLOWCONTROL_SUSPEND, FLOWCONTROL_RESUME,
    SET_LINESTATE_MASK, SET_MODEMSTATE_MASK,
    PURGE_DATA, SERVER_PURGE_DATA,
    RFC2217_PARITY_MAP, RFC2217_STOPBIT_MAP,
)

__all__ = [
    'ObserverGateway',
    'ObserverHub',
    'ControlSession',
    'ProtocolError',
    'AuditStore',
    'LINE_ENDING',
]

LINE_ENDING = b'\n'

# Telnet parser states.  They are not the same as the states in
# serial.rfc2217.PortManager because this parser keeps byte offsets and
# remembers handshake starts for error reporting.
_M_DATA = 0
_M_IAC = 1
_M_OPTION = 2
_M_SUBNEG = 3
_M_SUBNEG_IAC = 4

# Telnet protocol bytes as integers; the parser works on integer values.
_IAC = 0xff
_SB = 0xfa
_SE = 0xf0
_DO = 0xfd
_DONT = 0xfe
_WILL = 0xfb
_WONT = 0xfc

# Telnet commands that are single byte commands and can safely be ignored.
_IGNORED_COMMANDS = frozenset([
    0xf1,  # NOP
    0xf2,  # DM
    0xf3,  # BRK
    0xf4,  # IP
    0xf5,  # AO
    0xf6,  # AYT
    0xf7,  # EC
    0xf8,  # EL
    0xf9,  # GA
])


class ProtocolError(Exception):
    """A fatal error in the control connection's Telnet/RFC 2217 stream."""

    def __init__(self, reason, offset, input_bytes=b'', detail=''):
        Exception.__init__(self, detail or reason)
        self.reason = reason
        self.offset = offset
        self.input_bytes = bytes(input_bytes)
        self.detail = detail


def _hex(data):
    return bytes(data).hex()


class ObserverHub(object):
    """Fan out JSON records to all observer connections.

    Records are put on per-observer queues so that a slow (or stalled)
    observer can never block the serial or control paths.  A queue is only
    dropped when its observer disconnects.

    When an :class:`~serial.audit.AuditStore` is supplied, every published
    line/control record is also committed to the local audit library in
    publication order.  The observer-attached greeting is added directly by
    :meth:`add` and is therefore not audited.
    """

    def __init__(self, logger=None, audit=None):
        self.logger = logger
        self.audit = audit
        self._lock = threading.Lock()
        self._clients = []
        self._seq = 0
        self._closed = False

    def publish(self, event, **fields):
        """Publish one record to every attached observer and the audit store."""
        with self._lock:
            self._seq += 1
            record = {'seq': self._seq, 'event': event}
            record.update(fields)
            if self._closed:
                return
            line = json.dumps(record, sort_keys=True).encode('utf-8') + LINE_ENDING
            clients = list(self._clients)
            if self.audit is not None:
                # Persist while holding the publication lock so durable audit
                # positions follow the same order as live observer sequence
                # numbers, including records from the serial-read thread and
                # the control pump thread.
                try:
                    self.audit.append_record(record)
                except Exception:  # audit storage must not break live observation
                    self.logger.exception('failed to persist observer record to audit store')
        for client in clients:
            client.put(line)

    def add(self, sock, peer, hello=None):
        """Register an observer socket. ``hello`` fields go to this one only."""
        client = _ObserverClient(self, sock, peer, self.logger)
        with self._lock:
            if self._closed:
                sock.close()
                return None
            self._seq += 1
            record = {'seq': self._seq, 'event': 'observer_attached', 'peer': peer}
            if hello:
                record.update(hello)
            client.put(json.dumps(record, sort_keys=True).encode('utf-8') + LINE_ENDING)
            self._clients.append(client)
        client.start()
        return client

    def remove(self, client):
        with self._lock:
            try:
                self._clients.remove(client)
            except ValueError:
                pass

    def close(self):
        with self._lock:
            self._closed = True
            clients = list(self._clients)
            self._clients = []
        for client in clients:
            client.close()

    def count(self):
        with self._lock:
            return len(self._clients)


class _ObserverClient(object):
    """Writer thread for one observer connection."""

    def __init__(self, hub, sock, peer, logger=None):
        self.hub = hub
        self.sock = sock
        self.peer = peer
        self.logger = logger
        self.queue = queue.Queue()
        self._thread = threading.Thread(
            target=self._run, name='rfc2217-observer-{}'.format(peer))
        self._thread.daemon = True
        self._closing = False

    def start(self):
        self._thread.start()

    def put(self, line):
        if not self._closing:
            self.queue.put(line)

    def _run(self):
        try:
            while True:
                line = self.queue.get()
                if line is None:
                    break
                self.sock.sendall(line)
        except (socket.error, OSError):
            pass
        finally:
            self._closing = True
            try:
                self.sock.close()
            except Exception:
                pass
            self.hub.remove(self)
            self.logger.debug('observer %s writer stopped', self.peer)

    def close(self):
        self._closing = True
        self.queue.put(None)
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
        except Exception:
            pass


class TelnetFilter(object):
    """Incremental Telnet/RFC 2217 filter with byte positions.

    ``feed()`` returns a list of events in input order:

    ``('data', bytes)``
        Bytes to hand to the serial port (with Telnet escapes resolved).
    ``('baud_set', value)``
        A four byte SET_BAUDRATE request.
    ``('baud_query',)``
        An empty SET_BAUDRATE request.
    ``('port_setting', suboption, value)``
        An unsupported but harmless serial port setting; the session answers
        it with the deployed value.
    ``('control', suboption, value)``
        A SET_CONTROL request.
    ``('purge', value)``
        A PURGE_DATA request.
    ``('modemstate_query',)`` / ``('linestate_query',)``
    ``('mask', suboption, value)``
    ``('ignored_subnegotiation', bytes)``

    A fatal protocol error raises :class:`ProtocolError`.  Events that were
    completed before the error are available in ``error.events`` and must
    still be processed in order.
    """

    def __init__(self):
        self.mode = _M_DATA
        self.offset = 0
        self.iac_offset = 0
        self.option_command = None
        self.option_offset = 0
        self.option_bytes = b''
        self.sb_start = 0
        self.sb_body = bytearray()
        self.sb_raw = bytearray()
        self.sb_iac_offset = 0
        self._pending = bytearray()
        self._events = []

    def _flush_data(self):
        if self._pending:
            self._events.append(('data', bytes(self._pending)))
            self._pending = bytearray()

    def _emit(self, event):
        self._flush_data()
        self._events.append(event)

    def _fail(self, reason, offset, raw, detail):
        self._flush_data()
        error = ProtocolError(reason, offset, raw, detail)
        error.events = self._events
        raise error

    def feed(self, data):
        self._events = []
        try:
            for byte in bytearray(data):
                self._consume(byte)
                self.offset += 1
            self._flush_data()
            return self._events
        except ProtocolError as error:
            if not hasattr(error, 'events'):
                error.events = self._events
            raise

    def _consume(self, byte):
        if self.mode == _M_DATA:
            if byte == _IAC:
                self.iac_offset = self.offset
                self.mode = _M_IAC
            else:
                self._pending.append(byte)
            return

        if self.mode == _M_IAC:
            if byte == _IAC:
                # Doubled IAC is a literal 0xff on the data path.
                self._pending.append(byte)
                self.mode = _M_DATA
            elif byte == _SB:
                self.sb_start = self.iac_offset
                self.sb_body = bytearray()
                self.sb_raw = bytearray((_IAC, _SB))
                self.mode = _M_SUBNEG
            elif byte == _SE:
                self._fail(
                    'invalid_escape', self.iac_offset, bytes([_IAC, byte]),
                    'IAC SE outside a subnegotiation')
            elif byte in (_DO, _DONT, _WILL, _WONT):
                self.option_command = byte
                self.option_offset = self.iac_offset
                self.option_bytes = bytes((_IAC, byte))
                self.mode = _M_OPTION
            elif byte in _IGNORED_COMMANDS:
                self.mode = _M_DATA
            else:
                self._fail(
                    'invalid_escape', self.iac_offset, bytes([_IAC, byte]),
                    'IAC followed by invalid Telnet command 0x{:02x}'.format(byte))
            return

        if self.mode == _M_OPTION:
            self.option_bytes += bytes((byte,))
            self._emit(('negotiation', self.option_command, byte,
                        self.option_bytes))
            self.mode = _M_DATA
            return

        if self.mode == _M_SUBNEG:
            if byte == _IAC:
                self.sb_iac_offset = self.offset
                self.sb_raw.append(byte)
                self.mode = _M_SUBNEG_IAC
            else:
                self.sb_body.append(byte)
                self.sb_raw.append(byte)
            return

        if self.mode == _M_SUBNEG_IAC:
            if byte == _IAC:
                # Escaped literal 0xff inside a subnegotiation.
                self.sb_body.append(byte)
                self.sb_raw.append(byte)
                self.mode = _M_SUBNEG
            elif byte == _SE:
                self.sb_raw.append(byte)
                raw = bytes(self.sb_raw)
                body = bytes(self.sb_body)
                self.mode = _M_DATA
                self._process_subnegotiation(body, raw)
            else:
                self._fail(
                    'invalid_escape', self.sb_iac_offset,
                    bytes([_IAC, byte]),
                    'IAC inside subnegotiation followed by 0x{:02x}'.format(byte))
            return

    def _process_subnegotiation(self, body, raw):
        if not body:
            self._fail(
                'malformed_subnegotiation', self.sb_start, raw,
                'empty Telnet subnegotiation')
        if body[0:1] != COM_PORT_OPTION:
            self._emit(('ignored_subnegotiation', raw))
            return
        if len(body) < 2:
            self._fail(
                'malformed_subnegotiation', self.sb_start, raw,
                'COM-PORT-OPTION subnegotiation without suboption')
        suboption = body[1:2]
        value = body[2:]
        if suboption == SET_BAUDRATE:
            if len(value) == 0:
                self._emit(('baud_query',))
            elif len(value) == 4:
                self._emit(('baud_set', struct.unpack(b'!I', value)[0]))
            else:
                self._fail(
                    'invalid_baudrate_subnegotiation', self.sb_start, raw,
                    'SET_BAUDRATE carries {} byte(s), expected 0 or 4'.format(
                        len(value)))
        elif suboption in (SET_DATASIZE, SET_PARITY, SET_STOPSIZE):
            self._emit(('port_setting', suboption, value))
        elif suboption == SET_CONTROL:
            self._emit(('control', suboption, value))
        elif suboption == PURGE_DATA:
            self._emit(('purge', value))
        elif suboption == NOTIFY_LINESTATE:
            self._emit(('linestate_query',))
        elif suboption == NOTIFY_MODEMSTATE:
            self._emit(('modemstate_query',))
        elif suboption in (SET_LINESTATE_MASK, SET_MODEMSTATE_MASK):
            self._emit(('mask', suboption, value))
        elif suboption in (FLOWCONTROL_SUSPEND, FLOWCONTROL_RESUME):
            self._emit(('flowcontrol', suboption, value))
        else:
            self._emit(('ignored_subnegotiation', raw))

    def incomplete(self):
        """Return a ProtocolError describing unfinished input at EOF, or None."""
        if self.mode == _M_SUBNEG:
            return ProtocolError(
                'incomplete_subnegotiation', self.sb_start,
                bytes(self.sb_raw),
                'connection ended inside a Telnet subnegotiation')
        if self.mode == _M_SUBNEG_IAC:
            return ProtocolError(
                'incomplete_subnegotiation', self.sb_start,
                bytes(self.sb_raw) + b"\xff",
                'connection ended inside a Telnet subnegotiation')
        if self.mode == _M_IAC:
            return ProtocolError(
                'incomplete_negotiation', self.iac_offset, bytes([_IAC]),
                'connection ended after an IAC')
        if self.mode == _M_OPTION:
            return ProtocolError(
                'incomplete_negotiation', self.option_offset,
                self.option_bytes,
                'connection ended inside a Telnet option negotiation')
        return None


class ControlSession(object):
    """One accepted RFC 2217 control connection."""

    def __init__(self, gateway, session_id, sock, peer):
        self.gateway = gateway
        self.id = session_id
        self.sock = sock
        self.peer = peer
        self.filter = TelnetFilter()
        self._write_lock = threading.Lock()
        self._end_lock = threading.Lock()
        self._end_requested = False
        self._closed = False
        self._thread = threading.Thread(
            target=self._reader, name='rfc2217-control-{}'.format(session_id))
        self._thread.daemon = True
        self.log = logging.getLogger('rfc2217_observer.session')

    # - outgoing bytes ---------------------------------------------------

    def _raw_send(self, data):
        with self._write_lock:
            if self._closed:
                return
            try:
                self.sock.sendall(data)
            except (socket.error, OSError):
                # The control peer went away while we were writing.  The
                # reader will notice or has already noticed; make sure the
                # session is wound down exactly once.
                self.request_end('control_error', detail='socket write failed')

    def send_telnet(self, command, option):
        self._raw_send(IAC + command + option)

    def send_subnegotiation(self, option, value=b''):
        value = value.replace(IAC, IAC_DOUBLED)
        self._raw_send(IAC + SB + COM_PORT_OPTION + option + value + IAC + SE)

    def send_data(self, data):
        """Send instrument bytes to the controller, escaping IAC."""
        try:
            self._raw_send(bytes(data).replace(IAC, IAC_DOUBLED))
        except (socket.error, OSError):
            pass

    def close_socket(self):
        if not self._closed:
            self._closed = True
            try:
                self.sock.shutdown(socket.SHUT_RDWR)
            except Exception:
                pass
            try:
                self.sock.close()
            except Exception:
                pass

    # - lifecycle --------------------------------------------------------

    def start(self):
        self._thread.start()

    def request_end(self, reason, error=None, detail=''):
        """Queue the end of this session behind all data already received."""
        with self._end_lock:
            if self._end_requested:
                return
            self._end_requested = True
        offset = None
        input_bytes = b''
        if error is not None:
            offset = error.offset
            input_bytes = error.input_bytes
            if not detail:
                detail = error.detail
        self.gateway._enqueue_end(self, reason, offset, input_bytes, detail)

    def _reader(self):
        # Ask for the Telnet options needed by RFC 2217 binary transport.
        try:
            for command, option in (
                    (WILL, ECHO), (WILL, SGA), (DO, SGA),
                    (DO, BINARY), (WILL, COM_PORT_OPTION)):
                self.send_telnet(command, option)
        except (socket.error, OSError):
            self.request_end('control_error', detail='socket write failed')
            return
        try:
            while not self._end_requested:
                try:
                    # select() keeps the loop interruptible without giving
                    # the socket a timeout, so writes to the controller stay
                    # blocking until they are actually sent.
                    readable, _, _ = select.select([self.sock], [], [], 0.2)
                    if not readable:
                        continue
                    data = self.sock.recv(4096)
                except (ValueError, TypeError):
                    # the socket was closed by the session end processing
                    break
                except (socket.error, OSError) as error:
                    self.request_end('control_error', detail=str(error))
                    break
                if not data:
                    incomplete = self.filter.incomplete()
                    if incomplete is not None:
                        self.request_end(incomplete.reason, error=incomplete)
                    else:
                        self.request_end('control_disconnected')
                    break
                try:
                    events = self.filter.feed(data)
                except ProtocolError as error:
                    # Valid events that completed before the bad bytes still
                    # have to reach the serial port (in order); the end marker
                    # is queued after them.
                    for event in getattr(error, 'events', []):
                        self._handle_event(event)
                    self.request_end(error.reason, error=error)
                    break
                for event in events:
                    self._handle_event(event)
        finally:
            self.log.debug('control session %s input ended', self.id)

    def _handle_event(self, event):
        kind = event[0]
        if kind == 'data':
            self.gateway._enqueue_data(self, event[1])
        elif kind == 'baud_set':
            self.gateway._enqueue_baud_set(self, event[1])
        elif kind == 'baud_query':
            self.gateway._enqueue_baud_query(self)
        elif kind == 'negotiation':
            self._handle_negotiation(bytes([event[1]]), bytes([event[2]]))
        elif kind == 'port_setting':
            self._answer_port_setting(event[1], event[2])
        elif kind == 'control':
            self._answer_control(event[2])
        elif kind == 'purge':
            # PURGE_DATA is acknowledged but buffers are left alone: the
            # observer must be able to see every byte that was delivered.
            if len(event[1]) == 1:
                self.send_subnegotiation(SERVER_PURGE_DATA, event[1])
        elif kind == 'linestate_query':
            self.send_subnegotiation(SERVER_NOTIFY_LINESTATE, b'\x00')
        elif kind == 'modemstate_query':
            # There is no modem state support in this stripped down gateway;
            # answer with a neutral notification so clients do not hang.
            self.send_subnegotiation(SERVER_NOTIFY_MODEMSTATE, b'\x00')
        elif kind == 'mask':
            # acknowledged implicitly by Telnet; no state is kept
            pass
        elif kind == 'flowcontrol':
            pass
        elif kind == 'ignored_subnegotiation':
            self.gateway.observer.publish(
                'control_notice', session=self.id, notice='ignored_subnegotiation',
                data=_hex(event[1]))

    def _handle_negotiation(self, command, option):
        if option in (BINARY, COM_PORT_OPTION, SGA, ECHO):
            if command == DO:
                self.send_telnet(WILL, option)
            elif command == WILL:
                self.send_telnet(DO, option)
            elif command == DONT:
                self.send_telnet(WONT, option)
            elif command == WONT:
                self.send_telnet(DONT, option)
        elif command == DO:
            # Never agree to options that are not needed for binary
            # transport.
            self.send_telnet(WONT, option)
        elif command == WILL:
            self.send_telnet(DONT, option)

    def _answer_port_setting(self, suboption, value):
        """Answer unsupported serial settings with the deployed values."""
        settings = self.gateway.port_settings
        if suboption == SET_DATASIZE:
            self.send_subnegotiation(
                SERVER_SET_DATASIZE, struct.pack(b'!B', settings['bytesize']))
        elif suboption == SET_PARITY:
            self.send_subnegotiation(
                SERVER_SET_PARITY,
                struct.pack(b'!B', RFC2217_PARITY_MAP[settings['parity']]))
        elif suboption == SET_STOPSIZE:
            self.send_subnegotiation(
                SERVER_SET_STOPSIZE,
                struct.pack(b'!B', RFC2217_STOPBIT_MAP[settings['stopbits']]))
        self.gateway.observer.publish(
            'control_notice', session=self.id, notice='port_setting_ignored',
            setting=_hex(suboption), requested=_hex(value))

    def _answer_control(self, value):
        # Flow control, BREAK and modem lines are not managed by this
        # gateway.  Echo the requested setting so RFC 2217 clients that wait
        # for an acknowledgement can continue.
        if value:
            self.send_subnegotiation(SERVER_SET_CONTROL, value[:1])
        self.gateway.observer.publish(
            'control_notice', session=self.id, notice='control_ignored',
            requested=_hex(value))


class _PumpItem(object):
    __slots__ = ('kind', 'session', 'data', 'value', 'reason', 'offset',
                 'input_bytes', 'detail')

    def __init__(self, kind, session=None, data=None, value=None,
                 reason=None, offset=None, input_bytes=b'', detail=''):
        self.kind = kind
        self.session = session
        self.data = data
        self.value = value
        self.reason = reason
        self.offset = offset
        self.input_bytes = input_bytes
        self.detail = detail


class ObserverGateway(object):
    """Single-port RFC 2217 gateway with persistent observers.

    The serial instance is owned by the caller and must already be open with
    the deployment baud rate.  The gateway never restores a baud rate when a
    controller disconnects.
    """

    def __init__(self, serial_instance, control_port=2217, observer_port=2218,
                 host='', logger=None, audit=None, audit_dir=None,
                 archive_config=None, archive_config_path=None,
                 archive_admin_port=None, station=None):
        self.serial = serial_instance
        self.control_port = control_port
        self.observer_port = observer_port
        self.host = host
        self.log = logger or logging.getLogger('rfc2217_observer')

        # The audit library is optional.  A caller may pass an already opened
        # AuditStore (the gateway then does not close it), or pass audit_dir to
        # let the gateway own and close a store in that directory.
        if audit is not None and audit_dir is not None:
            raise ValueError('pass either audit or audit_dir, not both')
        self.audit = audit
        self._audit_owned = False
        if self.audit is None and audit_dir is not None:
            self.audit = AuditStore(audit_dir)
            self._audit_owned = True
        if self.audit is not None and hasattr(self.audit, 'start_run'):
            self.audit.start_run(
                serial_port=getattr(serial_instance, 'name', None)
                or getattr(serial_instance, 'port', None),
                baudrate=serial_instance.baudrate,
                pid=os.getpid(),
                hostname=None)

        self.observer = ObserverHub(logger=self.log, audit=self.audit)
        self.forwarder = None
        self._archive_admin_sock = None
        self._archive_admin_thread = None
        self._archive_admin_port = archive_admin_port
        if archive_config is None and archive_config_path is not None:
            from serial.archive import ArchiveConfig
            archive_config = ArchiveConfig.from_file(archive_config_path)
        if archive_config is not None:
            if self.audit is None:
                raise ValueError('archive forwarding requires a local audit store')
            from serial.archive import ArchiveConfig, ArchiveForwarder
            if not isinstance(archive_config, ArchiveConfig):
                archive_config = ArchiveConfig(archive_config)
            self.forwarder = ArchiveForwarder(
                local_store=self.audit, config=archive_config,
                station=station, logger=self.log)
        self.port_settings = {
            'bytesize': serial_instance.bytesize,
            'parity': serial_instance.parity,
            'stopbits': serial_instance.stopbits,
        }
        self._baudrate = serial_instance.baudrate
        self._baud_lock = threading.Lock()
        self._session_lock = threading.Lock()
        self._next_session_id = 1
        self._active = None
        self._session_sockets = set()
        self._pump_queue = queue.Queue()
        self._control_sock = None
        self._observer_sock = None
        self._threads = []
        self._running = False
        self._serial_lock = threading.Lock()

    # - public state -----------------------------------------------------

    @property
    def baudrate(self):
        with self._baud_lock:
            return self._baudrate

    def current_session_id(self):
        with self._session_lock:
            return None if self._active is None else self._active.id

    def start(self):
        self._running = True
        self._control_sock = self._make_listener(self.control_port)
        self._observer_sock = self._make_listener(self.observer_port)
        # Support port 0 so that callers (and tests) can pick a free port.
        self.control_port = self._control_sock.getsockname()[1]
        self.observer_port = self._observer_sock.getsockname()[1]
        for target, name in (
                (self._control_accept_loop, 'rfc2217-control-accept'),
                (self._observer_accept_loop, 'rfc2217-observer-accept'),
                (self._pump_loop, 'rfc2217-serial-pump'),
                (self._serial_read_loop, 'rfc2217-serial-read')):
            thread = threading.Thread(target=target, name=name)
            thread.daemon = True
            thread.start()
            self._threads.append(thread)
        if self.forwarder is not None:
            self.forwarder.start()
        if self._archive_admin_port is not None:
            self._start_archive_admin(self._archive_admin_port)
        return self

    def _make_listener(self, port):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((self.host, port))
        sock.listen(8)
        # accept() must wake up regularly so that stop() can end the loop
        # even on platforms where closing a listening socket elsewhere does
        # not abort a pending accept().
        sock.settimeout(0.2)
        return sock

    def wait_until_connected(self, timeout=5):
        """Block until a controller is in charge (mostly useful in tests)."""
        deadline = time.time() + timeout
        while time.time() < deadline:
            if self.current_session_id() is not None:
                return self.current_session_id()
            time.sleep(0.01)
        return None

    def stop(self, timeout=5):
        self._running = False
        for sock in (self._control_sock, self._observer_sock):
            if sock is not None:
                try:
                    sock.close()
                except Exception:
                    pass
        with self._session_lock:
            active = self._active
            sessions = list(self._session_sockets)
        if active is not None:
            active.request_end('gateway_shutdown')
        for session in sessions:
            session.close_socket()
        if hasattr(self.serial, 'cancel_write'):
            # Unblock a serial write that is waiting for the instrument so
            # that the pump thread can finish.
            try:
                self.serial.cancel_write()
            except Exception:
                pass
        self._pump_queue.put(_PumpItem('shutdown'))
        for thread in self._threads:
            thread.join(timeout)
        self.observer.close()
        self._stop_archive_admin()
        if self.forwarder is not None:
            try:
                self.forwarder.stop()
            except Exception:
                self.log.exception('failed to stop archive forwarder')
        if self._audit_owned and self.audit is not None:
            try:
                self.audit.close()
            except Exception:
                self.log.exception('failed to close audit store')
        try:
            self.serial.close()
        except Exception:
            pass

    # - listeners --------------------------------------------------------

    def _control_accept_loop(self):
        while self._running:
            try:
                sock, peer = self._control_sock.accept()
            except socket.timeout:
                continue
            except (socket.error, OSError):
                break
            try:
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            except Exception:
                pass
            peer_name = '{}:{}'.format(peer[0], peer[1])
            with self._session_lock:
                session_id = self._next_session_id
                self._next_session_id += 1
                busy = self._active is not None
                if not busy:
                    session = ControlSession(self, session_id, sock, peer_name)
                    self._active = session
                    self._session_sockets.add(session)
                else:
                    session = None
            if busy:
                # Only one controller at a time.  The connection is still
                # numbered and visible to observers, but is rejected.
                self.observer.publish(
                    'session_open', session=session_id, peer=peer_name,
                    accepted=False, reason='busy')
                self.observer.publish(
                    'session_close', session=session_id, reason='busy',
                    detail='another controller is already connected')
                try:
                    sock.close()
                except Exception:
                    pass
                continue
            self.observer.publish(
                'session_open', session=session_id, peer=peer_name,
                accepted=True, baudrate=self.baudrate)
            session.start()

    def _observer_accept_loop(self):
        while self._running:
            try:
                sock, peer = self._observer_sock.accept()
            except socket.timeout:
                continue
            except (socket.error, OSError):
                break
            try:
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            except Exception:
                pass
            peer_name = '{}:{}'.format(peer[0], peer[1])
            hello = {'baudrate': self.baudrate,
                     'session': self.current_session_id()}
            self.observer.add(sock, peer_name, hello=hello)

    # - archive administration -------------------------------------------

    def _start_archive_admin(self, port):
        """Serve online ingest-configuration reload on the admin port.

        The port accepts newline-delimited JSON requests:

        * ``{"action": "reload", "config": {...}}`` validates and swaps the
          archive configuration;
        * ``{"action": "status"}`` returns forwarder state and last acks.

        A reload never touches the serial port, the control sessions or the
        local audit library.
        """
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((self.host, port))
        sock.listen(8)
        sock.settimeout(0.2)
        self._archive_admin_sock = sock
        self._archive_admin_port = sock.getsockname()[1]
        thread = threading.Thread(
            target=self._archive_admin_loop, name='rfc2217-archive-admin')
        thread.daemon = True
        thread.start()
        self._archive_admin_thread = thread

    def _stop_archive_admin(self):
        sock = self._archive_admin_sock
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass
        self._archive_admin_sock = None

    def _archive_admin_loop(self):
        while self._running:
            sock = self._archive_admin_sock
            if sock is None:
                break
            try:
                client, peer = sock.accept()
            except socket.timeout:
                continue
            except (socket.error, OSError):
                break
            try:
                self._handle_archive_admin(client, peer)
            except Exception:
                self.log.exception('archive admin request failed')
            finally:
                try:
                    client.close()
                except Exception:
                    pass

    def _handle_archive_admin(self, client, peer):
        client.settimeout(5)
        buffer = b''
        while b'\n' not in buffer:
            chunk = client.recv(65536)
            if not chunk:
                break
            buffer += chunk
            if len(buffer) > 16 * 1024 * 1024:
                raise ValueError('admin request too large')
        line = buffer.split(b'\n', 1)[0]
        request = json.loads(line.decode('utf-8')) if line.strip() else {}
        action = request.get('action') or 'status'
        if self.forwarder is None:
            response = {'ok': False, 'error': 'archive forwarding is not configured'}
        elif action == 'reload':
            from serial.archive import ArchiveConfig, ArchiveConfigError
            try:
                config = request.get('config')
                if isinstance(config, str):
                    config = ArchiveConfig.from_file(config)
                else:
                    config = ArchiveConfig(config)
                version = self.forwarder.reload(config)
            except ArchiveConfigError as error:
                response = {'ok': False, 'error': str(error), 'reloaded': False}
            else:
                response = {
                    'ok': True,
                    'reloaded': True,
                    'config_version': version,
                    'mode': self.forwarder.config.mode,
                    'required_targets': self.forwarder.config.required_targets,
                }
        elif action == 'status':
            response = {'ok': True, 'forwarder': self.forwarder.status()}
        elif action == 'mark-handoff':
            handoff_id = request.get('handoff_id')
            if not handoff_id:
                response = {'ok': False, 'error': 'handoff_id is required'}
            else:
                self.forwarder.handoff_id = str(handoff_id)
                response = {'ok': True, 'handoff_id': self.forwarder.handoff_id}
        else:
            response = {'ok': False, 'error': 'unknown action {!r}'.format(action)}
        client.sendall(
            json.dumps(response, sort_keys=True).encode('utf-8') + b'\n')

    def reload_archive_config(self, config):
        """Reload the archive configuration from Python (same as admin port)."""
        if self.forwarder is None:
            raise ValueError('archive forwarding is not configured')
        return self.forwarder.reload(config)

    def archive_status(self):
        """Return archive forwarding state (``None`` when not configured)."""
        if self.forwarder is None:
            return None
        return self.forwarder.status()

    def mark_handoff(self, handoff_id):
        """Attribute subsequent local sends to an online hand-off.

        This only labels the archive acknowledgements produced by this
        station; it never pauses sending, changes the serial port or touches
        the local audit library.
        """
        if self.forwarder is None:
            raise ValueError('archive forwarding is not configured')
        self.forwarder.handoff_id = handoff_id
        return handoff_id

    # - session bookkeeping ---------------------------------------------

    def _enqueue_data(self, session, data):
        if data:
            self._pump_queue.put(_PumpItem('data', session=session, data=data))

    def _enqueue_baud_set(self, session, value):
        self._pump_queue.put(_PumpItem('baud_set', session=session, value=value))

    def _enqueue_baud_query(self, session):
        self._pump_queue.put(_PumpItem('baud_query', session=session))

    def _enqueue_end(self, session, reason, offset=None, input_bytes=b'',
                     detail=''):
        self._pump_queue.put(_PumpItem(
            'end', session=session, reason=reason, offset=offset,
            input_bytes=input_bytes, detail=detail))

    # - serial pump ------------------------------------------------------

    def _pump_loop(self):
        while True:
            item = self._pump_queue.get()
            try:
                if item.kind == 'shutdown':
                    break
                elif item.kind == 'data':
                    self._pump_data(item)
                elif item.kind == 'baud_set':
                    self._pump_baud_set(item)
                elif item.kind == 'baud_query':
                    self._pump_baud_query(item)
                elif item.kind == 'end':
                    self._pump_end(item)
            except Exception as error:  # keep the gateway alive
                self.log.exception('serial pump error')
                if item.session is not None:
                    self.observer.publish(
                        'gateway_error', session=item.session.id,
                        detail=str(error))
                    item.session.request_end(
                        'gateway_error', detail='serial pump error: {}'.format(error))
                if item.kind == 'end':
                    # The session must not stay half open because its end
                    # marker failed.
                    try:
                        self._pump_end(item)
                    except Exception:
                        pass

    def _pump_data(self, item):
        session = item.session
        data = item.data
        view = memoryview(data)
        while view:
            baud = self.baudrate
            try:
                with self._serial_lock:
                    written = self.serial.write(view)
            except (serial.SerialException, OSError, ValueError) as error:
                self.observer.publish(
                    'gateway_error', session=session.id,
                    detail='serial write failed: {}'.format(error))
                session.request_end(
                    'serial_error', detail='serial write failed: {}'.format(error))
                return
            if written is None:
                written = len(view)
            written = int(written)
            if written <= 0:
                # A non-blocking port that accepted nothing: retry without
                # losing or duplicating bytes.
                continue
            delivered = bytes(view[:written])
            view = view[written:]
            # Only bytes accepted by the serial port are reported as
            # delivered; the rate is the rate in effect for those bytes.
            self.observer.publish(
                'tx', session=session.id, baudrate=baud,
                data=_hex(delivered), length=len(delivered))

    def _drain_serial(self):
        """Wait until everything written so far left the serial port."""
        try:
            with self._serial_lock:
                self.serial.flush()
        except (serial.SerialException, OSError, ValueError) as error:
            raise serial.SerialException('serial flush failed: {}'.format(error))

    def _pump_baud_set(self, item):
        session = item.session
        requested = item.value
        # The bytes that precede this request must be on the wire at the old
        # rate before the setting is changed.
        try:
            self._drain_serial()
        except serial.SerialException as error:
            self.observer.publish(
                'baudrate', session=session.id, requested=requested,
                baudrate=self.baudrate, applied=False, reason='flush_failed',
                detail=str(error))
            session.request_end('serial_error', detail=str(error))
            return
        previous = self.baudrate
        applied = False
        detail = ''
        try:
            with self._serial_lock:
                self.serial.baudrate = requested
                actual = self.serial.baudrate
        except (serial.SerialException, ValueError, OSError) as error:
            actual = previous
            detail = str(error)
        else:
            applied = (actual == requested)
            if not applied:
                detail = 'serial port reported {} instead of {}'.format(
                    actual, requested)
        with self._baud_lock:
            self._baudrate = actual
        if actual != previous:
            try:
                with self._serial_lock:
                    self.serial.flush()
            except Exception:
                pass
        self.observer.publish(
            'baudrate', session=session.id, requested=requested,
            baudrate=actual, applied=applied,
            previous=previous, result=('applied' if applied else 'rejected'),
            detail=detail)
        # The acknowledgement reports the value that actually took effect.
        session.send_subnegotiation(
            SERVER_SET_BAUDRATE, struct.pack(b'!I', actual))

    def _pump_baud_query(self, item):
        session = item.session
        actual = self.baudrate
        self.observer.publish(
            'baudrate', session=session.id, requested=None,
            baudrate=actual, applied=True, query=True, result='query')
        session.send_subnegotiation(
            SERVER_SET_BAUDRATE, struct.pack(b'!I', actual))

    def _pump_end(self, item):
        session = item.session
        with self._session_lock:
            self._session_sockets.discard(session)
            if self._active is session:
                self._active = None
        self.observer.publish(
            'session_close', session=session.id, reason=item.reason,
            offset=item.offset,
            input=_hex(item.input_bytes) if item.input_bytes else '',
            detail=item.detail)
        session.close_socket()

    # - serial -> controller/observer ------------------------------------

    def _serial_read_loop(self):
        # A short read timeout keeps this loop responsive when no controller
        # is connected and nothing arrives.  The serial instance belongs to
        # the caller, so its timeout is restored as soon as the loop ends.
        try:
            original_timeout = self.serial.timeout
        except AttributeError:
            original_timeout = None
        try:
            self.serial.timeout = 0.1
        except (serial.SerialException, ValueError):
            pass
        try:
            self._serial_read_body()
        finally:
            if original_timeout is not None:
                try:
                    self.serial.timeout = original_timeout
                except (serial.SerialException, ValueError):
                    pass

    def _serial_read_body(self):
        while self._running:
            try:
                waiting = self.serial.in_waiting
                if waiting:
                    # Take everything that already arrived in one record.
                    data = self.serial.read(waiting)
                else:
                    # Block for one byte with a short timeout so the loop
                    # stays responsive without busy polling.
                    data = self.serial.read(1)
                    waiting = self.serial.in_waiting
                    if waiting:
                        data += self.serial.read(waiting)
            except (serial.SerialException, OSError, ValueError) as error:
                if not self._running:
                    break
                self.observer.publish(
                    'gateway_error', session=self.current_session_id(),
                    detail='serial read failed: {}'.format(error))
                threading.Event().wait(0.05)
                continue
            if not data:
                continue
            with self._session_lock:
                active = self._active
            self.observer.publish(
                'rx', session=None if active is None else active.id,
                baudrate=self.baudrate, data=_hex(data), length=len(data))
            if active is not None:
                active.send_data(data)


def main(argv=None):  # pragma: no cover - exercised through the example script
    import argparse
    import sys

    parser = argparse.ArgumentParser(
        description='RFC 2217 serial gateway with a read-only observer seat.')
    parser.add_argument('SERIALPORT')
    parser.add_argument(
        '-b', '--baudrate', type=int, default=9600,
        help='baud rate used when the serial port is opened (default: 9600)')
    parser.add_argument(
        '-p', '--localport', type=int, default=2217,
        help='control TCP port (default: 2217)')
    parser.add_argument(
        '-o', '--observer-port', '--observe-port', '--monitor-port',
        dest='observer_port', type=int, default=2218,
        help='observer TCP port (default: 2218)')
    parser.add_argument(
        '--host', default='',
        help='local address to bind (default: all interfaces)')
    parser.add_argument(
        '--audit-dir', '--audit', '--audit-path', '--audit-db',
        dest='audit_dir', default=os.environ.get('SERIAL_AUDIT_DIR'),
        help='optional local audit library directory (or audit.db path); '
             'also defaults to $SERIAL_AUDIT_DIR')
    parser.add_argument(
        '--archive-config',
        dest='archive_config', default=os.environ.get('SERIAL_ARCHIVE_CONFIG'),
        help='JSON file describing central archive targets for this station')
    parser.add_argument(
        '--archive-admin-port', type=int, default=None,
        help='TCP port for online archive-configuration reload and status')
    parser.add_argument(
        '--station', default=os.environ.get('SERIAL_STATION'),
        help='station name used for archive records (default: from config)')
    parser.add_argument(
        '-v', '--verbose', action='count', default=0,
        help='more diagnostic output (repeatable)')
    args = parser.parse_args(argv)

    level = (logging.WARNING, logging.INFO, logging.DEBUG)[min(args.verbose, 2)]
    logging.basicConfig(level=level)
    logging.getLogger('rfc2217_observer').setLevel(level)

    ser = serial.serial_for_url(args.SERIALPORT, do_not_open=True)
    ser.baudrate = args.baudrate
    ser.timeout = 0.1
    try:
        ser.open()
    except serial.SerialException as error:
        sys.stderr.write('Could not open serial port {}: {}\n'.format(
            ser.name, error))
        return 1

    gateway = ObserverGateway(
        ser, control_port=args.localport, observer_port=args.observer_port,
        host=args.host, logger=logging.getLogger('rfc2217_observer'),
        audit_dir=args.audit_dir,
        archive_config_path=args.archive_config,
        archive_admin_port=args.archive_admin_port,
        station=args.station)
    gateway.start()
    logging.info(
        'RFC 2217 gateway on control port %s, observer port %s, %s @ %s baud%s',
        gateway.control_port, gateway.observer_port, ser.name, args.baudrate,
        ', audit library {}'.format(args.audit_dir) if args.audit_dir else '')
    try:
        while True:
            threading.Event().wait(1)
    except KeyboardInterrupt:
        pass
    finally:
        gateway.stop()
    return 0


if __name__ == '__main__':  # pragma: no cover
    import sys
    sys.exit(main())
