.. _examples:

==========
 Examples
==========


Miniterm
========
Miniterm is now available as module instead of example.
see :ref:`miniterm` for details.

miniterm.py_
    The miniterm program.

setup-miniterm-py2exe.py_
    This is a py2exe setup script for Windows. It can be used to create a
    standalone ``miniterm.exe``.

.. _miniterm.py: https://github.com/pyserial/pyserial/blob/master/serial/tools/miniterm.py
.. _setup-miniterm-py2exe.py: https://github.com/pyserial/pyserial/blob/master/examples/setup-miniterm-py2exe.py


TCP/IP - serial bridge
======================
This program opens a TCP/IP port. When a connection is made to that port (e.g.
with telnet) it forwards all data to the serial port and vice versa.

This example only exports a raw socket connection. The next example
below gives the client much more control over the remote serial port.

- The serial port settings are set on the command line when starting the
  program.
- There is no possibility to change settings from remote.
- All data is passed through as-is.

::

    usage: tcp_serial_redirect.py [-h] [-q] [--parity {N,E,O,S,M}] [--rtscts]
                                  [--xonxoff] [--rts RTS] [--dtr DTR]
                                  [-P LOCALPORT]
                                  SERIALPORT [BAUDRATE]

    Simple Serial to Network (TCP/IP) redirector.

    positional arguments:
      SERIALPORT            serial port name
      BAUDRATE              set baud rate, default: 9600

    optional arguments:
      -h, --help            show this help message and exit
      -q, --quiet           suppress non error messages

    serial port:
      --parity {N,E,O,S,M}  set parity, one of {N E O S M}, default: N
      --rtscts              enable RTS/CTS flow control (default off)
      --xonxoff             enable software flow control (default off)
      --rts RTS             set initial RTS line state (possible values: 0, 1)
      --dtr DTR             set initial DTR line state (possible values: 0, 1)

    network settings:
      -P LOCALPORT, --localport LOCALPORT
                            local TCP port

    NOTE: no security measures are implemented. Anyone can remotely connect to
    this service over the network. Only one connection at once is supported. When
    the connection is terminated it waits for the next connect.


tcp_serial_redirect.py_
    Main program.

.. _tcp_serial_redirect.py: https://github.com/pyserial/pyserial/blob/master/examples/tcp_serial_redirect.py


Single-port TCP/IP - serial bridge (RFC 2217)
=============================================
Simple cross platform :rfc:`2217` serial port server. It uses threads and is
portable (runs on POSIX, Windows, etc).

- The port settings and control lines (RTS/DTR) can be changed at any time
  using :rfc:`2217` requests. The status lines (DSR/CTS/RI/CD) are polled every
  second and notifications are sent to the client.
- Telnet character IAC (0xff) needs to be doubled in data stream. IAC followed
  by another value is interpreted as Telnet command sequence.
- Telnet negotiation commands are sent when connecting to the server.
- RTS/DTR are activated on client connect and deactivated on disconnect.
- Default port settings are set again when client disconnects.

::

    usage: rfc2217_server.py [-h] [-p TCPPORT] [-v] SERIALPORT

    RFC 2217 Serial to Network (TCP/IP) redirector.

    positional arguments:
      SERIALPORT

    optional arguments:
      -h, --help            show this help message and exit
      -p TCPPORT, --localport TCPPORT
                            local TCP port, default: 2217
      -v, --verbose         print more diagnostic messages (option can be given
                            multiple times)

    NOTE: no security measures are implemented. Anyone can remotely connect to
    this service over the network. Only one connection at once is supported. When
    the connection is terminated it waits for the next connect.

.. versionadded:: 2.5

rfc2217_server.py_
    Main program.

setup-rfc2217_server-py2exe.py_
    This is a py2exe setup script for Windows. It can be used to create a
    standalone ``rfc2217_server.exe``.

.. _rfc2217_server.py: https://github.com/pyserial/pyserial/blob/master/examples/rfc2217_server.py
.. _setup-rfc2217_server-py2exe.py: https://github.com/pyserial/pyserial/blob/master/examples/setup-rfc2217_server-py2exe.py


RFC 2217 gateway with an observer seat
======================================
Variant of the single-port :rfc:`2217` server that keeps an independent,
read-only observer connection. It is intended for test benches where the
bytes a controller sends must be checked against what the instrument really
received, at which baud rate, and why a controller connection ended.

- One controller at a time. Each accepted connection gets a new session number.
- Only the binary transport (Telnet BINARY and COM-PORT-OPTION negotiation)
  and RFC 2217 baud rate queries/changes are supported.
- The serial port is opened with the deployment baud rate (``-b``). A
  controller can query the rate that is actually in effect. Disconnecting a
  controller does not restore a default rate.
- Downstream bytes that precede a rate change are drained at the old rate
  before the new rate is applied; the acknowledgement reports the value that
  actually took effect. Bytes that follow the change use the new rate,
  independent of how the network or the serial port splits the data.
- The observer port streams newline-delimited JSON records: ``session_open``,
  ``tx`` (hex bytes plus the baud rate they were sent at), ``baudrate`` (query
  or set result), ``rx`` (hex bytes from the instrument), ``session_close``
  (reason and, for protocol errors, the byte offset and offending input
  bytes) and ``control_notice``/``gateway_error`` diagnostics. Observers are
  independent of the controller connection: they are not closed when it ends
  and upstream instrument data is reported immediately.
- A malformed baud rate subnegotiation, an illegal Telnet escape or an
  unfinished subnegotiation at disconnect ends the control connection with a
  matching ``session_close`` record. Valid data and commands received before
  the error are still completed in order; the error does not change the baud
  rate and data following the error is not sent to the serial port.

::

    usage: rfc2217_observer_gateway.py [-h] [-b BAUDRATE] [-p LOCALPORT]
                                       [-o OBSERVER_PORT] [--host HOST]
                                       [--audit-dir AUDIT_DIR]
                                       [--archive-config ARCHIVE_CONFIG]
                                       [--archive-admin-port PORT]
                                       [--station STATION] [-v]
                                       SERIALPORT

    RFC 2217 serial gateway with a read-only observer seat.

    positional arguments:
      SERIALPORT

    options:
      -b BAUDRATE, --baudrate BAUDRATE
                            baud rate used when the serial port is opened
                            (default: 9600)
      -p LOCALPORT, --localport LOCALPORT
                            control TCP port (default: 2217)
      -o OBSERVER_PORT, --observer-port OBSERVER_PORT
                            observer TCP port (default: 2218)
      --audit-dir AUDIT_DIR
                            optional local audit library directory
      --archive-config ARCHIVE_CONFIG
                            JSON file describing central archive targets
      --archive-admin-port PORT
                            TCP port for online ingest-config reload
      --station STATION     station name used for archived records

rfc2217_observer_gateway.py_
    Main program.

Local audit library and review handoff
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Pass ``--audit-dir DIR`` to persist the gateway's observed facts in a local
SQLite audit library.  The real-time observer port is unchanged; the observer
connection greeting (``observer_attached``) is not stored as a line record.
Each durable record receives a monotonic, never-reused ``position`` and a
``run_id`` for the gateway process start that produced it.  A downstream
``tx`` record retains the baud rate that was in effect for the accepted
bytes, and each ``session_close`` retains the existing reason, offset and
diagnostic fields.

List confirmed ordinary records with the command-line library::

    python -m serial.audit --dir DIR list --limit 100 --json
    python -m serial.audit --dir DIR list --after 123 --limit 100

Seal the closed interval between two valid positions and obtain a review
number::

    python -m serial.audit --dir DIR seal --start 120 --end 188 \
        --note 'night shift handoff' --json

A review is an immutable copy of that interval.  Overlapping reviews are
independent, and later line activity or ordinary-history trimming cannot
change a sealed review.  A reviewer reads batches using only the library and
the review number; the serial port and instrument are not involved::

    python -m serial.audit --dir DIR review --id RV-... --limit 100 --json
    python -m serial.audit --dir DIR review --id RV-... --cursor 188 \
        --limit 100 --json

The returned ``next_cursor`` is the last position read and can be passed as
``--cursor`` on the next batch.  The Python API provides the same workflow
through :class:`serial.audit.AuditStore` and :class:`serial.audit.ReviewReader`.

Administrators can remove ordinary history at and before a confirmed
position::

    python -m serial.audit --dir DIR trim --position 188 --json

The trim boundary is monotonic and committed in batches; an interrupted trim
can be retried.  Sealed intervals remain readable by their review numbers.
Resuming an ordinary-history cursor at or below the trimmed boundary raises
``HistoryExpiredError`` (CLI exit status 3 and the message
``历史已过期``); the library never silently skips those positions and does
not continue ordinary delivery merely because the same records are available
from a review.

The audit store uses atomic SQLite commits and WAL recovery.  A process killed
while a record or trim batch is partially written reopens with either the
previous committed state or the complete retryable state; the audit recovery
path never sends stored data back to the serial port.

Central archive and online hand-off
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Several gateways (test stations) can each forward the ordinary records that
are already durable in their own local audit library to one or more central
archives.  The archive keys every record by ``(station, position)``: the same
local position from two stations is two different records, and a record
resent because its acknowledgement was lost is stored exactly once, before,
during or after a hand-off.  Hardware control and the local audit library are
unchanged; the forwarder only reads the local library and never trims it.

Station configuration (one JSON file per gateway)::

    {
      "station": "A",
      "local_audit_dir": "/var/lib/gateway/audit",
      "targets": [{"name": "old", "url": "http://archive-old:8710"}],
      "handoff": {"mode": "single"},
      "batch_size": 32,
      "poll_interval": 0.05
    }

Start the archive endpoints and the gateways::

    python -m serial.archive serve --dir /srv/archive-old --port 8710 \
        --outbound-rate 4194304
    python -m serial.archive serve --dir /srv/archive-target --port 8710
    python examples/rfc2217_observer_gateway.py /dev/ttyS0 \
        --audit-dir /var/lib/gateway/audit \
        --archive-config /etc/gateway-archive.json \
        --archive-admin-port 8711

Pages are read per station; a cursor is that station's own position::

    python -m serial.archive list --dir /srv/archive --station A --limit 100

To hand a station over, start the coordinator (it copies the old archive's
ordinary records for every station, then reports when the old archive can be
stopped) and reload the gateways online through their admin port::

    python -m serial.archive handoff --source-dir /srv/archive-old \
        --target-dir /srv/archive-target --station A --station B \
        --quiet-seconds 0.5 --json

    printf '%s\n' '{"action": "reload", "config": {
        "station": "A",
        "targets": [{"name": "target", "url": "http://archive-target:8710"}],
        "mode": "single"}}' | nc 127.0.0.1 8711

A reload is validated first and swapped atomically; an invalid
configuration is rejected and the running one is untouched.  A valid reload
never pauses reports: batches in flight complete (with idempotent
retransmission if an acknowledgement was lost) and subsequent batches use the
new target set.  The coordinator reports ``ready`` only after the target
holds the old archive's complete prefix for each station, both stations have
obtained a *new* durable acknowledgement from the target, and the old archive
has become quiescent.  Only then should the old archive be stopped; the target
then serves both stations' complete history on its own.  Sealed review
intervals are not migrated.

.. _rfc2217_observer_gateway.py: https://github.com/pyserial/pyserial/blob/master/examples/rfc2217_observer_gateway.py


Multi-port TCP/IP - serial bridge (RFC 2217)
============================================
This example implements a TCP/IP to serial port service that works with
multiple ports at once. It uses select, no threads, for the serial ports and
the network sockets and therefore runs on POSIX systems only.

- Full control over the serial port with :rfc:`2217`.
- Check existence of ``/tty/USB0...8``. This is done every 5 seconds using
  ``os.path.exists``.
- Send zeroconf announcements when port appears or disappears (uses
  python-avahi and dbus). Service name: ``_serial_port._tcp``.
- Each serial port becomes available as one TCP/IP server. e.g.
  ``/dev/ttyUSB0`` is reachable at ``<host>:7000``.
- Single process for all ports and sockets (not per port).
- The script can be started as daemon.
- Logging to stdout or when run as daemon to syslog.
- Default port settings are set again when client disconnects.
- modem status lines (CTS/DSR/RI/CD) are not polled periodically and the server
  therefore does not send NOTIFY_MODEMSTATE on its own. However it responds to
  request from the client (i.e. use the ``poll_modem`` option in the URL when
  using a pySerial client.)

::

    usage: port_publisher.py [options]

    Announce the existence of devices using zeroconf and provide
    a TCP/IP <-> serial port gateway (implements RFC 2217).

    If running as daemon, write to syslog. Otherwise write to stdout.

    optional arguments:
      -h, --help            show this help message and exit

    serial port settings:
      --ports-regex REGEX   specify a regex to search against the serial devices
                            and their descriptions (default: /dev/ttyUSB[0-9]+)

    network settings:
      --tcp-port PORT       specify lowest TCP port number (default: 7000)

    daemon:
      -d, --daemon          start as daemon
      --pidfile FILE        specify a name for the PID file

    diagnostics:
      -o FILE, --logfile FILE
                            write messages file instead of stdout
      -q, --quiet           suppress most diagnostic messages
      -v, --verbose         increase diagnostic messages

    NOTE: no security measures are implemented. Anyone can remotely connect to
    this service over the network. Only one connection at once, per port, is
    supported. When the connection is terminated, it waits for the next connect.

Requirements:

- Python (>= 2.4)
- python-avahi
- python-dbus
- python-serial (>= 2.5)

Installation as daemon:

- Copy the script ``port_publisher.py`` to ``/usr/local/bin``.
- Copy the script ``port_publisher.sh`` to ``/etc/init.d``.
- Add links to the runlevels using ``update-rc.d port_publisher.sh defaults 99``
- That's it :-) the service will be started on next reboot. Alternatively run
  ``invoke-rc.d port_publisher.sh start`` as root.

.. versionadded:: 2.5 new example

port_publisher.py_
    Multi-port TCP/IP-serial converter (RFC 2217) for POSIX environments.

port_publisher.sh_
    Example init.d script.

.. _port_publisher.py: https://github.com/pyserial/pyserial/blob/master/examples/port_publisher.py
.. _port_publisher.sh: https://github.com/pyserial/pyserial/blob/master/examples/port_publisher.sh


wxPython examples
=================
A simple terminal application for wxPython and a flexible serial port
configuration dialog are shown here.

wxTerminal.py_
    A simple terminal application. Note that the length of the buffer is
    limited by wx and it may suddenly stop displaying new input.

wxTerminal.wxg_
    A wxGlade design file for the terminal application.

wxSerialConfigDialog.py_
    A flexible serial port configuration dialog.

wxSerialConfigDialog.wxg_
    The wxGlade design file for the configuration dialog.

setup-wxTerminal-py2exe.py_
    A py2exe setup script to package the terminal application.

.. _wxTerminal.py: https://github.com/pyserial/pyserial/blob/master/examples/wxTerminal.py
.. _wxTerminal.wxg: https://github.com/pyserial/pyserial/blob/master/examples/wxTerminal.wxg
.. _wxSerialConfigDialog.py: https://github.com/pyserial/pyserial/blob/master/examples/wxSerialConfigDialog.py
.. _wxSerialConfigDialog.wxg: https://github.com/pyserial/pyserial/blob/master/examples/wxSerialConfigDialog.wxg
.. _setup-wxTerminal-py2exe.py: https://github.com/pyserial/pyserial/blob/master/examples/setup-wxTerminal-py2exe.py



Unit tests
==========
The project uses a number of unit test to verify the functionality. They all
need a loop back connector. The scripts itself contain more information. All
test scripts are contained in the directory ``test``.

The tests can be run using tox:

..  code-block::

    python -m pip install tox
    tox

The unit tests are performed on port ``loop://`` unless a different device
name or URL is given on the command line to ``run_all_tests.py`` (``sys.argv[1]``). e.g. to run the
test on an attached USB-serial converter ``hwgrep://USB`` could be used or
the actual name such as ``/dev/ttyUSB0`` or ``COM1`` (depending on platform).

run_all_tests.py_
    Collect all tests from all ``test*`` files and run them. By default, the
    ``loop://`` device is used.

test.py_
    Basic tests (binary capabilities, timeout, control lines).

test_advanced.py_
    Test more advanced features (properties).

test_high_load.py_
    Tests involving sending a lot of data.

test_readline.py_
    Tests involving ``readline``.

test_iolib.py_
    Tests involving the :mod:`io` library. Only available for Python 2.6 and
    newer.

test_url.py_
    Tests involving the :ref:`URL <URLs>` feature.

.. _run_all_tests.py:  https://github.com/pyserial/pyserial/blob/master/test/run_all_tests.py
.. _test.py:           https://github.com/pyserial/pyserial/blob/master/test/test.py
.. _test_advanced.py:  https://github.com/pyserial/pyserial/blob/master/test/test_advanced.py
.. _test_high_load.py: https://github.com/pyserial/pyserial/blob/master/test/test_high_load.py
.. _test_readline.py:  https://github.com/pyserial/pyserial/blob/master/test/test_readline.py
.. _test_iolib.py:     https://github.com/pyserial/pyserial/blob/master/test/test_iolib.py
.. _test_url.py:       https://github.com/pyserial/pyserial/blob/master/test/test_url.py
