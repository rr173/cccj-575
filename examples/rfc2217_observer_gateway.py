#!/usr/bin/env python
#
# RFC 2217 gateway for one serial port with an independent observer seat.
#
# This file is part of pySerial. https://github.com/pyserial/pyserial
# SPDX-License-Identifier:    BSD-3-Clause
"""\
Serve one serial port over RFC 2217 and let a separate read-only connection
watch what really happened at the port.

The control port accepts one RFC 2217 controller at a time.  The observer
port accepts any number of connections; each receives newline-delimited JSON
records with the control session number, the bytes handed to the serial port
and the baud rate for those bytes, baud rate results, bytes received from the
instrument and the reason a control connection ended.

Pass ``--audit-dir DIR`` to additionally keep a crash-safe local audit
library with stable record positions, sealed review numbers and history
trimming (see ``python -m serial.audit --help``).

The serial port is opened with the baud rate given on the command line and is
not reset when a controller disconnects.
"""

import os
import sys

# Prefer the repository copy when this example is run from a source checkout.
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from serial.rfc2217_observer import main  # noqa: E402


if __name__ == '__main__':
    sys.exit(main())
