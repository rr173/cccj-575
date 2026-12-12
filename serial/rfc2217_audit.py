#! /usr/bin/env python
#
# Compatibility entry point for the RFC 2217 observer audit library.
#
# The implementation lives in :mod:`serial.audit`; this module provides a
# feature-specific import path and ``python -m serial.rfc2217_audit``.
#
# This file is part of pySerial. https://github.com/pyserial/pyserial
# SPDX-License-Identifier:    BSD-3-Clause

from __future__ import absolute_import

from serial.audit import (  # noqa: F401
    AuditStore,
    AuditLog,
    AuditLogger,
    AuditLibrary,
    AuditDatabase,
    ReviewReader,
    AuditError,
    AuditClosedError,
    InvalidPositionError,
    InvalidReviewCursorError,
    HistoryExpiredError,
    ReviewNotFoundError,
    directory_disk_usage,
    cli_main,
    main,
)

__all__ = [
    'AuditStore',
    'AuditLog',
    'AuditLogger',
    'AuditLibrary',
    'AuditDatabase',
    'ReviewReader',
    'AuditError',
    'AuditClosedError',
    'InvalidPositionError',
    'InvalidReviewCursorError',
    'HistoryExpiredError',
    'ReviewNotFoundError',
    'directory_disk_usage',
    'main',
    'cli_main',
]


if __name__ == '__main__':  # pragma: no cover
    raise SystemExit(main())
