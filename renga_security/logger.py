"""Structured security & audit logging module (GOST R 56939-2024 pp. 5.18, 5.20)."""

from __future__ import annotations

import logging
import sys
from pathlib import Path

DEFAULT_LOG_PATH = Path("security_audit.log")


def setup_logger(log_path: Path | str = DEFAULT_LOG_PATH, verbose: bool = True) -> logging.Logger:
    """Configure UTF-8 file + console logger without duplicate handlers."""
    logger = logging.getLogger("renga_security")
    logger.setLevel(logging.DEBUG)
    logger.propagate = False

    resolved_path = Path(log_path).resolve()
    resolved_path.parent.mkdir(parents=True, exist_ok=True)

    # Rebuild handlers cleanly if target log file changed or not yet configured
    for handler in list(logger.handlers):
        handler.close()
        logger.removeHandler(handler)

    file_formatter = logging.Formatter(
        fmt="%(asctime)s | %(levelname)-8s | %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%S%z",
    )
    file_handler = logging.FileHandler(resolved_path, mode="a", encoding="utf-8")
    file_handler.setLevel(logging.DEBUG)
    file_handler.setFormatter(file_formatter)
    logger.addHandler(file_handler)

    if verbose:
        # Ensure UTF-8 friendly console output on Windows
        if hasattr(sys.stdout, "reconfigure"):
            try:
                sys.stdout.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass
        console_formatter = logging.Formatter(fmt="[%(levelname)s] %(message)s")
        console_handler = logging.StreamHandler(sys.stdout)
        console_handler.setLevel(logging.INFO)
        console_handler.setFormatter(console_formatter)
        logger.addHandler(console_handler)

    return logger


def close_logger(logger: logging.Logger | None = None) -> None:
    """Close and detach all handlers (prevents Windows WinError 32 file locks in temporary directories)."""
    target = logger or logging.getLogger("renga_security")
    for handler in list(target.handlers):
        try:
            handler.flush()
            handler.close()
        finally:
            target.removeHandler(handler)

