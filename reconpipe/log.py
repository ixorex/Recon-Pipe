"""Logging setup with -v / -vv / -vvv verbosity levels, rendered via rich."""

from __future__ import annotations

import logging
from pathlib import Path

from rich.console import Console
from rich.logging import RichHandler

console = Console(stderr=True)
log = logging.getLogger("reconpipe")

TRACE = 5
logging.addLevelName(TRACE, "TRACE")


def setup_logging(verbosity: int, logfile: str | None = None) -> None:
    """0 = warnings, 1 = info, 2 = debug, 3+ = trace (incl. aiohttp internals)."""
    level = {0: logging.WARNING, 1: logging.INFO, 2: logging.DEBUG}.get(verbosity, TRACE)
    handlers: list[logging.Handler] = [
        RichHandler(console=console, show_path=verbosity >= 3, rich_tracebacks=True, markup=False)
    ]
    if logfile:
        Path(logfile).parent.mkdir(parents=True, exist_ok=True)
        fh = logging.FileHandler(logfile, encoding="utf-8")
        try:
            Path(logfile).chmod(0o600)  # logs contain target URLs and findings
        except OSError:
            pass
        fh.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
        handlers.append(fh)
    logging.basicConfig(level=level, format="%(message)s", handlers=handlers, force=True)
    log.setLevel(level)
    # Keep third-party noise down unless -vvv
    for noisy in ("asyncio", "aiohttp", "urllib3"):
        logging.getLogger(noisy).setLevel(logging.DEBUG if verbosity >= 3 else logging.WARNING)
