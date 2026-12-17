"""Entrypoint for `python -m v2scaner`."""

from __future__ import annotations

import asyncio
import logging

from v2scaner.config import ScannerConfig
from v2scaner.web import serve_forever


def main() -> None:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )
    cfg = ScannerConfig.load()
    asyncio.run(serve_forever(cfg))


if __name__ == "__main__":
    main()
