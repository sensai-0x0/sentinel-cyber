"""Entry point for `python -m sentinel_config`."""

from __future__ import annotations

import sys

from sentinel_config.cli import main

if __name__ == "__main__":
    sys.exit(main())
