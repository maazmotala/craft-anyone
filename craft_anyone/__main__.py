"""Allow running `python -m craft_anyone`."""

import sys

from .cli import main

if __name__ == "__main__":
    sys.exit(main())
