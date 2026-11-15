"""Lets `python -m pasteval` behave like the `pasteval` command."""

import sys

from pasteval.cli import main

if __name__ == "__main__":
    sys.exit(main())
