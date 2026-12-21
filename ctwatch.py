#!/usr/bin/env python3
import argparse
import sys

from ctwatchlib.common import error, set_verbose
from ctwatchlib.config import Config
from ctwatchlib.core import run
from ctwatchlib.errors import CtwatchError


def _parse_args(argv=None):
    parser = argparse.ArgumentParser(description="CT log monitor")
    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="show progress logs (warnings and errors are always shown)",
    )
    return parser.parse_args(argv)


def main(argv=None):
    args = _parse_args(argv)
    set_verbose(args.verbose)
    try:
        run(Config.from_env())
    except CtwatchError as e:
        error(e)
        return 1
    except KeyboardInterrupt:
        return 130
    return 0


if __name__ == "__main__":
    sys.exit(main())
