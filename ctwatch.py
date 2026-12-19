#!/usr/bin/env python3
import sys

from ctwatchlib.common import log
from ctwatchlib.config import Config
from ctwatchlib.core import run
from ctwatchlib.errors import CtwatchError


def main():
    try:
        run(Config.from_env())
    except CtwatchError as e:
        log(f"ERROR: {e}")
        return 1
    except KeyboardInterrupt:
        return 130
    return 0


if __name__ == "__main__":
    sys.exit(main())
