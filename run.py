#!/usr/bin/env python3
"""One-command entry point:  python3 run.py [demo|audit FILE|serve|examples]

No installation, no dependencies — Python 3.10+ standard library only.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from auditor.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
