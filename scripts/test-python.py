#!/usr/bin/env python3
"""Run owned collector fixtures with stdlib unittest; no SDK, network or device required."""
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "python"))
suite = unittest.defaultTestLoader.discover(str(ROOT / "tests/python"), pattern="test_*.py")
result = unittest.TextTestRunner(verbosity=2).run(suite)
raise SystemExit(0 if result.wasSuccessful() else 1)
