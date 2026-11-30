"""Tests against a real Binary Ninja installation (run: python -m pytest tests_real, with Binary Ninja's
python directory on PYTHONPATH). They are skipped when the real binaryninja module, a license for headless
use or the Windows platforms are missing; tests/ always runs against the stub instead."""

import os
import sys

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)
