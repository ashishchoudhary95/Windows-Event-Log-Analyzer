"""Pytest configuration: make the project's top-level modules importable.

The application modules (models, parsers, detections, ...) live at the project
root rather than in an installed package, so we put the root on sys.path before
tests import them. This also makes `tests.conftest` helpers importable.
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
