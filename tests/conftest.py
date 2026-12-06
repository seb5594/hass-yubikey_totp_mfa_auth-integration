"""Make the repository root importable across the Home Assistant test matrix."""

import importlib
import sys
from pathlib import Path

ROOT = str(Path(__file__).resolve().parents[1])
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

CUSTOM_COMPONENTS = str(Path(ROOT) / "custom_components")
package = importlib.import_module("custom_components")
if CUSTOM_COMPONENTS not in package.__path__:
    package.__path__.append(CUSTOM_COMPONENTS)
