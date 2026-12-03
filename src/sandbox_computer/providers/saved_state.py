"""Legacy import alias; use sandbox_computer.engines.saved_state."""

import importlib
import sys

sys.modules[__name__] = importlib.import_module("sandbox_computer.engines.saved_state")
