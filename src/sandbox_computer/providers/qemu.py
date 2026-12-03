"""Legacy import alias; use sandbox_computer.engines.qemu."""

import importlib
import sys

sys.modules[__name__] = importlib.import_module("sandbox_computer.engines.qemu")
