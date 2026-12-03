"""Legacy import alias; use sandbox_computer.engines.network_stream."""

import importlib
import sys

from sandbox_computer.engines.network_stream import Multiplexer as Multiplexer

sys.modules[__name__] = importlib.import_module("sandbox_computer.engines.network_stream")
