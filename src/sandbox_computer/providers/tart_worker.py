"""Legacy import alias; use sandbox_computer.engines.tart_worker."""

import importlib
import sys

if __name__ == "__main__":
    from sandbox_computer.engines.tart_worker import main

    raise SystemExit(main())

sys.modules[__name__] = importlib.import_module("sandbox_computer.engines.tart_worker")
