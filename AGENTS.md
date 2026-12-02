# Sandbox Computer

Read README.md, docs/work.md and the relevant contracts before changing behavior.
This is an early preview; distinguish implemented APIs, declared capabilities,
actual live evidence and open work. Preserve useful work and unrelated host state.

Follow current Amplifier Smart Tools/Creator and Amplifier Converge guidance.
The library owns every capability and its help; CLI and optional adapters add no
domain logic. Deterministic commands require no model credentials. Never present
a full-access model adapter as constrained planning.

Use Python 3.13 and uv: `uv sync --frozen`, `uv run pytest`, and
`uv run prek run --all-files`. Stage new files before hooks so they are checked.
Keep help under each capability's packaged skills/ folder. Update lib.py, CLI,
capability registry, docs and tests together. Never treat fake-provider tests as
live qualification. Verify installed artifacts from outside the source tree.

Use codex/ branches and pull requests for ongoing updates. Keep the default
branch usable. Publish only reviewed, sanitized source/docs/site assets; exclude
private archives, development environments, state registries, guest credentials,
control URLs, VM disks and operating-system media. Original private exports and
local history are preserved outside the public publication tree.
