# VM engine terminology and compatibility

Use **VM engine** for QEMU, Tart and built-in Windows Sandbox. Use **AI provider**
for a model service. A *host* is your computer; a *guest* is the test computer.
Commands call a protected starting image a *baseline* and a working copy an *instance*.

New integrations use `sandbox-computer engines`, `lib.engines`,
`sandbox_computer.engines`, `EngineFacts`, `QemuEngine` and `TartEngine`.
JSON output and schemas use `engine`, `engine_image`, `engine_version`,
`engine_discovery` and `preferred_engines`.

## Existing integrations and saved work

The former `providers` command remains a hidden alias, including its help. The
former `lib.providers`, engine class names, package imports and input field names
remain compatibility entry points. New examples and discovery use the new names.
Inputs containing both an old and new field name are rejected, even when equal.
Do not supply both.

Private registry serialization retains its established field names. Approval
hashes, onboarding/measurement fingerprints, launch identities, process receipt
filenames and stable named error codes retain their original representation.
This avoids changing the meaning of an existing retry or invalidating a saved
session merely because the terminology changed. Registry format remains 8.
Public JSON results use the new names; update consumers that read output keys.

Three network-runtime source files retain their exact earlier bytes because their
hashes participate in saved-session compatibility. Their remaining internal legacy
names are intentional. Legacy import shims resolve to the same modules, including
the network gateway used by existing sessions. Their restrictions are unchanged.

Dated verification JSON, historical agreements, published tags/releases and private
source exports retain their original vocabulary and observations. They are records
of what was tested then, not examples of the current naming convention. Redirect
stubs preserve older guide links. These are compatibility exceptions, not a second
term for a VM engine in current user guidance.
