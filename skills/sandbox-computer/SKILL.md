---
name: sandbox-computer
description: >-
  Try software in separate test computers and manage disposable sessions. Drive it from the command line as `sandbox-computer`, or from Python through
  `sandbox_computer.lib`. Triggers on "sandbox-computer".
metadata:
  version: "0.21.0"
  repository: https://github.com/bkrabach/amplifier-smart-tool-sandbox
---

# Using sandbox-computer

Try software in separate test computers and manage disposable sessions.

## Install

This is an early preview. Read the repository verification matrix and packaged help before using managed guests.

```bash
# as a CLI
uv tool install git+https://github.com/bkrabach/amplifier-smart-tool-sandbox

# as a library, from another project
uv add "sandbox-computer @ git+https://github.com/bkrabach/amplifier-smart-tool-sandbox"

# once, without installing
uvx --from git+https://github.com/bkrabach/amplifier-smart-tool-sandbox sandbox-computer --help
```
## Use it

Run `sandbox-computer --help`. It prints the tool's skill: when to use it, every capability, sharp
edges, and which files to read. Follow it. Then read the capability's own skill with
`sandbox-computer <command> --help` before calling it: it carries the arguments, a worked
invocation, and the result. Never work from memory.

## Keep it current

Keep the tool up to date for the user by default if the permission mode allows it using `uv tool upgrade sandbox-computer`.
Keep the skill up to date for the user with `npx skills update sandbox-computer`, adding `-g` for global installs.
Do not try to get around restrictions or operate against the user's preferences to update tools (or skills).
