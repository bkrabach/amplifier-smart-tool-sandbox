# Plan your first test

Sandbox Computer lets you try software in a separate test computer. Keep a failed
install to investigate, reuse a useful starting image, or discard the test copy.
Your everyday computer runs the test computer; we call it the **host**.

This is an early command-line preview for people comfortable with technical setup,
or working with a technical teammate. There is no graphical setup app yet.
Installation alone does not download an operating system or create a computer.

## Choose a task

| You want to… | Start here | What to expect |
|---|---|---|
| Quickly check an app on a clean Windows desktop | [Built-in Windows Sandbox](windows-sandbox.md) | Eligible Windows editions only. Easiest when the optional feature is already working; enabling it may require a restart. Closing discards everything. |
| Test a Mac app | [Tart setup](engines.md#tart-on-apple-silicon-macos) | An eligible Apple Silicon Mac, Tart and Apple-authorized media. The checked workflow includes Firefox and saving an open session. |
| Test Linux or Windows on a Linux computer | [QEMU setup](engines.md#qemu-on-linux-or-macos) | QEMU, enough disk and memory, eligible OS media and an initial image setup. See which host/guest combinations have passed. |
| Let an AI work in a test computer | [AI tasks](tasks.md) | A specially prepared Linux image, explicit permissions and your AI provider account. API charges may apply. |

[Compare all options](options.md) before preparing a large image. Having an engine
installed does not mean your intended combination has been tested.

## Install and inspect

Install [Python 3.13+](https://www.python.org/downloads/) and
[uv](https://docs.astral.sh/uv/getting-started/installation/), then run:

```bash
uv tool install git+https://github.com/bkrabach/amplifier-smart-tool-sandbox
sandbox-computer discover
sandbox-computer engines
sandbox-computer --help
```

These commands return text or JSON. They need no AI account and create no test
computer. `engines` reports available VM software and its limitations. It does not
install that software, enable a Windows feature or accept a license for you.

## Prepare a starting image

A **base image** (called a *baseline* in commands) is the protected starting point
for copies. Choose the preparation level that matches your question:

- **First boot:** the operating system has not been set up for a user yet.
- **Minimally onboarded:** initial account and desktop setup are complete.
- **Prepared:** test tools or applications have already been installed.

To find missing dependencies in a new-user install, start with a clean image.
A prepared image can hide exactly the problem you are trying to find. Images can
contain accounts and personal data; keep them private.

The technical [launch walkthrough](02-cli.md#request-to-local-environment) explains
image import, licensing approval, selection and creation. The engine guide lists
the software and media you need. Built-in Windows Sandbox creates its own temporary
desktop and follows its [separate guide](windows-sandbox.md#preview-api).

## Finish deliberately

- **Discard** removes the test copy and its changes.
- **Keep** leaves the test available for investigation.
- **Stop** keeps its disk but closes the running session; starting again boots the OS.
- **Save session** keeps running memory as well as the disk and frees the engine's
  running resources. It needs a compatible engine and configuration to reopen.

Saving a session is available only on checked supporting paths. Windows Sandbox
cannot keep a session after it closes, capture a reusable image or save running
memory. The tool reports unsupported operations explicitly.

Test computers start offline. Do not assume this preview is suitable for running
malware: [security limits](../SECURITY.md) and [task permissions](profiles.md) remain
explicit. [All guides](README.md) include the developer references when you need them.
