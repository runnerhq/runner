---
title: Security and isolation
status: published
---
Keep builds, automated tests, sandboxed terminals and parallel assistant tasks separate from personal files. A live browser or desktop session can reveal private content through the screen and readable elements. Review permissions before handing control to an assistant. Use a dedicated computer for untrusted jobs. A temporary workspace separates files, but running a normal process does not protect everything that account can access.

## Choose the right boundary

Linux can isolate files and processes, and supported systems can use a separate lightweight virtual machine. macOS uses system restrictions called Seatbelt. Native Windows uses AppContainer, and may fall back to reduced permissions outside strict mode. Windows can use Linux isolation through WSL2. Neither native Windows nor macOS provides the Linux Firecracker virtual machine option.

## Limit network access

Restrict outgoing connections to the destinations jobs need. Block access to private networks unless required. Enforcement varies by operating system, job type and permissions. Check actual access on each device before relying on it.

## Protect the controls

The dashboard listens on the local computer by default. Keep it private. Require authentication, restrict who can make changes and use an encrypted connection for remote access. Never put keys in links or build output.

[Read the security policy](https://github.com/runnerhq/runner/blob/main/SECURITY.md)
