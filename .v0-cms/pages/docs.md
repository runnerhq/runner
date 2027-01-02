---
title: Getting started
status: published
---
Start on a computer you control with a project you trust. Back up important files and use a separate account with only the access the job needs.

## Install Runner

Choose the matching download from [GitHub releases](https://github.com/runnerhq/runner/releases). Follow the [installation instructions](https://github.com/runnerhq/runner#installation) for that version. On Linux, check that the system can limit resources using cgroups v2. On Apple silicon, follow the [macOS guide](https://github.com/runnerhq/runner/blob/main/docs/macos.md).

Windows can run jobs directly with runner.exe. For Linux jobs, WSL2 is a Linux environment inside Windows. See the [Windows instructions](https://github.com/runnerhq/runner/blob/main/docs/windows.md). A paired installation counts once.

## Connect a project

Use the repository’s instructions for **runner init** to select your organization and project. Keep credentials private. Run **runner doctor** to check your setup, **runner start** to start accepting work and **runner dashboard** to see local activity. Try a trusted build or automated test. In [Machines](/machines), open a running workspace for a sandboxed terminal, browser automation or desktop use. Check Screen Elements for readable controls when supported. Use Task groups in [Runs](/runs?tab=groups) to follow parallel tasks.

## Connect a spare computer or rented server

Enable SSH, an encrypted way to use the remote computer. Verify its identity with the owner or provider before signing in. Install Runner there, choose one computer as the coordinator and follow the [fleet setup instructions](https://github.com/runnerhq/runner) to register the worker with that coordinator. Check that it appears in the fleet before assigning jobs. Use an encrypted tunnel rather than sending credentials over plain HTTP. Keep management ports off the public internet.

<h2 id="connect-the-web-app">Connect the web app</h2>

Set NEXT_PUBLIC_RUNNER_API_URL to the trusted HTTPS origin of your Runner service before building the frontend. Do not include credentials. The service must accept requests from this site and provide a secure, browser-managed session cookie. The web app checks identity at /api/v1/whoami. A local dashboard session on a different host does not automatically sign you in here. Account and billing services need separate backend support.

Review [security limits](/security) and the [full technical reference](https://github.com/runnerhq/runner) before accepting automated work.
