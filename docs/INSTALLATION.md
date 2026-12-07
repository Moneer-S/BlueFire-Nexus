# Installation

How to get BlueFire Nexus running: look at the current source with Docker, or install a published package, then open the app in your browser.

BlueFire Nexus requires 64-bit Python 3.10 or newer with its `venv` module and pip, a compatible
desktop operating system/architecture, and a local browser. On Debian and Ubuntu,
`python3 -m venv` works only once the package `python3-venv` is installed
(`sudo apt install python3-venv`). The 3.0.0-rc2 wheels target Windows x86-64, Linux
x86-64, Intel macOS, and Apple Silicon. Each wheel includes the application, browser interface,
example experiments, and packaged runner. You do not need a source checkout, Node.js, Rust, or
frontend build tools.

## Look at the current source with Docker

To look at the current source with Docker and no Python of your own, clone this repository, run `docker compose up app`, and open the address it prints. It needs:

- Docker with Compose 2.24 or newer: [`compose.yaml`](../compose.yaml) has an optional `env_file` entry, which Compose reads from that version on.
- For the first start, a connection to Docker Hub and to the Python Package Index: the build pulls `python:3.12-slim` and installs the app's dependencies with pip.
- On Docker Desktop, version 4.34 or newer, signed in to a Docker account, with **Enable host networking** switched on ([Docker's steps](https://docs.docker.com/engine/network/drivers/host/)). The app accepts connections from this machine only, so its container shares the host's network. Docker Engine on Linux needs no setting for that.

The address and its code work once, within five minutes of the start. For a fresh pair, stop the app and run the command again; or run `docker compose restart app`, then `docker compose logs --since 1m app`, and open the last `BlueFire local console` address it shows. [`compose.yaml`](../compose.yaml) says where your saved work is kept and what to set when the container's user cannot read your clone.

CI starts the app this way on a GitHub-hosted Ubuntu runner, in the job `one-command start` of [the app workflow](../.github/workflows/app.yml). It does not test Docker Desktop.

<a id="download-the-candidate"></a>
## Download the prerelease

Download `SHA256SUMS` and the matching wheel from the published [3.0.0-rc2 GitHub release](https://github.com/Moneer-S/BlueFire-Nexus/releases/tag/v3.0.0-rc2). The links below download the exact platform asset. Changes made to the interface after that release are not in the published wheels.

| Computer | Wheel |
|---|---|
| Windows x86-64 | [`bluefire_nexus-3.0.0rc2-py3-none-win_amd64.whl`](https://github.com/Moneer-S/BlueFire-Nexus/releases/download/v3.0.0-rc2/bluefire_nexus-3.0.0rc2-py3-none-win_amd64.whl) |
| Linux x86-64 | [`bluefire_nexus-3.0.0rc2-py3-none-linux_x86_64.whl`](https://github.com/Moneer-S/BlueFire-Nexus/releases/download/v3.0.0-rc2/bluefire_nexus-3.0.0rc2-py3-none-linux_x86_64.whl) |
| macOS Intel | [`bluefire_nexus-3.0.0rc2-py3-none-macosx_11_0_x86_64.whl`](https://github.com/Moneer-S/BlueFire-Nexus/releases/download/v3.0.0-rc2/bluefire_nexus-3.0.0rc2-py3-none-macosx_11_0_x86_64.whl) |
| macOS Apple Silicon | [`bluefire_nexus-3.0.0rc2-py3-none-macosx_11_0_arm64.whl`](https://github.com/Moneer-S/BlueFire-Nexus/releases/download/v3.0.0-rc2/bluefire_nexus-3.0.0rc2-py3-none-macosx_11_0_arm64.whl) |

For published release assets, [`SHA256SUMS`](https://github.com/Moneer-S/BlueFire-Nexus/releases/download/v3.0.0-rc2/SHA256SUMS) has one digest paired with each exact wheel
filename. Calculate the matching wheel's SHA-256 and compare it with the row carrying that
exact filename: use `Get-FileHash <wheel> -Algorithm SHA256` in PowerShell, `sha256sum <wheel>` on Linux, or
`shasum -a 256 <wheel>` on macOS. These unsigned checksums detect an asset mismatch; they do
not independently attest publisher identity. Do not use an Intel wheel on Apple Silicon or
vice versa. The `macosx_11_0` wheel tag is a compatibility tag, not evidence that every macOS
11 or newer version was validated. Hosted native smoke coverage is on Intel macOS 15 and Apple
Silicon macOS 26; check requirements for the particular method and local OS.

### Separate development-build option

The tests workflow named below was removed from the repository with the rest of the heavy test
matrix, and the last commit that holds it is `ebe5a9bf`, so no later commit has a
development-build artifact.

For a development build, use the [tests workflow](https://github.com/Moneer-S/BlueFire-Nexus/actions/workflows/tests.yml) and choose a successful run for the exact source commit you want to install. Download the wheel artifact from that run; do not use an artifact from another commit. GitHub may require sign-in to download CI artifacts. Development-build artifacts are separate from the published RC2 release and do not use its `SHA256SUMS`. UI changes from a development artifact are not part of the published RC2 wheels.

Create a `bluefire-v3` directory with a `wheels` subdirectory, and put `SHA256SUMS` in
`bluefire-v3` for release assets. A GitHub release link downloads the wheel directly: move that
intact `.whl` into `bluefire-v3/wheels`. A development-build CI artifact downloads as a ZIP:
extract that archive, locate the matching `.whl` inside its nested folders, and move the intact
wheel into the same `wheels` subdirectory. Do not extract the `.whl` itself. The published
`SHA256SUMS` applies only to release assets, not development-build artifacts. Open a terminal in
`bluefire-v3` and run the commands below.

## Install and open

Open a terminal in that `bluefire-v3` directory. On Windows PowerShell:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install .\wheels\bluefire_nexus-3.0.0rc2-py3-none-win_amd64.whl
.\.venv\Scripts\bluefire.exe --runs-dir (Join-Path $PWD 'workspace') ui
```

On Linux:

```bash
python3 -m venv .venv
.venv/bin/python -m pip install ./wheels/bluefire_nexus-3.0.0rc2-py3-none-linux_x86_64.whl
.venv/bin/bluefire --runs-dir "$PWD/workspace" ui
```

On Intel macOS:

```bash
python3 -m venv .venv
.venv/bin/python -m pip install ./wheels/bluefire_nexus-3.0.0rc2-py3-none-macosx_11_0_x86_64.whl
.venv/bin/bluefire --runs-dir "$PWD/workspace" ui
```

On Apple Silicon:

```bash
python3 -m venv .venv
.venv/bin/python -m pip install ./wheels/bluefire_nexus-3.0.0rc2-py3-none-macosx_11_0_arm64.whl
.venv/bin/bluefire --runs-dir "$PWD/workspace" ui
```

Keep the virtual environment and saved workspace in separate directories. Reuse the same
absolute workspace path when restarting the same installation.

Normal operation does not require a source checkout or developer dependencies. Package installation
resolves runtime dependencies: pip downloads PyYAML, cryptography and PyNaCl, tomli on Python 3.10,
and what those need from the Python Package Index. So the install command needs a connection to
it, or `--no-index --find-links <folder>` with a folder that already holds those wheels. The
`[dev]` extra is for source development only, as described in [Development](DEVELOPMENT.md).

## First browser session

The launcher opens your default browser when the loopback listener is ready and prints a
one-time connection code in the terminal. Enter that code in the browser. If the browser does
not open, visit the local console address printed in the terminal and enter the code. For a
manual launch, add `--no-browser` to the end of the launch command above, for example
`.venv/bin/bluefire --runs-dir "$PWD/workspace" ui --no-browser`;
this prints a one-use URL containing the connection capability. Treat both the code and that
URL as credentials and do not share or log them. Keep the launching terminal running; closing
the browser tab does not stop the service.

The launcher opens your browser without passing it a credential. A session belongs to its
browser tab and exact local address, including the port; sharing the plain console address does
not share access. The URL that `--no-browser` prints is different: it holds the connection code,
so until it has been used, or five minutes have passed since the launch, whoever opens it first
gets the session. Relaunch BlueFire for a fresh code after the session expires.

Start in **Experiments**, open a packaged experiment or create one, then inspect it in **Build**.
Choose **Simulate** to preview the steps without performing their actions, or **Execute** to run
them after setting up a compatible runner and reviewing the plan.
Save a version after editing. For a preview, choose **Runs > Review new run**, select
**Simulate**, AI **Off** and **Local simulation**, run preflight and submit the Simulate job.
Inspect its saved result. Simulate needs neither a runner nor a model account and is optional;
for real effects, continue with **Prepare Execute** below. Follow the
[operator guide](OPERATOR_GUIDE.md) for the current UI walkthrough.
See [running an experiment](OPERATOR_GUIDE.md) and
[the disposable Linux lab](PREPARED_LINUX_LAB.md) for setup.

The default listener is `127.0.0.1:8765` and is for local use, not a remote service. Do not
expose it through a network bind, tunnel, or proxy. The connection code is exchanged once for a
session of one browser tab at that exact address; the service does not check which user of the
computer presents the code. Saved versions, rules, jobs, and run bundles use the directory named
by `--runs-dir`; changing that path opens a different workspace. Unsaved drafts live in the
browser and are not included in the workspace backup unless you save or export them.

## Prepare Execute

Execute additionally needs a compatible packaged native artifact and private local enrollment.
Use **Runs > Review new run** to select the Execute profile and scope, resolve runner readiness,
then inspect preflight and the fresh one-time approval. Opening this review does not run actions.
See the [operator guide](OPERATOR_GUIDE.md) before proceeding.

The equivalent runner setup commands use the same workspace and an explicitly selected profile
(replace `PROFILE_ID` with the profile you reviewed). The UI command keeps its terminal, so run
them in a second terminal opened in the same `bluefire-v3` directory. On Linux and macOS:

```bash
.venv/bin/bluefire --runs-dir "$PWD/workspace" runner bootstrap --profile PROFILE_ID
.venv/bin/bluefire --runs-dir "$PWD/workspace" runner start --profile PROFILE_ID
.venv/bin/bluefire --runs-dir "$PWD/workspace" runner status --profile PROFILE_ID
```

On Windows PowerShell, start each command with
`.\.venv\Scripts\bluefire.exe --runs-dir (Join-Path $PWD 'workspace')` instead.

Bootstrap verifies the packaged runner manifest and digest, installs it under the private
per-user BlueFire root, and creates local trust. It does not install an administrator service.

## Platform packages

The hosted checks that this page describes ran in the tests workflow, which was removed from the
repository with the rest of the heavy test matrix; the last commit that holds it is `ebe5a9bf`.

Use only a wheel whose platform and architecture match the host. Windows hosted CI on Server
2025 checks generated process-tree cancellation; this is not Windows 11 or effective-access
validation. Hosted macOS 15 Intel and macOS 26 Apple Silicon wheel smoke checks run an installed
packaged native runner through a generated fixture, discovery, and receipt-bound cleanup. On
Apple Silicon, the file-access check is protocol/ABI-only and reports that it did not perform
live file access; it does not prove effective access. These checks are not customer-machine
validation. Native action support varies by method and platform; installing a wheel does not
make every action available. A missing compatible artifact remains an unavailable readiness
result. Generated fixtures and hosted CI do not establish Active Directory or AWS validation.
S3 audit dispatch remains gated by `DISPATCH_RELEASED = false`.

## Upgrade or remove

Finish or stop active jobs and confirm cleanup, stop the managed runner, then stop the UI in its
launching terminal before replacing the package. Keep a backup of the complete workspace while
the service is stopped. The wheel and Python virtual environment are separate from that
workspace, which contains the product database and run bundles. Unsaved browser drafts are
separate; save or export them before replacing the environment if they matter.

A development wheel of the tests workflow has the version of the commit it was built from:
`0.1.0` before `0196828d` (1 September 2026), `3.0.0` from that commit on, and `3.0.0rc2`, the
RC2 wheel's version, from `abd476c8` (22 October 2026) on.
Install RC2 into a new virtual environment and keep the old development environment available
until you have checked the candidate. Stop the service before changing environments. Launch
RC2 with the same absolute `--runs-dir` only when you intend it to open that workspace. For an
isolated trial, use a copy: RC2 may migrate saved data, so do not assume the older development
build can reopen a workspace after RC2 has opened it. A different `--runs-dir` is a different
workspace; it does not replace or merge the original. Reopen saved experiments and run history
to confirm the selected workspace.

Before the next Execute session, open **Runners** and select the intended profile. With the
runner stopped, choose **Review runner upgrade**, inspect the current and candidate artifacts
and retained-history summary, then choose **Apply reviewed runner upgrade**. The review also
shows **Recovery after restart**. If it is **Not verified**, finish the upgrade before restarting
the lab or computer. If recovery is verified and an upgrade is interrupted, reopen **Runners**
and request a fresh review of the retained state before applying recovery.
The upgrade preserves enrollment, the sandbox,
completed execution history and durable results; it does not approve an experiment.

If review is refused, keep the runner stopped and address the reported blocker before requesting
a fresh review. Do not delete history or pending recovery records to make bootstrap succeed.
Remove disposable lab state only through its receipt-bound cleanup workflow. See
[Runner deployment](RUNNER_DEPLOYMENT.md).
