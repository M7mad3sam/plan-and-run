# Windows support (Native Windows & WSL2)

## Native Windows execution (Foreground & Unattended Background)

Native Windows Node.js execution (Node.js 22.13+, Git for Windows, authenticated Codex CLI, built-in Windows PowerShell 5.1 in `FullLanguage` mode) supports both foreground and unattended background legacy-mode workflows (`preflight`, `dry-run`, `start`, `resume`, `launch`, `status`, `logs`, `stop`, `host-check`, `runtime-prepare`, `runtime-apply`) and `npm run demo` with zero npm dependencies:

- **Process containment:** Workers and automatic host-check helpers are launched suspended inside owned Win32 Job Objects (`CreateProcessW` with `PROC_THREAD_ATTRIBUTE_JOB_LIST` + `CREATE_SUSPENDED` + `PROC_THREAD_ATTRIBUTE_HANDLE_LIST`, `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, no breakaway). Containment and birth identities for both the worker leader (`worker_pid` / `worker_process_identity`) and the Job Object host (`worker_host_pid` / `worker_host_process_identity`) are verified and persisted to `runner.lock` before resuming execution. Even if a supervisor crashes after the worker leader exits while grandchildren are still being terminated, stale-lock recovery refuses replacement until the Job Object host has finished verifying `ActiveProcesses === 0` and exited. Failures fail closed without falling back to `taskkill` or unmanaged execution.
- **Unattended background control:** `launch` preflights the selected range and detaches an owned background controller (`windowsHide: true`, closed stdio safe) with persisted Win32 process birth identity (`GetProcessTimes` + `QueryFullProcessImageNameW`), disabled-mode wake journal (`platform: "win32"`, `phase: "disabled"`, `cleanup_verified: true`), and read-only ownership admission. `logs` reads `raw.log` safely while the controller is live and redacts private tokens/secrets. `stop` issues a fresh ownership challenge (`control.json` / `response.json`) so the live controller aborts its owned Job Object tree, confirms `ActiveProcesses === 0`, releases `runner.lock`, writes terminal `result.json`/`result.txt`, and verifies leader exit (handling aggressive Windows PID reuse via birth identity without signaling saved PIDs).
- **Filesystem protections:** Private runner state directories and files apply protected, non-inheriting owner-only NTFS DACLs at creation time, reject reparse points (symlinks, NTFS junctions, mount points), and validate opened handles (`nlink === 1`, canonical path, owner SID, protected DACL). `openPrivateFileForWrite` additionally verifies that the reopened descriptor's NTFS file index (`stat.ino`) and `file_id` match the exact creation-time handle. This hardens against cross-user access and accidental link traversal; it does not claim complete TOCTOU immunity or security isolation against a same-user malicious process.
- **Preflight checks:** `preflight` verifies PowerShell 5.1 `FullLanguage` mode, `Add-Type` / Win32 APIs, Job Object containment (including nested Job Objects), and creation-time NTFS ACL support, explicitly reporting AppLocker, WDAC, or Constrained Language Mode restrictions without bypassing security policy.
- **Running from a Codex session on Windows:** Run `preflight`, `start`, `resume`, and `launch` outside Codex's Windows workspace sandbox (escalated or in a normal PowerShell terminal under your signed-in account). Codex's Windows sandbox runs under a separate restricted SID that cannot read `%USERPROFILE%\.codex\auth.json`; creating `.codex-plan-runner` from inside that sandbox would apply an owner-only NTFS ACL owned by the sandbox SID and cause `EPERM` when later accessed from your real account. (If authentication preflight fails before `.codex-plan-runner` exists on Windows, the runner avoids creating `.codex-plan-runner` so a subsequent escalated run succeeds cleanly.)
- **Current native Windows boundaries:** Active Windows sleep prevention (`PowerCreateRequest` / `SetThreadExecutionState`), opt-in Task Scheduler reboot recovery, and strict acceptance adapters (`npm-checks`, `production-build`, `synthetic-postgres`, `loopback-browser`) remain subsequent phases; keep the machine awake during unattended Windows runs, or use WSL2 below if you need strict Linux adapters today.

---

## Windows through WSL2

Plan and Run also supports Windows by running its Linux runtime inside **WSL2**. Keep Node.js, Git, Codex CLI, authentication, the skill and the project in the same Linux distribution. You can use the WSL terminal directly or the PowerShell launcher below.

## Set up the Linux environment

Use Microsoft's [WSL installation guide](https://learn.microsoft.com/windows/wsl/install) for prerequisites and supported Windows versions. If WSL2 is not installed, these are commands for you to run from an administrator terminal; installation can require a restart:

```powershell
wsl --install -d Ubuntu
wsl --list --verbose
```

The distribution's VERSION must be `2`. For an existing WSL1 installation, follow Microsoft's [version guidance](https://learn.microsoft.com/windows/wsl/basic-commands#set-wsl-version-to-1-or-2) before converting it. This project does not install or convert distributions automatically.

Open Ubuntu:

```powershell
wsl --distribution Ubuntu
```

Inside Ubuntu, install Git, **Linux Node.js 22.13 or later** and Codex CLI using their official installation instructions. Check that these resolve to Linux installations rather than Windows programs under `/mnt/c`:

```sh
node --version
git --version
command -v node
command -v git
command -v codex
codex --version
```

Use [Node.js downloads](https://nodejs.org/en/download) and [Codex CLI installation](https://developers.openai.com/codex/cli). Sign in to Codex **inside Ubuntu** with `codex login`, or configure your chosen supported provider there. Windows sign-in does not establish Linux authentication. The runner's preflight still determines whether that authentication mechanism is supported.

Install the skill inside Ubuntu. A clone refuses to replace an existing destination; inspect an existing installation before changing it.

```sh
mkdir -p "$HOME/.agents/skills"
git clone https://github.com/aelkayesh/plan-and-run.git \
  "$HOME/.agents/skills/plan-and-run"
cd "$HOME/.agents/skills/plan-and-run"
npm run check
npm run demo
```

The demo uses fake workers and real local assertions. It needs no Codex login or model calls. Start your Codex session from the Linux project directory to discover the Linux skill installation.

## Keep the project in the Linux filesystem

Use a path such as `/home/you/projects/my-app`, with an existing Git commit. Microsoft's [filesystem guidance](https://learn.microsoft.com/windows/wsl/filesystems) recommends the Linux filesystem for Linux tools. The PowerShell launcher requires an absolute path under `/home/` and refuses direct `/mnt/c`, Windows drive and UNC repository paths. This checks the input syntax; do not use symlinks or bind mounts that put the actual project on Windows storage.

For an existing Windows checkout, make a deliberate Linux clone or copy after preserving your changes. Do not move a checkout with started runner state: progress binds the original canonical checkout. Keep Windows and Linux `node_modules`, Codex authentication and generated execution state separate.

Author a plan using [the plan format](plan-format.md), review it, and set its manifest to `"ready": true` when complete. From your WSL project directory:

```sh
node docs/implementation-plans/my-feature/run.mjs preflight --from 01 --to 02 --json
node docs/implementation-plans/my-feature/run.mjs start --from 01 --to 02
# After interruption, from the same WSL checkout:
node docs/implementation-plans/my-feature/run.mjs resume --from 01 --to 02
```

Real `start` and `resume` calls consume your Codex quota or API budget. Preflight is a local readiness check, not a quota or remote authorization guarantee.

## Optional PowerShell launcher

Use [PowerShell 7.3+](https://learn.microsoft.com/powershell/scripting/install/installing-powershell-on-windows) (`pwsh`) on Windows. The script can live in a Windows clone of this repository or be accessed through the Linux skill clone's `\\wsl.localhost` share. The project and its execution stay inside WSL2.

The launcher recognizes the current standard Microsoft WSL2 kernel signature (`microsoft-standard...WSL2`), then delegates directly to `node` through `wsl.exe --exec`; it does not build a shell command string. If you use a custom kernel or an older unrecognized signature, verify VERSION 2 with `wsl --list --verbose` and use the WSL terminal workflow. It does not install WSL, tools or credentials. It supports ordinary run/diagnostic commands; perform runtime upgrades from the WSL terminal after review.

The launcher uses noninteractive WSL execution. First check from PowerShell that the Linux tools are available there:

```powershell
wsl --distribution Ubuntu --exec node --version
wsl --distribution Ubuntu --exec codex --version
```

Shell-managed installations such as `nvm` may work in an interactive WSL terminal while being absent from this PATH. If either command fails, use the WSL terminal workflow with the correct Linux environment; the launcher does not load shell startup files or change your PATH.

Example using the Linux skill clone (replace `you` and the plan name):

```powershell
$launcher = '\\wsl.localhost\Ubuntu\home\you\.agents\skills\plan-and-run\scripts\wsl.ps1'
& $launcher -Distribution Ubuntu -Repository '/home/you/projects/my-app' `
  -Plan my-feature -Action preflight `
  -RunnerArguments @('--from', '01', '--to', '02', '--json')

& $launcher -Distribution Ubuntu -Repository '/home/you/projects/my-app' `
  -Plan my-feature -Action start -RunnerArguments @('--from', '01', '--to', '02')

& $launcher -Distribution Ubuntu -Repository '/home/you/projects/my-app' `
  -Plan my-feature -Action status -RunnerArguments @('--json')
```

The launcher preserves the delegated exit status. Pass runner options as an array; do not combine them into one quoted shell command. Use the same distribution, repository and range for `resume`. If Windows execution policy prevents running the launcher, use the WSL terminal commands above rather than changing machine policy.

## Limits and verification

- **CI coverage:**
  - Linux and macOS CI (Node 22 and 24) run `npm run check`, `npm run demo`, and the complete `npm test` suite.
  - Native Windows CI (Node 22 and 24, `.github/workflows/windows.yml`) runs the PowerShell WSL2 launcher tests (`scripts/windows-launcher.test.ps1` with a fake `wsl.exe`), `npm run check`, `npm run demo`, and the 10 native Windows and portable test suites (`windows-process.test.mjs`, `windows-fs.test.mjs`, `windows-background.test.mjs`, `scripts/background-generated.test.mjs`, `quota-recovery.test.mjs`, `protocol.test.mjs`, `protocol-recovery.test.mjs`, `recovery.test.mjs`, `range-preflight.test.mjs`, and `acceptance-collection-shape.test.mjs`).
- **Tests that remain POSIX-specific (Linux/macOS CI only):** The remaining 33 test files in `npm test` rely on POSIX-only test fixtures or capabilities that are intentionally out of scope for native Windows legacy mode:
  - Strict Linux acceptance adapter suites (`acceptance-adapters`, `acceptance-browser`, `acceptance-diagnostics`, `acceptance-handoff*`, `acceptance-helper-diagnostics`, `acceptance-integration`, `acceptance-journal-refresh`, `acceptance-policy`, `acceptance-postgres`, `runtime-strict`, `python-dependencies`, `prepare.test.mjs` strict fixtures).
  - POSIX filesystem mode-bit (`0o700`/`0o600`/`chmodSync`), POSIX symlink, `#!/bin/sh` fake-binary, negative-PID process-group (`process.kill(-pid)`), `/bin/ps`, and macOS `caffeinate` fixture suites (`auth-readiness`, `automatic-host-validation`, `background-control`, `background-ownership`, `background-upgrade`, `host-validation`, `owned-wake`, `provider-outcome-state`, `provider-precedence`, `recovery-integration`, `runner.test.mjs`, `runtime-reconciliation`, `state-write`, `subdivision*`, `tpm-generated`, `unattended*`), whose Windows security and lifecycle equivalents are tested directly in `windows-process.test.mjs`, `windows-fs.test.mjs`, `windows-background.test.mjs`, and `scripts/background-generated.test.mjs`.
- WSL2 launcher checks use a fake `wsl.exe`: they do not establish an end-to-end WSL2 run with a real Codex account. Run the synthetic demo and preflight in your own environment before a bounded real task.
- Strict host capabilities still need their documented Linux prerequisites. The launcher does not make Windows browsers, Python environments or Docker installations available to Linux automatically. Start with ordinary receipt verification unless the selected strict adapters are ready.
- Keep the Windows host (and WSL if used) running. There is no Windows sleep inhibitor or restart service, and no survival guarantee across Windows sleep, reboot, `wsl --shutdown` or distribution termination.
- For unattended execution and cooperative stop, use the commands in the [runtime contract](runner-contract.md). Never terminate an unknown PID or remove a live runner lock.
