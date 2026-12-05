import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { EventEmitter } from 'node:events';
import { PassThrough } from 'node:stream';
import { fileURLToPath } from 'node:url';
import childProcess from 'node:child_process';
import { Worker } from 'node:worker_threads';

const ownDirectory = path.dirname(fileURLToPath(import.meta.url));
const JOB_HOST_CS = path.join(ownDirectory, 'windows-job-host.cs');
const NATIVE_UTILS_CS = path.join(ownDirectory, 'windows-native-utils.cs');

const DEFAULT_POWERSHELL = path.join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
const PROTOCOL_VERSION = 1;
const SHARED_BUFFER_BYTES = 8 * 1024 * 1024; // 8 MiB virtual buffer for sync IPC responses

function powershellPath() {
  return process.env.PLAN_AND_RUN_POWERSHELL || DEFAULT_POWERSHELL;
}

function encodePowerShellCommand(script) {
  return Buffer.from(script, 'utf16le').toString('base64');
}

// Strict UTF-8 PowerShell bootstrap. Uses -EncodedCommand (not a .ps1 file),
// never bypasses ExecutionPolicy, and explicitly fails closed on ConstrainedLanguage.
function buildBootstrapScript(entryClassCall) {
  return [
    "$ErrorActionPreference = 'Stop'",
    "$ProgressPreference = 'SilentlyContinue'",
    "[Console]::InputEncoding = New-Object System.Text.UTF8Encoding($false)",
    "[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)",
    "$lm = [string]$ExecutionContext.SessionState.LanguageMode",
    "if ($lm -ne 'FullLanguage') {",
    "  [Console]::Out.WriteLine(('{\"protocol\":1,\"event\":\"error\",\"ok\":false,\"code\":\"CONSTRAINED_LANGUAGE_MODE\",\"language_mode\":\"' + $lm + '\",\"message\":\"PowerShell LanguageMode is ' + $lm + '; FullLanguage is required for Win32 Job Objects and NTFS ACL security without bypassing security policy.\"}'))",
    "  [Console]::Out.Flush()",
    "  [Environment]::Exit(2)",
    "}",
    "$csFile = [Console]::In.ReadLine()",
    "if ([string]::IsNullOrEmpty($csFile)) { [Environment]::Exit(2) }",
    "try {",
    "  $src = [System.IO.File]::ReadAllText($csFile, [System.Text.Encoding]::UTF8)",
    "  Add-Type -TypeDefinition $src -Language CSharp -ReferencedAssemblies System.Web.Extensions",
    "} catch {",
    "  $msg = ($_.Exception.Message -replace '[\\\\\"]',' ' -replace '[\\r\\n]+',' ')",
    "  [Console]::Out.WriteLine(('{\"protocol\":1,\"event\":\"error\",\"ok\":false,\"code\":\"ADD_TYPE_FAILED\",\"message\":\"Add-Type compilation failed (possible AppLocker/WDAC or .NET compiler restriction): ' + $msg + '\"}'))",
    "  [Console]::Out.Flush()",
    "  [Environment]::Exit(3)",
    "}",
    `[Environment]::Exit(${entryClassCall})`,
  ].join('\n');
}

const UTILS_WORKER_SOURCE = `
import { parentPort, workerData } from 'node:worker_threads';
import { spawn } from 'node:child_process';

const { shared, psPath, encodedBootstrap, csFile, helperCwd, startupTimeoutMs } = workerData;
const ctrl = new Int32Array(shared, 0, 4); // [0]=state (0=idle,1=done,2=err), [1]=byteLen
const payloadView = new Uint8Array(shared, 16);

let ps = null;
let ready = false;
let startupError = null;
let lineBuffer = '';
const queue = [];

function finishCurrent(obj) {
  if (!queue.length) return;
  const current = queue.shift();
  const json = JSON.stringify(obj);
  const bytes = Buffer.from(json, 'utf8');
  if (bytes.length > payloadView.length) {
    const errBytes = Buffer.from(JSON.stringify({ ok: false, code: 'IPC_BUFFER_OVERFLOW', message: 'Windows native helper response exceeded sync buffer.' }), 'utf8');
    payloadView.set(errBytes, 0);
    Atomics.store(ctrl, 1, errBytes.length);
    Atomics.store(ctrl, 0, 2);
  } else {
    payloadView.set(bytes, 0);
    Atomics.store(ctrl, 1, bytes.length);
    Atomics.store(ctrl, 0, 1);
  }
  Atomics.notify(ctrl, 0, 1);
  dispatchNext();
}

function failAll(code, message) {
  startupError = { ok: false, code, message };
  while (queue.length) finishCurrent(startupError);
}

function dispatchNext() {
  if (!queue.length) return;
  if (startupError) {
    finishCurrent(startupError);
    return;
  }
  if (!ready) return;
  const current = queue[0];
  if (current.sent) return;
  current.sent = true;
  try {
    ps.stdin.write(JSON.stringify(current.req) + '\\n');
  } catch (error) {
    failAll('HELPER_WRITE_FAILED', error.message);
  }
}

function startHost() {
  let stderrTail = '';
  let startupTimer = setTimeout(() => {
    if (!ready) {
      try { ps?.kill(); } catch {}
      failAll('HELPER_STARTUP_TIMEOUT', 'Windows native utility helper timed out during startup.' + (stderrTail.trim() ? ' Stderr: ' + stderrTail.trim() : ''));
    }
  }, startupTimeoutMs);

  ps = spawn(psPath, ['-NoProfile', '-NonInteractive', '-InputFormat', 'None', '-OutputFormat', 'Text', '-EncodedCommand', encodedBootstrap], {
    cwd: helperCwd,
    stdio: ['pipe', 'pipe', 'pipe'],
    shell: false,
    windowsHide: true,
  });

  ps.on('error', error => {
    clearTimeout(startupTimer);
    failAll('POWERSHELL_SPAWN_FAILED', 'Could not start Windows PowerShell 5.1: ' + error.message);
  });

  ps.stderr.on('data', chunk => {
    stderrTail = (stderrTail + chunk.toString('utf8')).slice(-4000);
  });

  ps.stdout.on('data', chunk => {
    lineBuffer += chunk.toString('utf8');
    const lines = lineBuffer.split(/\\r?\\n/);
    lineBuffer = lines.pop();
    for (const line of lines) {
      if (!line.trim()) continue;
      let msg;
      try { msg = JSON.parse(line); } catch { continue; }
      if (!ready) {
        clearTimeout(startupTimer);
        if (msg.event === 'ready') {
          ready = true;
          dispatchNext();
        } else if (msg.event === 'error' || msg.ok === false) {
          failAll(msg.code || 'HELPER_INIT_FAILED', msg.message || 'Windows native utility helper failed to initialize.');
        }
        continue;
      }
      finishCurrent(msg);
    }
  });

  ps.on('close', code => {
    clearTimeout(startupTimer);
    if (!ready && !startupError) {
      failAll('HELPER_EXITED', 'Windows native utility helper exited during startup (code ' + code + '): ' + stderrTail.trim());
    } else if (queue.length) {
      failAll('HELPER_CRASHED', 'Windows native utility helper exited unexpectedly (code ' + code + ').');
    }
    ps = null;
    ready = false;
  });

  try {
    ps.stdin.write(csFile + '\\n');
  } catch (error) {
    clearTimeout(startupTimer);
    failAll('HELPER_WRITE_FAILED', error.message);
  }
}

startHost();

parentPort.on('message', req => {
  if (!ps && !startupError) startHost();
  queue.push({ req, sent: false });
  dispatchNext();
});
`;

let syncBridge = null;

function ensureSyncBridge() {
  if (syncBridge && syncBridge.psPath === powershellPath()) return syncBridge;
  if (syncBridge) {
    try { syncBridge.worker.terminate(); } catch { /* ignore */ }
    syncBridge = null;
  }
  const shared = new SharedArrayBuffer(SHARED_BUFFER_BYTES);
  const ctrl = new Int32Array(shared, 0, 4);
  const payloadView = new Uint8Array(shared, 16);
  const psPath = powershellPath();
  const encodedBootstrap = encodePowerShellCommand(buildBootstrapScript('[PlanAndRun.WindowsNativeUtils]::Serve()'));
  const worker = new Worker(UTILS_WORKER_SOURCE, {
    eval: true,
    workerData: {
      shared,
      psPath,
      encodedBootstrap,
      csFile: NATIVE_UTILS_CS,
      helperCwd: os.tmpdir(),
      startupTimeoutMs: 90000,
    },
  });
  worker.unref();
  syncBridge = { worker, shared, ctrl, payloadView, psPath };
  return syncBridge;
}

export function resetWindowsBridgeForTesting() {
  if (syncBridge) {
    try { syncBridge.worker.terminate(); } catch { /* ignore */ }
    syncBridge = null;
  }
}

export function callWindowsUtilitySync(request, { timeoutMs = 95000 } = {}) {
  const bridge = ensureSyncBridge();
  Atomics.store(bridge.ctrl, 0, 0);
  Atomics.store(bridge.ctrl, 1, 0);
  bridge.worker.postMessage({ protocol: PROTOCOL_VERSION, ...request });
  const waited = Atomics.wait(bridge.ctrl, 0, 0, timeoutMs);
  if (waited === 'timed-out') {
    resetWindowsBridgeForTesting();
    return { ok: false, code: 'HELPER_TIMEOUT', message: `Windows native utility call '${request.op}' timed out after ${timeoutMs}ms.` };
  }
  const len = Atomics.load(bridge.ctrl, 1);
  const bytes = Buffer.from(bridge.payloadView.subarray(0, len));
  return JSON.parse(bytes.toString('utf8'));
}

export function quoteWin32Arg(arg) {
  const value = String(arg);
  if (value.length === 0) return '""';
  if (!/[\s"\t\r\n]/.test(value)) return value;
  let out = '"';
  let backslashes = 0;
  for (let i = 0; i < value.length; i++) {
    const ch = value[i];
    if (ch === '\\') {
      backslashes++;
    } else if (ch === '"') {
      out += '\\'.repeat(backslashes * 2 + 1) + '"';
      backslashes = 0;
    } else {
      if (backslashes > 0) {
        out += '\\'.repeat(backslashes);
        backslashes = 0;
      }
      out += ch;
    }
  }
  if (backslashes > 0) out += '\\'.repeat(backslashes * 2);
  out += '"';
  return out;
}

export function formatWin32CommandLine(executable, args = []) {
  const exe = String(executable);
  const quotedExe = exe.length === 0 || /[\s\t]/.test(exe) ? `"${exe}"` : exe;
  if (!args.length) return quotedExe;
  return [quotedExe, ...args.map(quoteWin32Arg)].join(' ');
}

export function preflightWindowsCapabilities({ probeRoot } = {}) {
  const psPath = powershellPath();
  if (!fs.existsSync(psPath)) {
    return {
      ok: false,
      code: 'POWERSHELL_MISSING',
      message: `Windows PowerShell 5.1 not found at ${psPath}.`,
      checks: { powershell: false },
    };
  }
  const result = callWindowsUtilitySync({
    op: 'preflight_probe',
    node_exe: process.execPath,
    probe_root: probeRoot || null,
  }, { timeoutMs: 95000 });
  if (!result.ok) {
    return {
      ok: false,
      code: result.code || 'WINDOWS_PREFLIGHT_FAILED',
      message: result.message || 'Windows native capability preflight failed.',
      checks: result.checks || {},
    };
  }
  return {
    ok: true,
    checks: { powershell: true, full_language_mode: true, add_type: true, ...result.checks },
  };
}

export function runWindowsCommandInJob(command, args = [], {
  cwd = process.cwd(),
  env = process.env,
  logFile,
  timeoutMs = 30 * 60 * 1000,
} = {}) {
  const envEntries = Object.entries(env || {})
    .filter(([, value]) => value !== undefined)
    .map(([k, v]) => [String(k), String(v)]);
  const res = callWindowsUtilitySync({
    op: 'run_in_job',
    application: path.isAbsolute(command) ? command : null,
    command_line: formatWin32CommandLine(command, args),
    cwd,
    env_entries: envEntries,
    log_file: logFile,
    timeout_ms: timeoutMs,
  }, { timeoutMs: timeoutMs + 30000 });
  if (!res.ok) {
    throw Object.assign(
      new Error(`Windows Job Object command execution failed (${res.code || 'UNKNOWN'}): ${res.message || 'unknown error'}`),
      { code: res.code || 'JOB_RUN_FAILED' },
    );
  }
  if (res.tree_verified_absent !== true) {
    throw Object.assign(new Error('Windows Job Object did not verify zero active processes after command exit.'), { code: 'JOB_CLEANUP_UNVERIFIED' });
  }
  return {
    status: Number.isInteger(res.status) ? res.status : null,
    signal: res.signal || null,
    error: res.error_code ? { code: res.error_code } : null,
    treeVerifiedAbsent: true,
  };
}

/**
 * Launches a process inside an isolated Win32 Job Object using
 * PROC_THREAD_ATTRIBUTE_JOB_LIST + CREATE_SUSPENDED + PROC_THREAD_ATTRIBUTE_HANDLE_LIST.
 *
 * Callers must await `ready` (contained + verified in Job Object), persist ownership,
 * and call `resume()` (or `abortBeforeResume()`) before the worker executes a single instruction.
 */
export function spawnWindowsManagedProcess(command, args = [], {
  cwd = process.cwd(),
  env = process.env,
  stdio = ['pipe', 'pipe', 'pipe'],
  startupTimeoutMs = 45000,
  resumeTimeoutMs = 30000,
  autoResume = false,
} = {}) {
  const psPath = powershellPath();
  const encodedBootstrap = encodePowerShellCommand(buildBootstrapScript('[PlanAndRun.WindowsJobHost]::Run()'));
  const parentInfo = callWindowsUtilitySync({ op: 'query_process_identity', pid: process.pid });
  if (!parentInfo.ok || !parentInfo.alive || !parentInfo.creation_time) {
    throw Object.assign(
      new Error(`Cannot establish supervisor birth identity before Job Object launch: ${parentInfo.message || parentInfo.code || 'unknown'}`),
      { code: parentInfo.code || 'SUPERVISOR_IDENTITY_FAILED' },
    );
  }

  const host = childProcess.spawn(psPath, ['-NoProfile', '-NonInteractive', '-InputFormat', 'None', '-OutputFormat', 'Text', '-EncodedCommand', encodedBootstrap], {
    cwd: os.tmpdir(),
    env: process.env,
    shell: false,
    windowsHide: true,
    stdio: ['pipe', 'pipe', 'pipe'],
  });

  const childFacade = new EventEmitter();
  const stdinStream = new PassThrough();
  const stdoutStream = new PassThrough();
  const stderrStream = new PassThrough();
  childFacade.stdin = stdinStream;
  childFacade.stdout = stdoutStream;
  childFacade.stderr = stderrStream;
  childFacade.pid = undefined;
  childFacade.exitCode = null;
  childFacade.signalCode = null;

  let contained = false;
  let resumed = false;
  let settled = false;
  let workerPid = null;
  let processIdentity = null;
  let hostPid = null;
  let hostProcessIdentity = null;
  let creationTime = null;
  let imagePath = null;
  let treeVerifiedAbsent = false;
  let exitOutcome = null;
  let hostStderr = '';
  let lineBuffer = '';
  let pendingStdin = [];
  let stdinEnded = false;
  let resolveContained, rejectContained;
  let resolveExited;

  const containedPromise = new Promise((resolve, reject) => {
    resolveContained = resolve;
    rejectContained = reject;
  });
  const exitedPromise = new Promise(resolve => { resolveExited = resolve; });

  host.stdin.on('error', () => {});

  const sendControl = msg => {
    if (settled || host.killed || host.exitCode !== null || !host.stdin.writable || host.stdin.destroyed) return false;
    try {
      host.stdin.write(JSON.stringify({ protocol: PROTOCOL_VERSION, ...msg }) + '\n');
      return true;
    } catch {
      return false;
    }
  };

  const flushPendingStdin = () => {
    while (pendingStdin.length) {
      const chunk = pendingStdin.shift();
      sendControl({ command: 'stdin', data: chunk.toString('base64') });
    }
    if (stdinEnded) sendControl({ command: 'stdin_end' });
  };

  stdinStream.on('data', chunk => {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    if (resumed) sendControl({ command: 'stdin', data: buf.toString('base64') });
    else pendingStdin.push(buf);
  });
  stdinStream.on('end', () => {
    stdinEnded = true;
    if (resumed) sendControl({ command: 'stdin_end' });
  });
  stdinStream.on('error', () => {});

  const failStartup = (code, message, verifiedAbsent = false) => {
    if (verifiedAbsent === true) treeVerifiedAbsent = true;
    const error = Object.assign(new Error(message), { code });
    if (!contained) {
      try { host.kill(); } catch { /* ignore */ }
      rejectContained(error);
    }
    if (!settled) {
      settled = true;
      stdoutStream.end();
      stderrStream.end();
      if (childFacade.listenerCount('error') > 0) childFacade.emit('error', error);
      childFacade.exitCode = 1;
      childFacade.emit('exit', 1, null);
      childFacade.emit('close', 1, null);
      resolveExited({ code: 1, signal: null, treeVerifiedAbsent: verifiedAbsent === true, error });
    }
  };

  const startupTimer = setTimeout(() => {
    if (!contained) {
      failStartup('JOB_HOST_STARTUP_TIMEOUT', `Windows Job Object host did not confirm containment within ${startupTimeoutMs}ms.${hostStderr.trim() ? ' Stderr: ' + hostStderr.trim() : ''}`);
    }
  }, startupTimeoutMs);

  host.on('error', error => {
    clearTimeout(startupTimer);
    failStartup('JOB_HOST_SPAWN_FAILED', `Failed to start Windows Job Object host: ${error.message}`);
  });

  host.stderr.on('data', chunk => {
    hostStderr = (hostStderr + chunk.toString('utf8')).slice(-4000);
  });

  const handleHostMessage = msg => {
    if (!msg || msg.protocol !== PROTOCOL_VERSION) return;
    if (msg.event === 'contained') {
      clearTimeout(startupTimer);
      if (!msg.job_verified || !Number.isInteger(msg.pid) || msg.pid <= 0 || typeof msg.process_identity !== 'string') {
        failStartup('CONTAINMENT_VERIFICATION_FAILED', 'Windows Job Object host returned incomplete containment proof.');
        return;
      }
      const hostInfo = Number.isInteger(host.pid) && host.pid > 0
        ? callWindowsUtilitySync({ op: 'query_process_identity', pid: host.pid })
        : { ok: false, alive: false };
      if (!hostInfo.ok || !hostInfo.alive || typeof hostInfo.process_identity !== 'string') {
        sendControl({ command: 'abort' });
        failStartup('JOB_HOST_IDENTITY_FAILED', 'Cannot establish Windows Job Object host birth identity before resuming worker.');
        return;
      }
      contained = true;
      workerPid = msg.pid;
      processIdentity = msg.process_identity;
      hostPid = host.pid;
      hostProcessIdentity = hostInfo.process_identity;
      creationTime = msg.creation_time || null;
      imagePath = msg.image_path || null;
      childFacade.pid = workerPid;
      childFacade.emit('spawn');
      resolveContained({
        pid: workerPid,
        processIdentity,
        hostPid,
        hostProcessIdentity,
        creationTime,
        imagePath,
        jobVerified: true,
      });
      if (autoResume) resume();
      return;
    }
    if (msg.event === 'resumed') {
      resumed = true;
      flushPendingStdin();
      return;
    }
    if (msg.event === 'stdout' && typeof msg.data === 'string') {
      stdoutStream.write(Buffer.from(msg.data, 'base64'));
      return;
    }
    if (msg.event === 'stderr' && typeof msg.data === 'string') {
      stderrStream.write(Buffer.from(msg.data, 'base64'));
      return;
    }
    if (msg.event === 'stdout_eof') {
      stdoutStream.end();
      return;
    }
    if (msg.event === 'stderr_eof') {
      stderrStream.end();
      return;
    }
    if (msg.event === 'exited') {
      treeVerifiedAbsent = msg.tree_verified_absent === true;
      exitOutcome = {
        code: Number.isInteger(msg.exit_code) ? msg.exit_code : 1,
        signal: null,
        treeVerifiedAbsent,
        activeProcesses: msg.active_processes,
      };
      if (!settled) {
        settled = true;
        stdoutStream.end();
        stderrStream.end();
        childFacade.exitCode = exitOutcome.code;
        childFacade.emit('exit', exitOutcome.code, null);
        childFacade.emit('close', exitOutcome.code, null);
        resolveExited(exitOutcome);
      }
      return;
    }
    if (msg.event === 'error') {
      clearTimeout(startupTimer);
      failStartup(msg.code || 'JOB_HOST_ERROR', msg.message || 'Windows Job Object host failed.', msg.tree_verified_absent === true);
    }
  };

  host.stdout.on('data', chunk => {
    lineBuffer += chunk.toString('utf8');
    const lines = lineBuffer.split(/\r?\n/);
    lineBuffer = lines.pop();
    for (const line of lines) {
      if (!line.trim()) continue;
      let msg;
      try { msg = JSON.parse(line); } catch { continue; }
      handleHostMessage(msg);
    }
  });

  host.on('close', hostExitCode => {
    clearTimeout(startupTimer);
    if (!contained) {
      failStartup('JOB_HOST_EXITED', `Windows Job Object host exited before containment (code ${hostExitCode}): ${hostStderr.trim()}`);
      return;
    }
    if (!settled) {
      // Helper crashed after worker launch; JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
      // atomically tears down the worker tree when the OS closes the job handle.
      settled = true;
      stdoutStream.end();
      stderrStream.end();
      const error = Object.assign(new Error(`Windows Job Object host exited unexpectedly (code ${hostExitCode}).`), { code: 'JOB_HOST_CRASHED' });
      if (childFacade.listenerCount('error') > 0) childFacade.emit('error', error);
      childFacade.exitCode = 1;
      childFacade.emit('exit', 1, 'SIGKILL');
      childFacade.emit('close', 1, 'SIGKILL');
      resolveExited({ code: 1, signal: 'SIGKILL', treeVerifiedAbsent: false, hostCrashed: true, error });
    }
  });

  const resume = () => {
    if (!contained) throw new Error('Cannot resume Windows worker before Job Object containment is confirmed.');
    if (resumed) return;
    sendControl({ command: 'resume' });
  };

  const abortBeforeResume = () => {
    sendControl({ command: 'abort' });
    try { host.stdin.end(); } catch { /* ignore */ }
  };

  const requestStop = ({ graceMs = 5000 } = {}) => {
    sendControl({ command: 'stop', grace_ms: graceMs });
  };

  const forceKill = () => {
    sendControl({ command: 'terminate' });
  };

  childFacade.kill = sig => {
    if (sig === 'SIGKILL') forceKill();
    else requestStop({ graceMs: 200 });
    return true;
  };

  // Send CS helper path + versioned launch command over inherited anonymous stdin pipe.
  const envEntries = Object.entries(env || {}).filter(([, value]) => value !== undefined).map(([k, v]) => [String(k), String(v)]);
  const commandLine = formatWin32CommandLine(command, args);
  const closeStdin = Array.isArray(stdio) && stdio[0] === 'ignore';
  host.stdin.write(JOB_HOST_CS + '\n');
  sendControl({
    command: 'launch',
    application: path.isAbsolute(command) ? command : null,
    command_line: commandLine,
    cwd,
    env_entries: envEntries,
    parent_pid: process.pid,
    parent_creation_time: parentInfo.creation_time,
    resume_timeout_ms: resumeTimeoutMs,
    close_stdin: closeStdin,
  });

  return {
    child: childFacade,
    hostProcess: host,
    get pid() { return workerPid; },
    get processIdentity() { return processIdentity; },
    get hostPid() { return hostPid; },
    get hostProcessIdentity() { return hostProcessIdentity; },
    get creationTime() { return creationTime; },
    get imagePath() { return imagePath; },
    get treeVerifiedAbsent() { return treeVerifiedAbsent; },
    contained: containedPromise,
    exited: exitedPromise,
    resume,
    abortBeforeResume,
    signalTree(signal) {
      if (signal === 'SIGKILL') forceKill();
      else requestStop({ graceMs: 5000 });
    },
    requestStop,
    forceKill,
    isTreeAlive() {
      if (!workerPid) return false;
      // Fail closed unless the Job Object explicitly proved ActiveProcesses === 0.
      // An absent/reused leader PID alone never proves descendants have exited.
      return treeVerifiedAbsent !== true;
    },
    async waitTreeAbsent(timeoutMs = 3000) {
      if (treeVerifiedAbsent === true) return true;
      const deadline = Date.now() + timeoutMs;
      while (!settled && Date.now() < deadline) {
        await new Promise(resolve => setTimeout(resolve, 25));
      }
      if (!workerPid && !contained) return true;
      // Require verified zero active process count from the Job Object.
      // Fail closed when proof is unavailable (surviving descendants or host crash).
      return treeVerifiedAbsent === true;
    },
  };
}
