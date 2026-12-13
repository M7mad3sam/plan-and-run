import fs from 'node:fs';
import path from 'node:path';
import { createHash } from 'node:crypto';
import childProcess from 'node:child_process';
import { canonicalPath } from './platform-fs.mjs';
import {
  callWindowsUtilitySync,
  formatWin32CommandLine,
  preflightWindowsCapabilities,
  quoteWin32Arg,
  spawnWindowsManagedProcess,
} from './windows-bridge.mjs';

/**
 * Platform-neutral process, process-tree, executable resolution, and birth-identity
 * helpers. POSIX behavior is unchanged; Windows uses Win32 Job Objects
 * (PROC_THREAD_ATTRIBUTE_JOB_LIST + CREATE_SUSPENDED + HANDLE_LIST) and read-only
 * kernel process birth identity without npm dependencies or taskkill fallbacks.
 */

const hash = bytes => createHash('sha256').update(bytes).digest('hex');
const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));
const HASH = /^[a-f0-9]{64}$/;
const UNSUPPORTED_WINDOWS_COMMANDS = new Set();

export { quoteWin32Arg, formatWin32CommandLine };

export function isSupportedRuntimePlatform(platform = process.platform) {
  return ['darwin', 'linux', 'win32'].includes(platform);
}

export function isWindowsCommandUnsupported(command, platform = process.platform) {
  return platform === 'win32' && UNSUPPORTED_WINDOWS_COMMANDS.has(command);
}

export function preflightPlatformCapabilities({ root, stateDir, command, capabilities = [] } = {}) {
  if (process.platform !== 'win32') return { ok: true, errors: [] };
  const errors = [];
  if (isWindowsCommandUnsupported(command)) {
    errors.push({
      kind: 'platform',
      message: `Command '${command}' is not yet enabled on native Windows.`,
    });
  }
  const unsupportedCapabilities = [...new Set(capabilities.filter(Boolean))];
  if (unsupportedCapabilities.length) {
    errors.push({
      kind: 'platform',
      message: `Strict acceptance capabilities (${unsupportedCapabilities.join(', ')}) are not yet supported on native Windows; use legacy receipt mode.`,
    });
  }
  const probeRoot = stateDir && fs.existsSync(stateDir)
    ? stateDir
    : root && fs.existsSync(root) ? root : process.cwd();
  const winProbe = preflightWindowsCapabilities({ probeRoot });
  if (!winProbe.ok) {
    errors.push({
      kind: 'runtime',
      code: winProbe.code,
      message: `Windows native runtime capability check failed (${winProbe.code}): ${winProbe.message}`,
    });
  }
  return { ok: errors.length === 0, errors, checks: winProbe.checks || {} };
}

export function isProcessAlive(pid) {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  if (process.platform === 'win32') {
    const obs = callWindowsUtilitySync({ op: 'query_process_identity', pid });
    if (!obs.ok) return true; // Fail closed when liveness cannot be verified.
    return obs.alive === true;
  }
  try {
    process.kill(pid, 0);
    return true;
  } catch (error) {
    return error.code !== 'ESRCH';
  }
}

export function probeProcessPresence(pid) {
  if (process.platform === 'win32') {
    const obs = callWindowsUtilitySync({ op: 'query_process_identity', pid });
    if (!obs.ok) throw Object.assign(new Error(obs.message || 'Process presence query failed.'), { code: obs.code || 'EPERM' });
    if (obs.access_denied) throw Object.assign(new Error('Process presence access denied.'), { code: 'EPERM' });
    return obs.alive === true;
  }
  try {
    process.kill(pid, 0);
    return true;
  } catch (error) {
    if (error.code === 'ESRCH') return false;
    throw error;
  }
}

export function isManagedGroupAlive(groupId) {
  if (!Number.isInteger(groupId) || groupId <= 0) return false;
  if (process.platform === 'win32') return isProcessAlive(groupId);
  try {
    process.kill(-groupId, 0);
    return true;
  } catch (error) {
    return error.code !== 'ESRCH';
  }
}

export function probeManagedGroupPresence(groupId) {
  if (process.platform === 'win32') return probeProcessPresence(groupId);
  try {
    process.kill(-groupId, 0);
    return true;
  } catch (error) {
    if (error.code === 'ESRCH') return false;
    throw error;
  }
}

/**
 * Read-only saved-process ownership check. Never sends a signal to a saved PID.
 * Returns 'absent' | 'reused-pid' | 'live-owned' | 'unresolved'.
 */
export function inspectSavedProcessOwnership(pid, expectedIdentity = null) {
  if (!Number.isInteger(pid) || pid <= 0) return 'absent';
  if (process.platform === 'win32') {
    const obs = callWindowsUtilitySync({ op: 'query_process_identity', pid });
    if (!obs.ok) return 'unresolved';
    if (!obs.alive) return 'absent';
    if (obs.access_denied || !obs.process_identity) return 'unresolved';
    if (HASH.test(expectedIdentity || '')) {
      return obs.process_identity === expectedIdentity ? 'live-owned' : 'reused-pid';
    }
    return 'unresolved';
  }
  if (!isProcessAlive(pid)) return 'absent';
  if (HASH.test(expectedIdentity || '')) {
    const current = queryProcessIdentity(pid);
    if (current === null) return 'unresolved';
    return current === expectedIdentity ? 'live-owned' : 'reused-pid';
  }
  return 'live-owned';
}

export function isWorkerTreeActive(workerPid, expectedIdentity = null, hostPid = null, hostIdentity = null) {
  if (process.platform === 'win32') {
    if (workerPid) {
      const status = inspectSavedProcessOwnership(workerPid, expectedIdentity);
      if (status === 'live-owned' || status === 'unresolved') return true;
      // An absent or reused worker leader PID does not independently prove
      // descendants have exited; require a verifiable Job Object host identity
      // to establish that cleanup completed.
      if (!hostPid) return true;
    }
    if (hostPid) {
      const hostStatus = inspectSavedProcessOwnership(hostPid, hostIdentity);
      if (hostStatus === 'live-owned' || hostStatus === 'unresolved') return true;
    }
    return false;
  }
  if (!workerPid) return false;
  return isProcessAlive(workerPid) || isManagedGroupAlive(workerPid);
}

export function isLockOwnerOrWorkerActive(owner) {
  if (!owner) return false;
  if (process.platform === 'win32') {
    const runnerStatus = inspectSavedProcessOwnership(owner.pid, owner.process_identity);
    if (runnerStatus === 'live-owned' || runnerStatus === 'unresolved') return true;
    return isWorkerTreeActive(
      owner.worker_pid,
      owner.worker_process_identity,
      owner.worker_host_pid,
      owner.worker_host_process_identity,
    );
  }
  return isProcessAlive(owner.pid) || isWorkerTreeActive(owner.worker_pid);
}

export function signalManagedGroup(groupId, signal) {
  if (process.platform === 'win32') {
    throw new Error('Windows managed processes must be controlled through their owned Job Object handle, never by saved PID.');
  }
  try {
    process.kill(-groupId, signal);
    return true;
  } catch (error) {
    if (error.code === 'ESRCH') return false;
    throw error;
  }
}

export async function probeManagedGroupAbsent(groupId, { deadline = Date.now() + 1000, pollMs = 25 } = {}) {
  if (process.platform === 'win32') return probeProcessPresence(groupId);
  // Darwin may report EPERM while a terminated group contains only zombies.
  // Probe only: ESRCH is the sole proof of absence. Never signal an EPERM group.
  while (true) {
    try {
      process.kill(-groupId, 0);
      return true;
    } catch (error) {
      if (error.code === 'ESRCH') return false;
      if (error.code !== 'EPERM' || Date.now() >= deadline) throw error;
    }
    await sleep(pollMs);
  }
}

export async function reapManagedGroup(groupId, {
  timeoutMs = 1000,
  pollMs = 25,
  retryAfterEperm = false,
  survivedMessage = 'Owned process group remains; inspect before retry',
} = {}) {
  if (process.platform === 'win32') {
    if (!probeProcessPresence(groupId)) return;
    throw new Error(survivedMessage);
  }
  if (!await probeManagedGroupAbsent(groupId, { deadline: Date.now() + timeoutMs, pollMs })) return;
  try {
    process.kill(-groupId, 'SIGKILL');
  } catch (error) {
    if (error.code === 'ESRCH') return;
    if (error.code !== 'EPERM') throw error;
    // A terminated group can become unsignalable while Darwin reaps its last
    // members. Permission denial is not absence: require a later ESRCH probe.
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
      if (!await probeManagedGroupAbsent(groupId, { deadline, pollMs })) return;
      if (!retryAfterEperm) break;
      await sleep(pollMs);
    }
    throw error;
  }
  const deadline = Date.now() + timeoutMs;
  while (await probeManagedGroupAbsent(groupId, { deadline, pollMs })) {
    if (Date.now() >= deadline) throw new Error(survivedMessage);
    await sleep(pollMs);
  }
}

export function spawnManagedProcess(command, args, {
  cwd,
  env,
  stdio = ['pipe', 'pipe', 'pipe'],
  resolve = false,
  autoResume = false,
  startupTimeoutMs = 45000,
  resumeTimeoutMs = 30000,
} = {}) {
  if (process.platform === 'win32') {
    let spawnCommand = command;
    let spawnArgs = [...args];
    if (resolve || /\.(?:cmd|bat|mjs|cjs|js)$/i.test(command) || (!command.includes('\\') && !command.includes('/'))) {
      const resolved = resolveExecutable(command, { root: cwd || process.cwd(), env: env || process.env });
      spawnCommand = resolved.spawnCommand;
      spawnArgs = [...resolved.spawnArgsPrefix, ...spawnArgs];
    }
    return spawnWindowsManagedProcess(spawnCommand, spawnArgs, {
      cwd: cwd || process.cwd(),
      env: env || process.env,
      stdio,
      autoResume,
      startupTimeoutMs,
      resumeTimeoutMs,
    });
  }

  const child = childProcess.spawn(command, args, {
    cwd,
    env,
    detached: true,
    shell: false,
    stdio,
  });
  const signalTree = signal => {
    if (!child?.pid) return;
    try {
      process.kill(-child.pid, signal);
    } catch (error) {
      if (error.code !== 'ESRCH') child.kill(signal);
    }
  };
  return {
    child,
    get pid() { return child.pid; },
    get processIdentity() { return null; },
    get hostPid() { return null; },
    get hostProcessIdentity() { return null; },
    contained: Promise.resolve({ pid: child.pid, processIdentity: null, hostPid: null, hostProcessIdentity: null, jobVerified: true }),
    resume() {},
    abortBeforeResume() { signalTree('SIGKILL'); },
    signalTree,
    requestStop({ graceMs = 5000 } = {}) {
      signalTree('SIGTERM');
      if (graceMs > 0) setTimeout(() => signalTree('SIGKILL'), graceMs).unref();
    },
    forceKill() { signalTree('SIGKILL'); },
    isTreeAlive() { return child?.pid ? isManagedGroupAlive(child.pid) : false; },
    async waitTreeAbsent(timeoutMs = 3000, pollMs = 25) {
      if (!child?.pid) return true;
      const deadline = Date.now() + timeoutMs;
      while (isManagedGroupAlive(child.pid) && Date.now() < deadline) await sleep(pollMs);
      return !isManagedGroupAlive(child.pid);
    },
  };
}

function parseWindowsNodeShim(cmdFile, text, env) {
  const dir = path.dirname(cmdFile);
  // Recognize standard npm / pnpm / yarn Node.js .cmd shims and direct node script wrappers.
  // Patterns:
  //   "%_prog%" "%dp0%\node_modules\...\bin.js" %*
  //   "%~dp0\node.exe" "%~dp0\script.mjs" %*
  //   @"node" "%~dp0\script.mjs" %*
  const lines = text.split(/\r?\n/).map(line => line.trim()).filter(Boolean);
  for (const line of lines) {
    if (/^(?:@?echo|@?endlocal|@?setlocal|@?if|@?set|rem\b|::)/i.test(line)) continue;
    const match = line.match(/^@?(?:"([^"]+)"|([^\s"]+))\s+(?:(?:--[A-Za-z0-9_-]+(?:=[^\s"]+)?)\s+)*"([^"]+\.(?:[cm]?js))"\s+%\*\s*$/i);
    if (!match) continue;
    const rawProg = match[1] || match[2];
    const rawScript = match[3];
    const expandDir = value => value
      .replace(/%~dp0\\?/gi, dir + path.sep)
      .replace(/%dp0%\\?/gi, dir + path.sep);
    const scriptCandidate = path.resolve(dir, expandDir(rawScript));
    if (!fs.existsSync(scriptCandidate) || !fs.statSync(scriptCandidate).isFile()) continue;
    const scriptPath = canonicalPath(scriptCandidate);

    let exePath = null;
    if (/^%_prog%$/i.test(rawProg) || /^node(?:\.exe)?$/i.test(path.basename(expandDir(rawProg)))) {
      const siblingNode = path.join(dir, 'node.exe');
      if (fs.existsSync(siblingNode) && fs.statSync(siblingNode).isFile()) {
        exePath = canonicalPath(siblingNode);
      } else {
        exePath = canonicalPath(process.execPath);
      }
    } else {
      const expandedProg = path.resolve(dir, expandDir(rawProg));
      if (fs.existsSync(expandedProg) && fs.statSync(expandedProg).isFile() && /\.exe$/i.test(expandedProg)) {
        exePath = canonicalPath(expandedProg);
      }
    }
    if (exePath) return { exePath, scriptPath };
  }
  return null;
}

function resolveWindowsExecutable(bin, { root, env = process.env, missingMessage } = {}) {
  const isPathLike = bin.includes('\\') || bin.includes('/') || /^[A-Za-z]:/.test(bin);
  const pathExtRaw = env.PATHEXT || env.PathExt || '.COM;.EXE;.BAT;.CMD';
  const pathExts = pathExtRaw.split(';').map(ext => ext.trim()).filter(Boolean);
  const hasKnownExt = /\.(?:exe|com|cmd|bat|mjs|cjs|js)$/i.test(bin);

  const rawDirs = isPathLike ? [null] : (env.PATH || env.Path || '').split(path.delimiter).filter(Boolean);
  const candidates = [];
  for (const dir of rawDirs) {
    const base = dir === null ? path.resolve(root, bin) : path.resolve(dir, bin);
    if (hasKnownExt) {
      candidates.push(base);
    } else {
      for (const ext of pathExts) candidates.push(base + ext);
      candidates.push(base);
    }
  }

  for (const candidate of candidates) {
    let stat;
    try { stat = fs.statSync(candidate); } catch { continue; }
    if (!stat.isFile()) continue;
    const resolved = canonicalPath(candidate);
    const ext = path.extname(resolved).toLowerCase();

    if (ext === '.exe' || ext === '.com') {
      const exeSha = hash(fs.readFileSync(resolved));
      return {
        path: resolved,
        sha256: exeSha,
        executablePath: resolved,
        executableSha256: exeSha,
        scriptPath: null,
        scriptSha256: null,
        spawnCommand: resolved,
        spawnArgsPrefix: [],
      };
    }

    if (ext === '.mjs' || ext === '.cjs' || ext === '.js') {
      const exePath = canonicalPath(process.execPath);
      const exeSha = hash(fs.readFileSync(exePath));
      const scriptSha = hash(fs.readFileSync(resolved));
      const combined = hash(JSON.stringify({ executable: exePath, executable_sha256: exeSha, script: resolved, script_sha256: scriptSha }));
      return {
        path: resolved,
        sha256: combined,
        executablePath: exePath,
        executableSha256: exeSha,
        scriptPath: resolved,
        scriptSha256: scriptSha,
        spawnCommand: exePath,
        spawnArgsPrefix: [resolved],
      };
    }

    if (ext === '.cmd' || ext === '.bat') {
      const shimBytes = fs.readFileSync(resolved);
      const shimSha = hash(shimBytes);
      const parsed = parseWindowsNodeShim(resolved, shimBytes.toString('utf8'), env);
      if (!parsed) {
        throw new Error(`The selected Windows batch shim cannot be launched safely without shell execution: ${resolved}`);
      }
      const exeSha = hash(fs.readFileSync(parsed.exePath));
      const scriptSha = hash(fs.readFileSync(parsed.scriptPath));
      const combined = hash(JSON.stringify({
        shim: resolved,
        shim_sha256: shimSha,
        executable: parsed.exePath,
        executable_sha256: exeSha,
        script: parsed.scriptPath,
        script_sha256: scriptSha,
      }));
      return {
        path: resolved,
        sha256: combined,
        shimSha256: shimSha,
        executablePath: parsed.exePath,
        executableSha256: exeSha,
        scriptPath: parsed.scriptPath,
        scriptSha256: scriptSha,
        spawnCommand: parsed.exePath,
        spawnArgsPrefix: [parsed.scriptPath],
      };
    }
  }
  throw new Error(missingMessage || 'The selected executable is unavailable.');
}

export function resolveExecutable(bin, { root, env = process.env, missingMessage } = {}) {
  if (process.platform === 'win32') return resolveWindowsExecutable(bin, { root, env, missingMessage });
  const candidates = bin.includes(path.sep)
    ? [path.resolve(root, bin)]
    : (env.PATH || '').split(path.delimiter).map(dir => path.resolve(dir, bin));
  for (const file of candidates) {
    try {
      fs.accessSync(file, fs.constants.X_OK);
      if (!fs.statSync(file).isFile()) continue;
      const resolved = fs.realpathSync(file);
      return { path: resolved, sha256: hash(fs.readFileSync(resolved)) };
    } catch { /* Try the next candidate on PATH. */ }
  }
  throw new Error(missingMessage || 'The selected executable is unavailable.');
}

// Fixed, read-only OS observation. Start time and executable identity distinguish
// a still-finalizing owner from reuse of a historical PID.
export function queryProcessIdentity(pid) {
  if (process.platform === 'win32') {
    const obs = callWindowsUtilitySync({ op: 'query_process_identity', pid });
    if (!obs.ok || !obs.alive || obs.access_denied) return null;
    return obs.process_identity || null;
  }
  const result = childProcess.spawnSync('/bin/ps', ['-p', String(pid), '-o', 'lstart=', '-o', 'command='], {
    encoding: 'utf8',
    shell: false,
    timeout: 3000,
    maxBuffer: 1024 * 1024,
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  if (result.status === 1 && !result.error && !result.signal && !probeProcessPresence(pid)) return null;
  if (result.error || result.signal || result.status !== 0 || !result.stdout.trim()) return null;
  return hash(result.stdout.trim());
}
