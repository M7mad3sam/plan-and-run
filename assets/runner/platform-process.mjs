import fs from 'node:fs';
import path from 'node:path';
import { createHash } from 'node:crypto';
import childProcess from 'node:child_process';

/**
 * Platform-neutral process, process-tree, executable resolution, and birth-identity
 * helpers. Phase 0 encapsulates existing POSIX semantics without enabling win32.
 */

const hash = bytes => createHash('sha256').update(bytes).digest('hex');
const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));

export function isSupportedRuntimePlatform(platform = process.platform) {
  return ['darwin', 'linux'].includes(platform);
}

export function isProcessAlive(pid) {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (error) {
    return error.code !== 'ESRCH';
  }
}

export function probeProcessPresence(pid) {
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
  try {
    process.kill(-groupId, 0);
    return true;
  } catch (error) {
    return error.code !== 'ESRCH';
  }
}

export function probeManagedGroupPresence(groupId) {
  try {
    process.kill(-groupId, 0);
    return true;
  } catch (error) {
    if (error.code === 'ESRCH') return false;
    throw error;
  }
}

export function isWorkerTreeActive(workerPid) {
  if (!workerPid) return false;
  return isProcessAlive(workerPid) || isManagedGroupAlive(workerPid);
}

export function isLockOwnerOrWorkerActive(owner) {
  if (!owner) return false;
  return isProcessAlive(owner.pid) || isWorkerTreeActive(owner.worker_pid);
}

export function signalManagedGroup(groupId, signal) {
  try {
    process.kill(-groupId, signal);
    return true;
  } catch (error) {
    if (error.code === 'ESRCH') return false;
    throw error;
  }
}

export async function probeManagedGroupAbsent(groupId, { deadline = Date.now() + 1000, pollMs = 25 } = {}) {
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

export function spawnManagedProcess(command, args, { cwd, env, stdio = ['pipe', 'pipe', 'pipe'] } = {}) {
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
    signalTree,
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

export function resolveExecutable(bin, { root, env = process.env, missingMessage } = {}) {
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

// Fixed, read-only OS observation. Start time and full command distinguish a
// still-finalizing owner from reuse of a historical PID.
export function queryProcessIdentity(pid) {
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
