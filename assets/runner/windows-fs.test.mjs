import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn, spawnSync } from 'node:child_process';
import {
  assertNoSymlinkComponents,
  canonicalPath,
  enforcePrivateDirectoryPermissions,
  ensurePrivateDirectory,
  openPrivateFileForWrite,
  readPrivateRegularBytes,
  verifyPrivateFileSecurity,
  writeAtomicPrivateFile,
  writePrivateFileExclusive,
} from './platform-fs.mjs';

const isWin = process.platform === 'win32';

function tempDir(t, prefix = 'plan-win-fs-') {
  const dir = canonicalPath(fs.mkdtempSync(path.join(os.tmpdir(), prefix)));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 }));
  return dir;
}

test('Windows creation-time owner-only NTFS ACLs pass handle-based verification and reject tampered or inherited ACLs', { skip: !isWin }, t => {
  const root = tempDir(t);
  const stateDir = path.join(root, '.codex-plan-runner', 'plan-a');
  ensurePrivateDirectory(stateDir);

  const secretFile = path.join(stateDir, 'state.json');
  writePrivateFileExclusive(secretFile, JSON.stringify({ secret: true }) + '\n');
  assert.equal(verifyPrivateFileSecurity(secretFile).ok, true);
  assert.equal(readPrivateRegularBytes(secretFile).toString('utf8'), '{"secret":true}\n');

  // Atomic replacement preserves owner-only NTFS ACL on the replaced file.
  writeAtomicPrivateFile(secretFile, '{"secret":2}\n');
  assert.equal(verifyPrivateFileSecurity(secretFile).ok, true);
  assert.equal(readPrivateRegularBytes(secretFile).toString('utf8'), '{"secret":2}\n');

  // Exclusive creation fails closed with EEXIST if file already exists.
  assert.throws(() => writePrivateFileExclusive(secretFile, 'overwrite'), error => error.code === 'EEXIST');

  // Tamper ACL: grant Everyone (S-1-1-0) read permission -> must fail closed on handle check!
  const grant = spawnSync('icacls', [secretFile, '/grant', '*S-1-1-0:R'], { encoding: 'utf8', windowsHide: true });
  assert.equal(grant.status, 0, grant.stderr);
  const checkTampered = verifyPrivateFileSecurity(secretFile);
  assert.equal(checkTampered.ok, false);
  assert.equal(checkTampered.code, 'INSECURE_ACL');
  assert.throws(() => readPrivateRegularBytes(secretFile), /INSECURE_ACL|Non-owner principal/);

  // Re-enable ACL inheritance on a fresh file -> must fail closed!
  const inheritedFile = path.join(stateDir, 'inherited.json');
  writePrivateFileExclusive(inheritedFile, '{"a":1}\n');
  assert.equal(verifyPrivateFileSecurity(inheritedFile).ok, true);
  const enableInh = spawnSync('icacls', [inheritedFile, '/inheritance:e'], { encoding: 'utf8', windowsHide: true });
  assert.equal(enableInh.status, 0, enableInh.stderr);
  const checkInherited = verifyPrivateFileSecurity(inheritedFile);
  assert.equal(checkInherited.ok, false);
  assert.throws(() => readPrivateRegularBytes(inheritedFile), /inheritance|Non-owner/);
});

test('Windows reparse-point check rejects NTFS directory junctions and handle check rejects hard links', { skip: !isWin }, t => {
  const outer = tempDir(t, 'plan-win-outer-');
  const root = path.join(outer, 'repo');
  const outsideTarget = path.join(outer, 'outside');
  fs.mkdirSync(path.join(root, '.codex-plan-runner'), { recursive: true });
  fs.mkdirSync(outsideTarget, { recursive: true });

  // NTFS directory junctions can be created by standard non-admin Windows users.
  const junction = path.join(root, '.codex-plan-runner', 'linked-plan');
  fs.symlinkSync(outsideTarget, junction, 'junction');
  assert.throws(
    () => assertNoSymlinkComponents(root, path.join(junction, 'state.json')),
    /symlink|reparse point/i,
  );

  // Hard links (nlink > 1) must be rejected on the opened handle.
  const safeDir = path.join(root, '.codex-plan-runner', 'real-plan');
  ensurePrivateDirectory(safeDir);
  const original = path.join(safeDir, 'a.json');
  const hardlink = path.join(safeDir, 'b.json');
  writePrivateFileExclusive(original, '{"ok":true}\n');
  fs.linkSync(original, hardlink);
  assert.throws(() => readPrivateRegularBytes(original), /hard-linked|nlink/i);

  // Direct readPrivateRegularBytes through a parent NTFS directory junction must fail closed
  // via GetFinalPathNameByHandleW vs GetLongPathNameW even without a prior ancestry check.
  const targetPrivateFile = path.join(outsideTarget, 'secret.json');
  writePrivateFileExclusive(targetPrivateFile, '{"outside":true}\n');
  assert.throws(
    () => readPrivateRegularBytes(path.join(junction, 'secret.json')),
    error => error.code === 'REPARSE_POINT' && /parent reparse point|junction/i.test(error.message),
  );
  assert.equal(verifyPrivateFileSecurity(path.join(junction, 'secret.json')).ok, false);

  // EnsurePrivateDir (both non-recursive and recursive via an existing nested directory) and
  // EnforcePrivateDir must refuse parent NTFS directory junctions without creating/modifying targets.
  const existingInsideOutside = path.join(outsideTarget, 'existing');
  fs.mkdirSync(existingInsideOutside, { recursive: true });
  assert.throws(
    () => ensurePrivateDirectory(path.join(junction, 'lock-guard'), { recursive: false }),
    error => error.code === 'REPARSE_POINT' && /reparse point|junction/i.test(error.message),
  );
  assert.equal(fs.existsSync(path.join(outsideTarget, 'lock-guard')), false, 'non-recursive ensurePrivateDirectory must not create inside junction target');

  assert.throws(
    () => ensurePrivateDirectory(path.join(junction, 'existing', 'child'), { recursive: true }),
    error => error.code === 'REPARSE_POINT' && /reparse point|junction/i.test(error.message),
  );
  assert.equal(fs.existsSync(path.join(existingInsideOutside, 'child')), false, 'recursive ensurePrivateDirectory must not create inside junction target');

  assert.throws(
    () => enforcePrivateDirectoryPermissions(path.join(junction, 'existing')),
    error => error.code === 'REPARSE_POINT' && /reparse point|junction/i.test(error.message),
  );
});

test('Windows chunked readPrivateRegularBytes reads >6.5 MiB private logs cleanly without IPC_BUFFER_OVERFLOW', { skip: !isWin }, t => {
  const root = tempDir(t, 'plan-win-biglog-');
  const stateDir = path.join(root, '.codex-plan-runner', 'big-log');
  ensurePrivateDirectory(stateDir);
  const bigLog = path.join(stateDir, 'raw.log');

  // Create a 7 MiB private file (would exceed the 8 MiB sync IPC buffer if Base64-encoded in one shot).
  const line = '0123456789abcdef'.repeat(64) + '\n'; // 1025 bytes
  const payload = Buffer.from(line.repeat(7200), 'utf8'); // ~7.38 MiB
  assert.ok(payload.length > 7 * 1024 * 1024);

  const fd = openPrivateFileForWrite(bigLog);
  try { fs.writeFileSync(fd, payload); } finally { fs.closeSync(fd); }

  const readBack = readPrivateRegularBytes(bigLog);
  assert.equal(readBack.length, payload.length);
  assert.equal(readBack.equals(payload), true);
});

test('Windows ensurePrivateDirectory({ recursive: false }) is kernel-atomic under concurrent racers', { skip: !isWin }, async t => {
  const root = tempDir(t, 'plan-win-lockguard-');
  const guard = path.join(root, 'lock-guard');
  const goFile = path.join(root, 'go');
  const platformFsUrl = new URL('./platform-fs.mjs', import.meta.url).href;
  const racerScript = `
    import fs from 'node:fs';
    import { ensurePrivateDirectory } from ${JSON.stringify(platformFsUrl)};
    // Warm up the Windows utility bridge before the barrier so all racers hit CreateDirectoryW together.
    ensurePrivateDirectory(${JSON.stringify(root)}, { recursive: true });
    fs.writeFileSync(process.argv[1], 'ready');
    const barrierDeadline = Date.now() + 60000;
    while (!fs.existsSync(${JSON.stringify(goFile)})) {
      if (Date.now() > barrierDeadline) process.exit(2);
      await new Promise(r => setTimeout(r, 5));
    }
    try {
      ensurePrivateDirectory(${JSON.stringify(guard)}, { recursive: false });
      console.log('WON');
    } catch (error) {
      console.log('ERR:' + (error.code || error.message));
    }
  `;

  const racers = [];
  const readyFiles = [];
  for (let i = 0; i < 6; i++) {
    const readyFile = path.join(root, `ready-${i}`);
    readyFiles.push(readyFile);
    const child = spawn(process.execPath, ['--input-type=module', '-e', racerScript, readyFile], {
      stdio: ['ignore', 'pipe', 'pipe'],
      windowsHide: true,
    });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', chunk => { stdout += chunk.toString(); });
    child.stderr.on('data', chunk => { stderr += chunk.toString(); });
    racers.push({
      child,
      done: new Promise(resolve => child.once('close', code => resolve({ code, stdout: stdout.trim(), stderr: stderr.trim() }))),
    });
  }

  try {
    const deadline = Date.now() + 45000;
    while (readyFiles.some(f => !fs.existsSync(f)) && Date.now() < deadline) {
      await new Promise(r => setTimeout(r, 25));
    }
    assert.ok(readyFiles.every(f => fs.existsSync(f)), 'all racers should warm up before the barrier');
    fs.writeFileSync(goFile, 'go');

    const outcomes = await Promise.all(racers.map(r => r.done));
    const winners = outcomes.filter(o => o.stdout === 'WON');
    const eexist = outcomes.filter(o => o.stdout === 'ERR:EEXIST');
    assert.equal(winners.length, 1, `expected exactly 1 winner, got ${JSON.stringify(outcomes)}`);
    assert.equal(eexist.length, 5, `expected exactly 5 EEXIST losers, got ${JSON.stringify(outcomes)}`);
  } finally {
    for (const r of racers) {
      if (r.child.exitCode === null && r.child.signalCode === null) {
        try { r.child.kill(); } catch {}
      }
    }
    await Promise.all(racers.map(r => r.done));
  }
});

test('Windows openPrivateFileForWrite verifies reopened handle inode and NTFS ACL and refuses EEXIST', { skip: !isWin }, t => {
  const root = tempDir(t, 'plan-win-open-priv-');
  const stateDir = path.join(root, '.codex-plan-runner', 'plan-open');
  ensurePrivateDirectory(stateDir);
  const logFile = path.join(stateDir, 'raw.log');

  const fd = openPrivateFileForWrite(logFile);
  try {
    const stat = fs.fstatSync(fd, { bigint: true });
    assert.equal(stat.isFile(), true);
    assert.equal(stat.nlink, 1n);
    fs.writeSync(fd, 'private line\n');
  } finally {
    fs.closeSync(fd);
  }
  assert.equal(verifyPrivateFileSecurity(logFile).ok, true);
  assert.equal(readPrivateRegularBytes(logFile).toString('utf8'), 'private line\n');
  assert.throws(() => openPrivateFileForWrite(logFile), err => err && err.code === 'EEXIST');
});
