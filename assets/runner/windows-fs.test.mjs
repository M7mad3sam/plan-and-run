import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import {
  assertNoSymlinkComponents,
  canonicalPath,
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
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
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
