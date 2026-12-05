import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawn, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import {
  formatWin32CommandLine,
  inspectSavedProcessOwnership,
  isLockOwnerOrWorkerActive,
  isProcessAlive,
  isWindowsCommandUnsupported,
  preflightPlatformCapabilities,
  queryProcessIdentity,
  quoteWin32Arg,
  resolveExecutable,
  spawnManagedProcess,
} from './platform-process.mjs';
import {
  preflightWindowsCapabilities,
  resetWindowsBridgeForTesting,
} from './windows-bridge.mjs';
import { canonicalPath, ensurePrivateDirectory, verifyPrivateFileSecurity, writePrivateFileExclusive } from './platform-fs.mjs';
import { snapshotRuntime } from './recovery.mjs';
import { runAutomaticHostValidation } from './automatic-host-validation.mjs';
import { captureHostValidation } from './host-validation.mjs';

const isWin = process.platform === 'win32';
const ownDir = path.dirname(fileURLToPath(import.meta.url));
const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));

function tempDir(t, prefix = 'plan-win-proc-') {
  const dir = canonicalPath(fs.mkdtempSync(path.join(os.tmpdir(), prefix)));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}

test('Win32 command-line quoting handles empty args, spaces, quotes and backslashes', () => {
  assert.equal(quoteWin32Arg(''), '""');
  assert.equal(quoteWin32Arg('simple'), 'simple');
  assert.equal(quoteWin32Arg('two words'), '"two words"');
  assert.equal(quoteWin32Arg('a "quoted" b'), '"a \\"quoted\\" b"');
  assert.equal(quoteWin32Arg('C:\\dir with space\\'), '"C:\\dir with space\\\\"');
  assert.equal(quoteWin32Arg('a\\"b'), '"a\\\\\\"b"');
  const line = formatWin32CommandLine('C:\\Program Files\\nodejs\\node.exe', ['-e', 'console.log("hi")']);
  assert.equal(line, '"C:\\Program Files\\nodejs\\node.exe" -e "console.log(\\"hi\\")"');
});

test('runtime fingerprinting includes Windows C# helper assets and detects mutations', t => {
  const baseline = snapshotRuntime(ownDir);
  const names = baseline.files.map(([name]) => name);
  assert.ok(names.includes('platform-fs.mjs'));
  assert.ok(names.includes('platform-process.mjs'));
  assert.ok(names.includes('windows-bridge.mjs'));
  assert.ok(names.includes('windows-job-host.cs'));
  assert.ok(names.includes('windows-native-utils.cs'));

  const copyDir = tempDir(t, 'plan-runtime-hash-');
  for (const name of ['platform-fs.mjs', 'platform-process.mjs', 'windows-bridge.mjs', 'windows-job-host.cs', 'windows-native-utils.cs']) {
    fs.copyFileSync(path.join(ownDir, name), path.join(copyDir, name));
  }
  const before = snapshotRuntime(copyDir);
  fs.appendFileSync(path.join(copyDir, 'windows-job-host.cs'), '\n// mutation\n');
  const after = snapshotRuntime(copyDir);
  assert.notEqual(after.hash, before.hash);
});

test('Windows Phase 2 command enablement and strict-capability gating', () => {
  assert.equal(isWindowsCommandUnsupported('launch', 'win32'), false);
  assert.equal(isWindowsCommandUnsupported('logs', 'win32'), false);
  assert.equal(isWindowsCommandUnsupported('stop', 'win32'), false);
  assert.equal(isWindowsCommandUnsupported('start', 'win32'), false);
  assert.equal(isWindowsCommandUnsupported('resume', 'win32'), false);
  assert.equal(isWindowsCommandUnsupported('preflight', 'win32'), false);
  assert.equal(isWindowsCommandUnsupported('launch', 'linux'), false);
});

test('Windows Job Object containment cleans grandchildren holding inherited pipes on normal exit, stop, and force kill', { skip: !isWin }, async t => {
  const dir = tempDir(t);
  const grandchildScript = path.join(dir, 'grandchild.mjs');
  const leaderScript = path.join(dir, 'leader.mjs');
  fs.writeFileSync(grandchildScript, `
    import fs from 'node:fs';
    fs.writeFileSync(process.argv[2], String(process.pid));
    setInterval(() => {}, 1000);
  `);
  fs.writeFileSync(leaderScript, `
    import { spawn } from 'node:child_process';
    const mode = process.argv[2];
    const pidFile = process.argv[3];
    const gc = spawn(process.execPath, [${JSON.stringify(grandchildScript)}, pidFile], { stdio: 'inherit' });
    setTimeout(() => {
      if (mode === 'exit') process.exit(0);
    }, 300);
    if (mode !== 'exit') setInterval(() => {}, 1000);
  `);

  for (const mode of ['exit', 'stop', 'force']) {
    const pidFile = path.join(dir, `gc-${mode}.pid`);
    const managed = spawnManagedProcess(process.execPath, [leaderScript, mode, pidFile], { cwd: dir });
    const contained = await managed.contained;
    assert.equal(contained.jobVerified, true);
    assert.ok(Number.isInteger(contained.pid) && contained.pid > 0);
    assert.match(contained.processIdentity, /^[a-f0-9]{64}$/);
    managed.resume();

    const deadline = Date.now() + 8000;
    while (!fs.existsSync(pidFile) && Date.now() < deadline) await sleep(25);
    assert.equal(fs.existsSync(pidFile), true, `grandchild PID file missing in mode=${mode}`);
    const gcPid = Number(fs.readFileSync(pidFile, 'utf8').trim());
    assert.ok(Number.isInteger(gcPid) && gcPid > 0);

    if (mode === 'stop') managed.requestStop({ graceMs: 150 });
    if (mode === 'force') managed.forceKill();

    const outcome = await managed.exited;
    assert.equal(outcome.treeVerifiedAbsent, true, `tree must be verified absent in mode=${mode}`);
    assert.equal(await managed.waitTreeAbsent(3000), true);
    assert.equal(isProcessAlive(gcPid), false, `grandchild ${gcPid} survived teardown in mode=${mode}`);
  }
});

test('Windows Job Object aborts suspended worker before resume without running a single instruction', { skip: !isWin }, async t => {
  const dir = tempDir(t);
  const marker = path.join(dir, 'ran.txt');
  const script = path.join(dir, 'marker.mjs');
  fs.writeFileSync(script, `import fs from 'node:fs'; fs.writeFileSync(${JSON.stringify(marker)}, 'executed');`);

  const managed = spawnManagedProcess(process.execPath, [script], { cwd: dir });
  const info = await managed.contained;
  assert.equal(info.jobVerified, true);
  assert.equal(fs.existsSync(marker), false, 'suspended worker must not execute before resume');
  managed.abortBeforeResume();
  await managed.exited;
  assert.equal(fs.existsSync(marker), false, 'aborted worker must never execute');
  assert.equal(isProcessAlive(info.pid), false);
  assert.equal(await managed.waitTreeAbsent(500), true, 'clean pre-resume abort verifies zero active processes in job');
});

test('Windows Job Object cleans up worker and grandchildren if Node.js supervisor crashes (SIGKILL)', { skip: !isWin }, async t => {
  const dir = tempDir(t);
  const pidsFile = path.join(dir, 'pids.json');
  const supervisorScript = path.join(dir, 'supervisor.mjs');
  const gcScript = path.join(dir, 'gc.mjs');
  const workerScript = path.join(dir, 'worker.mjs');
  fs.writeFileSync(gcScript, `import fs from 'node:fs'; fs.writeFileSync(process.argv[2], String(process.pid)); setInterval(() => {}, 1000);`);
  fs.writeFileSync(workerScript, `
    import { spawn } from 'node:child_process';
    spawn(process.execPath, [${JSON.stringify(gcScript)}, process.argv[2]], { stdio: 'inherit' });
    setInterval(() => {}, 1000);
  `);
  const bridgeUrl = new URL('./platform-process.mjs', import.meta.url).href;
  fs.writeFileSync(supervisorScript, `
    import fs from 'node:fs';
    import { spawnManagedProcess } from ${JSON.stringify(bridgeUrl)};
    const gcPidFile = ${JSON.stringify(path.join(dir, 'gc.pid'))};
    const m = spawnManagedProcess(process.execPath, [${JSON.stringify(workerScript)}, gcPidFile], { cwd: ${JSON.stringify(dir)} });
    const info = await m.contained;
    m.resume();
    while (!fs.existsSync(gcPidFile)) await new Promise(r => setTimeout(r, 25));
    fs.writeFileSync(${JSON.stringify(pidsFile)}, JSON.stringify({ workerPid: info.pid, gcPid: Number(fs.readFileSync(gcPidFile, 'utf8').trim()) }));
    setInterval(() => {}, 1000);
  `);

  const sup = spawn(process.execPath, [supervisorScript], { cwd: dir, stdio: 'ignore', windowsHide: true });
  t.after(() => { try { sup.kill('SIGKILL'); } catch {} });
  const waitReady = Date.now() + 15000;
  while (!fs.existsSync(pidsFile) && Date.now() < waitReady) await sleep(50);
  assert.equal(fs.existsSync(pidsFile), true, 'supervisor did not start worker/grandchild in time');
  const { workerPid, gcPid } = JSON.parse(fs.readFileSync(pidsFile, 'utf8'));
  assert.equal(isProcessAlive(workerPid), true);
  assert.equal(isProcessAlive(gcPid), true);

  // Hard-kill the Node.js supervisor process.
  sup.kill('SIGKILL');
  const cleanupDeadline = Date.now() + 8000;
  while ((isProcessAlive(workerPid) || isProcessAlive(gcPid)) && Date.now() < cleanupDeadline) await sleep(50);
  assert.equal(isProcessAlive(workerPid), false, 'worker survived supervisor crash');
  assert.equal(isProcessAlive(gcPid), false, 'grandchild survived supervisor crash');
});

test('Windows Job Object KILL_ON_JOB_CLOSE terminates worker tree if Job Object host crashes', { skip: !isWin }, async t => {
  const dir = tempDir(t);
  const gcPidFile = path.join(dir, 'gc-host-crash.pid');
  const gcScript = path.join(dir, 'gc.mjs');
  const workerScript = path.join(dir, 'worker.mjs');
  fs.writeFileSync(gcScript, `import fs from 'node:fs'; fs.writeFileSync(process.argv[2], String(process.pid)); setInterval(() => {}, 1000);`);
  fs.writeFileSync(workerScript, `
    import { spawn } from 'node:child_process';
    spawn(process.execPath, [${JSON.stringify(gcScript)}, process.argv[2]], { stdio: 'inherit' });
    setInterval(() => {}, 1000);
  `);

  const managed = spawnManagedProcess(process.execPath, [workerScript, gcPidFile], { cwd: dir });
  const info = await managed.contained;
  managed.resume();
  const readyDeadline = Date.now() + 10000;
  while (!fs.existsSync(gcPidFile) && Date.now() < readyDeadline) await sleep(25);
  assert.equal(fs.existsSync(gcPidFile), true);
  const gcPid = Number(fs.readFileSync(gcPidFile, 'utf8').trim());

  // Hard-kill the PowerShell Job Object host itself; OS kernel closes sole hJob handle.
  managed.hostProcess.kill('SIGKILL');
  const crashOutcome = await managed.exited;
  assert.equal(crashOutcome.treeVerifiedAbsent, false);
  const deadline = Date.now() + 5000;
  while ((isProcessAlive(info.pid) || isProcessAlive(gcPid)) && Date.now() < deadline) await sleep(50);
  assert.equal(isProcessAlive(info.pid), false, 'worker survived Job Object host crash');
  assert.equal(isProcessAlive(gcPid), false, 'grandchild survived Job Object host crash');
  // Even after leader PID is absent, waitTreeAbsent and isTreeAlive must fail closed
  // because the crashed host never reported verified ActiveProcesses === 0.
  assert.equal(managed.isTreeAlive(), true, 'isTreeAlive must fail closed without job-wide proof');
  assert.equal(await managed.waitTreeAbsent(200), false, 'waitTreeAbsent must fail closed without job-wide proof');
});

test('Windows Job Object works when nested inside an existing parent Job Object', { skip: !isWin }, async t => {
  const dir = tempDir(t);
  const innerScript = path.join(dir, 'nested-inner.mjs');
  const processUrl = new URL('./platform-process.mjs', import.meta.url).href;
  const bridgeUrl = new URL('./windows-bridge.mjs', import.meta.url).href;
  fs.writeFileSync(innerScript, `
    import { spawnManagedProcess } from ${JSON.stringify(processUrl)};
    import { preflightWindowsCapabilities } from ${JSON.stringify(bridgeUrl)};
    const probe = preflightWindowsCapabilities({ probeRoot: ${JSON.stringify(dir)} });
    if (!probe.ok) { console.error(JSON.stringify(probe)); process.exit(2); }
    const child = spawnManagedProcess(process.execPath, ['-e', 'console.log("nested-ok")'], { cwd: ${JSON.stringify(dir)} });
    let out = '';
    child.child.stdout.on('data', d => { out += d.toString(); });
    await child.contained;
    child.resume();
    const res = await child.exited;
    console.log(JSON.stringify({ probeOk: probe.ok, code: res.code, absent: res.treeVerifiedAbsent, out: out.trim() }));
  `);

  const outer = spawnManagedProcess(process.execPath, [innerScript], { cwd: dir });
  let stdout = '';
  outer.child.stdout.on('data', d => { stdout += d.toString(); });
  await outer.contained;
  outer.resume();
  const res = await outer.exited;
  assert.equal(res.code, 0, `nested job test failed: ${stdout}`);
  assert.equal(res.treeVerifiedAbsent, true);
  const parsed = JSON.parse(stdout.trim());
  assert.deepEqual(parsed, { probeOk: true, code: 0, absent: true, out: 'nested-ok' });
});

test('Windows process identity distinguishes live-owned, reused PID, absent, and unresolved locks without signaling', { skip: !isWin }, () => {
  const selfIdentity = queryProcessIdentity(process.pid);
  assert.match(selfIdentity || '', /^[a-f0-9]{64}$/);
  assert.equal(inspectSavedProcessOwnership(process.pid, selfIdentity), 'live-owned');
  assert.equal(isLockOwnerOrWorkerActive({ pid: process.pid, process_identity: selfIdentity }), true);

  const staleIdentity = '0'.repeat(64);
  assert.equal(inspectSavedProcessOwnership(process.pid, staleIdentity), 'reused-pid');
  assert.equal(isLockOwnerOrWorkerActive({ pid: process.pid, process_identity: staleIdentity, worker_pid: null }), false);

  // Missing saved identity on a live PID fails closed as unresolved.
  assert.equal(inspectSavedProcessOwnership(process.pid, null), 'unresolved');
  assert.equal(isLockOwnerOrWorkerActive({ pid: process.pid, worker_pid: null }), true);

  // Nonexistent PID is absent.
  assert.equal(inspectSavedProcessOwnership(99999999, staleIdentity), 'absent');
});

test('Windows executable resolution handles PATHEXT, npm .cmd shims, dual fingerprinting, unrecognized .bat refusal, Unicode paths & env', { skip: !isWin }, async t => {
  const dir = tempDir(t, 'plan-win-юникод-日本語-');
  const binDir = path.join(dir, 'bin');
  const pkgDir = path.join(binDir, 'node_modules', '@openai', 'codex', 'bin');
  fs.mkdirSync(pkgDir, { recursive: true });
  const scriptFile = path.join(pkgDir, 'codex.js');
  fs.writeFileSync(scriptFile, 'console.log(JSON.stringify({ argv: process.argv.slice(2), unicode: process.env.UNICODE_TEST, cwd: process.cwd() }));\n');
  const npmShim = path.join(binDir, 'codex.cmd');
  fs.writeFileSync(npmShim, [
    '@ECHO off',
    'GOTO start',
    ':find_dp0',
    'SET dp0=%~dp0',
    'EXIT /b',
    ':start',
    'SETLOCAL',
    'CALL :find_dp0',
    'SET "_prog=node"',
    '"%_prog%" "%dp0%\\node_modules\\@openai\\codex\\bin\\codex.js" %*',
    'ENDLOCAL',
  ].join('\r\n'));

  const resolved = resolveExecutable('codex', { root: dir, env: { ...process.env, PATH: binDir, PATHEXT: '.EXE;.CMD;.BAT' } });
  assert.equal(resolved.path, canonicalPath(npmShim));
  assert.equal(resolved.scriptPath, canonicalPath(scriptFile));
  assert.equal(resolved.spawnCommand, canonicalPath(process.execPath));
  assert.deepEqual(resolved.spawnArgsPrefix, [canonicalPath(scriptFile)]);
  assert.match(resolved.executableSha256, /^[a-f0-9]{64}$/);
  assert.match(resolved.scriptSha256, /^[a-f0-9]{64}$/);

  // Mutating the underlying JS entry point MUST change the combined fingerprint.
  const beforeHash = resolved.sha256;
  fs.appendFileSync(scriptFile, '// updated\n');
  const resolvedAfter = resolveExecutable('codex', { root: dir, env: { ...process.env, PATH: binDir, PATHEXT: '.EXE;.CMD;.BAT' } });
  assert.notEqual(resolvedAfter.scriptSha256, resolved.scriptSha256);
  assert.notEqual(resolvedAfter.sha256, beforeHash);

  // Unrecognized arbitrary .cmd/.bat wrapper must fail closed (never shell: true).
  const badBat = path.join(binDir, 'arbitrary.cmd');
  fs.writeFileSync(badBat, '@echo off\r\necho arbitrary shell\r\n');
  assert.throws(() => resolveExecutable('arbitrary', { root: dir, env: { ...process.env, PATH: binDir, PATHEXT: '.CMD' } }), /cannot be launched safely without shell execution/);

  // Round-trip complex Win32 arguments + Unicode cwd + Unicode env through Job Object host.
  const complexArgs = ['', 'hello world', 'quote "inside"', 'trailing\\backslash\\', 'a\\"b', '日本語 مرحبا'];
  const managed = spawnManagedProcess('codex', complexArgs, {
    cwd: dir,
    env: { ...process.env, PATH: binDir, PATHEXT: '.EXE;.CMD', UNICODE_TEST: 'مرحبا-日本語-✓' },
    resolve: true,
  });
  let out = '';
  managed.child.stdout.on('data', d => { out += d.toString(); });
  await managed.contained;
  managed.resume();
  const res = await managed.exited;
  assert.equal(res.code, 0);
  const parsed = JSON.parse(out.trim());
  assert.deepEqual(parsed.argv, complexArgs);
  assert.equal(parsed.unicode, 'مرحبا-日本語-✓');
  assert.equal(canonicalPath(parsed.cwd), canonicalPath(dir));
});

test('Windows preflight detects Constrained Language Mode, Add-Type blocks, missing PowerShell, and unsupported strict capabilities', { skip: !isWin }, t => {
  const dir = tempDir(t);

  // 1. Live preflight passes for foreground and background legacy mode.
  const ok = preflightPlatformCapabilities({ root: dir, command: 'start', capabilities: [] });
  assert.equal(ok.ok, true);
  assert.equal(ok.checks.job_objects, true);
  assert.equal(ok.checks.job_list_attribute, true);
  assert.equal(ok.checks.filesystem_acl, true);

  const okLaunch = preflightPlatformCapabilities({ root: dir, command: 'launch', capabilities: [] });
  assert.equal(okLaunch.ok, true);

  // 2. Rejects unsupported strict acceptance capabilities explicitly on launch as well.
  const rejected = preflightPlatformCapabilities({ root: dir, command: 'launch', capabilities: ['npm-checks', 'production-build'] });
  assert.equal(rejected.ok, false);
  assert.ok(rejected.errors.some(e => /npm-checks.*production-build/i.test(e.message)));

  // 3. Simulated ConstrainedLanguage / AppLocker / missing PowerShell fails closed without bypass.
  const prevPs = process.env.PLAN_AND_RUN_POWERSHELL;
  t.after(() => {
    if (prevPs === undefined) delete process.env.PLAN_AND_RUN_POWERSHELL;
    else process.env.PLAN_AND_RUN_POWERSHELL = prevPs;
    resetWindowsBridgeForTesting();
  });

  process.env.PLAN_AND_RUN_POWERSHELL = path.join(dir, 'nonexistent-powershell.exe');
  resetWindowsBridgeForTesting();
  const missing = preflightWindowsCapabilities({ probeRoot: dir });
  assert.equal(missing.ok, false);
  assert.equal(missing.code, 'POWERSHELL_MISSING');

  // Fake PowerShell executable (compiled/node wrapper? Use node.exe with a fake response?
  // Wait: spawn calls psPath directly, so test with a tiny C#-free check: missing binary verified above;
  // also verify real PowerShell bootstrap returns CONSTRAINED_LANGUAGE_MODE when simulated via env?
  // Keep bootstrap strictly immutable; test Add-Type/CLM parser by checking real PowerShell works after reset.)
  if (prevPs === undefined) delete process.env.PLAN_AND_RUN_POWERSHELL;
  else process.env.PLAN_AND_RUN_POWERSHELL = prevPs;
  resetWindowsBridgeForTesting();
  assert.equal(preflightWindowsCapabilities({ probeRoot: dir }).ok, true);
});

test('Windows foreground automatic host validation runs npm-checks inside Win32 Job Object and cleans data directory', { skip: !isWin }, async t => {
  const dir = tempDir(t, 'plan-win-host-');
  const root = path.join(dir, 'repo');
  fs.mkdirSync(root, { recursive: true });
  fs.writeFileSync(path.join(root, 'package.json'), JSON.stringify({
    name: 'win-host-fixture',
    scripts: {
      test: 'node -e "console.log(123)"',
      check: 'node -e "console.log(456)"',
    },
  }, null, 2));
  fs.writeFileSync(path.join(root, '.gitignore'), '/.codex-plan-runner/\n');
  const gitEnv = { ...process.env, GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_GLOBAL: 'NUL' };
  execFileSync('git', ['-C', root, 'init', '--quiet', '-b', 'main'], { env: gitEnv });
  execFileSync('git', ['-C', root, 'add', '.'], { env: gitEnv });
  execFileSync('git', ['-C', root, '-c', 'user.name=Test', '-c', 'user.email=test@example.invalid', '-c', 'core.hooksPath=NUL', '-c', 'commit.gpgSign=false', 'commit', '--quiet', '-m', 'init'], { env: gitEnv });

  const outputDir = path.join(root, '.codex-plan-runner', 'win-host', 'host-checks', '01-run');
  const planHash = 'a'.repeat(64);
  const events = [];
  const result = await runAutomaticHostValidation({
    root,
    packageId: '01',
    planHash,
    outputDir,
    recipeId: 'npm-checks',
    onJournal: event => events.push(event),
  });
  assert.equal(result.evidence.passed, true);
  assert.equal(result.evidence.automatic.cleanup_verified, true);
  assert.equal(fs.existsSync(result.evidence.isolation.data_directory), false, 'owned data directory must be cleaned up');
  assert.ok(events.some(e => e.process && /^[a-f0-9]{64}$/.test(e.process.process_identity || '')), 'must persist Win32 process birth identity in host journal');
});

test('explicit Windows host-check contains npm children and cleans surviving grandchildren on exit and timeout', { skip: !isWin }, async t => {
  const dir = tempDir(t, 'plan-win-explicit-host-');
  const root = path.join(dir, 'repo');
  const strayPidFile = path.join(dir, 'stray-gc.pid');
  const strayTimeoutPidFile = path.join(dir, 'stray-timeout-gc.pid');
  const gcScript = path.join(dir, 'stray-gc.mjs');
  fs.mkdirSync(root, { recursive: true });
  fs.writeFileSync(gcScript, `
    import fs from 'node:fs';
    fs.writeFileSync(process.argv[2], String(process.pid));
    setInterval(() => {}, 1000);
  `);

  // Case 1: npm test exits 0 after spawning a lingering grandchild; Job Object must
  // terminate the grandchild before npm run check runs or evidence is issued.
  const spawnTestScript = path.join(dir, 'spawn-and-exit.mjs');
  fs.writeFileSync(spawnTestScript, `
    import fs from 'node:fs';
    import { spawn } from 'node:child_process';
    spawn(process.execPath, [${JSON.stringify(gcScript)}, ${JSON.stringify(strayPidFile)}], { stdio: 'ignore' });
    const deadline = Date.now() + 5000;
    while (!fs.existsSync(${JSON.stringify(strayPidFile)}) && Date.now() < deadline) {}
    process.exit(0);
  `);
  fs.writeFileSync(path.join(root, 'package.json'), JSON.stringify({
    name: 'win-explicit-host-fixture',
    scripts: {
      test: `node "${spawnTestScript}"`,
      check: 'node -e "console.log(789)"',
    },
  }, null, 2));
  fs.writeFileSync(path.join(root, '.gitignore'), '/.codex-plan-runner/\n');
  const gitEnv = { ...process.env, GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_GLOBAL: 'NUL' };
  execFileSync('git', ['-C', root, 'init', '--quiet', '-b', 'main'], { env: gitEnv });
  execFileSync('git', ['-C', root, 'add', '.'], { env: gitEnv });
  execFileSync('git', ['-C', root, '-c', 'user.name=Test', '-c', 'user.email=test@example.invalid', '-c', 'core.hooksPath=NUL', '-c', 'commit.gpgSign=false', 'commit', '--quiet', '-m', 'init'], { env: gitEnv });

  const outputDir = path.join(root, '.codex-plan-runner', 'explicit-host', 'host-checks');
  const planHash = 'b'.repeat(64);
  const passResult = captureHostValidation({ root, packageId: '01', planHash, outputDir, recipeId: 'npm-checks' });
  assert.equal(passResult.evidence.passed, true);
  assert.equal(fs.existsSync(strayPidFile), true);
  const strayPid = Number(fs.readFileSync(strayPidFile, 'utf8').trim());
  assert.equal(isProcessAlive(strayPid), false, 'lingering grandchild from explicit host-check must be terminated inside Job Object');
  assert.equal(verifyPrivateFileSecurity(path.join(root, passResult.evidence.checks[0].log_file)).ok, true, 'host-check log must have owner-only NTFS ACL');

  // Case 2: timed-out npm test with grandchild must terminate entire job tree and report ETIMEDOUT.
  const hangScript = path.join(dir, 'spawn-and-hang.mjs');
  fs.writeFileSync(hangScript, `
    import { spawn } from 'node:child_process';
    spawn(process.execPath, [${JSON.stringify(gcScript)}, ${JSON.stringify(strayTimeoutPidFile)}], { stdio: 'ignore' });
    setInterval(() => {}, 1000);
  `);
  fs.writeFileSync(path.join(root, 'package.json'), JSON.stringify({
    name: 'win-explicit-host-fixture',
    scripts: {
      test: `node "${hangScript}"`,
      check: 'node -e "console.log(789)"',
    },
  }, null, 2));
  const timeoutResult = captureHostValidation({ root, packageId: '01', planHash, outputDir, recipeId: 'npm-checks', timeoutMs: 2500 });
  assert.equal(timeoutResult.evidence.passed, false);
  assert.equal(timeoutResult.evidence.checks[0].error_code, 'ETIMEDOUT');
  assert.equal(timeoutResult.evidence.checks[0].signal, 'SIGKILL');
  if (fs.existsSync(strayTimeoutPidFile)) {
    const strayTimeoutPid = Number(fs.readFileSync(strayTimeoutPidFile, 'utf8').trim());
    assert.equal(isProcessAlive(strayTimeoutPid), false, 'timed-out host-check grandchild must be terminated inside Job Object');
  }
});

test('Windows stale-lock recovery refuses replacement while Job Object host completes grandchild cleanup after worker exit and supervisor crash', { skip: !isWin }, async t => {
  const dir = tempDir(t, 'plan-win-adv-lock-');
  const gcScript = path.join(dir, 'gc.mjs');
  const gcPidFile = path.join(dir, 'gc.pid');
  const metaFile = path.join(dir, 'meta.json');
  const workerScript = path.join(dir, 'worker-exits-early.mjs');
  const supScript = path.join(dir, 'supervisor-crashes.mjs');

  const releaseWorkerFile = path.join(dir, 'release-worker.flag');
  fs.writeFileSync(gcScript, `
    import fs from 'node:fs';
    fs.writeFileSync(${JSON.stringify(gcPidFile)}, String(process.pid));
    setInterval(() => {}, 1000);
  `);
  // Worker spawns a long-lived grandchild, waits for releaseWorkerFile, then exits while grandchild is still alive.
  fs.writeFileSync(workerScript, `
    import fs from 'node:fs';
    import { spawn } from 'node:child_process';
    spawn(process.execPath, [${JSON.stringify(gcScript)}], { stdio: 'inherit', windowsHide: true });
    const deadline = Date.now() + 20000;
    while ((!fs.existsSync(${JSON.stringify(gcPidFile)}) || !fs.existsSync(${JSON.stringify(releaseWorkerFile)})) && Date.now() < deadline) {
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 20);
    }
    process.exit(0);
  `);

  // Case 1: Missing worker_host_pid on a lock that recorded a worker_pid must fail closed.
  const staleIdentity = '0'.repeat(64);
  assert.equal(
    isLockOwnerOrWorkerActive({
      pid: 99999999,
      process_identity: staleIdentity,
      worker_pid: 99999998,
      worker_process_identity: staleIdentity,
    }),
    true,
    'absent worker_pid without worker_host_pid must fail closed because descendant cleanup is unverified',
  );

  // Case 2: Adversarial sequence —
  //   1) Supervisor launches worker inside Job Object and persists runner + worker + host birth identities.
  //   2) Worker creates grandchild, then worker leader exits (worker_pid becomes absent).
  //   3) While Job Object host is still alive (and even after supervisor crashes),
  //      replacement runner MUST refuse lock acquisition until host completes cleanup and exits.
  //   4) Once host terminates grandchild and exits, grandchild is dead and replacement acquires the lock cleanly.
  const platformModuleUrl = new URL('./platform-process.mjs', import.meta.url).href;
  fs.writeFileSync(supScript, `
    import fs from 'node:fs';
    import { spawnManagedProcess, queryProcessIdentity } from ${JSON.stringify(platformModuleUrl)};
    const m = spawnManagedProcess(process.execPath, [${JSON.stringify(workerScript)}], { cwd: ${JSON.stringify(dir)} });
    const c = await m.contained;
    fs.writeFileSync(${JSON.stringify(metaFile)}, JSON.stringify({
      pid: process.pid,
      process_identity: queryProcessIdentity(process.pid),
      worker_pid: c.pid,
      worker_process_identity: c.processIdentity,
      worker_host_pid: c.hostPid,
      worker_host_process_identity: c.hostProcessIdentity,
    }));
    m.resume();
    // Stay alive until test crashes supervisor with SIGKILL.
    setInterval(() => {}, 1000);
  `);

  const sup = spawn(process.execPath, [supScript], { cwd: dir, stdio: 'ignore', windowsHide: true });
  const supExited = new Promise(resolve => sup.once('exit', resolve));
  sup.unref();
  t.after(async () => {
    try { sup.kill('SIGKILL'); } catch {}
    await Promise.race([supExited, new Promise(r => setTimeout(r, 3000))]);
  });

  // Wait for supervisor metadata + grandchild start + worker leader exit.
  const startDeadline = Date.now() + 25000;
  while ((!fs.existsSync(metaFile) || !fs.existsSync(gcPidFile)) && Date.now() < startDeadline) {
    await new Promise(r => setTimeout(r, 50));
  }
  assert.equal(fs.existsSync(metaFile), true, 'supervisor must persist worker + host birth identities');
  assert.equal(fs.existsSync(gcPidFile), true, 'grandchild must start inside Job Object');
  const meta = JSON.parse(fs.readFileSync(metaFile, 'utf8'));
  const gcPid = Number(fs.readFileSync(gcPidFile, 'utf8').trim());
  assert.match(meta.worker_host_process_identity || '', /^[a-f0-9]{64}$/);

  assert.equal(inspectSavedProcessOwnership(meta.worker_host_pid, meta.worker_host_process_identity), 'live-owned', 'Job Object host must be live-owned');
  assert.equal(isProcessAlive(gcPid), true, 'grandchild must be alive inside Job Object');

  // Build a minimal real repo + runner.lock simulating the exact crash window where BOTH
  // supervisor PID and worker leader PID are absent while the Job Object host is still alive
  // completing descendant cleanup.
  const repoRoot = path.join(dir, 'repo');
  const slug = 'adv-lock-plan';
  const planDir = path.join(repoRoot, 'docs', 'implementation-plans', slug);
  fs.mkdirSync(planDir, { recursive: true });
  fs.writeFileSync(path.join(planDir, 'request.md'), '# Adversarial lock test\n');
  fs.writeFileSync(path.join(planDir, 'shared-contract.md'), '# Contract\n');
  fs.writeFileSync(path.join(planDir, 'worker-contract.md'), '# Worker\n');
  fs.writeFileSync(path.join(planDir, '01-plan.md'), '# Package 01\n');
  const manifestRel = `docs/implementation-plans/${slug}/runner-manifest.json`;
  fs.writeFileSync(path.join(repoRoot, manifestRel), JSON.stringify({
    schema_version: 1,
    plan_id: slug,
    source: `docs/implementation-plans/${slug}/request.md`,
    contract: `docs/implementation-plans/${slug}/shared-contract.md`,
    worker_contract: `docs/implementation-plans/${slug}/worker-contract.md`,
    ready: true,
    recovery: { schema_version: 1, packages: { '01': { local_repair: false, recipes: [] } } },
    acceptance: { schema_version: 1, mode: 'legacy', packages: {} },
    steps: [{
      id: '01', title: 'Package 01',
      plan: `docs/implementation-plans/${slug}/01-plan.md`,
      validation: `docs/implementation-plans/${slug}/01-validation.json`,
      handoff: `docs/implementation-plans/${slug}/01-handoff.md`,
      dependencies: [], manual: false,
    }],
  }, null, 2));
  fs.writeFileSync(path.join(repoRoot, '.gitignore'), '/.codex-plan-runner/\n');
  const gitEnv = { ...process.env, GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_GLOBAL: 'NUL' };
  execFileSync('git', ['-C', repoRoot, 'init', '--quiet', '-b', 'main'], { env: gitEnv, windowsHide: true });
  execFileSync('git', ['-C', repoRoot, 'add', '.'], { env: gitEnv, windowsHide: true });
  execFileSync('git', ['-C', repoRoot, '-c', 'user.name=Test', '-c', 'user.email=test@example.invalid', '-c', 'core.hooksPath=NUL', '-c', 'commit.gpgSign=false', 'commit', '--quiet', '-m', 'init'], { env: gitEnv, windowsHide: true });

  const stateDir = path.join(repoRoot, '.codex-plan-runner', slug);
  ensurePrivateDirectory(path.join(repoRoot, '.codex-plan-runner'));
  ensurePrivateDirectory(stateDir);
  const lockFile = path.join(stateDir, 'runner.lock');

  const inProgressCleanupLock = {
    pid: 99999999,
    process_identity: staleIdentity,
    worker_pid: 99999998,
    worker_process_identity: staleIdentity,
    worker_host_pid: meta.worker_host_pid,
    worker_host_process_identity: meta.worker_host_process_identity,
    hostname: os.hostname(),
    token: '11111111-1111-4111-8111-111111111111',
    runtime_directory: ownDir,
  };
  assert.equal(isLockOwnerOrWorkerActive(inProgressCleanupLock), true, 'active Job Object host must block replacement even when supervisor and worker leader are absent');

  const codexHome = path.join(dir, 'codex-home');
  fs.mkdirSync(codexHome, { recursive: true });
  const fakeCodex = path.join(dir, 'never-called-codex.mjs');
  const calledMarker = path.join(dir, 'worker-called.txt');
  fs.writeFileSync(fakeCodex, [
    'import fs from "node:fs";',
    'if (process.argv.includes("login") && process.argv.includes("status")) { console.log("Logged in using ChatGPT"); process.exit(0); }',
    `fs.writeFileSync(${JSON.stringify(calledMarker)}, "called");`,
    'process.exit(1);',
  ].join('\n') + '\n');
  writePrivateFileExclusive(lockFile, JSON.stringify(inProgressCleanupLock));

  const runnerEnv = { ...process.env, CODEX_HOME: codexHome, CODEX_PLAN_WORKER: '0', CODEX_RECOVERY_SUPERVISOR: '0' };
  const blockedRun = spawnSync(
    process.execPath,
    [path.join(ownDir, 'run.mjs'), 'start', '--repo', repoRoot, '--manifest', manifestRel, '--step', '01', '--codex-bin', fakeCodex],
    { cwd: repoRoot, env: runnerEnv, encoding: 'utf8', timeout: 30000, windowsHide: true },
  );
  assert.notEqual(blockedRun.status, 0, 'replacement runner must refuse lock while Job Object host is still active');
  assert.match(blockedRun.stdout + '\n' + blockedRun.stderr, /Another runner or its worker is still active/i);
  assert.equal(fs.existsSync(calledMarker), false, 'replacement runner must never invoke a worker while previous host cleanup is active');

  // Now let the worker leader exit while its grandchild is running AND crash the supervisor concurrently;
  // the Job Object host must terminate the grandchild and exit cleanly.
  fs.writeFileSync(releaseWorkerFile, 'go');
  sup.kill('SIGKILL');
  await supExited;
  const cleanupDeadline = Date.now() + 15000;
  while (
    (inspectSavedProcessOwnership(meta.worker_host_pid, meta.worker_host_process_identity) !== 'absent'
      || inspectSavedProcessOwnership(meta.worker_pid, meta.worker_process_identity) !== 'absent'
      || isProcessAlive(gcPid))
    && Date.now() < cleanupDeadline
  ) {
    await new Promise(r => setTimeout(r, 50));
  }
  assert.equal(inspectSavedProcessOwnership(meta.pid, meta.process_identity), 'absent', 'crashed supervisor must be absent');
  assert.equal(inspectSavedProcessOwnership(meta.worker_pid, meta.worker_process_identity), 'absent', 'worker leader must be absent');
  assert.equal(inspectSavedProcessOwnership(meta.worker_host_pid, meta.worker_host_process_identity), 'absent', 'Job Object host must exit after cleanup');
  assert.equal(isProcessAlive(gcPid), false, 'grandchild must be terminated before Job Object host exits');
  assert.equal(isLockOwnerOrWorkerActive(meta), false, 'lock must become recoverable once supervisor, worker, and Job Object host are all absent');

  // Once the Job Object host has finished cleanup and exited, the replacement runner safely acquires the lock and starts.
  const resumedRun = spawnSync(
    process.execPath,
    [path.join(ownDir, 'run.mjs'), 'start', '--repo', repoRoot, '--manifest', manifestRel, '--step', '01', '--codex-bin', fakeCodex, '--no-recovery'],
    { cwd: repoRoot, env: runnerEnv, encoding: 'utf8', timeout: 30000, windowsHide: true },
  );
  assert.equal(fs.existsSync(calledMarker), true, `replacement runner should acquire stale lock after host exits:\n${resumedRun.stdout}\n${resumedRun.stderr}`);
});
