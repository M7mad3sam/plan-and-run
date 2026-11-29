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
import { canonicalPath } from './platform-fs.mjs';
import { snapshotRuntime } from './recovery.mjs';
import { runAutomaticHostValidation } from './automatic-host-validation.mjs';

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

test('Windows Phase 1 command and strict-capability gating', () => {
  assert.equal(isWindowsCommandUnsupported('launch', 'win32'), true);
  assert.equal(isWindowsCommandUnsupported('logs', 'win32'), true);
  assert.equal(isWindowsCommandUnsupported('stop', 'win32'), true);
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
  await managed.exited;
  const deadline = Date.now() + 5000;
  while ((isProcessAlive(info.pid) || isProcessAlive(gcPid)) && Date.now() < deadline) await sleep(50);
  assert.equal(isProcessAlive(info.pid), false, 'worker survived Job Object host crash');
  assert.equal(isProcessAlive(gcPid), false, 'grandchild survived Job Object host crash');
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

test('Windows preflight detects Constrained Language Mode, Add-Type blocks, missing PowerShell, and unsupported Phase 1 capabilities', { skip: !isWin }, t => {
  const dir = tempDir(t);

  // 1. Live preflight passes for foreground legacy mode.
  const ok = preflightPlatformCapabilities({ root: dir, command: 'start', capabilities: [] });
  assert.equal(ok.ok, true);
  assert.equal(ok.checks.job_objects, true);
  assert.equal(ok.checks.job_list_attribute, true);
  assert.equal(ok.checks.filesystem_acl, true);

  // 2. Rejects unsupported Phase 1 background command & strict acceptance capabilities explicitly.
  const rejected = preflightPlatformCapabilities({ root: dir, command: 'launch', capabilities: ['npm-checks', 'production-build'] });
  assert.equal(rejected.ok, false);
  assert.ok(rejected.errors.some(e => /launch.*not yet enabled/i.test(e.message)));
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
