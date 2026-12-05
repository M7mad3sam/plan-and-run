import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createHash, randomUUID } from 'node:crypto';
import { execFileSync, spawn, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import {
  backgroundLogs,
  inspectBackground,
  latestBackground,
  stopBackground,
} from './background-control.mjs';
import { inspectBackgroundOwnership, publishBackgroundSession } from './background-ownership.mjs';
import { verifyUnattendedCleanup } from './unattended-cleanup.mjs';
import { runtimeArtifact } from './runtime-artifacts.mjs';
import { canonicalPath, ensurePrivateDirectory, verifyPrivateFileSecurity, writePrivateFileExclusive } from './platform-fs.mjs';
import { inspectSavedProcessOwnership, isProcessAlive, queryProcessIdentity } from './platform-process.mjs';

const isWin = process.platform === 'win32';
const ownDir = path.dirname(fileURLToPath(import.meta.url));
const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));
const readJson = file => JSON.parse(fs.readFileSync(file, 'utf8'));
const sha256 = value => createHash('sha256').update(value).digest('hex');

async function until(predicate, description, timeoutMs = 25000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const value = predicate();
    if (value) return value;
    await sleep(30);
  }
  assert.fail(`Timed out waiting for: ${description}`);
}

const FAKE_CODEX = String.raw`#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync, spawn } from 'node:child_process';
import { randomUUID } from 'node:crypto';

if (process.argv.includes('login') && process.argv.includes('status')) {
  console.log('Logged in using ChatGPT');
  process.exit(0);
}

let input = '';
process.stdin.setEncoding('utf8');
process.stdin.on('data', chunk => { input += chunk; });
process.stdin.on('end', async () => {
  const args = process.argv.slice(2);
  const get = flag => args[args.indexOf(flag) + 1];
  const id = input.match(/^PACKAGE_ID: (\d{2})$/m)[1];
  const attempt = input.match(/^ATTEMPT_ID: (\S+)$/m)[1];
  const resumed = args.includes('resume');
  const thread = resumed ? args.at(-2) : randomUUID();
  const cfg = JSON.parse(fs.readFileSync('worker-config.json', 'utf8'));
  const manifest = JSON.parse(fs.readFileSync(cfg.manifest, 'utf8'));
  const step = manifest.steps.find(s => s.id === id);
  const emit = obj => console.log(JSON.stringify(obj));

  fs.appendFileSync('worker-calls.jsonl', JSON.stringify({ id, attempt, thread, resumed, pid: process.pid }) + '\n');
  emit({ type: 'thread.started', thread_id: thread });
  emit({ type: 'item.completed', item: { type: 'agent_message', text: 'OPENAI_API_KEY=sk-win-bg-secret-999999999999' } });

  if (!fs.existsSync('partial.txt')) fs.writeFileSync('partial.txt', 'retained windows partial work\n');

  if (cfg.spawnGrandchild) {
    const gc = spawn(
      process.execPath,
      ['-e', "require('node:fs').writeFileSync(process.argv[1], String(process.pid)); setInterval(() => {}, 1000);", cfg.grandchildPidFile],
      { stdio: 'inherit', windowsHide: true },
    );
    const waitDeadline = Date.now() + 8000;
    while (!fs.existsSync(cfg.grandchildPidFile) && Date.now() < waitDeadline) {
      await new Promise(r => setTimeout(r, 25));
    }
    gc.unref();
  }

  if (cfg.mode === 'quota-5h') {
    emit({ type: 'error', message: "You've hit your usage limit. Try again in 5 hours." });
    emit({ type: 'turn.failed', error: { message: "You've hit your usage limit. Try again in 5 hours." } });
    process.exit(1);
  }

  if (cfg.releaseGateFile) {
    const gateDeadline = Date.now() + 30000;
    while (!fs.existsSync(cfg.releaseGateFile) && Date.now() < gateDeadline) {
      await new Promise(r => setTimeout(r, 25));
    }
  }
  if (cfg.waitMs) await new Promise(r => setTimeout(r, cfg.waitMs));

  const git = (...a) => execFileSync('git', a, { encoding: 'utf8' }).trim();
  fs.writeFileSync(step.validation, JSON.stringify({
    schema_version: 1,
    package_id: id,
    attempt_id: attempt,
    status: 'completed',
    source: { head: git('rev-parse', 'HEAD'), branch: git('branch', '--show-current'), dirty: true },
    changed_files: ['partial.txt'],
    checks: [{ command: 'node -e "process.exit(0)"', exit_code: 0, passed: true }],
    fixtures: [{ id: 'win-bg-synthetic', kind: 'synthetic', location: 'partial.txt' }],
    blockers: [],
  }, null, 2));
  fs.writeFileSync(step.handoff, 'Windows background synthetic package completed.\n');
  fs.writeFileSync(get('--output-last-message'), JSON.stringify({
    schema_version: 1,
    package_id: id,
    attempt_id: attempt,
    status: 'completed',
    summary: 'Completed synthetic Windows background package.',
    validation_file: step.validation,
    handoff_file: step.handoff,
    blockers: [],
  }));
  emit({ type: 'turn.completed' });
});
`;

function createFixture(t, { slug = 'win-bg-plan', workerConfig = {}, strict = false } = {}) {
  const container = canonicalPath(fs.mkdtempSync(path.join(os.tmpdir(), 'win-bg-suite ')));
  const root = path.join(container, 'repo with spaces');
  const authHome = path.join(container, 'codex-home');
  fs.mkdirSync(root, { recursive: true });
  fs.mkdirSync(authHome, { recursive: true });

  const env = {
    ...process.env,
    CODEX_PLAN_WORKER: '0',
    CODEX_RECOVERY_SUPERVISOR: '0',
    CODEX_HOME: authHome,
    GIT_OPTIONAL_LOCKS: '0',
    GIT_CONFIG_NOSYSTEM: '1',
    GIT_CONFIG_GLOBAL: 'NUL',
  };
  for (const key of ['OPENAI_API_KEY', 'AZURE_OPENAI_API_KEY', 'CODEX_API_KEY']) delete env[key];

  const planDir = `docs/implementation-plans/${slug}`;
  const manifestRel = `${planDir}/runner-manifest.json`;
  fs.mkdirSync(path.join(root, planDir), { recursive: true });

  const write = (rel, content) => {
    const file = path.join(root, rel);
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.writeFileSync(file, content);
    return file;
  };

  write('.gitignore', '/.codex-plan-runner/\nworker-calls.jsonl\nworker-config.json\ngrandchild.pid\nrelease.gate\n');
  write(`${planDir}/source.md`, '# Source\nSynthetic Windows background plan.\n');
  write(`${planDir}/contract.md`, '# Contract\nSynthetic local checks only.\n');
  write(`${planDir}/worker-contract.md`, '# Worker Contract\nWrite receipt and handoff.\n');
  write(`${planDir}/01-plan.md`, '# Package 01\nRun synthetic check.\n');

  const manifest = {
    schema_version: 1,
    plan_id: slug,
    ready: true,
    source: `${planDir}/source.md`,
    contract: `${planDir}/contract.md`,
    worker_contract: `${planDir}/worker-contract.md`,
    steps: [
      {
        id: '01',
        title: 'Synthetic Windows background step',
        manual: false,
        dependencies: [],
        plan: `${planDir}/01-plan.md`,
        validation: `${planDir}/01-validation.json`,
        handoff: `${planDir}/01-handoff.md`,
      },
    ],
  };
  if (strict) {
    write('package.json', JSON.stringify({ name: 'win-bg-strict', scripts: { test: 'node -e "process.exit(0)"', check: 'node -e "process.exit(0)"' } }, null, 2) + '\n');
    manifest.acceptance = {
      schema_version: 1,
      mode: 'strict',
      packages: {
        '01': {
          criteria: [{ id: 'check-suite', type: 'suite', purpose: 'Synthetic strict suite check', gate_ids: ['npm-checks'] }],
          required_gates: [{ id: 'npm-checks', capability: 'npm-checks' }],
        },
      },
    };
  }
  write(manifestRel, JSON.stringify(manifest, null, 2) + '\n');
  const localRunnerDir = path.join(root, planDir, 'runner');
  fs.mkdirSync(localRunnerDir, { recursive: true });
  for (const name of fs.readdirSync(ownDir)) {
    if (name.endsWith('.test.mjs')) continue;
    const src = path.join(ownDir, name);
    if (fs.statSync(src).isFile()) fs.copyFileSync(src, path.join(localRunnerDir, name));
  }
  const localRunScript = path.join(localRunnerDir, 'run.mjs');
  const fakeBin = write('fake-codex.mjs', FAKE_CODEX);
  const grandchildPidFile = path.join(root, 'grandchild.pid');
  write('worker-config.json', JSON.stringify({
    manifest: manifestRel,
    grandchildPidFile,
    waitMs: 0,
    spawnGrandchild: false,
    mode: 'normal',
    ...workerConfig,
  }, null, 2));

  for (const gitArgs of [
    ['init', '--quiet', '-b', 'main'],
    ['add', '.'],
    ['-c', 'user.name=Synthetic', '-c', 'user.email=synthetic@example.invalid', '-c', 'core.hooksPath=NUL', '-c', 'commit.gpgSign=false', 'commit', '--quiet', '-m', 'init'],
  ]) {
    const res = spawnSync('git', ['-C', root, ...gitArgs], { env, encoding: 'utf8' });
    assert.equal(res.status, 0, res.stderr);
  }

  const stateDir = path.join(root, '.codex-plan-runner', slug);
  const sessionsDir = path.join(stateDir, 'background');
  const stateFile = path.join(stateDir, 'state.json');
  const ownedChildren = new Set();

  const runCli = (args, opts = {}) => {
    const res = spawnSync(
      process.execPath,
      [localRunScript, ...args, '--repo', root, '--manifest', manifestRel, '--codex-bin', fakeBin, '--progress-seconds', '0'],
      { cwd: container, env, encoding: 'utf8', timeout: 45000, windowsHide: true, ...opts },
    );
    if (res.error) throw res.error;
    return res;
  };

  t.after(async () => {
    for (const child of ownedChildren) {
      if (child.exitCode === null && child.signalCode === null) {
        const closed = new Promise(resolve => child.once('close', resolve));
        child.kill('SIGTERM');
        await closed;
      }
    }
    if (fs.existsSync(sessionsDir)) {
      for (const id of fs.readdirSync(sessionsDir).filter(name => /^[a-f0-9-]{36}$/.test(name))) {
        const sessionFile = path.join(sessionsDir, id, 'session.json');
        const spawnFile = path.join(sessionsDir, id, 'spawn.json');
        if (!fs.existsSync(sessionFile) || !fs.existsSync(spawnFile)) continue;
        try {
          await stopBackground(sessionFile, { timeoutMs: 15000 });
        } catch {
          // Negative/tampered tests may clean up manually or leave synthetic non-spawn fixtures.
        }
      }
    }
    fs.rmSync(container, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
  });

  return {
    container,
    root,
    env,
    slug,
    manifestRel,
    manifest,
    fakeBin,
    stateDir,
    stateFile,
    sessionsDir,
    grandchildPidFile,
    runCli,
    ownChild: child => ownedChildren.add(child),
    writeConfig: next => fs.writeFileSync(path.join(root, 'worker-config.json'), JSON.stringify({
      manifest: manifestRel,
      grandchildPidFile,
      waitMs: 0,
      spawnGrandchild: false,
      mode: 'normal',
      ...next,
    }, null, 2)),
    calls: () => fs.existsSync(path.join(root, 'worker-calls.jsonl'))
      ? fs.readFileSync(path.join(root, 'worker-calls.jsonl'), 'utf8').trim().split('\n').filter(Boolean).map(JSON.parse)
      : [],
    sessions: () => fs.existsSync(sessionsDir)
      ? fs.readdirSync(sessionsDir).filter(name => /^[a-f0-9-]{36}$/.test(name))
      : [],
  };
}

test('Windows background launch -> live logs -> status -> completion enforces NTFS ACLs, disabled win32 wake journal, and secret redaction', { skip: !isWin }, async t => {
  const f = createFixture(t);
  const releaseGateFile = path.join(f.root, 'release.gate');
  f.writeConfig({ releaseGateFile });

  // Launch with stdio: 'ignore' to prove detachment survives closed launcher stdio.
  const launched = f.runCli(['launch', '--step', '01', '--json'], { stdio: 'ignore' });
  assert.equal(launched.status, 0);

  const id = await until(() => f.sessions()[0], 'created background session');
  const sessionDir = path.join(f.sessionsDir, id);
  const sessionFile = path.join(sessionDir, 'session.json');

  // Wait for worker to start so raw.log is actively held open by background-child.mjs.
  await until(() => f.calls().length === 1, 'live background worker start');

  // Reading logs while the background child is actively writing raw.log must succeed (FILE_SHARE_WRITE).
  const inProcessLiveLogs = backgroundLogs(sessionFile);
  assert.match(inProcessLiveLogs, /Starting package 01/);
  assert.equal(inProcessLiveLogs.includes('sk-win-bg-secret-999999999999'), false);
  const liveLogs = f.runCli(['logs', '--session', id]);
  assert.equal(liveLogs.status, 0, liveLogs.stderr);
  assert.match(liveLogs.stdout, /Starting package 01/);
  assert.equal(liveLogs.stdout.includes('sk-win-bg-secret-999999999999'), false);
  // Prove the worker and controller were still live (holding raw.log open) when both log reads succeeded.
  assert.equal(fs.existsSync(path.join(sessionDir, 'result.json')), false, 'controller must still be live during live log read');
  assert.equal(inspectBackground(sessionFile).process_alive, true, 'background controller must still hold raw.log open');

  // Release the worker gate so the session finishes cleanly.
  fs.writeFileSync(releaseGateFile, 'go\n');

  const finalResult = await until(() => {
    const file = path.join(sessionDir, 'result.json');
    return fs.existsSync(file) ? readJson(file) : null;
  }, 'background completion receipt');

  assert.equal(finalResult.phase, 'completed');
  assert.equal(finalResult.accepted, true);
  assert.equal(finalResult.cleanup_verified, true);
  assert.equal(readJson(f.stateFile).steps['01'].status, 'completed');

  // Verify Win32 process birth identity and disabled win32 wake journal with no leftover temp files.
  const privateSession = readJson(sessionFile);
  assert.match(privateSession.process_identity || '', /^[a-f0-9]{64}$/);
  const wake = readJson(path.join(sessionDir, 'wake.json'));
  assert.equal(wake.platform, 'win32');
  assert.equal(wake.phase, 'disabled');
  assert.equal(wake.pid, null);
  assert.equal(wake.cleanup_verified, true);
  assert.equal(fs.readdirSync(sessionDir).some(name => name.endsWith('.tmp')), false, 'no leftover temp files in session directory');

  // Verify owner-only NTFS ACLs on all private background & state artifacts.
  for (const file of [
    sessionFile,
    path.join(sessionDir, 'spawn.json'),
    path.join(sessionDir, 'claim.json'),
    path.join(sessionDir, 'wake.json'),
    path.join(sessionDir, 'result.json'),
    path.join(sessionDir, 'result.txt'),
    path.join(sessionDir, 'raw.log'),
    f.stateFile,
  ]) {
    const sec = verifyPrivateFileSecurity(file);
    assert.equal(sec.ok, true, `expected owner-only NTFS ACL on ${path.basename(file)}: ${sec.message}`);
  }

  // Verify status & logs omit secrets and private ownership fields.
  const statusRes = f.runCli(['status', '--step', '01', '--session', id, '--json']);
  assert.equal(statusRes.status, 0, statusRes.stderr);
  const status = JSON.parse(statusRes.stdout);
  assert.equal(status.background.id, id);
  assert.equal(status.background.phase, 'completed');
  for (const surface of [statusRes.stdout, f.runCli(['logs', '--session', id]).stdout, fs.readFileSync(path.join(sessionDir, 'result.txt'), 'utf8')]) {
    assert.equal(surface.includes('sk-win-bg-secret-999999999999'), false);
    assert.equal(surface.includes(privateSession.owner), false);
    assert.equal(surface.includes(privateSession.lock.token), false);
  }
});

test('Windows cooperative stop terminates active Job Object worker and grandchild, releases lock, verifies leader exit, and resumes saved thread', { skip: !isWin }, async t => {
  const f = createFixture(t, { workerConfig: { waitMs: 30000, spawnGrandchild: true } });

  const launchRes = f.runCli(['launch', '--step', '01', '--json']);
  assert.equal(launchRes.status, 0, launchRes.stdout + '\n' + launchRes.stderr);
  const launched = JSON.parse(launchRes.stdout);
  assert.equal(launched.launched, true);

  await until(() => fs.existsSync(f.grandchildPidFile), 'grandchild PID written');
  const savedEntry = await until(() => {
    if (!fs.existsSync(f.stateFile)) return null;
    const entry = readJson(f.stateFile).steps['01'];
    return entry?.thread_id ? entry : null;
  }, 'saved worker thread_id');
  const gcPid = Number(fs.readFileSync(f.grandchildPidFile, 'utf8').trim());
  assert.ok(Number.isInteger(gcPid) && gcPid > 0);
  const gcIdentity = queryProcessIdentity(gcPid);
  assert.match(gcIdentity || '', /^[a-f0-9]{64}$/, 'grandchild should have a verifiable Win32 birth identity before cooperative stop');

  // Duplicate launch while active must be refused by background admission without starting a second worker.
  const duplicate = f.runCli(['launch', '--step', '01', '--json']);
  assert.notEqual(duplicate.status, 0);
  assert.equal(f.calls().length, 1);
  assert.equal(latestBackground(f.stateDir, f.root), launched.session_file);

  // Cooperative stop must abort the Win32 Job Object tree, verify grandchild absence, release lock, and verify leader exit.
  const stopRes = f.runCli(['stop', '--session', launched.id, '--json']);
  assert.equal(stopRes.status, 0, stopRes.stdout + '\n' + stopRes.stderr);
  const stopped = JSON.parse(stopRes.stdout);
  assert.equal(stopped.phase, 'interrupted');
  assert.equal(stopped.cleanup_verified, true);
  assert.equal(stopped.leader_exit_verified, true);
  const gcAfter = inspectSavedProcessOwnership(gcPid, gcIdentity);
  assert.ok(['absent', 'reused-pid'].includes(gcAfter), `grandchild must be terminated after cooperative stop (got ${gcAfter})`);
  assert.equal(fs.existsSync(path.join(f.stateDir, 'runner.lock')), false, 'runner.lock must be released after cooperative stop');
  assert.equal(fs.readFileSync(path.join(f.root, 'partial.txt'), 'utf8'), 'retained windows partial work\n');

  // Re-launching resumes the saved worker thread and completes.
  f.writeConfig({ waitMs: 20, spawnGrandchild: false });
  const resumedRes = f.runCli(['launch', '--step', '01', '--json']);
  assert.equal(resumedRes.status, 0, resumedRes.stdout + '\n' + resumedRes.stderr);
  const resumed = JSON.parse(resumedRes.stdout);
  assert.notEqual(resumed.id, launched.id);

  const report = await until(() => {
    const file = path.join(f.sessionsDir, resumed.id, 'result.json');
    return fs.existsSync(file) ? readJson(file) : null;
  }, 'resumed background completion');
  assert.equal(report.phase, 'completed');
  assert.equal(report.accepted, true);
  assert.equal(f.calls().length, 2);
  assert.equal(f.calls()[1].thread, savedEntry.thread_id);
  assert.equal(f.calls()[1].resumed, true);
});

test('Windows background admission handles PID reuse via birth identity, refuses missing identity, and never signals unowned live PIDs', { skip: !isWin }, async t => {
  const f = createFixture(t);
  ensurePrivateDirectory(f.stateDir);
  const bgDir = path.join(f.stateDir, 'background');
  ensurePrivateDirectory(bgDir);

  // Start an unrelated live child to simulate both an unowned live PID and aggressive Windows PID reuse.
  const unrelated = spawn(process.execPath, ['-e', 'setInterval(() => {}, 1000)'], { stdio: 'ignore', windowsHide: true });
  await new Promise((resolve, reject) => { unrelated.once('spawn', resolve); unrelated.once('error', reject); });
  f.ownChild(unrelated);

  const id = randomUUID();
  const owner = randomUUID();
  const sessionDir = path.join(bgDir, id);
  ensurePrivateDirectory(sessionDir);
  const sessionFile = path.join(sessionDir, 'session.json');
  const finishedAt = new Date().toISOString();

  // Case A: Unrelated live PID with stale response.json cannot authorize stop or signal.
  const liveSession = {
    schema_version: 1,
    id,
    owner,
    root: f.root,
    identity: { plan_id: f.slug, selected: ['01'] },
    module_file: path.join(f.root, 'fake-codex.mjs'),
    module_sha256: 'a'.repeat(64),
    pid: unrelated.pid,
    process_identity: queryProcessIdentity(unrelated.pid),
    phase: 'running',
    created_at: finishedAt,
  };
  writePrivateFileExclusive(sessionFile, JSON.stringify(liveSession, null, 2) + '\n');
  writePrivateFileExclusive(path.join(sessionDir, 'claim.json'), JSON.stringify({ id, owner, pid: unrelated.pid }));
  writePrivateFileExclusive(path.join(sessionDir, 'response.json'), JSON.stringify({ id, owner, pid: unrelated.pid, challenge: randomUUID(), action: 'stop' }));
  writePrivateFileExclusive(path.join(sessionDir, 'raw.log'), '');

  await assert.rejects(stopBackground(sessionFile, { timeoutMs: 300 }), /fresh ownership challenge/);
  assert.equal(isProcessAlive(unrelated.pid), true, 'unrelated live PID must never be signaled');

  // Unresolved session (missing result.json) blocks admission.
  assert.throws(() => inspectBackgroundOwnership({ root: f.root, stateDir: f.stateDir, planId: f.slug }), /Background admission/);

  // Case B: Terminal session with matching result.json but null process_identity MUST fail closed when PID is live.
  fs.unlinkSync(sessionFile);
  fs.unlinkSync(path.join(sessionDir, 'response.json'));
  const terminalNoId = {
    ...liveSession,
    phase: 'failed',
    finished_at: finishedAt,
    process_identity: null,
  };
  writePrivateFileExclusive(sessionFile, JSON.stringify(terminalNoId, null, 2) + '\n');
  writePrivateFileExclusive(path.join(sessionDir, 'result.json'), JSON.stringify({
    schema_version: 1,
    id,
    root: f.root,
    identity: liveSession.identity,
    pid: unrelated.pid,
    phase: 'failed',
    finished_at: finishedAt,
    exit_code: 1,
    accepted: false,
    cleanup_verified: true,
  }, null, 2) + '\n');
  writePrivateFileExclusive(path.join(sessionDir, 'result.txt'), 'failed synthetic fixture\n');

  assert.throws(() => inspectBackgroundOwnership({ root: f.root, stateDir: f.stateDir, planId: f.slug }), /historical identity is unavailable/);
  await assert.rejects(stopBackground(sessionFile, { timeoutMs: 300 }), /leader exit remains unverified/);

  // Case C: Terminal session whose historical process_identity differs from the currently live PID (Windows PID reuse)
  // passes read-only admission and stopBackground leader-exit verification without signaling.
  fs.unlinkSync(sessionFile);
  const terminalReused = {
    ...terminalNoId,
    process_identity: 'b'.repeat(64), // Historical identity that does not match unrelated.pid's birth identity.
  };
  writePrivateFileExclusive(sessionFile, JSON.stringify(terminalReused, null, 2) + '\n');

  const inspected = inspectBackgroundOwnership({ root: f.root, stateDir: f.stateDir, planId: f.slug });
  assert.equal(inspected.sessions.length, 1);
  const stopped = await stopBackground(sessionFile, { timeoutMs: 1000 });
  assert.equal(stopped.leader_exit_verified, true);
  assert.equal(isProcessAlive(unrelated.pid), true, 'reused PID must never be signaled');
});

test('Windows background launch still rejects strict acceptance capabilities in preflight without creating sessions', { skip: !isWin }, t => {
  const f = createFixture(t, { slug: 'win-bg-strict', strict: true });
  const res = f.runCli(['launch', '--step', '01', '--json']);
  assert.equal(res.status, 2, res.stdout + '\n' + res.stderr);
  const report = JSON.parse(res.stdout);
  assert.equal(report.ready, false);
  const strictErrors = report.errors.filter(err => /Strict acceptance capabilities.*npm-checks.*not yet supported on native Windows/i.test(err.message));
  assert.equal(strictErrors.length, 1, `expected single deduplicated strict-capability error, got ${JSON.stringify(report.errors)}`);
  assert.equal(f.sessions().length, 0);
  assert.equal(f.calls().length, 0);
});

test('Windows background artifacts reject hard links, NTFS directory junctions, and broadened NTFS ACLs', { skip: !isWin }, async t => {
  const f = createFixture(t, { workerConfig: { waitMs: 20 } });
  const launchRes = f.runCli(['launch', '--step', '01', '--json']);
  assert.equal(launchRes.status, 0, launchRes.stdout + '\n' + launchRes.stderr);
  const launched = JSON.parse(launchRes.stdout);
  const sessionDir = path.dirname(launched.session_file);
  await until(() => fs.existsSync(path.join(sessionDir, 'result.json')), 'completed session');
  await until(() => !isProcessAlive(launched.pid), 'background controller process exit');

  // 1. Hard-linked raw.log must be refused by backgroundLogs.
  const rawLog = path.join(sessionDir, 'raw.log');
  const hardLinked = path.join(f.root, 'linked-raw.log');
  fs.linkSync(rawLog, hardLinked);
  try {
    assert.throws(() => backgroundLogs(launched.session_file), /private regular files/i);
  } finally {
    fs.unlinkSync(hardLinked);
  }

  // 2. NTFS directory junction inside background tree must be refused without traversing target.
  const externalDir = path.join(f.container, 'outside-target');
  fs.mkdirSync(externalDir, { recursive: true });
  fs.writeFileSync(path.join(externalDir, 'sentinel.txt'), 'keep');
  const junction = path.join(sessionDir, 'junction-dir');
  fs.symlinkSync(externalDir, junction, 'junction');
  try {
    assert.throws(() => inspectBackgroundOwnership({ root: f.root, stateDir: f.stateDir, planId: f.slug }), /symlink/i);
    assert.equal(fs.readFileSync(path.join(externalDir, 'sentinel.txt'), 'utf8'), 'keep');
  } finally {
    fs.rmdirSync(junction);
  }

  // 3. Broadened NTFS ACL (granting Everyone:R via icacls) on session.json must fail closed.
  const grant = spawnSync('icacls', [launched.session_file, '/grant', '*S-1-1-0:R'], { encoding: 'utf8', windowsHide: true });
  assert.equal(grant.status, 0, grant.stderr);
  assert.throws(() => inspectBackground(launched.session_file), /INSECURE_ACL|private regular files/i);
  // Restore cleanup-safe removal (remove the test-only Everyone ACE).
  spawnSync('icacls', [launched.session_file, '/remove:g', '*S-1-1-0'], { encoding: 'utf8', windowsHide: true });
});

test('Windows background 5-hour Codex quota wait preserves retry_at and thread_id across cooperative stop', { skip: !isWin }, async t => {
  const f = createFixture(t, { workerConfig: { mode: 'quota-5h' } });
  const launchRes = f.runCli(['launch', '--step', '01', '--json']);
  assert.equal(launchRes.status, 0, launchRes.stdout + '\n' + launchRes.stderr);
  const launched = JSON.parse(launchRes.stdout);

  // Wait until the background runner persists waiting-for-rate-limit with ~5h retry_at.
  const waitingEntry = await until(() => {
    if (!fs.existsSync(f.stateFile)) return null;
    const entry = readJson(f.stateFile).steps['01'];
    return entry?.status === 'waiting-for-rate-limit' && entry.retry_at && entry.thread_id ? entry : null;
  }, '5-hour quota cooldown persisted');

  const remainingMs = Date.parse(waitingEntry.retry_at) - Date.now();
  assert.ok(remainingMs > 4.5 * 3600 * 1000 && remainingMs < 5.5 * 3600 * 1000, `expected ~5h retry_at, got ${remainingMs}ms`);

  // Status reflects the running background session and saved cooldown.
  const statusRes = f.runCli(['status', '--step', '01', '--session', launched.id, '--json']);
  assert.equal(statusRes.status, 0, statusRes.stderr);
  const status = JSON.parse(statusRes.stdout);
  assert.equal(status.background.phase, 'running');
  assert.equal(status.packages[0].retry_at, waitingEntry.retry_at);

  // Cooperative stop during the 5h wait must exit cleanly and preserve retry_at + thread_id.
  const stopRes = f.runCli(['stop', '--session', launched.id, '--json']);
  assert.equal(stopRes.status, 0, stopRes.stdout + '\n' + stopRes.stderr);
  const stopped = JSON.parse(stopRes.stdout);
  assert.equal(stopped.phase, 'interrupted');
  assert.equal(stopped.cleanup_verified, true);
  assert.equal(stopped.leader_exit_verified, true);
  assert.equal(fs.existsSync(path.join(f.stateDir, 'runner.lock')), false);

  const afterStop = readJson(f.stateFile).steps['01'];
  assert.equal(afterStop.status, 'interrupted');
  assert.equal(afterStop.thread_id, waitingEntry.thread_id);
  assert.equal(afterStop.retry_at, waitingEntry.retry_at, 'provider 5h retry_at must be preserved across cooperative stop');
});

test('Windows verifyUnattendedCleanup checks host journal process_identity for absence, PID reuse, live-owned, and unresolved cases', { skip: !isWin }, async t => {
  const f = createFixture(t, { slug: 'win-cleanup-check' });
  ensurePrivateDirectory(f.stateDir);
  const hostDir = path.join(f.stateDir, 'host-checks');
  ensurePrivateDirectory(hostDir);
  const id = randomUUID();
  const journalFile = path.join(hostDir, `host-${id}-journal.json`);
  const helper = canonicalPath(fileURLToPath(new URL('./host-validation-helper.mjs', import.meta.url)));
  const planHash = 'c'.repeat(64);
  const basePlan = {
    root: f.root,
    stateDir: f.stateDir,
    planHash,
    manifest: { plan_id: f.slug, steps: [{ id: '01' }] },
    acceptanceProfile: { mode: 'legacy', packages: {} },
    recoveryPolicy: { value: { packages: { '01': { recipes: ['npm-checks'] } } } },
    state: { steps: { '01': { status: 'failed', recovery: { history: [{ journal_file: path.relative(f.root, journalFile), recipe_id: 'npm-checks' }] } } } },
  };
  const writeJournal = proc => {
    if (fs.existsSync(journalFile)) fs.unlinkSync(journalFile);
    writePrivateFileExclusive(journalFile, JSON.stringify({
      schema_version: 1,
      kind: 'automatic-host-validation',
      id,
      root: f.root,
      package_id: '01',
      plan_hash: planHash,
      recipe_id: 'npm-checks',
      phase: 'completed',
      cleanup_verified: true,
      data_directory: path.join(hostDir, `data-${id}`),
      process: proc,
    }, null, 2) + '\n');
  };

  // 1. Absent PID with current codex-plan-host-validation evidence passes.
  const evidenceFile = path.join(hostDir, `host-${id}-host-validation.json`);
  const sourceInventory = { head: '0'.repeat(40), branch: 'main', files: [], excluded_paths: [] };
  writePrivateFileExclusive(evidenceFile, JSON.stringify({
    schema_version: 1,
    kind: 'codex-plan-host-validation',
    root: f.root,
    package_id: '01',
    plan_hash: planHash,
    source: { ...sourceInventory, sha256: sha256(JSON.stringify(sourceInventory)) },
    automatic: { id, recipe_id: 'npm-checks', cleanup_verified: true },
  }, null, 2) + '\n');
  const writeJournalWithEvidence = proc => {
    if (fs.existsSync(journalFile)) fs.unlinkSync(journalFile);
    writePrivateFileExclusive(journalFile, JSON.stringify({
      schema_version: 1,
      kind: 'automatic-host-validation',
      id,
      root: f.root,
      package_id: '01',
      plan_hash: planHash,
      recipe_id: 'npm-checks',
      phase: 'completed',
      cleanup_verified: true,
      data_directory: path.join(hostDir, `data-${id}`),
      evidence_file: evidenceFile,
      process: proc,
    }, null, 2) + '\n');
  };
  writeJournalWithEvidence({ pid: 2146000999, pgid: 2146000999, id, helper, process_identity: 'd'.repeat(64) });
  assert.equal(verifyUnattendedCleanup(basePlan).cleanup_verified, true);

  // 2. Live PID with different historical process_identity (PID reuse) passes without signaling.
  writeJournal({ pid: process.pid, pgid: process.pid, id, helper, process_identity: 'e'.repeat(64) });
  assert.equal(verifyUnattendedCleanup(basePlan).cleanup_verified, true);

  // 3. Live PID with matching process_identity (still running) fails closed.
  const selfIdentity = queryProcessIdentity(process.pid);
  assert.match(selfIdentity || '', /^[a-f0-9]{64}$/);
  writeJournal({ pid: process.pid, pgid: process.pid, id, helper, process_identity: selfIdentity });
  assert.throws(() => verifyUnattendedCleanup(basePlan), /UNATTENDED_CLEANUP_UNVERIFIED|still present/i);

  // 4. Live PID with missing process_identity fails closed.
  writeJournal({ pid: process.pid, pgid: process.pid, id, helper, process_identity: null });
  assert.throws(() => verifyUnattendedCleanup(basePlan), /UNATTENDED_CLEANUP_UNVERIFIED|still present/i);
});

test('Windows publishBackgroundSession refuses malformed runner.lock worker_pid instead of failing open', { skip: !isWin }, t => {
  const f = createFixture(t, { slug: 'win-lock-malformed' });
  ensurePrivateDirectory(f.stateDir);
  const lockFile = path.join(f.stateDir, 'runner.lock');
  for (const badWorkerPid of [-1, 0, 1, '1234', {}]) {
    if (fs.existsSync(lockFile)) fs.unlinkSync(lockFile);
    writePrivateFileExclusive(lockFile, JSON.stringify({
      hostname: os.hostname(),
      pid: 2146000999,
      process_identity: 'a'.repeat(64),
      worker_pid: badWorkerPid,
      token: randomUUID(),
    }));
    let published = false;
    assert.throws(
      () => publishBackgroundSession({ root: f.root, stateDir: f.stateDir, planId: f.slug }, () => { published = true; }),
      /runner lock worker ownership is malformed/i,
      `malformed worker_pid ${JSON.stringify(badWorkerPid)} must fail closed`,
    );
    assert.equal(published, false);
  }
});

test('Windows direct launch without --repo from a non-canonical lowercase-drive cwd passes assertStartupIdentity', { skip: !isWin }, async t => {
  const f = createFixture(t, { slug: 'win-cwd-launch', workerConfig: { waitMs: 20 } });
  const localRun = path.join(f.root, `docs/implementation-plans/${f.slug}/runner/run.mjs`);
  // Construct a non-canonical cwd with lowercase drive letter (e.g. c:\... instead of C:\...).
  const lowerDriveCwd = f.root[0].toLowerCase() + f.root.slice(1);
  assert.notEqual(lowerDriveCwd, f.root);

  const launchRes = spawnSync(
    process.execPath,
    [localRun, 'launch', '--step', '01', '--manifest', f.manifestRel, '--codex-bin', f.fakeBin, '--progress-seconds', '0', '--json'],
    { cwd: lowerDriveCwd, env: f.env, encoding: 'utf8', timeout: 45000, windowsHide: true },
  );
  assert.equal(launchRes.status, 0, launchRes.stdout + '\n' + launchRes.stderr);
  const launched = JSON.parse(launchRes.stdout);
  assert.equal(launched.launched, true);

  const report = await until(() => {
    const file = path.join(f.sessionsDir, launched.id, 'result.json');
    return fs.existsSync(file) ? readJson(file) : null;
  }, 'lowercase-drive cwd background completion');
  assert.equal(report.phase, 'completed');
  assert.equal(report.accepted, true);
});

test('Windows runtime-prepare and runtime-apply succeed with host-checks artifacts and sibling plan state, while runtimeArtifact rejects junctions', { skip: !isWin }, t => {
  const f = createFixture(t, { slug: 'win-runtime-upgrade', workerConfig: { waitMs: 20 } });
  // Run step 01 once so state.json exists with pinned runtime_hash.
  const startRes = f.runCli(['start', '--step', '01']);
  assert.equal(startRes.status, 0, startRes.stdout + '\n' + startRes.stderr);

  // Add a host-checks file and a sibling plan state.json under .codex-plan-runner/ to exercise runtimeArtifact() on Windows paths.
  const hostChecksDir = path.join(f.stateDir, 'host-checks');
  ensurePrivateDirectory(hostChecksDir);
  writePrivateFileExclusive(path.join(hostChecksDir, 'note.log'), 'historical host check log\n');

  const siblingDir = path.join(f.root, '.codex-plan-runner', 'sibling-plan');
  ensurePrivateDirectory(siblingDir);
  writePrivateFileExclusive(path.join(siblingDir, 'state.json'), JSON.stringify({
    schema_version: 1,
    plan_id: 'sibling-plan',
    root: f.root,
    plan_hash: 'f'.repeat(64),
    steps: {},
  }, null, 2) + '\n');

  // Verify runtimeArtifact rejects NTFS directory junctions.
  const externalDir = path.join(f.container, 'runtime-outside');
  fs.mkdirSync(externalDir, { recursive: true });
  fs.writeFileSync(path.join(externalDir, 'x.txt'), 'outside');
  const junction = path.join(f.stateDir, 'junction-art');
  fs.symlinkSync(externalDir, junction, 'junction');
  try {
    assert.throws(() => runtimeArtifact(f.root, path.join(junction, 'x.txt')), /symlink/i);
  } finally {
    fs.rmdirSync(junction);
  }

  // Mutate the copied runtime slightly and commit a review note inside repo, then run runtime-prepare + runtime-apply.
  const copiedRuntimeFile = path.join(f.root, `docs/implementation-plans/${f.slug}/runner/protocol.mjs`);
  fs.appendFileSync(copiedRuntimeFile, '\n// reviewed upgrade marker\n');
  const reviewNoteRel = `docs/implementation-plans/${f.slug}/upgrade-note.md`;
  fs.writeFileSync(path.join(f.root, reviewNoteRel), '# Reviewed runtime upgrade\nChecked Windows Phase 2 runtime update.\n');

  const prep = f.runCli(['runtime-prepare', '--runtime-review-note', reviewNoteRel]);
  assert.equal(prep.status, 0, prep.stdout + '\n' + prep.stderr);
  const proposalMatch = prep.stdout.match(/Runtime upgrade proposal: (.+)/);
  const shaMatch = prep.stdout.match(/Proposal SHA-256: ([a-f0-9]{64})/);
  assert.ok(proposalMatch && shaMatch, `missing proposal metadata:\n${prep.stdout}`);

  const applied = f.runCli(['runtime-apply', '--proposal', proposalMatch[1].trim(), '--proposal-sha256', shaMatch[1].trim()]);
  assert.equal(applied.status, 0, applied.stdout + '\n' + applied.stderr);
  assert.match(applied.stdout, /Runtime upgrade reconciled/);
});

test('Windows failed auth preflight does not create .codex-plan-runner before real-user escalation', { skip: !isWin }, t => {
  const f = createFixture(t, { slug: 'win-auth-sandbox-guard' });
  const unauthBin = path.join(f.root, 'unauth-codex.mjs');
  fs.writeFileSync(unauthBin, 'console.log("Not logged in"); process.exit(1);\n');
  const localRun = path.join(f.root, `docs/implementation-plans/${f.slug}/runner/run.mjs`);

  const stateRoot = path.join(f.root, '.codex-plan-runner');
  assert.equal(fs.existsSync(stateRoot), false);

  const blocked = spawnSync(
    process.execPath,
    [localRun, 'preflight', '--step', '01', '--repo', f.root, '--manifest', f.manifestRel, '--codex-bin', unauthBin, '--json'],
    { cwd: f.container, env: f.env, encoding: 'utf8', timeout: 45000, windowsHide: true },
  );
  assert.equal(blocked.status, 2, blocked.stdout + '\n' + blocked.stderr);
  const report = JSON.parse(blocked.stdout);
  assert.equal(report.ready, false);
  assert.equal(report.report_file, null);
  assert.match(report.next_action, /outside the Codex workspace sandbox/i);
  assert.equal(fs.existsSync(stateRoot), false, 'failed auth preflight on Windows must not poison repo with sandbox-SID .codex-plan-runner');

  // Subsequent authenticated preflight (simulating escalated real-user run) succeeds cleanly.
  const ok = f.runCli(['preflight', '--step', '01', '--json']);
  assert.equal(ok.status, 0, ok.stdout + '\n' + ok.stderr);
  assert.equal(JSON.parse(ok.stdout).ready, true);
  assert.equal(fs.existsSync(stateRoot), true);
});
