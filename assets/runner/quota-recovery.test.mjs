import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { main } from './runner.mjs';
import { canonicalPath } from './platform-fs.mjs';

const FIVE_HOURS_MS = 5 * 60 * 60 * 1000;
const SEVEN_DAYS_MS = 7 * 24 * 60 * 60 * 1000;

// Sanitized real Codex CLI ChatGPT subscription-limit diagnostic regression fixtures.
function fiveHourLimitDiagnostic(resetIso) {
  return `You've hit your usage limit. Upgrade to Pro (https://openai.com/chatgpt/pricing) or try again at ${resetIso}.`;
}

function weeklyLimitDiagnostic(resetIso) {
  return `Usage limit reached: weekly subscription limit resets at ${resetIso}.`;
}

function createSimulatedClock(initialIso = '2026-11-29T10:00:00.000Z', { onWait } = {}) {
  let current = Date.parse(initialIso);
  const waits = [];
  return {
    waits,
    get current() { return current; },
    set(ms) { current = ms; },
    advance(ms) { current += ms; },
    now: () => current,
    async waitUntil(deadline, signal) {
      waits.push({ startedAt: current, deadline, deltaMs: deadline - current });
      if (onWait) {
        await onWait({ deadline, signal, clock: this });
        return;
      }
      if (!signal.aborted && deadline > current) current = deadline;
    },
  };
}

function createQuotaFixture(t, { stepsCount = 1, scenario }) {
  const dir = canonicalPath(fs.mkdtempSync(path.join(os.tmpdir(), 'plan-quota-test-')));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const root = path.join(dir, 'repo');
  const codexHome = path.join(dir, 'codex-home');
  fs.mkdirSync(root, { recursive: true });
  fs.mkdirSync(codexHome, { recursive: true });

  const planDir = path.join(root, 'docs', 'implementation-plans', 'quota-demo');
  fs.mkdirSync(planDir, { recursive: true });
  fs.writeFileSync(path.join(planDir, 'request.md'), '# Quota test\n');
  fs.writeFileSync(path.join(planDir, 'shared-contract.md'), '# Contract\n');
  fs.writeFileSync(path.join(planDir, 'worker-contract.md'), '# Worker contract\n');

  const steps = [];
  for (let i = 1; i <= stepsCount; i++) {
    const id = String(i).padStart(2, '0');
    fs.writeFileSync(path.join(planDir, `${id}-plan.md`), `# Package ${id}\n`);
    steps.push({
      id,
      title: `Package ${id}`,
      plan: `docs/implementation-plans/quota-demo/${id}-plan.md`,
      validation: `docs/implementation-plans/quota-demo/${id}-validation.json`,
      handoff: `docs/implementation-plans/quota-demo/${id}-handoff.md`,
      dependencies: i > 1 ? [String(i - 1).padStart(2, '0')] : [],
      manual: false,
    });
  }
  const manifestRel = 'docs/implementation-plans/quota-demo/runner-manifest.json';
  fs.writeFileSync(path.join(root, manifestRel), JSON.stringify({
    schema_version: 1,
    plan_id: 'quota-demo',
    source: 'docs/implementation-plans/quota-demo/request.md',
    contract: 'docs/implementation-plans/quota-demo/shared-contract.md',
    worker_contract: 'docs/implementation-plans/quota-demo/worker-contract.md',
    ready: true,
    recovery: {
      schema_version: 1,
      packages: Object.fromEntries(steps.map(s => [s.id, { local_repair: false, recipes: [] }])),
    },
    acceptance: { schema_version: 1, mode: 'legacy', packages: {} },
    steps,
  }, null, 2));

  const counterFile = path.join(dir, 'calls.json');
  const scenarioFile = path.join(dir, 'scenario.json');
  fs.writeFileSync(counterFile, JSON.stringify([]));
  fs.writeFileSync(scenarioFile, JSON.stringify(scenario));

  const fakeCodex = path.join(dir, 'fake-codex.mjs');
  fs.writeFileSync(fakeCodex, `#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';

const args = process.argv.slice(2);
if (args[0] === 'login' && args[1] === 'status') {
  console.log('Logged in using ChatGPT');
  process.exit(0);
}
const option = flag => { const i = args.indexOf(flag); return i >= 0 ? args[i + 1] : null; };
const resumedIdx = args.indexOf('resume');
const resumedThread = resumedIdx >= 0 ? (args.slice(resumedIdx + 1).find(a => /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(a)) || null) : null;
const root = option('-C') || process.cwd();
const outFile = option('--output-last-message');

let prompt = '';
process.stdin.setEncoding('utf8');
process.stdin.on('data', chunk => { prompt += chunk; });
process.stdin.on('end', () => {
  const pkg = (prompt.match(/^PACKAGE_ID:\\s*(\\d\\d)$/m) || [])[1];
  const attemptId = (prompt.match(/^ATTEMPT_ID:\\s*([a-f0-9-]+)$/m) || [])[1];
  const calls = JSON.parse(fs.readFileSync(${JSON.stringify(counterFile)}, 'utf8'));
  const scenario = JSON.parse(fs.readFileSync(${JSON.stringify(scenarioFile)}, 'utf8'));
  const callIndex = calls.length;
  const threadId = resumedThread || \`00000000-0000-4000-8000-0000000000\${pkg}\`;
  calls.push({ index: callIndex, pkg, attemptId, resumedThread, threadId });
  fs.writeFileSync(${JSON.stringify(counterFile)}, JSON.stringify(calls, null, 2));

  const action = scenario[callIndex] || { type: 'complete' };
  if (!resumedThread) console.log(JSON.stringify({ type: 'thread.started', thread_id: threadId }));

  if (action.type === 'rate-limit') {
    console.log(JSON.stringify({ type: 'error', message: action.message }));
    console.log(JSON.stringify({ type: 'turn.failed', error: { message: action.message } }));
    process.stderr.write(action.message + '\\n');
    process.exit(1);
  }

  const valRel = \`docs/implementation-plans/quota-demo/\${pkg}-validation.json\`;
  const handoffRel = \`docs/implementation-plans/quota-demo/\${pkg}-handoff.md\`;
  const sourceFile = \`pkg-\${pkg}.txt\`;
  fs.writeFileSync(path.join(root, sourceFile), \`done \${pkg}\\n\`);
  const head = execFileSync('git', ['-C', root, 'rev-parse', 'HEAD'], { encoding: 'utf8' }).trim();
  const branch = execFileSync('git', ['-C', root, 'branch', '--show-current'], { encoding: 'utf8' }).trim();
  fs.writeFileSync(path.join(root, valRel), JSON.stringify({
    schema_version: 1,
    package_id: pkg,
    attempt_id: attemptId,
    status: 'completed',
    source: { head, branch, dirty: true },
    checks: [{ command: 'node -e "process.exit(0)"', exit_code: 0, passed: true }],
    changed_files: [sourceFile],
    fixtures: [{ id: 'fake-codex-quota', kind: 'synthetic', location: sourceFile }],
    blockers: [],
    handoff_file: handoffRel,
  }, null, 2));
  fs.writeFileSync(path.join(root, handoffRel), \`# Handoff \${pkg}\\n\\nCompleted cleanly.\\n\`);
  fs.writeFileSync(outFile, JSON.stringify({
    schema_version: 1,
    package_id: pkg,
    attempt_id: attemptId,
    status: 'completed',
    summary: \`Completed package \${pkg}.\`,
    validation_file: valRel,
    handoff_file: handoffRel,
    blockers: [],
  }));
  console.log(JSON.stringify({ type: 'turn.completed' }));
});
`);
  if (process.platform !== 'win32') fs.chmodSync(fakeCodex, 0o755);

  const nullDev = process.platform === 'win32' ? 'NUL' : '/dev/null';
  const gitEnv = { ...process.env, GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_GLOBAL: nullDev };
  execFileSync('git', ['-C', root, 'init', '--quiet', '-b', 'main'], { env: gitEnv });
  fs.writeFileSync(path.join(root, '.gitignore'), '/.codex-plan-runner/\n');
  execFileSync('git', ['-C', root, 'add', '.'], { env: gitEnv });
  execFileSync('git', ['-C', root, '-c', 'user.name=Test', '-c', 'user.email=test@example.invalid', '-c', `core.hooksPath=${nullDev}`, '-c', 'commit.gpgSign=false', 'commit', '--quiet', '-m', 'init'], { env: gitEnv });

  const prevCodexHome = process.env.CODEX_HOME;
  const prevWorker = process.env.CODEX_PLAN_WORKER;
  const prevSup = process.env.CODEX_RECOVERY_SUPERVISOR;
  process.env.CODEX_HOME = codexHome;
  delete process.env.CODEX_PLAN_WORKER;
  delete process.env.CODEX_RECOVERY_SUPERVISOR;
  t.after(() => {
    if (prevCodexHome === undefined) delete process.env.CODEX_HOME;
    else process.env.CODEX_HOME = prevCodexHome;
    if (prevWorker === undefined) delete process.env.CODEX_PLAN_WORKER;
    else process.env.CODEX_PLAN_WORKER = prevWorker;
    if (prevSup === undefined) delete process.env.CODEX_RECOVERY_SUPERVISOR;
    else process.env.CODEX_RECOVERY_SUPERVISOR = prevSup;
  });

  const stateFile = path.join(root, '.codex-plan-runner', 'quota-demo', 'state.json');
  const run = (command, extraArgs = [], lifecycle = {}) => main([
    command,
    '--repo', root,
    '--manifest', manifestRel,
    '--codex-bin', fakeCodex,
    '--progress-seconds', '0',
    ...extraArgs,
  ], lifecycle);

  const readState = () => JSON.parse(fs.readFileSync(stateFile, 'utf8'));
  const readCalls = () => JSON.parse(fs.readFileSync(counterFile, 'utf8'));
  return { root, stateFile, run, readState, readCalls };
}

test('5-hour Codex subscription quota recovers automatically in-process without restarting the runner', async t => {
  const startIso = '2026-11-29T10:00:00.000Z';
  const resetIso = new Date(Date.parse(startIso) + FIVE_HOURS_MS).toISOString();
  const clock = createSimulatedClock(startIso);
  const f = createQuotaFixture(t, {
    stepsCount: 1,
    scenario: [
      { type: 'rate-limit', message: fiveHourLimitDiagnostic(resetIso) },
      { type: 'complete' },
    ],
  });

  const code = await f.run('start', ['--step', '01'], { clock });
  assert.equal(code, 0);
  assert.equal(clock.waits.length, 1);
  assert.ok(clock.waits[0].deltaMs >= FIVE_HOURS_MS, 'must wait at least the full 5-hour provider reset window');
  assert.ok(clock.current >= Date.parse(resetIso));

  const calls = f.readCalls();
  assert.equal(calls.length, 2);
  assert.equal(calls[0].resumedThread, null);
  assert.equal(calls[1].resumedThread, calls[0].threadId, 'must resume the exact saved thread_id');

  const state = f.readState();
  assert.equal(state.steps['01'].status, 'completed');
  assert.equal(state.steps['01'].rate_limit_count, 1);
  assert.equal(state.steps['01'].retry_at, undefined);
});

test('5-hour quota cooldown persists across interruption and resumes exact session after clock advance', async t => {
  const startIso = '2026-11-29T10:00:00.000Z';
  const resetIso = new Date(Date.parse(startIso) + FIVE_HOURS_MS).toISOString();
  const controller = new AbortController();
  const clock = createSimulatedClock(startIso, {
    async onWait() { controller.abort(); },
  });
  const f = createQuotaFixture(t, {
    stepsCount: 1,
    scenario: [
      { type: 'rate-limit', message: fiveHourLimitDiagnostic(resetIso) },
      { type: 'complete' },
    ],
  });

  const firstCode = await f.run('start', ['--step', '01'], { clock, signal: controller.signal });
  assert.equal(firstCode, 143);
  const midState = f.readState();
  assert.equal(midState.steps['01'].status, 'interrupted');
  assert.equal(midState.steps['01'].rate_limit_count, 1);
  assert.ok(Date.parse(midState.steps['01'].retry_at) >= Date.parse(resetIso));
  const savedThread = midState.steps['01'].thread_id;
  assert.ok(savedThread);

  // Advance simulated clock past the 5-hour reset and invoke a fresh resume.
  const resumeClock = createSimulatedClock(new Date(Date.parse(midState.steps['01'].retry_at) + 1000).toISOString());
  const secondCode = await f.run('resume', ['--step', '01'], { clock: resumeClock });
  assert.equal(secondCode, 0);
  assert.equal(resumeClock.waits.length, 0, 'deadline already elapsed; should resume immediately');

  const calls = f.readCalls();
  assert.equal(calls.length, 2);
  assert.equal(calls[1].resumedThread, savedThread);
  assert.equal(f.readState().steps['01'].status, 'completed');
});

test('unlimited rate retries (--max-rate-retries 0) survives multiple sequential 5-hour windows across packages', async t => {
  const t0 = Date.parse('2026-11-29T10:00:00.000Z');
  const reset1 = new Date(t0 + FIVE_HOURS_MS).toISOString();
  const reset2 = new Date(t0 + FIVE_HOURS_MS * 2 + 60_000).toISOString();
  const reset3 = new Date(t0 + FIVE_HOURS_MS * 3 + 120_000).toISOString();
  const clock = createSimulatedClock(new Date(t0).toISOString());
  const f = createQuotaFixture(t, {
    stepsCount: 2,
    scenario: [
      { type: 'rate-limit', message: fiveHourLimitDiagnostic(reset1) },
      { type: 'rate-limit', message: fiveHourLimitDiagnostic(reset2) },
      { type: 'complete' },
      { type: 'rate-limit', message: fiveHourLimitDiagnostic(reset3) },
      { type: 'complete' },
    ],
  });

  const code = await f.run('start', ['--from', '01', '--to', '02', '--max-rate-retries', '0'], { clock });
  assert.equal(code, 0);
  assert.equal(clock.waits.length, 3);
  const state = f.readState();
  assert.equal(state.steps['01'].status, 'completed');
  assert.equal(state.steps['01'].rate_limit_count, 2);
  assert.equal(state.steps['02'].status, 'completed');
  assert.equal(state.steps['02'].rate_limit_count, 1);
});

test('finite --max-rate-retries stops with exit code 75 and preserves cooldown', async t => {
  const t0 = Date.parse('2026-11-29T10:00:00.000Z');
  const reset1 = new Date(t0 + FIVE_HOURS_MS).toISOString();
  const reset2 = new Date(t0 + FIVE_HOURS_MS * 2 + 60_000).toISOString();
  const clock = createSimulatedClock(new Date(t0).toISOString());
  const f = createQuotaFixture(t, {
    stepsCount: 1,
    scenario: [
      { type: 'rate-limit', message: fiveHourLimitDiagnostic(reset1) },
      { type: 'rate-limit', message: fiveHourLimitDiagnostic(reset2) },
      { type: 'complete' },
    ],
  });

  const code = await f.run('start', ['--step', '01', '--max-rate-retries', '1'], { clock });
  assert.equal(code, 75);
  const state = f.readState();
  assert.equal(state.steps['01'].rate_limit_count, 2);
  assert.ok(Date.parse(state.steps['01'].retry_at) >= Date.parse(reset2));
});

test('weekly subscription limit horizon and missing reset timestamp fallback both recover cleanly', async t => {
  const t0 = Date.parse('2026-11-29T10:00:00.000Z');
  const weeklyReset = new Date(t0 + SEVEN_DAYS_MS).toISOString();
  const clock = createSimulatedClock(new Date(t0).toISOString());
  const f = createQuotaFixture(t, {
    stepsCount: 1,
    scenario: [
      { type: 'rate-limit', message: weeklyLimitDiagnostic(weeklyReset) },
      { type: 'rate-limit', message: 'Rate limit exceeded (429 Too Many Requests); please retry later.' },
      { type: 'complete' },
    ],
  });

  const code = await f.run('start', ['--step', '01', '--retry-delay-seconds', '30', '--max-delay-seconds', '120'], { clock });
  assert.equal(code, 0);
  assert.equal(clock.waits.length, 2);
  assert.ok(clock.waits[0].deltaMs >= SEVEN_DAYS_MS, 'weekly limit must honor 7-day reset horizon');
  assert.ok(clock.waits[1].deltaMs >= 30_000 && clock.waits[1].deltaMs <= 150_000, 'missing timestamp must use bounded backoff');
  assert.equal(f.readState().steps['01'].status, 'completed');
});

test('system clock jumps backward and forward during cooldown wait honor the persisted deadline', async t => {
  const t0 = Date.parse('2026-11-29T10:00:00.000Z');
  const resetIso = new Date(t0 + FIVE_HOURS_MS).toISOString();
  let stepsObserved = 0;

  // Simulate wall-clock jump backward (-30m) then forward past the deadline (+6h).
  let current = t0;
  const clock = {
    now: () => current,
    async waitUntil(deadline, signal) {
      while (!signal.aborted && current < deadline) {
        stepsObserved++;
        if (stepsObserved === 1) {
          current -= 30 * 60 * 1000; // Backward NTP clock step: must NOT exit wait early!
        } else {
          current = deadline + 60_000; // Forward resume/clock step past deadline.
        }
        await Promise.resolve();
      }
    },
  };

  const f = createQuotaFixture(t, {
    stepsCount: 1,
    scenario: [
      { type: 'rate-limit', message: fiveHourLimitDiagnostic(resetIso) },
      { type: 'complete' },
    ],
  });

  const code = await f.run('start', ['--step', '01'], { clock });
  assert.equal(code, 0);
  assert.equal(stepsObserved, 2, 'must stay waiting after backward clock step and resume once clock passes deadline');
  assert.ok(current >= Date.parse(resetIso));
  assert.equal(f.readState().steps['01'].status, 'completed');
});
