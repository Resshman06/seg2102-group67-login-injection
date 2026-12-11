/**
 * NoSQL login-injection simulation + benchmark.
 *
 * For every dataset size and every login mode it measures:
 *   - legitimate logins (valid creds -> expect 200, wrong password -> expect 401)
 *   - injection attacks (operator / regex payloads -> a 200 means authentication bypass)
 *   - latency (avg / p50 / p95 / p99), CPU and memory
 * and finally runs a write-side integrity test against both collections.
 *
 * Outputs: results/nosql_metrics.csv, results/nosql_metrics.json,
 *          results/nosql_attack_breakdown.csv, results/nosql_integrity.csv
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import type { AddressInfo } from 'node:net';
import { parseArgs } from 'node:util';
import type { Db, ObjectId } from 'mongodb';
import { COLLECTIONS, connect, DB_NAME, MONGO_URI } from '../db/nosql/config.js';
import { initCollections } from '../db/nosql/init_collection.js';
import { seedCollections } from '../db/nosql/seed.js';
import { ADMIN_PASSWORD, ADMIN_USERNAME, passwordFor, usernameFor } from '../db/nosql/testData.js';
import { hashPassword } from '../src/auth/nosql/hash.js';
import { attemptLogin, LOGIN_MODES, type LoginMode, type LoginResult } from '../src/auth/nosql/loginHandlers.js';
import { createApp } from '../src/server.js';

// ----------------------------------------------------------------------------- CLI
const { values: args } = parseArgs({
  options: {
    sizes: { type: 'string', default: '1000,10000,50000' },
    iterations: { type: 'string', default: '300' }, // requests per category, per mode, per round
    rounds: { type: 'string', default: '3' },
    warmup: { type: 'string', default: '200' },
    transport: { type: 'string', default: 'http' }, // http | direct
    seed: { type: 'string', default: '67' },
    out: { type: 'string', default: 'results' },
  },
});
const SIZES = args.sizes!.split(',').map((s) => Number(s.trim()));
const ITER = Number(args.iterations);
const ROUNDS = Number(args.rounds);
const WARMUP = Number(args.warmup);
const TRANSPORT = args.transport as 'http' | 'direct';
const SEED = Number(args.seed);
const OUT_DIR = path.resolve(args.out!);

// ----------------------------------------------------------------------------- helpers
function mulberry32(a: number) {
  return () => {
    a |= 0; a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}
const rand = mulberry32(SEED);
const shuffle = <T>(arr: T[]): T[] => {
  const a = [...arr];
  for (let i = a.length - 1; i > 0; i--) { const j = Math.floor(rand() * (i + 1)); [a[i], a[j]] = [a[j], a[i]]; }
  return a;
};
const mean = (xs: number[]) => (xs.length ? xs.reduce((s, x) => s + x, 0) / xs.length : 0);
const pct = (xs: number[], p: number) => {
  if (!xs.length) return 0;
  const s = [...xs].sort((a, b) => a - b);
  return s[Math.min(s.length - 1, Math.ceil((p / 100) * s.length) - 1)];
};
const r2 = (x: number) => Math.round(x * 100) / 100;
const r3 = (x: number) => Math.round(x * 1000) / 1000;
const mb = (bytes: number) => r2(bytes / 1024 / 1024);

// ----------------------------------------------------------------------------- attack catalogue
interface Attack { id: string; name: string; body: unknown }
/** Every payload below is designed to bypass authentication on a naive query. */
const ATTACKS: Attack[] = [
  { id: 'A01', name: 'password $ne null (known user)', body: { username: ADMIN_USERNAME, password: { $ne: null } } },
  { id: 'A02', name: 'username+password $ne null', body: { username: { $ne: null }, password: { $ne: null } } },
  { id: 'A03', name: 'username+password $gt ""', body: { username: { $gt: '' }, password: { $gt: '' } } },
  { id: 'A04', name: 'username+password $regex .*', body: { username: { $regex: '.*' }, password: { $regex: '.*' } } },
  { id: 'A05', name: 'username $regex ^adm', body: { username: { $regex: '^adm' }, password: { $regex: '.*' } } },
  { id: 'A06', name: 'username $in [admin,root]', body: { username: { $in: ['admin', 'root'] }, password: { $ne: '' } } },
  { id: 'A07', name: 'username+password $nin []', body: { username: { $nin: [] }, password: { $nin: [] } } },
  { id: 'A08', name: 'username+password $exists true', body: { username: { $exists: true }, password: { $exists: true } } },
  { id: 'A09', name: 'password $gte "" (known user)', body: { username: ADMIN_USERNAME, password: { $gte: '' } } },
  { id: 'A10', name: 'password $not $eq (known user)', body: { username: ADMIN_USERNAME, password: { $not: { $eq: 'x' } } } },
  { id: 'A11', name: 'username $regex ^admin$ /i', body: { username: { $regex: '^admin$', $options: 'i' }, password: { $regex: '.' } } },
  { id: 'A12', name: 'password $type string', body: { username: ADMIN_USERNAME, password: { $type: 'string' } } },
];

// ----------------------------------------------------------------------------- transport
type Sender = (mode: LoginMode, body: unknown) => Promise<LoginResult>;
async function makeSender(db: Db): Promise<{ send: Sender; close: () => Promise<void> }> {
  if (TRANSPORT === 'direct') {
    return { send: (mode, body) => attemptLogin(db, mode, body), close: async () => {} };
  }
  const server = createApp(db).listen(0, '127.0.0.1');
  await new Promise<void>((r) => server.once('listening', () => r()));
  const base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  return {
    send: async (mode, body) => {
      const res = await fetch(`${base}/api/nosql/login/${mode}`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(body),
      });
      return { status: res.status as LoginResult['status'], body: (await res.json()) as LoginResult['body'] };
    },
    close: () => new Promise<void>((r) => server.close(() => r())),
  };
}

// ----------------------------------------------------------------------------- accumulators
interface ModeAcc {
  legitLat: number[]; wrongLat: number[]; attackLat: number[];
  legitOk: number; legitN: number; wrongRejected: number; wrongN: number;
  attackN: number; bypass: number; privBypass: number; a400: number; a401: number; a5xx: number;
  cpuUs: number; wallMs: number; reqs: number; rssPeak: number; heapEnd: number; mongodResidentMb: number;
}
const newAcc = (): ModeAcc => ({
  legitLat: [], wrongLat: [], attackLat: [], legitOk: 0, legitN: 0, wrongRejected: 0, wrongN: 0,
  attackN: 0, bypass: 0, privBypass: 0, a400: 0, a401: 0, a5xx: 0,
  cpuUs: 0, wallMs: 0, reqs: 0, rssPeak: 0, heapEnd: 0, mongodResidentMb: 0,
});
interface BreakdownAcc { attempts: number; bypasses: number; s400: number; s401: number; s5xx: number }

// ----------------------------------------------------------------------------- run one phase
async function runPhase(
  send: Sender, db: Db, mode: LoginMode, size: number, acc: ModeAcc, breakdown: Map<string, BreakdownAcc>,
): Promise<void> {
  const randomUserIdx = () => 1 + Math.floor(rand() * (size - 1));

  // warm-up (not recorded): JIT, connection pool, WiredTiger cache
  for (let i = 0; i < WARMUP; i++) {
    const idx = randomUserIdx();
    await send(mode, { username: usernameFor(idx), password: passwordFor(idx) });
  }

  let peak = 0;
  const sampler = setInterval(() => { peak = Math.max(peak, process.memoryUsage().rss); }, 20);
  const cpu0 = process.cpuUsage();
  const t0 = performance.now();
  let reqs = 0;

  // 1) legitimate logins with valid credentials (admin included ~5% of the time)
  for (let i = 0; i < ITER; i++) {
    const useAdmin = rand() < 0.05;
    const idx = randomUserIdx();
    const body = useAdmin ? { username: ADMIN_USERNAME, password: ADMIN_PASSWORD } : { username: usernameFor(idx), password: passwordFor(idx) };
    const s = performance.now();
    const r = await send(mode, body);
    acc.legitLat.push(performance.now() - s);
    acc.legitN++; reqs++;
    if (r.status === 200 && r.body.success) acc.legitOk++;
  }

  // 2) legitimate users with a wrong password (must be rejected with 401)
  for (let i = 0; i < ITER; i++) {
    const idx = randomUserIdx();
    const s = performance.now();
    const r = await send(mode, { username: usernameFor(idx), password: 'definitely-wrong-password' });
    acc.wrongLat.push(performance.now() - s);
    acc.wrongN++; reqs++;
    if (r.status === 401) acc.wrongRejected++;
  }

  // 3) injection attacks, cycling through the catalogue in random order
  const repeats = Math.max(1, Math.round(ITER / ATTACKS.length));
  for (let rep = 0; rep < repeats; rep++) {
    for (const atk of shuffle(ATTACKS)) {
      const s = performance.now();
      const r = await send(mode, atk.body);
      acc.attackLat.push(performance.now() - s);
      acc.attackN++; reqs++;
      const key = `${mode}|${atk.id}`;
      const b = breakdown.get(key) ?? { attempts: 0, bypasses: 0, s400: 0, s401: 0, s5xx: 0 };
      b.attempts++;
      if (r.status === 200 && r.body.success) {
        acc.bypass++; b.bypasses++;
        if (r.body.user?.role === 'admin') acc.privBypass++;
      } else if (r.status === 400) { acc.a400++; b.s400++; }
      else if (r.status === 401) { acc.a401++; b.s401++; }
      else { acc.a5xx++; b.s5xx++; }
      breakdown.set(key, b);
    }
  }

  const wall = performance.now() - t0;
  const cpu = process.cpuUsage(cpu0);
  clearInterval(sampler);
  peak = Math.max(peak, process.memoryUsage().rss);

  acc.cpuUs += cpu.user + cpu.system;
  acc.wallMs += wall;
  acc.reqs += reqs;
  acc.rssPeak = Math.max(acc.rssPeak, peak);
  acc.heapEnd = process.memoryUsage().heapUsed;
  try {
    const st = await db.admin().command({ serverStatus: 1 });
    acc.mongodResidentMb = Math.max(acc.mongodResidentMb, Number(st?.mem?.resident ?? 0));
  } catch { /* serverStatus may be restricted on managed clusters */ }
}

// ----------------------------------------------------------------------------- integrity test
interface IntegrityRow { test: string; unvalidated: 'ACCEPTED' | 'REJECTED'; schema_validated: 'ACCEPTED' | 'REJECTED' }
async function runIntegrityTests(db: Db): Promise<IntegrityRow[]> {
  const good = () => ({ passwordHash: hashPassword('x'), role: 'user', createdAt: new Date() });
  const tests: { name: string; doc: Record<string, unknown> }[] = [
    { name: 'W1 username is an operator object {$ne:null}', doc: { ...good(), username: { $ne: null } } },
    { name: 'W2 extra privileged field isAdmin:true', doc: { ...good(), username: 'w2_extra_field', isAdmin: true } },
    { name: 'W3 role outside enum ("superadmin")', doc: { ...good(), username: 'w3_bad_role', role: 'superadmin' } },
    { name: 'W4 plaintext password stored as passwordHash', doc: { ...good(), username: 'w4_plain_pw', passwordHash: 'password123' } },
    { name: 'W5 username with SQL/NoSQL meta-characters', doc: { ...good(), username: "x' OR '1'='1" } },
    { name: 'W6 required field "role" missing', doc: { username: 'w6_no_role', passwordHash: hashPassword('x'), createdAt: new Date() } },
    { name: 'W7 createdAt stored as string', doc: { ...good(), username: 'w7_bad_date', createdAt: '2026-01-01' } },
    { name: 'W8 well-formed document (control, must be accepted)', doc: { ...good(), username: 'w8_valid_ctrl' } },
  ];
  const rows: IntegrityRow[] = [];
  for (const t of tests) {
    const outcome: Record<string, 'ACCEPTED' | 'REJECTED'> = {};
    for (const [label, name] of [['unvalidated', COLLECTIONS.unvalidated], ['schema_validated', COLLECTIONS.validated]] as const) {
      const col = db.collection(name);
      try {
        const res = await col.insertOne({ ...t.doc });
        outcome[label] = 'ACCEPTED';
        await col.deleteOne({ _id: res.insertedId as ObjectId }); // clean up
      } catch { outcome[label] = 'REJECTED'; }
    }
    rows.push({ test: t.name, unvalidated: outcome.unvalidated, schema_validated: outcome.schema_validated });
  }
  return rows;
}

// ----------------------------------------------------------------------------- main
async function main() {
  if (!['http', 'direct'].includes(TRANSPORT)) throw new Error('--transport must be http or direct');
  fs.mkdirSync(OUT_DIR, { recursive: true });
  const { client, db } = await connect();
  const buildInfo = await db.admin().command({ buildInfo: 1 });
  await initCollections(db);
  const { send, close } = await makeSender(db);

  console.log('='.repeat(78));
  console.log('NoSQL login-injection simulation  (SEG2102 Group 67)');
  console.log(`MongoDB ${buildInfo.version} @ ${MONGO_URI}/${DB_NAME} | transport=${TRANSPORT} | sizes=${SIZES.join(',')}`);
  console.log(`iterations=${ITER}/category  rounds=${ROUNDS}  warmup=${WARMUP}  prng-seed=${SEED}  attacks=${ATTACKS.length}`);
  console.log('='.repeat(78));

  const startedAt = new Date().toISOString();
  const metrics: Record<string, unknown>[] = [];
  const breakdownRows: Record<string, unknown>[] = [];
  let integrity: IntegrityRow[] = [];

  for (const size of SIZES) {
    const seeded = await seedCollections(db, size);
    console.log(`\n[size ${size}] seeded both collections in ${(seeded.ms / 1000).toFixed(2)} s`);
    if (integrity.length === 0) integrity = await runIntegrityTests(db);

    const acc = new Map<LoginMode, ModeAcc>(LOGIN_MODES.map((m) => [m, newAcc()]));
    const breakdown = new Map<string, BreakdownAcc>();

    for (let round = 1; round <= ROUNDS; round++) {
      for (const mode of shuffle([...LOGIN_MODES])) { // random order each round limits ordering bias
        await runPhase(send, db, mode, size, acc.get(mode)!, breakdown);
      }
      console.log(`[size ${size}] round ${round}/${ROUNDS} complete`);
    }

    for (const mode of LOGIN_MODES) {
      const a = acc.get(mode)!;
      const prevention = a.attackN ? ((a.attackN - a.bypass) / a.attackN) * 100 : 0;
      metrics.push({
        db_type: 'nosql_mongodb', mode, dataset_size: size, transport: TRANSPORT, rounds: ROUNDS, iterations: ITER,
        legit_requests: a.legitN,
        legit_success_rate_pct: r2((a.legitOk / a.legitN) * 100),
        wrong_pw_requests: a.wrongN,
        wrong_pw_rejection_rate_pct: r2((a.wrongRejected / a.wrongN) * 100),
        attack_requests: a.attackN,
        attack_bypasses: a.bypass,
        privileged_bypasses: a.privBypass,
        attack_prevention_rate_pct: r2(prevention),
        attack_rejected_400: a.a400,
        attack_denied_401: a.a401,
        attack_errors_5xx: a.a5xx,
        avg_latency_ms: r3(mean(a.legitLat)),
        p50_latency_ms: r3(pct(a.legitLat, 50)),
        p95_latency_ms: r3(pct(a.legitLat, 95)),
        p99_latency_ms: r3(pct(a.legitLat, 99)),
        wrong_pw_avg_latency_ms: r3(mean(a.wrongLat)),
        attack_avg_latency_ms: r3(mean(a.attackLat)),
        cpu_pct: r2((a.cpuUs / 1000 / a.wallMs) * 100),
        cpu_ms_per_request: r3(a.cpuUs / 1000 / a.reqs),
        rss_peak_mb: mb(a.rssPeak),
        heap_used_mb: mb(a.heapEnd),
        mongod_resident_mb: r2(a.mongodResidentMb),
        timestamp: new Date().toISOString(),
      });
    }
    for (const [key, b] of breakdown) {
      const [mode, id] = key.split('|');
      const atk = ATTACKS.find((x) => x.id === id)!;
      breakdownRows.push({
        dataset_size: size, mode, attack_id: id, attack: atk.name, attempts: b.attempts, bypasses: b.bypasses,
        prevented_pct: r2(((b.attempts - b.bypasses) / b.attempts) * 100), http_400: b.s400, http_401: b.s401, http_5xx: b.s5xx,
      });
    }
  }
  await close();

  // ------------------------------------------------------------------ write result files
  const toCsv = (rows: Record<string, unknown>[]) => {
    const cols = Object.keys(rows[0]);
    return [cols.join(','), ...rows.map((r) => cols.map((c) => JSON.stringify(r[c] ?? '')).join(','))].join('\n') + '\n';
  };
  const cpus = os.cpus();
  const environment = {
    startedAt, finishedAt: new Date().toISOString(),
    node: process.version, mongodb: buildInfo.version,
    os: `${os.type()} ${os.release()} (${os.arch()})`,
    cpu: cpus[0]?.model, logical_cores: cpus.length,
    ram_gb: r2(os.totalmem() / 1024 ** 3),
    config: { sizes: SIZES, iterations: ITER, rounds: ROUNDS, warmup: WARMUP, transport: TRANSPORT, prng_seed: SEED },
  };
  fs.writeFileSync(path.join(OUT_DIR, 'nosql_metrics.csv'), toCsv(metrics));
  fs.writeFileSync(path.join(OUT_DIR, 'nosql_metrics.json'), JSON.stringify({ environment, attacks: ATTACKS, metrics, attack_breakdown: breakdownRows, integrity }, null, 2));
  fs.writeFileSync(path.join(OUT_DIR, 'nosql_attack_breakdown.csv'), toCsv(breakdownRows));
  fs.writeFileSync(path.join(OUT_DIR, 'nosql_integrity.csv'), toCsv(integrity as unknown as Record<string, unknown>[]));

  // ------------------------------------------------------------------ stdout summary
  console.log('\n' + '='.repeat(78) + '\nSUMMARY (per mode and dataset size)\n' + '='.repeat(78));
  console.table(metrics.map((m) => ({
    size: m.dataset_size, mode: m.mode,
    'legit OK %': m.legit_success_rate_pct, 'attacks': m.attack_requests, 'bypasses': m.attack_bypasses,
    'prevention %': m.attack_prevention_rate_pct, 'avg ms': m.avg_latency_ms, 'p95 ms': m.p95_latency_ms,
    'CPU %': m.cpu_pct, 'RSS MB': m.rss_peak_mb,
  })));
  console.log('\nWRITE-SIDE DATA INTEGRITY ($jsonSchema)');
  console.table(integrity);
  console.log(`\nFiles written to ${OUT_DIR}:\n  nosql_metrics.csv | nosql_metrics.json | nosql_attack_breakdown.csv | nosql_integrity.csv`);
  await client.close();
}

main().catch((e) => { console.error(e); process.exit(1); });
