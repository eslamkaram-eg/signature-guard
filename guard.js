#!/usr/bin/env node
/**
 * Webhook signature guard: verifies HMAC-SHA256 signatures, enforces a
 * timestamp window, and blocks replayed event ids.
 *
 * Naive receiver: accepts whatever arrives (the common build).
 * Guarded receiver: verifies signature, rejects stale timestamps, blocks replays.
 *
 * Usage: node guard.js            (runs the seeded benchmark and writes out/)
 *        node guard.js --serve    (starts the HTTP receiver on PORT, default 8787)
 */
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const http = require('http');

const SECRET = process.env.WEBHOOK_SECRET || 'dev-secret-not-for-production';
const WINDOW_SECONDS = Number(process.env.WINDOW_SECONDS || 300);

function sign(body, ts, secret = SECRET) {
  return crypto.createHmac('sha256', secret).update(`${ts}.${body}`).digest('hex');
}

function safeEqual(a, b) {
  const ab = Buffer.from(String(a));
  const bb = Buffer.from(String(b));
  if (ab.length !== bb.length) return false;
  return crypto.timingSafeEqual(ab, bb);
}

/** Guarded verification. Returns {ok, reason}. */
function verify({ body, signature, timestamp, eventId, now = Date.now() }, seen = new Set()) {
  if (!signature || !timestamp) return { ok: false, reason: 'missing_signature' };
  const ts = Number(timestamp);
  if (!Number.isFinite(ts)) return { ok: false, reason: 'bad_timestamp' };
  const ageSeconds = Math.abs(now / 1000 - ts);
  if (ageSeconds > WINDOW_SECONDS) return { ok: false, reason: 'stale_timestamp' };
  const expected = sign(body, timestamp);
  if (!safeEqual(expected, signature)) return { ok: false, reason: 'bad_signature' };
  if (!eventId) return { ok: false, reason: 'missing_event_id' };
  if (seen.has(eventId)) return { ok: false, reason: 'replay' };
  seen.add(eventId);
  return { ok: true, reason: 'accepted' };
}

/* ---------------------------- seeded benchmark ---------------------------- */

function mulberry32(a) {
  return function () {
    a |= 0; a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function buildStream(n, opts) {
  const rnd = mulberry32(opts.seed);
  const now = Date.now();
  const out = [];
  for (let i = 0; i < n; i++) {
    const body = JSON.stringify({ id: `evt_${i}`, type: 'order.created', amount: Math.round(rnd() * 10000) / 100, seq: i });
    const ts = Math.floor(now / 1000);
    const kind = rnd();
    let delivery = { body, timestamp: String(ts), signature: sign(body, String(ts)), eventId: `evt_${i}`, label: 'valid' };
    if (kind < opts.forgedPct) {
      delivery.signature = sign(body, String(ts), 'attacker-secret');
      delivery.label = 'forged';
    } else if (kind < opts.forgedPct + opts.replayPct) {
      delivery.eventId = `evt_${Math.max(0, i - 1)}`;   // same event id delivered again
      delivery.label = 'replay';
    } else if (kind < opts.forgedPct + opts.replayPct + opts.stalePct) {
      const oldTs = ts - (WINDOW_SECONDS + 60);
      delivery.timestamp = String(oldTs);
      delivery.signature = sign(body, String(oldTs));
      delivery.label = 'stale';
    }
    out.push(delivery);
  }
  return out;
}

function runBenchmark(n = 2000, opts = { forgedPct: 0.10, replayPct: 0.05, stalePct: 0.03, seed: 20261210 }) {
  const stream = buildStream(n, opts);
  const truth = stream.map((d) => d.label);
  const t0 = process.hrtime.bigint();

  // Naive receiver: writes everything it receives.
  const naiveRows = [];
  for (const d of stream) naiveRows.push(d.eventId);

  // Guarded receiver.
  const seen = new Set();
  const guardedRows = [];
  const reasons = {};
  const now = Date.now();
  let invalidAccepted = 0;
  let validRejected = 0;
  stream.forEach((d, i) => {
    const r = verify({ body: d.body, signature: d.signature, timestamp: d.timestamp, eventId: d.eventId, now }, seen);
    reasons[r.reason] = (reasons[r.reason] || 0) + 1;
    const truthLabel = truth[i];
    if (r.ok) {
      guardedRows.push(d.eventId);
      if (truthLabel !== 'valid') invalidAccepted++;
    } else if (truthLabel === 'valid') {
      validRejected++;
    }
  });
  const elapsedMs = Number(process.hrtime.bigint() - t0) / 1e6;
  const invalid = truth.filter((t) => t !== 'valid').length;
  const validCount = truth.filter((t) => t === 'valid').length;

  return {
    events: n,
    valid: validCount,
    forged: truth.filter((t) => t === 'forged').length,
    replays: truth.filter((t) => t === 'replay').length,
    stale: truth.filter((t) => t === 'stale').length,
    naive: { accepted: naiveRows.length, rejected: 0, rows_written: naiveRows.length },
    guarded: { accepted: guardedRows.length, rejected: n - guardedRows.length, rows_written: guardedRows.length, reasons },
    note: 'A replay is blocked only if the event id it repeats was already written; a replay whose original was itself rejected is accepted, because nothing has been written for that id yet.',
    invalid_seeded: invalid,
    guarded_invalid_accepted: invalidAccepted,
    guarded_valid_rejected: validRejected,
    elapsed_ms: Math.round(elapsedMs * 100) / 100,
    us_per_event: Math.round((elapsedMs * 1000 / n) * 100) / 100,
  };
}

function writeReport(res) {
  const outDir = path.join(__dirname, 'out');
  fs.mkdirSync(outDir, { recursive: true });
  fs.writeFileSync(path.join(outDir, 'guard-report.json'), JSON.stringify(res, null, 2));
  const md = [
    '# Webhook signature guard - measured result',
    '',
    `Seeded stream: ${res.events} deliveries = ${res.valid} valid, ${res.forged} forged signatures, ${res.replays} replays, ${res.stale} stale timestamps.`,
    '',
    '| Receiver | Accepted | Rejected | Rows written | Forged / replay / stale accepted |',
    '|---|---|---|---|---|',
    `| Naive (accept everything) | ${res.naive.accepted} | ${res.naive.rejected} | ${res.naive.rows_written} | ${res.forged + res.replays + res.stale} |`,
    `| Guarded (HMAC + window + replay set) | ${res.guarded.accepted} | ${res.guarded.rejected} | ${res.guarded.rows_written} | ${res.guarded_invalid_accepted} |`,
    '',
    `Valid events rejected by the guard: ${res.guarded_valid_rejected}.`,
    `Guard cost: ${res.elapsed_ms} ms for ${res.events} events (${res.us_per_event} microseconds per event).`,
    '',
    'Rejections by reason: ' + Object.entries(res.guarded.reasons).map(([k, v]) => `${k}=${v}`).join(', '),
    '',
    res.note,
    '',
    'The numbers come from one run of `node guard.js` on this machine; the seeded stream is generated by the same file so the result is reproducible.',
  ].join('\n');
  fs.writeFileSync(path.join(outDir, 'guard-report.md'), md + '\n');
  console.log(JSON.stringify(res, null, 2));
}

/* ------------------------------- HTTP mode ------------------------------- */

function serve(port = Number(process.env.PORT || 8787)) {
  const seen = new Set();
  http.createServer((req, res) => {
    if (req.method !== 'POST') { res.writeHead(405).end(); return; }
    let body = '';
    req.on('data', (c) => { body += c; });
    req.on('end', () => {
      let payload = {};
      try { payload = JSON.parse(body); } catch { /* keep empty */ }
      const result = verify({
        body,
        signature: req.headers['x-signature'],
        timestamp: req.headers['x-timestamp'],
        eventId: payload.id,
      }, seen);
      res.writeHead(result.ok ? 200 : 400, { 'content-type': 'application/json' });
      res.end(JSON.stringify(result));
    });
  }).listen(port, () => console.log(`guarded receiver on :${port}`));
}

if (require.main === module) {
  if (process.argv.includes('--serve')) serve();
  else writeReport(runBenchmark());
}

module.exports = { sign, verify, runBenchmark };
