/*
 * The analysis rules of InfraNest Research, edition 1, as registered:
 * pre-registration protocol v1.0, OSF doi:10.17605/OSF.IO/P6YTU
 * (docs/research/email-dns-2027-plan.md, sections 2, 4, 5, 7.2 and 8).
 * Where this file and the protocol differ, that is a bug or a deviation that
 * must be reported; every rule below cites the section it implements.
 *
 * Pure functions over scanner rows (scan-cc-security.mjs output, which is
 * frozen and not changed here). No I/O except loadRows(). Used by
 * summarise-cc-security.mjs, test-retest.mjs and analysis.test.mjs.
 */
import { readFileSync, readdirSync, existsSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { join } from 'node:path';
import { providerFor } from '../providers.mjs';

// ---------------------------------------------------------------- loading

/**
 * The rows of one run folder: the latest row per domain from results.ndjson
 * (append-only; a retry pass adds lines, the newest wins — section 6), minus
 * opted-out domains, with the second location's HTTPS result applied where
 * the scan server got no handshake (section 5, "HTTPS trusted"). `recheck: false`
 * leaves that out (test-retest compares scan with scan).
 */
export function loadRows(dir, { exclude = new Set(), recheck: useRecheck = true, second = null } = {}) {
  const run = existsSync(join(dir, 'run.json')) ? JSON.parse(readFileSync(join(dir, 'run.json'), 'utf8')) : null;
  const latest = new Map();
  for (const l of readFileSync(join(dir, 'results.ndjson'), 'utf8').split('\n')) {
    if (!l.trim()) continue;
    try { const r = JSON.parse(l); latest.set(r.domain, r); } catch { /* truncated line */ }
  }
  const recheckFiles = useRecheck ? readdirSync(dir).filter((n) => /^recheck-.+\.ndjson$/.test(n)) : [];
  const recheck = new Map();
  for (const f of recheckFiles) {
    for (const l of readFileSync(join(dir, f), 'utf8').split('\n')) {
      if (!l.trim()) continue;
      try { const r = JSON.parse(l); if (r.https?.ok && !recheck.has(r.domain)) recheck.set(r.domain, r); } catch { /* skip */ }
    }
  }
  const hashOf = (d) => createHash('sha256').update(d).digest('hex').slice(0, 16);
  const optedOut = new Set([...(run?.excluded_hashes ?? []), ...[...latest.keys()].filter((d) => exclude.has(d)).map(hashOf)]);
  const all = [...latest.values()].filter((r) => !exclude.has(r.domain));
  for (const r of all) applyRecheck(r, recheck.get(r.domain));
  // Protocol 1.1: the second location's DNS re-read (a scanner run on second-location-list.mjs's list).
  let secondLocation = null;
  if (second) {
    const sRows = new Map();
    for (const l of readFileSync(join(second, 'results.ndjson'), 'utf8').split('\n')) {
      if (!l.trim()) continue;
      try { const r = JSON.parse(l); sRows.set(r.domain, r); } catch { /* truncated line */ }
    }
    const sRun = existsSync(join(second, 'run.json')) ? JSON.parse(readFileSync(join(second, 'run.json'), 'utf8')) : null;
    let selected = 0;
    for (const r of all) if (needsSecondRead(r)) { selected++; applySecondLocation(r, sRows.get(r.domain)); }
    const missing = all.filter((r) => r.second_missing).length;
    secondLocation = { run: sRun ? { list: sRun.list, segments: sRun.segments } : null, rows: sRows.size, selected, missing };
  }
  return { run, all, recheckFiles, secondLocation, optedOutCount: optedOut.size + (run && !run.excluded_hashes && run.excluded_opt_out ? run.excluded_opt_out : 0), scanned: latest.size };
}

/** Second location (section 5): a domain with no handshake from the scan server that answered elsewhere gets that result, and is marked. */
export function applyRecheck(r, re) {
  if (re?.https?.ok && r.https?.via === 'none') r.https = { ...re.https, blocked_server: true };
  return r;
}

/**
 * Protocol 1.1, section 6: the domains the second location (New York) re-reads
 * after the retry pass: broken DNSSEC (whatever its confirmations), and any
 * measure still unreadable (DNSSEC state, MX/DMARC, SPF, the website's name).
 * Sites that only failed the HTTPS handshake go through recheck-https.mjs.
 */
export function needsSecondRead(r) {
  const st = r.dnssec?.state;
  if (st === 'nxdomain') return false;
  return Boolean(
    st === 'bogus' || st === 'bogus-partial' || st === 'error'
    // MX/DMARC not read for any reason: read error, broken DNSSEC (own zone or elsewhere), or skipped for a bogus zone.
    || !emailReadable(r)
    || (emailReadable(r) && isMail(r) && spfUnreadable(r))
    || httpsState(r) === 'read-error',
  );
}

/**
 * Protocol 1.1, section 6, applied to one main-scan row `r` (mutated) with the
 * second location's row `s` for the same domain (undefined if it has none):
 * - broken DNSSEC counts only when `s` saw the same state on the same record
 *   set (`dnssec.second_network` confirmed / not-confirmed; dnssecState() reads
 *   it). No row from the second location = not confirmed (counted apart in the
 *   summary as `missing`, with a warning);
 * - an unreadable measure takes the second location's result when it could be
 *   read there; `r.second_location` lists which ('dnssec', 'email', 'spf', 'https').
 *   Email counts as unreadable here whatever the reason (a read error, or broken
 *   DNSSEC at the scan server, own zone or elsewhere). For DNSSEC only a clean
 *   state (valid, insecure, unsigned) consistent with the scan server's DS is
 *   taken, and the scan server's DS result is kept: a single broken reading
 *   from New York is not a confirmation, and "signed" is never changed.
 */
export function applySecondLocation(r, s) {
  const marks = [];
  const st = r.dnssec?.state;
  if (!s) r.second_missing = true;
  if (st === 'bogus' || st === 'bogus-partial') {
    const same = Boolean(s?.dnssec) && s.dnssec.state === st && (s.dnssec.failed ?? null) === (r.dnssec.failed ?? null);
    r.dnssec = { ...r.dnssec, second_network: same ? 'confirmed' : 'not-confirmed' };
  } else if (st === 'error' && s?.dnssec && ['valid', 'insecure', 'unsigned'].includes(s.dnssec.state)) {
    const dsKnown = r.dnssec.ds === true || r.dnssec.ds === false;
    if (!dsKnown || s.dnssec.ds === r.dnssec.ds) {
      r.dnssec = { ...s.dnssec, ds: dsKnown ? r.dnssec.ds : s.dnssec.ds, read_second: true };
      marks.push('dnssec');
    }
  }
  if (!emailReadable(r) && s && emailReadable(s)) {
    for (const k of ['mx', 'mx_hosts', 'spf', 'dmarc']) { if (k in s) r[k] = s[k]; else delete r[k]; }
    delete r.email_error;
    marks.push('email');
  } else if (emailReadable(r) && spfUnreadable(r) && s && emailReadable(s) && s.spf && !spfUnreadable(s)) {
    r.spf = s.spf;
    marks.push('spf');
  }
  if (httpsState(r) === 'read-error' && s?.https && httpsState(s) !== 'read-error') {
    r.https = { ...s.https, read_second: true };
    marks.push('https');
  }
  if (marks.length) r.second_location = marks;
  return r;
}

// ---------------------------------------------------------------- statistics (section 8)

export const MIN_N = 100;
export const DIFF_MIN_PP = 3;
const Z = 1.959963984540054;
const round1 = (x) => Math.round(x * 10) / 10;

/** 95% Wilson score interval as proportions [lo, hi]. */
export function wilsonRaw(k, n) {
  if (!n) return null;
  const p = k / n;
  const d = 1 + (Z * Z) / n;
  const c = (p + (Z * Z) / (2 * n)) / d;
  const h = (Z * Math.sqrt((p * (1 - p)) / n + (Z * Z) / (4 * n * n))) / d;
  return [Math.max(0, c - h), Math.min(1, c + h)];
}
/** 95% Wilson interval in percent, one decimal. */
export const wilson = (k, n) => { const w = wilsonRaw(k, n); return w ? [round1(100 * w[0]), round1(100 * w[1])] : null; };
export const pctOf = (k, n) => (n ? round1((100 * k) / n) : null);
/** A share with its count, denominator, 95% Wilson interval and whether it may be published (n ≥ 100). */
export const measure = (k, n) => ({ k, n, pct: pctOf(k, n), ci95: wilson(k, n), publishable: n >= MIN_N });
export const block = (n, fields) => ({ n, publishable: n >= MIN_N, ...fields });

/**
 * Newcombe's hybrid score interval (method 10) for p1 − p2, in percentage
 * points, and the section 8 decision rule: "different" only when the 95%
 * interval excludes zero AND |difference| ≥ 3 points, else "similar"; "not
 * testable" when either share has n < 100. `overlap` (domains in both
 * populations) is recorded, because the interval assumes independent samples.
 */
export function difference(a, b, { overlap = 0 } = {}) {
  const testable = a.n >= MIN_N && b.n >= MIN_N;
  const base = { a: { k: a.k, n: a.n, pct: pctOf(a.k, a.n) }, b: { k: b.k, n: b.n, pct: pctOf(b.k, b.n) }, overlap, testable };
  if (!a.n || !b.n) return { ...base, diff_pp: null, ci95: null, verdict: 'not testable' };
  const p1 = a.k / a.n;
  const p2 = b.k / b.n;
  const [l1, u1] = wilsonRaw(a.k, a.n);
  const [l2, u2] = wilsonRaw(b.k, b.n);
  const d = p1 - p2;
  const lo = d - Math.sqrt((p1 - l1) ** 2 + (u2 - p2) ** 2);
  const hi = d + Math.sqrt((u1 - p1) ** 2 + (p2 - l2) ** 2);
  const verdict = !testable ? 'not testable' : (lo > 0 || hi < 0) && Math.abs(100 * d) >= DIFF_MIN_PP ? 'different' : 'similar';
  return { ...base, diff_pp: round1(100 * d), ci95: [round1(100 * lo), round1(100 * hi)], verdict };
}

/** Section 8, unreadable domains: > 2% → show the unreadable share next to the number; > 5% → not used in the text. */
export function unreadableFlag(unreadable, eligible) {
  const pct = pctOf(unreadable, eligible);
  return { unreadable, eligible, pct, flag: pct === null ? null : pct > 5 ? 'not_in_text' : pct > 2 ? 'show' : 'ok' };
}

/** Cohen's kappa for two raters over paired categorical values; null when chance agreement is 1 (one category only). */
export function cohenKappa(pairs) {
  const n = pairs.length;
  if (!n) return { n: 0, identical: 0, identical_pct: null, kappa: null };
  const cats = new Set(pairs.flat());
  let agree = 0;
  const ca = new Map(); const cb = new Map();
  for (const [a, b] of pairs) {
    if (a === b) agree++;
    ca.set(a, (ca.get(a) ?? 0) + 1);
    cb.set(b, (cb.get(b) ?? 0) + 1);
  }
  const po = agree / n;
  let pe = 0;
  for (const c of cats) pe += ((ca.get(c) ?? 0) / n) * ((cb.get(c) ?? 0) / n);
  const kappa = pe >= 1 ? null : (po - pe) / (1 - pe);
  return { n, identical: agree, identical_pct: pctOf(agree, n), kappa: kappa === null ? null : Math.round(kappa * 1000) / 1000 };
}

/** Section 7.2 (2a): kappa < 0.80 or < 95% identical → shown next to every number; kappa < 0.60 → not in the text. */
export function retestFlag({ identical_pct, kappa }) {
  if (identical_pct === null) return null;
  if (kappa !== null && kappa < 0.6) return 'not_in_text';
  if ((kappa !== null && kappa < 0.8) || identical_pct < 95) return 'low';
  return 'ok';
}

/** Small seeded PRNG (mulberry32), so the bootstrap is reproducible from the recorded seed. */
export function mulberry32(seed) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

/**
 * Cluster bootstrap (section 8, check 2): resample whole groups with
 * replacement, `resamples` times; the share is Σk/Σn over the drawn groups;
 * percentile 95% interval, in percent.
 */
export function clusterBootstrap(groups, { resamples = 2000, seed }) {
  const g = groups.filter((x) => x.n > 0);
  if (!g.length) return null;
  const rnd = mulberry32(seed);
  const stats = [];
  for (let i = 0; i < resamples; i++) {
    let k = 0; let n = 0;
    for (let j = 0; j < g.length; j++) { const x = g[Math.floor(rnd() * g.length)]; k += x.k; n += x.n; }
    stats.push(k / n);
  }
  stats.sort((a, b) => a - b);
  const q = (p) => stats[Math.min(stats.length - 1, Math.max(0, Math.floor(p * stats.length)))];
  return { seed, resamples, groups: g.length, ci95: [round1(100 * q(0.025)), round1(100 * q(0.975))] };
}

// ---------------------------------------------------------------- definitions (section 5)

const has = (r, part, code) => Boolean(r[part]?.codes?.includes(code));

/** Mail domain: a real MX (not none, null MX or unusable MX). */
export const isMail = (r) => r.mx === 'yes';

// SPF
export const SPF_PERMERROR = ['multiple-records', 'lookup-limit-exceeded', 'include-loop', 'void-lookups', 'include-missing', 'include-invalid', 'unknown-term', 'typo', 'bad-ip', 'empty-value', 'bad-characters'];
/** SPF could not be read (the scanner's flag; a 'dns-error' finding without the flag is treated the same — never valid). */
export const spfUnreadable = (r) => !r.spf || Boolean(r.spf.unreadable) || has(r, 'spf', 'dns-error');
export const spfPublished = (r) => Boolean(r.spf?.found);
export const spfValid = (r) => spfPublished(r) && !SPF_PERMERROR.some((c) => has(r, 'spf', c));
const lookups = (r) => (typeof r.spf?.lookups === 'number' ? r.spf.lookups : null);
/** Valid with 8–10 lookups (section 5, "SPF near the limit"). */
export const spfNearLimit = (r) => spfValid(r) && (lookups(r) !== null ? lookups(r) >= 8 && lookups(r) <= 10 : has(r, 'spf', 'lookup-near-limit'));
/** A published record needing more than 10 lookups (section 5, "SPF over the limit"). */
export const spfOverLimit = (r) => spfPublished(r) && (has(r, 'spf', 'lookup-limit-exceeded') || (lookups(r) ?? 0) > 10);
/** none | valid | invalid (for test-retest). */
export const spfState = (r) => (!spfPublished(r) ? 'none' : spfValid(r) ? 'valid' : 'invalid');

// DMARC
export const POLICIES = ['none', 'quarantine', 'reject'];
export const EFFECTIVE = ['missing', 'invalid', 'partial', 'none', 'quarantine', 'reject'];
/** Exactly one v=DMARC1 record (two are discarded by receivers: "multiple records"). */
export const dmarcPublished = (r) => Boolean(r.dmarc?.found) && !has(r, 'dmarc', 'multiple-records');
// A record strict receivers may not parse: invalid characters, a missing ';', no or an invalid p=.
const DMARC_UNPARSEABLE = ['bad-characters', 'missing-semicolon', 'no-policy', 'bad-policy'];
const DOWN = { reject: 'quarantine', quarantine: 'none', none: 'none' };
/** The pct a receiver applies: an invalid pct is ignored (= 100). */
export const effectivePct = (r) => (has(r, 'dmarc', 'bad-pct') || typeof r.dmarc?.pct !== 'number' || !Number.isFinite(r.dmarc.pct) ? 100 : r.dmarc.pct);

/**
 * Effective DMARC policy (section 5, "DMARC enforced"), assigned in this order:
 *   missing  — no record, or two records
 *   invalid  — invalid characters, a missing ';', no or an invalid p=
 *   pct 1–99 — p=quarantine → partial (with or without t=y);
 *              p=reject → quarantine, or none when t=y;
 *              p=none → none (the "otherwise p=" rule)
 *   otherwise p=, lowered by exactly one level when t=y and/or pct=0 (legacy)
 * An invalid sp= is ignored (only p= is judged); an invalid pct is ignored.
 */
export function effectivePolicy(r) {
  if (!dmarcPublished(r)) return 'missing';
  const p = r.dmarc.policy;
  if (DMARC_UNPARSEABLE.some((c) => has(r, 'dmarc', c)) || !POLICIES.includes(p)) return 'invalid';
  const pct = effectivePct(r);
  const testMode = String(r.dmarc.t ?? '').toLowerCase() === 'y';
  if (pct >= 1 && pct <= 99) {
    if (p === 'quarantine') return 'partial';
    if (p === 'reject') return testMode ? 'none' : 'quarantine';
    return 'none';
  }
  if (testMode || pct === 0) return DOWN[p];
  return p;
}
export const enforced = (r) => effectivePolicy(r) === 'quarantine' || effectivePolicy(r) === 'reject';

/**
 * Post-hoc sensitivity check 5 (added 2026-11-20 after an outside review, not
 * in the registered plan): the effective policy under RFC 9989 alone. RFC 9989
 * removed pct (Appendix A.6), so pct is ignored entirely; a record without p=
 * or with an invalid sp=, is read as p=none (section 4.10.1: p=none with a valid
 * rua, otherwise no DMARC processing; neither is enforced); t=y lowers the
 * policy by one level (section 4.7). Everything else as effectivePolicy.
 */
export function effectivePolicyRfc9989(r) {
  if (!dmarcPublished(r)) return 'missing';
  if (['bad-characters', 'missing-semicolon', 'bad-policy'].some((c) => has(r, 'dmarc', c))) return 'invalid';
  // Section 4.10.1: a record without a valid p=, or with an invalid sp= or np=, is read as p=none when it
  // has a valid rua and gets no DMARC processing otherwise; neither is enforced, so both count as none here.
  // (The scanner does not check np=, so an invalid np= is not caught.)
  if (has(r, 'dmarc', 'bad-subdomain-policy')) return 'none';
  const p = has(r, 'dmarc', 'no-policy') || r.dmarc.policy == null || r.dmarc.policy === '' ? 'none' : r.dmarc.policy;
  if (!POLICIES.includes(p)) return 'invalid';
  return String(r.dmarc.t ?? '').toLowerCase() === 'y' ? DOWN[p] : p;
}
export const enforcedRfc9989 = (r) => ['quarantine', 'reject'].includes(effectivePolicyRfc9989(r));

// DNSSEC
/** The DS lookup could be read (true/false), for "signed". */
export const dsReadable = (r) => r.dnssec && r.dnssec.ds !== null && r.dnssec.ds !== undefined;
// Two scans saw it (section 6), and — protocol 1.1, when the second location was
// applied — the second network saw it too.
const confirmed = (r) => (r.dnssec?.confirmations ?? 1) >= 2 && r.dnssec?.second_network !== 'not-confirmed';
/**
 * DNSSEC state (section 5): valid / broken_whole / broken_partly /
 * broken_unconfirmed / insecure / unreadable for signed domains, and
 * unsigned for the rest. Broken counts only when two scans of the main run
 * saw the same state (the scanner's `confirmations`); otherwise unconfirmed.
 */
export function dnssecState(r) {
  const s = r.dnssec?.state;
  if (!s || s === 'error') return 'unreadable';
  if (s === 'bogus') return confirmed(r) ? 'broken_whole' : 'broken_unconfirmed';
  if (s === 'bogus-partial') return confirmed(r) ? 'broken_partly' : 'broken_unconfirmed';
  return s; // valid | insecure | unsigned | nxdomain
}
export const DNSSEC_SIGNED_STATES = ['valid', 'broken_whole', 'broken_partly', 'broken_unconfirmed', 'insecure'];

// HTTPS
const nameFail = (e) => ['dns-error', 'no-address', 'private-address'].includes(e);
/** measured | read-error | no-public-address | unmeasured (section 5, "HTTPS answers"). */
export function httpsState(r) {
  if (!r.https) return 'unmeasured';
  if (r.https.via !== 'none' || !(nameFail(r.https.error) && nameFail(r.https.www_error))) return 'measured';
  return r.https.error === 'dns-error' || r.https.www_error === 'dns-error' ? 'read-error' : 'no-public-address';
}
/** trusted | untrusted | no-answer (for test-retest), among measured domains. */
export const httpsOutcome = (r) => (!r.https?.ok ? 'no-answer' : r.https.authorized ? 'trusted' : 'untrusted');

// ---------------------------------------------------------------- populations (sections 4, 8)

/** A read error on MX or _dmarc removes a domain from all email measures. */
export const emailReadable = (r) => r.dmarc && !r.email_error && !r.error;
/** Primary-outcome population: mail domains whose MX and DMARC lookups were readable (after the retry pass). */
export const dmarcPopulation = (rows) => rows.filter((r) => emailReadable(r) && isMail(r));
/** SPF population: those of them whose SPF could be read, including those without SPF. */
export const spfPopulation = (rows) => dmarcPopulation(rows).filter((r) => !spfUnreadable(r));

// ---------------------------------------------------------------- tiers (section 4: bands, cumulative)

/**
 * CrUX lists: rank = the CrUX bucket of the domain's best origin. Bands are
 * disjoint and are the comparison tiers; cumulative figures go alongside.
 * Tranco lists (September bridge, section 8 splits): top 100 (internal, never
 * publishable) / 101–1,000 / 1,001+, by exact rank within the list.
 */
export const CRUX_BANDS = [
  ['band_1_1000', 0, 1000], ['band_1001_5000', 1000, 5000], ['band_5001_10000', 5000, 10000],
  ['band_10001_50000', 10000, 50000], ['band_50001_100000', 50000, 100000],
];
export const CRUX_CUMULATIVE = [['top_1000', 1000], ['top_5000', 5000], ['top_10000', 10000], ['top_50000', 50000], ['top_100000', 100000]];

export function tiersFor(rows, source) {
  if (source === 'crux') {
    const max = Math.max(0, ...rows.map((r) => r.rank ?? 0));
    const bands = Object.fromEntries(CRUX_BANDS.filter(([, lo]) => lo < max).map(([k, lo, hi]) => [k, (r) => r.rank > lo && r.rank <= hi]));
    const cumulative = Object.fromEntries(CRUX_CUMULATIVE.filter(([, top]) => top <= max).map(([k, top]) => [k, (r) => r.rank <= top]));
    // E2 (section 2): band 1–1,000 against all lower bands pooled.
    const pooled = { rank_1001_plus: (r) => r.rank > 1000 };
    return { bands, cumulative, pooled, internal: [] };
  }
  return {
    bands: { top_100: (r) => r.tld_rank <= 100, rank_101_1000: (r) => r.tld_rank > 100 && r.tld_rank <= 1000, rank_1001_plus: (r) => r.tld_rank > 1000 },
    cumulative: { top_1000: (r) => r.tld_rank <= 1000 },
    pooled: {},
    internal: ['top_100'],
  };
}

// ---------------------------------------------------------------- measure blocks

/** Email measures (RQ1, RQ2) over one set of rows. Counts (k) are kept so differences can be computed. */
export function emailBlock(rows) {
  const dPop = dmarcPopulation(rows);
  const sPop = dPop.filter((r) => !spfUnreadable(r));
  const n = dPop.length;
  const count = (pop, f) => pop.filter(f).length;
  const effCounts = Object.fromEntries(EFFECTIVE.map((p) => [p, count(dPop, (r) => effectivePolicy(r) === p)]));
  const published = dPop.filter(dmarcPublished);
  const pubPolicy = (p) => count(published, (r) => r.dmarc.policy === p);
  const withSpf = sPop.filter(spfPublished);
  const valid = sPop.filter(spfValid);
  return {
    dmarc: block(n, {
      published: measure(published.length, n),
      multiple_records: measure(count(dPop, (r) => has(r, 'dmarc', 'multiple-records')), n),
      // As published (p=), of domains with one record — for comparison with September.
      published_policy: block(published.length, {
        none: measure(pubPolicy('none'), published.length),
        quarantine: measure(pubPolicy('quarantine'), published.length),
        reject: measure(pubPolicy('reject'), published.length),
        other: measure(count(published, (r) => !POLICIES.includes(r.dmarc.policy)), published.length),
        test_mode: measure(count(published, (r) => String(r.dmarc.t ?? '').toLowerCase() === 'y' || effectivePct(r) === 0), published.length),
        // Counted apart (section 5): records with a valid pct below 100, and records with an invalid sp=.
        pct_below_100: measure(count(published, (r) => effectivePct(r) < 100), published.length),
        invalid_sp: measure(count(published, (r) => has(r, 'dmarc', 'bad-subdomain-policy')), published.length),
        invalid_pct_ignored: measure(count(published, (r) => has(r, 'dmarc', 'bad-pct')), published.length),
      }),
      // The six effective-policy buckets, of all mail domains; counts for sums.
      effective_policy: block(n, { ...Object.fromEntries(EFFECTIVE.map((p) => [p, measure(effCounts[p], n)])), counts: effCounts }),
      enforced: measure(count(dPop, enforced), n),
      // Primary outcome (section 8): not protected against spoofing.
      not_protected: measure(count(dPop, (r) => !enforced(r)), n),
    }),
    spf: block(sPop.length, {
      published: measure(withSpf.length, sPop.length),
      valid: measure(valid.length, sPop.length),
      // Over the limit: of mail domains publishing a readable SPF record.
      over_limit: measure(count(withSpf, spfOverLimit), withSpf.length),
      // Near the limit: of valid SPF records.
      near_limit: measure(count(valid, spfNearLimit), valid.length),
      of_spf_domains: block(withSpf.length, {
        permanent_error: measure(withSpf.length - valid.length, withSpf.length),
        void_over_2: measure(count(withSpf, (r) => has(r, 'spf', 'void-lookups')), withSpf.length),
        include_missing: measure(count(withSpf, (r) => has(r, 'spf', 'include-missing')), withSpf.length),
        multiple_records: measure(count(withSpf, (r) => has(r, 'spf', 'multiple-records')), withSpf.length),
        plus_all: measure(count(withSpf, (r) => has(r, 'spf', 'plus-all')), withSpf.length),
        // September's definition of "near the limit" (of SPF-publishing domains), for the bridge only.
        near_limit_sept_def: measure(count(withSpf, (r) => (lookups(r) ?? -1) >= 8 && (lookups(r) ?? -1) <= 10), withSpf.length),
      }),
    }),
    // Fully configured: valid SPF and enforced DMARC, of mail domains with readable SPF and DMARC.
    // Not the complement of "not protected".
    fully_configured: measure(count(sPop, (r) => spfValid(r) && enforced(r)), sPop.length),
  };
}

/** Lookup buckets for RQ7 (protocol 1.1): readable SPF records by lookup count. */
export const LOOKUP_BUCKETS = [['0_4', 0, 4], ['5_7', 5, 7], ['8_10', 8, 10]];
/** No lookup count: two SPF records (the analyser stops before walking either). Counted apart. */
const lookupsNotCounted = (r) => has(r, 'spf', 'multiple-records');

/**
 * RQ7 (protocol 1.1, exploratory): the three SPF measures for mail domains with
 * and without enforced DMARC, over mail domains with readable SPF and DMARC,
 * with emailBlock's denominators taken within each group, plus each group's
 * SPF records by lookup bucket (over 10 = spfOverLimit). `difference` applies
 * the section 8 decision rule (not testable unless both groups have n ≥ 100).
 */
export function spfByDmarcBlock(rows) {
  const sPop = spfPopulation(rows);
  const count = (pop, f) => pop.filter(f).length;
  const group = (pop) => {
    const withSpf = pop.filter(spfPublished);
    const valid = pop.filter(spfValid);
    const inBucket = (lo, hi) => (r) => !lookupsNotCounted(r) && !spfOverLimit(r) && (lookups(r) ?? 0) >= lo && (lookups(r) ?? 0) <= hi;
    return block(pop.length, {
      valid: measure(valid.length, pop.length),
      near_limit: measure(count(valid, spfNearLimit), valid.length),
      over_limit: measure(count(withSpf, spfOverLimit), withSpf.length),
      lookups: block(withSpf.length, {
        ...Object.fromEntries(LOOKUP_BUCKETS.map(([k, lo, hi]) => [k, measure(count(withSpf, inBucket(lo, hi)), withSpf.length)])),
        over_10: measure(count(withSpf, (r) => !lookupsNotCounted(r) && spfOverLimit(r)), withSpf.length),
        not_counted: measure(count(withSpf, lookupsNotCounted), withSpf.length),
      }),
    });
  };
  const yes = group(sPop.filter(enforced));
  const no = group(sPop.filter((r) => !enforced(r)));
  return {
    enforced: yes,
    not_enforced: no,
    difference: {
      valid: difference(yes.valid, no.valid),
      near_limit: difference(yes.near_limit, no.near_limit),
      over_limit: difference(yes.over_limit, no.over_limit),
    },
  };
}

/** DNSSEC measures (RQ3): signed over readable DS; states over signed-with-readable-state and over all readable. */
export function dnssecBlock(rows) {
  const ds = rows.filter(dsReadable);
  const signed = rows.filter((r) => r.dnssec?.ds === true);
  const signedReadable = signed.filter((r) => dnssecState(r) !== 'unreadable');
  const allReadable = rows.filter((r) => dnssecState(r) !== 'unreadable');
  const states = (pop, list) => Object.fromEntries(list.map((s) => [s, measure(pop.filter((r) => dnssecState(r) === s).length, pop.length)]));
  const validates = (pop) => measure(pop.filter((r) => ['valid', 'broken_partly'].includes(dnssecState(r))).length, pop.length);
  return {
    signed: measure(signed.length, ds.length),
    of_signed: block(signedReadable.length, { ...states(signedReadable, DNSSEC_SIGNED_STATES), zone_validates: validates(signedReadable), unreadable: signed.length - signedReadable.length }),
    of_all_readable: block(allReadable.length, { ...states(allReadable, [...DNSSEC_SIGNED_STATES, 'unsigned']), zone_validates: validates(allReadable) }),
  };
}

/** HTTPS measures (RQ4): denominators per section 5/8. */
export function httpsBlock(rows) {
  const pop = rows.filter((r) => httpsState(r) === 'measured');
  const answered = pop.filter((r) => r.https.ok);
  const trusted = answered.filter((r) => r.https.authorized);
  const n = answered.length;
  const tally = (list, keyOf) => list.reduce((m, r) => { const k = keyOf(r) ?? 'unknown'; m[k] = (m[k] ?? 0) + 1; return m; }, {});
  const issuers = tally(trusted, (r) => r.https.issuer);
  return {
    answers: measure(n, pop.length),
    answered_only_from_second_location: answered.filter((r) => r.https.blocked_server).length,
    no_answer_reasons: tally(pop.filter((r) => !r.https.ok), (r) => (nameFail(r.https.error) ? r.https.www_error : r.https.error)),
    of_answering: block(n, {
      trusted: measure(trusted.length, n),
      untrusted_reasons: tally(answered.filter((r) => !r.https.authorized), (r) => r.https.error),
      expired: measure(answered.filter((r) => r.https.days_left < 0).length, n),
      expiring_7d: measure(trusted.filter((r) => r.https.days_left >= 0 && r.https.days_left <= 7).length, n),
    }),
    of_trusted: block(trusted.length, {
      lifetime_upto_100d: measure(trusted.filter((r) => r.https.lifetime_days <= 100).length, trusted.length),
      lifetime_101_200d: measure(trusted.filter((r) => r.https.lifetime_days > 100 && r.https.lifetime_days <= 200).length, trusted.length),
      lifetime_over_100d: measure(trusted.filter((r) => r.https.lifetime_days > 100).length, trusted.length),
      lifetime_over_200d: measure(trusted.filter((r) => r.https.lifetime_days > 200).length, trusted.length),
      top_issuers: Object.fromEntries(Object.entries(issuers).sort((a, b) => b[1] - a[1]).slice(0, 5).map(([k, v]) => [k, measure(v, trusted.length)])),
    }),
  };
}

/** The measures sensitivity checks and test-retest call "headline measures" for study 1 (section 8: primary + secondary). */
export const HEADLINE = {
  not_protected: (e) => e.dmarc.not_protected,
  spf_valid: (e) => e.spf.valid,
  spf_near_limit: (e) => e.spf.near_limit,
  spf_over_limit: (e) => e.spf.over_limit,
  fully_configured: (e) => e.fully_configured,
};

/**
 * Per-row form of the headline measures: who is in the measure's population,
 * and who counts as yes. Used by the cluster bootstrap and test-retest; the
 * totals equal those of emailBlock() (checked in analysis.test.mjs).
 */
export const HEADLINE_ROW = {
  not_protected: { inPop: (r) => emailReadable(r) && isMail(r), yes: (r) => !enforced(r) },
  spf_valid: { inPop: (r) => emailReadable(r) && isMail(r) && !spfUnreadable(r), yes: spfValid },
  spf_near_limit: { inPop: (r) => emailReadable(r) && isMail(r) && !spfUnreadable(r) && spfValid(r), yes: spfNearLimit },
  spf_over_limit: { inPop: (r) => emailReadable(r) && isMail(r) && !spfUnreadable(r) && spfPublished(r), yes: spfOverLimit },
  fully_configured: { inPop: (r) => emailReadable(r) && isMail(r) && !spfUnreadable(r), yes: (r) => spfValid(r) && enforced(r) },
};

/** Unreadable shares per measure (section 8). */
export function unreadableFlags(rows) {
  // A zone that fails DNSSEC as a whole gets no email checks from the scanner and carries no email_error: unreadable too.
  const mailKnown = rows.filter((r) => !r.email_error && !r.error && (r.dnssec?.state !== 'bogus' || emailReadable(r)));
  const dPop = dmarcPopulation(rows);
  return {
    email_mx_or_dmarc: unreadableFlag(rows.length - mailKnown.length, rows.length),
    spf: unreadableFlag(dPop.filter(spfUnreadable).length, dPop.length),
    dnssec_ds: unreadableFlag(rows.filter((r) => !dsReadable(r)).length, rows.length),
    dnssec_state: unreadableFlag(rows.filter((r) => dnssecState(r) === 'unreadable').length, rows.length),
    https: unreadableFlag(rows.filter((r) => httpsState(r) === 'read-error').length, rows.filter((r) => ['measured', 'read-error'].includes(httpsState(r))).length),
  };
}

// ---------------------------------------------------------------- one per organisation (section 8, check 2)

const label = (domain) => domain.split('.')[0];
/** Provider keys of one role: matched companies, else the identical host set. */
function providerKeys(role, hosts) {
  const list = (hosts ?? []).map((h) => String(h).toLowerCase().replace(/\.$/, '')).filter(Boolean);
  if (!list.length) return [];
  const companies = [...new Set(list.map((h) => providerFor(role, h)?.name).filter(Boolean))];
  return companies.length ? companies.map((c) => `${role}:co:${c}`) : [`${role}:set:${[...new Set(list)].sort().join(',')}`];
}

/**
 * Connected components of "same label left of the public suffix AND same
 * mail-provider or DNS-provider company (providers.mjs; if unmatched,
 * identical MX or NS host set)". The rows' domains are registrable domains,
 * so the label left of the public suffix is the first label. Each group's
 * representative: best band (lowest CrUX bucket), then alphabetically first.
 */
export function organisationGroups(rows) {
  const parent = new Map(rows.map((r) => [r.domain, r.domain]));
  const find = (x) => { while (parent.get(x) !== x) { parent.set(x, parent.get(parent.get(x))); x = parent.get(x); } return x; };
  const union = (a, b) => { const ra = find(a); const rb = find(b); if (ra !== rb) parent.set(ra, rb); };
  const seen = new Map(); // label + provider key → first domain
  for (const r of rows) {
    const keys = [...providerKeys('mail', r.mx_hosts), ...providerKeys('dns', r.extra?.ns)];
    for (const k of keys) {
      const key = `${label(r.domain)}|${k}`;
      if (seen.has(key)) union(r.domain, seen.get(key)); else seen.set(key, r.domain);
    }
  }
  const groups = new Map();
  for (const r of rows) { const g = find(r.domain); if (!groups.has(g)) groups.set(g, []); groups.get(g).push(r); }
  return [...groups.values()].map((members) => {
    const rep = [...members].sort((a, b) => (a.rank ?? 0) - (b.rank ?? 0) || a.domain.localeCompare(b.domain))[0];
    return { members, representative: rep };
  });
}

// ---------------------------------------------------------------- expectations E1–E3 (section 2)

/** E1 (study 2): .nl signed exceeds .de by ≥ 10 points (point estimate) and the 95% Newcombe interval excludes zero. */
export function evaluateE1(nlSigned, deSigned) {
  const d = difference(nlSigned, deSigned);
  if (!d.testable) return { ...d, result: 'not testable' };
  const held = d.diff_pp >= 10 && d.ci95[0] > 0;
  return { ...d, result: held ? 'held' : 'not held' };
}

/** E2 (study 1 and each country): enforced DMARC higher in band 1–1,000 than in all lower bands pooled, under the section 8 rule; "not testable" when band 1–1,000 has < 100 mail domains. */
export function evaluateE2(topBandEnforced, lowerPooledEnforced) {
  if (!topBandEnforced || topBandEnforced.n < MIN_N) return { result: 'not testable', reason: 'band 1–1,000 has fewer than 100 mail domains', a: topBandEnforced ?? null };
  const d = difference(topBandEnforced, lowerPooledEnforced);
  return { ...d, result: d.verdict === 'different' && d.diff_pp > 0 ? 'held' : 'not held' };
}

/** E3 (study 2, per country): SPF near the limit higher than the global band of the same rank, under the rule, in a majority of the country's bands with n ≥ 100. */
export function evaluateE3(countryBands, globalBands) {
  const per = {};
  for (const [band, c] of Object.entries(countryBands)) {
    const g = globalBands[band];
    if (!c || !g || c.n < MIN_N) continue;
    per[band] = difference(c, g);
  }
  const eligible = Object.keys(per).length;
  const higher = Object.values(per).filter((d) => d.verdict === 'different' && d.diff_pp > 0).length;
  return { bands: per, eligible, higher, result: !eligible ? 'not testable' : higher > eligible / 2 ? 'held' : 'not held' };
}

// ---------------------------------------------------------------- test-retest (section 7.2, 2a)

/**
 * The measures compared between the two runs: each with the population a
 * domain must be in (and readable for) in BOTH runs, and its categorical value.
 */
export const retestMeasures = {
  mail_domain: { inPop: (r) => !r.email_error && !r.error && r.mx !== undefined, value: (r) => r.mx },
  dmarc_effective_policy: { inPop: (r) => emailReadable(r) && isMail(r), value: effectivePolicy },
  dmarc_enforced: { inPop: (r) => emailReadable(r) && isMail(r), value: (r) => enforced(r) },
  spf_state: { inPop: (r) => emailReadable(r) && isMail(r) && !spfUnreadable(r), value: spfState },
  spf_near_limit: { inPop: (r) => emailReadable(r) && isMail(r) && !spfUnreadable(r) && spfValid(r), value: spfNearLimit },
  fully_configured: { inPop: (r) => emailReadable(r) && isMail(r) && !spfUnreadable(r), value: (r) => spfValid(r) && enforced(r) },
  dnssec_signed: { inPop: (r) => dsReadable(r) && r.dnssec.state !== 'nxdomain', value: (r) => r.dnssec.ds },
  // Section 5: "every signed domain is in exactly one state": signed domains with a readable state (whether a domain is signed is dnssec_signed).
  dnssec_state: { inPop: (r) => DNSSEC_SIGNED_STATES.includes(dnssecState(r)), value: dnssecState },
  https_outcome: { inPop: (r) => httpsState(r) === 'measured', value: httpsOutcome },
  https_trusted: { inPop: (r) => httpsState(r) === 'measured' && r.https.ok, value: (r) => Boolean(r.https.authorized) },
};

/** Pair two runs by domain and compute agreement per measure (share identical, Cohen's kappa, flag). */
export function compareRuns(rows1, rows2) {
  const b = new Map(rows2.map((r) => [r.domain, r]));
  const pairs = rows1.filter((r) => b.has(r.domain)).map((r) => [r, b.get(r.domain)]);
  const measures = {};
  for (const [name, { inPop, value }] of Object.entries(retestMeasures)) {
    const vals = pairs.filter(([x, y]) => inPop(x) && inPop(y)).map(([x, y]) => [String(value(x)), String(value(y))]);
    const k = cohenKappa(vals);
    measures[name] = { ...k, flag: retestFlag(k) };
  }
  return {
    domains_in_both_runs: pairs.length, only_in_run1: rows1.length - pairs.length, only_in_run2: rows2.length - pairs.length,
    thresholds: { low: 'kappa < 0.80 or identical < 95%', not_in_text: 'kappa < 0.60' }, measures,
  };
}
