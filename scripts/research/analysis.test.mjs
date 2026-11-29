#!/usr/bin/env node
/*
 * Known-answer tests for the registered analysis rules (protocol v1.0,
 * doi:10.17605/OSF.IO/P6YTU), on synthetic rows only — no scan data.
 *     npm run test:research
 * Expected values are written out by hand from the protocol text, not
 * recomputed with the code under test.
 */
import assert from 'node:assert/strict';
import { analyseDmarc } from '../../functions/api/_dmarc.js';
import {
  effectivePolicy, effectivePolicyRfc9989, enforced, spfValid, spfNearLimit, spfOverLimit, spfUnreadable, dnssecState, httpsState, applyRecheck,
  wilson, difference, cohenKappa, retestFlag, unreadableFlag, clusterBootstrap, emailBlock, dnssecBlock, httpsBlock,
  tiersFor, organisationGroups, evaluateE1, evaluateE2, evaluateE3, HEADLINE, HEADLINE_ROW, compareRuns, measure,
  spfByDmarcBlock, applySecondLocation, needsSecondRead, emailReadable as emailReadableT,
} from './lib/analysis.mjs';
import { summariseRows } from './lib/summarise.mjs';
import { listsCheck, organisationCheck, septemberCheck, secondRunCheck } from './lib/sensitivity.mjs';

let failed = 0;
let passed = 0;
function check(name, fn) {
  try { fn(); passed++; } catch (e) { failed++; console.log(`FAIL ${name}\n     ${e.message.split('\n').join('\n     ')}`); }
}

// ---- row builders (the shape scan-cc-security.mjs writes) ----
let seq = 0;
function row(over = {}) {
  seq++;
  return {
    rank: 1000, tld_rank: seq, domain: over.domain ?? `d${seq}.test`, mx: 'yes', mx_hosts: [`mx.d${seq}.test`],
    dnssec: { ds: false, state: 'unsigned' },
    spf: { found: true, lookups: 3, void_lookups: 0, includes: [], codes: ['all-clear'] },
    dmarc: { found: true, policy: 'reject', sp: null, pct: null, t: null, rua: 0, rua_domains: [], codes: [] },
    extra: { ns: [`ns1.d${seq}.test`] },
    https: { host: 'x', ok: true, authorized: true, error: null, issuer: 'X', lifetime_days: 90, days_left: 30, via: 'apex' },
    ...over,
  };
}
const dm = (over) => row({ dmarc: { found: true, policy: 'reject', sp: null, pct: null, t: null, rua: 0, rua_domains: [], codes: [], ...over } });

// ======================================================= DMARC effective policy (section 5)
// [p, t, pct, extra codes] → expected bucket, written out from the protocol text.
const CASES = [
  // pct absent / 100
  ['none', null, null, [], 'none'], ['quarantine', null, null, [], 'quarantine'], ['reject', null, null, [], 'reject'],
  ['none', null, 100, [], 'none'], ['quarantine', null, 100, [], 'quarantine'], ['reject', null, 100, [], 'reject'],
  // t=y lowers one level
  ['none', 'y', null, [], 'none'], ['quarantine', 'y', null, [], 'none'], ['reject', 'y', null, [], 'quarantine'],
  ['reject', 'y', 100, [], 'quarantine'],
  // t=n changes nothing
  ['reject', 'n', null, [], 'reject'], ['quarantine', 'n', 100, [], 'quarantine'],
  // legacy pct=0 lowers one level; with t=y still exactly one level
  ['none', null, 0, [], 'none'], ['quarantine', null, 0, [], 'none'], ['reject', null, 0, [], 'quarantine'],
  ['reject', 'y', 0, [], 'quarantine'], ['quarantine', 'y', 0, [], 'none'],
  // pct 1–99: p=quarantine → partial (with or without t=y); p=reject → quarantine, or none with t=y; p=none → none
  ['quarantine', null, 1, [], 'partial'], ['quarantine', null, 50, [], 'partial'], ['quarantine', null, 99, [], 'partial'],
  ['quarantine', 'y', 50, [], 'partial'],
  ['reject', null, 1, [], 'quarantine'], ['reject', null, 99, [], 'quarantine'], ['reject', 'y', 50, [], 'none'], ['reject', 'n', 50, [], 'quarantine'],
  ['none', null, 50, [], 'none'], ['none', 'y', 50, [], 'none'],
  // invalid pct is ignored (= 100)
  ['reject', null, null, ['bad-pct'], 'reject'], ['quarantine', 'y', null, ['bad-pct'], 'none'], ['reject', null, 50, ['bad-pct'], 'reject'],
  // invalid sp= is ignored: only p= is judged
  ['reject', null, null, ['bad-subdomain-policy'], 'reject'], ['quarantine', null, 50, ['bad-subdomain-policy'], 'partial'],
  // invalid records
  ['reject', null, null, ['missing-semicolon'], 'invalid'], [null, null, null, ['no-policy'], 'invalid'],
  ['rejectv', null, null, ['bad-policy'], 'invalid'], ['quarentine', null, null, [], 'invalid'], ['reject', null, null, ['bad-characters'], 'invalid'],
];
for (const [p, t, pct, codes, want] of CASES) {
  check(`effective policy p=${p} t=${t} pct=${pct} ${codes.join(',')} → ${want}`, () => assert.equal(effectivePolicy(dm({ policy: p, t, pct, codes })), want));
}
check('no record → missing; two records → missing', () => {
  assert.equal(effectivePolicy(dm({ found: false, policy: null, codes: ['no-record'] })), 'missing');
  assert.equal(effectivePolicy(dm({ codes: ['multiple-records'] })), 'missing');
});
check('enforced = effective quarantine or reject only', () => {
  assert.equal(enforced(dm({ policy: 'reject', pct: 50 })), true); // → quarantine
  assert.equal(enforced(dm({ policy: 'quarantine', pct: 50 })), false); // partial
  assert.equal(enforced(dm({ policy: 'reject', t: 'y', pct: 50 })), false); // none
});

// End to end through the (frozen) analyser: record text → row as the scanner builds it → bucket.
const viaAnalyser = async (record) => {
  const a = await analyseDmarc('x.test', async (n) => (n === '_dmarc.x.test' ? [].concat(record) : []), { hasSpf: true });
  const t = a.tags?.find((x) => x.name === 't')?.value?.trim().toLowerCase() ?? null;
  return { dmarc: { found: a.found, policy: a.policy ?? null, sp: a.subdomainPolicy ?? null, pct: a.pct ?? null, t, codes: (a.findings ?? []).map((f) => f.code) } };
};
const E2E = [
  ['v=DMARC1; p=reject', 'reject'], ['v=DMARC1; p=reject; pct=50', 'quarantine'], ['v=DMARC1; p=reject; pct=50; t=y', 'none'],
  ['v=DMARC1; p=quarantine; pct=25', 'partial'], ['v=DMARC1; p=quarantine; t=y', 'none'], ['v=DMARC1; p=reject; pct=0', 'quarantine'],
  ['v=DMARC1; p=reject; pct=abc', 'reject'], ['v=DMARC1; p=reject; sp=bogus', 'reject'], ['v=DMARC1; p=none', 'none'],
  ['v=DMARC1; p=rejectt', 'invalid'], [['v=DMARC1; p=reject', 'v=DMARC1; p=none'], 'missing'],
];
for (const [rec, want] of E2E) {
  const r = await viaAnalyser(rec);
  check(`analyser e2e ${JSON.stringify(rec)} → ${want}`, () => assert.equal(effectivePolicy(r), want));
}

// ======================================================= SPF (section 5)
const sp = (over) => row({ spf: { found: true, lookups: 3, void_lookups: 0, includes: [], codes: ['all-clear'], ...over } });
check('SPF valid / invalid by permanent errors', () => {
  assert.equal(spfValid(sp({})), true);
  for (const c of ['multiple-records', 'lookup-limit-exceeded', 'include-loop', 'void-lookups', 'include-missing', 'include-invalid', 'unknown-term', 'typo', 'bad-ip', 'empty-value', 'bad-characters']) {
    assert.equal(spfValid(sp({ codes: [c] })), false, c);
  }
  assert.equal(spfValid(sp({ codes: ['softfail-all', 'ptr-used'] })), true, 'warnings do not invalidate');
  assert.equal(spfValid(sp({ found: false, codes: ['no-record'] })), false);
});
check('SPF near the limit: valid with 8–10 lookups (edges 7, 8, 10, 11)', () => {
  assert.equal(spfNearLimit(sp({ lookups: 7 })), false);
  assert.equal(spfNearLimit(sp({ lookups: 8 })), true);
  assert.equal(spfNearLimit(sp({ lookups: 10 })), true);
  assert.equal(spfNearLimit(sp({ lookups: 11, codes: ['lookup-limit-exceeded'] })), false);
  assert.equal(spfNearLimit(sp({ lookups: 9, codes: ['typo'] })), false, 'invalid is never near the limit');
});
check('SPF over the limit: published with > 10 lookups', () => {
  assert.equal(spfOverLimit(sp({ lookups: 10 })), false);
  assert.equal(spfOverLimit(sp({ lookups: 11, codes: ['lookup-limit-exceeded'] })), true);
  assert.equal(spfOverLimit(sp({ found: false, codes: ['no-record'] })), false);
});
check('SPF unreadable: scanner flag or a dns-error finding', () => {
  assert.equal(spfUnreadable(sp({ unreadable: true })), true);
  assert.equal(spfUnreadable(sp({ unreadable: 'dnssec-elsewhere' })), true);
  assert.equal(spfUnreadable(sp({ codes: ['dns-error'] })), true);
  assert.equal(spfUnreadable(sp({})), false);
});

// ======================================================= denominators (section 8)
check('email denominators: read errors and non-mail domains leave all email measures; unreadable SPF leaves SPF and fully configured only', () => {
  const rows = [
    dm({ policy: 'reject' }), // enforced, valid SPF
    dm({ policy: 'none' }), // not protected
    row({ email_error: 'dmarc dns-error', dmarc: undefined }), // removed from email
    row({ mx: 'none' }), row({ mx: 'null' }), row({ mx: 'unusable' }), // not mail domains
    row({ spf: { found: true, unreadable: true, lookups: 0, includes: [], codes: [] } }), // SPF unreadable, DMARC reject
    row({ spf: { found: false, lookups: 0, includes: [], codes: ['no-record'] } }), // no SPF: in SPF denominator, not valid
    row({ spf: { found: true, lookups: 9, includes: [], codes: ['lookup-near-limit'] } }), // valid, near limit
    row({ spf: { found: true, lookups: 12, includes: [], codes: ['lookup-limit-exceeded'] } }), // over limit
  ];
  const e = emailBlock(rows);
  assert.equal(e.dmarc.n, 6, 'mail domains with readable MX+DMARC');
  assert.equal(e.dmarc.not_protected.k, 1);
  assert.equal(e.spf.n, 5, 'readable SPF incl. without SPF');
  assert.equal(e.spf.valid.k, 3);
  assert.equal(e.spf.over_limit.n, 4, 'over the limit: of SPF-publishing mail domains');
  assert.equal(e.spf.over_limit.k, 1);
  assert.equal(e.spf.near_limit.n, 3, 'near the limit: of valid records');
  assert.equal(e.spf.near_limit.k, 1);
  assert.equal(e.fully_configured.n, 5);
  assert.equal(e.fully_configured.k, 2, 'valid SPF and enforced: the reject row and the near-limit row');
  for (const [name, { inPop, yes }] of Object.entries(HEADLINE_ROW)) {
    const pop = rows.filter(inPop);
    assert.deepEqual([pop.filter(yes).length, pop.length], [HEADLINE[name](e).k, HEADLINE[name](e).n], name);
  }
});
check('policy as published, pct below 100, invalid sp= and invalid pct counted apart', () => {
  const e = emailBlock([dm({ policy: 'reject', pct: 50 }), dm({ policy: 'reject', codes: ['bad-subdomain-policy'] }), dm({ policy: 'quarantine', codes: ['bad-pct'] }), dm({ policy: 'none', pct: 0 })]);
  const p = e.dmarc.published_policy;
  assert.deepEqual([p.reject.k, p.quarantine.k, p.none.k], [2, 1, 1]);
  assert.equal(p.pct_below_100.k, 2);
  assert.equal(p.invalid_sp.k, 1);
  assert.equal(p.invalid_pct_ignored.k, 1);
  assert.equal(Object.values(e.dmarc.effective_policy.counts).reduce((a, b) => a + b), 4, 'six buckets add up');
});

// ======================================================= DNSSEC (section 5)
const ds = (state, over = {}) => row({ dnssec: { ds: true, state, ...over } });
check('DNSSEC states incl. confirmation', () => {
  assert.equal(dnssecState(ds('valid')), 'valid');
  assert.equal(dnssecState(ds('insecure')), 'insecure');
  assert.equal(dnssecState(ds('bogus', { confirmations: 2 })), 'broken_whole');
  assert.equal(dnssecState(ds('bogus', { confirmations: 1 })), 'broken_unconfirmed');
  assert.equal(dnssecState(ds('bogus')), 'broken_unconfirmed');
  assert.equal(dnssecState(ds('bogus-partial', { confirmations: 2 })), 'broken_partly');
  assert.equal(dnssecState(ds('bogus-partial', { confirmations: 1 })), 'broken_unconfirmed');
  assert.equal(dnssecState(ds('error')), 'unreadable');
  assert.equal(dnssecState(row()), 'unsigned');
});
check('DNSSEC denominators: signed over readable DS; states over signed+readable and over all readable; zone validates = valid + broken partly', () => {
  const rows = [ds('valid'), ds('bogus-partial', { confirmations: 2 }), ds('bogus', { confirmations: 2 }), ds('bogus', { confirmations: 1 }), ds('insecure'), ds('error'),
    row(), row(), row({ dnssec: { ds: null, state: 'error' } })];
  const b = dnssecBlock(rows);
  assert.deepEqual([b.signed.k, b.signed.n], [6, 8]);
  assert.equal(b.of_signed.n, 5);
  assert.equal(b.of_signed.unreadable, 1);
  assert.deepEqual([b.of_signed.valid.k, b.of_signed.broken_partly.k, b.of_signed.broken_whole.k, b.of_signed.broken_unconfirmed.k, b.of_signed.insecure.k], [1, 1, 1, 1, 1]);
  assert.equal(b.of_signed.zone_validates.k, 2);
  assert.equal(b.of_all_readable.n, 7);
  assert.equal(b.of_all_readable.unsigned.k, 2);
});

// ======================================================= HTTPS (section 5)
check('HTTPS: second location counts when the scan server got no handshake; denominators', () => {
  const blocked = row({ https: { host: 'x', ok: false, authorized: false, error: 'timeout', www_error: 'timeout', via: 'none' } });
  applyRecheck(blocked, { https: { host: 'x', ok: true, authorized: true, error: null, issuer: 'Y', lifetime_days: 200, days_left: 10, via: 'apex' } });
  const stillDown = row({ https: { host: 'x', ok: false, authorized: false, error: 'timeout', www_error: 'timeout', via: 'none' } });
  applyRecheck(stillDown, { https: { ok: false } });
  const untrusted = row({ https: { host: 'x', ok: true, authorized: false, error: 'CERT_HAS_EXPIRED', lifetime_days: 90, days_left: -3, via: 'apex' } });
  const noAddr = row({ https: { ok: false, error: 'no-address', www_error: 'no-address', via: 'none' } });
  const readErr = row({ https: { ok: false, error: 'dns-error', www_error: 'no-address', via: 'none' } });
  const ok = row();
  assert.equal(httpsState(noAddr), 'no-public-address');
  assert.equal(httpsState(readErr), 'read-error');
  const b = httpsBlock([blocked, stillDown, untrusted, noAddr, readErr, ok]);
  assert.deepEqual([b.answers.k, b.answers.n], [3, 4]);
  assert.deepEqual([b.of_answering.trusted.k, b.of_answering.trusted.n], [2, 3]);
  assert.equal(b.answered_only_from_second_location, 1);
  assert.equal(b.of_answering.expired.k, 1);
  assert.equal(b.of_trusted.lifetime_over_100d.k, 1, "the second location's certificate counts");
});

// ======================================================= bands (section 4)
check('CrUX bands are disjoint, cumulative alongside, band edges by bucket', () => {
  const rows = [1000, 5000, 10000, 50000, 100000].map((rank) => row({ rank }));
  const T = tiersFor(rows, 'crux');
  const inBand = (r) => Object.entries(T.bands).filter(([, f]) => f(r)).map(([k]) => k);
  assert.deepEqual(rows.map((r) => inBand(r)), [['band_1_1000'], ['band_1001_5000'], ['band_5001_10000'], ['band_10001_50000'], ['band_50001_100000']]);
  assert.deepEqual(Object.keys(T.cumulative), ['top_1000', 'top_5000', 'top_10000', 'top_50000', 'top_100000']);
  assert.deepEqual(rows.map((r) => T.cumulative.top_10000(r)), [true, true, true, false, false]);
  assert.deepEqual(rows.map((r) => T.pooled.rank_1001_plus(r)), [false, true, true, true, true]);
});
check('a country list (max bucket 50,000) has no 50,001–100,000 band', () => {
  const T = tiersFor([1000, 50000].map((rank) => row({ rank })), 'crux');
  assert.equal('band_50001_100000' in T.bands, false);
  assert.equal('top_100000' in T.cumulative, false);
});
check('Tranco tiers: top 100 internal, never publishable', () => {
  const rows = Array.from({ length: 250 }, (_, i) => row({ tld_rank: i + 1 }));
  const s = summariseRows({ run: { list: { source: 'tranco' }, listed: 250, segments: [] }, all: rows, optedOutCount: 0, scanned: 250, recheckFiles: [] }).summary;
  assert.equal(s.email.bands.top_100.dmarc.publishable, false);
  assert.equal(s.email.bands.top_100.dmarc.not_protected.publishable, false);
  assert.deepEqual(s.tiers.bands, ['rank_101_1000', 'rank_1001_plus']);
});

// ======================================================= statistics (section 8)
check('Wilson 95%: 50/100 → [40.4, 59.6]; 0/100 → [0, 3.7]', () => {
  assert.deepEqual(wilson(50, 100), [40.4, 59.6]);
  assert.deepEqual(wilson(0, 100), [0, 3.7]);
});
check('Newcombe hybrid score (Newcombe 1998, example 56/70 − 48/80): 0.200, [0.0524, 0.3339]', () => {
  const d = difference({ k: 56, n: 70 }, { k: 48, n: 80 });
  assert.equal(d.diff_pp, 20);
  assert.deepEqual(d.ci95, [5.2, 33.4]);
  assert.equal(d.verdict, 'not testable', 'n < 100');
});
check('decision rule: excludes zero AND ≥ 3 points → different; else similar', () => {
  assert.equal(difference({ k: 600, n: 1000 }, { k: 500, n: 1000 }).verdict, 'different');
  assert.equal(difference({ k: 5150, n: 10000 }, { k: 5000, n: 10000 }).verdict, 'similar', 'significant but 1.5 points');
  assert.equal(difference({ k: 55, n: 100 }, { k: 50, n: 100 }).verdict, 'similar', '5 points but interval includes zero');
  assert.equal(difference({ k: 50, n: 99 }, { k: 10, n: 1000 }).verdict, 'not testable');
  assert.equal(difference({ k: 1, n: 100 }, { k: 1, n: 100 }, { overlap: 100 }).overlap, 100);
});
check("Cohen's kappa: known example (po 0.70, pe 0.50 → 0.40); identical → 1; degenerate → null", () => {
  const pairs = [...Array(20).fill(['a', 'a']), ...Array(15).fill(['a', 'b']), ...Array(15).fill(['b', 'a']), ...Array(50).fill(['b', 'b'])];
  // po = 0.70; pa = 0.35, pb = 0.65 for both raters → pe = 0.1225 + 0.4225 = 0.545; kappa = (0.70 − 0.545)/(0.455) = 0.341
  assert.equal(cohenKappa(pairs).kappa, 0.341);
  assert.equal(cohenKappa([['x', 'x'], ['y', 'y']]).kappa, 1);
  assert.equal(cohenKappa([['x', 'x'], ['x', 'x']]).kappa, null);
});
check('retest flags: 0.80 / 95% / 0.60', () => {
  assert.equal(retestFlag({ identical_pct: 99, kappa: 0.9 }), 'ok');
  assert.equal(retestFlag({ identical_pct: 94.9, kappa: 0.9 }), 'low');
  assert.equal(retestFlag({ identical_pct: 99, kappa: 0.79 }), 'low');
  assert.equal(retestFlag({ identical_pct: 99, kappa: 0.59 }), 'not_in_text');
});
check('unreadable flags: > 2% show, > 5% not in text', () => {
  assert.equal(unreadableFlag(2, 100).flag, 'ok');
  assert.equal(unreadableFlag(3, 100).flag, 'show');
  assert.equal(unreadableFlag(6, 100).flag, 'not_in_text');
});
check('cluster bootstrap is reproducible from its seed and brackets the pooled share', () => {
  const groups = Array.from({ length: 300 }, (_, i) => ({ k: i % 3 === 0 ? 2 : 0, n: 2 }));
  const a = clusterBootstrap(groups, { seed: 42, resamples: 2000 });
  const b = clusterBootstrap(groups, { seed: 42, resamples: 2000 });
  assert.deepEqual(a, b);
  assert.ok(a.ci95[0] < 33.4 && a.ci95[1] > 33.2, JSON.stringify(a));
  assert.equal(a.resamples, 2000);
});

// ======================================================= one per organisation (section 8, check 2)
check('organisation groups: same label AND same provider company or identical host set; transitive; representative best band then alphabetical', () => {
  const g = organisationGroups([
    row({ domain: 'shop.de', rank: 5000, mx_hosts: ['shop-de.mail.protection.outlook.com'], extra: { ns: ['ns1.own-de.net'] } }),
    row({ domain: 'shop.fr', rank: 1000, mx_hosts: ['shop-fr.mail.protection.outlook.com'], extra: { ns: ['ns1.own-fr.net'] } }), // Microsoft mail → with shop.de
    row({ domain: 'shop.it', rank: 1000, mx_hosts: ['mx.other-it.net'], extra: { ns: ['ns1.own-fr.net'] } }), // identical NS set with shop.fr → joins
    row({ domain: 'shop.com', rank: 1000, mx_hosts: ['mx.shop.com'], extra: { ns: ['ns.shop.com'] } }), // nothing shared → alone
    row({ domain: 'other.de', rank: 1000, mx_hosts: ['x.mail.protection.outlook.com'], extra: { ns: [] } }), // same provider, other label → alone
  ]);
  const byRep = Object.fromEntries(g.map((x) => [x.representative.domain, x.members.map((m) => m.domain).sort()]));
  assert.deepEqual(byRep['shop.fr'], ['shop.de', 'shop.fr', 'shop.it']);
  assert.deepEqual(byRep['shop.com'], ['shop.com']);
  assert.deepEqual(byRep['other.de'], ['other.de']);
  assert.equal(g.length, 3);
});

// ======================================================= expectations (section 2)
check('E2: held / not held / not testable', () => {
  assert.equal(evaluateE2({ k: 700, n: 1000 }, { k: 5000, n: 10000 }).result, 'held');
  assert.equal(evaluateE2({ k: 510, n: 1000 }, { k: 5000, n: 10000 }).result, 'not held');
  assert.equal(evaluateE2({ k: 300, n: 1000 }, { k: 5000, n: 10000 }).result, 'not held', 'lower is not held');
  assert.equal(evaluateE2({ k: 70, n: 99 }, { k: 5000, n: 10000 }).result, 'not testable');
});
check('E1: ≥ 10 points and the interval excludes zero', () => {
  assert.equal(evaluateE1({ k: 6000, n: 10000 }, { k: 2000, n: 10000 }).result, 'held');
  assert.equal(evaluateE1({ k: 2900, n: 10000 }, { k: 2000, n: 10000 }).result, 'not held', '9 points');
});
check('E3: majority of the country bands with n ≥ 100', () => {
  const c = { band_1_1000: { k: 300, n: 1000 }, band_1001_5000: { k: 300, n: 1000 }, band_5001_10000: { k: 100, n: 1000 }, band_10001_50000: { k: 5, n: 50 } };
  const g = { band_1_1000: { k: 100, n: 1000 }, band_1001_5000: { k: 100, n: 1000 }, band_5001_10000: { k: 100, n: 1000 }, band_10001_50000: { k: 1, n: 1000 } };
  const r = evaluateE3(c, g);
  assert.equal(r.eligible, 3);
  assert.equal(r.higher, 2);
  assert.equal(r.result, 'held');
});

// ======================================================= summary assembly, sensitivity, test-retest
const crux = (n, rank, over = {}) => Array.from({ length: n }, () => row({ rank, ...over }));
const listRows = [...crux(150, 1000), ...crux(80, 1000, { dmarc: { found: false, policy: null, codes: ['no-record'] } }), ...crux(200, 5000, { dmarc: { found: false, policy: null, codes: ['no-record'] } }), ...crux(100, 100000)];
const loaded = { run: { list: { source: 'crux' }, listed: listRows.length, segments: [{ scanner_commit: 'abc' }] }, all: listRows, optedOutCount: 0, scanned: listRows.length, recheckFiles: [] };
const { summary, rows } = summariseRows(loaded);
check('summary: bands + cumulative + pooled, complete, E2 and top-vs-bottom band comparison', () => {
  assert.equal(summary.complete, true);
  assert.deepEqual(summary.tiers.bands, ['band_1_1000', 'band_1001_5000', 'band_5001_10000', 'band_10001_50000', 'band_50001_100000']);
  assert.equal(summary.email.bands.band_1_1000.dmarc.n, 230);
  assert.equal(summary.email.cumulative.top_5000.dmarc.n, 430);
  assert.equal(summary.email.pooled.rank_1001_plus.dmarc.n, 300);
  assert.equal(summary.expectations.E2.result, 'held');
  assert.equal(summary.comparisons.top_vs_bottom_band.not_protected.verdict, 'different');
  assert.equal(summary.email.all.fully_configured.n, 530);
  assert.equal('protected' in summary.email.all, false, 'renamed to fully_configured');
});
check('sensitivity 1 (lists): nested subset reported as difference with overlap', () => {
  const s = listsCheck(rows, summary.email.all, new Set(rows.slice(0, 300).map((r) => r.domain)), { list: 'tranco-947N2', top: 100000 });
  assert.equal(s.domains_in_both, 300);
  assert.equal(s.measures.not_protected.difference.overlap, 300);
  assert.ok(!('verdict_pass' in s));
});
check('sensitivity 2 (organisations): bootstrap seed recorded, inside-CI flag computed', () => {
  const s = organisationCheck(rows, summary.email.all, { seed: 7, resamples: 200 });
  assert.equal(s.seed, 7);
  assert.equal(s.measures.not_protected.cluster_bootstrap.resamples, 200);
  assert.equal(typeof s.measures.not_protected.inside_headline_ci, 'boolean');
});
check('sensitivity 3 (September bridge): exact September counts with September’s definitions, verified against the published shares', () => {
  // 10 September rows: 8 mail domains (1 unreadable, 1 without MX); SPF on 6 (one over 10, one 8–10, one two records); DMARC on 5 (2 reject, 1 quarantine pct 50, 2 none).
  const s = (o) => ({ mx: 'yes', spf: { found: true, lookups: 3, codes: [] }, dmarc: { found: true, policy: 'none', pct: 100, codes: [] }, ...o });
  const sepRows = [
    s({ dmarc: { found: true, policy: 'reject', pct: 100, codes: [] } }), // protected
    s({ dmarc: { found: true, policy: 'reject', pct: 100, codes: [] }, spf: { found: true, lookups: 12, codes: ['lookup-limit-exceeded'] } }), // reject, SPF over → not protected
    s({ dmarc: { found: true, policy: 'quarantine', pct: 50, codes: ['partial-pct'] }, spf: { found: true, lookups: 9, codes: ['lookup-near-limit'] } }), // pct 50 → not enforced
    s({ spf: { found: true, lookups: 2, codes: ['multiple-records'] } }),
    s({}),
    s({ spf: { found: true, lookups: 1, codes: [] }, dmarc: { found: false, codes: ['no-record'] } }),
    s({ spf: { found: false, codes: ['no-record'] }, dmarc: { found: false, codes: ['no-record'] } }),
    s({ spf: { found: false, codes: ['no-record'] }, dmarc: { found: false, codes: ['no-record'] } }),
    s({ error: 'dns-error' }),
    s({ mx: 'none' }),
  ];
  const sep = { scanned_on: '2026-09-25', summary: { mail: { domains: 8, spf: { published_pct: 75, of_spf_domains: { over_10_lookups_pct: 16.7, near_limit_pct: 16.7 } }, dmarc: { published_pct: 62.5, of_dmarc_domains: { none_pct: 40, quarantine_pct: 20, reject_pct: 40 } }, combined: { protected_pct: 12.5 } } } };
  const b = septemberCheck(summary, sep, sepRows);
  assert.deepEqual(b.measures.spf_published.september, { k: 6, n: 8, pct: 75 });
  assert.deepEqual(b.measures.dmarc_published.september, { k: 5, n: 8, pct: 62.5 });
  assert.deepEqual([b.measures.spf_over_10_lookups.september.k, b.measures.spf_over_10_lookups.september.n], [1, 6]);
  assert.deepEqual([b.measures.published_policy_reject.september.k, b.measures.published_policy_reject.september.n], [2, 5]);
  assert.deepEqual([b.measures.protected_vs_fully_configured.september.k, b.measures.protected_vs_fully_configured.september.n], [1, 8]);
  assert.equal(b.reproduces_published, true);
  assert.equal('september_counts_approximate' in b, false);
  const off = septemberCheck(summary, { ...sep, summary: { mail: { ...sep.summary.mail, spf: { ...sep.summary.mail.spf, published_pct: 74 } } } }, sepRows);
  assert.equal(off.reproduces_published, false, 'a mismatch is reported');
  assert.equal(off.verification.spf_published.match, false);
  assert.match(b.note, /two months/);
});
check('sensitivity 4 (second run): estimate inside the headline interval', () => {
  const s = secondRunCheck(summary, summary.email.all, { complete: true });
  assert.equal(s.measures.not_protected.inside_headline_ci, true);
});
check('test-retest: identical runs → kappa 1; a changed policy lowers agreement', () => {
  const a = [dm({ policy: 'reject' }), dm({ policy: 'none' }), dm({ policy: 'quarantine' })].map((r, i) => ({ ...r, domain: `r${i}.test` }));
  const same = compareRuns(a, a.map((r) => ({ ...r })));
  assert.equal(same.measures.dmarc_effective_policy.kappa, 1);
  assert.equal(same.measures.dmarc_effective_policy.flag, 'ok');
  const changed = compareRuns(a, a.map((r, i) => (i === 0 ? { ...r, dmarc: { ...r.dmarc, policy: 'none' } } : r)));
  assert.equal(changed.measures.dmarc_effective_policy.identical_pct, 66.7);
  assert.equal(changed.measures.dmarc_effective_policy.flag, 'not_in_text');
});
check('measure(): n < 100 is never publishable', () => {
  assert.equal(measure(5, 99).publishable, false);
  assert.equal(measure(5, 100).publishable, true);
});

// ---- post-hoc check 5: RFC 9989 only (pct ignored, no p= → none, t=y one level down) ----
for (const [p, t, pct, codes, want] of [
  ['quarantine', null, 50, [], 'quarantine'],
  ['reject', null, 50, [], 'reject'],
  ['quarantine', null, 0, [], 'quarantine'],
  ['reject', null, 0, [], 'reject'],
  ['reject', 'y', null, [], 'quarantine'],
  ['quarantine', 'y', 50, [], 'none'],
  ['none', null, null, [], 'none'],
  [null, null, null, ['no-policy'], 'none'],
  ['reject', null, null, ['missing-semicolon'], 'invalid'],
]) {
  check(`rfc9989 p=${p} t=${t} pct=${pct} ${codes.join(',')} → ${want}`, () => assert.equal(effectivePolicyRfc9989(dm({ policy: p, t, pct, codes })), want));
}
check('rfc9989 invalid sp= → none', () => assert.equal(effectivePolicyRfc9989(dm({ policy: 'reject', codes: ['bad-subdomain-policy'] })), 'none'));
check('rfc9989 two records → missing', () => assert.equal(effectivePolicyRfc9989(dm({ codes: ['multiple-records'] })), 'missing'));

// ======================================================= protocol 1.1: RQ7, SPF by DMARC enforcement
{
  const sp = (lookups, codes = ['all-clear'], found = true) => ({ found, lookups, void_lookups: 0, includes: [], codes });
  const rq7Rows = [
    // enforced: valid 3 lookups; valid 9 (near); over the limit; no SPF
    row({ spf: sp(3) }),
    row({ spf: sp(9) }),
    row({ spf: sp(11, ['lookup-limit-exceeded']) }),
    row({ dmarc: { found: true, policy: 'quarantine', sp: null, pct: null, t: null, rua: 0, rua_domains: [], codes: [] }, spf: sp(0, ['no-record'], false) }),
    // not enforced: none + 2; none + 8 (near); missing DMARC + 5; none + invalid SPF (typo) with 1 lookup
    row({ dmarc: { found: true, policy: 'none', sp: null, pct: null, t: null, rua: 0, rua_domains: [], codes: [] }, spf: sp(2) }),
    row({ dmarc: { found: true, policy: 'none', sp: null, pct: null, t: null, rua: 0, rua_domains: [], codes: [] }, spf: sp(8) }),
    row({ dmarc: { found: false, policy: null, sp: null, pct: null, t: null, rua: 0, rua_domains: [], codes: ['no-record'] }, spf: sp(5) }),
    row({ dmarc: { found: true, policy: 'none', sp: null, pct: null, t: null, rua: 0, rua_domains: [], codes: [] }, spf: sp(1, ['typo']) }),
    // outside the population: no MX; SPF unreadable
    row({ mx: 'none', mx_hosts: [] }),
    row({ spf: { ...sp(4), unreadable: true } }),
  ];
  const b = spfByDmarcBlock(rq7Rows);
  check('RQ7 enforced group: valid 2/4, near 1/2, over 1/3', () => {
    assert.equal(b.enforced.n, 4);
    assert.deepEqual([b.enforced.valid.k, b.enforced.valid.n], [2, 4]);
    assert.deepEqual([b.enforced.near_limit.k, b.enforced.near_limit.n], [1, 2]);
    assert.deepEqual([b.enforced.over_limit.k, b.enforced.over_limit.n], [1, 3]);
  });
  check('RQ7 not-enforced group: valid 3/4, near 1/3, over 0/4', () => {
    assert.equal(b.not_enforced.n, 4);
    assert.deepEqual([b.not_enforced.valid.k, b.not_enforced.valid.n], [3, 4]);
    assert.deepEqual([b.not_enforced.near_limit.k, b.not_enforced.near_limit.n], [1, 3]);
    assert.deepEqual([b.not_enforced.over_limit.k, b.not_enforced.over_limit.n], [0, 4]);
  });
  check('RQ7 lookup buckets of SPF-publishing records (over 10 = over the limit)', () => {
    assert.deepEqual(['0_4', '5_7', '8_10', 'over_10'].map((k) => b.enforced.lookups[k].k), [1, 0, 1, 1]);
    assert.deepEqual(['0_4', '5_7', '8_10', 'over_10'].map((k) => b.not_enforced.lookups[k].k), [2, 1, 1, 0]);
    assert.equal(b.enforced.lookups.n, 3);
    assert.equal(b.not_enforced.lookups.n, 4);
  });
  check('RQ7 small groups: not testable', () => assert.equal(b.difference.valid.verdict, 'not testable'));
  check('RQ7: two SPF records have no lookup count and go to not_counted', () => {
    const t = spfByDmarcBlock([row({ spf: sp(0, ['multiple-records']) }), row({ spf: sp(2) })]);
    assert.equal(t.enforced.lookups.not_counted.k, 1);
    assert.equal(t.enforced.lookups['0_4'].k, 1);
    assert.equal(t.enforced.lookups.n, 2);
  });
  check('RQ7 is off unless asked for, and only per list and per band', () => {
    const loaded = { run: null, all: rq7Rows, recheckFiles: [], optedOutCount: 0, scanned: rq7Rows.length };
    assert.equal(summariseRows(loaded, { source: 'crux' }).summary.spf_by_dmarc, undefined);
    const on = summariseRows(loaded, { source: 'crux', rq7: true }).summary.spf_by_dmarc;
    assert.deepEqual(Object.keys(on).sort(), ['all', 'bands']);
  });
  check('RQ7 with n ≥ 100 per group uses the decision rule', () => {
    const many = [
      ...Array.from({ length: 100 }, () => row({ spf: sp(3) })),
      ...Array.from({ length: 50 }, () => row({ dmarc: { found: true, policy: 'none', sp: null, pct: null, t: null, rua: 0, rua_domains: [], codes: [] }, spf: sp(3) })),
      ...Array.from({ length: 50 }, () => row({ dmarc: { found: true, policy: 'none', sp: null, pct: null, t: null, rua: 0, rua_domains: [], codes: [] }, spf: sp(3, ['typo']) })),
    ];
    const d = spfByDmarcBlock(many).difference.valid;
    assert.deepEqual([d.a.k, d.a.n, d.b.k, d.b.n], [100, 100, 50, 100]);
    assert.equal(d.verdict, 'different');
  });
}

// ======================================================= protocol 1.1: second location (New York)
{
  const bogus = (state, confirmations, failed) => ({ ds: true, state, confirmations, ...(failed ? { failed } : {}) });
  const readErr = { host: 'x', ok: false, authorized: false, error: 'dns-error', www_error: 'dns-error', via: 'none' };
  check('broken + same state from New York → broken, confirmed from two networks', () => {
    const r = applySecondLocation(row({ dnssec: bogus('bogus', 2) }), row({ dnssec: bogus('bogus', 1) }));
    assert.equal(dnssecState(r), 'broken_whole');
    assert.equal(r.dnssec.second_network, 'confirmed');
  });
  check('broken + New York validates → unconfirmed', () => {
    const r = applySecondLocation(row({ dnssec: bogus('bogus', 2) }), row({ dnssec: { ds: true, state: 'valid' } }));
    assert.equal(dnssecState(r), 'broken_unconfirmed');
  });
  check('partly broken on another record set in New York → unconfirmed', () => {
    const r = applySecondLocation(row({ dnssec: bogus('bogus-partial', 2, 'MX x.test') }), row({ dnssec: bogus('bogus-partial', 1, 'A x.test') }));
    assert.equal(dnssecState(r), 'broken_unconfirmed');
  });
  check('broken + no New York row → unconfirmed', () => {
    assert.equal(dnssecState(applySecondLocation(row({ dnssec: bogus('bogus', 2) }), undefined)), 'broken_unconfirmed');
  });
  check('without the second location applied, two scans still confirm (study 1 rule)', () => {
    assert.equal(dnssecState(row({ dnssec: bogus('bogus', 2) })), 'broken_whole');
  });
  check('unreadable DNSSEC state read in New York → New York result, marked', () => {
    const r = applySecondLocation(row({ dnssec: { ds: true, state: 'error' } }), row({ dnssec: { ds: true, state: 'valid' } }));
    assert.equal(dnssecState(r), 'valid');
    assert.deepEqual(r.second_location, ['dnssec']);
  });
  check('unreadable MX/DMARC read in New York → email measures from New York', () => {
    const main = row({ email_error: 'rcode 2' });
    delete main.dmarc; delete main.spf; delete main.mx; delete main.mx_hosts;
    const r = applySecondLocation(main, row({ dmarc: { found: true, policy: 'quarantine', sp: null, pct: null, t: null, rua: 0, rua_domains: [], codes: [] } }));
    assert.equal(r.email_error, undefined);
    assert.equal(enforced(r), true);
    assert.deepEqual(r.second_location, ['email']);
  });
  check('broken-elsewhere email is re-read, and takes a readable New York result', () => {
    const main = row({ email_error: 'dnssec-elsewhere' });
    delete main.dmarc; delete main.spf;
    assert.equal(needsSecondRead(main), true);
    const r = applySecondLocation(main, row());
    assert.equal(emailReadableT(r), true);
    assert.deepEqual(r.second_location, ['email']);
  });
  check('whole zone broken at the scan server, valid and readable in New York → unconfirmed, email from New York', () => {
    const main = row({ dnssec: bogus('bogus', 2) });
    delete main.dmarc; delete main.spf; delete main.mx; delete main.mx_hosts;
    assert.equal(needsSecondRead(main), true);
    const r = applySecondLocation(main, row({ dnssec: { ds: true, state: 'valid' } }));
    assert.equal(dnssecState(r), 'broken_unconfirmed');
    assert.equal(emailReadableT(r), true);
    assert.deepEqual(r.second_location, ['email']);
  });
  check('whole zone broken in both places → broken, email stays unreadable', () => {
    const main = row({ dnssec: bogus('bogus', 2) });
    delete main.dmarc; delete main.spf; delete main.mx; delete main.mx_hosts;
    const ny = row({ dnssec: bogus('bogus', 1) }); delete ny.dmarc; delete ny.spf; delete ny.mx; delete ny.mx_hosts;
    const r = applySecondLocation(main, ny);
    assert.equal(dnssecState(r), 'broken_whole');
    assert.ok(!emailReadableT(r));
  });
  check('DNSSEC state from New York keeps the scan server\'s DS; inconsistent or broken New York states are not taken', () => {
    const a = applySecondLocation(row({ dnssec: { ds: true, state: 'error' } }), row({ dnssec: { ds: false, state: 'unsigned' } }));
    assert.equal(dnssecState(a), 'unreadable');
    assert.equal(a.dnssec.ds, true);
    const b = applySecondLocation(row({ dnssec: { ds: true, state: 'error' } }), row({ dnssec: { ds: true, state: 'bogus', confirmations: 1 } }));
    assert.equal(dnssecState(b), 'unreadable');
    const c = applySecondLocation(row({ dnssec: { ds: true, state: 'error' } }), row({ dnssec: { ds: true, state: 'nxdomain' } }));
    assert.equal(dnssecState(c), 'unreadable');
    const d = applySecondLocation(row({ dnssec: { ds: null, state: 'error' } }), row({ dnssec: { ds: true, state: 'insecure' } }));
    assert.equal(dnssecState(d), 'insecure');
    assert.equal(d.dnssec.ds, true);
  });
  check('no New York row is marked missing', () => {
    assert.equal(applySecondLocation(row({ dnssec: bogus('bogus', 2) }), undefined).second_missing, true);
  });
  check('unreadable SPF read in New York → SPF from New York', () => {
    const r = applySecondLocation(row({ spf: { found: true, lookups: 0, codes: ['dns-error'], unreadable: true } }), row({ spf: { found: true, lookups: 9, void_lookups: 0, includes: [], codes: ['all-clear'] } }));
    assert.equal(spfUnreadable(r), false);
    assert.equal(spfNearLimit(r), true);
    assert.deepEqual(r.second_location, ['spf']);
  });
  check('unresolvable website name resolved in New York → HTTPS measured, marked', () => {
    const r = applySecondLocation(row({ https: readErr }), row());
    assert.equal(httpsState(r), 'measured');
    assert.equal(r.https.read_second, true);
  });
  check('still unreadable in New York → stays unreadable, nothing marked', () => {
    const r = applySecondLocation(row({ https: readErr, dnssec: { ds: true, state: 'error' } }), row({ https: readErr, dnssec: { ds: true, state: 'error' } }));
    assert.equal(httpsState(r), 'read-error');
    assert.equal(dnssecState(r), 'unreadable');
    assert.equal(r.second_location, undefined);
  });
  check('an ordinary row is not re-read', () => assert.equal(needsSecondRead(row()), false));
}

if (failed) { console.log(`\n${failed} failed, ${passed} passed`); process.exit(1); }
console.log(`all ${passed} research analysis checks passed`);
