/*
 * Known-answer tests for the two protocol 1.1 corrections in scan-cc-security.mjs,
 * against a mocked DNS-over-HTTPS (no network):
 *   - "insecure" only when neither public resolver sets AD (correction 4);
 *   - TXT presentation format decoded before SPF/DMARC judge it (correction 3).
 * Runs the real scanner as a child process with a fetch mock preloaded.
 *
 *   node scripts/research/scanner-1.1.test.mjs
 */
import { execFileSync } from 'node:child_process';
import { mkdtempSync, writeFileSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import assert from 'node:assert/strict';

const dir = mkdtempSync(join(tmpdir(), 'scanner-1.1-'));

// Per domain: what each resolver says. cf / google = { soaAd, soaFail, txt: {name: data} }.
const zones = {
  'ins-both.test': { ds: true, cf: { soaAd: false }, google: { soaAd: false } },
  'ins-cf-only.test': { ds: true, cf: { soaAd: false }, google: { soaAd: true } },
  'ins-google-down.test': { ds: true, cf: { soaAd: false }, google: { down: true } },
  'cf-down-google-ad.test': { ds: true, cf: { down: true }, google: { soaAd: true } },
  'cf-down-google-noad.test': { ds: true, cf: { down: true }, google: { soaAd: false } },
  'soa-unreadable.test': { ds: true, soaDown: true, cf: { soaAd: true }, google: { soaAd: true } },
  'g-quoted.test': { ds: false, txt: { 'g-quoted.test': '"\\"v=spf1 -all\\""' }, gtxt: { 'g-quoted.test': '"v=spf1 -all"' } },
  'g-tab.test': { ds: false, txt: { '_dmarc.g-tab.test': '"v=DMARC1;\\009p=reject;"' }, gtxt: { '_dmarc.g-tab.test': 'v=DMARC1;\tp=reject;' } },
  'valid.test': { ds: true, cf: { soaAd: true }, google: { soaAd: true } },
  'txt-tab.test': { ds: false, txt: { '_dmarc.txt-tab.test': '"v=DMARC1;\\009p=reject;"', 'txt-tab.test': '"v=spf1 -all"' } },
  'txt-split.test': { ds: false, txt: { '_dmarc.txt-split.test': '"v=DMARC1; p=quar" "antine;"', 'txt-split.test': '"v=spf1 " "-all"' } },
  'txt-escstart.test': { ds: false, txt: { '_dmarc.txt-escstart.test': '"\\118=DMARC1; p=none;"', 'txt-escstart.test': '"\\118=spf1 -all"' } },
  'txt-quote.test': { ds: false, txt: { '_dmarc.txt-quote.test': '"v=DMARC1; p=reject; rua=mailto:\\"x\\"@txt-quote.test"', 'txt-quote.test': '"v=spf1 -all"' } },
};

writeFileSync(join(dir, 'mock.mjs'), `
const zones = ${JSON.stringify(zones)};
const T = { A: 1, NS: 2, SOA: 6, MX: 15, TXT: 16, AAAA: 28, DS: 43, CAA: 257 };
const zoneOf = (n) => Object.keys(zones).find((z) => n === z || n.endsWith('.' + z));
globalThis.fetch = async (url) => {
  const u = new URL(url);
  const who = u.hostname === 'dns.google' ? 'google' : 'cf';
  const name = u.searchParams.get('name').toLowerCase();
  const type = u.searchParams.get('type');
  const z = zones[zoneOf(name)];
  const json = (b) => new Response(JSON.stringify(b), { status: 200, headers: { 'content-type': 'application/dns-json' } });
  if (!z) return json({ Status: 3, AD: false, Answer: [] });
  const r = z[who] ?? {};
  if (r.down) return new Response('down', { status: 500 });
  if (z.soaDown && type === 'SOA') return new Response('down', { status: 500 });
  if (type === 'DS') return json({ Status: 0, AD: true, Answer: z.ds ? [{ type: T.DS, data: '1 13 2 ABCD' }] : [] });
  if (type === 'SOA') return json({ Status: 0, AD: Boolean(r.soaAd), Answer: [{ type: T.SOA, data: 'ns. h. 1 2 3 4 5' }] });
  if (type === 'MX' && name === zoneOf(name)) return json({ Status: 0, AD: Boolean(r.soaAd), Answer: [{ type: T.MX, data: '10 mx.' + name + '.' }] });
  if (type === 'TXT' && (z.txt?.[name] || z.gtxt?.[name])) {
    // Cloudflare: presentation format; Google: decoded text (gtxt).
    const data = who === 'cf' ? z.txt?.[name] : z.gtxt?.[name];
    if (data) return json({ Status: 0, AD: false, Answer: [{ type: T.TXT, data }] });
  }
  return json({ Status: 0, AD: Boolean(r.soaAd), Answer: [] });
};
`);

writeFileSync(join(dir, 'list.csv'), Object.keys(zones).map((d) => `1000,${d}`).join('\n') + '\n');
execFileSync(process.execPath, ['--import', join(dir, 'mock.mjs'), 'scripts/research/scan-cc-security.mjs',
  '--list', join(dir, 'list.csv'), '--list-source', 'crux', '--list-id', 'test', '--tld', 'all', '--top', '100',
  '--out', join(dir, 'out'), '--exclude', '/dev/null', '--vantage', 'test', '--seed', '1', '--commit', 'test'], { stdio: 'pipe' });

const rows = new Map(readFileSync(join(dir, 'out', 'results.ndjson'), 'utf8').trim().split('\n').map((l) => JSON.parse(l)).map((r) => [r.domain, r]));
let passed = 0;
const check = (name, fn) => { fn(); passed++; console.log(`ok  ${name}`); };

check('insecure when neither resolver sets AD', () => {
  assert.equal(rows.get('ins-both.test').dnssec.state, 'insecure');
  assert.deepEqual(rows.get('ins-both.test').dnssec.ad, [false, false]);
});
check('valid when only Google sets AD (study 1 would have said insecure)', () => {
  assert.equal(rows.get('ins-cf-only.test').dnssec.state, 'valid');
  assert.deepEqual(rows.get('ins-cf-only.test').dnssec.ad, [false, true]);
});
check('valid on the first answer needs no second question', () => {
  assert.equal(rows.get('valid.test').dnssec.state, 'valid');
  assert.equal(rows.get('valid.test').dnssec.ad, undefined);
});
check('no AD + other resolver unreadable = insecure (the readable answer decides, section 4)', () => {
  assert.equal(rows.get('ins-google-down.test').dnssec.state, 'insecure');
  assert.deepEqual(rows.get('ins-google-down.test').dnssec.ad, [false, null]);
});
check('Cloudflare down, Google sets AD → valid', () => assert.equal(rows.get('cf-down-google-ad.test').dnssec.state, 'valid'));
check('Cloudflare down, Google no AD → insecure', () => assert.equal(rows.get('cf-down-google-noad.test').dnssec.state, 'insecure'));
check('DS read, SOA unreadable on both → error with ds kept (still counts as signed)', () => {
  assert.equal(rows.get('soa-unreadable.test').dnssec.state, 'error');
  assert.equal(rows.get('soa-unreadable.test').dnssec.ds, true);
});
check('tab escape between DMARC tags is decoded (study 1 note 14)', () => {
  const r = rows.get('txt-tab.test');
  assert.equal(r.dmarc.found, true);
  assert.equal(r.dmarc.policy, 'reject');
});
check('character-strings of one record are joined', () => {
  assert.equal(rows.get('txt-split.test').dmarc.policy, 'quarantine');
  assert.equal(rows.get('txt-split.test').spf.found, true);
});
check('a record starting with an escape is found', () => {
  assert.equal(rows.get('txt-escstart.test').dmarc.found, true);
  assert.equal(rows.get('txt-escstart.test').dmarc.policy, 'none');
  assert.equal(rows.get('txt-escstart.test').spf.found, true);
});
check('escaped quote inside a record is decoded, policy still read', () => {
  assert.equal(rows.get('txt-quote.test').dmarc.policy, 'reject');
});
console.log(`${passed} passed`);

// Google-only answers (Cloudflare has no TXT for these names in the mock): decoded text is not decoded again.
{
  const dir2 = mkdtempSync(join(tmpdir(), 'scanner-1.1-g-'));
  writeFileSync(join(dir2, 'list.csv'), '1000,g-quoted.test\n1000,g-tab.test\n');
  const gm = readFileSync(join(dir, 'mock.mjs'), 'utf8').replace("const who = u.hostname === 'dns.google' ? 'google' : 'cf';", "if (u.hostname !== 'dns.google') return new Response('down', { status: 500 }); const who = 'google';");
  writeFileSync(join(dir2, 'mock.mjs'), gm);
  execFileSync(process.execPath, ['--import', join(dir2, 'mock.mjs'), 'scripts/research/scan-cc-security.mjs',
    '--list', join(dir2, 'list.csv'), '--list-source', 'crux', '--list-id', 'test', '--tld', 'all', '--top', '100',
    '--out', join(dir2, 'out'), '--exclude', '/dev/null', '--vantage', 'test', '--seed', '1', '--commit', 'test'], { stdio: 'pipe' });
  const g = new Map(readFileSync(join(dir2, 'out', 'results.ndjson'), 'utf8').trim().split('\n').map((l) => JSON.parse(l)).map((r) => [r.domain, r]));
  check('Google: a record whose text starts with a quote is not SPF (same as Cloudflare)', () => {
    assert.equal(g.get('g-quoted.test').spf.found, false);
    assert.equal(rows.get('g-quoted.test').spf.found, false);
  });
  check('Google: decoded tab between DMARC tags reads as reject (same as Cloudflare)', () => assert.equal(g.get('g-tab.test').dmarc.policy, 'reject'));
  console.log(`${passed} passed (incl. Google-only)`);
}
