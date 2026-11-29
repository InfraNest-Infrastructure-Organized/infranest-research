/*
 * Aggregates scan-cc-security.mjs output into the totals a study publishes,
 * exactly per the registered protocol (v1.0, OSF doi:10.17605/OSF.IO/P6YTU;
 * docs/research/email-dns-2027-plan.md sections 4, 5 and 8). The rules are in
 * lib/analysis.mjs (definitions, statistics, decision rule, E1–E3), the
 * assembly in lib/summarise.mjs, the sensitivity checks in
 * lib/sensitivity.mjs; known-answer tests in analysis.test.mjs.
 *
 * Usage:
 *   node scripts/research/summarise-cc-security.mjs <run-dir> [options]
 *     --exclude <file>        opt-out list (default research/opt-out.txt)
 *     --tranco <file>         check 1: Tranco 947N2 list (.csv or .zip, "rank,domain")
 *     --tranco-top <n>        check 1: Tranco ranks included (study 1: 100000)
 *     --seed <n>              check 2: bootstrap seed (recorded; random when omitted)
 *     --resamples <n>         check 2: bootstrap resamples (default 2000)
 *     --bridge <dir>          check 3: the K9PXW re-scan folder (summarised with Tranco tiers)
 *     --september <file>      check 3: September's published totals (default public/research/email-auth-2026-09.json)
 *     --september-results <f> check 3: September's per-domain results (default data/research/email-auth-2026-09/results.ndjson.gz)
 *     --run2 <dir>            check 4: the full second run folder
 *     --with-rq7              compute RQ7 (spf_by_dmarc). Study 2 final runs only: never on study 1
 *                             data or the dry run (protocol 1.1, section 7.4). Off by default.
 *     --second <dir>          protocol 1.1: the second location's DNS re-read (scanner run on
 *                             second-location-list.mjs's list); required for study 2
 *     --out <dir>             write summary.json / unmatched.json here instead of <run-dir>
 *
 * Writes <run-dir>/summary.json (totals only) and <run-dir>/unmatched.json
 * (INTERNAL: names scanned domains; never published). Warns, and records it,
 * when a run is incomplete or mixes scanner versions (section 8): neither is
 * published.
 */
import { readFileSync, writeFileSync, existsSync } from 'node:fs';
import { randomInt } from 'node:crypto';
import { join } from 'node:path';
import { loadRows, HEADLINE } from './lib/analysis.mjs';
import { summariseRows, runStatus } from './lib/summarise.mjs';
import { readTranco, listsCheck, organisationCheck, septemberCheck, readSeptemberRows, secondRunCheck, rfc9989Check } from './lib/sensitivity.mjs';

const argv = process.argv.slice(2);
const opt = (k, d) => (argv.includes(`--${k}`) ? argv[argv.indexOf(`--${k}`) + 1] : d);
const dir = argv[0];
if (!dir || dir.startsWith('--')) { console.error('usage: summarise-cc-security.mjs <run-dir> [--tranco file --tranco-top n] [--seed n] [--bridge dir] [--run2 dir] [--second dir]'); process.exit(1); }
const EXCLUDE = opt('exclude', 'research/opt-out.txt');
const exclude = new Set(existsSync(EXCLUDE) ? readFileSync(EXCLUDE, 'utf8').split('\n').map((l) => l.trim().toLowerCase()).filter((l) => l && !l.startsWith('#')) : []);

const secondDir = opt('second', null);
const loaded = loadRows(dir, { exclude, second: secondDir });
const { summary, rows, unmatched } = summariseRows(loaded, { rq7: argv.includes('--with-rq7') });
const headline = summary.email.all;
const sensitivity = {};

const trancoFile = opt('tranco');
if (trancoFile) {
  const top = Number(opt('tranco-top', '100000'));
  sensitivity.lists = listsCheck(rows, headline, readTranco(trancoFile, top), { list: trancoFile.split('/').find((p) => /^tranco-/.test(p)) ?? trancoFile.split('/').at(-1), top });
}
const seed = Number(opt('seed', String(randomInt(1, 2 ** 31 - 1))));
sensitivity.one_per_organisation = organisationCheck(rows, headline, { seed, resamples: Number(opt('resamples', '2000')) });
const bridgeDir = opt('bridge');
if (bridgeDir) {
  const b = summariseRows(loadRows(bridgeDir, { exclude }), { source: 'tranco' });
  const sepFile = opt('september', 'public/research/email-auth-2026-09.json');
  const sepRows = readSeptemberRows(opt('september-results', 'data/research/email-auth-2026-09/results.ndjson.gz'));
  sensitivity.september = { ...septemberCheck(b.summary, JSON.parse(readFileSync(sepFile, 'utf8')), sepRows), run_complete: b.summary.complete };
  if (!sensitivity.september.reproduces_published) console.log(`WARNING: September's exact counts do not reproduce its published shares: ${Object.entries(sensitivity.september.verification).filter(([, v]) => !v.match).map(([k]) => k).join(', ')}`);
}
const run2Dir = opt('run2');
if (run2Dir) {
  const l2 = loadRows(run2Dir, { exclude });
  sensitivity.second_run = secondRunCheck(summariseRows(l2).summary, headline, runStatus(l2));
}
sensitivity.rfc9989_only = rfc9989Check(rows, headline);
summary.sensitivity = sensitivity;

const outDir = opt('out', dir);
writeFileSync(join(outDir, 'summary.json'), `${JSON.stringify(summary, null, 2)}\n`);
writeFileSync(join(outDir, 'unmatched.json'), `${JSON.stringify({ note: 'INTERNAL — names scanned domains; never publish. For extending providers.mjs.', ...unmatched }, null, 2)}\n`);

// ---- Console: status only, plus a check that the run is usable. Read numbers in summary.json.
if (summary.complete === false) console.log(`WARNING: incomplete run — ${loaded.all.length} rows + ${loaded.optedOutCount} opted out < ${loaded.run.listed ?? loaded.run.top}`);
if (summary.complete === null) console.log('WARNING: no run.json — completeness unknown');
if (secondDir && loaded.secondLocation?.missing) console.log(`WARNING: ${loaded.secondLocation.missing} of ${loaded.secondLocation.selected} domains selected for the second location have no row there (counted as not confirmed / still unreadable) — complete the second-location run`);
if (!secondDir) console.log('NOTE: no --second: the DNS re-read from the second location is not applied (protocol 1.1 requires it for study 2)');
if (summary.mixed_scanner_versions) console.log(`WARNING: rows from different scanner versions (${summary.mixed_scanner_versions.join(', ')}) — definitions may differ`);
const flags = Object.entries(summary.unreadable_flags).filter(([, f]) => f.flag && f.flag !== 'ok').map(([k, f]) => `${k}:${f.flag}`);
console.log(`${join(outDir, 'summary.json')}: ${summary.scanned} domains scanned; complete=${summary.complete}; tiers ${summary.tiers.bands.join(', ')}; sensitivity ${Object.keys(sensitivity).join(', ')}; seed ${seed}${flags.length ? `; unreadable flags ${flags.join(', ')}` : ''}`);
console.log(`headline measures computed: ${Object.keys(HEADLINE).join(', ')}`);
