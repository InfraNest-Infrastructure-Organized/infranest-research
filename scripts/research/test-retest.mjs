/*
 * Test-retest (protocol v1.0, section 7.2, 2a): run 1 (main scan + its retry
 * pass) against run 2 (the full second run, 36–48 h later, + its own retry
 * pass), domain by domain. The runs are never combined: this only measures
 * reliability.
 *
 * Per measure: the domains readable for that measure in BOTH runs (and in
 * its population in both, e.g. mail domains for DMARC), the share with the
 * identical value, and Cohen's kappa for the categorical value. Flags:
 * kappa < 0.80 or < 95% identical → "low" (shown next to every number of the
 * measure); kappa < 0.60 → "not_in_text". Scan against scan: the second-location
 * HTTPS re-check (run 1 only) is left out; run 2 against the published HTTPS
 * result is reported beside it (https_vs_published).
 *
 * Usage: node scripts/research/test-retest.mjs <run1-dir> <run2-dir> [--out file]
 *   (default out: <run1-dir>/test-retest.json; totals only)
 */
import { writeFileSync, existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { loadRows, compareRuns } from './lib/analysis.mjs';
import { runStatus } from './lib/summarise.mjs';

const argv = process.argv.slice(2);
const [dir1, dir2] = argv;
if (!dir1 || !dir2) { console.error('usage: test-retest.mjs <run1-dir> <run2-dir> [--out file] [--exclude file]'); process.exit(1); }
const opt = (k, d) => (argv.includes(`--${k}`) ? argv[argv.indexOf(`--${k}`) + 1] : d);
const EXCLUDE = opt('exclude', 'research/opt-out.txt');
const exclude = new Set(existsSync(EXCLUDE) ? readFileSync(EXCLUDE, 'utf8').split('\n').map((l) => l.trim().toLowerCase()).filter((l) => l && !l.startsWith('#')) : []);
const out = opt('out', join(dir1, 'test-retest.json'));

// Scan against scan: section 7.2 (2a) repeats the scan "with the same code and list". The second-location
// re-check (section 6) is a separate step that only run 1 had, so it is left out of both sides here.
const l1 = loadRows(dir1, { exclude, recheck: false });
const l2 = loadRows(dir2, { exclude, recheck: false });
const result = compareRuns(l1.all, l2.all);
// Also reported: run 2 against the published HTTPS result, which includes the second location's answers.
const l1Published = loadRows(dir1, { exclude });
if (l1Published.recheckFiles.length) {
  const vsPublished = compareRuns(l1Published.all, l2.all).measures;
  result.https_vs_published = {
    recheck_files: l1Published.recheckFiles,
    measures: { https_outcome: vsPublished.https_outcome, https_trusted: vsPublished.https_trusted },
  };
}
result.run1 = { complete: runStatus(l1).complete, commits: runStatus(l1).commits };
result.run2 = { complete: runStatus(l2).complete, commits: runStatus(l2).commits };
writeFileSync(out, `${JSON.stringify(result, null, 2)}\n`);
console.log(`${out}: ${Object.entries(result.measures).map(([k, m]) => `${k} n=${m.n} ${m.flag}`).join(' · ')}`);

