/*
 * Protocol 1.1, section 6: the list the second location (New York) re-reads
 * after the retry pass: every domain with broken DNSSEC and every domain with
 * a measure still unreadable (needsSecondRead in lib/analysis.mjs). Written as
 * <run-dir>/second-location-list.csv in the scanner's list format ("bucket,domain"),
 * keeping each domain's CrUX bucket, so the scanner can run on it unchanged:
 *
 *   node scripts/research/second-location-list.mjs research/s2-nl
 *   # on the New York server:
 *   node --max-old-space-size=760 scan-cc-security.mjs --list second-location-list.csv --list-source crux \
 *     --list-id <main list id>+second --tld nl --top 1000000 --out research/s2-nl-nyc --vantage "DigitalOcean NYC" \
 *     --exclude research/opt-out.txt   # the same opt-out file as the scan server
 *   # back home:
 *   node scripts/research/summarise-cc-security.mjs research/s2-nl --second research/s2-nl-nyc ...
 *
 * The file names scanned domains: internal, gitignored with the run folder, never published.
 */
import { writeFileSync, readFileSync, existsSync } from 'node:fs';
import { join } from 'node:path';
import { loadRows, needsSecondRead } from './lib/analysis.mjs';

const argv = process.argv.slice(2);
const dir = argv[0];
const EXCLUDE = argv.includes('--exclude') ? argv[argv.indexOf('--exclude') + 1] : 'research/opt-out.txt';
if (!dir) { console.error('usage: second-location-list.mjs <run-dir> [--exclude research/opt-out.txt]'); process.exit(1); }
const exclude = new Set(existsSync(EXCLUDE) ? readFileSync(EXCLUDE, 'utf8').split('\n').map((l) => l.trim().toLowerCase()).filter((l) => l && !l.startsWith('#')) : []);
const { all } = loadRows(dir, { recheck: false, exclude });
const picked = all.filter(needsSecondRead);
picked.sort((a, b) => a.rank - b.rank || a.domain.localeCompare(b.domain));
writeFileSync(join(dir, 'second-location-list.csv'), picked.map((r) => `${r.rank},${r.domain}`).join('\n') + (picked.length ? '\n' : ''));
const why = (r) => (['bogus', 'bogus-partial'].includes(r.dnssec?.state) ? 'broken-dnssec' : 'unreadable');
const counts = picked.reduce((m, r) => ({ ...m, [why(r)]: (m[why(r)] ?? 0) + 1 }), {});
console.log(`${picked.length} of ${all.length} domains for the second location (${Object.entries(counts).map(([k, v]) => `${k} ${v}`).join(', ') || 'none'}) → ${join(dir, 'second-location-list.csv')}`);
