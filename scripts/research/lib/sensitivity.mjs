/*
 * Sensitivity checks of protocol v1.0, section 8 (published in the method,
 * never as headlines):
 *   1. lists       — the headline measures on the CrUX domains also in Tranco
 *                    947N2 (study 1: its top 100,000), reported as the
 *                    difference from the headline with a Newcombe interval,
 *                    without pass or fail; the overlap is stated (the subset is
 *                    nested in the headline population).
 *   2. one per org — one representative per organisation group, and the
 *                    headline intervals recomputed by a cluster bootstrap over
 *                    the groups (2,000 resamples, percentile, seed recorded);
 *                    reported as the estimate and whether it lies inside the
 *                    headline's 95% interval.
 *   3. September   — the September population (Tranco K9PXW top 10,000) under
 *                    this code, next to the September figures counted exactly
 *                    from September's own results with September's own
 *                    definitions, and the difference (which mixes two months
 *                    of change with the analyser change).
 *   4. second run  — the headline measures in the full second run: estimate
 *                    and whether it lies inside the headline's 95% interval.
 */
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { gunzipSync } from 'node:zlib';
import { HEADLINE, HEADLINE_ROW, emailBlock, difference, organisationGroups, clusterBootstrap, pctOf, dmarcPopulation, effectivePolicy, effectivePolicyRfc9989, enforcedRfc9989, measure } from './analysis.mjs';

const inside = (est, head) => (est?.pct === null || est?.pct === undefined || !head?.ci95 ? null : est.pct >= head.ci95[0] && est.pct <= head.ci95[1]);
const slim = (m) => (m ? { k: m.k, n: m.n, pct: m.pct, ci95: m.ci95, publishable: m.publishable } : null);

/** Tranco list file ("rank,domain" lines; .csv or .zip) → the set of domains with rank ≤ top. */
export function readTranco(file, top) {
  const text = file.endsWith('.zip') ? execFileSync('unzip', ['-p', file], { maxBuffer: 1 << 30 }).toString('utf8') : readFileSync(file, 'utf8');
  const set = new Set();
  for (const line of text.split('\n')) {
    const [rank, domain] = line.trim().split(',');
    if (domain && Number(rank) <= top) set.add(domain.toLowerCase());
  }
  return set;
}

/**
 * Check 1. As registered: the CrUX domains also in Tranco against the headline
 * (nested). Added 2026-11-20 after an outside review, beside it: the same
 * domains against the CrUX domains NOT in Tranco, two disjoint groups.
 */
export function listsCheck(rows, headline, trancoSet, { list, top }) {
  const subset = rows.filter((r) => trancoSet.has(r.domain));
  const rest = rows.filter((r) => !trancoSet.has(r.domain));
  const e = emailBlock(subset);
  const o = emailBlock(rest);
  return {
    list, top, domains_in_both: subset.length, domains_not_in_tranco: rest.length,
    note: 'Difference from the headline; the subset is nested in the headline population (overlap = its n). No pass or fail.',
    measures: Object.fromEntries(Object.entries(HEADLINE).map(([name, get]) => [name, { estimate: slim(get(e)), difference: difference(get(e), get(headline), { overlap: get(e).n }) }])),
    disjoint: {
      added: '2026-11-20', post_hoc: true,
      note: 'CrUX domains in the Tranco top against CrUX domains not in it: two disjoint groups (overlap 0). No pass or fail.',
      measures: Object.fromEntries(Object.entries(HEADLINE).map(([name, get]) => [name, { in_tranco: slim(get(e)), not_in_tranco: slim(get(o)), difference: difference(get(e), get(o)) }])),
    },
  };
}

/**
 * Check 5 (post hoc, added 2026-11-20 after an outside review; not in the
 * registered plan): the primary outcome with the effective policy under
 * RFC 9989 alone (effectivePolicyRfc9989), on the same population, plus every
 * change of class between the registered rule and this one.
 */
export function rfc9989Check(rows, headline) {
  const pop = dmarcPopulation(rows);
  const k = pop.filter((r) => !enforcedRfc9989(r)).length;
  const est = measure(k, pop.length);
  const moves = {};
  for (const r of pop) {
    const a = effectivePolicy(r);
    const b = effectivePolicyRfc9989(r);
    if (a !== b) moves[`${a}->${b}`] = (moves[`${a}->${b}`] ?? 0) + 1;
  }
  const head = headline.dmarc.not_protected;
  return {
    added: '2026-11-20', post_hoc: true,
    rule: 'RFC 9989 handling of the measured records (no policy discovery up the DNS tree): pct ignored; a record without p=, or with an invalid sp=, read as p=none (section 4.10.1); records with bad characters, a missing semicolon or an invalid p= value stay invalid (not enforced either way); t=y lowers one level; np= is not checked by the scanner',
    not_protected: slim(est),
    inside_headline_ci: inside(est, head),
    change_k: k - head.k,
    change_pp: est.pct === null || head.pct === null ? null : Math.round(10 * (est.pct - head.pct)) / 10,
    reclassified: Object.fromEntries(Object.entries(moves).sort((x, y) => y[1] - x[1])),
  };
}

/** Check 2. */
export function organisationCheck(rows, headline, { seed, resamples = 2000 }) {
  const groups = organisationGroups(rows);
  const reps = groups.map((g) => g.representative);
  const e = emailBlock(reps);
  const measures = {};
  for (const [name, get] of Object.entries(HEADLINE)) {
    const { inPop, yes } = HEADLINE_ROW[name];
    const perGroup = groups.map((g) => { const pop = g.members.filter(inPop); return { k: pop.filter(yes).length, n: pop.length }; });
    measures[name] = {
      one_per_organisation: slim(get(e)),
      inside_headline_ci: inside(get(e), get(headline)),
      cluster_bootstrap: clusterBootstrap(perGroup, { seed, resamples }),
    };
  }
  return {
    groups: groups.length,
    multi_domain_groups: groups.filter((g) => g.members.length > 1).length,
    domains_in_multi_domain_groups: groups.filter((g) => g.members.length > 1).reduce((s, g) => s + g.members.length, 0),
    rule: 'connected components of: same label left of the public suffix AND same mail- or DNS-provider company (providers.mjs), else identical MX or NS host set; representative = best band, then alphabetically first',
    seed, resamples,
    measures,
  };
}

/**
 * September's figures, counted exactly from September's own per-domain
 * results (data/research/email-auth-2026-09/results.ndjson.gz) with
 * September's own definitions — those of scripts/research/summarise-email-auth.mjs,
 * which produced public/research/email-auth-2026-09.json:
 *   readable = no `error`; mail domains = readable with mx 'yes';
 *   SPF published = spf.found; DMARC published = dmarc.found (September did not
 *   set two records apart); shares of SPF / DMARC domains are of those
 *   publishing one; "8–10 lookups" = the analyser's lookup-near-limit finding;
 *   "over 10" = lookup-limit-exceeded; protected = SPF found without
 *   multiple-records / lookup-limit-exceeded / include-loop / void-lookups AND
 *   p=quarantine|reject with pct 100.
 */
export function septemberCounts(rows) {
  const has = (r, part, code) => Boolean(r[part]?.codes?.includes(code));
  const mail = rows.filter((r) => !r.error && r.mx === 'yes');
  const withSpf = mail.filter((r) => r.spf?.found);
  const withDmarc = mail.filter((r) => r.dmarc?.found);
  const spfValid = (r) => r.spf?.found && !has(r, 'spf', 'multiple-records') && !has(r, 'spf', 'lookup-limit-exceeded') && !has(r, 'spf', 'include-loop') && !has(r, 'spf', 'void-lookups');
  const enforcing = (r) => ['quarantine', 'reject'].includes(r.dmarc?.policy) && (r.dmarc.pct ?? 100) === 100;
  const kn = (pop, f) => ({ k: pop.filter(f).length, n: pop.length });
  return {
    mail_domains: mail.length,
    spf_published: { k: withSpf.length, n: mail.length },
    dmarc_published: { k: withDmarc.length, n: mail.length },
    spf_over_10_lookups: kn(withSpf, (r) => has(r, 'spf', 'lookup-limit-exceeded')),
    spf_8_10_lookups_of_spf_domains: kn(withSpf, (r) => has(r, 'spf', 'lookup-near-limit')),
    published_policy_reject: kn(withDmarc, (r) => r.dmarc.policy === 'reject'),
    published_policy_quarantine: kn(withDmarc, (r) => r.dmarc.policy === 'quarantine'),
    published_policy_none: kn(withDmarc, (r) => r.dmarc.policy === 'none'),
    protected_vs_fully_configured: kn(mail, (r) => spfValid(r) && enforcing(r)),
  };
}

/** The published share of each September measure (public/research/email-auth-2026-09.json, mail domains). */
export function septemberPublished(september) {
  const m = september.summary.mail;
  return {
    mail_domains: m.domains,
    spf_published: m.spf.published_pct,
    dmarc_published: m.dmarc.published_pct,
    spf_over_10_lookups: m.spf.of_spf_domains.over_10_lookups_pct,
    spf_8_10_lookups_of_spf_domains: m.spf.of_spf_domains.near_limit_pct,
    published_policy_reject: m.dmarc.of_dmarc_domains.reject_pct,
    published_policy_quarantine: m.dmarc.of_dmarc_domains.quarantine_pct,
    published_policy_none: m.dmarc.of_dmarc_domains.none_pct,
    protected_vs_fully_configured: m.combined.protected_pct,
  };
}

/** Read September's results file (.ndjson or .ndjson.gz). */
export function readSeptemberRows(file) {
  const buf = readFileSync(file);
  const text = file.endsWith('.gz') ? gunzipSync(buf).toString('utf8') : buf.toString('utf8');
  return text.split('\n').filter(Boolean).map((l) => JSON.parse(l));
}

/**
 * Check 3. `bridge` is the summary of the K9PXW re-scan (this code, Tranco
 * tiers); September's counts come from its own results file. The exact
 * counts are checked against the published shares; any mismatch is recorded
 * (and the published share is never silently replaced).
 */
export function septemberCheck(bridge, september, septemberRows) {
  const counts = septemberCounts(septemberRows);
  const published = septemberPublished(september);
  const e = bridge.email.all;
  const nov = {
    spf_published: [e.spf.published, 'of mail domains (November: with readable SPF and DMARC)'],
    dmarc_published: [e.dmarc.published, 'of mail domains (November: exactly one record; September: any record found)'],
    spf_over_10_lookups: [e.spf.over_limit, 'of SPF-publishing mail domains'],
    spf_8_10_lookups_of_spf_domains: [e.spf.of_spf_domains.near_limit_sept_def, 'of SPF-publishing mail domains (September definition)'],
    published_policy_reject: [e.dmarc.published_policy.reject, 'p=reject, of domains with a DMARC record (November: exactly one)'],
    published_policy_quarantine: [e.dmarc.published_policy.quarantine, 'p=quarantine, of domains with a DMARC record (November: exactly one)'],
    published_policy_none: [e.dmarc.published_policy.none, 'p=none, of domains with a DMARC record (November: exactly one)'],
    protected_vs_fully_configured: [e.fully_configured, 'September "protected" (old rules) against November "valid SPF and enforced DMARC" (registered rules): definitions differ'],
  };
  const verification = { mail_domains: { computed: counts.mail_domains, published: published.mail_domains, match: counts.mail_domains === published.mail_domains } };
  const measures = {};
  for (const [k, [b, of]] of Object.entries(nov)) {
    const a = counts[k];
    const pct = pctOf(a.k, a.n);
    verification[k] = { computed_pct: pct, published_pct: published[k], match: pct === published[k] };
    measures[k] = { of, september: { k: a.k, n: a.n, pct }, november: slim(b), difference: difference(b, a) };
  }
  return {
    list: 'Tranco K9PXW top 10,000',
    september_scanned_on: september.scanned_on,
    september_source: 'exact counts from data/research/email-auth-2026-09/results.ndjson.gz with September’s definitions (summarise-email-auth.mjs)',
    reproduces_published: Object.values(verification).every((v) => v.match),
    verification,
    note: 'The difference mixes two months of change with the change of analyser.',
    measures,
  };
}

/** Check 4. */
export function secondRunCheck(run2Summary, headline, run2Status) {
  const e = run2Summary.email.all;
  return {
    complete: run2Status.complete,
    measures: Object.fromEntries(Object.entries(HEADLINE).map(([name, get]) => [name, { second_run: slim(get(e)), inside_headline_ci: inside(get(e), get(headline)) }])),
  };
}

