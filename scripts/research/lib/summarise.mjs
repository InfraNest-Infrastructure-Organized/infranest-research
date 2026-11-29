/*
 * One run folder → its totals (summary.json), per protocol v1.0 sections 4,
 * 5 and 8. Definitions and statistics live in analysis.mjs; this file only
 * assembles them: populations, bands and cumulative tiers, the band
 * comparisons with the decision rule, E2, unreadable flags, providers and
 * extras. summary.json holds totals only; unrecognised provider values (which
 * name scanned domains) are returned apart and written to the internal
 * unmatched.json.
 */
import { PROVIDERS, providerFor, region, tail } from '../providers.mjs';
import {
  isMail, measure, block, pctOf, difference, evaluateE2, tiersFor, emailBlock, dnssecBlock, httpsBlock,
  unreadableFlags, dmarcPopulation, spfPopulation, httpsState, dnssecState, dsReadable, spfUnreadable, HEADLINE,
  spfByDmarcBlock, emailReadable,
} from './analysis.mjs';

/** Mark every block of an internal tier not publishable (the Tranco top 100, section 8). */
function internal(o) {
  if (o && typeof o === 'object') for (const [k, v] of Object.entries(o)) { if (k === 'publishable') o[k] = false; else internal(v); }
  return o;
}

const BY_NAME = new Map(PROVIDERS.map((p) => [p.name, p]));
const OWN = 'Own domain';

function providerShares(role, pop, valuesOf, unmatchedAll) {
  const n = pop.length;
  const count = new Map();
  const regionCount = new Map();
  const unmatched = new Map();
  let unknownDomains = 0;
  let cdnDomains = 0;
  for (const r of pop) {
    const names = new Set();
    let anyUnknown = false;
    for (const v of valuesOf(r) ?? []) {
      const host = String(v).toLowerCase().replace(/\.$/, '');
      if (role !== 'web' && role !== 'issuer' && (host === r.domain || host.endsWith(`.${r.domain}`))) { names.add(OWN); continue; }
      const p = providerFor(role, v);
      if (p) names.add(p.name);
      else { anyUnknown = true; const t = role === 'web' || role === 'issuer' ? String(v) : tail(v); unmatched.set(t, (unmatched.get(t) ?? 0) + 1); }
    }
    if (anyUnknown && !names.size) unknownDomains++;
    if ([...names].some((nm) => BY_NAME.get(nm)?.cdn)) cdnDomains++;
    for (const nm of names) count.set(nm, (count.get(nm) ?? 0) + 1);
    for (const g of new Set([...names].map((nm) => (nm === OWN ? 'own domain' : region(BY_NAME.get(nm).hq))))) regionCount.set(g, (regionCount.get(g) ?? 0) + 1);
  }
  unmatchedAll[role] = Object.fromEntries([...unmatched.entries()].sort((a, b) => b[1] - a[1]));
  const top = (m, k) => Object.fromEntries([...m.entries()].sort((a, b) => b[1] - a[1]).slice(0, k).map(([name, v]) => [name, pctOf(v, n)]));
  return block(n, {
    providers_pct: top(count, 20),
    region_pct: top(regionCount, 5),
    unrecognised_pct: pctOf(unknownDomains, n),
    ...(role === 'web' ? { behind_cdn_or_proxy_pct: pctOf(cdnDomains, n) } : {}),
  });
}

function providersSection(rows, unmatchedAll) {
  const mailPop = rows.filter((r) => isMail(r) && r.mx_hosts?.length);
  const webNames = (r) => (Array.isArray(r.extra?.web?.networks) ? r.extra.web.networks : []).map((x) => x.name).filter(Boolean);
  const us = (role, values, domain) => (values ?? []).some((v) => {
    const h = String(v).toLowerCase();
    if (role !== 'web' && (h === domain || h.endsWith(`.${domain}`))) return false;
    const p = providerFor(role, v);
    return p && region(p.hq) === 'US';
  });
  const known = mailPop.filter((r) => r.extra);
  const spfPop = spfPopulation(rows);
  return {
    mail: providerShares('mail', mailPop, (r) => r.mx_hosts, unmatchedAll),
    sending: providerShares('sending', spfPop.filter((r) => r.spf.found), (r) => r.spf.includes, unmatchedAll),
    dns: providerShares('dns', rows.filter((r) => r.extra?.ns?.length), (r) => r.extra.ns, unmatchedAll),
    web: providerShares('web', rows.filter((r) => webNames(r).length), webNames, unmatchedAll),
    reports: providerShares('reports', dmarcPopulation(rows).filter((r) => r.dmarc.rua_domains?.length), (r) => r.dmarc.rua_domains, unmatchedAll),
    issuer: providerShares('issuer', rows.filter((r) => httpsState(r) === 'measured' && r.https.ok && r.https.authorized), (r) => [r.https.issuer], unmatchedAll),
    us_dependency_mail_dns_or_web: measure(known.filter((r) => us('mail', r.mx_hosts, r.domain) || us('dns', r.extra.ns, r.domain) || us('web', webNames(r), r.domain)).length, known.length),
  };
}

function extrasSection(rows) {
  const mailPop = rows.filter((r) => isMail(r) && r.mx_hosts?.length);
  const share = (pop, f) => measure(pop.filter(f).length, pop.length);
  return {
    web_ipv6: share(rows.filter((r) => r.extra?.web?.ipv4 || r.extra?.web?.ipv6), (r) => r.extra.web.ipv6),
    mail_ipv6: share(mailPop.filter((r) => typeof r.extra?.mx_ipv6 === 'boolean'), (r) => r.extra.mx_ipv6),
    caa: share(rows.filter((r) => Array.isArray(r.extra?.caa)), (r) => r.extra.caa.length > 0),
    mta_sts: share(mailPop.filter((r) => typeof r.extra?.mta_sts === 'boolean'), (r) => r.extra.mta_sts),
    tls_rpt: share(mailPop.filter((r) => typeof r.extra?.tls_rpt === 'boolean'), (r) => r.extra.tls_rpt),
  };
}

/** Section 6/8: complete = every listed domain has a row or opted out; rows from several scanner versions are flagged. */
export function runStatus(loaded) {
  const { run, all, optedOutCount } = loaded;
  const complete = run ? all.length + optedOutCount >= (run.listed ?? run.top) : null;
  const commits = [...new Set((run?.segments ?? []).map((g) => g.scanner_commit).filter(Boolean))];
  return { complete, mixed_scanner_versions: commits.length > 1 ? commits : false, commits };
}

/**
 * Totals of one run. `rows` are loadRows(...).all (latest row per domain,
 * second-location HTTPS applied). Domains that no longer exist (NXDOMAIN at
 * the registry) are removed everywhere and counted.
 */
export function summariseRows(loaded, { source, rq7 = false } = {}) {
  const { run, all, recheckFiles, optedOutCount, scanned, secondLocation } = loaded;
  const nxdomain = all.filter((r) => r.dnssec?.state === 'nxdomain').length;
  const rows = all.filter((r) => r.dnssec?.state !== 'nxdomain');
  const src = source ?? run?.list?.source ?? 'tranco';
  const T = tiersFor(rows, src);
  const tiers = (sectionFn) => {
    const out = { all: sectionFn(rows), bands: {}, cumulative: {}, pooled: {} };
    for (const group of ['bands', 'cumulative', 'pooled']) {
      for (const [k, f] of Object.entries(T[group])) {
        out[group][k] = sectionFn(rows.filter(f));
        if (T.internal.includes(k)) internal(out[group][k]);
      }
    }
    return out;
  };
  const email = tiers(emailBlock);
  const unmatched = {};
  const status = runStatus(loaded);
  const { excluded_hashes: _h, ...runInfo } = run ?? {};

  // Band comparisons (section 8): the top band against the bottom band for each headline measure
  // ("trend across bands": band shares with intervals plus this comparison; no trend test).
  const bandKeys = Object.keys(email.bands).filter((k) => !T.internal.includes(k));
  const comparisons = {};
  if (bandKeys.length >= 2) {
    const [first, last] = [bandKeys[0], bandKeys.at(-1)];
    comparisons.top_vs_bottom_band = {
      bands: [first, last],
      ...Object.fromEntries(Object.entries(HEADLINE).map(([name, get]) => [name, difference(get(email.bands[first]), get(email.bands[last]))])),
    };
  }
  // E2 (section 2): enforced DMARC, band 1–1,000 against all lower bands pooled (CrUX lists).
  const expectations = src === 'crux' && email.bands.band_1_1000 && email.pooled.rank_1001_plus
    ? { E2: evaluateE2(email.bands.band_1_1000.dmarc.enforced, email.pooled.rank_1001_plus.dmarc.enforced) }
    : {};

  return {
    summary: {
      protocol: 'InfraNest Research pre-registration protocol v1.1 (study 1: v1.0), doi:10.17605/OSF.IO/P6YTU',
      run: run ? runInfo : null,
      complete: status.complete,
      mixed_scanner_versions: status.mixed_scanner_versions,
      scanned,
      tiers: { source: src, bands: bandKeys, cumulative: Object.keys(T.cumulative), pooled: Object.keys(T.pooled), internal: T.internal },
      removed: { opted_out: optedOutCount, nxdomain },
      not_readable: {
        mx_or_dmarc_all_domains: rows.filter((r) => (r.email_error && !r.email_error.startsWith('dnssec-')) || r.error).length,
        email_broken_dnssec_own: rows.filter((r) => !emailReadable(r) && (r.dnssec?.state === 'bogus' || r.email_error === 'dnssec-bogus-partial')).length,
        email_broken_dnssec_elsewhere: rows.filter((r) => !emailReadable(r) && r.email_error === 'dnssec-elsewhere').length,
        spf_of_mail_domains: dmarcPopulation(rows).filter(spfUnreadable).length,
        dnssec_ds: rows.filter((r) => !dsReadable(r)).length,
        dnssec_state: rows.filter((r) => dnssecState(r) === 'unreadable').length,
        https_read_error: rows.filter((r) => httpsState(r) === 'read-error').length,
      },
      unreadable_flags: unreadableFlags(rows),
      mx: { mail_domains: rows.filter(isMail).length, null_mx: rows.filter((r) => r.mx === 'null').length, no_mx: rows.filter((r) => r.mx === 'none').length, unusable_mx: rows.filter((r) => r.mx === 'unusable').length },
      https_no_public_address: rows.filter((r) => httpsState(r) === 'no-public-address').length,
      https_recheck: { files: recheckFiles ?? [], answered_only_from_second_location: rows.filter((r) => r.https?.blocked_server).length },
      // Protocol 1.1, section 6: what the second location's DNS re-read changed (null when not applied).
      second_location: secondLocation ? {
        ...secondLocation,
        dnssec_broken_confirmed_two_networks: rows.filter((r) => ['broken_whole', 'broken_partly'].includes(dnssecState(r)) && r.dnssec?.second_network === 'confirmed').length,
        dnssec_broken_not_confirmed_second_network: rows.filter((r) => r.dnssec?.second_network === 'not-confirmed' && (r.dnssec?.confirmations ?? 1) >= 2).length,
        read_only_from_second_location: Object.fromEntries(['dnssec', 'email', 'spf', 'https'].map((m) => [m, rows.filter((r) => r.second_location?.includes(m)).length])),
      } : null,
      email,
      // RQ7 (protocol 1.1, exploratory): SPF by DMARC enforcement, per list and per band only (section 8).
      // Off unless asked for: never on study 1 data or the dry run (section 7.4).
      ...(rq7 ? (() => { const t = tiers(spfByDmarcBlock); return { spf_by_dmarc: { all: t.all, bands: t.bands } }; })() : { spf_by_dmarc_omitted: true }),
      dnssec: tiers(dnssecBlock),
      https: tiers(httpsBlock),
      comparisons,
      expectations,
      providers: providersSection(rows, unmatched),
      extras: extrasSection(rows),
    },
    rows,
    unmatched,
  };
}
