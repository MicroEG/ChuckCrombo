// Passive DNS hardening and email-authentication checks via DNS-over-HTTPS.
// Keyless and read-only. Failures degrade to notes rather than blocking.

import { readCache, writeCache } from './store.js';

const TYPE_CODES = {
  CNAME: 5, TXT: 16, A: 1, AAAA: 28, DS: 43, RRSIG: 46,
  DNSKEY: 48, CAA: 257, SVCB: 64, HTTPS: 65
};
const RESOLVERS = [
  { name: 'Google DoH', url: 'https://dns.google/resolve', headers: {} },
  {
    name: 'Cloudflare DoH',
    url: 'https://cloudflare-dns.com/dns-query',
    headers: { Accept: 'application/dns-json' }
  }
];
const DKIM_SELECTORS = ['google', 'default', 'k1', 'k2', 's1', 's2', 'selector1', 'selector2'];

const TAKEOVER_SERVICES = [
  { name: 'GitHub Pages', pattern: /\.github\.io$/i },
  { name: 'Heroku', pattern: /\.herokuapp\.com$/i },
  { name: 'Azure Web Apps', pattern: /\.azurewebsites\.net$/i },
  { name: 'Vercel', pattern: /\.vercel\.app$/i },
  { name: 'Netlify', pattern: /\.netlify\.app$/i },
  { name: 'AWS S3 Website', pattern: /\.s3-website[-.][a-z0-9-]+\.amazonaws\.com$/i },
  { name: 'AWS CloudFront', pattern: /\.cloudfront\.net$/i },
  { name: 'Fastly', pattern: /\.fastly\.net$/i },
  { name: 'Pantheon', pattern: /\.pantheonsite\.io$/i },
  { name: 'Tumblr', pattern: /\.domains\.tumblr\.com$/i }
];

function section(status, source, data, message = '') {
  return { status, source, data, message, fetchedAt: Date.now() };
}

async function doh(name, type) {
  const code = TYPE_CODES[type] || type;
  let lastError;
  for (const resolver of RESOLVERS) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 6500);
    try {
      const url = `${resolver.url}?name=${encodeURIComponent(name)}&type=${encodeURIComponent(code)}`;
      const response = await fetch(url, {
        headers: resolver.headers,
        signal: controller.signal,
        cache: 'no-store',
        credentials: 'omit'
      });
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      const json = await response.json();
      return {
        Status: Number(json.Status) || 0,
        AD: Boolean(json.AD),
        Answer: Array.isArray(json.Answer) ? json.Answer : [],
        provider: resolver.name
      };
    } catch (error) {
      lastError = error;
    } finally {
      clearTimeout(timer);
    }
  }
  throw lastError || new Error('DoH lookup failed');
}

function normalize(answer, fallbackType) {
  const numeric = Number(answer.type);
  const type = TYPE_CODES[answer.type] || TYPE_CODES[numeric]
    || (typeof answer.type === 'string' ? answer.type : fallbackType);
  let value = String(answer.data || '');
  if (value.startsWith('"') && value.endsWith('"')) value = value.slice(1, -1);
  if (type === 'CNAME') value = value.replace(/\.$/, '');
  return {
    type: String(type),
    name: String(answer.name || '').replace(/\.$/, '').toLowerCase(),
    value,
    ttl: Number(answer.TTL) || 0
  };
}

async function query(name, type) {
  const response = await doh(name, type);
  return {
    ...response,
    records: response.Answer.map((answer) => normalize(answer, type))
  };
}

async function safeQuery(name, type) {
  try {
    return await query(name, type);
  } catch {
    return { Status: -1, AD: false, Answer: [], records: [], provider: '' };
  }
}

function txtValues(records) {
  return records.filter((record) => record.type === 'TXT').map((record) => record.value.trim());
}

function parseTags(record) {
  const result = {};
  for (const part of String(record).split(';')) {
    const [key, ...rest] = part.trim().split('=');
    if (key && rest.length) result[key.toLowerCase()] = rest.join('=').trim();
  }
  return result;
}

async function emailAuth(domain) {
  const notes = [];

  const [baseTxt, dmarcTxt, bimiTxt, tlsRptTxt, mtaTxt] = await Promise.all([
    safeQuery(domain, 'TXT'),
    safeQuery(`_dmarc.${domain}`, 'TXT'),
    safeQuery(`default._bimi.${domain}`, 'TXT'),
    safeQuery(`_smtp-tlsrpt.${domain}`, 'TXT'),
    safeQuery(`mta-sts.${domain}`, 'TXT')
  ]);

  const base = txtValues(baseTxt.records);
  const spfRecord = base.find((value) => /^v=spf1/i.test(value)) || '';
  const spf = {
    found: Boolean(spfRecord),
    record: spfRecord,
    lookups: (spfRecord.match(/\b(?:include|a|mx|redirect|ptr):?/gi) || []).length,
    mechanisms: (spfRecord.match(/[+-]?(?:include|ip4|ip6|a|mx|redirect|all|exists):?[^\s]*/gi) || [])
  };

  const dmarcRecord = txtValues(dmarcTxt.records).find((value) => /^v=dmarc1/i.test(value)) || '';
  const dmarcTags = dmarcRecord ? parseTags(dmarcRecord) : {};
  const dmarc = {
    found: Boolean(dmarcRecord),
    policy: dmarcTags.p || null,
    pct: dmarcTags.pct || '100',
    rua: dmarcTags.rua || null,
    ruf: dmarcTags.ruf || null,
    record: dmarcRecord
  };

  const dkimResults = await Promise.all(DKIM_SELECTORS.map(async (selector) => {
    const response = await safeQuery(`${selector}._domainkey.${domain}`, 'TXT');
    const record = txtValues(response.records).find((value) => /^v=dkim1/i.test(value));
    return record ? { selector, record } : null;
  }));
  const dkim = {
    selectorsTried: DKIM_SELECTORS,
    found: dkimResults.filter(Boolean)
  };
  if (!dkim.found.length) notes.push('DKIM discovery is heuristic; only common selectors were tried.');

  const bimiRecord = txtValues(bimiTxt.records).find((value) => /^v=bimi1/i.test(value)) || '';
  const tlsRptRecord = txtValues(tlsRptTxt.records).find((value) => /^v=tlsrptv1/i.test(value)) || '';
  const mtaStsRecord = txtValues(mtaTxt.records).find((value) => /^v=stsv1/i.test(value)) || '';

  return {
    data: {
      spf,
      dmarc,
      dkim,
      bimi: { found: Boolean(bimiRecord), record: bimiRecord },
      mtaSts: {
        found: Boolean(mtaStsRecord),
        record: mtaStsRecord,
        policyUrl: `https://mta-sts.${domain}/.well-known/smtp-mta-sts`
      },
      tlsRpt: { found: Boolean(tlsRptRecord), record: tlsRptRecord },
      notes
    },
    providers: [baseTxt.provider, dmarcTxt.provider].filter(Boolean)
  };
}

async function dnsHardening(domain) {
  const [dnskey, ds, rrsig, caa, svcb, https] = await Promise.all([
    safeQuery(domain, 'DNSKEY'),
    safeQuery(domain, 'DS'),
    safeQuery(domain, 'RRSIG'),
    safeQuery(domain, 'CAA'),
    safeQuery(domain, 'SVCB'),
    safeQuery(domain, 'HTTPS')
  ]);

  const caaRecords = caa.records.filter((record) => record.type === 'CAA');
  const tags = (tag) => caaRecords
    .map((record) => new RegExp(`\\b${tag}\\b\\s+([^\\s"]+|"[^"]*")`, 'i').exec(record.value))
    .filter(Boolean)
    .map((match) => match[1].replace(/"/g, ''));

  const chain = [];
  const seen = new Set([domain]);
  let current = domain;
  for (let i = 0; i < 5; i += 1) {
    const response = await safeQuery(current, 'CNAME');
    const cname = response.records.find((record) => record.type === 'CNAME');
    if (!cname || seen.has(cname.value)) break;
    chain.push({ from: current, to: cname.value });
    seen.add(cname.value);
    current = cname.value;
  }

  const candidates = [];
  const targets = [...new Set(chain.map((item) => item.to))];
  await Promise.all(targets.map(async (target) => {
    const service = TAKEOVER_SERVICES.find((item) => item.pattern.test(target));
    if (!service) return;
    const check = await safeQuery(target, 'A');
    const dangling = check.Status === 3;
    candidates.push({
      host: target,
      target,
      service: service.name,
      confidence: dangling ? 'high' : 'low',
      note: dangling ? 'NXDOMAIN on CNAME target' : 'Target currently resolves; verify manually'
    });
  }));

  return {
    data: {
      dnssec: {
        enabled: dnskey.AD || dnskey.records.length > 0,
        adFlag: dnskey.AD,
        ds: ds.records.filter((r) => r.type === 'DS'),
        dnskey: dnskey.records.filter((r) => r.type === 'DNSKEY'),
        rrsig: rrsig.records.filter((r) => r.type === 'RRSIG')
      },
      caa: {
        issue: tags('issue'),
        issuewild: tags('issuewild'),
        iodef: tags('iodef'),
        records: caaRecords
      },
      svcb: [...svcb.records, ...https.records].filter((r) => ['SVCB', 'HTTPS'].includes(r.type)),
      cnameChains: chain,
      takeoverCandidates: candidates.sort((a, b) => (a.confidence === 'high' ? -1 : 1) - (b.confidence === 'high' ? -1 : 1))
    },
    providers: [dnskey.provider, caa.provider].filter(Boolean)
  };
}

export async function getDnsSecurity(domain, { force = false } = {}) {
  if (!force) {
    const cached = await readCache('dnsSecurity', domain);
    if (cached) return { ...cached, cached: true };
  }

  const notes = [];
  try {
    const [auth, hardening] = await Promise.all([emailAuth(domain), dnsHardening(domain)]);
    notes.push(...auth.data.notes);
    const source = [...new Set([...auth.providers, ...hardening.providers])].join(' + ') || 'DNS-over-HTTPS';
    const result = section('ok', source, {
      emailAuth: auth.data,
      dnsHardening: hardening.data,
      notes
    });
    await writeCache('dnsSecurity', domain, result, 6 * 60 * 60 * 1000);
    return result;
  } catch (error) {
    return section('error', 'DNS-over-HTTPS', null,
      'Unable to complete DNS security checks. Please retry.');
  }
}
