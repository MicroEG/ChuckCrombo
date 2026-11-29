// All remote lookups live here. Every provider returns the same section shape:
//   { status: 'ok'|'empty'|'error', source, data, message, fetchedAt }
// No provider throws: failures are converted into friendly UI messages.

import { getDnsSecurity } from './dnsSecurity.js';
import { scrapePageEmails } from './scraper.js';
import { readCache, writeCache } from './store.js';

const DEFAULT_TIMEOUT = 9000;
const MAX_SUBDOMAINS = 2000;
const DNS_TYPES = ['A', 'AAAA', 'MX', 'NS', 'TXT', 'CNAME', 'SOA'];
const DNS_TYPE_CODES = { 1: 'A', 2: 'NS', 5: 'CNAME', 6: 'SOA', 15: 'MX', 16: 'TXT', 28: 'AAAA' };

// ── Network helper with bounded retry / backoff ───────────────────────
export async function fetchWithTimeout(url, {
  headers = {},
  timeout = DEFAULT_TIMEOUT,
  method = 'GET',
  retries = 1,
  backoffMs = 400
} = {}) {
  let lastError;
  for (let attempt = 0; attempt <= retries; attempt += 1) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeout);
    try {
      const response = await fetch(url, {
        method,
        headers,
        signal: controller.signal,
        cache: 'no-store',
        credentials: 'omit'
      });
      if (!response.ok) {
        const error = new Error(`HTTP ${response.status}`);
        error.status = response.status;
        const retryAfter = response.headers && response.headers.get
          ? response.headers.get('retry-after') : null;
        if (retryAfter) {
          const seconds = Number(retryAfter);
          error.retryAfter = Number.isFinite(seconds)
            ? seconds * 1000
            : Math.max(0, Date.parse(retryAfter) - Date.now());
        }
        throw error;
      }
      return response;
    } catch (error) {
      lastError = error;
      const status = error && error.status;
      const retryable = status == null || status === 408 || status === 429 || (status >= 500 && status < 600);
      if (!retryable || attempt === retries) throw error;
      const delay = error.retryAfter != null && Number.isFinite(error.retryAfter)
        ? Math.min(error.retryAfter, 5000)
        : backoffMs * (attempt + 1);
      await new Promise((resolve) => setTimeout(resolve, delay));
    } finally {
      clearTimeout(timer);
    }
  }
  throw lastError || new Error('Request failed');
}

export function friendlyError(error, label) {
  const status = error && error.status;
  if (status === 404) return `No ${label} record was found for this domain.`;
  if (status === 429) return `${label} rate limit reached. Try again in a minute.`;
  if (status === 401 || status === 403) return `${label} rejected the request. Check your API key in Options.`;
  if (status === 408) return `${label} did not respond in time. Please retry.`;
  return `Unable to retrieve ${label} data for this domain.`;
}

function section(status, source, data, message = '') {
  return { status, source, data, message, fetchedAt: Date.now() };
}

function parseDate(value) {
  if (!value) return null;
  const time = Date.parse(value);
  return Number.isNaN(time) ? null : new Date(time).toISOString();
}

function daysBetween(fromIso, toIso) {
  if (!fromIso || !toIso) return null;
  return Math.round((Date.parse(toIso) - Date.parse(fromIso)) / 86400000);
}

// ── 0. Wayback history (folded into the Timeline section) ─────────────
function parseWaybackTimestamp(value) {
  const match = /^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})$/.exec(String(value || ''));
  if (!match) return null;
  const [, year, month, day, hour, minute, second] = match;
  const date = new Date(Date.UTC(+year, +month - 1, +day, +hour, +minute, +second));
  return Number.isNaN(date.getTime()) ? null : date.toISOString();
}

async function waybackSnapshot(domain, timestamp) {
  let url = `https://archive.org/wayback/available?url=${encodeURIComponent(domain)}`;
  if (timestamp) url += `&timestamp=${encodeURIComponent(timestamp)}`;
  const response = await fetchWithTimeout(url, { timeout: 7000, retries: 0 });
  const json = await response.json();
  const snapshot = json && json.archived_snapshots && json.archived_snapshots.closest;
  if (!snapshot || !snapshot.available) return null;
  return parseWaybackTimestamp(snapshot.timestamp);
}

async function waybackCdx(domain) {
  const url = 'https://web.archive.org/cdx/search/cdx'
    + `?url=${encodeURIComponent(domain + '/*')}`
    + '&output=json&fl=original,mimetype,statuscode,timestamp&collapse=digest&limit=1000';
  const response = await fetchWithTimeout(url, { timeout: 6000, retries: 0 });
  const rows = await response.json();
  if (!Array.isArray(rows) || rows.length < 2) return { count: 0, endpoints: [] };
  const header = rows[0].map(String);
  const column = (name) => header.indexOf(name);
  const dataRows = rows.slice(1);
  const endpoints = dataRows.slice(0, 300).map((row) => ({
    url: String(row[column('original')] || ''),
    mime: String(row[column('mimetype')] || ''),
    status: Number(row[column('statuscode')]) || null,
    timestamp: parseWaybackTimestamp(row[column('timestamp')])
  })).filter((entry) => entry.url);
  const interesting = endpoints.filter((entry) => (
    entry.url.includes('?')
    || /\.(?:json|php|aspx|jsp|env|bak|xml|config)(?:[?#]|$)/i.test(entry.url)
    || /(?:admin|login|config|backup|upload)/i.test(entry.url)
  ));
  return { count: dataRows.length, endpoints: interesting.slice(0, 100) };
}

async function attachWayback(result, domain) {
  const [first, last, cdx] = await Promise.allSettled([
    waybackSnapshot(domain, '19900101000000'),
    waybackSnapshot(domain, ''),
    waybackCdx(domain)
  ]);
  const history = {
    firstArchived: first.status === 'fulfilled' ? first.value : null,
    lastArchived: last.status === 'fulfilled' ? last.value : null,
    snapshotSample: cdx.status === 'fulfilled' ? cdx.value.count : null,
    endpoints: cdx.status === 'fulfilled' ? cdx.value.endpoints : [],
    note: cdx.status === 'rejected'
      ? 'Snapshot count and endpoint sample unavailable; first/last archived dates still shown.'
      : (cdx.value && cdx.value.count > 300
        ? 'Endpoint list is a sample of up to 300 archived URLs.'
        : '')
  };
  if (!history.firstArchived && !history.lastArchived && !history.snapshotSample && !history.endpoints.length) {
    return result;
  }
  result.data = { ...(result.data || { domain }), history };
  return result;
}

// ── 1. Domain registration timeline ──────────────────────────────────
function timelinePayload(domain, created, expires, registrar, source) {
  if (!created && !expires) {
    return section('empty', source, { domain, created: null, expires: null },
      'This registry does not publish registration dates for this domain.');
  }

  const now = Date.now();
  const daysRemaining = expires ? Math.ceil((Date.parse(expires) - now) / 86400000) : null;
  const ageDays = created ? Math.max(0, Math.floor((now - Date.parse(created)) / 86400000)) : null;
  const lifespanDays = daysBetween(created, expires);

  return section('ok', source, {
    domain,
    created,
    expires,
    daysRemaining,
    ageDays,
    lifespanDays,
    registrar: registrar || null
  });
}

function readRdap(json, source) {
  const events = Array.isArray(json.events) ? json.events : [];
  const findDate = (actions) => {
    const event = events.find((entry) => actions.includes(String(entry.eventAction || '').toLowerCase()));
    return parseDate(event && event.eventDate);
  };
  const created = findDate(['registration', 'creation', 'created']);
  const expires = findDate(['expiration', 'expiry', 'expired']);

  let registrar = null;
  let registrarAbuse = null;
  for (const entity of Array.isArray(json.entities) ? json.entities : []) {
    const roles = Array.isArray(entity.roles) ? entity.roles.map((r) => String(r).toLowerCase()) : [];
    if (!roles.includes('registrar')) continue;
    const vcard = Array.isArray(entity.vcardArray) && Array.isArray(entity.vcardArray[1]) ? entity.vcardArray[1] : [];
    const fn = vcard.find((entry) => entry[0] === 'fn');
    if (fn && fn[3]) registrar = String(fn[3]);
    const email = vcard.find((entry) => entry[0] === 'email');
    const tel = vcard.find((entry) => entry[0] === 'tel');
    registrarAbuse = {
      email: email && email[3] ? String(email[3]) : null,
      phone: tel && tel[3] ? String(tel[3]) : null
    };
    if (registrar) break;
  }

  const result = timelinePayload(json.ldhName || '', created, expires, registrar, source);
  if (result.data) {
    result.data.nameServers = (Array.isArray(json.nameservers) ? json.nameservers : [])
      .map((entry) => entry && entry.ldhName ? String(entry.ldhName).toLowerCase() : '')
      .filter(Boolean);
    result.data.registrarAbuse = registrarAbuse;
    result.data.statuses = Array.isArray(json.status) ? json.status.map(String) : [];
  }
  return result;
}

function readWhoisFreaks(json) {
  const created = parseDate(json.create_date);
  const expires = parseDate(json.expiry_date);
  return timelinePayload(json.domain_name || '', created, expires, null, 'WhoisFreaks');
}

async function hasBroadHostAccess() {
  if (!chrome.permissions || !chrome.permissions.contains) return false;
  try {
    return await chrome.permissions.contains({ origins: ['https://*/*'] });
  } catch {
    return false;
  }
}

export async function lookupRdap(domain, settings, { force = false } = {}) {
  if (!force) {
    const cached = await readCache('rdap', domain);
    if (cached) return { ...cached, cached: true };
  }

  let lastError;
  let result;
  try {
    const response = await fetchWithTimeout(
      `https://rdap.org/domain/${encodeURIComponent(domain)}`,
      { headers: { Accept: 'application/rdap+json' }, timeout: 10000 }
    );
    result = readRdap(await response.json(), 'RDAP.org');
  } catch (error) {
    lastError = error;
  }

  // Fallback: resolve the authoritative RDAP server from IANA bootstrap data.
  if (!result) {
    try {
      const bootstrapResponse = await fetchWithTimeout('https://data.iana.org/rdap/dns.json');
      const bootstrap = await bootstrapResponse.json();
      const tld = domain.split('.').pop();
      const service = (bootstrap.services || []).find((entry) => Array.isArray(entry[0]) && entry[0].includes(tld));
      if (service && Array.isArray(service[1]) && service[1].length) {
        const base = String(service[1][0]).replace(/\/$/, '');
        const response = await fetchWithTimeout(
          `${base}/domain/${encodeURIComponent(domain)}`,
          { headers: { Accept: 'application/rdap+json' } }
        );
        result = readRdap(await response.json(), 'RDAP (IANA bootstrap)');
      }
    } catch (error) {
      lastError = error;
    }
  }

  // Last resort: user-supplied WhoisFreaks key (optional, see options page).
  if (!result && settings.keys && settings.keys.whoisfreaksKey) {
    try {
      const url = 'https://api.whoisfreaks.com/v2.0/whois/live'
        + `?apiKey=${encodeURIComponent(settings.keys.whoisfreaksKey)}`
        + `&domainName=${encodeURIComponent(domain)}`
        + '&format=json';
      const response = await fetchWithTimeout(url, { timeout: 12000 });
      result = readWhoisFreaks(await response.json());
    } catch (error) {
      lastError = error;
    }
  }

  // Even when RDAP is unavailable, Wayback history is useful context.
  const withHistory = await attachWayback(result || section('error', 'RDAP.org', null,
    friendlyError(lastError, 'WHOIS/RDAP')), domain);

  if (withHistory.data && withHistory.data.history && withHistory.status === 'error') {
    withHistory.status = 'empty';
    withHistory.message = 'Registration dates are unavailable, but archive history was found.';
  }

  if (withHistory.status === 'error' && !(await hasBroadHostAccess())) {
    withHistory.message += ' Some registries block direct queries; use ENABLE FULL RDAP ACCESS in the popup.';
  }

  if (withHistory.status === 'error' || withHistory.status === 'empty') return withHistory;
  await writeCache('rdap', domain, withHistory, 24 * 60 * 60 * 1000);
  return withHistory;
}

// ── 2. Public email addresses ────────────────────────────────────────
export async function findEmails(domain, settings, tabId, { force = false } = {}) {
  if (!force) {
    const cached = await readCache('emails', domain);
    if (cached) return { ...cached, cached: true };
  }

  const notes = [];
  const merged = new Map();

  // Optional Tomba lookup. // ── user's own keys are read from options.html ──
  if (settings.keys && settings.keys.tombaKey && settings.keys.tombaSecret) {
    try {
      const url = 'https://api.tomba.io/v1/domain-search'
        + `?domain=${encodeURIComponent(domain)}&limit=10`;
      const response = await fetchWithTimeout(url, {
        headers: {
          'X-Tomba-Key': settings.keys.tombaKey,
          'X-Tomba-Secret': settings.keys.tombaSecret
        },
        timeout: 10000
      });
      const json = await response.json();
      const emails = (json && json.data && Array.isArray(json.data.emails)) ? json.data.emails : [];
      for (const entry of emails) {
        if (entry && entry.email) {
          merged.set(String(entry.email).toLowerCase(), {
            email: String(entry.email).toLowerCase(),
            source: 'Tomba',
            onDomain: true
          });
        }
      }
    } catch (error) {
      notes.push(friendlyError(error, 'Tomba'));
    }
  }

  // Keyless fallback: scrape mailto links and contact pages in the active tab.
  let scraped = [];
  try {
    if (tabId == null) throw new Error('No matching tab');
    const injection = await chrome.scripting.executeScript({
      target: { tabId },
      func: scrapePageEmails,
      args: [{ domain }]
    });
    scraped = (injection && injection[0] && Array.isArray(injection[0].result)) ? injection[0].result : [];
    for (const item of scraped) {
      if (!item || !item.email) continue;
      const key = String(item.email).toLowerCase();
      if (merged.has(key)) {
        merged.set(key, { ...merged.get(key), source: 'Tomba + page' });
      } else {
        merged.set(key, {
          email: key,
          source: item.source || 'page',
          onDomain: Boolean(item.onDomain)
        });
      }
    }
  } catch {
    if (tabId == null) {
      notes.push('On-page scraping is only available for the active tab. Add a Tomba key in Options to investigate other domains.');
    } else {
      notes.push('Could not read the current page. Investigate a normal website to use the on-page scraper.');
    }
  }

  const emails = [...merged.values()];
  if (!emails.length) {
    const onlyNotes = notes.length ? ` (${notes.join(' ')})` : '';
    return section('empty', settings.keys.tombaKey ? 'Tomba + on-page' : 'On-page scrape', null,
      'No public email addresses found.' + onlyNotes);
  }

  const source = settings.keys.tombaKey && !notes.some((n) => n.includes('Tomba'))
    ? 'Tomba + on-page scrape'
    : 'On-page scrape';
  const result = section('ok', source, {
    emails: emails.sort((a, b) => Number(b.onDomain) - Number(a.onDomain)),
    notes
  });
  await writeCache('emails', domain, result, 60 * 60 * 1000);
  return result;
}

// ── 3. Subdomains from Certificate Transparency logs ──────────────────
const CERTSPOTTER_HOST = 'api.certspotter.com';

function nextCertspotterPage(header) {
  if (!header) return null;
  const match = /(?:^|,)\s*<([^>]+)>\s*;\s*rel\s*=\s*"?next"?/i.exec(String(header));
  if (!match) return null;
  try {
    const url = new URL(match[1]);
    return url.protocol === 'https:' && url.hostname === CERTSPOTTER_HOST ? url.toString() : null;
  } catch {
    return null;
  }
}

export async function enumerateSubdomains(domain, { force = false } = {}) {
  if (!force) {
    const cached = await readCache('subdomains', domain);
    if (cached) return { ...cached, cached: true };
  }

  const subdomains = new Set();
  const wildcards = new Set();
  const contributors = new Set();
  let lastError;
  let truncated = false;
  let certificate = null;
  const issuers = new Set();
  let issuanceCount = 0;
  let earliestCert = null;
  let latestCert = null;
  let expiredCount = 0;

  function addName(raw) {
    if (subdomains.size >= MAX_SUBDOMAINS) {
      truncated = true;
      return;
    }
    let name = String(raw || '').trim().toLowerCase().replace(/\.$/, '');
    if (!name) return;
    if (name.startsWith('*.')) {
      wildcards.add(name.slice(2));
      name = name.slice(2);
    }
    if (!name.includes('.')) return;
    if (name === domain || name.endsWith('.' + domain)) subdomains.add(name);
  }

  function readCertificate(row) {
    issuanceCount += 1;
    const notBefore = parseDate(row.not_before || row.notBefore);
    const notAfter = parseDate(row.not_after || row.notAfter);
    if (row.issuer_name) issuers.add(String(row.issuer_name));
    if (notAfter && Date.parse(notAfter) < Date.now()) expiredCount += 1;
    if (!notBefore || !notAfter) return;
    if (!earliestCert || Date.parse(notBefore) < Date.parse(earliestCert)) earliestCert = notBefore;
    if (!latestCert || Date.parse(notAfter) > Date.parse(latestCert)) latestCert = notAfter;
    if (!certificate || Date.parse(notAfter) > Date.parse(certificate.notAfter)) {
      certificate = { notBefore, notAfter, issuer: row.issuer_name || null };
    }
  }

  // CertSpotter, following up to three pages via its Link header.
  let pageUrl = 'https://api.certspotter.com/v1/issuances'
    + `?domain=${encodeURIComponent(domain)}`
    + '&include_subdomains=true&expand=dns_names';
  let pagesRead = 0;
  while (pageUrl && pagesRead < 3) {
    try {
      const response = await fetchWithTimeout(pageUrl, { timeout: 11000 });
      const rows = await response.json();
      if (!Array.isArray(rows)) throw new Error('Unexpected response');
      contributors.add('CertSpotter');
      for (const row of rows) {
        for (const name of Array.isArray(row.dns_names) ? row.dns_names : []) addName(name);
        readCertificate(row);
      }
      pageUrl = nextCertspotterPage(response.headers && response.headers.get
        ? response.headers.get('link') : null);
      pagesRead += 1;
    } catch (error) {
      lastError = error;
      pageUrl = null;
    }
  }

  // crt.sh is a second CT source. It is intermittently unavailable, so a
  // failure here never discards results already gathered from CertSpotter.
  if (!subdomains.size) {
    const queries = [
      `%25.${domain}`,
      domain
    ];
    await Promise.allSettled(queries.map(async (encodedQuery) => {
      try {
        const response = await fetchWithTimeout(
          `https://crt.sh/?q=${encodedQuery}&output=json`,
          { timeout: 12000 }
        );
        const rows = await response.json();
        contributors.add('crt.sh');
        for (const row of Array.isArray(rows) ? rows : []) {
          String(row.name_value || '').split('\n').forEach(addName);
          readCertificate(row);
        }
      } catch (error) {
        lastError = error;
      }
    }));
  }

  if (!subdomains.size && lastError) {
    return section('error', 'Certificate Transparency', null,
      friendlyError(lastError, 'certificate transparency'));
  }

  if (!subdomains.size) {
    return section('empty', 'Certificate Transparency', null,
      'No subdomains found in public certificate transparency logs.');
  }

  const result = section('ok', [...contributors].join(' + ') || 'Certificate Transparency', {
    subdomains: [...subdomains].sort(),
    wildcards: [...wildcards].sort(),
    total: subdomains.size,
    truncated,
    certificate,
    certIntel: {
      issuers: [...issuers].sort(),
      issuanceCount,
      earliestNotBefore: earliestCert,
      latestNotAfter: latestCert,
      expiredCount
    }
  });
  await writeCache('subdomains', domain, result, 6 * 60 * 60 * 1000);
  return result;
}

// ── 4. DNS records via DNS-over-HTTPS (keyless) ───────────────────────
async function dohQuery(provider, domain, type) {
  const url = `${provider.url}?name=${encodeURIComponent(domain)}&type=${encodeURIComponent(type)}`;
  const response = await fetchWithTimeout(url, {
    headers: provider.headers,
    timeout: 7000,
    retries: 0
  });
  const json = await response.json();
  if (!json || !Array.isArray(json.Answer)) return [];
  return json.Answer.map((answer) => ({
    type: DNS_TYPE_CODES[answer.type]
      || (typeof answer.type === 'string' ? answer.type : type),
    name: String(answer.name || domain).replace(/\.$/, ''),
    value: String(answer.data || '').replace(/^"|"$/g, ''),
    ttl: Number(answer.TTL) || 0
  })).filter((record) => record.value);
}

async function withDnsSecurity(result, domain, force) {
  const security = await getDnsSecurity(domain, { force });
  result.data = {
    ...(result.data || { domain, notes: [] }),
    security: security.status === 'error'
      ? { error: security.message }
      : security.data
  };
  return result;
}

export async function lookupDns(domain, { force = false } = {}) {
  if (!force) {
    const cached = await readCache('dns', domain);
    if (cached) return withDnsSecurity({ ...cached, cached: true }, domain, false);
  }

  const providers = [
    { name: 'Google DoH', url: 'https://dns.google/resolve', headers: {} },
    {
      name: 'Cloudflare DoH',
      url: 'https://cloudflare-dns.com/dns-query',
      headers: { Accept: 'application/dns-json' }
    }
  ];
  const used = new Set();
  const notes = [];

  const results = await Promise.all(DNS_TYPES.map(async (type) => {
    for (const provider of providers) {
      try {
        const records = await dohQuery(provider, domain, type);
        used.add(provider.name);
        return records;
      } catch (error) {
        notes.push(`${provider.name}: ${friendlyError(error, type)}`);
      }
    }
    return [];
  }));

  const unique = new Map();
  for (const records of results) {
    for (const record of records) {
      unique.set(`${record.type}|${record.name}|${record.value}`, record);
    }
  }
  const records = [...unique.values()].sort((a, b) => {
    const byType = a.type.localeCompare(b.type);
    return byType || a.name.localeCompare(b.name) || a.value.localeCompare(b.value);
  });

  const source = [...used].join(' + ') || 'DNS-over-HTTPS';
  const result = records.length
    ? section('ok', source, { records, notes })
    : section('error', source, { records: [], notes },
      notes.length ? notes.join(' ') : 'No DNS records were returned.');

  if (records.length) await writeCache('dns', domain, result, 15 * 60 * 1000);
  return withDnsSecurity(result, domain, force);
}
