// Leak workflow: aggregates local evidence, authorized same-origin exposure
// checks and optional keyed providers. Raw secret values are never returned.

import { fetchWithTimeout, friendlyError } from './providers.js';
import { readCache, writeCache } from './store.js';

const TTL_CODE = 12 * 60 * 60 * 1000;
const TTL_BREACH = 24 * 60 * 60 * 1000;

function section(status, source, data, message = '') {
  return { status, source, data, message, fetchedAt: Date.now() };
}

function text(value) {
  if (value == null) return '';
  const out = typeof value === 'string' ? value : JSON.stringify(value);
  return out.length > 400 ? `${out.slice(0, 397)}...` : out;
}

function maskEmail(email, domain) {
  const value = String(email || '').toLowerCase();
  const at = value.indexOf('@');
  if (at > 0) return `${value[0]}••••${value.slice(at)}`;
  return `${String(value || 'alias').slice(0, 1)}••••@${domain}`;
}

function placeholder(value) {
  const out = String(value || '').toLowerCase();
  return /^(?:your[_-]?[a-z_]+|example|sample|dummy|changeme|test|todo|none|null)$/.test(out)
    || /x{4,}|\*{4,}/.test(out);
}

function dedupe(items) {
  const seen = new Set();
  return items.filter((item) => {
    const key = `${item.type}|${item.evidence}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

async function cachedProvider(key, identity, ttl, force, run) {
  if (!force) {
    const cached = await readCache(key, identity);
    if (cached) return { ...cached, cached: true };
  }
  const result = await run();
  if (result.status === 'ok') await writeCache(key, identity, result, ttl);
  return result;
}

// ── Local evidence ─────────────────────────────────────────────────────
function localLeaks(domain, state) {
  const sections = (state && state.sections) || {};
  const secrets = [];
  const exposedFiles = [];
  const archivePaths = [];
  const breachedEmails = [];
  const publicCodeHits = [];
  const storageHits = [];
  const notes = [];

  const recon = sections.recon && sections.recon.data;
  if (recon && Array.isArray(recon.secrets && recon.secrets.matches)) {
    recon.secrets.matches.forEach((match, index) => {
      secrets.push({
        type: 'secret',
        title: match.kind || 'Secret pattern',
        severity: match.confidence === 'high' ? 'critical'
          : match.confidence === 'medium' ? 'high' : 'medium',
        confidence: match.confidence || 'medium',
        evidence: match.redacted || 'Redacted secret pattern',
        source: 'Authorized page source',
        queryUrl: recon.url || null,
        recommendation: 'Verify the value in a private console, then rotate it if it is live.',
        fetchedAt: (sections.recon && sections.recon.fetchedAt) || Date.now(),
        secretIndex: index
      });
    });
  }
  if (recon && Array.isArray(recon.exposedFiles)) {
    for (const file of recon.exposedFiles) {
      exposedFiles.push({
        type: 'exposed-file',
        title: `Exposed ${file.kind || file.path}`,
        severity: file.confidence === 'high' ? 'high' : 'medium',
        confidence: file.confidence || 'medium',
        evidence: `${file.path} — HTTP ${file.status || '?'}${file.contentType ? ` · ${file.contentType}` : ''}`,
        source: 'Authorized same-origin check',
        queryUrl: file.url || recon.url || null,
        recommendation: 'Remove the file or restrict access at the web server.',
        fetchedAt: (sections.recon && sections.recon.fetchedAt) || Date.now()
      });
    }
  }

  const timeline = sections.timeline && sections.timeline.data;
  const endpoints = (timeline && timeline.history && timeline.history.endpoints) || [];
  for (const entry of endpoints) {
    const url = String(entry.url || '');
    const sensitive = /\.(?:env|bak|old|sql|zip|tar|gz|config|json|xml)(?:[?#]|$)/i.test(url)
      || /(?:admin|config|backup|upload|\.git)/i.test(url)
      || url.includes('?');
    if (!sensitive) continue;
    archivePaths.push({
      type: 'archive-path',
      title: 'Sensitive archived URL observed',
      severity: /\.(?:env|bak|sql|zip|config)(?:[?#]|$)/i.test(url) ? 'medium' : 'low',
      confidence: 'medium',
      evidence: url,
      source: 'Wayback Machine',
      queryUrl: `https://web.archive.org/web/2020/${url}`,
      recommendation: 'Verify whether the path still resolves and whether it ever exposed data.',
      fetchedAt: (sections.timeline && sections.timeline.fetchedAt) || Date.now()
    });
  }

  const subs = sections.subdomains && sections.subdomains.data;
  const suspiciousPattern = /^(?:dev|staging|stage|internal|admin|backup|test|old|legacy|tmp|qa|uat|jenkins|git|secret|api)[-.]/i;
  for (const host of (subs && subs.subdomains) || []) {
    if (!suspiciousPattern.test(String(host))) continue;
    storageHits.push({
      type: 'host-hint',
      title: `Suspicious hostname: ${host}`,
      severity: 'low',
      confidence: 'low',
      evidence: host,
      source: 'Certificate transparency',
      queryUrl: `https://crt.sh/?q=${encodeURIComponent(host)}`,
      recommendation: 'Confirm this host is intentional and does not expose non-production data.',
      fetchedAt: (sections.subdomains && sections.subdomains.fetchedAt) || Date.now()
    });
  }

  const dns = sections.dns && sections.dns.data;
  for (const record of (dns && dns.records) || []) {
    if (record.type !== 'TXT') continue;
    const value = String(record.value || '');
    if (!/(?:password|passwd|secret|api[_-]?key|token|credential)/i.test(value)) continue;
    if (placeholder(value) || /^v=spf1|^v=dmarc1/i.test(value)) continue;
    storageHits.push({
      type: 'dns-hint',
      title: 'Sensitive-looking DNS TXT record',
      severity: 'medium',
      confidence: 'low',
      evidence: text(value),
      source: 'DNS-over-HTTPS',
      queryUrl: `https://dns.google/resolve?name=${encodeURIComponent(domain)}&type=TXT`,
      recommendation: 'Confirm the TXT record does not publish a live credential.',
      fetchedAt: (sections.dns && sections.dns.fetchedAt) || Date.now()
    });
  }
  const cnames = (dns && dns.security && dns.security.dnsHardening
    && dns.security.dnsHardening.cnameChains) || [];
  const thirdParty = /herokuapp|github\.io|gitlab\.io|s3\.|amazonaws|azurewebsites|netlify|vercel|cloudfront|pages\.dev|firebaseapp/i;
  for (const chain of cnames) {
    if (!thirdParty.test(String(chain.to || ''))) continue;
    storageHits.push({
      type: 'third-party',
      title: 'Third-party hosting dependency',
      severity: 'low',
      confidence: 'medium',
      evidence: `${chain.from} → ${chain.to}`,
      source: 'DNS CNAME',
      queryUrl: null,
      recommendation: 'Confirm the external service is owned by the target and has no stale binding.',
      fetchedAt: (sections.dns && sections.dns.fetchedAt) || Date.now()
    });
  }

  const intel = sections.intel && sections.intel.data;
  for (const provider of (intel && intel.providers) || []) {
    if (provider.name !== 'HIBP' || provider.status !== 'ok') continue;
    for (const result of provider.emailResults || []) {
      const breaches = Array.isArray(result.breaches) ? result.breaches : [];
      if (!breaches.length) continue;
      breachedEmails.push({
        type: 'breached-email',
        title: 'Harvested email appears in a breach',
        severity: 'high',
        confidence: 'high',
        evidence: `${result.email || 'unknown'} — ${breaches.length} breach(es)`,
        source: 'HIBP email search',
        queryUrl: 'https://haveibeenpwned.com/api/v3/breachedaccount/',
        recommendation: 'Check password reuse and enforce MFA on affected accounts.',
        fetchedAt: provider.fetchedAt || Date.now()
      });
    }
  }

  if (!recon) notes.push('Page-source and exposed-file checks need an authorized active tab.');
  if (!timeline || !timeline.history || !timeline.history.endpoints || !timeline.history.endpoints.length) {
    notes.push('No archived leak paths were available from the Wayback sample.');
  }
  return {
    secrets, exposedFiles, archivePaths, breachedEmails, publicCodeHits, storageHits, notes
  };
}

// ── Optional keyed providers ───────────────────────────────────────────
async function githubCode(domain, token, force) {
  const query = `"${domain}" in:file`;
  const queryUrl = `https://api.github.com/search/code?q=${encodeURIComponent(query)}&per_page=20`;
  return cachedProvider('leaks:github', domain, TTL_CODE, force, async () => {
    try {
      const response = await fetchWithTimeout(queryUrl, {
        headers: {
          Accept: 'application/vnd.github+json',
          Authorization: `Bearer ${token}`,
          'X-GitHub-Api-Version': '2026-03-10',
          'User-Agent': 'ChuckCrombo-OSINT-Extension'
        },
        timeout: 10000,
        retries: 0
      });
      const json = await response.json();
      const items = Array.isArray(json.items) ? json.items.slice(0, 20) : [];
      return {
        status: 'ok',
        fetchedAt: Date.now(),
        queryUrl: `https://github.com/search?q=${encodeURIComponent(domain)}&type=code`,
        total: Number(json.total_count) || items.length,
        hits: items.map((item) => ({
          path: item.path || null,
          repository: item.repository && item.repository.full_name ? item.repository.full_name : null,
          url: item.html_url || null
        }))
      };
    } catch (error) {
      return {
        status: 'error',
        fetchedAt: Date.now(),
        queryUrl,
        message: friendlyError(error, 'GitHub code search')
      };
    }
  });
}

async function hibpDomain(domain, key, force) {
  const queryUrl = `https://haveibeenpwned.com/api/v3/breachedDomain/${encodeURIComponent(domain)}`;
  return cachedProvider('leaks:hibp-domain', domain, TTL_BREACH, force, async () => {
    try {
      const response = await fetchWithTimeout(queryUrl, {
        headers: {
          'hibp-api-key': key,
          'User-Agent': 'ChuckCrombo-OSINT-Extension'
        },
        timeout: 10000,
        retries: 0
      });
      if (response.status === 404) {
        return { status: 'ok', fetchedAt: Date.now(), queryUrl, aliases: {} };
      }
      const json = await response.json();
      const aliases = {};
      if (json && typeof json === 'object') {
        // Cache masked aliases only; raw breach identifiers stay out of storage.
        for (const [alias, breaches] of Object.entries(json)) {
          aliases[maskEmail(alias, domain)] = breaches;
        }
      }
      return {
        status: 'ok',
        fetchedAt: Date.now(),
        queryUrl,
        aliases
      };
    } catch (error) {
      return {
        status: 'error',
        fetchedAt: Date.now(),
        queryUrl,
        message: friendlyError(error, 'HIBP domain search')
      };
    }
  });
}

// ── Section builder ────────────────────────────────────────────────────
export async function getLeaks(domain, settings, { state = null, force = false } = {}) {
  const local = localLeaks(domain, state);
  const notes = [...local.notes];
  const keys = (settings && settings.keys) || {};
  const enabled = (settings && settings.intel) || {};
  const jobs = [];

  if (enabled.enableGithubCode && keys.githubToken) {
    jobs.push(githubCode(domain, keys.githubToken, force)
      .then((result) => ({ provider: 'GitHub code search', result })));
  }
  if (enabled.enableHibpDomain && keys.hibpKey && enabled.consentHibp) {
    jobs.push(hibpDomain(domain, keys.hibpKey, force)
      .then((result) => ({ provider: 'HIBP domain search', result })));
  }
  if (enabled.enableGithubCode && !keys.githubToken) {
    notes.push('GitHub code search was skipped because no token is saved in Options.');
  }
  if (enabled.enableHibpDomain && keys.hibpKey && !enabled.consentHibp) {
    notes.push('HIBP domain search was skipped because breach-data consent is not enabled.');
  }

  const results = await Promise.allSettled(jobs);
  for (const entry of results) {
    if (entry.status !== 'fulfilled') {
      notes.push('An optional leak provider failed unexpectedly.');
      continue;
    }
    const { provider, result } = entry.value;
    if (result.status === 'error') {
      notes.push(`${provider}: ${result.message || 'lookup failed'}`);
      continue;
    }
    if (provider === 'GitHub code search') {
      for (const hit of result.hits || []) {
        local.publicCodeHits.push({
          type: 'public-code',
          title: `Domain referenced in public code: ${hit.path || 'file'}`,
          severity: 'medium',
          confidence: 'low',
          evidence: `${hit.repository || 'unknown repository'}${hit.path ? ` · ${hit.path}` : ''}`,
          source: 'GitHub code search',
          queryUrl: hit.url || result.queryUrl,
          recommendation: 'Review the file manually; a reference alone does not prove a leak.',
          fetchedAt: result.fetchedAt
        });
      }
      if (!(result.hits || []).length) notes.push('GitHub code search returned no public code hits.');
    }
    if (provider === 'HIBP domain search') {
      for (const [alias, breaches] of Object.entries(result.aliases || {})) {
        const names = Array.isArray(breaches) ? breaches : [];
        local.breachedEmails.push({
          type: 'breached-email',
          title: 'Domain email appears in a breach',
          severity: 'high',
          confidence: 'high',
          evidence: `${maskEmail(alias, domain)} — ${names.length} breach(es)`,
          source: 'HIBP domain search',
          queryUrl: result.queryUrl,
          recommendation: 'Confirm ownership, rotate credentials and enforce MFA.',
          fetchedAt: result.fetchedAt
        });
      }
      if (!Object.keys(result.aliases || {}).length) notes.push('HIBP domain search returned no breached aliases.');
    }
  }

  local.notes = notes;
  for (const key of Object.keys(local)) {
    if (key === 'notes') continue;
    if (Array.isArray(local[key])) local[key] = dedupe(local[key]);
  }
  const items = dedupe([
    ...local.secrets,
    ...local.exposedFiles,
    ...local.archivePaths,
    ...local.breachedEmails,
    ...local.publicCodeHits,
    ...local.storageHits
  ]);
  const summary = { total: items.length, critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const item of items) {
    if (summary[item.severity] != null) summary[item.severity] += 1;
  }

  const sources = [];
  if (local.secrets.length || local.exposedFiles.length) sources.push('Authorized tab');
  if (local.archivePaths.length) sources.push('Wayback');
  if (local.storageHits.length) sources.push('CT / DNS');
  if (local.breachedEmails.length) sources.push('HIBP');
  if (local.publicCodeHits.length) sources.push('GitHub');
  const status = items.length ? 'ok' : 'empty';
  return section(
    status,
    sources.length ? sources.join(' + ') : 'LOCAL LEAK CHECK',
    { ...local, items, summary },
    items.length ? '' : 'No leak indicators found. Local checks and optional providers are summarized above.'
  );
}
