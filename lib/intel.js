// Optional keyed threat-intel providers. Every provider is opt-in even when a
// key is stored, and failures never block other sections.

import { fetchWithTimeout, friendlyError } from './providers.js';
import { readCache, writeCache } from './store.js';

const TTL = 12 * 60 * 60 * 1000;

function section(status, source, data, message = '') {
  return { status, source, data, message, fetchedAt: Date.now() };
}

function providerResult(name, queryUrl, payload, extra = {}) {
  return {
    name,
    enabled: true,
    status: 'ok',
    fetchedAt: Date.now(),
    queryUrl,
    ...extra,
    ...payload
  };
}

function providerError(name, queryUrl, error) {
  return {
    name,
    enabled: true,
    status: 'error',
    fetchedAt: Date.now(),
    queryUrl,
    message: friendlyError(error, name)
  };
}

async function getJson(url, headers, label) {
  const response = await fetchWithTimeout(url, {
    headers: { Accept: 'application/json', ...headers },
    timeout: 10000,
    retries: 0
  });
  const json = await response.json();
  if (!json || typeof json !== 'object') throw new Error(`Unexpected ${label} response`);
  return json;
}

function maskEmail(email) {
  const value = String(email || '');
  const at = value.indexOf('@');
  if (at < 1) return '••••••••';
  return `${value[0]}••••${value.slice(at)}`;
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

async function virusTotal(domain, key, force) {
  const queryUrl = `https://www.virustotal.com/api/v3/domains/${encodeURIComponent(domain)}`;
  return cachedProvider('intel:virustotal', domain, TTL, force, async () => {
    try {
      const json = await getJson(queryUrl, { 'x-apikey': key }, 'VirusTotal');
      const attributes = json.data && json.data.attributes ? json.data.attributes : {};
      const stats = attributes.last_analysis_stats || {};
      return providerResult('VirusTotal', queryUrl, {
        reputation: attributes.reputation ?? null,
        categories: attributes.categories || {},
        stats: {
          malicious: Number(stats.malicious) || 0,
          suspicious: Number(stats.suspicious) || 0,
          harmless: Number(stats.harmless) || 0,
          undetected: Number(stats.undetected) || 0
        },
        lastAnalysis: attributes.last_analysis_date
          ? new Date(Number(attributes.last_analysis_date) * 1000).toISOString()
          : null
      });
    } catch (error) {
      return providerError('VirusTotal', queryUrl, error);
    }
  });
}

async function urlscan(domain, key, force) {
  const queryUrl = `https://urlscan.io/api/v1/search/?q=${encodeURIComponent(`domain:${domain}`)}`;
  return cachedProvider('intel:urlscan', domain, TTL, force, async () => {
    try {
      const json = await getJson(queryUrl, { 'API-Key': key }, 'urlscan.io');
      const results = Array.isArray(json.results) ? json.results.slice(0, 10) : [];
      return providerResult('urlscan.io', queryUrl, {
        total: Number(json.total) || results.length,
        scans: results.map((item) => ({
          url: item.page && item.page.url ? item.page.url : null,
          uuid: item.task && item.task.uuid ? item.task.uuid : null,
          time: item.task && item.task.time ? item.task.time : null,
          verdicts: item.verdicts || null
        }))
      });
    } catch (error) {
      return providerError('urlscan.io', queryUrl, error);
    }
  });
}

async function otx(domain, key, force) {
  const queryUrl = `https://otx.alienvault.com/api/v1/hosts/${encodeURIComponent(domain)}/general`;
  return cachedProvider('intel:otx', domain, TTL, force, async () => {
    try {
      const json = await getJson(queryUrl, { 'X-OTX-API-KEY': key }, 'AlienVault OTX');
      return providerResult('AlienVault OTX', queryUrl, {
        reputation: Number(json.reputation) || 0,
        pulseCount: Array.isArray(json.pulses) ? json.pulses.length : 0,
        pulses: (Array.isArray(json.pulses) ? json.pulses : []).slice(0, 10).map((pulse) => ({
          name: pulse.name || null,
          id: pulse.id || null,
          modified: pulse.modified || null
        }))
      });
    } catch (error) {
      return providerError('AlienVault OTX', queryUrl, error);
    }
  });
}

async function securityTrails(domain, key, force) {
  const queryUrl = `https://api.securitytrails.com/v1/domain/${encodeURIComponent(domain)}`;
  return cachedProvider('intel:securitytrails', domain, TTL, force, async () => {
    try {
      const json = await getJson(queryUrl, { APIKEY: key }, 'SecurityTrails');
      return providerResult('SecurityTrails', queryUrl, {
        alexaRank: json.alexa_rank ?? null,
        createdAt: json.created_date || null,
        updatedAt: json.updated_date || null,
        nameServers: Array.isArray(json.nameservers) ? json.nameservers : []
      });
    } catch (error) {
      return providerError('SecurityTrails', queryUrl, error);
    }
  });
}

async function hibp(emails, key, force) {
  const results = [];
  const targets = emails.slice(0, 10);
  for (const email of targets) {
    const identity = String(email).toLowerCase();
    const queryUrl = `https://haveibeenpwned.com/api/v3/breachedAccount/${encodeURIComponent(identity)}`
      + '?truncateResponse=true&includeUnverified=false';
    // eslint-disable-next-line no-await-in-loop
    const result = await cachedProvider('intel:hibp', identity, 24 * 60 * 60 * 1000, force, async () => {
      try {
        const response = await fetchWithTimeout(queryUrl, {
          headers: { 'hibp-api-key': key, 'User-Agent': 'ChuckCrombo-OSINT-Extension' },
          timeout: 10000,
          retries: 0
        });
        if (response.status === 404) {
          return providerResult('HIBP', queryUrl, { email: maskEmail(identity), breaches: [] });
        }
        const breaches = await response.json();
        return providerResult('HIBP', queryUrl, {
          email: maskEmail(identity),
          breaches: Array.isArray(breaches) ? breaches.map((item) => ({
            name: item.Name || null,
            date: item.BreachDate || null
          })) : []
        });
      } catch (error) {
        return providerError('HIBP', queryUrl, error);
      }
    });
    results.push(result);
  }
  return {
    name: 'HIBP',
    enabled: true,
    status: results.some((item) => item.status === 'ok') ? 'ok' : 'error',
    fetchedAt: Date.now(),
    queryUrl: 'https://haveibeenpwned.com/api/v3/breachedAccount/',
    emailResults: results,
    emailCount: results.length
  };
}

async function greyNoise(records, key, force) {
  const ips = [...new Set(records
    .filter((record) => record.type === 'A' && /^\d+\.\d+\.\d+\.\d+$/.test(record.value))
    .map((record) => record.value))].slice(0, 5);
  const results = [];
  for (const ip of ips) {
    const queryUrl = `https://api.greynoise.io/v3/community/${encodeURIComponent(ip)}`;
    // eslint-disable-next-line no-await-in-loop
    const result = await cachedProvider('intel:greynoise', ip, TTL, force, async () => {
      try {
        const json = await getJson(queryUrl, { key }, 'GreyNoise');
        return providerResult('GreyNoise', queryUrl, {
          ip,
          classification: json.classification || null,
          name: json.name || null,
          message: json.message || null,
          lastSeen: json.last_seen || null
        }, { status: json.noise === false ? 'ok' : 'ok' });
      } catch (error) {
        return providerError('GreyNoise', queryUrl, error);
      }
    });
    results.push(result);
  }
  return {
    name: 'GreyNoise',
    enabled: true,
    status: results.some((item) => item.status === 'ok') ? 'ok' : 'error',
    fetchedAt: Date.now(),
    queryUrl: 'https://api.greynoise.io/v3/community/',
    ipResults: results,
    ipCount: results.length
  };
}

export async function getIntel(domain, settings, { emails = [], dnsRecords = [], force = false } = {}) {
  const keys = settings.keys || {};
  const enabled = settings.intel || {};
  const jobs = [];

  if (enabled.enableVirusTotal && keys.virusTotalKey) {
    jobs.push(virusTotal(domain, keys.virusTotalKey, force));
  }
  if (enabled.enableUrlscan && keys.urlscanKey) {
    jobs.push(urlscan(domain, keys.urlscanKey, force));
  }
  if (enabled.enableOtx && keys.otxKey) {
    jobs.push(otx(domain, keys.otxKey, force));
  }
  if (enabled.enableSecurityTrails && keys.securityTrailsKey) {
    jobs.push(securityTrails(domain, keys.securityTrailsKey, force));
  }
  if (enabled.enableHibp && keys.hibpKey && enabled.consentHibp) {
    jobs.push(hibp(emails, keys.hibpKey, force));
  }
  if (enabled.enableGreynoise && keys.greyNoiseKey) {
    jobs.push(greyNoise(dnsRecords, keys.greyNoiseKey, force));
  }

  if (!jobs.length) {
    return section('empty', 'OPTIONAL PROVIDERS', null,
      'No threat-intel providers are enabled. Add keys and opt in on the Options page.');
  }

  const results = await Promise.allSettled(jobs);
  const providers = results.map((item, index) => (item.status === 'fulfilled'
    ? item.value
    : {
      name: `Provider ${index + 1}`,
      enabled: true,
      status: 'error',
      message: 'This provider failed unexpectedly.',
      fetchedAt: Date.now()
    }));
  const notes = [];
  if (enabled.enableHibp && keys.hibpKey && !enabled.consentHibp) {
    notes.push('HIBP was skipped because email consent is not enabled in Options.');
  }
  if (enabled.enableGreynoise && keys.greyNoiseKey && !dnsRecords.length) {
    notes.push('GreyNoise needs DNS A records, which were not available.');
  }

  const ok = providers.filter((item) => item.status === 'ok');
  const status = ok.length ? 'ok' : 'error';
  const source = ok.length
    ? ok.map((item) => item.name).join(' + ')
    : providers.map((item) => item.name).join(' + ');
  return section(status, source, { providers, notes });
}
