// Storage helpers.
// - chrome.storage.local: user settings only (plus legacy cache fallback).
// - IndexedDB: provider response cache, so large CT/TXT payloads stay small.
// - chrome.storage.session: live investigation state + context-menu handoff.

import { cacheDelete, cacheGet, cacheKeys, cacheSet } from './cache.js';

const SETTINGS_KEY = 'settings';
const STATE_KEY = 'investigation';
const PENDING_KEY = 'pendingDomain';
const CACHE_PREFIX = 'cache:v1:';

const DEFAULT_SETTINGS = {
  theme: 'light',
  zoom: 1,
  updateCheck: true,
  keys: {
    // ── INSERT YOUR OWN API KEYS HERE (see options.html) ──────────────
    // Tomba.io needs BOTH the key and the secret.
    tombaKey: '',
    tombaSecret: '',
    // Optional fallback when an RDAP server is unreachable.
    whoisfreaksKey: '',
    // Optional threat-intel providers. Keys are never hardcoded.
    virusTotalKey: '',
    urlscanKey: '',
    otxKey: '',
    hibpKey: '',
    securityTrailsKey: '',
    greyNoiseKey: '',
    githubToken: ''
    // ─────────────────────────────────────────────────────────────────
  },
  // Keyed providers require explicit opt-in even when a key is present.
  intel: {
    enableVirusTotal: false,
    enableUrlscan: false,
    enableOtx: false,
    enableHibp: false,
    enableHibpDomain: false,
    enableSecurityTrails: false,
    enableGreynoise: false,
    enableGithubCode: false,
    consentHibp: false
  },
  recon: {
    includeSecrets: false,
    exposureChecks: true
  }
};

export function blankSection() {
  return {
    status: 'loading',
    source: '',
    data: null,
    message: '',
    fetchedAt: null
  };
}

export function newState(domain) {
  return {
    domain,
    startedAt: Date.now(),
    sections: {
      timeline: blankSection(),
      emails: blankSection(),
      subdomains: blankSection(),
      dns: blankSection(),
      recon: blankSection(),
      tech: blankSection(),
      intel: blankSection(),
      leaks: blankSection(),
      findings: blankSection()
    }
  };
}

export async function getSettings() {
  const stored = (await chrome.storage.local.get(SETTINGS_KEY))[SETTINGS_KEY] || {};
  return {
    ...DEFAULT_SETTINGS,
    ...stored,
    keys: { ...DEFAULT_SETTINGS.keys, ...(stored.keys || {}) },
    intel: { ...DEFAULT_SETTINGS.intel, ...(stored.intel || {}) },
    recon: { ...DEFAULT_SETTINGS.recon, ...(stored.recon || {}) }
  };
}

export async function setSettings(settings) {
  await chrome.storage.local.set({ [SETTINGS_KEY]: settings });
}

export async function ensureSettings() {
  const stored = (await chrome.storage.local.get(SETTINGS_KEY))[SETTINGS_KEY];
  if (!stored) await setSettings(DEFAULT_SETTINGS);
}

export async function getState() {
  const stored = (await chrome.storage.session.get(STATE_KEY))[STATE_KEY];
  if (!stored) return null;
  const fresh = newState(stored.domain);
  return {
    ...fresh,
    ...stored,
    sections: {
      ...fresh.sections,
      ...(stored.sections || {})
    }
  };
}

export async function persistState(state) {
  await chrome.storage.session.set({ [STATE_KEY]: state });
}

export async function setPendingDomain(domain) {
  await chrome.storage.session.set({ [PENDING_KEY]: domain });
}

export async function takePendingDomain() {
  const stored = (await chrome.storage.session.get(PENDING_KEY))[PENDING_KEY];
  if (stored) await chrome.storage.session.remove(PENDING_KEY);
  return stored || null;
}

// ── Provider cache (IndexedDB, with storage.local fallback) ───────────
const legacyKey = (key) => key;
const legacyGet = async (key) => (await chrome.storage.local.get(legacyKey(key)))[legacyKey(key)];
const legacySet = async (key, value) => chrome.storage.local.set({ [legacyKey(key)]: value });
const legacyDelete = async (key) => chrome.storage.local.remove(legacyKey(key));

function valid(entry) {
  return entry && typeof entry.ts === 'number' && typeof entry.ttl === 'number';
}

export async function readCache(provider, domain) {
  const key = `${CACHE_PREFIX}${provider}:${domain}`;
  let entry = null;
  try {
    entry = await cacheGet(key);
  } catch {
    try { entry = await legacyGet(key); } catch { entry = null; }
  }
  if (!valid(entry)) return null;
  if (Date.now() - entry.ts > entry.ttl) {
    await removeCacheEntry(key);
    return null;
  }
  return entry.value || null;
}

export async function writeCache(provider, domain, value, ttlMs) {
  const key = `${CACHE_PREFIX}${provider}:${domain}`;
  const entry = { ts: Date.now(), ttl: ttlMs, value };
  try {
    await cacheSet(key, entry);
  } catch {
    try { await legacySet(key, entry); } catch { /* caching is best-effort */ }
  }
}

async function removeCacheEntry(key) {
  try { await cacheDelete(key); } catch { /* ignore */ }
  try { await legacyDelete(key); } catch { /* ignore */ }
}

export async function clearCacheForDomain(domain) {
  const suffix = `:${domain}`;
  const matches = (key) => String(key).startsWith(CACHE_PREFIX) && String(key).endsWith(suffix);
  try {
    const keys = await cacheKeys();
    for (const key of keys) if (matches(key)) await cacheDelete(key);
  } catch { /* IndexedDB unavailable; legacy keys handled below */ }
  try {
    const all = await chrome.storage.local.get(null);
    const legacy = Object.keys(all).filter(matches);
    if (legacy.length) await chrome.storage.local.remove(legacy);
  } catch { /* ignore */ }
}
