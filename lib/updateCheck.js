// GitHub version check.
// - Release first, manifest.json on main as a fallback.
// - Sends only the fixed repository name: no domain, page or user data.
// - Cache is best-effort; failures never interrupt an investigation.

import { readCache, writeCache } from './store.js';

const REPO = 'MicroEG/ChuckCrombo';
const API_ROOT = `https://api.github.com/repos/${REPO}`;
const RELEASES_URL = `https://github.com/${REPO}/releases`;
const MANIFEST_URL = `https://github.com/${REPO}/blob/main/manifest.json`;
const CACHE_PROVIDER = 'update-check';
const CACHE_KEY = 'github';
const SUCCESS_TTL = 24 * 60 * 60 * 1000;
const FAILURE_TTL = 15 * 60 * 1000;
const TIMEOUT = 7000;

function parseVersion(value) {
  const match = /^v?(\d+)\.(\d+)\.(\d+)/i.exec(String(value || '').trim());
  if (!match) return null;
  return match.slice(1).map(Number);
}

export function compareVersions(left, right) {
  const a = parseVersion(left);
  const b = parseVersion(right);
  if (!a || !b) return null;
  for (let index = 0; index < 3; index += 1) {
    if (a[index] === b[index]) continue;
    return a[index] > b[index] ? 1 : -1;
  }
  return 0;
}

function decodeBase64(content) {
  const compact = String(content || '').replace(/\s/g, '');
  let binary;
  if (typeof atob === 'function') {
    binary = atob(compact);
  } else {
    binary = Buffer.from(compact, 'base64').toString('binary');
  }
  const bytes = Uint8Array.from(binary, (char) => char.charCodeAt(0));
  return new TextDecoder().decode(bytes);
}

async function fetchJson(url, fetchImpl) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), TIMEOUT);
  try {
    const response = await fetchImpl(url, {
      headers: {
        'Accept': 'application/vnd.github+json',
        'X-GitHub-Api-Version': '2022-11-28'
      },
      signal: controller.signal,
      cache: 'no-store',
      credentials: 'omit'
    });
    if (!response.ok) {
      const error = new Error(`HTTP ${response.status}`);
      error.status = response.status;
      throw error;
    }
    return await response.json();
  } finally {
    clearTimeout(timer);
  }
}

async function readRelease(fetchImpl) {
  const release = await fetchJson(`${API_ROOT}/releases/latest`, fetchImpl);
  const rawVersion = release && (release.tag_name || release.name);
  if (!parseVersion(rawVersion)) return null;
  return {
    remoteVersion: String(rawVersion).trim(),
    source: 'release',
    url: (release && release.html_url) || `${RELEASES_URL}/tag/${rawVersion}`,
    publishedAt: (release && release.published_at) || null
  };
}

async function readManifest(fetchImpl) {
  const payload = await fetchJson(`${API_ROOT}/contents/manifest.json?ref=main`, fetchImpl);
  if (!payload || typeof payload.content !== 'string') throw new Error('Invalid manifest response');
  const manifest = JSON.parse(decodeBase64(payload.content));
  if (!parseVersion(manifest && manifest.version)) throw new Error('Invalid manifest version');
  return {
    remoteVersion: String(manifest.version).trim(),
    source: 'manifest',
    url: (payload && payload.html_url) || MANIFEST_URL,
    publishedAt: null
  };
}

function unavailable(localVersion, detail) {
  return {
    status: 'unavailable',
    localVersion,
    remoteVersion: null,
    source: null,
    url: null,
    publishedAt: null,
    checkedAt: new Date().toISOString(),
    cached: false,
    message: detail || 'Update check unavailable.'
  };
}

async function cacheResult(result, ttl) {
  try {
    await writeCache(CACHE_PROVIDER, CACHE_KEY, { result }, ttl);
  } catch {
    // Caching is best-effort.
  }
}

export async function checkForUpdate({
  force = false,
  localVersion = null,
  fetchImpl = null
} = {}) {
  const request = fetchImpl || fetch;
  const installed = localVersion || (
    typeof chrome !== 'undefined' && chrome.runtime && chrome.runtime.getManifest
      ? chrome.runtime.getManifest().version
      : ''
  );

  if (!parseVersion(installed)) return unavailable(installed, 'Local version unavailable.');

  if (!force) {
    try {
      const cached = await readCache(CACHE_PROVIDER, CACHE_KEY);
      if (cached && cached.result) return { ...cached.result, cached: true };
    } catch {
      // Ignore cache failures and perform a live check.
    }
  }

  let remote = null;
  try {
    remote = await readRelease(request);
  } catch {
    // A missing release is expected; network errors fall through to manifest.
  }
  if (!remote) {
    try {
      remote = await readManifest(request);
    } catch {
      // Reported below as unavailable.
    }
  }
  if (!remote) {
    const result = unavailable(installed, 'GitHub could not be reached.');
    await cacheResult(result, FAILURE_TTL);
    return result;
  }

  const comparison = compareVersions(installed, remote.remoteVersion);
  const result = {
    status: comparison < 0 ? 'update-available' : comparison > 0 ? 'local-ahead' : 'up-to-date',
    localVersion: installed,
    remoteVersion: remote.remoteVersion,
    source: remote.source,
    url: remote.url,
    publishedAt: remote.publishedAt,
    checkedAt: new Date().toISOString(),
    cached: false,
    message: ''
  };
  await cacheResult(result, SUCCESS_TTL);
  return result;
}
