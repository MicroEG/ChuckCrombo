// Authorized active-tab technology detection. All page inspection happens in
// the tab; only normalized names, versions, confidence and short clues are
// cached. No API key, external request or page-content upload is involved.

import { readCache, writeCache } from './store.js';
import { techAudit } from './techDetector.js';

const TTL = 15 * 60 * 1000;

function section(status, source, data, message = '') {
  return { status, source, data, message, fetchedAt: Date.now() };
}

async function cookieNamesFor(domain) {
  if (!chrome.cookies || !chrome.cookies.getAll) return [];
  try {
    const found = await chrome.cookies.getAll({ domain });
    return found
      .filter((cookie) => cookie.domain === domain || cookie.domain.endsWith(`.${domain}`))
      .map((cookie) => cookie.name);
  } catch {
    return [];
  }
}

async function injectTechAudit(tabId, fingerprints, cookieNames) {
  const args = [{ fingerprints, cookieNames }];

  // MAIN world exposes page globals such as window.jQuery. Extension-injected
  // code is not blocked by page CSP. Fall back to the isolated world where
  // Firefox or an older build does not support world: 'MAIN'.
  try {
    const result = await chrome.scripting.executeScript({
      target: { tabId },
      func: techAudit,
      args,
      world: 'MAIN'
    });
    const value = result && result[0] && result[0].result ? result[0].result : null;
    if (value) return value;
  } catch { /* fall through to isolated world */ }

  try {
    const result = await chrome.scripting.executeScript({
      target: { tabId },
      func: techAudit,
      args
    });
    return result && result[0] && result[0].result ? result[0].result : null;
  } catch {
    return null;
  }
}

export async function getTechStack(domain, settings, tabId, {
  force = false,
  authorized = false,
  tabUrl = null
} = {}) {
  if (!force) {
    const cached = await readCache('tech', domain);
    if (cached) return { ...cached, cached: true };
  }

  if (!tabId || !authorized) {
    return section('empty', 'ACTIVE-TAB TECH', null,
      tabId
        ? 'Authorize this domain to detect technologies from the active tab.'
        : 'Open this domain as the active tab and authorize it to detect technologies.');
  }

  const [fingerprintsModule, cookieNames] = await Promise.all([
    import('./techFingerprints.js'),
    cookieNamesFor(domain)
  ]);

  const categories = fingerprintsModule.TECH_CATEGORIES || [];
  const fingerprints = fingerprintsModule.TECH_FINGERPRINTS || [];
  const page = await injectTechAudit(tabId, fingerprints, cookieNames);

  if (!page) {
    return section('error', 'Active tab', null,
      'Could not read this page. Try a normal http(s) site and ensure site access is allowed.');
  }

  const technologies = Array.isArray(page.technologies) ? page.technologies : [];
  const grouped = categories
    .map((category) => ({
      id: category.id,
      label: category.label,
      icon: category.icon || '',
      items: technologies.filter((item) => item && item.category === category.id)
    }))
    .filter((category) => category.items.length);

  const notes = [
    'Technology detection is based on publicly observable clues and may not be 100% accurate.'
  ];
  if (Array.isArray(page.notes)) notes.push(...page.notes);

  const data = {
    url: page.url || tabUrl,
    total: technologies.length,
    categories: grouped,
    notes
  };

  const result = section('ok', 'Active tab · local fingerprints', data);
  await writeCache('tech', domain, result, TTL);
  return result;
}
