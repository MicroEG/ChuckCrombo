// MV3 service worker / Firefox event page: owns the investigation, runs all
// providers concurrently, and publishes each section as soon as it resolves.

import {
  getInvestigableDomain, getInvestigableDomainFromInput
} from './lib/domain.js';
import { buildFindings } from './lib/findings.js';
import { getIntel } from './lib/intel.js';
import { getLeaks } from './lib/leaks.js';
import {
  enumerateSubdomains, findEmails, lookupDns, lookupRdap
} from './lib/providers.js';
import { getPageRecon } from './lib/recon.js';
import { getTechStack } from './lib/tech.js';
import {
  clearCacheForDomain, ensureSettings, getSettings, getState, newState,
  persistState, setPendingDomain
} from './lib/store.js';
import {
  getWorkspace, setAuthorization
} from './lib/workspace.js';

const CONTEXT_MENU_ID = 'investigate-domain';

const PROVIDERS = {
  timeline: (domain, settings, tabId, force) => lookupRdap(domain, settings, { force }),
  emails: (domain, settings, tabId, force) => findEmails(domain, settings, tabId, { force }),
  subdomains: (domain, settings, tabId, force) => enumerateSubdomains(domain, { force }),
  dns: (domain, settings, tabId, force) => lookupDns(domain, { force }),
  recon: (domain, settings, tabId, force, context) => getPageRecon(
    domain, settings, tabId, { force, ...context }
  ),
  tech: (domain, settings, tabId, force, context) => getTechStack(
    domain, settings, tabId, { force, ...context }
  )
};
const ALL_KEYS = [...Object.keys(PROVIDERS), 'leaks', 'intel', 'findings'];

let state = null;

function broadcast(message) {
  try {
    chrome.runtime.sendMessage(message, () => { void chrome.runtime.lastError; });
  } catch {
    // Popup may be closed; state is in storage.session anyway.
  }
}

async function publish(key, section) {
  if (!state) return;
  state.sections[key] = { ...section, fetchedAt: section.fetchedAt || Date.now() };
  await persistState(state);
  broadcast({ type: 'SECTION_UPDATE', domain: state.domain, key, section: state.sections[key] });
}

async function loading(key) {
  if (!state) return;
  await publish(key, {
    status: 'loading',
    source: '',
    data: null,
    message: '',
    fetchedAt: null
  });
}

async function activeTabInfo() {
  const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
  return tabs && tabs[0] ? tabs[0] : null;
}

// On-page scraping and active recon are only possible when the requested
// domain matches the active tab. Otherwise tabId is null and providers explain
// why the active check was skipped.
async function targetFor(domainOverride) {
  const tab = await activeTabInfo();
  const tabDomain = tab && tab.url ? getInvestigableDomain(tab.url) : null;
  if (domainOverride) {
    const domain = getInvestigableDomainFromInput(domainOverride);
    return { tab, domain, tabId: domain && domain === tabDomain ? tab.id : null };
  }
  return { tab, domain: tabDomain, tabId: tabDomain ? tab.id : null };
}

async function contextFor(domain, tabId, tab) {
  const workspace = await getWorkspace(domain);
  return {
    tabId,
    tabUrl: tab && tab.url ? tab.url : null,
    authorized: Boolean(workspace.authorized && workspace.scope.includes(domain))
  };
}

function errorSection(message) {
  return { status: 'error', source: '', data: null, message, fetchedAt: Date.now() };
}

async function failAll(message) {
  for (const key of ALL_KEYS) await publish(key, errorSection(message));
}

async function runProvider(key, { force = false, context = null } = {}) {
  if (!state || !PROVIDERS[key]) return;
  await loading(key);
  try {
    const section = await PROVIDERS[key](state.domain, await getSettings(), context.tabId, force, context);
    await publish(key, section);
  } catch (error) {
    await publish(key, errorSection(
      `Unable to complete the ${key} lookup. Please retry.`
    ));
    console.warn(`[ChuckCrombo] ${key} provider failed:`, error);
  }
}

async function runIntel({ force = false } = {}) {
  if (!state) return;
  await loading('intel');
  try {
    const settings = await getSettings();
    const emailsSection = state.sections.emails;
    const dnsSection = state.sections.dns;
    const emails = emailsSection && emailsSection.status === 'ok' && emailsSection.data
      ? (emailsSection.data.emails || []).map((item) => item.email).filter(Boolean)
      : [];
    const dnsRecords = dnsSection && dnsSection.status === 'ok' && dnsSection.data
      ? dnsSection.data.records || []
      : [];
    const section = await getIntel(state.domain, settings, { emails, dnsRecords, force });
    await publish('intel', section);
  } catch (error) {
    await publish('intel', errorSection('Unable to complete optional threat-intel lookups.'));
    console.warn('[ChuckCrombo] intel provider failed:', error);
  }
}

async function runLeaks({ force = false } = {}) {
  if (!state) return;
  await loading('leaks');
  try {
    const settings = await getSettings();
    const section = await getLeaks(state.domain, settings, { state, force });
    await publish('leaks', section);
  } catch (error) {
    await publish('leaks', errorSection('Unable to complete leak checks.'));
    console.warn('[ChuckCrombo] leaks provider failed:', error);
  }
}

async function runFindings() {
  if (!state) state = await getState();
  if (!state) return;
  await loading('findings');
  try {
    const workspace = await getWorkspace(state.domain);
    const section = buildFindings(state, workspace);
    await publish('findings', section);
  } catch (error) {
    await publish('findings', errorSection('Could not calculate findings.'));
    console.warn('[ChuckCrombo] findings failed:', error);
  }
}

async function runInvestigation({ force = false, domainOverride = null } = {}) {
  const { tab, domain, tabId } = await targetFor(domainOverride);

  if (!domain) {
    state = newState(tab && tab.url ? 'unsupported page' : 'no active tab');
    await persistState(state);
    await failAll('Open a normal http(s) website or enter a valid domain above.');
    return;
  }

  const settings = await getSettings();
  const context = await contextFor(domain, tabId, tab);
  state = newState(domain);
  state.authorized = context.authorized;
  state.scrapeEnabled = tabId != null;
  await persistState(state);

  if (force) {
    // Providers also bypass cache via their `force` option; removing the old
    // entries keeps storage tidy when a user explicitly refreshes.
    await clearCacheForDomain(domain);
  }

  await Promise.allSettled(Object.keys(PROVIDERS).map((key) => runProvider(key, { force, context })));
  await runIntel({ force });
  await runLeaks({ force });
  await runFindings();
}

async function retrySection(key) {
  if (!state) state = await getState();
  if (!state || !ALL_KEYS.includes(key) || state.domain === 'unsupported page') return;

  if (key === 'findings') {
    await runFindings();
    return;
  }

  const { tab, tabId } = await targetFor(state.domain);
  const context = await contextFor(state.domain, tabId, tab);
  if (key === 'intel') await runIntel({ force: true });
  else if (key === 'leaks') await runLeaks({ force: true });
  else await runProvider(key, { force: true, context });
  await runFindings();
}

// ── Context menu ──────────────────────────────────────────────────────
async function setupContextMenu() {
  if (!chrome.contextMenus || !chrome.contextMenus.create) return;
  try {
    await chrome.contextMenus.removeAll();
  } catch { /* menu may not exist yet */ }
  try {
    chrome.contextMenus.create({
      id: CONTEXT_MENU_ID,
      title: 'Investigate domain with ChuckCrombo',
      contexts: ['page', 'link', 'selection']
    }, () => { void chrome.runtime.lastError; });
  } catch { /* already registered */ }
}

if (chrome.contextMenus && chrome.contextMenus.onClicked) {
  chrome.contextMenus.onClicked.addListener(async (info, tab) => {
    if (!info || info.menuItemId !== CONTEXT_MENU_ID) return;
    const raw = info.linkUrl || info.selectionText || (tab && tab.url);
    const domain = getInvestigableDomainFromInput(String(raw || ''));
    if (!domain) return;
    await setPendingDomain(domain);
    // Chrome 127+; Firefox falls back to the user clicking the toolbar icon.
    try {
      if (chrome.action && typeof chrome.action.openPopup === 'function') {
        await chrome.action.openPopup();
      }
    } catch { /* popup could not be opened programmatically */ }
  });
}

async function initialize() {
  await ensureSettings();
  await setupContextMenu();
}
chrome.runtime.onInstalled.addListener(() => { initialize(); });
chrome.runtime.onStartup.addListener(() => { initialize(); });

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  const type = message && message.type;

  if (type === 'GET_STATE') {
    (async () => {
      if (!state) state = await getState();
      sendResponse({ ok: true, state });
    })();
    return true;
  }

  if (type === 'AUTHORIZE') {
    (async () => {
      const workspace = await setAuthorization(
        message.domain, Boolean(message.authorized), message.scope
      );
      if (state && state.domain === message.domain) {
        state.authorized = workspace.authorized;
        await persistState(state);
      }
      sendResponse({ ok: true, workspace });
    })().catch((error) => sendResponse({ ok: false, message: String(error && error.message || error) }));
    return true;
  }

  if (type === 'INVESTIGATE') {
    runInvestigation({
      force: Boolean(message.force),
      domainOverride: message.domainOverride || null
    })
      .then(() => sendResponse({ ok: true }))
      .catch((error) => sendResponse({ ok: false, message: String(error && error.message || error) }));
    return true;
  }

  if (type === 'RETRY_SECTION') {
    retrySection(message.key)
      .then(() => sendResponse({ ok: true }))
      .catch(() => sendResponse({ ok: false }));
    return true;
  }

  return false;
});
