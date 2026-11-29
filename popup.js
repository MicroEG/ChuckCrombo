import { getInvestigableDomainFromInput } from './lib/domain.js';
import { buildMarkdown, buildReport } from './lib/report.js';
import { getSettings, setSettings, takePendingDomain } from './lib/store.js';
import { checkForUpdate } from './lib/updateCheck.js';
import { addNote, getWorkspace, removeNote } from './lib/workspace.js';

const SECTION_KEYS = [
  'timeline', 'emails', 'subdomains', 'dns', 'recon',
  'tech', 'intel', 'leaks', 'findings'
];
const TAB_LABELS = {
  timeline: 'TIMELINE',
  emails: 'EMAILS',
  subdomains: 'SUBDOMAINS',
  dns: 'DNS',
  recon: 'RECON',
  tech: 'TECH STACK',
  intel: 'INTEL',
  leaks: 'LEAKS',
  findings: 'FINDINGS'
};
const ROW_LIMIT = 40;

let state = null;
let subdomainCache = [];
let dnsCache = [];
let reconCache = null;
let leaksCache = [];
let findingsCache = [];
let currentWorkspace = null;
let revealSecrets = false;
let activeTabKey = 'timeline';

const $ = (selector) => document.querySelector(selector);
const bodyFor = (key) => document.querySelector(`[data-body="${key}"]`);

function send(message) {
  return new Promise((resolve) => {
    chrome.runtime.sendMessage(message, (response) => resolve(response || {}));
  });
}

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text != null) node.textContent = text;
  return node;
}

function statusTone(text) {
  if (/fail|error|could not|invalid|not granted|revoked|no domain/i.test(text)) return 'bad';
  if (/authoriz|partial|optional|retry|wait|missing/i.test(text)) return 'warn';
  if (/done|saved|granted|downloaded|ready|complete/i.test(text)) return 'good';
  return '';
}

function setStatus(text, tone) {
  const status = $('#status');
  status.textContent = text;
  status.dataset.tone = tone || statusTone(text);
}

function formatDate(iso) {
  if (!iso) return '—';
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return '—';
  return date.toLocaleDateString(undefined, {
    year: 'numeric', month: 'short', day: 'numeric', timeZone: 'UTC'
  }) + ' UTC';
}

function formatDateTime(iso) {
  if (!iso) return '';
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return '';
  return date.toLocaleString(undefined, {
    month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit', timeZone: 'UTC'
  }) + ' UTC';
}

document.addEventListener('DOMContentLoaded', init);

async function init() {
  wireEvents();
  applyVersionLabel();
  await applySavedZoom();
  await applySavedTheme();
  await refreshAccessButton();
  refreshUpdateCheck(false);

  const response = await send({ type: 'GET_STATE' });
  if (response.state) {
    state = response.state;
    renderAll();
  }
  await refreshScope();

  chrome.runtime.onMessage.addListener((message) => {
    if (!message || message.type !== 'SECTION_UPDATE') return;
    const scrollTop = document.body.scrollTop;
    if (!state || state.domain !== message.domain) {
      state = { domain: message.domain, sections: {} };
      renderAll();
    }
    state.sections[message.key] = message.section;
    renderSection(message.key);
    updateTabStatus();
    if (message.key === 'findings') renderNotes();
    document.body.scrollTop = scrollTop;
  });

  // Context-menu handoff: the background stores the chosen domain here.
  const pending = await takePendingDomain();
  if (pending) {
    $('#domain-input').value = pending;
    await investigate(false);
  }
}

function wireEvents() {
  installTabStatus();
  installPanelMeta();

  $('#investigate-btn').addEventListener('click', () => investigate(false));
  $('#domain-input').addEventListener('keydown', (event) => {
    if (event.key === 'Enter') investigate(false);
  });
  $('#domain-input').addEventListener('input', refreshScope);

  const tabs = document.querySelector('.tabs');
  document.querySelectorAll('[data-tab]').forEach((button) => {
    button.addEventListener('click', () => selectTab(button.dataset.tab));
  });
  tabs.addEventListener('keydown', handleTabKeydown);

  document.querySelectorAll('[data-retry]').forEach((button) => {
    button.addEventListener('click', () => retrySection(button.dataset.retry));
  });

  $('#theme-btn').addEventListener('click', toggleTheme);
  $('#zoom-out-btn').addEventListener('click', () => changeZoom(-0.1));
  $('#zoom-in-btn').addEventListener('click', () => changeZoom(0.1));
  $('#options-btn').addEventListener('click', () => chrome.runtime.openOptionsPage());
  $('#update-view-btn').addEventListener('click', openUpdatePage);
  $('#update-retry-btn').addEventListener('click', () => refreshUpdateCheck(true));
  $('#config-tomba-btn').addEventListener('click', () => chrome.runtime.openOptionsPage());
  $('#subdomain-filter').addEventListener('input', renderSubdomainsFromCache);
  $('#dns-filter').addEventListener('input', renderDnsFromCache);
  $('#authorize-btn').addEventListener('click', toggleAuthorization);
  const toggleReveal = () => {
    revealSecrets = !revealSecrets;
    for (const id of ['reveal-secrets-btn', 'reveal-leaks-btn']) {
      $(id).textContent = revealSecrets ? 'HIDE' : 'REVEAL';
    }
    if (reconCache && state && state.sections.recon) renderSection('recon');
    if (leaksCache.length && state && state.sections.leaks) renderSection('leaks');
  };
  $('#reveal-secrets-btn').addEventListener('click', toggleReveal);
  $('#reveal-leaks-btn').addEventListener('click', toggleReveal);
  $('#leak-filter').addEventListener('input', renderLeaksFromCache);
  $('#copy-all-leaks-btn').addEventListener('click', async (event) => {
    const ok = await copyText(leakLines());
    flashButton(event.currentTarget, ok ? 'COPIED' : 'FAILED');
  });
  $('#add-note-btn').addEventListener('click', addWorkspaceNote);

  $('#copy-all-subdomains-btn').addEventListener('click', async (event) => {
    const ok = await copyText(subdomainCache.join('\n'));
    flashButton(event.currentTarget, ok ? 'COPIED' : 'FAILED');
  });
  $('#copy-all-dns-btn').addEventListener('click', async (event) => {
    const lines = dnsCache.map((record) => `${record.type}\t${record.name}\t${record.value}`);
    const ok = await copyText(lines.join('\n'));
    flashButton(event.currentTarget, ok ? 'COPIED' : 'FAILED');
  });
  $('#copy-all-recon-btn').addEventListener('click', async (event) => {
    const ok = await copyText(reconLines());
    flashButton(event.currentTarget, ok ? 'COPIED' : 'FAILED');
  });
  $('#copy-all-tech-btn').addEventListener('click', async (event) => {
    const ok = await copyText(techLines());
    flashButton(event.currentTarget, ok ? 'COPIED' : 'FAILED');
  });
  $('#copy-all-findings-btn').addEventListener('click', async (event) => {
    const lines = findingsCache.map((item) => `${item.severity.toUpperCase()}\t${item.title}\t${item.evidence}`);
    const ok = await copyText(lines.join('\n'));
    flashButton(event.currentTarget, ok ? 'COPIED' : 'FAILED');
  });

  $('#export-json-btn').addEventListener('click', exportJson);
  $('#export-csv-btn').addEventListener('click', exportCsv);
  $('#export-md-btn').addEventListener('click', exportMarkdown);
  $('#full-access-btn').addEventListener('click', requestFullAccess);
}

function selectTab(key) {
  activeTabKey = key;
  document.querySelectorAll('[data-tab]').forEach((button) => {
    const selected = button.dataset.tab === key;
    button.setAttribute('aria-selected', String(selected));
    button.tabIndex = selected ? 0 : -1;
  });
  document.querySelectorAll('[data-panel]').forEach((panel) => {
    panel.hidden = panel.dataset.panel !== key;
  });
}

function handleTabKeydown(event) {
  if (!['ArrowLeft', 'ArrowRight', 'Home', 'End'].includes(event.key)) return;
  event.preventDefault();
  const buttons = [...document.querySelectorAll('[data-tab]')];
  const current = buttons.findIndex((button) => button.dataset.tab === activeTabKey);
  let next = current;
  if (event.key === 'ArrowLeft') next = (current - 1 + buttons.length) % buttons.length;
  if (event.key === 'ArrowRight') next = (current + 1) % buttons.length;
  if (event.key === 'Home') next = 0;
  if (event.key === 'End') next = buttons.length - 1;
  selectTab(buttons[next].dataset.tab);
  buttons[next].focus();
}

function installPanelMeta() {
  document.querySelectorAll('[data-panel]').forEach((panel) => {
    if (panel.querySelector('[data-meta]')) return;
    const meta = el('div', 'panel-meta', 'AWAITING LOOKUP');
    meta.dataset.meta = panel.dataset.panel;
    panel.querySelector('.panel-head').after(meta);
  });
}

function installTabStatus() {
  document.querySelectorAll('[data-tab]').forEach((button) => {
    if (button.querySelector('.tab-dot')) return;
    const dot = el('span', 'tab-dot');
    dot.setAttribute('aria-hidden', 'true');
    const cache = el('span', 'tab-cache', 'C');
    cache.setAttribute('aria-hidden', 'true');
    cache.hidden = true;
    button.prepend(dot);
    button.append(cache);
  });
  updateTabStatus();
}

function updateTabStatus() {
  document.querySelectorAll('[data-tab]').forEach((button) => {
    const key = button.dataset.tab;
    const section = state && state.sections && state.sections[key];
    const status = section ? section.status : 'idle';
    button.dataset.status = status;
    const cache = button.querySelector('.tab-cache');
    if (cache) cache.hidden = !(section && section.cached);
    const detail = section
      ? `${status.toUpperCase()}${section.cached ? ' · CACHED' : ''}`
      : 'NO DATA YET';
    button.title = `${TAB_LABELS[key]} — ${detail}`;
    button.setAttribute('aria-label', `${TAB_LABELS[key]}, ${detail}`);
  });
}

async function applySavedTheme() {
  const settings = await getSettings();
  document.documentElement.dataset.theme = settings.theme || 'light';
}

async function toggleTheme() {
  const settings = await getSettings();
  const next = settings.theme === 'dark' ? 'light' : 'dark';
  settings.theme = next;
  await setSettings(settings);
  document.documentElement.dataset.theme = next;
}

const ZOOM_MIN = 0.8;
const ZOOM_MAX = 1.5;
let currentZoom = 1;
let zoomWrite = Promise.resolve();

function applyZoom(value) {
  const zoom = Math.round(Math.min(ZOOM_MAX, Math.max(ZOOM_MIN, value)) * 10) / 10;
  currentZoom = zoom;
  document.documentElement.style.zoom = String(zoom);
  const label = `${Math.round(zoom * 100)}%`;
  const plus = $('#zoom-in-btn');
  const minus = $('#zoom-out-btn');
  if (plus) plus.title = `Zoom in (${label})`;
  if (minus) minus.title = `Zoom out (${label})`;
  return zoom;
}

async function applySavedZoom() {
  const settings = await getSettings();
  const zoom = Number(settings.zoom);
  applyZoom(Number.isFinite(zoom) && zoom > 0 ? zoom : 1);
}

async function changeZoom(delta) {
  const next = applyZoom(currentZoom + delta);
  // Serialize writes so rapid clicks cannot overwrite each other.
  zoomWrite = zoomWrite.then(async () => {
    const settings = await getSettings();
    settings.zoom = next;
    await setSettings(settings);
  });
  return zoomWrite;
}

function applyVersionLabel() {
  const label = $('#version-label');
  if (!label) return;
  const version = chrome.runtime && chrome.runtime.getManifest
    ? chrome.runtime.getManifest().version
    : '';
  if (version) label.textContent = `v${String(version).replace(/^v/i, '')}`;
}

let updateCheckInFlight = false;

async function refreshUpdateCheck(force) {
  const chip = $('#update-chip');
  if (!chip) return;
  let settings;
  try {
    settings = await getSettings();
  } catch {
    settings = {};
  }
  if (settings.updateCheck === false) {
    chip.hidden = true;
    return;
  }
  if (updateCheckInFlight) return;
  updateCheckInFlight = true;
  try {
    renderUpdateChip(await checkForUpdate({ force: Boolean(force) }));
  } catch {
    renderUpdateChip({ status: 'unavailable', checkedAt: new Date().toISOString() });
  } finally {
    updateCheckInFlight = false;
  }
}

function renderUpdateChip(result) {
  const chip = $('#update-chip');
  const text = $('#update-text');
  const view = $('#update-view-btn');
  if (!chip || !text || !view || !result || !result.status) return;
  const version = String(result.remoteVersion || '').replace(/^v/i, '');
  const labels = {
    'up-to-date': `UP TO DATE · v${version}`,
    'update-available': `UPDATE AVAILABLE · v${version}`,
    'local-ahead': `LOCAL AHEAD · v${version}`,
    'unavailable': 'UPDATE CHECK UNAVAILABLE'
  };
  chip.hidden = false;
  chip.dataset.state = result.status;
  text.textContent = labels[result.status] || labels.unavailable;
  view.hidden = !(result.status === 'update-available' && result.url);
  view.dataset.url = result.url || '';
  const source = result.source ? result.source.toUpperCase() : 'GITHUB';
  const checked = result.checkedAt ? formatDateTime(result.checkedAt) : '';
  chip.title = `${source}${checked ? ` · checked ${checked}` : ''}`;
  chip.setAttribute('aria-label', `${text.textContent}${view.hidden ? '' : ' Open release page.'}`);
}

function openUpdatePage(event) {
  const url = event && event.currentTarget && event.currentTarget.dataset.url;
  if (!url) return;
  try {
    if (chrome.tabs && chrome.tabs.create) chrome.tabs.create({ url, active: true });
    else window.open(url, '_blank', 'noopener');
  } catch {
    window.open(url, '_blank', 'noopener');
  }
}

async function refreshAccessButton() {
  const button = $('#full-access-btn');
  if (!chrome.permissions || !chrome.permissions.contains) {
    button.hidden = true;
    return;
  }
  try {
    button.hidden = await chrome.permissions.contains({ origins: ['https://*/*'] });
  } catch {
    button.hidden = true;
  }
}

async function requestFullAccess() {
  try {
    const granted = await chrome.permissions.request({ origins: ['https://*/*'] });
    setStatus(granted
      ? 'Full RDAP access granted. Restricted registries can now be queried directly.'
      : 'Permission not granted. Standard lookups still work.');
  } catch {
    setStatus('Could not request permission here. Try again from the toolbar popup.');
  }
  await refreshAccessButton();
}

function currentDomain() {
  const typed = $('#domain-input').value.trim();
  return getInvestigableDomainFromInput(typed)
    || (state && state.domain && !state.domain.includes(' ') ? state.domain : null);
}

async function refreshScope() {
  const domain = currentDomain();
  const banner = $('#scope-banner');
  const label = $('#scope-label');
  const button = $('#authorize-btn');
  if (!domain) {
    currentWorkspace = null;
    banner.classList.remove('authorized');
    banner.classList.add('passive');
    label.textContent = 'PASSIVE OSINT ONLY';
    button.textContent = '✓ AUTHORIZE THIS DOMAIN';
    button.disabled = true;
    renderNotes();
    return;
  }

  button.disabled = false;
  currentWorkspace = await getWorkspace(domain);
  const authorized = Boolean(currentWorkspace.authorized && currentWorkspace.scope.includes(domain));
  banner.classList.toggle('authorized', authorized);
  banner.classList.toggle('passive', !authorized);
  label.textContent = authorized
    ? 'AUTHORIZED TARGET — ACTIVE CHECKS ENABLED'
    : 'PASSIVE OSINT ONLY';
  button.textContent = authorized ? '↩ REVOKE AUTHORIZATION' : '✓ AUTHORIZE THIS DOMAIN';
  if (state && state.domain === domain) state.authorized = authorized;
  renderNotes();
}

async function toggleAuthorization() {
  const domain = currentDomain();
  if (!domain) {
    setStatus('Enter or investigate a valid domain first.');
    return;
  }
  const next = !(currentWorkspace && currentWorkspace.authorized);
  const response = await send({
    type: 'AUTHORIZE',
    domain,
    authorized: next,
    scope: [domain]
  });
  currentWorkspace = response.workspace || await getWorkspace(domain);
  await refreshScope();
  setStatus(next
    ? 'Authorized. Active-tab recon will run for this domain when it is the active tab.'
    : 'Authorization revoked. Passive OSINT checks remain available.');
}

async function investigate(force) {
  const button = $('#investigate-btn');
  const spinner = $('#investigate-spinner');
  const domainOverride = $('#domain-input').value.trim();

  button.disabled = true;
  spinner.hidden = false;
  $('#investigate-label').textContent = 'INVESTIGATING...';
  setStatus('Running lookups. Results appear as each source responds.');

  if (force || domainOverride) {
    state = { domain: domainOverride || 'REFRESHING...', sections: {} };
    renderAll();
  }

  const response = await send({ type: 'INVESTIGATE', force, domainOverride });

  button.disabled = false;
  spinner.hidden = true;
  $('#investigate-label').textContent = '▶ INVESTIGATE';

  const refreshed = await send({ type: 'GET_STATE' });
  if (refreshed.state) {
    state = refreshed.state;
    renderAll();
  }
  await refreshScope();
  setStatus(response.ok
    ? 'Done. Active checks run only for authorized tabs; each section shows its source.'
    : (response.message || 'Could not start the investigation.'));
}

async function retrySection(key) {
  if (!state) return;
  state.sections[key] = { status: 'loading', source: '', data: null, message: '', fetchedAt: null };
  renderSection(key);
  setStatus(`Retrying ${key}...`);
  const response = await send({ type: 'RETRY_SECTION', key });
  const refreshed = await send({ type: 'GET_STATE' });
  if (refreshed.state) {
    state = refreshed.state;
    renderAll();
  }
  if (!response.ok) setStatus(`Could not retry ${key}.`);
}

// ── Rendering ────────────────────────────────────────────────────────
function renderAll() {
  $('#domain-label').textContent = state && state.domain ? state.domain.toUpperCase() : 'NO DOMAIN YET';
  const input = $('#domain-input');
  if (!input.value && state && state.domain && !state.domain.includes(' ')) input.value = state.domain;
  SECTION_KEYS.forEach(renderSection);
  updateTabStatus();
  renderNotes();
}

function renderSectionMeta(key, section) {
  const meta = document.querySelector(`[data-meta="${key}"]`);
  if (!meta) return;
  if (!section) {
    meta.textContent = 'AWAITING LOOKUP';
    return;
  }
  if (section.status === 'loading') {
    meta.textContent = 'LOADING…';
    return;
  }
  const parts = [section.status.toUpperCase()];
  const when = formatDateTime(section.fetchedAt);
  if (when) parts.push(when);
  if (section.cached) parts.push('CACHED');
  if (section.message && section.status !== 'ok') parts.push(section.message);
  meta.textContent = parts.join(' · ');
}

function renderSection(key) {
  const body = bodyFor(key);
  const sourceTag = document.querySelector(`[data-source="${key}"]`);
  const section = state && state.sections && state.sections[key];

  body.replaceChildren();
  renderSectionMeta(key, section);

  if (!section || section.status === 'loading') {
    sourceTag.textContent = 'SOURCE: —';
    renderSkeleton(key, body);
    return;
  }

  sourceTag.textContent = section.source
    ? `SOURCE: ${section.source}${section.cached ? ' · CACHED' : ''}`
    : 'SOURCE: —';

  if (section.status === 'error') {
    body.append(statusCard('error-state', 'LOOKUP FAILED', section.message));
    return;
  }

  if (section.status === 'empty') {
    if (section.data) {
      renderData(key, section.data, body);
      if (section.message) body.append(statusCard('empty-state', 'NOTE', section.message));
    } else {
      body.append(statusCard('empty-state', 'NO DATA', section.message));
    }
    return;
  }

  renderData(key, section.data, body);
}

function renderData(key, data, body) {
  if (key === 'timeline') renderTimeline(data, body);
  if (key === 'emails') renderEmails(data, body);
  if (key === 'subdomains') renderSubdomains(data, body);
  if (key === 'dns') renderDns(data, body);
  if (key === 'recon') renderRecon(data, body);
  if (key === 'tech') renderTech(data, body);
  if (key === 'intel') renderIntel(data, body);
  if (key === 'leaks') renderLeaks(data, body);
  if (key === 'findings') renderFindings(data, body);
}

function renderSkeleton(key, body) {
  const count = key === 'timeline' || key === 'findings' ? 3 : 4;
  for (let i = 0; i < count; i += 1) {
    body.append(el('div', `skeleton-line${i === 0 ? ' tall' : ''}`));
  }
}

function statusCard(className, title, message) {
  const card = el('div', className);
  card.append(el('div', 'card-title', title));
  card.append(el('div', 'card-note', message || 'Please try again.'));
  return card;
}

function statCard(title, value, note, valueClass) {
  const card = el('div', 'card');
  card.append(el('div', 'card-title', title));
  card.append(el('div', `card-value${valueClass ? ' ' + valueClass : ''}`, value));
  if (note) card.append(el('div', 'card-note', note));
  return card;
}

function chip(label, className = '') {
  return el('span', `chip ${className}`.trim(), label);
}

function severityChip(severity) {
  return el('span', `severity ${severity || 'info'}`, severity || 'info');
}

function keyValues(pairs) {
  const list = el('dl', 'kv');
  for (const [key, value] of pairs) {
    list.append(el('dt', '', key));
    list.append(el('dd', '', value == null || value === '' ? '—' : String(value)));
  }
  return list;
}

function listCard(title, items, note) {
  const card = el('div', 'card');
  card.append(el('div', 'card-title', title));
  if (Array.isArray(items) && items.length) {
    const list = el('ul', 'mini-list');
    for (const item of items.slice(0, 20)) list.append(el('li', '', String(item)));
    card.append(list);
    if (items.length > 20) card.append(el('div', 'card-note', `+ ${items.length - 20} more`));
  } else {
    card.append(el('div', 'card-note', 'None reported.'));
  }
  if (note) card.append(el('div', 'card-note', note));
  return card;
}

function appendLimitedRows(host, builders) {
  const first = builders.slice(0, ROW_LIMIT);
  const fragment = document.createDocumentFragment();
  for (const build of first) fragment.append(build());
  host.append(fragment);

  if (builders.length <= ROW_LIMIT) return;
  const remaining = builders.length - ROW_LIMIT;
  const more = el('button', 'show-more-btn', `SHOW ${remaining} MORE`);
  more.type = 'button';
  more.addEventListener('click', () => {
    const rest = document.createDocumentFragment();
    for (const build of builders.slice(ROW_LIMIT)) rest.append(build());
    more.replaceWith(rest);
  });
  host.append(more);
}

function renderTimeline(data, body) {
  if (!data) {
    body.append(statusCard('empty-state', 'NO DATA', 'No timeline data was returned.'));
    return;
  }

  const grid = el('div', 'stat-grid');
  grid.append(statCard('DOMAIN CREATED', formatDate(data.created), 'REGISTRATION DATE'));

  const days = data.daysRemaining;
  const daysText = days == null ? '—' : days < 0 ? `${Math.abs(days)} DAYS AGO` : `${days} DAYS`;
  const daysClass = days == null ? '' : days < 30 ? 'days-bad' : days < 90 ? 'days-warn' : 'days-good';
  grid.append(statCard('EXPIRES', formatDate(data.expires), 'REGISTRATION END'));
  grid.append(statCard('DAYS REMAINING', daysText, days != null && days < 0 ? 'EXPIRED' : 'UNTIL EXPIRY', daysClass));
  if (data.registrar) grid.append(statCard('REGISTRAR', data.registrar, 'FROM RDAP'));
  body.append(grid);

  const age = data.ageDays;
  const total = age != null && days != null ? age + Math.max(0, days) : null;
  const percent = total && total > 0 ? Math.max(1, Math.min(100, Math.round((age / total) * 100))) : 0;

  const track = el('div', 'bar-track');
  const fill = el('div', 'bar-fill');
  fill.style.width = `${percent}%`;
  track.append(fill);
  body.append(track);

  const note = el('div', 'card-note');
  note.textContent = age != null
    ? `DOMAIN AGE: ${age.toLocaleString()} DAYS${data.lifespanDays != null ? ` · REGISTERED TERM: ${data.lifespanDays.toLocaleString()} DAYS` : ''}`
    : 'REGISTRATION AGE NOT REPORTED BY THIS REGISTRY';
  body.append(note);

  if (data.registrarAbuse || Array.isArray(data.nameServers) || Array.isArray(data.statuses)) {
    body.append(keyValues([
      ['ABUSE EMAIL', data.registrarAbuse && data.registrarAbuse.email],
      ['ABUSE PHONE', data.registrarAbuse && data.registrarAbuse.phone],
      ['EPP STATUS', Array.isArray(data.statuses) ? data.statuses.join(', ') : null]
    ]));
    if (Array.isArray(data.nameServers) && data.nameServers.length) {
      body.append(listCard('NAME SERVERS', data.nameServers));
    }
  }

  if (data.history) {
    const history = data.history;
    const historyGrid = el('div', 'stat-grid');
    historyGrid.append(statCard('FIRST ARCHIVED', formatDate(history.firstArchived), 'WAYBACK MACHINE'));
    historyGrid.append(statCard('LAST ARCHIVED', formatDate(history.lastArchived), 'WAYBACK MACHINE'));
    if (history.snapshotSample != null) {
      historyGrid.append(statCard('SNAPSHOTS (SAMPLE)', `${history.snapshotSample.toLocaleString()}+`, 'WAYBACK CDX SAMPLE'));
    }
    body.append(historyGrid);
    if (history.note) body.append(el('div', 'section-note', history.note));
    if (Array.isArray(history.endpoints) && history.endpoints.length) {
      body.append(listCard('INTERESTING ARCHIVED URLS', history.endpoints.map((entry) => entry.url),
        'Sample from Wayback CDX; verify before using.'));
    }
  }
}

function renderEmails(data, body) {
  if (!data || !Array.isArray(data.emails)) {
    body.append(statusCard('empty-state', 'NO DATA', 'No email addresses were returned.'));
    return;
  }

  const toolbar = el('div', 'toolbar');
  const copyAll = el('button', 'small-btn', '⧉ COPY ALL');
  copyAll.type = 'button';
  copyAll.addEventListener('click', async (event) => {
    const ok = await copyText(data.emails.map((item) => item.email).join('\n'));
    flashButton(event.currentTarget, ok ? 'COPIED' : 'FAILED');
  });
  toolbar.append(el('span', 'count-badge', `${data.emails.length} FOUND`));
  toolbar.append(copyAll);
  body.append(toolbar);

  if (Array.isArray(data.notes) && data.notes.length) {
    for (const note of data.notes) body.append(el('div', 'section-note', note));
  }

  const rowsHost = el('div', 'rows-host');
  rowsHost.dataset.rows = 'emails';
  body.append(rowsHost);
  appendLimitedRows(rowsHost, data.emails.map((item) => () => {
    const row = el('div', 'row');
    const main = el('div', 'row-main');
    main.append(el('span', 'row-value', item.email));
    main.append(el('span', 'row-meta', item.source || 'public source'));
    row.append(main);

    const copy = el('button', 'copy-btn', 'COPY');
    copy.type = 'button';
    copy.addEventListener('click', async (event) => {
      const ok = await copyText(item.email);
      flashButton(event.currentTarget, ok ? 'COPIED' : 'FAILED');
    });
    row.append(copy);
    return row;
  }));
}

function renderSubdomains(data, body) {
  subdomainCache = data && Array.isArray(data.subdomains) ? data.subdomains : [];
  const filter = $('#subdomain-filter');
  filter.hidden = subdomainCache.length === 0;

  if (data && data.certIntel) {
    const intel = data.certIntel;
    const stats = el('div', 'stat-grid');
    stats.append(statCard('CT ISSUANCES', String(intel.issuanceCount ?? '—'), 'SAMPLE SIZE'));
    stats.append(statCard('EXPIRED CERTS', String(intel.expiredCount ?? '—'), 'OBSERVED IN CT'));
    stats.append(statCard('DISTINCT ISSUERS', String((intel.issuers || []).length), 'CERTIFICATE AUTHORITIES'));
    body.append(stats);
    if ((intel.issuers || []).length) body.append(listCard('ISSUERS', intel.issuers));
  }

  if (!subdomainCache.length) {
    body.append(statusCard('empty-state', 'NO DATA', 'No subdomains were returned.'));
    return;
  }

  const toolbar = el('div', 'toolbar');
  toolbar.append(el('span', 'count-badge', `${subdomainCache.length} UNIQUE`));
  body.append(toolbar);

  if (data.certificate && data.certificate.notAfter) {
    const cert = data.certificate;
    const remaining = Math.ceil((Date.parse(cert.notAfter) - Date.now()) / 86400000);
    const daysClass = remaining < 30 ? 'days-bad' : remaining < 90 ? 'days-warn' : 'days-good';
    body.append(statCard('NEWEST CERT EXPIRES', formatDate(cert.notAfter),
      `${remaining} DAYS${cert.issuer ? ` · ${cert.issuer}` : ''}`, daysClass));
  }

  if (data.truncated) {
    body.append(el('div', 'section-note', `Results capped at ${subdomainCache.length} hosts. CertSpotter may have more pages.`));
  }
  if (Array.isArray(data.wildcards) && data.wildcards.length) {
    body.append(statusCard('empty-state', 'WILDCARD CERTIFICATES',
      `${data.wildcards.length} wildcard certificate(s) observed (e.g. *.${data.wildcards[0]}).`));
  }

  const rowsHost = el('div', 'rows-host');
  rowsHost.dataset.rows = 'subdomains';
  body.append(rowsHost);
  renderSubdomainsFromCache();
}

function renderSubdomainsFromCache() {
  const host = bodyFor('subdomains').querySelector('[data-rows="subdomains"]');
  if (!host) return;
  host.replaceChildren();

  const query = ($('#subdomain-filter').value || '').trim().toLowerCase();
  const visible = query
    ? subdomainCache.filter((name) => name.toLowerCase().includes(query))
    : subdomainCache;

  if (!visible.length) {
    host.append(statusCard('empty-state', 'NO MATCHES', 'No subdomains match this filter.'));
    return;
  }

  appendLimitedRows(host, visible.map((name) => () => {
    const row = el('div', 'row');
    const main = el('div', 'row-main');
    main.append(el('span', 'row-value', name));
    main.append(el('span', 'row-meta', 'CERTIFICATE TRANSPARENCY'));
    row.append(main);

    const copy = el('button', 'copy-btn', 'COPY');
    copy.type = 'button';
    copy.addEventListener('click', async (event) => {
      const ok = await copyText(name);
      flashButton(event.currentTarget, ok ? 'COPIED' : 'FAILED');
    });
    row.append(copy);
    return row;
  }));
}

function dnsChipClass(type) {
  if (type === 'A' || type === 'AAAA') return 'good';
  if (type === 'MX' || type === 'NS' || type === 'SOA') return 'warn';
  return '';
}

function renderDns(data, body) {
  dnsCache = data && Array.isArray(data.records) ? data.records : [];
  const filter = $('#dns-filter');
  filter.hidden = dnsCache.length === 0;

  if (data && data.security) renderDnsSecurity(data.security, body);

  if (!dnsCache.length) {
    body.append(statusCard('empty-state', 'NO DATA', 'No basic DNS records were returned.'));
    return;
  }

  const toolbar = el('div', 'toolbar');
  toolbar.append(el('span', 'count-badge', `${dnsCache.length} RECORDS`));
  body.append(toolbar);

  if (Array.isArray(data.notes) && data.notes.length) {
    for (const note of data.notes) body.append(el('div', 'section-note', note));
  }

  const rowsHost = el('div', 'rows-host');
  rowsHost.dataset.rows = 'dns';
  body.append(rowsHost);
  renderDnsFromCache();
}

function renderDnsSecurity(security, body) {
  if (security.error) {
    body.append(el('div', 'section-note', security.error));
    return;
  }
  const auth = security.emailAuth || {};
  const hard = security.dnsHardening || {};
  const grid = el('div', 'stat-grid');
  const spf = auth.spf || {};
  const dmarc = auth.dmarc || {};
  grid.append(statCard('SPF', spf.found ? 'FOUND' : 'MISSING', spf.lookups ? `${spf.lookups} LOOKUPS` : 'NO SPF RECORD', spf.found ? 'days-good' : 'days-bad'));
  grid.append(statCard('DMARC', dmarc.found ? `p=${dmarc.policy || '?'}` : 'MISSING', `PCT ${dmarc.pct || '—'}`, dmarc.found && dmarc.policy !== 'none' ? 'days-good' : 'days-warn'));
  grid.append(statCard('DKIM SELECTORS', String((auth.dkim && auth.dkim.found || []).length), `OF ${(auth.dkim && auth.dkim.selectorsTried || []).length} TRIED`));
  grid.append(statCard('DNSSEC', hard.dnssec && hard.dnssec.enabled ? 'OBSERVED' : 'NOT OBSERVED', hard.dnssec && hard.dnssec.adFlag ? 'AD FLAG SET' : 'NO AD FLAG'));
  body.append(grid);

  body.append(keyValues([
    ['BIMI', auth.bimi && auth.bimi.found ? 'FOUND' : 'MISSING'],
    ['MTA-STS', auth.mtaSts && auth.mtaSts.found ? 'FOUND' : 'MISSING'],
    ['TLS-RPT', auth.tlsRpt && auth.tlsRpt.found ? 'FOUND' : 'MISSING'],
    ['CAA ISSUE', hard.caa && hard.caa.issue && hard.caa.issue.length ? hard.caa.issue.join(', ') : null],
    ['CAA IODEF', hard.caa && hard.caa.iodef && hard.caa.iodef.length ? hard.caa.iodef.join(', ') : null]
  ]));

  if (hard.cnameChains && hard.cnameChains.length) {
    body.append(listCard('CNAME CHAINS', hard.cnameChains.map((item) => `${item.from} → ${item.to}`)));
  }
  if (hard.svcb && hard.svcb.length) {
    body.append(listCard('SVCB / HTTPS', hard.svcb.map((record) => `${record.name} ${record.value}`)));
  }
  if (hard.takeoverCandidates && hard.takeoverCandidates.length) {
    for (const candidate of hard.takeoverCandidates) {
      const card = el('div', 'card');
      const head = el('div', 'finding-head');
      head.append(severityChip(candidate.confidence === 'high' ? 'high' : 'medium'));
      head.append(el('span', 'finding-title', `${candidate.service}: ${candidate.host}`));
      card.append(head);
      card.append(el('div', 'card-note', `${candidate.target} — ${candidate.note}`));
      body.append(card);
    }
  }
  if (Array.isArray(security.notes) && security.notes.length) {
    for (const note of security.notes) body.append(el('div', 'section-note', note));
  }
}

function renderDnsFromCache() {
  const host = bodyFor('dns').querySelector('[data-rows="dns"]');
  if (!host) return;
  host.replaceChildren();

  const query = ($('#dns-filter').value || '').trim().toLowerCase();
  const visible = query
    ? dnsCache.filter((record) => `${record.type} ${record.name} ${record.value}`.toLowerCase().includes(query))
    : dnsCache;

  if (!visible.length) {
    host.append(statusCard('empty-state', 'NO MATCHES', 'No DNS records match this filter.'));
    return;
  }

  appendLimitedRows(host, visible.map((record) => () => {
    const row = el('div', 'row');
    const main = el('div', 'row-main');
    const line = el('div', 'row-chip');
    line.append(chip(record.type, dnsChipClass(record.type)));
    line.append(el('span', 'row-value', record.value));
    main.append(line);
    main.append(el('span', 'row-meta', `${record.name} · TTL ${record.ttl}`));
    row.append(main);

    const copy = el('button', 'copy-btn', 'COPY');
    copy.type = 'button';
    copy.addEventListener('click', async (event) => {
      const ok = await copyText(`${record.type} ${record.name} ${record.value}`);
      flashButton(event.currentTarget, ok ? 'COPIED' : 'FAILED');
    });
    row.append(copy);
    return row;
  }));
}

function renderRecon(data, body) {
  reconCache = data;
  const secrets = data.secrets || { count: 0, matches: [] };
  const reveal = $('#reveal-secrets-btn');
  reveal.hidden = !secrets.matches.length;

  const grid = el('div', 'stat-grid');
  grid.append(statCard('HEADER GRADE', data.grade || '—', `${data.score ?? '—'} / 100`,
    data.grade === 'A' || data.grade === 'B' ? 'days-good' : 'days-warn'));
  grid.append(statCard('HTTP STATUS', String(data.status || '—'), 'ACTIVE TAB'));
  body.append(grid);
  body.append(keyValues([
    ['URL', data.url],
    ['ROBOTS.TXT', data.files && data.files.robots && data.files.robots.found ? 'FOUND' : 'MISSING'],
    ['SITEMAP.XML', data.files && data.files.sitemap && data.files.sitemap.found ? 'FOUND' : 'MISSING'],
    ['SECURITY.TXT', data.files && data.files.securityTxt && data.files.securityTxt.found ? 'FOUND' : 'MISSING']
  ]));

  if (Array.isArray(data.notes) && data.notes.length) {
    for (const note of data.notes) body.append(el('div', 'section-note', note));
  }

  if (data.files && data.files.securityTxt && data.files.securityTxt.contacts.length) {
    body.append(listCard('DISCLOSURE CONTACTS', data.files.securityTxt.contacts));
  }
  if (data.files && data.files.sitemap && data.files.sitemap.urls.length) {
    body.append(listCard('SITEMAP URLS (SAMPLE)', data.files.sitemap.urls));
  }

  if (Array.isArray(data.issues) && data.issues.length) {
    body.append(el('div', 'card-title', `${data.issues.length} HTTP / COOKIE ISSUES`));
    for (const issue of data.issues) {
      const card = el('div', 'finding');
      const head = el('div', 'finding-head');
      head.append(severityChip(issue.severity));
      head.append(el('span', 'finding-title', issue.title));
      card.append(head);
      card.append(el('div', 'finding-evidence', issue.detail));
      card.append(el('div', 'card-note', issue.recommendation));
      body.append(card);
    }
  }

  if (Array.isArray(data.cookies) && data.cookies.length) {
    body.append(listCard('COOKIES (VALUES REDACTED)',
      data.cookies.map((item) => `${item.name} · ${item.domain}${item.path || '/'} · ${[
        item.secure ? 'Secure' : 'No Secure',
        item.httpOnly ? 'HttpOnly' : 'No HttpOnly',
        item.sameSite ? `SameSite=${item.sameSite}` : 'No SameSite'
      ].join(' · ')}`)));
  }

  if (secrets.matches.length) {
    body.append(el('div', 'card-title', `${secrets.count} REDACTED SECRET PATTERN(S)`));
    for (const match of secrets.matches) {
      const row = el('div', 'row');
      const main = el('div', 'row-main');
      main.append(el('span', 'row-value', match.kind));
      main.append(el('span', 'row-meta', revealSecrets && match.value ? match.value : match.redacted));
      row.append(main);
      body.append(row);
    }
    body.append(el('div', 'section-note', 'Revealed values live only in this popup session; exports stay redacted.'));
  }
}

function reconLines() {
  if (!reconCache) return '';
  const data = reconCache;
  const lines = [
    `URL: ${data.url || ''}`,
    `GRADE: ${data.grade || ''} (${data.score ?? ''})`
  ];
  for (const issue of data.issues || []) lines.push(`${issue.severity.toUpperCase()}: ${issue.title} — ${issue.detail}`);
  for (const item of data.cookies || []) lines.push(`COOKIE: ${item.name} @ ${item.domain}${item.path || ''}`);
  return lines.join('\n');
}

function renderTech(data, body) {
  const categories = Array.isArray(data.categories) ? data.categories : [];
  const grid = el('div', 'stat-grid');
  grid.append(statCard('DETECTED', String(data.total || 0), 'PUBLIC CLUES'));
  const highCount = categories.reduce(
    (sum, category) => sum + (category.items || []).filter((item) => item.confidence === 'high').length,
    0
  );
  grid.append(statCard('HIGH CONFIDENCE', String(highCount), 'MULTI-SIGNAL'));
  body.append(grid);

  if (!categories.length) {
    body.append(statusCard('empty-state', 'NO TECHNOLOGIES DETECTED',
      'No distinct technologies could be identified from publicly available sources.'));
  } else {
    for (const category of categories) {
      const card = el('div', 'card');
      const head = el('div', 'finding-head');
      head.append(el('span', 'category-icon', category.icon || '•'));
      head.append(el('span', 'finding-title', `${category.label} (${(category.items || []).length})`));
      card.append(head);

      for (const item of category.items || []) {
        const row = el('div', 'tech-item');
        const main = el('div', 'row-main');
        const first = Array.isArray(item.evidence) ? item.evidence[0] : null;
        main.append(el('span', 'row-value', `${item.icon ? item.icon + ' ' : ''}${item.name}`));
        main.append(el('span', 'row-meta',
          `Version: ${item.version || 'Unknown'} · ${first ? first.source + ': ' + first.evidence : 'public clue'}`));
        row.append(main);
        row.append(el('span', `confidence ${item.confidence || 'low'}`, item.confidence || 'low'));
        card.append(row);
      }
      body.append(card);
    }
  }

  body.append(el('div', 'section-note',
    'Technology detection is based on publicly observable clues and may not be 100% accurate.'));
}

function techLines() {
  const section = state && state.sections && state.sections.tech;
  if (!section || !section.data) return '';
  const lines = [];
  for (const category of section.data.categories || []) {
    for (const item of category.items || []) {
      lines.push(`${item.name}\t${category.label}\tVersion: ${item.version || 'Unknown'}\tConfidence: ${item.confidence || 'low'}`);
    }
  }
  return lines.join('\n');
}

function providerSummary(provider) {
  if (provider.name === 'VirusTotal') {
    const stats = provider.stats || {};
    return `${stats.malicious || 0} malicious · ${stats.suspicious || 0} suspicious · reputation ${provider.reputation ?? '—'}`;
  }
  if (provider.name === 'urlscan.io') return `${provider.total || 0} scans in sample`;
  if (provider.name === 'AlienVault OTX') return `${provider.pulseCount || 0} pulses · reputation ${provider.reputation ?? '—'}`;
  if (provider.name === 'SecurityTrails') return `Created ${formatDate(provider.createdAt)} · rank ${provider.alexaRank ?? '—'}`;
  if (provider.name === 'HIBP') {
    const breached = (provider.emailResults || []).filter((item) => (item.breaches || []).length).length;
    return `${provider.emailCount || 0} emails checked · ${breached} breached`;
  }
  if (provider.name === 'GreyNoise') return `${provider.ipCount || 0} IPs checked`;
  return provider.status || '';
}

function renderIntel(data, body) {
  for (const provider of data.providers || []) {
    const card = el('div', 'card');
    const head = el('div', 'finding-head');
    head.append(el('span', `chip ${provider.status === 'ok' ? 'good' : 'bad'}`, provider.status || 'unknown'));
    head.append(el('span', 'finding-title', provider.name || 'Provider'));
    card.append(head);
    card.append(el('div', 'card-note', provider.message || providerSummary(provider)));
    if (provider.queryUrl) {
      const link = el('a', 'card-note', provider.queryUrl);
      link.href = provider.queryUrl;
      link.target = '_blank';
      link.rel = 'noreferrer';
      card.append(link);
    }
    body.append(card);
  }
  if (Array.isArray(data.notes) && data.notes.length) {
    for (const note of data.notes) body.append(el('div', 'section-note', note));
  }
}

function leakEvidence(item, { allowRaw = true } = {}) {
  if (allowRaw && item.type === 'secret' && revealSecrets && reconCache && Number.isInteger(item.secretIndex)) {
    const matches = (reconCache.secrets && reconCache.secrets.matches) || [];
    const match = matches[item.secretIndex];
    if (match && match.value) return match.value;
  }
  return item.evidence || '';
}

function renderLeaks(data, body) {
  leaksCache = Array.isArray(data.items) ? data.items : [];
  const filter = $('#leak-filter');
  filter.hidden = leaksCache.length === 0;

  const reveal = $('#reveal-leaks-btn');
  reveal.hidden = !((data.secrets || []).length);
  reveal.textContent = revealSecrets ? 'HIDE' : 'REVEAL';
  if ((data.secrets || []).length) {
    body.append(el('div', 'section-note',
      'Revealed values stay in this popup session. Copy and export always use redacted evidence.'));
  }

  const summary = data.summary || {};
  const grid = el('div', 'stat-grid');
  grid.append(statCard('LEAK INDICATORS', String(summary.total || leaksCache.length), 'TOTAL',
    summary.critical ? 'days-bad' : summary.high ? 'days-warn' : 'days-good'));
  grid.append(statCard('HIGH + CRITICAL', String((summary.high || 0) + (summary.critical || 0)), 'PRIORITY REVIEW'));
  body.append(grid);

  const countsRow = el('div', 'row-chip');
  for (const severity of ['critical', 'high', 'medium', 'low']) {
    countsRow.append(chip(`${severity} ${summary[severity] || 0}`,
      severity === 'critical' || severity === 'high' ? 'bad' : ''));
  }
  body.append(countsRow);

  if (!leaksCache.length) {
    body.append(statusCard('empty-state', 'NO LEAK INDICATORS',
      'Local checks found nothing. Enable optional providers in Options for broader coverage.'));
  } else {
    const rowsHost = el('div', 'rows-host');
    rowsHost.dataset.rows = 'leaks';
    body.append(rowsHost);
    renderLeaksFromCache();
  }

  if (Array.isArray(data.notes) && data.notes.length) {
    for (const note of data.notes) body.append(el('div', 'section-note', note));
  }
}

function renderLeaksFromCache() {
  const host = bodyFor('leaks').querySelector('[data-rows="leaks"]');
  if (!host) return;
  host.replaceChildren();

  const query = ($('#leak-filter').value || '').trim().toLowerCase();
  const visible = query
    ? leaksCache.filter((item) => `${item.type} ${item.title} ${item.evidence} ${item.source}`.toLowerCase().includes(query))
    : leaksCache;

  if (!visible.length) {
    host.append(statusCard('empty-state', 'NO MATCHES', 'No leak indicators match this filter.'));
    return;
  }

  appendLimitedRows(host, visible.map((item) => () => {
    const card = el('div', 'finding');
    const head = el('div', 'finding-head');
    head.append(severityChip(item.severity));
    head.append(chip(item.confidence || 'unknown'));
    head.append(el('span', 'finding-title', item.title || item.type));
    card.append(head);
    card.append(el('div', 'finding-evidence', leakEvidence(item)));
    card.append(el('div', 'card-note', `${item.type} · ${item.source || 'local analysis'}`));
    card.append(el('div', 'card-note', `OBSERVED: ${formatDateTime(item.fetchedAt) || formatDate(item.fetchedAt)}`));
    if (item.queryUrl) {
      const link = el('a', 'card-note', item.queryUrl);
      link.href = item.queryUrl;
      link.target = '_blank';
      link.rel = 'noreferrer';
      card.append(link);
    }
    if (item.recommendation) card.append(el('div', 'card-note', item.recommendation));
    const copy = el('button', 'copy-btn', 'COPY');
    copy.type = 'button';
    copy.addEventListener('click', async (event) => {
      const ok = await copyText(leakEvidence(item, { allowRaw: false }));
      flashButton(event.currentTarget, ok ? 'COPIED' : 'FAILED');
    });
    card.append(copy);
    return card;
  }));
}

function leakLines() {
  return leaksCache.map((item) => [
    String(item.severity || 'info').toUpperCase(),
    item.type,
    item.title,
    leakEvidence(item, { allowRaw: false }),
    item.source || ''
  ].join('\t')).join('\n');
}

function renderFindings(data, body) {
  findingsCache = Array.isArray(data.items) ? data.items : [];
  const counts = data.severityCounts || {};
  const grid = el('div', 'stat-grid');
  grid.append(statCard('RISK SCORE', `${data.score ?? 0}/100`, 'LOCAL ANALYSIS',
    data.score >= 70 ? 'days-bad' : data.score >= 40 ? 'days-warn' : 'days-good'));
  grid.append(statCard('FINDINGS', String(findingsCache.length), 'TOTAL'));
  body.append(grid);

  const countsRow = el('div', 'row-chip');
  for (const severity of ['critical', 'high', 'medium', 'low', 'info']) {
    countsRow.append(chip(`${severity} ${counts[severity] || 0}`, severity === 'critical' || severity === 'high' ? 'bad' : ''));
  }
  body.append(countsRow);

  if (!findingsCache.length) {
    body.append(statusCard('empty-state', 'NO FINDINGS', 'Run or retry the data sections to generate findings.'));
    return;
  }

  for (const finding of findingsCache) {
    const card = el('div', 'finding');
    const head = el('div', 'finding-head');
    head.append(severityChip(finding.severity));
    head.append(el('span', 'finding-title', finding.title));
    card.append(head);
    if (finding.evidence) card.append(el('div', 'finding-evidence', finding.evidence));
    card.append(el('div', 'card-note', `${finding.source || 'local analysis'} · ${finding.section}`));
    if (finding.queryUrl) {
      const link = el('a', 'card-note', finding.queryUrl);
      link.href = finding.queryUrl;
      link.target = '_blank';
      link.rel = 'noreferrer';
      card.append(link);
    }
    card.append(el('div', 'card-note', finding.recommendation));
    if (finding.tags.length || finding.analystNote) {
      card.append(el('div', 'card-note',
        `${finding.tags.join(', ')}${finding.analystNote ? ` · ${finding.analystNote}` : ''}`));
    }
    body.append(card);
  }
}

async function addWorkspaceNote() {
  const domain = currentDomain();
  const input = $('#note-input');
  const text = input.value.trim();
  if (!domain || !text) {
    setStatus('Enter a valid domain and a note first.');
    return;
  }
  currentWorkspace = await addNote(domain, text, [$('#note-tag-select').value].filter(Boolean));
  input.value = '';
  renderNotes();
  setStatus('Note saved locally.');
}

function renderNotes() {
  const host = $('#notes-host');
  host.replaceChildren();
  const notes = (currentWorkspace && currentWorkspace.notes) || [];
  if (!notes.length) {
    host.append(el('div', 'card-note', 'No notes for this domain.'));
    return;
  }
  for (const note of notes) {
    const row = el('div', 'note');
    const main = el('div', 'note-text');
    main.append(el('span', '', note.text));
    main.append(el('span', 'note-tag', ` ${(note.tags || []).join(', ')}`));
    row.append(main);
    const remove = el('button', 'copy-btn', '✕');
    remove.type = 'button';
    remove.title = 'Delete note';
    remove.addEventListener('click', async () => {
      const domain = currentDomain();
      if (!domain) return;
      currentWorkspace = await removeNote(domain, note.id);
      renderNotes();
    });
    row.append(remove);
    host.append(row);
  }
}

// ── Export ───────────────────────────────────────────────────────────
function exportFilename(extension) {
  const domain = state && state.domain && !state.domain.includes(' ')
    ? state.domain.replace(/[^a-z0-9.-]/gi, '_')
    : 'domain';
  return `chuckcrombo-${domain}-${new Date().toISOString().slice(0, 10)}.${extension}`;
}

async function download(blob, filename) {
  const url = URL.createObjectURL(blob);
  const fallback = () => {
    const anchor = document.createElement('a');
    anchor.href = url;
    anchor.download = filename;
    document.body.append(anchor);
    anchor.click();
    anchor.remove();
  };
  try {
    if (chrome.downloads && chrome.downloads.download) {
      await chrome.downloads.download({ url, filename, saveAs: false });
    } else {
      fallback();
    }
  } catch {
    fallback();
  }
  setTimeout(() => URL.revokeObjectURL(url), 10000);
}

async function currentReport() {
  if (!state) return null;
  const domain = currentDomain() || state.domain;
  const workspace = await getWorkspace(domain);
  currentWorkspace = workspace;
  return buildReport(state, workspace, { version: chrome.runtime.getManifest().version });
}

async function exportJson() {
  const report = await currentReport();
  if (!report) {
    setStatus('Run an investigation before exporting.');
    return;
  }
  download(new Blob([JSON.stringify(report, null, 2)], { type: 'application/json' }), exportFilename('json'));
  setStatus('JSON report downloaded.');
}

async function exportMarkdown() {
  const report = await currentReport();
  if (!report) {
    setStatus('Run an investigation before exporting.');
    return;
  }
  download(new Blob([buildMarkdown(report)], { type: 'text/markdown;charset=utf-8' }), exportFilename('md'));
  setStatus('Markdown report downloaded.');
}

const csvCell = (value) => `"${String(value == null ? '' : value).replace(/"/g, '""')}"`;

function exportCsv() {
  if (!state) {
    setStatus('Run an investigation before exporting.');
    return;
  }
  const rows = [['section', 'type', 'value', 'source'].map(csvCell).join(',')];
  const source = (key) => {
    const section = state.sections[key];
    return section && section.source ? section.source : '';
  };

  const timeline = state.sections.timeline && state.sections.timeline.data;
  if (timeline) {
    for (const [key, label] of [
      ['created', 'creation date'], ['expires', 'expiration date'],
      ['daysRemaining', 'days remaining'], ['registrar', 'registrar']
    ]) {
      if (timeline[key] != null) rows.push(['timeline', label, timeline[key], source('timeline')].map(csvCell).join(','));
    }
    if (timeline.history) {
      rows.push(['timeline', 'first archived', timeline.history.firstArchived || '', 'Wayback Machine'].map(csvCell).join(','));
      rows.push(['timeline', 'last archived', timeline.history.lastArchived || '', 'Wayback Machine'].map(csvCell).join(','));
      for (const endpoint of timeline.history.endpoints || []) {
        rows.push(['timeline', 'archived endpoint', endpoint.url, 'Wayback Machine'].map(csvCell).join(','));
      }
    }
  }

  const emails = state.sections.emails && state.sections.emails.data;
  if (emails && Array.isArray(emails.emails)) {
    for (const item of emails.emails) {
      rows.push(['emails', item.source || 'email', item.email, source('emails')].map(csvCell).join(','));
    }
  }

  const subdomains = state.sections.subdomains && state.sections.subdomains.data;
  if (subdomains && Array.isArray(subdomains.subdomains)) {
    for (const name of subdomains.subdomains) {
      rows.push(['subdomains', 'host', name, source('subdomains')].map(csvCell).join(','));
    }
  }

  const dns = state.sections.dns && state.sections.dns.data;
  if (dns && Array.isArray(dns.records)) {
    for (const record of dns.records) {
      rows.push(['dns', record.type, `${record.name} ${record.value}`, source('dns')].map(csvCell).join(','));
    }
  }

  const recon = state.sections.recon && state.sections.recon.data;
  if (recon) {
    for (const issue of recon.issues || []) {
      rows.push(['recon', issue.severity, `${issue.title} — ${issue.detail}`, source('recon')].map(csvCell).join(','));
    }
    for (const item of recon.cookies || []) {
      rows.push(['recon', 'cookie', `${item.name} @ ${item.domain}${item.path || ''}`, source('recon')].map(csvCell).join(','));
    }
  }

  const intel = state.sections.intel && state.sections.intel.data;
  if (intel && Array.isArray(intel.providers)) {
    for (const provider of intel.providers) {
      rows.push(['intel', provider.name, providerSummary(provider), source('intel')].map(csvCell).join(','));
    }
  }

  const leaks = state.sections.leaks && state.sections.leaks.data;
  if (leaks && Array.isArray(leaks.items)) {
    for (const item of leaks.items) {
      rows.push(['leaks', item.type, `${item.title} — ${item.evidence}`, item.source || ''].map(csvCell).join(','));
    }
  }

  const findings = state.sections.findings && state.sections.findings.data;
  if (findings && Array.isArray(findings.items)) {
    for (const finding of findings.items) {
      rows.push(['findings', finding.severity, `${finding.title} — ${finding.evidence}`, finding.source || ''].map(csvCell).join(','));
    }
  }

  for (const note of (currentWorkspace && currentWorkspace.notes) || []) {
    rows.push(['notes', (note.tags || []).join(' '), note.text, 'local workspace'].map(csvCell).join(','));
  }

  download(new Blob([rows.join('\r\n')], { type: 'text/csv;charset=utf-8' }), exportFilename('csv'));
  setStatus('CSV report downloaded.');
}

async function copyText(text) {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    const textarea = document.createElement('textarea');
    textarea.value = text;
    textarea.style.position = 'fixed';
    textarea.style.opacity = '0';
    document.body.append(textarea);
    textarea.select();
    let ok = false;
    try { ok = document.execCommand('copy'); } catch { ok = false; }
    textarea.remove();
    return ok;
  }
}

function flashButton(button, label) {
  const original = button.textContent;
  button.textContent = label;
  setTimeout(() => { button.textContent = original; }, 1200);
}
