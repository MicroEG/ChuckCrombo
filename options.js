import { getSettings, setSettings } from './lib/store.js';

// Keys are entered here and stored in chrome.storage.local. Providers in
// lib/providers.js, lib/intel.js and lib/leaks.js read them at investigation time.
// Keyed providers require their own opt-in checkbox to be enabled.

const $ = (selector) => document.querySelector(selector);

const KEY_FIELDS = {
  tombaKey: '#tomba-key',
  tombaSecret: '#tomba-secret',
  whoisfreaksKey: '#whoisfreaks-key',
  virusTotalKey: '#vt-key',
  urlscanKey: '#urlscan-key',
  otxKey: '#otx-key',
  securityTrailsKey: '#st-key',
  greyNoiseKey: '#gn-key',
  hibpKey: '#hibp-key',
  githubToken: '#github-key'
};

const INTEL_FIELDS = {
  enableVirusTotal: '#enable-vt',
  enableUrlscan: '#enable-urlscan',
  enableOtx: '#enable-otx',
  enableSecurityTrails: '#enable-st',
  enableGreynoise: '#enable-gn',
  enableHibp: '#enable-hibp',
  enableHibpDomain: '#enable-hibp-domain',
  enableGithubCode: '#enable-github',
  consentHibp: '#consent-hibp'
};

const KEY_REQUIREMENTS = [
  { label: 'VirusTotal', optIn: 'enableVirusTotal', key: 'virusTotalKey' },
  { label: 'urlscan.io', optIn: 'enableUrlscan', key: 'urlscanKey' },
  { label: 'OTX', optIn: 'enableOtx', key: 'otxKey' },
  { label: 'SecurityTrails', optIn: 'enableSecurityTrails', key: 'securityTrailsKey' },
  { label: 'GreyNoise', optIn: 'enableGreynoise', key: 'greyNoiseKey' },
  { label: 'HIBP', optIn: 'enableHibp', key: 'hibpKey' },
  { label: 'HIBP domain', optIn: 'enableHibpDomain', key: 'hibpKey' },
  { label: 'GitHub', optIn: 'enableGithubCode', key: 'githubToken' }
];

document.addEventListener('DOMContentLoaded', load);

async function load() {
  const settings = await getSettings();
  for (const [key, selector] of Object.entries(KEY_FIELDS)) {
    $(selector).value = settings.keys[key] || '';
  }
  for (const [key, selector] of Object.entries(INTEL_FIELDS)) {
    $(selector).checked = Boolean(settings.intel[key]);
  }
  $('#include-secrets').checked = Boolean(settings.recon.includeSecrets);
  $('#exposure-checks').checked = settings.recon.exposureChecks !== false;
  $('#check-updates').checked = settings.updateCheck !== false;
  $('#theme-select').value = settings.theme || 'light';
  document.documentElement.dataset.theme = settings.theme || 'light';

  $('#settings-form').addEventListener('submit', save);
  $('#clear-btn').addEventListener('click', clearKeys);
  document.querySelectorAll('[data-toggle]').forEach((button) => {
    button.addEventListener('click', () => toggleVisibility(button.dataset.toggle, button));
  });
  document.querySelectorAll('#settings-form input[type="checkbox"]').forEach((input) => {
    input.addEventListener('change', () => validateOptions());
  });
  validateOptions();
}

function validateOptions() {
  const missing = [];
  const mark = (selector, invalid) => {
    const row = $(selector).closest('.field-row');
    if (row) row.classList.toggle('invalid', invalid);
  };

  for (const requirement of KEY_REQUIREMENTS) {
    const enabled = $(INTEL_FIELDS[requirement.optIn]).checked;
    const keyPresent = Boolean($(KEY_FIELDS[requirement.key]).value.trim());
    mark(KEY_FIELDS[requirement.key], enabled && !keyPresent);
    if (enabled && !keyPresent) missing.push(requirement.label);
  }

  const tombaKey = $('#tomba-key').value.trim();
  const tombaSecret = $('#tomba-secret').value.trim();
  mark('#tomba-secret', Boolean(tombaKey) && !tombaSecret);
  if (tombaKey && !tombaSecret) missing.push('Tomba secret');

  return [...new Set(missing)];
}

async function save(event) {
  event.preventDefault();
  const settings = await getSettings();
  const keys = {};
  for (const [key, selector] of Object.entries(KEY_FIELDS)) {
    keys[key] = $(selector).value.trim();
  }
  const intel = {};
  for (const [key, selector] of Object.entries(INTEL_FIELDS)) {
    intel[key] = $(selector).checked;
  }
  settings.keys = keys;
  settings.intel = intel;
  settings.recon = {
    includeSecrets: $('#include-secrets').checked,
    exposureChecks: $('#exposure-checks').checked
  };
  settings.updateCheck = $('#check-updates').checked;
  settings.theme = $('#theme-select').value;
  await setSettings(settings);
  document.documentElement.dataset.theme = settings.theme;
  const missing = validateOptions();
  if (missing.length) {
    setStatus(`SAVED. Missing keys for: ${missing.join(', ')}. Those providers stay disabled.`, 'warn');
  } else {
    setStatus('SAVED. Keys and opt-ins stay in this browser profile only.', 'good');
  }
}

async function clearKeys() {
  const settings = await getSettings();
  const emptyKeys = {};
  for (const key of Object.keys(KEY_FIELDS)) emptyKeys[key] = '';
  settings.keys = emptyKeys;
  for (const key of Object.keys(INTEL_FIELDS)) settings.intel[key] = false;
  settings.recon = { includeSecrets: false, exposureChecks: true };
  await setSettings(settings);
  for (const selector of Object.values(KEY_FIELDS)) $(selector).value = '';
  for (const selector of Object.values(INTEL_FIELDS)) $(selector).checked = false;
  $('#include-secrets').checked = false;
  $('#exposure-checks').checked = true;
  validateOptions();
  setStatus('KEYS AND OPT-INS CLEARED. Keyless providers will be used.', 'good');
}

function toggleVisibility(id, button) {
  const field = document.getElementById(id);
  const showing = field.type === 'text';
  field.type = showing ? 'password' : 'text';
  button.textContent = showing ? 'SHOW' : 'HIDE';
}

function setStatus(message, tone) {
  const status = $('#status');
  status.textContent = message;
  status.dataset.tone = tone || (message.includes('Missing') ? 'warn' : 'good');
}
