// URL / typed-input → registrable domain (eTLD+1), using the public suffix list.
// Internal hosts, IP addresses and browser-internal pages are rejected.

import { PSL_EXACT, PSL_EXCEPTIONS, PSL_WILDCARD } from './public_suffixes.js';

const BLOCKED_SUFFIXES = [
  '.localhost', '.local', '.internal', '.home.arpa', '.test',
  '.example', '.invalid', '.localdomain'
];

function isIpAddress(hostname) {
  if (hostname.includes(':')) return true; // IPv6 literal
  return /^\d{1,3}(\.\d{1,3}){3}$/.test(hostname);
}

function isPrivateIp(hostname) {
  if (!/^\d{1,3}(\.\d{1,3}){3}$/.test(hostname)) return false;
  const p = hostname.split('.').map(Number);
  if (p.some((n) => n > 255)) return true;
  return (
    p[0] === 10 ||
    p[0] === 127 ||
    (p[0] === 172 && p[1] >= 16 && p[1] <= 31) ||
    (p[0] === 192 && p[1] === 168) ||
    (p[0] === 169 && p[1] === 254) ||
    p[0] === 0
  );
}

function cleanHostname(hostname) {
  return String(hostname || '').replace(/\.$/, '').toLowerCase();
}

function isInvestigableHostname(hostname) {
  if (!hostname || hostname === 'localhost') return false;
  if (!/^[a-z0-9.-]+$/.test(hostname) || hostname.includes('..')) return false;
  if (hostname.length > 253 || hostname.split('.').some((label) => !label || label.length > 63)) return false;
  if (isIpAddress(hostname) || isPrivateIp(hostname)) return false;
  if (BLOCKED_SUFFIXES.some((suffix) => hostname.endsWith(suffix))) return false;
  return true;
}

/**
 * Reduce a hostname to its registrable domain using the Public Suffix List.
 * Handles exact rules, wildcard rules (*.ck) and exceptions (!www.ck).
 */
export function toRegistrableDomain(hostname) {
  const labels = cleanHostname(hostname).split('.').filter(Boolean);
  if (labels.length < 2) return null;

  const lastTwo = labels.slice(-2).join('.');
  if (PSL_EXCEPTIONS.has(lastTwo)) return lastTwo;

  for (let i = 0; i < labels.length; i += 1) {
    const candidate = labels.slice(i).join('.');
    const exact = PSL_EXACT.has(candidate);
    const wildcardBase = i < labels.length - 1 ? labels.slice(i + 1).join('.') : '';
    const wildcard = wildcardBase !== '' && PSL_WILDCARD.has(wildcardBase);
    if (exact || wildcard) {
      return labels.slice(Math.max(0, i - 1)).join('.');
    }
  }

  // Unknown suffix: fall back to the last two labels.
  return lastTwo;
}

/** @param {string} url A tab URL. */
export function getInvestigableDomain(url) {
  let parsed;
  try {
    parsed = new URL(url);
  } catch {
    return null;
  }
  if (!['http:', 'https:'].includes(parsed.protocol)) return null;

  const hostname = cleanHostname(parsed.hostname);
  if (!isInvestigableHostname(hostname)) return null;
  return toRegistrableDomain(hostname);
}

/** Accepts `example.com`, `www.example.com/path`, or a full http(s) URL. */
export function getInvestigableDomainFromInput(text) {
  const raw = String(text || '').trim();
  if (!raw) return null;
  const candidate = /^https?:\/\//i.test(raw) ? raw : `https://${raw}`;
  return getInvestigableDomain(candidate);
}
