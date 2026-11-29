// Authorized active-tab recon. Page reads run in the tab; nothing is uploaded
// anywhere. Results are cached for 15 minutes, but secret patterns are not.

import { gradeHeaders, scoreIssues } from './httpAudit.js';
import { pageAudit } from './pageAudit.js';
import { readCache, writeCache } from './store.js';

const TTL = 15 * 60 * 1000;

function section(status, source, data, message = '') {
  return { status, source, data, message, fetchedAt: Date.now() };
}

function clone(value) {
  return value == null ? value : JSON.parse(JSON.stringify(value));
}

async function cookiesFor(domain) {
  if (!chrome.cookies || !chrome.cookies.getAll) return { cookies: [], note: 'Cookies API unavailable.' };
  try {
    const found = await chrome.cookies.getAll({ domain });
    return {
      cookies: found
        .filter((cookie) => cookie.domain === domain || cookie.domain.endsWith(`.${domain}`))
        .map((cookie) => ({
          name: cookie.name,
          domain: cookie.domain,
          path: cookie.path,
          secure: Boolean(cookie.secure),
          httpOnly: Boolean(cookie.httpOnly),
          sameSite: cookie.sameSite || null,
          expiry: cookie.expirationDate ? new Date(cookie.expirationDate * 1000).toISOString() : null,
          value: '••••••••'
        })),
      note: ''
    };
  } catch {
    return { cookies: [], note: 'Cookies could not be read; site access may be required.' };
  }
}

function cookieIssues(cookies) {
  const issues = [];
  for (const cookie of cookies) {
    if (!cookie.secure) {
      issues.push({
        id: `cookie-${cookie.name}-secure`,
        title: `Cookie not marked Secure: ${cookie.name}`,
        severity: 'medium',
        detail: `${cookie.domain}${cookie.path || '/'} is missing the Secure flag.`,
        recommendation: 'Set Secure on cookies used over HTTPS.'
      });
    }
    if (!cookie.httpOnly) {
      issues.push({
        id: `cookie-${cookie.name}-httponly`,
        title: `Cookie readable by JavaScript: ${cookie.name}`,
        severity: 'low',
        detail: 'The HttpOnly flag is not set.',
        recommendation: 'Set HttpOnly for session and authentication cookies.'
      });
    }
    if ((!cookie.sameSite || /none/i.test(cookie.sameSite)) && !cookie.secure) {
      issues.push({
        id: `cookie-${cookie.name}-samesite`,
        title: `Cookie SameSite policy is weak: ${cookie.name}`,
        severity: 'medium',
        detail: `SameSite=${cookie.sameSite || 'unspecified'} without Secure.`,
        recommendation: 'Use SameSite=Lax or Strict, or SameSite=None with Secure.'
      });
    }
  }
  return issues;
}

export async function getPageRecon(domain, settings, tabId, {
  force = false,
  authorized = false,
  tabUrl = null
} = {}) {
  if (!force) {
    const cached = await readCache('recon', domain);
    if (cached) return { ...cached, cached: true };
  }

  if (!tabId || !authorized) {
    return section('empty', 'ACTIVE-TAB RECON', null,
      tabId
        ? 'Authorize this domain in the popup to enable active-tab checks.'
        : 'Active checks require this domain to be the active tab and to be authorized.');
  }

  const notes = [];
  const includeSecrets = Boolean(settings && settings.recon && settings.recon.includeSecrets);
  const exposureChecks = settings && settings.recon
    ? settings.recon.exposureChecks !== false
    : true;
  let page;
  try {
    const injection = await chrome.scripting.executeScript({
      target: { tabId },
      func: pageAudit,
      args: [{ includeSecrets, includeExposureChecks: exposureChecks }]
    });
    page = injection && injection[0] && injection[0].result ? injection[0].result : null;
    if (!page) throw new Error('No page result');
  } catch {
    return section('error', 'Active tab', null,
      'Could not read this page. Try a normal http(s) site and ensure site access is allowed.');
  }

  const { cookies, note: cookieNote } = await cookiesFor(domain);
  if (cookieNote) notes.push(cookieNote);
  notes.push(...(Array.isArray(page.notes) ? page.notes : []));

  const scored = gradeHeaders(page.headers || {});
  const issues = [...scored.issues, ...cookieIssues(cookies)];
  const final = scoreIssues(issues, page.headers || {});

  const data = {
    url: page.url || tabUrl,
    status: page.status || 0,
    headers: page.headers || {},
    grade: final.grade,
    score: final.score,
    issues,
    cookies,
    files: page.files || {},
    secrets: {
      count: page.secrets && page.secrets.count ? page.secrets.count : 0,
      matches: page.secrets && Array.isArray(page.secrets.matches) ? page.secrets.matches : []
    },
    exposedFiles: Array.isArray(page.exposedFiles) ? page.exposedFiles : [],
    notes,
    evidence: {
      source: 'active tab',
      url: page.url || tabUrl,
      fetchedAt: Date.now()
    }
  };

  const result = section('ok', cookies.length ? 'Active tab + Cookies API' : 'Active tab', data);
  const cacheCopy = clone(result);
  cacheCopy.data.secrets.matches = cacheCopy.data.secrets.matches.map((match) => ({
    kind: match.kind,
    where: match.where,
    redacted: match.redacted
  }));
  await writeCache('recon', domain, cacheCopy, TTL);
  return result;
}
