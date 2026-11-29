// Pure scoring logic for HTTP response headers. No network access.

const ISSUE = (id, title, severity, detail, recommendation) => ({
  id, title, severity, detail, recommendation
});

export function gradeHeaders(rawHeaders = {}) {
  const headers = Object.fromEntries(
    Object.entries(rawHeaders || {}).map(([key, value]) => [String(key).toLowerCase(), String(value)])
  );
  const issues = [];
  const csp = headers['content-security-policy'] || '';
  const hsts = headers['strict-transport-security'] || '';
  const xfo = headers['x-frame-options'] || '';
  const xcto = headers['x-content-type-options'] || '';
  const referrer = headers['referrer-policy'] || '';
  const permissions = headers['permissions-policy'] || headers['feature-policy'] || '';
  const coop = headers['cross-origin-opener-policy'] || '';
  const coep = headers['cross-origin-embedder-policy'] || '';

  if (!csp) {
    issues.push(ISSUE('csp-missing', 'Content-Security-Policy missing', 'high',
      'No CSP header was returned.', 'Add a restrictive CSP with default-src and script-src.'));
  } else {
    if (/unsafe-inline|\*/i.test(csp)) {
      issues.push(ISSUE('csp-weak', 'Content-Security-Policy is permissive', 'medium',
        'CSP contains unsafe-inline or a wildcard source.', 'Use nonces/hashes and remove wildcard sources.'));
    }
    if (!/default-src/i.test(csp)) {
      issues.push(ISSUE('csp-no-default', 'CSP has no default-src', 'low',
        'Fallback directive default-src is absent.', 'Add default-src as a fallback policy.'));
    }
  }

  if (!hsts) {
    issues.push(ISSUE('hsts-missing', 'HSTS missing', 'high',
      'No Strict-Transport-Security header was returned.',
      'Send Strict-Transport-Security with a long max-age.'));
  } else {
    const match = /max-age\s*=\s*(\d+)/i.exec(hsts);
    const maxAge = match ? Number(match[1]) : 0;
    if (maxAge < 15552000) {
      issues.push(ISSUE('hsts-short', 'HSTS max-age is short', 'medium',
        `max-age=${maxAge} is below the recommended 15552000 seconds.`,
        'Increase HSTS max-age to at least 180 days.'));
    }
    if (!/includesubdomains/i.test(hsts)) {
      issues.push(ISSUE('hsts-no-subdomains', 'HSTS does not include subdomains', 'low',
        'includeSubDomains directive is absent.', 'Add includeSubDomains where safe.'));
    }
  }

  if (!xfo && !/frame-ancestors/i.test(csp)) {
    issues.push(ISSUE('framing-unprotected', 'Clickjacking protection missing', 'medium',
      'Neither X-Frame-Options nor CSP frame-ancestors was found.',
      'Send X-Frame-Options: DENY or SAMEORIGIN, or use frame-ancestors.'));
  }

  if (!/nosniff/i.test(xcto)) {
    issues.push(ISSUE('nosniff-missing', 'X-Content-Type-Options missing', 'low',
      'No X-Content-Type-Options: nosniff header was found.',
      'Send X-Content-Type-Options: nosniff to prevent MIME sniffing.'));
  }

  if (!referrer || /unsafe-url|no-referrer-when-downgrade/i.test(referrer)) {
    issues.push(ISSUE('referrer-weak', 'Referrer-Policy missing or weak', 'low',
      `Referrer-Policy was '${referrer || 'absent'}'.`,
      'Use strict-origin-when-cross-origin or no-referrer.'));
  }

  if (!permissions) {
    issues.push(ISSUE('permissions-missing', 'Permissions-Policy missing', 'low',
      'No Permissions-Policy header was found.',
      'Declare allowed features such as camera=(), microphone=(), geolocation=().'));
  }

  if (!coop || !coep) {
    issues.push(ISSUE('isolation-missing', 'Cross-origin isolation not declared', 'info',
      'COOP and/or COEP headers are absent.',
      'Consider COOP/COEP if the application needs cross-origin isolation.'));
  }

  if (headers.server || headers['x-powered-by']) {
    issues.push(ISSUE('server-disclosure', 'Server technology disclosed', 'info',
      `Server: ${headers.server || '—'}, X-Powered-By: ${headers['x-powered-by'] || '—'}`,
      'Remove or genericize server-identifying headers where practical.'));
  }

  return scoreIssues(issues, headers);
}

const SEVERITY_WEIGHTS = { critical: 30, high: 20, medium: 10, low: 4, info: 0 };

export function scoreIssues(issues = [], headers = {}) {
  const deductions = issues.reduce(
    (total, issue) => total + (SEVERITY_WEIGHTS[issue.severity] || 0),
    0
  );
  const score = Math.max(0, 100 - deductions);
  const grade = score >= 90 ? 'A' : score >= 75 ? 'B' : score >= 60 ? 'C' : score >= 40 ? 'D' : 'F';
  return { grade, score, issues, headers };
}
