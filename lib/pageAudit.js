// Injected into the active tab with chrome.scripting.executeScript({ func }).
// This function must stay self-contained: no imports, no outer variables.
// It only reads the current page; it never sends page content anywhere.

export async function pageAudit({ includeSecrets = false, includeExposureChecks = false } = {}) {
  const notes = [];
  const headers = {};
  let status = 0;
  let finalUrl = location.href;

  try {
    const response = await fetch(location.href, {
      cache: 'no-store',
      credentials: 'same-origin'
    });
    status = response.status;
    finalUrl = response.url || location.href;
    response.headers.forEach((value, key) => { headers[key.toLowerCase()] = value; });
  } catch (error) {
    notes.push('Could not read the document response headers; showing DOM-only results.');
  }

  async function fetchText(path) {
    try {
      const response = await fetch(new URL(path, location.origin).href, {
        cache: 'no-store',
        credentials: 'same-origin'
      });
      if (!response.ok) return null;
      return (await response.text()).slice(0, 80000);
    } catch {
      return null;
    }
  }

  const [robotsTxt, sitemapXml, securityTxt] = await Promise.all([
    fetchText('/robots.txt'),
    fetchText('/sitemap.xml'),
    fetchText('/.well-known/security.txt')
  ]);

  const sitemapUrls = sitemapXml
    ? [...sitemapXml.matchAll(/<loc>\s*([^<]+?)\s*<\/loc>/gi)].map((match) => match[1]).slice(0, 100)
    : [];
  const securityContacts = securityTxt
    ? [...new Set([...securityTxt.matchAll(/mailto:([^\s<>"']+)/gi)].map((match) => match[1]))].slice(0, 20)
    : [];

  function redact(value) {
    const text = String(value || '');
    if (text.length <= 8) return '••••••••';
    return `${text.slice(0, 4)}${'•'.repeat(Math.min(16, text.length - 4))}`;
  }

  function isPlaceholder(value) {
    const text = String(value || '').trim().toLowerCase();
    if (!text || text.length < 4) return true;
    if (/^(?:your[_-]?[a-z_]+|example|sample|dummy|placeholder|changeme|change_me|test|todo|none|null)$/.test(text)) return true;
    if (/x{4,}|0{6,}|\*{4,}/.test(text)) return true;
    return /^(?:abcdef|aaaaaa|123456|password|passwd|secret|token)$/.test(text);
  }

  function entropy(value) {
    const counts = {};
    const text = String(value || '');
    for (const char of text) counts[char] = (counts[char] || 0) + 1;
    let result = 0;
    for (const char of Object.keys(counts)) {
      const probability = counts[char] / text.length;
      result -= probability * Math.log2(probability);
    }
    return result;
  }

  const secretMatches = [];
  if (includeSecrets) {
    const html = document.documentElement.outerHTML.slice(0, 200000);
    const patterns = [
      { id: 'aws', kind: 'AWS access key', regex: /\bAKIA[0-9A-Z]{16}\b/g, confidence: 'high' },
      { id: 'google', kind: 'Google API key', regex: /\bAIza[0-9A-Za-z_-]{35}\b/g, confidence: 'high' },
      { id: 'github', kind: 'GitHub token', regex: /\bgh[pousr]_[A-Za-z0-9]{20,}\b/g, confidence: 'high' },
      { id: 'openai', kind: 'OpenAI key', regex: /\bsk-[A-Za-z0-9_-]{20,}\b/g, confidence: 'high' },
      { id: 'stripe', kind: 'Stripe live key', regex: /\bsk_live_[A-Za-z0-9]{20,}\b/g, confidence: 'high' },
      { id: 'slack', kind: 'Slack token', regex: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g, confidence: 'high' },
      { id: 'jwt', kind: 'JWT', regex: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g, confidence: 'medium' },
      {
        id: 'assignment',
        kind: 'password literal',
        regex: /\b(?:password|passwd|secret|api[_-]?key|access[_-]?token)\s*[:=]\s*["']([^"']{4,120})["']/gi,
        capture: 1,
        confidence: 'low'
      }
    ];
    const seen = new Set();
    for (const pattern of patterns) {
      if (secretMatches.length >= 40) break;
      for (const match of html.matchAll(pattern.regex)) {
        const value = pattern.capture ? String(match[pattern.capture] || '') : match[0];
        if (!value || isPlaceholder(value) || seen.has(value)) continue;
        seen.add(value);
        let confidence = pattern.confidence;
        if (pattern.capture) {
          if (entropy(value) >= 3.2 && value.length >= 10) confidence = 'medium';
          else if (value.length < 8) continue;
        }
        const index = pattern.capture
          ? match.index + match[0].indexOf(value)
          : match.index;
        const context = html.slice(Math.max(0, index - 60), index + value.length + 60)
          .replace(value, redact(value))
          .replace(/\s+/g, ' ')
          .slice(0, 180);
        secretMatches.push({
          id: pattern.id,
          kind: pattern.kind,
          where: 'page source',
          confidence,
          redacted: redact(value),
          context,
          value
        });
        if (secretMatches.length >= 40) break;
      }
    }
  }

  const exposurePaths = [
    { path: '/.env', kind: 'environment config', signature: /(?:^|[\n\r])\s*[A-Z][A-Z0-9_]*\s*=/, confidence: 'high' },
    { path: '/.git/config', kind: 'git repository config', signature: /\[core\]|repositoryformatversion/i, confidence: 'high' },
    { path: '/.DS_Store', kind: 'macOS directory metadata', signature: /Bud1/, confidence: 'medium' },
    { path: '/backup.zip', kind: 'backup archive', signature: /PK\u0003\u0004/, confidence: 'high' },
    { path: '/phpinfo.php', kind: 'PHP information page', signature: /phpinfo\s*\(|PHP Version/i, confidence: 'high' },
    { path: '/admin/', kind: 'admin interface', signature: /(?:password|login|admin)/i, confidence: 'low' }
  ];

  async function checkExposure(target) {
    const url = new URL(target.path, location.origin).href;
    try {
      const response = await fetch(url, { cache: 'no-store', credentials: 'same-origin' });
      if (!response.ok) return null;
      const contentType = String(response.headers.get('content-type') || '').slice(0, 120);
      let bytes = new Uint8Array(0);
      if (response.body && response.body.getReader) {
        const reader = response.body.getReader();
        const chunk = await reader.read();
        bytes = chunk.value || new Uint8Array(0);
        await reader.cancel();
      } else {
        const buffer = await response.arrayBuffer();
        bytes = new Uint8Array(buffer).slice(0, 4096);
      }
      let sample = '';
      for (const byte of bytes.slice(0, 4096)) sample += String.fromCharCode(byte);
      if (!target.signature.test(sample)) return null;
      return {
        path: target.path,
        url,
        status: response.status,
        contentType,
        kind: target.kind,
        confidence: target.confidence,
        note: 'Same-origin allowlist check; response body was not uploaded.'
      };
    } catch {
      return null;
    }
  }

  const exposedFiles = includeExposureChecks
    ? (await Promise.all(exposurePaths.map(checkExposure))).filter(Boolean).slice(0, 20)
    : [];

  const cookies = [];
  try {
    for (const part of document.cookie.split(';')) {
      const index = part.indexOf('=');
      if (index < 0) continue;
      cookies.push({
        name: part.slice(0, index).trim(),
        value: '••••••••',
        secure: /^https:$/i.test(location.protocol),
        httpOnly: false,
        sameSite: null,
        note: 'Visible to JavaScript; HttpOnly cookies require the Cookies API.'
      });
    }
  } catch {
    notes.push('Could not read document.cookie.');
  }
  if (includeExposureChecks) {
    notes.push('Exposed-file checks used a six-path same-origin allowlist; no scanning or crawling was performed.');
  }

  return {
    url: finalUrl,
    status,
    headers,
    files: {
      robots: { found: robotsTxt != null, lines: robotsTxt ? robotsTxt.split(/\r?\n/).slice(0, 80) : [] },
      sitemap: { found: sitemapXml != null, urls: sitemapUrls },
      securityTxt: { found: securityTxt != null, contacts: securityContacts }
    },
    secrets: { count: secretMatches.length, matches: secretMatches },
    exposedFiles,
    cookies,
    notes
  };
}
