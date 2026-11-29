// This function is serialised by chrome.scripting.executeScript and injected
// into the active tab. It must stay self-contained: no imports and no closes
// over module-level variables. Pass everything it needs through `args`.

export async function scrapePageEmails({ domain }) {
  const EMAIL_RE = /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g;
  const FILE_RE = /\.(png|jpe?g|gif|svg|webp|css|js|mjs|woff2?|ttf|ico)$/i;
  const PLACEHOLDERS = new Set([
    'example.com', 'domain.com', 'email.com', 'yourdomain.com',
    'company.com', 'test.com', 'yoursite.com'
  ]);

  const found = new Map();

  function add(rawEmail, source) {
    let email = String(rawEmail || '').trim().toLowerCase();
    email = email.replace(/[),.;:>]+$/, '');
    if (!EMAIL_RE.test(email)) return;
    EMAIL_RE.lastIndex = 0;
    if (email.length > 120 || FILE_RE.test(email)) return;
    const at = email.lastIndexOf('@');
    if (at < 1) return;
    const host = email.slice(at + 1);
    if (PLACEHOLDERS.has(host)) return;
    if (!found.has(email)) {
      found.set(email, {
        email,
        source,
        onDomain: host === domain || host.endsWith('.' + domain)
      });
    }
  }

  function scan(text, source) {
    const matches = String(text || '').match(EMAIL_RE);
    EMAIL_RE.lastIndex = 0;
    if (!matches) return;
    for (const match of matches) add(match, source);
  }

  // 1. mailto: links on the current page.
  for (const anchor of document.querySelectorAll('a[href^="mailto:" i]')) {
    const href = anchor.getAttribute('href') || '';
    const address = decodeURIComponent(href.replace(/^mailto:/i, '').split('?')[0]);
    add(address, 'mailto link');
  }

  // 2. Visible page text.
  scan(document.body ? document.body.innerText : '', 'page text');

  // 3. Common contact pages plus any contact-ish links discovered on the page.
  const paths = new Set([
    '/contact', '/contact-us', '/contact.html', '/about', '/about-us',
    '/team', '/impressum', '/support', '/legal'
  ]);
  for (const anchor of document.querySelectorAll('a[href]')) {
    try {
      const url = new URL(anchor.getAttribute('href'), location.href);
      if (url.origin === location.origin && /(contact|about|team|impressum|support)/i.test(url.pathname)) {
        paths.add(url.pathname + url.search);
      }
    } catch {
      // Ignore malformed hrefs.
    }
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 7000);
  try {
    await Promise.allSettled(
      [...paths].slice(0, 9).map(async (path) => {
        const response = await fetch(path, { signal: controller.signal, credentials: 'omit' });
        if (!response.ok) return;
        const html = await response.text();
        scan(html.replace(/<script[\s\S]*?<\/script>/gi, ' ').replace(/<[^>]+>/g, ' '), 'linked page');
      })
    );
  } catch {
    // A blocked/aborted candidate page should not fail the whole lookup.
  } finally {
    clearTimeout(timer);
  }

  return [...found.values()]
    .sort((a, b) => Number(b.onDomain) - Number(a.onDomain))
    .slice(0, 50);
}
