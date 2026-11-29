// Injected into the active tab with chrome.scripting.executeScript({ func }).
// Self-contained: no imports, no outer variables, no page JS execution.
// Fingerprint rules arrive as plain serializable data in args.

export async function techAudit({ fingerprints = [], cookieNames = [] } = {}) {
  const GLOBAL_KEYS = [
    'jQuery', 'React', 'Vue', 'angular', '__NEXT_DATA__', '__NUXT__',
    'gtag', 'ga', 'dataLayer', 'hj', 'Shopify', 'Drupal',
    'Ember', 'Backbone', 'MooTools', 'dojo', 'Polymer', 'Redux',
    'mixpanel', 'amplitude', 'Intercom', 'Sentry', 'analytics',
    'socket', 'io', 'THREE', 'Chart', 'L', 'mapboxgl', 'Alpine'
  ];

  const notes = [];
  const headers = {};
  const hostWindow = typeof window !== 'undefined' ? window : {};
  const url = typeof location !== 'undefined' && location.href ? location.href : '';

  let headerTimeout = null;
  try {
    if (typeof fetch === 'function' && url) {
      const options = { cache: 'no-store', credentials: 'same-origin' };
      if (typeof AbortController === 'function' && typeof setTimeout === 'function') {
        const controller = new AbortController();
        options.signal = controller.signal;
        // Keep a slow response from delaying the whole investigation.
        headerTimeout = setTimeout(() => controller.abort(), 2500);
      }
      const response = await fetch(url, options);
      response.headers.forEach((value, key) => { headers[key.toLowerCase()] = value; });
    } else {
      notes.push('Response headers were unavailable; DOM-only detection was used.');
    }
  } catch {
    notes.push('Response headers were unavailable; DOM-only detection was used.');
  } finally {
    if (headerTimeout !== null && typeof clearTimeout === 'function') clearTimeout(headerTimeout);
  }

  const query = (selector) => {
    try {
      return document.querySelectorAll ? Array.prototype.slice.call(document.querySelectorAll(selector)) : [];
    } catch {
      return [];
    }
  };

  const metas = query('meta').map((node) => ({
    key: String(node.name || node.getAttribute('property') || '').toLowerCase(),
    value: node.content == null ? '' : String(node.content)
  }));
  const scripts = query('script');
  const links = query('link[href]').map((node) => node.href || '');
  const inline = scripts
    .filter((node) => !node.src && node.textContent)
    .map((node) => String(node.textContent).slice(0, 20000))
    .join('\n')
    .slice(0, 100000);

  const globals = {};
  for (let i = 0; i < GLOBAL_KEYS.length; i += 1) {
    const key = GLOBAL_KEYS[i];
    try { globals[key] = typeof hostWindow[key] !== 'undefined'; } catch { globals[key] = false; }
  }

  let visibleCookies = [];
  try {
    visibleCookies = String(document.cookie || '').split(';')
      .map((part) => part.split('=')[0].trim())
      .filter(Boolean);
  } catch { /* document.cookie can be blocked */ }

  const bodyHtml = document.body ? String(document.body.innerHTML || '').slice(0, 120000) : '';
  const rootHtml = document.documentElement
    ? String(document.documentElement.outerHTML || '').slice(0, 250000)
    : '';

  const sources = {
    meta: metas.map((item) => `${item.key}=${item.value}`).join('\n'),
    script: scripts.map((node) => node.src || '').join('\n'),
    link: links.join('\n'),
    inline,
    header: Object.keys(headers).map((key) => `${key}: ${headers[key]}`).join('\n'),
    cookie: unique([].concat(cookieNames || [], visibleCookies)).join('\n'),
    global: Object.keys(globals).filter((key) => globals[key]).join('\n'),
    dom: bodyHtml,
    html: rootHtml
  };

  function unique(values) {
    const seen = {};
    const result = [];
    for (let i = 0; i < values.length; i += 1) {
      const value = String(values[i] || '').trim();
      if (!value || seen[value]) continue;
      seen[value] = true;
      result.push(value);
    }
    return result;
  }

  function clean(value) {
    return String(value || '')
      .replace(/[?&](?:token|key|sig|signature|auth)=[^&\s"']+/gi, '$1=••••')
      .replace(/\s+/g, ' ')
      .slice(0, 120);
  }

  const found = [];
  const rank = { low: 1, medium: 2, high: 3 };

  for (let i = 0; i < fingerprints.length; i += 1) {
    const tech = fingerprints[i];
    const hits = [];
    const rules = Array.isArray(tech.rules) ? tech.rules : [];

    for (let j = 0; j < rules.length; j += 1) {
      const rule = rules[j];
      if (!rule || !rule.pattern) continue;
      const text = sources[rule.source] || '';
      if (!text) continue;

      let match = null;
      try {
        match = new RegExp(rule.pattern, rule.flags || 'im').exec(text);
      } catch {
        continue;
      }
      if (!match) continue;

      hits.push({
        source: rule.source,
        evidence: clean(match[0]),
        version: match[1] || '',
        confidence: rule.confidence || 'medium'
      });
    }

    if (!hits.length) continue;

    let best = 1;
    const seenSources = {};
    let sourceCount = 0;
    for (let k = 0; k < hits.length; k += 1) {
      const hit = hits[k];
      best = Math.max(best, rank[hit.confidence] || 1);
      if (!seenSources[hit.source]) {
        seenSources[hit.source] = true;
        sourceCount += 1;
      }
    }

    const score = best + (sourceCount >= 2 ? 1 : 0);
    const confidence = score >= 3 ? 'high' : score === 2 ? 'medium' : 'low';
    let version = '';
    for (let k = 0; k < hits.length; k += 1) {
      if (hits[k].version) { version = hits[k].version; break; }
    }

    found.push({
      name: tech.name || 'Unknown technology',
      category: tech.category || 'other',
      icon: tech.icon || '',
      version: version || 'Unknown',
      confidence,
      evidence: hits.slice(0, 3)
    });
  }

  return {
    url,
    technologies: found.slice(0, 100),
    notes
  };
}
