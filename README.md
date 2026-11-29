<div align="center">
  <img src="CromboPixel.svg" alt="CromboPixel — ChuckCrombo mascot" width="96">
  <h1>ChuckCrombo</h1>
  <p><strong>Domain Investigator · Manifest V3</strong></p>
  <p>
    Local-first OSINT for registrable domains — passive by default, with explicit,
    scoped active-tab checks.
  </p>
  <p><em>Chrome/Edge 121+ · Firefox 128+ · Keys optional · No backend · No build step · No telemetry</em></p>
  <p>Built by <a href="https://github.com/MicroEG">MicroEG</a></p>
</div>

---

ChuckCrombo brings registration history, DNS posture, certificate transparency,
public email discovery, authorized-tab recon, local technology detection, and
leak indicators into one lightweight popup. Results are cached briefly, redacted
by default, and exportable as JSON, CSV, or Markdown.

## Contents

- [Features](#features)
- [File structure](#file-structure)
- [Install on Chrome / Edge](#install-on-chrome--edge-unpacked)
- [Install on Firefox](#install-on-firefox)
- [API keys](#api-keys-optional)
- [Updates](#updates)
- [Permissions](#permissions)
- [Scope and active checks](#scope-and-active-checks)
- [Caching](#caching)
- [Public Suffix List](#public-suffix-list)
- [Limitations](#limitations)
- [Privacy](#privacy)
- [Author](#author)

## Features

| Section | What it shows | Default source | Optional upgrade |
|---|---|---|---|
| TIMELINE | Creation/expiration/days remaining, registrar abuse contact, EPP status, name servers, Wayback first/last dates and interesting archived URLs | RDAP.org (+ IANA bootstrap) + Wayback Machine | WhoisFreaks key |
| EMAILS | Public email addresses with copy buttons | On-page `mailto:` + contact-page scrape | Tomba key + secret, HIBP breach lookup |
| SUBDOMAINS | Unique CT hosts, wildcard note, cert issuers/volume/expiry, filter, copy all | CertSpotter CT (+ crt.sh fallback) | — |
| DNS | A, AAAA, MX, NS, TXT, CNAME, SOA records, SPF/DMARC/DKIM/BIMI/MTA-STS/TLS-RPT, DNSSEC, CAA, SVCB/HTTPS, CNAME chains and takeover candidates, filter, copy all | Google DoH (+ Cloudflare DoH fallback) | SecurityTrails historical DNS |
| RECON | Header grade, cookie flags, robots.txt / sitemap.xml / security.txt, redacted secret patterns and exposed-file checks | Authorized active tab (+ Cookies API) | Local secret-pattern scan and exposed-file checks (both configurable) |
| TECH STACK | Detected CMS/e-commerce, JS frameworks, servers/backend, analytics, CSS frameworks and CDN/hosting with version, confidence and short evidence | Authorized active tab + local fingerprint DB | None — no API key or external request |
| INTEL | Domain reputation, scan history, threat pulses, breach exposure and scanner context | — | VirusTotal, urlscan.io, OTX, HIBP, GreyNoise (each opt-in) |
| LEAKS | Redacted secrets, exposed files, sensitive archived URLs, breached emails, public-code hits and third-party hosting hints | Local evidence aggregation from the other sections | GitHub code search, HIBP domain search (both opt-in) |
| FINDINGS | Risk score, prioritized findings, evidence/source URLs, recommendations and local workspace notes | Local findings engine | — |

### Quick start

1. Click the toolbar icon, or press `Alt+I`.
2. Leave the domain field blank to use the current tab, or type a domain.
3. Press **INVESTIGATE**. Passive results appear immediately; authorize the
   domain to add active-tab checks.

### Controls

- **Domain input** — type any domain; blank uses the active tab.
- **Scope banner** — passive OSINT always runs; **AUTHORIZE THIS DOMAIN** enables
  active-tab checks only for that domain while it is the active tab.
- **Context menu** — right-click a page, link, or selected text →
  *Investigate domain with ChuckCrombo*.
- **Keyboard shortcut** — `Alt+I` opens the popup.
- **LEAKS** — filter indicators, reveal redacted secrets locally, and copy
  redacted evidence.
- **Export** — download the report as JSON, flat CSV or Markdown.
- **ENABLE FULL RDAP ACCESS** — opt-in runtime permission for registries that
  block cross-origin requests; no broad permission is requested at install.
- **Theme toggle** — light/dark.
- **Zoom** — `−` / `+` scale the popup from 80% to 150%; the level is saved
  locally.
- **Update chip** — the popup footer shows the installed version and compares it
  with GitHub, with `VIEW` for the release page and `↻` for a forced recheck.
- **Tab status markers** — one navigation row only: a small dot on each tab
  shows loading/ok/empty/error, and “C” marks cached data.
- **Keyboard tabs** — focus the tab row and use ← / → or Home / End to switch
  sections. Long lists now show the first 40 rows with a “SHOW MORE” control.

## File structure

```
manifest.json             MV3 manifest, permissions, entry points
popup.html/css/js         Brutalist GUI, 9 tabs, scope guard, filters, exports
options.html/css/js       API keys, per-provider opt-ins, theme, save/clear
background.js             Worker/event page: orchestration, context menu, partial results
lib/domain.js             URL / typed input → registrable domain (Public Suffix List)
lib/public_suffixes.js    Generated PSL rules (wildcards + exceptions)
lib/providers.js          RDAP, Wayback, Tomba, CT, DoH, WhoisFreaks lookups
lib/dnsSecurity.js        Email auth, DNSSEC, CAA, SVCB, CNAME/takeover checks
lib/pageAudit.js          Self-contained active-tab DOM/header/file/secret reader
lib/httpAudit.js          HTTP header scoring and grading
lib/recon.js              Scope-gated active-tab recon orchestration
lib/tech.js               Scope-gated active-tab tech-stack provider
lib/techDetector.js       Self-contained injected DOM/header/global/cookie reader
lib/techFingerprints.js   Curated local fingerprint DB (6 required categories)
lib/intel.js              Optional keyed threat-intel providers
lib/leaks.js              Leak aggregation, GitHub code and HIBP domain checks
lib/findings.js           Local risk-rollup rules
lib/workspace.js          Authorization scope, notes and finding overrides
lib/report.js             JSON/Markdown report builders with redaction
lib/scraper.js            Content-script function for on-page email harvesting
lib/store.js              Settings, session state, cache facade
lib/cache.js              IndexedDB cache backend
lib/updateCheck.js        GitHub Release/manifest version comparison
tools/update-psl.mjs      Optional: regenerate lib/public_suffixes.js
tools/make_icons.py       Dev-only: render PNG icons from CromboPixel.svg
CromboPixel.svg           Source mascot used in headers and toolbar icons
icons/                    Transparent icon-16.png, icon-48.png, icon-128.png
.github/workflows/        Daily GitHub release/manifest publication monitor
```

## Install on Chrome / Edge (unpacked)

1. Open `chrome://extensions` (Chrome) or `edge://extensions` (Edge).
2. Enable **Developer mode**.
3. Click **Load unpacked** and select this folder.
4. Click the extension icon, type a domain (or leave blank for the active tab),
   then press **INVESTIGATE**.

Requires Chrome/Edge 121+ — the manifest also declares `background.scripts` for
Firefox compatibility, which older Chromium builds reject. No build step is
needed; the files are loaded directly.

## Install on Firefox

The extension uses only standard WebExtension APIs (`chrome.*` works in Firefox)
and needs no code changes. `manifest.json` declares both
`background.service_worker` (used by Chrome/Edge) and `background.scripts`
(used by Firefox as an MV3 event page). If you see
`background.service_worker is currently disabled. Add background.scripts.`,
reload the temporary add-on after pulling this update.

Firefox 128 or newer is required (`optional_host_permissions` and `options_page`
need 128+; `storage.session` needs 115+). Firefox 140+ additionally shows the
built-in data-collection consent prompt declared in the manifest.
`chrome.action.openPopup()` is not available in Firefox, so after using the
context menu you may need to click the toolbar icon to view the results.

### Temporary install (any Firefox)

1. Open `about:debugging#/runtime/this-firefox`.
2. Click **Load Temporary Add-on…**.
3. Select **`manifest.json`** inside this folder (not the ZIP/XPI).
4. Accept the host-permission prompts when they appear.
5. Optionally pin the extension from the puzzle-piece menu / `about:addons`.

Temporary add-ons are removed when Firefox restarts. After editing the source,
return to `about:debugging` and click **Reload** to pick up changes.

### Permanent install from an unsigned XPI (Developer Edition / Nightly)

Release Firefox only installs add-ons signed by Mozilla. For local permanent
installs:

1. Use **Firefox Developer Edition** or **Nightly**.
2. Open `about:config`, set `xpinstall.signatures.required` to `false`.
3. ZIP the **contents** of this folder (so `manifest.json` is at the archive
   root) and rename the archive to `chuckcrombo.xpi`.
4. Open `about:addons` → gear menu → **Install Add-on From File…** and choose
   the XPI, or drag the XPI onto `about:addons`.
5. Restore `xpinstall.signatures.required` to `true` when finished if you want
   the normal protection back.

### Signed / AMO distribution

Release Firefox and AMO require a signed XPI. Before submitting, review the
Firefox-specific block in `manifest.json` (Chrome ignores this key):

```json
"browser_specific_settings": {
  "gecko": {
    "id": "chuckcrombo@your-domain.example",
    "strict_min_version": "128.0",
    "data_collection_permissions": {
      "required": ["browsingActivity"]
    }
  }
}
```

Sign through AMO (`web-ext sign`) or enterprise policy, then install the signed
XPI normally. The manifest already declares `browsingActivity` as required data
collection because the investigated domain is sent to public OSINT providers;
replace the placeholder Gecko ID with one you control before publishing.

## API keys (optional)

Open the extension's **Options** page:

- **Tomba.io** — enter both the API key and API secret for deeper email results
  (free tier: 25 searches/month, 5 requests/day).
  Get them at [tomba.io/api](https://tomba.io/api).
- **WhoisFreaks** — enter an API key to use as a WHOIS fallback when RDAP is
  unavailable (free tier: 500 credits). Get one at
  [whoisfreaks.com/products/whois-api](https://whoisfreaks.com/products/whois-api).
- **VirusTotal, urlscan.io, AlienVault OTX, SecurityTrails, GreyNoise** — enter
  a key **and** tick that provider's opt-in box. A stored key alone never sends
  a request.
- **HIBP** — enter a key, tick the email and/or domain opt-in box, and tick the
  explicit consent box before harvested emails or the verified domain are
  checked against breach data. Domain search requires a domain verified in your
  HIBP account.
- **GitHub** — enter a personal access token and tick the code-search opt-in box
  to look for public code that references the target domain.

Fields are wired in `options.js` and consumed in `lib/providers.js`,
`lib/intel.js` and `lib/leaks.js`. Keys are stored only in
`chrome.storage.local` for this browser profile. They are not synced or logged,
but anyone with access to this browser profile can read them. The local
secret-pattern scan is off by default; exposed-file checks are on by default but
still require domain authorization and a matching active tab.

## Updates

The popup footer shows the installed version and compares it with GitHub. It
uses the latest published Release first and falls back to `manifest.json` on `main`,
so checking works even before the first Release exists. Results are cached for
24 hours; `↻` forces a fresh check and `VIEW` opens the release page. A failed
check is retried after 15 minutes and never blocks an investigation.

Only the fixed repository name is requested from `api.github.com`. No domain,
page content, setting, or user identifier is sent. Disable the chip in Options
if you prefer no automatic checks.

A daily GitHub Actions workflow also watches for publication drift: if the
latest Release and `manifest.json` disagree, it opens or updates a single
maintenance Issue. That workflow monitors the repository, not individual
installed copies; the in-popup chip performs the local comparison.

## Permissions

- `activeTab` + `scripting` — inject the email scraper and active-tab recon only
  into the tab the user invoked the extension on. No permanent "read all sites"
  permission.
- `cookies` — show cookie flags for an authorized active tab. Cookie values are
  redacted.
- `storage` — settings, workspace notes and short-lived session state.
- `contextMenus` — right-click investigation.
- `downloads` — save JSON/CSV/Markdown reports.
- `host_permissions` — narrow allowlist for passive APIs (RDAP.org, IANA,
  CertSpotter, crt.sh, dns.google, cloudflare-dns.com, archive.org,
  web.archive.org) plus hosts for optional keyed providers (VirusTotal,
  urlscan.io, OTX, HIBP / haveibeenpwned.com, SecurityTrails, GreyNoise,
  GitHub API).
- `optional_host_permissions` — `https://*/*`, granted only if you click
  **ENABLE FULL RDAP ACCESS**. Needed for some ccTLD RDAP servers that do not
  send CORS headers.

## Scope and active checks

Passive lookups (RDAP, Wayback, CT, DNS, keyed intel) work for any valid typed
domain. Active checks are deliberately narrower:

1. The target domain must match the active tab.
2. You must click **AUTHORIZE THIS DOMAIN** in the popup.
3. Page reads, cookie inventory and the six-path exposed-file allowlist then run
   only for that domain.

Authorization is stored per domain in `chrome.storage.local` and can be revoked
from the same banner. Typed or right-clicked domains that are not the active tab
still receive passive results; the RECON and LEAKS tabs explain why active
checks were skipped. No raw port scanning, exploitation, credential attacks,
broad crawling or probing of third parties is performed.

## Caching

Results are cached per domain in IndexedDB (`lib/cache.js`), with a
`chrome.storage.local` fallback:

| Data | TTL |
|---|---|
| RDAP + Wayback history | 24 hours |
| Emails | 1 hour |
| Subdomains + certificate intel | 6 hours |
| DNS + DNS security | 15 minutes / 6 hours |
| Authorized-tab recon | 15 minutes |
| Authorized-tab tech stack | 15 minutes |
| Keyed threat intel | 12 hours (HIBP breaches: 24 hours) |
| GitHub code search / HIBP domain search | 12 hours / 24 hours |
| Secret-pattern matches | Session only; never cached |

Use the **↻ RETRY** / **↻ REBUILD** buttons to force a fresh lookup. This
protects free daily quotas. Pressing Investigate with a typed domain does not
force a refresh; clear the input or press retry for that. Workspace notes and
authorization live in `chrome.storage.local` and are not cached provider data.

## Public Suffix List

`lib/domain.js` uses the full Mozilla Public Suffix List, including wildcard
(`*.ck`) and exception (`!www.ck`) rules. To update it:

```
node tools/update-psl.mjs
```

This downloads the latest list from publicsuffix.org and rewrites
`lib/public_suffixes.js`. The extension never runs this script.

## Limitations

- Certificate transparency logs only reveal subdomains that have been issued
  certificates; results are capped at 2,000 hosts and are not exhaustive DNS
  enumeration.
- crt.sh is intermittently unavailable; it is used only as a fallback when
  CertSpotter returns nothing.
- Some ccTLD RDAP servers omit CORS headers or publish no registration dates;
  the extension shows a friendly message and can use the opt-in broad access or
  an optional WhoisFreaks key.
- Wayback CDX can be slow; snapshot counts and endpoint samples are best-effort
  and omitted on timeout.
- DKIM selector discovery is heuristic; only common selectors are tried.
- On-page scraping only finds email addresses exposed in HTML/DOM text, and
  only for the active tab. Use a Tomba key for arbitrary domains.
- Header reads use a same-origin fetch of the current document and can degrade
  after redirects; the UI labels DOM-only results.
- Some cookies may be unavailable in Firefox even with site access; visible
  cookies are always redacted.
- Exposed-file checks look only for six common paths and require a positive
  status plus a content signature; they can miss renamed or custom files and
  may still need manual verification.
- DKIM, host hints and public-code references are heuristics, not proof of a
  leak. GitHub code search requires an authenticated token and is rate limited.
- Browser-internal pages (`chrome://`, `edge://`, `about:`), localhost, IP
  addresses and private networks cannot be investigated.
- Free-tier rate limits apply to Tomba, WhoisFreaks, CertSpotter and keyed intel
  providers. Failed requests are retried once with backoff; 401/403/404 are
  never retried for passive providers.
- GitHub's unauthenticated API allows 60 requests/hour per IP. The 24-hour
  update-cache keeps normal popup use well below that limit.

## Privacy

Apart from the optional version check described above, nothing is sent until
**INVESTIGATE** is pressed. The investigated domain goes to the selected public
OSINT providers (RDAP servers, Internet Archive,
certificate transparency logs, DNS-over-HTTPS resolvers, and optionally Tomba /
WhoisFreaks). With explicit opt-in, the domain or harvested emails also go to
the selected threat-intel or leak-intel provider (GitHub code search, HIBP
domain search). The scraper reads the current page and up to nine same-origin
contact-like pages, and sends no page content anywhere.
Active-tab recon and technology detection run only after you authorize the
domain and stay local; technology detection uses a bundled fingerprint DB and
makes no external API request. Secret-pattern values are redacted in the UI by
default, excluded from cache, and stripped from JSON/Markdown/CSV exports.
Findings, notes and authorization are stored locally in this browser profile.

## Author

Developed by [MicroEG](https://github.com/MicroEG).
