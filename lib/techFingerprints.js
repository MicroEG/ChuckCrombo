// Curated, JSON-compatible technology fingerprints.
// Rule strings are compiled with RegExp() inside the injected detector so the
// same data can be passed through chrome.scripting.executeScript({ args }).
// Keep patterns source-specific to avoid broad text false positives.

export const TECH_CATEGORIES = [
  { id: 'cms', label: 'CMS & E-commerce Platforms', icon: '🧱' },
  { id: 'framework', label: 'JavaScript Frameworks & Libraries', icon: '⚛️' },
  { id: 'server', label: 'Web Servers & Backend Languages', icon: '🖥️' },
  { id: 'analytics', label: 'Analytics & Marketing Tools', icon: '📊' },
  { id: 'css', label: 'CSS Frameworks & UI Libraries', icon: '🎨' },
  { id: 'cdn', label: 'CDN & Hosting Providers', icon: '☁️' }
];

const r = (source, pattern, confidence = 'medium', version = '') => ({
  source, pattern, confidence, version
});
const t = (name, category, icon, rules) => ({ name, category, icon, rules });

export const TECH_FINGERPRINTS = [
  // ── CMS & e-commerce ────────────────────────────────────────────────
  t('WordPress', 'cms', 'wp', [
    r('meta', '^generator=wordpress\\s+([0-9.]+)', 'high', 'version'),
    r('script', '/wp-(?:content|includes)/', 'high'),
    r('cookie', '^wordpress_logged_in_', 'high'),
    r('html', 'wp-content', 'medium')
  ]),
  t('WooCommerce', 'cms', '🛒', [
    r('script', '/wp-content/plugins/woocommerce/', 'high'),
    r('cookie', '^woocommerce_', 'high'),
    r('html', 'woocommerce', 'medium')
  ]),
  t('Shopify', 'cms', '🛒', [
    r('script', 'cdn\\.shopify\\.com', 'high'),
    r('cookie', '_shopify_(?:session|checkout)', 'high'),
    r('global', '^Shopify$', 'medium')
  ]),
  t('Magento', 'cms', '🛍️', [
    r('script', '/(?:skin|static)/frontend/.*/mage/', 'high'),
    r('cookie', '^mage-', 'high'),
    r('html', 'Magento', 'medium')
  ]),
  t('Adobe Commerce', 'cms', '🛍️', [
    r('script', 'requirejs/require\\.js', 'medium'),
    r('cookie', '^mage-', 'high'),
    r('html', 'Adobe Commerce', 'medium')
  ]),
  t('Drupal', 'cms', '💧', [
    r('meta', '^generator=drupal\\s+([0-9.]+)', 'high', 'version'),
    r('script', '/sites/default/files/', 'high'),
    r('cookie', '^Drupal\\.', 'high')
  ]),
  t('Joomla', 'cms', '🍄', [
    r('meta', '^generator=joomla', 'high'),
    r('script', '/media/jui/', 'high'),
    r('cookie', '^joomla', 'high')
  ]),
  t('Wix', 'cms', '🪟', [
    r('script', 'static\\.wixpress\\.com', 'high'),
    r('link', 'wix\\.com', 'high'),
    r('html', 'wix-', 'medium')
  ]),
  t('Squarespace', 'cms', '◻️', [
    r('script', 'static1\\.squarespace\\.com', 'high'),
    r('cookie', '^sqsp', 'high'),
    r('html', 'squarespace', 'medium')
  ]),
  t('Webflow', 'cms', '🌊', [
    r('script', 'webflow\\.js', 'high'),
    r('link', 'assets\\.website-files\\.com', 'high'),
    r('html', 'w-webflow', 'medium')
  ]),
  t('Ghost', 'cms', '👻', [
    r('meta', '^generator=ghost', 'high'),
    r('script', 'ghost\\.org', 'high'),
    r('cookie', '^ghost-', 'medium')
  ]),
  t('Umbraco', 'cms', '🥬', [
    r('script', '/umbraco/', 'high'),
    r('cookie', '^umb', 'medium'),
    r('html', 'umbraco', 'medium')
  ]),
  t('Sitecore', 'cms', '🧭', [
    r('script', '/sitecore/', 'high'),
    r('cookie', '^SC_', 'high'),
    r('html', 'sitecore', 'medium')
  ]),
  t('Craft CMS', 'cms', '🧶', [
    r('meta', '^generator=craft', 'high'),
    r('script', '/cpresources/', 'medium'),
    r('cookie', '^CraftSessionId$', 'high')
  ]),
  t('Contentful', 'cms', '📦', [
    r('script', 'cdn\\.contentful\\.com', 'high'),
    r('html', 'contentful', 'medium')
  ]),
  t('Strapi', 'cms', '🦕', [
    r('script', '/strapi/', 'high'),
    r('html', 'strapi', 'medium')
  ]),
  t('Sanity', 'cms', '🧠', [
    r('script', 'cdn\\.sanity\\.io', 'high'),
    r('html', 'sanity', 'medium')
  ]),
  t('PrestaShop', 'cms', '🏪', [
    r('script', '/prestashop/', 'high'),
    r('cookie', '^PrestaShop-', 'high'),
    r('html', 'prestashop', 'medium')
  ]),
  t('BigCommerce', 'cms', '🏬', [
    r('script', 'cdn11\\.bigcommerce\\.com', 'high'),
    r('html', 'bigcommerce', 'medium')
  ]),
  t('Salesforce Commerce Cloud', 'cms', '☁️', [
    r('script', 'demandware\\.net', 'high'),
    r('cookie', '^dwsid$', 'high')
  ]),
  t('SAP Commerce Cloud', 'cms', '🏢', [
    r('script', '/occ/v2/', 'high'),
    r('cookie', '^JSESSIONID$', 'medium'),
    r('html', 'hybris', 'medium')
  ]),
  t('Odoo', 'cms', '🦉', [
    r('script', '/web/static/', 'high'),
    r('cookie', '^session_id$', 'medium'),
    r('html', 'odoo', 'medium')
  ]),
  t('TYPO3', 'cms', '🦋', [
    r('meta', '^generator=typo3', 'high'),
    r('script', '/typo3conf/', 'high'),
    r('cookie', '^typo3', 'high')
  ]),
  t('Bolt CMS', 'cms', '⚡', [
    r('meta', '^generator=bolt', 'high'),
    r('html', 'bolt', 'low')
  ]),
  t('Kirby CMS', 'cms', '📚', [
    r('script', '/kirby/', 'high'),
    r('html', 'kirby', 'low')
  ]),
  t('Statamic', 'cms', '📄', [
    r('meta', '^generator=statamic', 'high'),
    r('html', 'statamic', 'medium')
  ]),
  t('October CMS', 'cms', '🍂', [
    r('meta', '^generator=october', 'high'),
    r('cookie', '^october_session$', 'high')
  ]),
  t('Craft Commerce', 'cms', '🧾', [
    r('cookie', '^commerce_', 'medium'),
    r('html', 'craft-commerce', 'medium')
  ]),
  t('Squarespace Commerce', 'cms', '💳', [
    r('script', 'static1\\.squarespace\\.com', 'medium'),
    r('html', 'data-test-id="commerce', 'high')
  ]),
  t('Magento PWA', 'cms', '⚡', [
    r('html', 'magento-pwa|magewire', 'high'),
    r('cookie', '^mage-', 'medium')
  ]),

  // ── JavaScript frameworks & libraries ───────────────────────────────
  t('React', 'framework', '⚛️', [
    r('script', 'react(?:-dom)?(?:\\.min)?\\.js', 'medium'),
    r('dom', 'data-reactroot|data-reactid', 'high'),
    r('global', '^React$', 'medium')
  ]),
  t('Next.js', 'framework', '▲', [
    r('script', '/_next/static/', 'high'),
    r('dom', 'id="__next"', 'high'),
    r('global', '^__NEXT_DATA__$', 'high')
  ]),
  t('React Router', 'framework', '🧭', [
    r('script', 'react-router', 'medium'),
    r('global', '^ReactRouter$', 'medium')
  ]),
  t('Redux', 'framework', '🔁', [
    r('script', 'redux', 'medium'),
    r('global', '^Redux$', 'medium')
  ]),
  t('Vue', 'framework', '🟢', [
    r('script', 'vue(?:\\.min)?\\.js', 'medium'),
    r('dom', 'data-v-[a-f0-9]{6,}', 'high'),
    r('global', '^Vue$', 'medium')
  ]),
  t('Nuxt', 'framework', '🟩', [
    r('script', '/_nuxt/', 'high'),
    r('global', '^__NUXT__$', 'high'),
    r('html', 'nuxt', 'medium')
  ]),
  t('Vuex', 'framework', '🗂️', [
    r('script', 'vuex', 'medium'),
    r('global', '^Vuex$', 'medium')
  ]),
  t('Angular', 'framework', '🅰️', [
    r('dom', 'ng-version="([0-9.]+)', 'high', 'version'),
    r('script', 'angular(?:\\.min)?\\.js', 'medium'),
    r('global', '^angular$', 'medium')
  ]),
  t('AngularJS', 'framework', '🅰️', [
    r('dom', 'ng-app|ng-controller', 'high'),
    r('global', '^angular$', 'medium')
  ]),
  t('Svelte', 'framework', '🧡', [
    r('script', 'svelte', 'medium'),
    r('html', 'svelte-', 'medium')
  ]),
  t('SvelteKit', 'framework', '🧡', [
    r('script', '/_app/immutable/', 'high'),
    r('html', 'sveltekit', 'medium')
  ]),
  t('jQuery', 'framework', 'jq', [
    r('script', 'jquery(?:\\.min)?\\.js', 'medium'),
    r('global', '^jQuery$', 'high'),
    r('script', 'jquery[/\\-]([0-9.]+)', 'high', 'version')
  ]),
  t('jQuery UI', 'framework', '🧩', [
    r('script', 'jquery-ui(?:\\.min)?\\.js', 'high'),
    r('global', '^jQuery\\.ui$', 'high')
  ]),
  t('Gatsby', 'framework', '🥀', [
    r('script', '/page-data/', 'high'),
    r('global', '^___gatsby$', 'high')
  ]),
  t('Remix', 'framework', '♻️', [
    r('script', '/_build/', 'medium'),
    r('html', '__remixContext', 'high')
  ]),
  t('Astro', 'framework', '🚀', [
    r('script', '/_astro/', 'high'),
    r('html', 'astro-island', 'high')
  ]),
  t('Alpine.js', 'framework', '🏔️', [
    r('script', 'alpinejs', 'high'),
    r('dom', 'x-data=', 'high'),
    r('global', '^Alpine$', 'high')
  ]),
  t('Ember.js', 'framework', '🧪', [
    r('script', 'ember', 'medium'),
    r('global', '^Ember$', 'high')
  ]),
  t('Backbone.js', 'framework', '🦴', [
    r('script', 'backbone(?:\\.min)?\\.js', 'high'),
    r('global', '^Backbone$', 'high')
  ]),
  t('Knockout.js', 'framework', '🥊', [
    r('script', 'knockout(?:\\.min)?\\.js', 'high'),
    r('dom', 'data-bind=', 'high')
  ]),
  t('MooTools', 'framework', '🐙', [
    r('script', 'mootools', 'high'),
    r('global', '^MooTools$', 'high')
  ]),
  t('Dojo Toolkit', 'framework', '🥷', [
    r('script', 'dojo\\.js', 'high'),
    r('global', '^dojo$', 'high')
  ]),
  t('Polymer', 'framework', '🧬', [
    r('script', 'webcomponents(?:-loader)?\\.js', 'medium'),
    r('global', '^Polymer$', 'high')
  ]),
  t('Lit', 'framework', '🔥', [
    r('script', 'lit-html|lit-element', 'high')
  ]),
  t('Webpack', 'framework', '📦', [
    r('script', 'webpack', 'medium'),
    r('global', '^__webpack_', 'medium')
  ]),
  t('Vite', 'framework', '⚡', [
    r('script', '/@vite/client', 'high'),
    r('html', 'vite', 'low')
  ]),
  t('Parcel', 'framework', '📮', [
    r('script', '/parcel/', 'medium')
  ]),
  t('RequireJS', 'framework', '📋', [
    r('script', 'require(?:js)?(?:\\.min)?\\.js', 'high'),
    r('global', '^requirejs$', 'high')
  ]),
  t('Moment.js', 'framework', '🕒', [
    r('script', 'moment(?:\\.min)?\\.js', 'medium'),
    r('global', '^moment$', 'medium')
  ]),
  t('Lodash', 'framework', '🍃', [
    r('script', 'lodash(?:\\.min)?\\.js', 'medium'),
    r('global', '^_$', 'low')
  ]),
  t('Underscore.js', 'framework', '➖', [
    r('script', 'underscore(?:\\.min)?\\.js', 'high'),
    r('global', '^_$', 'low')
  ]),
  t('Axios', 'framework', '🌐', [
    r('script', 'axios(?:\\.min)?\\.js', 'medium'),
    r('global', '^axios$', 'medium')
  ]),
  t('D3.js', 'framework', '📈', [
    r('script', 'd3(?:\\.min)?\\.js', 'high'),
    r('global', '^d3$', 'high')
  ]),
  t('Three.js', 'framework', '🧊', [
    r('script', 'three(?:\\.min)?\\.js', 'high'),
    r('global', '^THREE$', 'high')
  ]),
  t('Chart.js', 'framework', '📊', [
    r('script', 'chart(?:\\.min)?\\.js', 'medium'),
    r('global', '^Chart$', 'medium')
  ]),
  t('Leaflet', 'framework', '🗺️', [
    r('script', 'leaflet(?:\\.min)?\\.js', 'high'),
    r('global', '^L$', 'low')
  ]),
  t('Mapbox', 'framework', '🗺️', [
    r('script', 'mapbox-gl', 'high'),
    r('global', '^mapboxgl$', 'high')
  ]),
  t('Socket.IO', 'framework', '🔌', [
    r('script', 'socket\\.io', 'high'),
    r('global', '^io$', 'medium')
  ]),
  t('Electron', 'framework', '⚛️', [
    r('global', '^process\\.versions\\.electron$', 'high'),
    r('html', 'electron', 'low')
  ]),

  // ── Web servers & backend languages ─────────────────────────────────
  t('Nginx', 'server', '🖥️', [
    r('header', '^server:\\s*nginx(?:/([0-9.]+))?', 'high', 'version')
  ]),
  t('Apache HTTP Server', 'server', '🪶', [
    r('header', '^server:\\s*apache(?:/([0-9.]+))?', 'high', 'version'),
    r('header', '^server:\\s*apache2', 'high')
  ]),
  t('Microsoft IIS', 'server', '🪟', [
    r('header', '^server:\\s*microsoft-iis(?:/([0-9.]+))?', 'high', 'version'),
    r('header', '^x-powered-by:\\s*asp\\.net', 'medium')
  ]),
  t('LiteSpeed', 'server', '⚡', [
    r('header', '^server:\\s*litespeed', 'high')
  ]),
  t('Lighttpd', 'server', '💡', [
    r('header', '^server:\\s*lighttpd(?:/([0-9.]+))?', 'high', 'version')
  ]),
  t('Caddy', 'server', '🐹', [
    r('header', '^server:\\s*caddy', 'high')
  ]),
  t('OpenResty', 'server', '🍵', [
    r('header', '^server:\\s*openresty', 'high')
  ]),
  t('HAProxy', 'server', '🤖', [
    r('header', '^server:\\s*haproxy', 'high')
  ]),
  t('Varnish', 'server', '🧼', [
    r('header', '^via:\\s*varnish', 'high'),
    r('header', '^x-varnish:', 'high')
  ]),
  t('Envoy', 'server', '📡', [
    r('header', '^server:\\s*envoy', 'high'),
    r('header', '^x-envoy', 'medium')
  ]),
  t('PHP', 'server', '🐘', [
    r('header', '^x-powered-by:\\s*php(?:/([0-9.]+))?', 'high', 'version'),
    r('cookie', '^PHPSESSID$', 'medium')
  ]),
  t('Laravel', 'server', '🪄', [
    r('cookie', '^laravel_session$', 'high'),
    r('cookie', '^XSRF-TOKEN$', 'medium'),
    r('html', 'laravel', 'medium')
  ]),
  t('Symfony', 'server', '🎼', [
    r('cookie', '^symfony$', 'high'),
    r('header', '^x-powered-by:\\s*symfony', 'high')
  ]),
  t('ASP.NET', 'server', '🅰️', [
    r('header', '^x-powered-by:\\s*asp\\.net', 'high'),
    r('cookie', '^\\.ASPXAUTH$', 'high')
  ]),
  t('ASP.NET Core', 'server', '🅰️', [
    r('header', '^server:\\s*kestrel', 'high'),
    r('header', '^x-powered-by:\\s*asp\\.net', 'medium'),
    r('cookie', '^\\.AspNetCore\\.', 'high')
  ]),
  t('Node.js', 'server', '🟩', [
    r('header', '^x-powered-by:\\s*express', 'high'),
    r('header', '^server:\\s*node', 'medium')
  ]),
  t('Express', 'server', '🚂', [
    r('header', '^x-powered-by:\\s*express', 'high'),
    r('header', '^x-powered-by:\\s*express\\?', 'high')
  ]),
  t('Django', 'server', '🎯', [
    r('cookie', '^csrftoken$', 'high'),
    r('cookie', '^sessionid$', 'medium'),
    r('header', '^x-powered-by:\\s*django', 'high')
  ]),
  t('Flask', 'server', '🧪', [
    r('cookie', '^session$', 'low'),
    r('header', '^server:\\s*werkzeug', 'high')
  ]),
  t('Ruby on Rails', 'server', '💎', [
    r('cookie', '_session$', 'high'),
    r('header', '^x-powered-by:\\s*ruby', 'high')
  ]),
  t('Spring Boot', 'server', '🌱', [
    r('header', '^x-application-context:', 'high'),
    r('cookie', '^JSESSIONID$', 'medium'),
    r('html', 'spring-boot', 'medium')
  ]),
  t('Apache Tomcat', 'server', '🐈', [
    r('header', '^server:\\s*apache tomcat', 'high'),
    r('cookie', '^JSESSIONID$', 'medium')
  ]),
  t('Java Servlet', 'server', '☕', [
    r('header', '^x-powered-by:\\s*jsp', 'high'),
    r('cookie', '^JSESSIONID$', 'medium')
  ]),
  t('Go', 'server', '🐹', [
    r('header', '^server:\\s*go(?:http)?', 'medium')
  ]),
  t('ColdFusion', 'server', '❄️', [
    r('cookie', '^CFID$|CFTOKEN', 'high'),
    r('header', '^server:\\s*coldfusion', 'high')
  ]),
  t('Perl', 'server', '🧅', [
    r('header', '^server:\\s*perl', 'medium'),
    r('cookie', '^CGISESSID$', 'medium')
  ]),
  t('cPanel', 'server', '🎛️', [
    r('header', '^x-powered-by:\\s*cpanel', 'high'),
    r('html', 'cpanel', 'low')
  ]),
  t('Plesk', 'server', '🎛️', [
    r('header', '^x-powered-by:\\s*plesk', 'high')
  ]),
  t('WordPress Hosting', 'server', '🛠️', [
    r('header', '^x-powered-by:\\s*wp engine', 'high'),
    r('header', '^server:\\s*wp engine', 'high')
  ]),

  // ── Analytics & marketing ───────────────────────────────────────────
  t('Google Analytics', 'analytics', '📊', [
    r('script', 'google-analytics\\.com|googletagmanager\\.com', 'high'),
    r('inline', 'gtag\\s*\\(|\\bga\\s*\\(', 'medium'),
    r('global', '^(?:gtag|ga)$', 'medium')
  ]),
  t('Google Analytics 4', 'analytics', '📊', [
    r('script', 'gtag/js\\?id=G-', 'high'),
    r('inline', "['\"]G-[A-Z0-9]+['\"]", 'medium')
  ]),
  t('Google Tag Manager', 'analytics', '🏷️', [
    r('script', 'googletagmanager\\.com/gtm\\.js', 'high'),
    r('global', '^dataLayer$', 'medium')
  ]),
  t('Google Ads', 'analytics', '📣', [
    r('script', 'googleadservices\\.com|googlesyndication\\.com', 'high'),
    r('cookie', '^_gcl_', 'medium')
  ]),
  t('Facebook Pixel', 'analytics', '📘', [
    r('script', 'connect\\.facebook\\.net', 'high'),
    r('inline', 'fbq\\s*\\(', 'high'),
    r('global', '^fbq$', 'high')
  ]),
  t('Meta Pixel', 'analytics', '📘', [
    r('script', 'facebook\\.net/tr', 'high'),
    r('cookie', '^_fbp$', 'medium')
  ]),
  t('Hotjar', 'analytics', '🔥', [
    r('script', 'hotjar', 'high'),
    r('inline', 'hj\\s*\\(', 'high'),
    r('global', '^hj$', 'high')
  ]),
  t('Matomo / Piwik', 'analytics', '📈', [
    r('script', 'matomo|piwik', 'high'),
    r('global', '^_paq$', 'high')
  ]),
  t('Mixpanel', 'analytics', '🧪', [
    r('script', 'mixpanel', 'high'),
    r('global', '^mixpanel$', 'high')
  ]),
  t('Segment', 'analytics', '🧵', [
    r('script', 'cdn\\.segment\\.com|segment\\.io', 'high'),
    r('global', '^analytics$', 'medium')
  ]),
  t('Amplitude', 'analytics', '📐', [
    r('script', 'amplitude', 'high'),
    r('global', '^amplitude$', 'high')
  ]),
  t('Intercom', 'analytics', '💬', [
    r('script', 'intercom', 'high'),
    r('global', '^Intercom$', 'high')
  ]),
  t('HubSpot', 'analytics', '🧲', [
    r('script', 'hs-scripts\\.com|hubspot', 'high'),
    r('cookie', '^hubspot', 'medium')
  ]),
  t('Mailchimp', 'analytics', '🐵', [
    r('script', 'mailchimp|chimpstatic', 'high'),
    r('html', 'mc-embedded-subscribe-form', 'high')
  ]),
  t('Twitter Pixel', 'analytics', '🐦', [
    r('script', 'static\\.ads-twitter\\.com', 'high'),
    r('global', '^twq$', 'high')
  ]),
  t('LinkedIn Insight', 'analytics', '💼', [
    r('script', 'snap\\.licdn\\.com', 'high'),
    r('global', '^LinkedIn$', 'medium')
  ]),
  t('TikTok Pixel', 'analytics', '🎵', [
    r('script', 'tiktok', 'high'),
    r('inline', 'ttq\\s*\\(', 'high')
  ]),
  t('Pinterest Tag', 'analytics', '📌', [
    r('script', 'pintrk\\s*\\(|cdn\\.pinimg\\.com', 'high'),
    r('global', '^pintrk$', 'high')
  ]),
  t('Criteo', 'analytics', '🛍️', [
    r('script', 'criteo', 'high'),
    r('cookie', '^cto_', 'medium')
  ]),
  t('Optimizely', 'analytics', '🧫', [
    r('script', 'optimizely', 'high'),
    r('global', '^optimizely$', 'high')
  ]),
  t('Google Optimize', 'analytics', '🧪', [
    r('script', ' GoogleOptimize|optimize\\.google', 'high')
  ]),
  t('Mouseflow', 'analytics', '🐭', [
    r('script', 'mouseflow', 'high'),
    r('global', '^mouseflow$', 'high')
  ]),
  t('Crazy Egg', 'analytics', '🥚', [
    r('script', 'crazyegg', 'high')
  ]),
  t('FullStory', 'analytics', '📹', [
    r('script', 'fullstory', 'high'),
    r('global', '^FS$', 'high')
  ]),
  t('Plausible Analytics', 'analytics', '✅', [
    r('script', 'plausible\\.io', 'high')
  ]),
  t('Fathom Analytics', 'analytics', '📊', [
    r('script', 'usefathom\\.com|fathom\\.com', 'high')
  ]),
  t('Clicky', 'analytics', '👆', [
    r('script', 'static\\.getclicky\\.com', 'high'),
    r('global', '^clicky$', 'high')
  ]),
  t('Chartbeat', 'analytics', '📰', [
    r('script', 'chartbeat', 'high'),
    r('global', '^sf\\.async$', 'medium')
  ]),
  t('New Relic Browser', 'analytics', '🆕', [
    r('script', 'newrelic|nr-data\\.net', 'high'),
    r('global', '^newrelic$', 'high')
  ]),
  t('Sentry', 'analytics', '🛡️', [
    r('script', 'sentry', 'high'),
    r('global', '^Sentry$', 'high')
  ]),
  t('Datadog RUM', 'analytics', '🐶', [
    r('script', 'datadoghq|datadog', 'high'),
    r('global', '^DD_RUM$', 'high')
  ]),
  t('Zendesk', 'analytics', '🎫', [
    r('script', 'zendesk', 'high'),
    r('html', 'zd-', 'medium')
  ]),
  t('Tawk.to', 'analytics', '💬', [
    r('script', 'tawk\\.to', 'high')
  ]),
  t('Drift', 'analytics', '🚢', [
    r('script', 'drift\\.com', 'high'),
    r('global', '^drift$', 'medium')
  ]),
  t('Calendly', 'analytics', '📅', [
    r('script', 'calendly', 'high')
  ]),

  // ── CSS frameworks & UI libraries ───────────────────────────────────
  t('Bootstrap', 'css', '🅱️', [
    r('link', 'bootstrap(?:@|-|/)?([0-9.]+)?', 'medium', 'version'),
    r('script', 'bootstrap(?:\\.bundle)?(?:\\.min)?\\.js', 'high'),
    r('html', 'class="[^"]*\\b(?:container-fluid|btn-primary|row)\\b', 'low')
  ]),
  t('Tailwind CSS', 'css', '🌬️', [
    r('script', 'tailwindcss|cdn\\.tailwindcss\\.com', 'high'),
    r('link', 'tailwind', 'high'),
    r('html', 'class="[^"]*\\b(?:tw-|bg-gradient|text-white\\s+)', 'low')
  ]),
  t('Bulma', 'css', '🟪', [
    r('link', 'bulma', 'high'),
    r('html', 'class="[^"]*\\bis-primary\\b', 'low')
  ]),
  t('Foundation', 'css', '🏛️', [
    r('link', 'foundation(?:\\.min)?\\.css', 'high'),
    r('html', 'class="[^"]*\\b(?:grid-x|cell)\\b', 'low')
  ]),
  t('Materialize', 'css', '🟥', [
    r('link', 'materialize(?:\\.min)?\\.css', 'high'),
    r('html', 'class="[^"]*\\b(?:btn waves-effect|material-icons)\\b', 'medium')
  ]),
  t('Material UI', 'css', '🟦', [
    r('script', '@mui/material|material-ui', 'high'),
    r('html', 'MuiButton|css-', 'medium')
  ]),
  t('Ant Design', 'css', '🐜', [
    r('script', 'antd', 'high'),
    r('html', 'ant-btn|ant-layout', 'high')
  ]),
  t('Chakra UI', 'css', '🟫', [
    r('script', '@chakra-ui', 'high'),
    r('html', 'chakra-', 'medium')
  ]),
  t('Semantic UI', 'css', '🧠', [
    r('link', 'semantic(?:\\.min)?\\.css', 'high'),
    r('html', 'class="[^"]*\\bui (?:button|segment|container)\\b', 'high')
  ]),
  t('UIkit', 'css', '🇰', [
    r('link', 'uikit(?:\\.min)?\\.css', 'high'),
    r('html', 'uk-', 'low')
  ]),
  t('Spectre.css', 'css', '👻', [
    r('link', 'spectre(?:\\.min)?\\.css', 'high')
  ]),
  t('Skeleton', 'css', '💀', [
    r('link', 'skeleton(?:\\.min)?\\.css', 'high')
  ]),
  t('Milligram', 'css', '⚖️', [
    r('link', 'milligram(?:\\.min)?\\.css', 'high')
  ]),
  t('Pure CSS', 'css', '🧼', [
    r('link', 'pure(?:\\.min)?\\.css|purecss', 'high')
  ]),
  t('Tachyons', 'css', '⚡', [
    r('link', 'tachyons(?:\\.min)?\\.css', 'high')
  ]),
  t('Blueprint', 'css', '📘', [
    r('link', 'blueprint', 'medium'),
    r('html', 'bp3-|bp4-', 'high')
  ]),
  t('GitHub Primer', 'css', '🐙', [
    r('link', 'primer', 'high'),
    r('html', 'application-main|markdown-body', 'medium')
  ]),
  t('Carbon Design System', 'css', '⬛', [
    r('script', 'carbon-components|@carbon', 'high'),
    r('html', 'bx-', 'high')
  ]),
  t('Ionic', 'css', '⚡', [
    r('script', 'ionic', 'high'),
    r('html', 'ion-', 'medium')
  ]),
  t('Vuetify', 'css', '🟢', [
    r('script', 'vuetify', 'high'),
    r('html', 'v-application|v-btn', 'high')
  ]),
  t('Quasar', 'css', '🟣', [
    r('script', 'quasar', 'high'),
    r('html', 'q-btn|q-layout', 'high')
  ]),
  t('Element UI', 'css', '🧩', [
    r('script', 'element-ui', 'high'),
    r('html', 'el-button|el-menu', 'high')
  ]),
  t('Naive UI', 'css', '🤓', [
    r('script', 'naive-ui', 'high'),
    r('html', 'n-button|n-config-provider', 'high')
  ]),
  t('jQuery Mobile', 'css', '📱', [
    r('link', 'jquery\\.mobile(?:\\.min)?\\.css', 'high'),
    r('script', 'jquery\\.mobile(?:\\.min)?\\.js', 'high')
  ]),
  t('Bootstrap Icons', 'css', '◼️', [
    r('link', 'bootstrap-icons', 'high'),
    r('html', 'bi-[a-z-]+', 'low')
  ]),
  t('Font Awesome', 'css', '', [
    r('link', 'font-awesome|fontawesome', 'high'),
    r('html', 'fa-[a-z-]+|fas fa-', 'medium')
  ]),

  // ── CDN & hosting ───────────────────────────────────────────────────
  t('Cloudflare', 'cdn', '☁️', [
    r('header', '^cf-ray:', 'high'),
    r('header', '^(?:server|via):\\s*cloudflare', 'high'),
    r('script', 'cdn-cgi', 'high')
  ]),
  t('Amazon CloudFront', 'cdn', '🟠', [
    r('header', '^x-amz-cf-id:', 'high'),
    r('header', '^via:\\s*cloudfront', 'high'),
    r('script', 'cloudfront\\.net', 'high')
  ]),
  t('Amazon S3', 'cdn', '🪣', [
    r('header', '^x-amz-bucket-region:', 'high'),
    r('script', 's3(?:[.-]|\\.)amazonaws\\.com', 'high')
  ]),
  t('Fastly', 'cdn', '⚡', [
    r('header', '^(?:server|via):\\s*fastly', 'high'),
    r('header', '^x-fastly', 'high')
  ]),
  t('Akamai', 'cdn', '🛡️', [
    r('header', '^server:\\s*akamai', 'high'),
    r('header', '^x-akamai', 'high')
  ]),
  t('Imperva', 'cdn', '🛡️', [
    r('header', '^x-imperva', 'high'),
    r('cookie', '^incap_', 'high')
  ]),
  t('Sucuri', 'cdn', '🍀', [
    r('header', '^x-sucuri', 'high'),
    r('script', 'sucuri', 'medium')
  ]),
  t('StackPath', 'cdn', '📚', [
    r('header', '^(?:server|via):\\s*stackpath', 'high')
  ]),
  t('Bunny CDN', 'cdn', '🐰', [
    r('header', '^(?:server|via):\\s*bunny', 'high'),
    r('script', 'bunnycdn\\.com', 'high')
  ]),
  t('KeyCDN', 'cdn', '🔑', [
    r('header', '^(?:server|via):\\s*keycdn', 'high')
  ]),
  t('CDN77', 'cdn', '📡', [
    r('header', '^(?:server|via):\\s*cdn77', 'high')
  ]),
  t('Edgecast', 'cdn', '📡', [
    r('header', '^server:\\s*ec.*(?:edgecast|verizon)', 'high')
  ]),
  t('Limelight', 'cdn', '🕯️', [
    r('header', '^(?:server|via):\\s*limelight', 'high')
  ]),
  t('Vercel', 'cdn', '▲', [
    r('header', '^x-vercel', 'high'),
    r('script', 'vercel\\.app|vercel-insights', 'high')
  ]),
  t('Netlify', 'cdn', '🌐', [
    r('header', '^x-nf-request-id:', 'high'),
    r('script', 'netlify', 'high')
  ]),
  t('GitHub Pages', 'cdn', '🐙', [
    r('header', '^server:\\s*github', 'high'),
    r('script', 'github\\.io', 'medium')
  ]),
  t('GitLab Pages', 'cdn', '🦊', [
    r('header', '^server:\\s*gitlab', 'high'),
    r('script', 'gitlab\\.io', 'medium')
  ]),
  t('Azure CDN', 'cdn', '💙', [
    r('header', '^x-azure-ref:', 'high'),
    r('script', 'azureedge\\.net', 'high')
  ]),
  t('Google Cloud CDN', 'cdn', '🔵', [
    r('header', '^x-goog', 'high'),
    r('script', 'googleapis\\.com', 'medium')
  ]),
  t('Firebase Hosting', 'cdn', '🔥', [
    r('header', '^x-firebase-hosting:', 'high'),
    r('script', 'firebaseapp\\.com', 'high')
  ]),
  t('Heroku', 'cdn', '🟣', [
    r('header', '^x-heroku', 'high'),
    r('script', 'herokuapp\\.com', 'high')
  ]),
  t('DigitalOcean', 'cdn', '🌊', [
    r('script', 'digitaloceanspaces\\.com', 'high'),
    r('header', '^server:\\s*digitalocean', 'medium')
  ]),
  t('Fly.io', 'cdn', '🪰', [
    r('header', '^x-fly', 'high'),
    r('script', 'fly\\.dev', 'medium')
  ]),
  t('Render', 'cdn', '🎨', [
    r('header', '^x-render', 'high'),
    r('script', 'onrender\\.com', 'high')
  ]),
  t('Surge.sh', 'cdn', '🌊', [
    r('header', '^server:\\s*surge', 'high'),
    r('script', 'surge\\.sh', 'high')
  ]),
  t('WP Engine', 'cdn', '🛠️', [
    r('header', '^x-powered-by:\\s*wp engine', 'high'),
    r('header', '^server:\\s*wp engine', 'high')
  ]),
  t('Kinsta', 'cdn', '🦖', [
    r('header', '^x-kinsta', 'high'),
    r('header', '^server:\\s*kinsta', 'high')
  ]),
  t('SiteGround', 'cdn', '🏗️', [
    r('header', '^x-siteground', 'high'),
    r('script', 'siteground', 'medium')
  ]),
  t('Cloudways', 'cdn', '☁️', [
    r('header', '^x-cloudways', 'high')
  ]),
  t('OVHcloud', 'cdn', '🇫🇷', [
    r('header', '^server:\\s*ovh', 'high'),
    r('script', 'ovh\\.net', 'medium')
  ]),
  t('Rackspace', 'cdn', '🍳', [
    r('header', '^server:\\s*rackspace', 'high')
  ]),
  t('AWS Lightsail', 'cdn', '💡', [
    r('script', 'lightsail\\.amazonaws\\.com', 'high')
  ])
];
