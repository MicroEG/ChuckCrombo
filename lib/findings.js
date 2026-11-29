// Local-only risk roll-up. No network calls, no external scoring service.

const WEIGHTS = { critical: 25, high: 15, medium: 8, low: 3, info: 0 };

function sectionFor(sections, key) {
  const section = sections && sections[key];
  return section && section.data ? { data: section.data, source: section.source || '', fetchedAt: section.fetchedAt || null } : null;
}

function evidenceText(value) {
  if (value == null) return '';
  const text = typeof value === 'string' ? value : JSON.stringify(value);
  return text.length > 300 ? `${text.slice(0, 297)}...` : text;
}

export function buildFindings(state, workspace, { generatedAt = Date.now() } = {}) {
  const sections = (state && state.sections) || {};
  const items = [];

  function add({ id, title, severity, section, evidence, queryUrl, recommendation, raw }) {
    const override = workspace && workspace.findingOverrides && workspace.findingOverrides[id];
    const tags = override && Array.isArray(override.tags) ? override.tags : [];
    items.push({
      id,
      title,
      severity: override && override.severity ? override.severity : severity,
      section,
      evidence: evidenceText(evidence),
      source: (sectionFor(sections, section) || {}).source || 'local analysis',
      queryUrl: queryUrl || null,
      fetchedAt: (sectionFor(sections, section) || {}).fetchedAt || null,
      recommendation,
      raw: evidenceText(raw),
      tags: tags.filter(Boolean).map(String),
      analystNote: override && override.note ? String(override.note) : ''
    });
  }

  const timeline = sectionFor(sections, 'timeline');
  if (timeline) {
    const data = timeline.data;
    const held = (data.statuses || []).filter((status) => /hold/i.test(String(status)));
    if (held.length) {
      add({
        id: 'domain-hold',
        title: 'Registry hold status observed',
        severity: 'high',
        section: 'timeline',
        evidence: held.join(', '),
        recommendation: 'Verify ownership and registrar status before relying on this domain.'
      });
    }
    if (data.daysRemaining != null && data.daysRemaining < 0) {
      add({
        id: 'domain-expired',
        title: 'Domain registration has expired',
        severity: 'medium',
        section: 'timeline',
        evidence: `Expiration: ${data.expires}`,
        recommendation: 'Confirm whether the registration was renewed.'
      });
    } else if (data.daysRemaining != null && data.daysRemaining <= 30) {
      add({
        id: 'domain-expiring',
        title: 'Domain expires within 30 days',
        severity: 'low',
        section: 'timeline',
        evidence: `${data.daysRemaining} days remaining (${data.expires})`,
        recommendation: 'Note the upcoming renewal window in the engagement record.'
      });
    }
    if (data.registrarAbuse && !data.registrarAbuse.email) {
      add({
        id: 'abuse-contact-missing',
        title: 'No registrar abuse email published',
        severity: 'info',
        section: 'timeline',
        evidence: data.registrarAbuse || 'Registrar entity not found',
        recommendation: 'Use the registrar WHOIS page if an abuse contact is needed.'
      });
    }
    const endpoints = (data.history && data.history.endpoints) || [];
    const risky = endpoints.filter((entry) => /\.(?:env|bak|config)(?:[?#]|$)/i.test(entry.url || ''));
    if (risky.length && !(sections.leaks && sections.leaks.data)) {
      add({
        id: 'archive-exposed-files',
        title: 'Archived config/backup paths observed',
        severity: 'medium',
        section: 'timeline',
        evidence: risky.slice(0, 5).map((entry) => entry.url).join('\n'),
        queryUrl: 'https://web.archive.org/cdx/search/cdx',
        recommendation: 'Check whether these paths still exist and whether they leaked secrets.'
      });
    }
  }

  const dns = sectionFor(sections, 'dns');
  if (dns && dns.data.security && !dns.data.security.error) {
    const security = dns.data.security;
    const auth = security.emailAuth || {};
    const spf = auth.spf || {};
    const dmarc = auth.dmarc || {};
    const dkim = auth.dkim || {};
    const hardening = security.dnsHardening || {};

    if (!spf.found) {
      add({
        id: 'spf-missing',
        title: 'SPF record missing',
        severity: 'medium',
        section: 'dns',
        evidence: 'No v=spf1 TXT record found at the domain apex',
        queryUrl: 'https://dns.google/resolve?type=TXT',
        recommendation: 'Publish an SPF record that enumerates authorized mail senders.'
      });
    } else if (Number(spf.lookups) > 10) {
      add({
        id: 'spf-lookups',
        title: 'SPF record appears to exceed lookup limit',
        severity: 'low',
        section: 'dns',
        evidence: spf.record,
        recommendation: 'Flatten or reduce included SPF mechanisms (limit is 10 DNS lookups).'
      });
    }

    if (!dmarc.found) {
      add({
        id: 'dmarc-missing',
        title: 'DMARC record missing',
        severity: 'high',
        section: 'dns',
        evidence: 'No v=DMARC1 TXT record found at _dmarc',
        queryUrl: 'https://dns.google/resolve?type=TXT',
        recommendation: 'Publish DMARC starting with p=none, then move to enforcement.'
      });
    } else if (dmarc.policy === 'none') {
      add({
        id: 'dmarc-monitor-only',
        title: 'DMARC is in monitor-only mode',
        severity: 'medium',
        section: 'dns',
        evidence: dmarc.record,
        recommendation: 'Move to p=quarantine or p=reject after reviewing reports.'
      });
    } else if (dmarc.pct && Number(dmarc.pct) < 100) {
      add({
        id: 'dmarc-partial',
        title: 'DMARC applies to a subset of mail',
        severity: 'low',
        section: 'dns',
        evidence: `pct=${dmarc.pct}`,
        recommendation: 'Increase pct toward 100 once enforcement is stable.'
      });
    }

    if (!dkim.found || !dkim.found.length) {
      add({
        id: 'dkim-selectors',
        title: 'No common DKIM selectors found',
        severity: 'low',
        section: 'dns',
        evidence: `Tried: ${(dkim.selectorsTried || []).join(', ')}`,
        recommendation: 'Confirm the real selector with the mail provider; discovery is heuristic.'
      });
    }
    if (!auth.tlsRpt || !auth.tlsRpt.found) {
      add({
        id: 'tlsrpt-missing',
        title: 'SMTP TLS reporting not observed',
        severity: 'info',
        section: 'dns',
        evidence: 'No v=TLSRPTv1 TXT record at _smtp-tlsrpt',
        recommendation: 'Consider TLS-RPT to monitor SMTP TLS failures.'
      });
    }
    if (!hardening.dnssec || !hardening.dnssec.enabled) {
      add({
        id: 'dnssec-missing',
        title: 'DNSSEC not observed',
        severity: 'low',
        section: 'dns',
        evidence: 'No DNSKEY/AD flag reported by the resolvers',
        recommendation: 'Enable DNSSEC at the registrar and authoritative DNS host if supported.'
      });
    }
    if (!hardening.caa || !hardening.caa.issue || !hardening.caa.issue.length) {
      add({
        id: 'caa-missing',
        title: 'CAA records missing',
        severity: 'low',
        section: 'dns',
        evidence: 'No CAA issue records observed',
        recommendation: 'Restrict allowed certificate authorities with CAA issue records.'
      });
    }
    for (const candidate of hardening.takeoverCandidates || []) {
      add({
        id: `takeover-${candidate.host || candidate.target}`,
        title: 'Possible subdomain takeover candidate',
        severity: candidate.confidence === 'high' ? 'high' : 'medium',
        section: 'dns',
        evidence: `${candidate.host} → ${candidate.target} (${candidate.service}): ${candidate.note}`,
        recommendation: 'Verify the service binding manually; do not claim or register the resource.'
      });
    }
    if ((hardening.cnameChains || []).length) {
      add({
        id: 'cname-chains',
        title: 'CNAME chains observed',
        severity: 'info',
        section: 'dns',
        evidence: hardening.cnameChains.map((item) => `${item.from} → ${item.to}`).join('\n'),
        recommendation: 'CNAMEs can reveal third-party services and hidden dependencies.'
      });
    }
  }

  const subs = sectionFor(sections, 'subdomains');
  if (subs) {
    const intel = subs.data.certIntel || {};
    if (Number(intel.expiredCount) > 0) {
      add({
        id: 'expired-certificates',
        title: 'Expired certificates observed in CT logs',
        severity: 'medium',
        section: 'subdomains',
        evidence: `${intel.expiredCount} expired certificate(s) in the sample`,
        recommendation: 'Confirm stale hosts are decommissioned and DNS records removed.'
      });
    }
    if (subs.data.certificate && subs.data.certificate.notAfter) {
      const days = Math.ceil((Date.parse(subs.data.certificate.notAfter) - generatedAt) / 86400000);
      if (days <= 30) {
        add({
          id: 'cert-expiring',
          title: 'Newest certificate expires soon',
          severity: days < 0 ? 'high' : 'medium',
          section: 'subdomains',
          evidence: `Expires ${subs.data.certificate.notAfter}`,
          recommendation: 'Ensure renewal is automated for all observed hosts.'
        });
      }
    }
    if ((subs.data.wildcards || []).length) {
      add({
        id: 'wildcard-certs',
        title: 'Wildcard certificates observed',
        severity: 'info',
        section: 'subdomains',
        evidence: `*.${subs.data.wildcards[0]} and ${subs.data.wildcards.length} total`,
        recommendation: 'Wildcard certificates can hide internal or forgotten hostnames.'
      });
    }
    if (subs.data.truncated) {
      add({
        id: 'ct-truncated',
        title: 'Subdomain results were capped',
        severity: 'info',
        section: 'subdomains',
        evidence: `Showing ${subs.data.total} hosts from a larger CT data set`,
        recommendation: 'Treat the host list as partial evidence.'
      });
    }
  }

  const recon = sectionFor(sections, 'recon');
  if (recon) {
    for (const issue of recon.data.issues || []) {
      add({
        id: `http-${issue.id}`,
        title: issue.title,
        severity: issue.severity,
        section: 'recon',
        evidence: issue.detail,
        queryUrl: recon.data.url,
        recommendation: issue.recommendation
      });
    }
    const files = recon.data.files || {};
    if (files.securityTxt && !files.securityTxt.found) {
      let securityUrl = null;
      try {
        if (recon.data.url) securityUrl = new URL('/.well-known/security.txt', recon.data.url).toString();
      } catch {
        securityUrl = null;
      }
      add({
        id: 'security-txt-missing',
        title: 'security.txt not published',
        severity: 'low',
        section: 'recon',
        evidence: '/.well-known/security.txt was not found',
        queryUrl: securityUrl,
        recommendation: 'Publish a security.txt with a disclosure contact.'
      });
    }
    if (Number(recon.data.secrets && recon.data.secrets.count) > 0
      && !(sections.leaks && sections.leaks.data)) {
      add({
        id: 'secret-patterns',
        title: 'Possible secret patterns found in page source',
        severity: 'critical',
        section: 'recon',
        evidence: `${recon.data.secrets.count} pattern(s), redacted in reports`,
        queryUrl: recon.data.url,
        recommendation: 'Verify whether these are real credentials and rotate them if so.'
      });
    }
  }

  const intel = sectionFor(sections, 'intel');
  if (intel) {
    for (const provider of intel.data.providers || []) {
      if (provider.name === 'VirusTotal' && provider.status === 'ok') {
        const malicious = Number(provider.stats && provider.stats.malicious) || 0;
        const suspicious = Number(provider.stats && provider.stats.suspicious) || 0;
        if (malicious || suspicious) {
          add({
            id: 'vt-detections',
            title: 'VirusTotal detections reported',
            severity: malicious ? 'high' : 'medium',
            section: 'intel',
            evidence: `${malicious} malicious, ${suspicious} suspicious`,
            queryUrl: provider.queryUrl,
            fetchedAt: provider.fetchedAt,
            recommendation: 'Review the analysis details before treating detections as confirmed.'
          });
        }
      }
      if (provider.name === 'AlienVault OTX' && provider.status === 'ok' && Number(provider.pulseCount) > 0) {
        add({
          id: 'otx-pulses',
          title: 'OTX threat pulses reference this domain',
          severity: 'medium',
          section: 'intel',
          evidence: `${provider.pulseCount} pulse(s)`,
          queryUrl: provider.queryUrl,
          fetchedAt: provider.fetchedAt,
          recommendation: 'Correlate pulse indicators with observed activity.'
        });
      }
      if (provider.name === 'HIBP' && provider.status === 'ok') {
        const breached = (provider.emailResults || []).filter((item) => (item.breaches || []).length);
        if (breached.length) {
          add({
            id: 'hibp-breaches',
            title: 'Harvested emails appear in known breaches',
            severity: 'high',
            section: 'intel',
            evidence: breached.map((item) => `${item.email}: ${(item.breaches || []).length} breach(es)`).join('\n'),
            queryUrl: provider.queryUrl,
            fetchedAt: provider.fetchedAt,
            recommendation: 'Check password reuse and MFA on affected accounts.'
          });
        }
      }
      if (provider.name === 'GreyNoise' && provider.status === 'ok') {
        const bad = (provider.ipResults || []).filter((item) => /malicious/i.test(item.classification || ''));
        const suspicious = (provider.ipResults || []).filter((item) => /suspicious/i.test(item.classification || ''));
        if (bad.length || suspicious.length) {
          add({
            id: 'greynoise-classification',
            title: 'GreyNoise classified an observed IP',
            severity: bad.length ? 'high' : 'medium',
            section: 'intel',
            evidence: [...bad, ...suspicious].map((item) => `${item.ip}: ${item.classification}`).join('\n'),
            queryUrl: provider.queryUrl,
            fetchedAt: provider.fetchedAt,
            recommendation: 'Correlate with your own telemetry before attributing activity.'
          });
        }
      }
    }
  }

  const leaks = sectionFor(sections, 'leaks');
  if (leaks) {
    for (const item of leaks.data.items || []) {
      add({
        id: `leak-${item.type}-${String(item.evidence).slice(0, 60)}`,
        title: item.title || 'Leak indicator',
        severity: item.severity || 'medium',
        section: 'leaks',
        evidence: `${item.confidence ? `${item.confidence} confidence · ` : ''}${item.evidence}`,
        queryUrl: item.queryUrl,
        fetchedAt: item.fetchedAt,
        recommendation: item.recommendation
          || 'Verify this indicator manually before taking action.'
      });
    }
  }

  const severityCounts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const item of items) {
    if (severityCounts[item.severity] != null) severityCounts[item.severity] += 1;
  }
  const score = Math.min(100, items.reduce(
    (total, item) => total + (WEIGHTS[item.severity] || 0),
    0
  ));

  return {
    status: items.length ? 'ok' : 'empty',
    source: 'local findings engine',
    data: {
      score,
      severityCounts,
      items,
      generatedAt,
      domain: state && state.domain ? state.domain : null
    },
    message: items.length ? '' : 'No findings were generated yet. Run or retry the data sections.',
    fetchedAt: generatedAt
  };
}
