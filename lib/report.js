// Report builders for JSON/Markdown exports. Reports never include API keys or
// unrevealed secret values; findings carry their own evidence and source URLs.

function clone(value) {
  return value == null ? value : JSON.parse(JSON.stringify(value));
}

function sanitizeSections(sections) {
  const copy = clone(sections || {});
  if (copy.recon && copy.recon.data && copy.recon.data.secrets) {
    copy.recon.data.secrets.matches = (copy.recon.data.secrets.matches || []).map((match) => ({
      kind: match.kind,
      where: match.where,
      redacted: match.redacted
    }));
  }
  if (copy.leaks && copy.leaks.data) {
    for (const key of ['secrets', 'exposedFiles', 'archivePaths', 'breachedEmails', 'publicCodeHits', 'storageHits', 'items']) {
      if (!Array.isArray(copy.leaks.data[key])) continue;
      copy.leaks.data[key] = copy.leaks.data[key].map((item) => {
        const clean = { ...item };
        delete clean.value;
        delete clean.raw;
        delete clean.fragment;
        return clean;
      });
    }
  }
  if (copy.intel && copy.intel.data && Array.isArray(copy.intel.data.providers)) {
    copy.intel.data.providers = copy.intel.data.providers.map((provider) => {
      const clean = clone(provider);
      if (clean.emailResults) {
        clean.emailResults = clean.emailResults.map((item) => ({
          ...item,
          queryUrl: 'https://haveibeenpwned.com/api/v3/breachedAccount/'
        }));
      }
      return clean;
    });
  }
  return copy;
}

export function buildReport(state, workspace, { version = 'unknown' } = {}) {
  const findings = state && state.sections && state.sections.findings;
  return {
    tool: 'ChuckCrombo',
    version,
    domain: state && state.domain ? state.domain : null,
    generatedAt: new Date().toISOString(),
    scope: {
      authorized: Boolean(workspace && workspace.authorized),
      targets: (workspace && workspace.scope) || []
    },
    summary: findings && findings.data ? {
      score: findings.data.score,
      severityCounts: findings.data.severityCounts
    } : null,
    findings: findings && findings.data ? findings.data.items : [],
    notes: (workspace && workspace.notes) || [],
    sections: sanitizeSections(state && state.sections)
  };
}

const cell = (value) => String(value == null ? '' : value)
  .replace(/\|/g, '\\|')
  .replace(/\r?\n/g, '<br>');

export function buildMarkdown(report) {
  const lines = [];
  const domain = report.domain || 'UNKNOWN DOMAIN';
  lines.push(`# ChuckCrombo report — ${domain}`);
  lines.push('');
  lines.push(`- Generated: ${report.generatedAt}`);
  lines.push(`- Extension version: ${report.version}`);
  lines.push(`- Authorized target: ${report.scope.authorized ? 'YES' : 'NO / PASSIVE ONLY'}`);
  lines.push(`- Scope: ${report.scope.targets.join(', ') || domain}`);
  if (report.summary) {
    lines.push(`- Risk score: ${report.summary.score}/100`);
    const counts = report.summary.severityCounts;
    lines.push(`- Findings: ${Object.entries(counts).map(([key, value]) => `${key} ${value}`).join(' · ')}`);
  }
  lines.push('');

  lines.push('## Findings');
  lines.push('');
  if (!report.findings.length) {
    lines.push('No findings were generated.');
  } else {
    lines.push('| Severity | Finding | Section | Recommendation |');
    lines.push('|---|---|---|---|');
    for (const finding of report.findings) {
      lines.push(`| ${cell(finding.severity)} | ${cell(finding.title)} | ${cell(finding.section)} | ${cell(finding.recommendation)} |`);
    }
  }
  lines.push('');

  lines.push('## Evidence');
  lines.push('');
  for (const finding of report.findings) {
    lines.push(`### ${finding.severity.toUpperCase()} — ${finding.title}`);
    lines.push('');
    lines.push(`- Source: ${finding.source || 'local analysis'}`);
    lines.push(`- Observed: ${finding.fetchedAt || 'n/a'}`);
    if (finding.queryUrl) lines.push(`- Query: ${finding.queryUrl}`);
    lines.push('');
    if (finding.evidence) lines.push('```text', finding.evidence, '```', '');
    if (finding.tags && finding.tags.length) lines.push(`- Tags: ${finding.tags.join(', ')}`, '');
    if (finding.analystNote) lines.push(`- Analyst note: ${finding.analystNote}`, '');
  }

  const sections = report.sections || {};
  const timeline = sections.timeline && sections.timeline.data;
  if (timeline) {
    lines.push('## Timeline');
    lines.push('');
    lines.push(`- Created: ${timeline.created || '—'}`);
    lines.push(`- Expires: ${timeline.expires || '—'}`);
    lines.push(`- Registrar: ${timeline.registrar || '—'}`);
    lines.push(`- Name servers: ${(timeline.nameServers || []).join(', ') || '—'}`);
    lines.push(`- EPP status: ${(timeline.statuses || []).join(', ') || '—'}`);
    if (timeline.history) {
      lines.push(`- First archived: ${timeline.history.firstArchived || '—'}`);
      lines.push(`- Last archived: ${timeline.history.lastArchived || '—'}`);
    }
    lines.push('');
  }

  const dns = sections.dns && sections.dns.data;
  if (dns && Array.isArray(dns.records)) {
    lines.push('## DNS records');
    lines.push('');
    lines.push('| Type | Name | Value | TTL |');
    lines.push('|---|---|---|---|');
    for (const record of dns.records) {
      lines.push(`| ${cell(record.type)} | ${cell(record.name)} | ${cell(record.value)} | ${cell(record.ttl)} |`);
    }
    lines.push('');
  }

  const recon = sections.recon && sections.recon.data;
  if (recon) {
    lines.push('## Active-tab recon');
    lines.push('');
    lines.push(`- URL: ${recon.url || '—'}`);
    lines.push(`- Header grade: ${recon.grade || '—'} (${recon.score ?? '—'})`);
    lines.push(`- Files: robots ${recon.files && recon.files.robots && recon.files.robots.found ? 'yes' : 'no'}, sitemap ${recon.files && recon.files.sitemap && recon.files.sitemap.found ? 'yes' : 'no'}, security.txt ${recon.files && recon.files.securityTxt && recon.files.securityTxt.found ? 'yes' : 'no'}`);
    lines.push('');
  }

  const tech = sections.tech && sections.tech.data;
  if (tech) {
    lines.push('## Technology stack');
    lines.push('');
    if (!Array.isArray(tech.categories) || !tech.categories.length) {
      lines.push('No distinct technologies could be identified from publicly available sources.');
    } else {
      lines.push('| Name | Category | Version | Confidence | Evidence |');
      lines.push('|---|---|---|---|---|');
      for (const category of tech.categories) {
        for (const item of category.items || []) {
          const clue = item.evidence && item.evidence[0]
            ? `${item.evidence[0].source}: ${item.evidence[0].evidence}`
            : '—';
          lines.push(`| ${cell(item.name)} | ${cell(category.label)} | ${cell(item.version || 'Unknown')} | ${cell(item.confidence || 'low')} | ${cell(clue)} |`);
        }
      }
    }
    lines.push('');
    lines.push('- Technology detection is based on publicly observable clues and may not be 100% accurate.');
    lines.push('');
  }

  const leaks = sections.leaks && sections.leaks.data;
  if (leaks) {
    lines.push('## Leak indicators');
    lines.push('');
    if (!leaks.summary || !leaks.summary.total) {
      lines.push('No leak indicators were found.');
    } else {
      lines.push(`- Total: ${leaks.summary.total}`);
      lines.push(`- Severity: ${Object.entries(leaks.summary)
        .filter(([key]) => key !== 'total')
        .map(([key, value]) => `${key} ${value}`).join(' · ')}`);
      lines.push('');
      lines.push('| Severity | Type | Evidence | Source |');
      lines.push('|---|---|---|---|');
      for (const item of leaks.items || []) {
        lines.push(`| ${cell(item.severity)} | ${cell(item.type)} | ${cell(item.evidence)} | ${cell(item.source)} |`);
      }
    }
    lines.push('');
    if (Array.isArray(leaks.notes) && leaks.notes.length) {
      for (const note of leaks.notes) lines.push(`- ${note}`);
      lines.push('');
    }
  }

  if (report.notes.length) {
    lines.push('## Analyst notes');
    lines.push('');
    for (const note of report.notes) {
      lines.push(`- [${(note.tags || []).join(', ') || 'note'}] ${note.text}`);
    }
    lines.push('');
  }

  lines.push('---');
  lines.push('Generated locally by ChuckCrombo. Verify findings before acting on them.');
  lines.push('');
  return lines.join('\n');
}
