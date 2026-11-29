// Optional maintenance script: node tools/update-psl.mjs
// Regenerates lib/public_suffixes.js from https://publicsuffix.org/list/public_suffix_list.dat
// The extension itself never runs this script.

import { writeFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const root = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const response = await fetch('https://publicsuffix.org/list/public_suffix_list.dat');
if (!response.ok) throw new Error(`PSL download failed: HTTP ${response.status}`);
const text = await response.text();

const exact = new Set();
const wildcard = new Set();
const exceptions = new Set();

for (const raw of text.split(/\r?\n/)) {
  let rule = raw.trim().toLowerCase();
  if (!rule || rule.startsWith('//')) continue;
  if (rule.startsWith('!')) {
    exceptions.add(rule.slice(1));
  } else if (rule.startsWith('*.')) {
    wildcard.add(rule.slice(2));
  } else {
    exact.add(rule);
  }
}

const jsSet = (name, values) => {
  const items = [...values].sort().map((value) => '  ' + JSON.stringify(value)).join(',\n');
  return `export const ${name} = new Set([\n${items}\n]);\n`;
};

const output = [
  '// Generated from the Mozilla Public Suffix List (publicsuffix.org).',
  '// Do not edit by hand. Regenerate with tools/update-psl.mjs when needed.',
  '',
  jsSet('PSL_EXACT', exact),
  '',
  jsSet('PSL_WILDCARD', wildcard),
  '',
  jsSet('PSL_EXCEPTIONS', exceptions)
].join('\n');

await writeFile(path.join(root, 'lib', 'public_suffixes.js'), output, 'utf8');
console.log(`Wrote ${exact.size} exact, ${wildcard.size} wildcard, ${exceptions.size} exception rules`);
