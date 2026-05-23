#!/usr/bin/env node
/**
 * lint-agent-tools-vs-description.cjs
 *
 * Catches the GSD-SEC-005 pattern: an agent definition (`agents/*.md`) whose
 * `description:` advertises "Read-only" while its `tools:` line grants a
 * write-capable tool (Write, Edit, Bash, NotebookEdit). The orchestrator
 * and any downstream model use the description as a privilege contract —
 * keeping it honest is a least-privilege guarantee.
 *
 * Failure cases (lint exits non-zero):
 *   1. Description mentions "Read-only" (any casing) without a write-aware
 *      qualifier, AND tools includes any of Write|Edit|Bash|NotebookEdit.
 *
 * Pass cases:
 *   - Description does not mention "read-only".
 *   - Description mentions "read-only" but is qualified by an output-file
 *     phrase such as "writes a single PATTERNS.md", "produces SECURITY.md",
 *     "outputs UI-SPEC.md", etc. — the qualifier must name a `.md|.json|.yaml|.cjs|.js|.ts`
 *     file by extension within the same description string.
 *
 * Exit codes:
 *   0 — no violations
 *   1 — at least one violation
 *   2 — usage / file-read error
 *
 * Invocation:
 *   node scripts/lint-agent-tools-vs-description.cjs
 *   node scripts/lint-agent-tools-vs-description.cjs agents/gsd-pattern-mapper.md   # single file
 */

'use strict';

const fs = require('fs');
const path = require('path');

const WRITE_CAPABLE_TOOLS = ['Write', 'Edit', 'Bash', 'NotebookEdit'];

// Strict qualifier: the description must explicitly bound the write surface
// when claiming "read-only". A bare `produces PATTERNS.md` is NOT enough — an
// autonomous orchestrator can still read "Read-only codebase analysis" as a
// whole-agent guarantee. Acceptable phrasings that demonstrate the author
// thought about the write scope:
//
//   - "writes a single FOO.md"
//   - "writes only FOO.md"
//   - "writes to FOO.md" / "writes to <dir>"
//   - "outputs a single FOO.md" / "outputs only FOO.md"
//   - "produces a single FOO.md" / "produces only FOO.md"
//   - "no mutations to source"
//   - "does not modify source"
const STRICT_QUALIFIER = new RegExp(
  [
    '(writes?|outputs?|produces?|generates?|emits?)\\s+(a\\s+single|only|to)\\b',
    'no\\s+mutations\\s+to\\s+source',
    'does\\s+not\\s+modify\\s+(source|any\\s+source)',
    'reads?\\s+source\\s+code\\s+only',
  ].join('|'),
  'i',
);
const READ_ONLY_PHRASE = /\bread[-\s]only\b/i;

function parseFrontmatter(content) {
  const m = content.match(/^---\n([\s\S]*?)\n---/);
  if (!m) return null;
  const out = {};
  for (const line of m[1].split('\n')) {
    const sep = line.indexOf(':');
    if (sep === -1) continue;
    const key = line.slice(0, sep).trim();
    const value = line.slice(sep + 1).trim();
    if (key && value && !key.startsWith('#')) {
      out[key] = value;
    }
  }
  return out;
}

function listTools(toolsValue) {
  if (!toolsValue) return [];
  // Two accepted forms:
  //   tools: Read, Write, Bash, Grep
  //   tools:
  //     - Read
  //     - Write
  // The second form is multi-line and our flat parseFrontmatter() won't
  // capture the bullets. Treat as best-effort: if the value looks like a
  // CSV, split on commas; otherwise return empty (the multi-line case is
  // handled by a second pass below).
  if (toolsValue.startsWith('-')) return [];
  return toolsValue.split(',').map((t) => t.trim()).filter(Boolean);
}

function listToolsMultiline(content) {
  // Matches: tools:\n  - Read\n  - Write\n...
  const m = content.match(/^tools:\s*\n((?:\s+-\s+\S+\n?)+)/m);
  if (!m) return [];
  return m[1]
    .split('\n')
    .map((line) => line.replace(/^\s*-\s*/, '').trim())
    .filter(Boolean);
}

function checkAgent(filePath) {
  let content;
  try {
    content = fs.readFileSync(filePath, 'utf-8');
  } catch (err) {
    return { ok: false, fatal: true, error: `read failed: ${err.message}` };
  }
  const fm = parseFrontmatter(content);
  if (!fm) return { ok: true, reason: 'no frontmatter' };

  const description = fm.description || '';
  let tools = listTools(fm.tools);
  if (tools.length === 0) tools = listToolsMultiline(content);

  const writeCapable = tools.filter((t) => WRITE_CAPABLE_TOOLS.includes(t));

  if (writeCapable.length === 0) {
    // No write-capable tools — the description can claim read-only freely.
    return { ok: true };
  }

  if (!READ_ONLY_PHRASE.test(description)) {
    // No "read-only" claim — nothing to validate.
    return { ok: true };
  }

  if (STRICT_QUALIFIER.test(description)) {
    // Description explicitly bounds the write surface — orchestrator-readable.
    return { ok: true };
  }

  return {
    ok: false,
    error:
      `description advertises "read-only" without an explicit write-surface qualifier, ` +
      `but tools include write-capable: ${writeCapable.join(', ')}. ` +
      `Add one of: "writes a single FOO.md", "writes only FOO.md", "writes to FOO.md", ` +
      `"outputs a single FOO.md", "no mutations to source", or "reads source code only".`,
    tools: writeCapable,
    description,
  };
}

function main() {
  const argv = process.argv.slice(2);
  let agentFiles;
  if (argv.length > 0) {
    agentFiles = argv.map((p) => path.resolve(p));
  } else {
    const agentsDir = path.resolve(__dirname, '..', 'agents');
    if (!fs.existsSync(agentsDir)) {
      process.stderr.write(`agents/ not found at ${agentsDir}\n`);
      process.exit(2);
    }
    agentFiles = fs
      .readdirSync(agentsDir)
      .filter((f) => f.endsWith('.md') || f.endsWith('.agent.md'))
      .map((f) => path.join(agentsDir, f));
  }

  const violations = [];
  for (const file of agentFiles) {
    const result = checkAgent(file);
    if (result.fatal) {
      process.stderr.write(`✗ ${file}: ${result.error}\n`);
      process.exit(2);
    }
    if (!result.ok) {
      violations.push({ file, ...result });
    }
  }

  if (violations.length === 0) {
    process.stdout.write(`✓ ${agentFiles.length} agent file(s) — no description/tools mismatches\n`);
    process.exit(0);
  }

  for (const v of violations) {
    process.stderr.write(`✗ ${v.file}\n  ${v.error}\n`);
  }
  process.stderr.write(`\n${violations.length} agent file(s) failed lint.\n`);
  process.exit(1);
}

if (require.main === module) {
  main();
}

module.exports = { checkAgent, parseFrontmatter, listTools, listToolsMultiline };
