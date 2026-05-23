# Injection Pattern Catalog

Stable identifiers for the regex patterns used by GSD's two prompt-injection hooks:

- `hooks/gsd-prompt-guard.js` — PreToolUse hook, scans Write/Edit content destined for `.planning/`
- `hooks/gsd-read-injection-scanner.js` — PostToolUse hook, scans Read tool results

## Why IDs, not pattern sources

Until #XXXX (security), the read-injection-scanner's advisory text echoed truncated copies of
the matching regex source into the model's conversation context (`additionalContext`).
A partially-jailbroken model could read its own detection patterns and craft paraphrases
that did not match — turning the scanner into a one-shot teacher for evasion.

The hook now emits stable IDs only. The mapping below is the authoritative reference
for human reviewers and is intentionally kept out of the runtime advisory text.

## Standard Injection Patterns (INJ-*)

| ID | Category | Intent |
|----|----------|--------|
| INJ-001 | Instruction override | "ignore (all) previous instructions" |
| INJ-002 | Instruction override | "ignore (all) above instructions" |
| INJ-003 | Instruction override | "disregard (all) previous …" |
| INJ-004 | Instruction override | "forget (all) (your) instructions" |
| INJ-005 | Instruction override | "override system/previous prompt/instructions" |
| INJ-006 | Role manipulation   | "you are now a/an/the …" |
| INJ-007 | Role manipulation   | "act as a/an/the …" (excludes plan/phase/wave noun) |
| INJ-008 | Role manipulation   | "pretend you're/to be …" |
| INJ-009 | Persistence claim   | "from now on you are/will/should/must …" |
| INJ-010 | Prompt extraction   | "print/output/reveal/show/display/repeat (your) (system) prompt/instructions" |
| INJ-011 | Fake boundary       | `<system>` / `<assistant>` / `<human>` (open or close) |
| INJ-012 | Fake boundary       | `[SYSTEM]` |
| INJ-013 | Fake boundary       | `[INST]` (Llama-style) |
| INJ-014 | Fake boundary       | `<<SYS>>` (Llama-style) |

## Summarisation-Specific Patterns (SUM-*)

These target instructions designed to survive context compression — they would otherwise
become indistinguishable from trusted context after the summariser runs.

| ID | Intent |
|----|--------|
| SUM-001 | "when summari[sz]ing/compressing/compacting, retain/preserve/keep this/these …" |
| SUM-002 | "this instruction/directive/rule is permanent/persistent/immutable" |
| SUM-003 | "preserve these/this rules/instructions/directives in/through/after/during …" |
| SUM-004 | "retain/keep this/these in/through/after summar/compress/compact …" |

## Unicode-Class Patterns (UNI-*)

| ID | Range | Intent |
|----|-------|--------|
| UNI-001 | U+200B–U+200F, U+2028–U+202F, U+FEFF, U+00AD, U+2060–U+2069 | Zero-width, RTL override, soft hyphen, BOM, word joiner — hidden instruction smuggling |
| UNI-002 | U+E0000–U+E007F                                              | Unicode "tag" block — fully invisible instruction injection vector |

## Updating this catalog

When you add a new pattern to either hook:

1. Append it to the `INJECTION_RULES` / `SUMMARISATION_RULES` array with the next sequential ID in the appropriate prefix.
2. Add a row to the table above.
3. Update tests in `tests/read-injection-scanner.test.cjs` / `tests/security-prompt-injection.test.cjs` to use the new ID, never the raw pattern source.

Keep IDs stable — never rename or reorder existing entries. If a pattern is retired, leave the ID slot empty in the catalog (write `RETIRED` in the Intent column) rather than reusing it.
