---
name: leakshield-scrubber
description: Scans and redacts API keys, JWTs, database URIs, high-entropy secrets, PII (emails, IPv4, Luhn-valid cards), hidden Unicode/BiDi controls, and prompt-injection payloads before pasting logs or configs into an LLM. Use before sharing .env files, stack traces, cURL commands, or untrusted text.
---
# LeakShield Scrubber

Portable agent skill paired with [LeakShield](https://github.com/NetherMite-Dev/LeakShield) (MIT License) for keeping credentials, PII, and hidden Unicode payloads out of prompts and issue trackers.

## When to Use

- Before pasting `.env` files, stack traces, cURL commands, or production configs into an AI assistant or bug report.
- When running a pre-commit or CI check for leaked tokens or Trojan Source BiDi characters.
- When auditing untrusted third-party text for hidden zero-width characters or prompt-injection directives.

## CLI Workflow

```bash
# Scan a file in CI and fail (exit 1) on secrets or hidden Unicode
node cli/leakshield.mjs .env --fail-on-find

# Full audit including PII and prompt-injection rules
node cli/leakshield.mjs debug.log --all --json

# Redact from stdin to stdout with deterministic placeholders
cat debug.log | node cli/leakshield.mjs --redact --pii > debug.safe.log
```

## Redaction Principles

1. Replace each unique secret or PII value with a deterministic placeholder (`<ANTHROPIC_KEY_1>`, `<DB_URI_1>`, `<EMAIL_1>`) so multi-line references stay consistent.
2. Strip zero-width and BiDi override controls (`U+200B–U+200F`, `U+202A–U+202E`, `U+2060–U+206F`, `U+FEFF`) before passing untrusted text to any model.
3. Never commit raw values; keep local placeholder maps strictly in ephemeral session memory.
