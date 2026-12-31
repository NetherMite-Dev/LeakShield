# LeakShield

[![GitHub Stars](https://img.shields.io/github/stars/NetherMite-Dev/LeakShield?style=for-the-badge&color=f59e0b)](https://github.com/NetherMite-Dev/LeakShield/stargazers)
[![Live App](https://img.shields.io/badge/Live_Demo-GitHub_Pages-f59e0b?style=for-the-badge&logo=githubpages)](https://nethermite-dev.github.io/LeakShield/)
[![Zero Dependencies](https://img.shields.io/badge/Zero_Dependencies-Offline_HTML_%2B_Node_CLI-10b981?style=for-the-badge)](https://github.com/NetherMite-Dev/LeakShield)
[![License: MIT](https://img.shields.io/badge/License-MIT-64748b?style=for-the-badge)](LICENSE)

> 100% offline secret, API key, JWT, PII, and prompt-injection scrubber with reversible local placeholders and a zero-dependency Node.js CLI.

## Why it exists

Developers paste `.env` files, stack traces, cURL commands, and untrusted web text into AI assistants and issue trackers every day. **LeakShield** runs locally in your browser or terminal with no network requests or backend storage. Scrub credentials before pasting, spot hidden Trojan Unicode or prompt-injection payloads, and restore original values locally when your assistant returns the fixed config.

```mermaid
flowchart LR
    A[Raw .env / Logs / cURL / Untrusted Text] --> B[LeakShield Local Engine]
    B --> C[Secret & Entropy Detectors]
    B --> D[PII & Luhn Card Scanner]
    B --> E[Hidden Unicode & Injection Audit]
    C --> F[Redacted Text with Deterministic Placeholders]
    D --> F
    F --> G[Paste Safely into AI / Issues]
    G --> H[Local Vault Restore]
```

## What it detects

| Category | Rules Covered |
| --- | --- |
| **API keys & tokens** | GitHub (`ghp_`, `github_pat_`), Anthropic (`sk-ant-`), OpenAI (`sk-`, `sk-proj-`), AWS (`AKIA`, `ASIA`), Google (`AIza`), Stripe (`sk_live_`, `rk_live_`), Slack (`xox*`), Hugging Face (`hf_`), Groq (`gsk_`), SendGrid (`SG.`), JWTs, Private Key blocks, DB URIs, Bearer tokens |
| **High-entropy secrets** | Shannon entropy (`H >= 3.6`) check on `SECRET`, `TOKEN`, `KEY`, `PASSWORD`, `AUTH`, and `CRED` assignments |
| **PII & network** | Email addresses, IPv4 addresses, and Luhn-validated payment card numbers |
| **Unicode & prompt injection** | Zero-width spaces (`U+200B`), BiDi override controls (`U+202E`), instruction override phrases, and prompt/key exfiltration attempts |
| **Reversible vault** | Deterministic placeholders (`<GITHUB_TOKEN_1>`, `<ANTHROPIC_KEY_1>`) kept in tab memory for 1-click restoration |

## Quick start

### 1. Browser app (zero build, zero CDN)

Open **[https://nethermite-dev.github.io/LeakShield/](https://nethermite-dev.github.io/LeakShield/)** or run locally. Paste text or drag-and-drop any `.env`, `.log`, `.txt`, or config file directly into the editor:

```bash
git clone https://github.com/NetherMite-Dev/LeakShield.git
cd LeakShield
# Open index.html directly in any browser, or:
python3 -m http.server 8080
```

### 2. Zero-dependency Node.js CLI (CI / pre-commit)

```bash
# Scan a file and exit 1 if any secret or hidden Unicode control is found
node cli/leakshield.mjs .env --fail-on-find

# Redact secrets and PII from stdin to stdout
cat debug.log | node cli/leakshield.mjs --redact --pii > debug.safe.log

# Full JSON audit (secrets + Unicode + PII + prompt-injection rules)
node cli/leakshield.mjs config.txt --all --json
```

## Tests

```bash
npm run check
npm test
```

## AI agent skill

Copy [`SKILL.md`](SKILL.md) into your coding agent's skills directory to run LeakShield redaction checks automatically before sharing logs or configs.

## Keyboard shortcuts

- `Ctrl / Cmd + Shift + C`: Copy redacted output
- `Ctrl / Cmd + K`: Clear raw input

## License

MIT © 2026 [NetherMite-Dev](https://github.com/NetherMite-Dev)
