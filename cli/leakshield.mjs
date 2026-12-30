#!/usr/bin/env node
/**
 * LeakShield CLI — Zero-dependency secret, PII, and hidden-Unicode scanner/scrubber.
 * Usage:
 *   node cli/leakshield.mjs <file> [--redact] [--json] [--fail-on-find]
 *   cat .env | node cli/leakshield.mjs --redact
 */

import fs from 'node:fs';

const SECRET_RULES = [
  { id: 'PRIVATE_KEY', re: /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g },
  { id: 'GITHUB_TOKEN', re: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{22,}\b/g },
  { id: 'OPENAI_KEY', re: /\bsk-(?:proj-)?[A-Za-z0-9_-]{24,}\b/g },
  { id: 'ANTHROPIC_KEY', re: /\bsk-ant-[A-Za-z0-9_-]{24,}\b/g },
  { id: 'AWS_ACCESS_KEY', re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g },
  { id: 'GOOGLE_API_KEY', re: /\bAIza[0-9A-Za-z_-]{35}\b/g },
  { id: 'STRIPE_KEY', re: /\b(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{20,}\b/g },
  { id: 'SLACK_TOKEN', re: /\bxox[baprs]-[0-9A-Za-z-]{18,}\b/g },
  { id: 'JWT_TOKEN', re: /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{10,}\b/g },
  { id: 'HF_TOKEN', re: /\bhf_[A-Za-z0-9]{20,}\b/g },
  { id: 'GROQ_KEY', re: /\bgsk_[A-Za-z0-9]{24,}\b/g },
  { id: 'SENDGRID_KEY', re: /\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{20,}\b/g },
  { id: 'DB_URI', re: /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis):\/\/[^\s'"`<>,;)]+/gi },
  { id: 'BEARER_TOKEN', re: /\bBearer\s+[A-Za-z0-9._~+/=-]{20,}\b/g }
];

const UNICODE_RE = /[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]/g;

function shannonEntropy(str) {
  const freq = {};
  for (let i = 0; i < str.length; i++) freq[str[i]] = (freq[str[i]] || 0) + 1;
  let h = 0;
  for (const k in freq) {
    const p = freq[k] / str.length;
    h -= p * Math.log2(p);
  }
  return h;
}

function scanText(input) {
  const findings = [];
  const counts = {};
  const map = new Map();
  let out = input;

  function placeholder(type, val) {
    if (map.has(val)) return map.get(val);
    counts[type] = (counts[type] || 0) + 1;
    const ph = `<${type}_${counts[type]}>`;
    map.set(val, ph);
    return ph;
  }

  const uni = out.match(UNICODE_RE);
  if (uni && uni.length) {
    findings.push({ rule: 'HIDDEN_UNICODE', count: uni.length });
    out = out.replace(UNICODE_RE, '');
  }

  for (const rule of SECRET_RULES) {
    out = out.replace(rule.re, (m) => {
      const ph = placeholder(rule.id, m);
      findings.push({ rule: rule.id, replacement: ph, length: m.length });
      return ph;
    });
  }

  out = out.replace(/(\b[A-Z0-9_]*(?:SECRET|TOKEN|KEY|PASSWORD|PASS|AUTH|CRED)[A-Z0-9_]*\s*[=:]\s*['"]?)([A-Za-z0-9+/_-]{18,})(['"]?)/gi, (full, pre, val, post) => {
    if (/^<[A-Z0-9_]+>$/.test(val)) return full;
    if (shannonEntropy(val) >= 3.6) {
      const ph = placeholder('HIGH_ENTROPY_SECRET', val);
      findings.push({ rule: 'HIGH_ENTROPY', replacement: ph, length: val.length });
      return pre + ph + post;
    }
    return full;
  });

  return { out, findings };
}

const args = process.argv.slice(2);
if (args.includes('--help') || args.includes('-h')) {
  process.stdout.write('Usage: node cli/leakshield.mjs [file] [--redact] [--json] [--fail-on-find]\n');
  process.exit(0);
}
const flags = new Set(args.filter(a => a.startsWith('--')));
const fileArg = args.find(a => !a.startsWith('-'));

let input;
try {
  input = fileArg ? fs.readFileSync(fileArg, 'utf8') : fs.readFileSync(0, 'utf8');
} catch (err) {
  process.stderr.write(`LeakShield: unable to read ${fileArg || 'stdin'} (${err.code || err.message}).\n`);
  process.exit(2);
}
const { out, findings } = scanText(input);

if (flags.has('--json')) {
  process.stdout.write(JSON.stringify({ findingsCount: findings.length, findings }, null, 2) + '\n');
} else if (flags.has('--redact')) {
  process.stdout.write(out);
} else {
  if (!findings.length) {
    process.stdout.write('LeakShield: clean (0 findings).\n');
  } else {
    process.stdout.write(`LeakShield: ${findings.length} finding(s) detected:\n`);
    for (const f of findings) {
      process.stdout.write(`  - ${f.rule}${f.replacement ? ` -> ${f.replacement}` : ` (${f.count} chars)`}\n`);
    }
  }
}

if (flags.has('--fail-on-find') && findings.length > 0) {
  process.exit(1);
}
