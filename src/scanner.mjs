/**
 * Secret pattern + Shannon entropy scanner for .env files.
 */
const SECRET_PATTERNS = [
  { id: 'aws-access-key', severity: 'critical', regex: /\bAKIA[0-9A-Z]{16}\b/, desc: 'AWS Access Key ID' },
  { id: 'github-pat', severity: 'critical', regex: /\bgh[pousr]_[A-Za-z0-9_]{30,}\b/, desc: 'GitHub Personal Access Token' },
  { id: 'openai-key', severity: 'critical', regex: /\bsk-[A-Za-z0-9_-]{24,}\b/, desc: 'OpenAI-style API Key' },
  { id: 'stripe-live-key', severity: 'critical', regex: /\b(sk|rk)_live_[A-Za-z0-9]{16,}\b/, desc: 'Stripe Live Secret Key' },
  { id: 'slack-token', severity: 'high', regex: /\bxox[baprs]-[0-9A-Za-z-]{10,}\b/, desc: 'Slack API Token' },
  { id: 'private-key', severity: 'critical', regex: /-----BEGIN (RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----/, desc: 'PEM Private Key Material' },
  { id: 'jwt-token', severity: 'medium', regex: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/, desc: 'Hardcoded JWT Token' },
  { id: 'db-url-password', severity: 'high', regex: /(postgres|mysql|mongodb(\+srv)?|redis):\/\/[^:\s]+:[^@\s]+@/, desc: 'Connection URL containing embedded password' },
  { id: 'google-api-key', severity: 'high', regex: /\bAIza[0-9A-Za-z\-_]{35}\b/, desc: 'Google API Key' },
];

const PLACEHOLDER_RE = /^(your[_-]|change[_-]?me|example|placeholder|xxx+|todo|localhost|<.*>|\$\{.*\})$/i;

export function shannonEntropy(str) {
  if (!str) return 0;
  const freq = new Map();
  for (const ch of str) freq.set(ch, (freq.get(ch) || 0) + 1);
  let h = 0;
  for (const count of freq.values()) {
    const p = count / str.length;
    h -= p * Math.log2(p);
  }
  return Math.round(h * 1000) / 1000;
}

export function scanSecrets(parsed) {
  const findings = [];
  for (const entry of parsed.entries) {
    if (!entry.valid) {
      findings.push({
        rule: 'syntax-error',
        severity: 'high',
        key: entry.key || '<unknown>',
        line: entry.line,
        message: entry.error,
      });
      continue;
    }

    const val = entry.value.trim();
    if (!val || PLACEHOLDER_RE.test(val)) continue;

    for (const pat of SECRET_PATTERNS) {
      if (pat.regex.test(val)) {
        findings.push({
          rule: pat.id,
          severity: pat.severity,
          key: entry.key,
          line: entry.line,
          message: `Detected ${pat.desc}`,
        });
      }
    }

    const isSecretName = /(SECRET|TOKEN|PASSWORD|API_KEY|PRIVATE_KEY|ACCESS_KEY)/i.test(entry.key);
    const entropy = shannonEntropy(val);
    if (isSecretName && val.length >= 24 && entropy >= 4.2 && !findings.some((f) => f.line === entry.line && f.severity === 'critical')) {
      findings.push({
        rule: 'high-entropy-secret',
        severity: 'medium',
        key: entry.key,
        line: entry.line,
        message: `High-entropy value (H=${entropy}, len=${val.length}) in sensitive variable`,
      });
    }
  }

  for (const dup of parsed.duplicates) {
    findings.push({
      rule: 'duplicate-key',
      severity: 'low',
      key: dup.key,
      line: dup.line,
      message: `Duplicate key (first defined on line ${dup.firstLine})`,
    });
  }

  return findings;
}
