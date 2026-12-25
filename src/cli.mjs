#!/usr/bin/env node
import fs from 'node:fs';
import { diffEnvs, generateTypeScriptEnv, parseEnv, scanSecrets, toSarif, validateAgainstSchema } from './index.mjs';

const args = process.argv.slice(2);
const cmd = args[0];

function usage() {
  console.log(`envguard — Zero-dep .env Security Auditor & Schema Validator

Commands:
  scan <file> [--format text|json|sarif]   Scan .env for leaked secrets & syntax issues
  validate <file> --schema <schema.json>   Validate .env against JSON schema
  diff <envA> <envB>                       Compare keys safely (no secret leakage)
  codegen <schemaOrEnv> [--name AppEnv]    Generate TypeScript interface
`);
}

if (!cmd || cmd === '--help' || cmd === '-h') {
  usage();
  process.exit(0);
}

if (cmd === 'scan') {
  const file = args[1] || '.env';
  const fmtIdx = args.indexOf('--format');
  const fmt = fmtIdx !== -1 ? args[fmtIdx + 1] : 'text';
  const content = fs.readFileSync(file, 'utf8');
  const parsed = parseEnv(content);
  const findings = scanSecrets(parsed);

  if (fmt === 'json') console.log(JSON.stringify({ file, findings }, null, 2));
  else if (fmt === 'sarif') console.log(JSON.stringify(toSarif(findings, file), null, 2));
  else if (!findings.length) console.log(`PASS: No issues detected in ${file} (${parsed.entries.length} entries).`);
  else {
    for (const f of findings) {
      console.log(`[${f.severity.toUpperCase()}] ${file}:${f.line} (${f.rule}) ${f.key} — ${f.message}`);
    }
  }
  const hasHigh = findings.some((f) => f.severity === 'critical' || f.severity === 'high');
  process.exit(hasHigh ? 1 : 0);
}

if (cmd === 'validate') {
  const file = args[1];
  const sIdx = args.indexOf('--schema');
  const schemaFile = sIdx !== -1 ? args[sIdx + 1] : 'envguard.schema.json';
  const envMap = parseEnv(fs.readFileSync(file, 'utf8')).map;
  const schema = JSON.parse(fs.readFileSync(schemaFile, 'utf8'));
  const errors = validateAgainstSchema(envMap, schema);
  if (!errors.length) {
    console.log(`PASS: ${file} satisfies ${schemaFile}.`);
    process.exit(0);
  }
  for (const e of errors) console.log(`[ERROR] ${e.key} (${e.rule}): ${e.message}`);
  process.exit(1);
}

if (cmd === 'diff') {
  const a = parseEnv(fs.readFileSync(args[1], 'utf8')).map;
  const b = parseEnv(fs.readFileSync(args[2], 'utf8')).map;
  const d = diffEnvs(a, b);
  console.log(JSON.stringify(d, null, 2));
  process.exit(d.onlyLeft.length || d.onlyRight.length ? 1 : 0);
}

if (cmd === 'codegen') {
  const target = args[1];
  const nIdx = args.indexOf('--name');
  const name = nIdx !== -1 ? args[nIdx + 1] : 'AppEnv';
  const raw = fs.readFileSync(target, 'utf8');
  const input = target.endsWith('.json') ? JSON.parse(raw) : Object.keys(parseEnv(raw).map);
  process.stdout.write(generateTypeScriptEnv(input, name));
  process.exit(0);
}

usage();
process.exit(1);
