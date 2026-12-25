import assert from 'node:assert/strict';
import test from 'node:test';
import { diffEnvs, generateTypeScriptEnv, parseEnv, scanSecrets, shannonEntropy, toSarif, validateAgainstSchema } from '../src/index.mjs';

test('parseEnv handles quotes, escapes, exports, comments, and duplicates', () => {
  const raw = [
    '# Header comment',
    'export PORT=8080 # inline comment',
    'MESSAGE="hello\\nworld"',
    "SINGLE='raw\\nvalue'",
    'PORT=9090',
    'BAD LINE',
  ].join('\n');
  const parsed = parseEnv(raw);
  assert.equal(parsed.map.PORT, '9090');
  assert.equal(parsed.map.MESSAGE, 'hello\nworld');
  assert.equal(parsed.map.SINGLE, 'raw\\nvalue');
  assert.equal(parsed.duplicates.length, 1);
  assert.equal(parsed.entries.some((e) => !e.valid), true);
});

test('scanSecrets catches provider patterns and skips safe placeholders', () => {
  const fakeAws = 'AKIA' + '1234567890ABCDEF';
  const fakeDb = 'postgres://admin:supersecret@db.internal:5432/app';
  const parsed = parseEnv([
    `AWS_KEY=${fakeAws}`,
    `DATABASE_URL=${fakeDb}`,
    'OPENAI_API_KEY=your_api_key_here',
    'SECRET_KEY=placeholder',
  ].join('\n'));
  const findings = scanSecrets(parsed);
  assert.ok(findings.some((f) => f.rule === 'aws-access-key'));
  assert.ok(findings.some((f) => f.rule === 'db-url-password'));
  assert.ok(!findings.some((f) => f.key === 'OPENAI_API_KEY'));
  assert.ok(shannonEntropy('a1B2c3D4e5F6g7H8i9J0kLmN') > 4.0);
  const sarif = toSarif(findings, '.env.sample');
  assert.equal(sarif.version, '2.1.0');
  assert.equal(sarif.runs[0].results.length, findings.length);
});

test('validateAgainstSchema, diffEnvs, and generateTypeScriptEnv', () => {
  const schema = {
    PORT: { required: true, type: 'port' },
    NODE_ENV: { required: true, enum: ['development', 'production'] },
    API_URL: { required: true, type: 'url' },
    JWT_SECRET: { required: true, minLength: 16 },
  };
  const good = { PORT: '3000', NODE_ENV: 'production', API_URL: 'https://api.example.com', JWT_SECRET: 'long-enough-secret-value' };
  assert.equal(validateAgainstSchema(good, schema).length, 0);

  const bad = { PORT: '99999', NODE_ENV: 'staging', API_URL: 'not-a-url' };
  const errs = validateAgainstSchema(bad, schema);
  assert.equal(errs.length, 4);

  const diff = diffEnvs({ A: '1', B: '2', C: '3' }, { A: '1', B: '9', D: '4' });
  assert.deepEqual(diff, { onlyLeft: ['C'], onlyRight: ['D'], changed: ['B'], identical: ['A'] });

  const ts = generateTypeScriptEnv(schema, 'RuntimeEnv');
  assert.match(ts, /export interface RuntimeEnv/);
  assert.match(ts, /"development" \| "production"/);
});
