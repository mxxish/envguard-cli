/**
 * .env parser supporting comments, export prefixes, single/double quotes, and escaped newlines.
 */
export function parseEnv(content) {
  const entries = [];
  const duplicates = [];
  const seen = new Map();
  const lines = content.replace(/\r\n/g, '\n').split('\n');

  for (let i = 0; i < lines.length; i++) {
    const lineNo = i + 1;
    const raw = lines[i];
    const trimmed = raw.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;

    const clean = trimmed.startsWith('export ') ? trimmed.slice(7).trim() : trimmed;
    const eqIdx = clean.indexOf('=');
    if (eqIdx === -1) {
      entries.push({ key: '', value: clean, line: lineNo, valid: false, error: 'Missing "=" delimiter' });
      continue;
    }

    const key = clean.slice(0, eqIdx).trim();
    let val = clean.slice(eqIdx + 1).trim();

    if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(key)) {
      entries.push({ key, value: val, line: lineNo, valid: false, error: `Invalid variable name "${key}"` });
      continue;
    }

    if ((val.startsWith('"') && val.endsWith('"') && val.length >= 2) || (val.startsWith("'") && val.endsWith("'") && val.length >= 2)) {
      const quote = val[0];
      val = val.slice(1, -1);
      if (quote === '"') {
        val = val.replace(/\\n/g, '\n').replace(/\\r/g, '\r').replace(/\\"/g, '"').replace(/\\\\/g, '\\');
      }
    } else {
      const hashIdx = val.indexOf(' #');
      if (hashIdx !== -1) val = val.slice(0, hashIdx).trim();
    }

    if (seen.has(key)) {
      duplicates.push({ key, line: lineNo, firstLine: seen.get(key) });
    } else {
      seen.set(key, lineNo);
    }

    entries.push({ key, value: val, line: lineNo, valid: true });
  }

  return {
    entries,
    duplicates,
    map: Object.fromEntries(entries.filter((e) => e.valid).map((e) => [e.key, e.value])),
  };
}

export function maskSecret(value) {
  if (!value) return '<empty>';
  if (value.length <= 6) return '***';
  return `${value.slice(0, 3)}***${value.slice(-2)} (len=${value.length})`;
}
