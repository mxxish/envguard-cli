# envguard-cli

Zero-dependency CLI & library for auditing `.env` files, detecting leaked secrets, validating schemas, diffing environments without exposing raw values, emitting SARIF 2.1.0 for GitHub Code Scanning, and generating TypeScript interfaces.

## Usage

```bash
node src/cli.mjs scan .env.example
node src/cli.mjs scan .env.example --format sarif
node src/cli.mjs validate .env.example --schema examples/envguard.schema.json
node src/cli.mjs diff .env.dev .env.prod
node src/cli.mjs codegen examples/envguard.schema.json --name RuntimeEnv
```

## Features

- Strict `.env` parser (comments, `export`, single/double quotes, escape sequences, duplicate detection).
- 9 provider secret regex signatures + Shannon entropy detection for sensitive keys.
- Schema validation (`required`, `type`: `port`/`number`/`boolean`/`url`, `enum`, `minLength`, `pattern`).
- Safe secret-blind environment diffing.
- SARIF 2.1.0 output ready for GitHub Actions Code Scanning.

## Testing

```bash
npm test
```

## License

MIT — see [LICENSE](LICENSE).
