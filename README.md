# bitbadger-secret-redactor

Zero-dependency **secret & PII redactor** (CLI + TypeScript/JavaScript library) for scrubbing API keys, JWTs, database passwords, PEM private keys, emails, IPs, and phone numbers **before pasting logs or stack traces into ChatGPT, Claude, or GitHub Issues**.

> **Prefer a zero-install browser UI?** Try the 100% client-side, zero-upload web version at **[bitbadger.dev/secret-redactor/](https://bitbadger.dev/secret-redactor/)** (part of the [BitBadger](https://bitbadger.dev/) local-first developer toolkit).

## Features

- **Zero dependencies** — pure TypeScript/ESM, works in Node.js 18+, browsers, and Edge runtimes.
- **Preserves debugging correlation** — deterministic indexed placeholders (`[REDACTED_EMAIL_1]`, `[REDACTED_OPENAI_KEY_1]`) map identical secrets to the same label across lines, so AI can still trace request flows without ever seeing real credentials.
- **Handles tricky real-world edge cases**:
  - Database URIs whose passwords contain `@` (e.g. `postgres://admin:S3cur3P@ss!@db.internal:5432/prod`).
  - Never corrupts 13-digit millisecond Unix timestamps, 64-bit Snowflake IDs, or semver strings (`v1.2.3.4`).
  - Preserves `127.0.0.1` / `0.0.0.0` loopback IPs by default.
- **Reversible locally** — restore indexed placeholders back to original values locally with `restoreRedactedText()`.

## CLI Quick Start

Pipe any log or `.env` file straight from your terminal:

```bash
cat error.log | npx bitbadger-secret-redactor
```

Or pass a file path with custom internal terms:

```bash
npx bitbadger-secret-redactor ./production.log --custom "acme.internal,ProjectApollo" --stats
```

Use `--simple` if you prefer plain `[REDACTED]` instead of indexed placeholders.

## Library Usage (TypeScript / JavaScript)

```bash
npm install bitbadger-secret-redactor
```

```ts
import { redactSecrets, restoreRedactedText } from 'bitbadger-secret-redactor';

const rawLog = `
Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c3JfMSJ9.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c
OPENAI_API_KEY=sk-demo-00000000000000000000000000000000
DATABASE_URL=postgres://admin:S3cur3P@ss2026!@db.internal:5432/billing
Client: alice@acme.dev (retry for alice@acme.dev)
`;

const result = redactSecrets(rawLog);
console.log(result.output);
// Authorization: Bearer [REDACTED_JWT_1]
// OPENAI_API_KEY=[REDACTED_OPENAI_KEY_1]
// DATABASE_URL=postgres://[REDACTED_DB_CREDENTIALS_1]@db.internal:5432/billing
// Client: [REDACTED_EMAIL_1] (retry for [REDACTED_EMAIL_1])

// Optional: restore placeholders locally
const restored = restoreRedactedText(result.output, result.entries);
```

## Supported Secret & PII Categories

| Category | Examples Detected |
| :--- | :--- |
| **Cloud & AI API Keys** | OpenAI (`sk-...`, `sk-proj-...`), Anthropic (`sk-ant-...`), GitHub (`ghp_...`, `github_pat_...`), AWS (`AKIA...`), Stripe (`sk_live_...`), Slack (`xoxb-...`), Google (`AIza...`), `Bearer` tokens, `api_key=` / `password=` pairs |
| **JWT Tokens** | 3-segment Base64URL JWTs (`eyJ...`) |
| **Database URIs** | `postgres://`, `mysql://`, `mongodb+srv://`, `redis://`, `amqp://` credentials (keeps protocol & host readable) |
| **Private Keys** | PEM `-----BEGIN ... PRIVATE KEY-----` blocks |
| **Emails & IPs** | Email addresses & validated IPv4 addresses (optionally keeping `127.0.0.1`) |
| **Phones & Custom** | International/mobile phone numbers + comma-separated custom terms |

## More Local-First Tools

Built by [BitBadger](https://bitbadger.dev/) — 100% client-side, zero-upload developer utilities:
- [Log & Prompt Secret Redactor](https://bitbadger.dev/secret-redactor/)
- [100MB+ Local JSONL Viewer](https://bitbadger.dev/jsonl-viewer/)
- [Lossless JSON Formatter & Repairer](https://bitbadger.dev/)
- [YAML ↔ JSON Converter](https://bitbadger.dev/yaml-json-converter/)

## License

MIT
