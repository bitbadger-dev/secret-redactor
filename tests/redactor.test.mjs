import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { parseCustomTerms, redactSecrets, restoreRedactedText } from '../dist/index.js';

const CLI_PATH = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../bin/cli.mjs');

describe('bitbadger-secret-redactor', () => {
  it('redacts API keys, JWTs, DB URIs (including @ in passwords), emails, IPs, and phones', () => {
    const sample = [
      'Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c3JfMSJ9.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c',
      `OPENAI_API_KEY=${'sk-proj-' + 'abc123XYZ7890123456789012345'}`,
      'DATABASE_URL=postgres://admin:S3cur3P@ss2026!@db.internal:5432/prod',
      'user=alice@acme.dev repeat=alice@acme.dev ip=10.24.8.19 loopback=127.0.0.1 phone=13800138000',
      'snowflake_id=12345678901234567890 ts_ms=1700000000000',
    ].join('\n');

    const res = redactSecrets(sample);

    assert.match(res.output, /Authorization: Bearer \[REDACTED_JWT_1\]/);
    assert.match(res.output, /OPENAI_API_KEY=\[REDACTED_OPENAI_KEY_1\]/);
    assert.match(res.output, /postgres:\/\/\[REDACTED_DB_CREDENTIALS_1\]@db\.internal:5432\/prod/);
    assert.match(res.output, /user=\[REDACTED_EMAIL_1\] repeat=\[REDACTED_EMAIL_1\]/);
    assert.match(res.output, /ip=\[REDACTED_IP_1\]/);
    assert.match(res.output, /loopback=127\.0\.0\.1/);
    assert.match(res.output, /phone=\[REDACTED_PHONE_1\]/);
    assert.match(res.output, /snowflake_id=12345678901234567890/);
    assert.match(res.output, /ts_ms=1700000000000/);

    assert.equal(restoreRedactedText(res.output, res.entries), sample);
  });

  it('supports custom terms and simple mode', () => {
    const res = redactSecrets('Deploying Project-Apollo to acme.internal', {
      mode: 'simple',
      customTerms: parseCustomTerms('acme.internal, project-apollo'),
    });
    assert.equal(res.output, 'Deploying [REDACTED] to [REDACTED]');
  });

  it('works via CLI stdin piping', () => {
    const out = execFileSync(process.execPath, [CLI_PATH, '--custom', 'acme.internal'], {
      input: 'email=alice@acme.internal key=AKIAIOSFODNN7EXAMPLE',
      encoding: 'utf8',
    });
    assert.equal(out, 'email=[REDACTED_EMAIL_1] key=[REDACTED_AWS_KEY_1]');
  });
});
