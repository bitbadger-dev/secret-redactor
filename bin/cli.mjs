#!/usr/bin/env node
import fs from 'node:fs';
import { parseCustomTerms, redactSecrets } from '../dist/index.js';

const args = process.argv.slice(2);
let mode = 'indexed';
let customTerms = [];
let showStats = false;
let filePath = null;

for (let i = 0; i < args.length; i++) {
  const arg = args[i];
  if (arg === '-h' || arg === '--help') {
    console.log(`bitbadger-secret-redactor — Zero-dependency local secret & PII scrubber

Usage:
  cat error.log | npx bitbadger-secret-redactor [options]
  npx bitbadger-secret-redactor <file> [options]

Options:
  --simple            Replace all matches with [REDACTED] instead of indexed placeholders
  --custom <terms>    Comma-separated custom terms to redact (e.g. "acme.internal,ProjectX")
  --stats             Print redaction count summary to stderr
  -h, --help          Show this help message

Live zero-upload web UI: https://bitbadger.dev/secret-redactor/`);
    process.exit(0);
  } else if (arg === '--simple') {
    mode = 'simple';
  } else if (arg === '--stats') {
    showStats = true;
  } else if (arg === '--custom' && args[i + 1]) {
    customTerms = parseCustomTerms(args[++i]);
  } else if (!arg.startsWith('-')) {
    filePath = arg;
  }
}

async function readInput() {
  if (filePath) {
    return fs.readFileSync(filePath, 'utf8');
  }
  if (process.stdin.isTTY) {
    console.error('No input provided. Pipe stdin or pass a file path. Run with --help for usage.');
    process.exit(1);
  }
  const chunks = [];
  for await (const chunk of process.stdin) {
    chunks.push(chunk);
  }
  return Buffer.concat(chunks).toString('utf8');
}

const raw = await readInput();
const result = redactSecrets(raw, { mode, customTerms });
process.stdout.write(result.output);

if (showStats) {
  console.error(
    `\n[bitbadger-secret-redactor] Redacted ${result.totalMatches} match(es) across ${result.uniqueSecrets} unique secret(s).`
  );
}
