export type RedactionCategory =
  | 'privateKeys'
  | 'connectionUris'
  | 'jwt'
  | 'apiKeys'
  | 'emails'
  | 'ips'
  | 'phones'
  | 'custom';

export type RedactionMode = 'indexed' | 'simple';

export interface RedactionOptions {
  categories: Record<Exclude<RedactionCategory, 'custom'>, boolean>;
  mode: RedactionMode;
  customTerms: string[];
  preserveLoopbackIp?: boolean;
}

export interface RedactedEntry {
  placeholder: string;
  original: string;
  category: RedactionCategory;
  label: string;
  count: number;
}

export interface RedactionResult {
  output: string;
  totalMatches: number;
  uniqueSecrets: number;
  countsByCategory: Record<RedactionCategory, number>;
  entries: RedactedEntry[];
}

export const DEFAULT_REDACTION_OPTIONS: RedactionOptions = {
  categories: {
    privateKeys: true,
    connectionUris: true,
    jwt: true,
    apiKeys: true,
    emails: true,
    ips: true,
    phones: true,
  },
  mode: 'indexed',
  customTerms: [],
  preserveLoopbackIp: true,
};

const LOOPBACK_IPS = new Set(['127.0.0.1', '0.0.0.0', '255.255.255.255']);

function escapeRegExp(literal: string): string {
  return literal.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function isValidIpv4(ip: string): boolean {
  const parts = ip.split('.');
  if (parts.length !== 4) return false;
  for (const part of parts) {
    if (part.length === 0 || (part.length > 1 && part.startsWith('0'))) return false;
    const n = Number(part);
    if (!Number.isInteger(n) || n < 0 || n > 255) return false;
  }
  return true;
}

export function parseCustomTerms(raw: string): string[] {
  return Array.from(
    new Set(
      raw
        .split(/[\n,]/)
        .map((s) => s.trim())
        .filter((s) => s.length >= 2)
    )
  ).sort((a, b) => b.length - a.length);
}

/**
 * Zero-dependency secret & PII redactor for logs, stack traces, JSON payloads,
 * and AI prompts. Uses deterministic indexed placeholders by default so debugging
 * correlation is preserved while zero sensitive values leak.
 */
export function redactSecrets(
  input: string,
  partialOptions?: Partial<RedactionOptions>
): RedactionResult {
  const options: RedactionOptions = {
    categories: {
      ...DEFAULT_REDACTION_OPTIONS.categories,
      ...(partialOptions?.categories ?? {}),
    },
    mode: partialOptions?.mode ?? DEFAULT_REDACTION_OPTIONS.mode,
    customTerms: partialOptions?.customTerms ?? DEFAULT_REDACTION_OPTIONS.customTerms,
    preserveLoopbackIp:
      partialOptions?.preserveLoopbackIp ?? DEFAULT_REDACTION_OPTIONS.preserveLoopbackIp,
  };

  const countsByCategory: Record<RedactionCategory, number> = {
    privateKeys: 0,
    connectionUris: 0,
    jwt: 0,
    apiKeys: 0,
    emails: 0,
    ips: 0,
    phones: 0,
    custom: 0,
  };

  if (!input) {
    return {
      output: '',
      totalMatches: 0,
      uniqueSecrets: 0,
      countsByCategory,
      entries: [],
    };
  }

  const labelCounters = new Map<string, number>();
  const valueToEntry = new Map<string, RedactedEntry>();
  const entries: RedactedEntry[] = [];
  let totalMatches = 0;

  const registerReplacement = (
    original: string,
    category: RedactionCategory,
    label: string
  ): string => {
    totalMatches++;
    countsByCategory[category]++;

    const key = `${label}::${original}`;
    const existing = valueToEntry.get(key);
    if (existing) {
      existing.count++;
      return existing.placeholder;
    }

    const nextIdx = (labelCounters.get(label) ?? 0) + 1;
    labelCounters.set(label, nextIdx);
    const placeholder =
      options.mode === 'indexed' ? `[REDACTED_${label}_${nextIdx}]` : '[REDACTED]';

    const entry: RedactedEntry = {
      placeholder,
      original,
      category,
      label,
      count: 1,
    };
    valueToEntry.set(key, entry);
    entries.push(entry);
    return placeholder;
  };

  let out = input;

  // 1. PEM Private Key Blocks
  if (options.categories.privateKeys) {
    out = out.replace(
      /-----BEGIN [A-Z0-9 ]{0,32}PRIVATE KEY-----[\s\S]{0,8192}?-----END [A-Z0-9 ]{0,32}PRIVATE KEY-----/g,
      (match) => registerReplacement(match, 'privateKeys', 'PRIVATE_KEY')
    );
  }

  // 2. Database / Broker Connection URIs with embedded credentials (supports '@' inside passwords)
  if (options.categories.connectionUris) {
    out = out.replace(
      /\b((?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?):\/\/)([^\s'"`@/:]{1,128}:[^\s'"`/]{1,256})@/gi,
      (_match, proto: string, creds: string) => {
        const token = registerReplacement(creds, 'connectionUris', 'DB_CREDENTIALS');
        return `${proto}${token}@`;
      }
    );
  }

  // 3. JWT Tokens (3 Base64URL segments starting with eyJ)
  if (options.categories.jwt) {
    out = out.replace(
      /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g,
      (match) => registerReplacement(match, 'jwt', 'JWT')
    );
  }

  // 4. Provider API Keys, Bearer Tokens & Secret Key-Value Assignments
  if (options.categories.apiKeys) {
    const providerPatterns: Array<{ re: RegExp; label: string }> = [
      { re: /\bsk-ant-[A-Za-z0-9_-]{16,}\b/g, label: 'ANTHROPIC_KEY' },
      { re: /\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}\b/g, label: 'OPENAI_KEY' },
      {
        re: /\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,})\b/g,
        label: 'GITHUB_TOKEN',
      },
      { re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g, label: 'AWS_KEY' },
      { re: /\bxox[baprs]-[0-9A-Za-z-]{10,}\b/g, label: 'SLACK_TOKEN' },
      { re: /\b[sr]k_(?:live|test)_[0-9A-Za-z]{16,}\b/g, label: 'STRIPE_KEY' },
      { re: /\bAIza[0-9A-Za-z_-]{35}\b/g, label: 'GOOGLE_API_KEY' },
    ];

    for (const { re, label } of providerPatterns) {
      out = out.replace(re, (match) => registerReplacement(match, 'apiKeys', label));
    }

    // Authorization: Bearer <token> (skip if already redacted)
    out = out.replace(
      /\b(Bearer\s+)(?!\[REDACTED)([A-Za-z0-9._~+/=-]{12,})/gi,
      (_match, prefix: string, secret: string) =>
        `${prefix}${registerReplacement(secret, 'apiKeys', 'BEARER_TOKEN')}`
    );

    // JSON / env / log key-value assignments: "api_key": "...", PASSWORD=...
    out = out.replace(
      /((?:["'])?(?:api[_-]?key|access[_-]?token|refresh[_-]?token|client[_-]?secret|secret[_-]?key|auth[_-]?token|password|passwd|private[_-]?key)(?:["'])?\s*[:=]\s*["']?)(?!\[REDACTED)([^\s"',;}\]]{6,})/gi,
      (_match, prefix: string, secret: string) =>
        `${prefix}${registerReplacement(secret, 'apiKeys', 'SECRET')}`
    );
  }

  // 5. Email Addresses
  if (options.categories.emails) {
    out = out.replace(
      /\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,128}\.[A-Za-z]{2,24}\b/g,
      (match) => registerReplacement(match, 'emails', 'EMAIL')
    );
  }

  // 6. IPv4 Addresses (validated 0-255 octets, skip version prefixes like v1.2.3.4)
  if (options.categories.ips) {
    out = out.replace(
      /(?<![A-Za-z0-9._-])(\d{1,3}(?:\.\d{1,3}){3})(?![A-Za-z0-9._-])/g,
      (match) => {
        if (!isValidIpv4(match)) return match;
        if (options.preserveLoopbackIp && LOOPBACK_IPS.has(match)) return match;
        return registerReplacement(match, 'ips', 'IP');
      }
    );
  }

  // 7. Phone Numbers (international +CC ... or standalone CN 11-digit mobile)
  if (options.categories.phones) {
    out = out.replace(
      /(?<![A-Za-z0-9])(\+\d{1,3}[\s.-]?(?:\(\d{2,4}\)|\d{2,4})[\s.-]?\d{3,4}[\s.-]?\d{3,4})(?![A-Za-z0-9])/g,
      (match) => registerReplacement(match, 'phones', 'PHONE')
    );
    out = out.replace(
      /(?<![A-Za-z0-9_-])(1[3-9]\d{9})(?![A-Za-z0-9_-])/g,
      (match) => registerReplacement(match, 'phones', 'PHONE')
    );
  }

  // 8. Custom Literal Terms
  if (options.customTerms.length > 0) {
    for (const term of options.customTerms) {
      if (!term) continue;
      const re = new RegExp(escapeRegExp(term), 'gi');
      out = out.replace(re, (match) => registerReplacement(match, 'custom', 'CUSTOM'));
    }
  }

  return {
    output: out,
    totalMatches,
    uniqueSecrets: entries.length,
    countsByCategory,
    entries,
  };
}

/**
 * Restores indexed placeholders (e.g. [REDACTED_EMAIL_1]) back to their original
 * local values — useful when pasting an AI's sanitized response back locally.
 */
export function restoreRedactedText(text: string, entries: RedactedEntry[]): string {
  if (!text || entries.length === 0) return text;
  let restored = text;
  for (const entry of entries) {
    if (entry.placeholder === '[REDACTED]') continue;
    restored = restored.split(entry.placeholder).join(entry.original);
  }
  return restored;
}
