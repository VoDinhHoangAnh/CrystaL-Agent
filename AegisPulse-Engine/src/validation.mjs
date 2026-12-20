import { createHash } from 'node:crypto';
import { isIP, SocketAddress } from 'node:net';

export const MAX_LINE = 4 * 1024 * 1024;
export const MAX_EXPORT = 16 * 1024 * 1024;
const decoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
const control = /[\p{Cc}\p{Cf}\p{Cs}]/u;

export class InputError extends Error {
  constructor(code, status = 'rejected') {
    super(code);
    this.status = status;
  }
}

export function requireValue(condition, code) {
  if (!condition) throw new InputError(code);
}

export function object(value, code = 'expected_object') {
  requireValue(value !== null && typeof value === 'object' && !Array.isArray(value), code);
  return value;
}

export function token(value, code = 'invalid_identifier', max = 2048) {
  requireValue(
    typeof value === 'string' &&
      value.length > 0 &&
      value.length <= max &&
      value === value.trim() &&
      !control.test(value),
    code,
  );
  requireValue(
    !/(?:password|passwd|pwd|token|secret|api[_-]?key|authorization|credential)\s*[=:]|\bBearer\s+|:\/\/[^\s/]+:[^\s/]+@/i.test(
      value,
    ),
    'sensitive_identifier',
  );
  return value;
}

export function optionalToken(value, code, max) {
  return value == null || value === '' ? null : token(value, code, max);
}

export function integer(value, min = 0, max = Number.MAX_SAFE_INTEGER) {
  requireValue(Number.isSafeInteger(value) && value >= min && value <= max, 'invalid_integer');
  return value;
}

export function finite(value, min = -Infinity, max = Infinity) {
  requireValue(Number.isFinite(value) && value >= min && value <= max, 'invalid_number');
  return value;
}

export function boolean(value) {
  requireValue(typeof value === 'boolean', 'invalid_boolean');
  return value;
}

export function list(value, max = 256) {
  requireValue(Array.isArray(value) && value.length <= max, 'invalid_array');
  return value;
}

export function time(value) {
  const match = /^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d{1,9}))?(Z|[+-]\d\d:\d\d)$/.exec(
    token(value, 'invalid_timestamp', 40),
  );
  requireValue(match && match[1].slice(0, 4) !== '0000', 'invalid_timestamp');
  const local = new Date(`${match[1]}Z`);
  requireValue(Number.isFinite(+local) && local.toISOString().slice(0, 19) === match[1], 'invalid_timestamp');
  const utc = new Date(match[1] + match[3]);
  requireValue(
    Number.isFinite(+utc) && utc.toISOString().length === 24 && !utc.toISOString().startsWith('0000'),
    'invalid_timestamp',
  );
  return `${utc.toISOString().slice(0, 19)}.${(match[2] ?? '').padEnd(9, '0')}Z`;
}

export function ip(value) {
  if (value == null || value === '' || value === '-') return null;
  if (typeof value !== 'string' || value.includes('%')) return null;
  const family = isIP(value);
  if (family === 4) return value;
  if (family !== 6) return null;
  const address = new SocketAddress({ address: value, family: 'ipv6' }).address;
  return address.startsWith('::ffff:') && isIP(address.slice(7)) === 4 ? address.slice(7) : address;
}

export function guid(value) {
  if (typeof value !== 'string') return null;
  const bare = value.replace(/^\{([^{}]+)\}$/, '$1').toLowerCase();
  return /^[\da-f]{8}(?:-[\da-f]{4}){3}-[\da-f]{12}$/.test(bare) &&
    bare !== '00000000-0000-0000-0000-000000000000'
    ? bare
    : null;
}

export function digest(value) {
  return createHash('sha256').update(JSON.stringify(value)).digest('hex');
}

export function canonicalJson(value) {
  return JSON.stringify(value, (_name, item) => {
    if (item === null || typeof item !== 'object' || Array.isArray(item)) return item;
    return Object.fromEntries(
      Object.keys(item)
        .sort()
        .map((name) => [name, item[name]]),
    );
  });
}

// JSON.parse checks the grammar. A bounded scan also rejects duplicate object keys,
// unsafe integers and structures that are costly to project or canonicalize.
export function parseJson(bytes) {
  let input;
  let result;
  try {
    input = decoder.decode(bytes);
    result = JSON.parse(input);
  } catch {
    throw new InputError('malformed_json_or_utf8');
  }

  const pattern = /"(?:\\[\s\S]|[^"\\])*"|[{}[\],:]|[^{}[\],:\s"]+/gy;
  const whitespace = /[ \r\n\t]*/y;
  let nodes = 0;
  function next() {
    whitespace.lastIndex = pattern.lastIndex;
    whitespace.exec(input);
    pattern.lastIndex = whitespace.lastIndex;
    return pattern.exec(input)?.[0];
  }
  function visit(first, depth) {
    requireValue(++nodes <= 500000 && depth <= 32, 'json_complexity_limit');
    if (first === '{') {
      const keys = new Set();
      let key = next();
      while (key !== '}') {
        const decoded = JSON.parse(key);
        requireValue(!keys.has(decoded), 'duplicate_json_key');
        keys.add(decoded);
        next();
        visit(next(), depth + 1);
        if (next() === '}') break;
        key = next();
      }
    } else if (first === '[') {
      let item = next();
      while (item !== ']') {
        visit(item, depth + 1);
        if (next() === ']') break;
        item = next();
      }
    } else if (first && /^-?\d/.test(first)) {
      const numeric = Number(first);
      requireValue(
        Number.isFinite(numeric) && (!Number.isInteger(numeric) || Number.isSafeInteger(numeric)),
        'unsafe_json_number',
      );
    }
  }
  visit(next(), 0);
  return result;
}
