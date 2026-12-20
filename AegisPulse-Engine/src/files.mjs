import { closeSync, fstatSync, lstatSync, openSync, readSync } from 'node:fs';
import { basename, dirname, parse, resolve } from 'node:path';
import { InputError, MAX_EXPORT, MAX_LINE, requireValue } from './validation.mjs';

export function localPath(path, { missing = false } = {}) {
  requireValue(
    typeof path === 'string' &&
      path !== '' &&
      !/^[\\/]{2}/.test(path) &&
      !/\p{Cc}/u.test(path) &&
      !path.includes(':', /^[a-z]:[\\/]/i.test(path) ? 2 : 0),
    'unsafe_path',
  );
  const absolute = resolve(path);
  let current = absolute;
  while (current !== parse(current).root) {
    requireValue(
      !/[. ]$/.test(basename(current)) &&
        !/^(?:CON|PRN|AUX|NUL|COM[0-9¹²³]|LPT[0-9¹²³])(?:\.|$)/i.test(basename(current)),
      'unsafe_path',
    );
    try {
      const info = lstatSync(current, { bigint: true });
      requireValue(
        !info.isSymbolicLink() && (current === absolute ? info.isFile() : info.isDirectory()),
        'unsafe_path',
      );
      requireValue(current !== absolute || info.nlink === 1n, 'unsafe_path');
    } catch (error) {
      if (!(missing && current === absolute && error.code === 'ENOENT')) throw error;
    }
    current = dirname(current);
  }
  requireValue(absolute !== current, 'unsafe_path');
  return absolute;
}

export function withInput(path, work) {
  const absolute = localPath(path);
  const before = lstatSync(absolute, { bigint: true });
  const fd = openSync(absolute, 'r');
  try {
    const opened = fstatSync(fd, { bigint: true });
    requireValue(
      opened.isFile() &&
        opened.nlink === 1n &&
        before.ino === opened.ino &&
        before.dev === opened.dev &&
        opened.size <= BigInt(Number.MAX_SAFE_INTEGER),
      'unsafe_path',
    );
    const value = work(fd, Number(opened.size));
    const after = fstatSync(fd, { bigint: true });
    requireValue(
      opened.size === after.size && opened.mtimeNs === after.mtimeNs && opened.ctimeNs === after.ctimeNs,
      'input_changed_during_import',
    );
    return value;
  } finally {
    closeSync(fd);
  }
}

export function readExport(fd, size) {
  requireValue(size <= MAX_EXPORT, 'export_size_limit');
  const content = Buffer.alloc(size);
  for (let offset = 0; offset < size; ) {
    const count = readSync(fd, content, offset, size - offset, offset);
    if (!count) throw new InputError('input_changed_during_import');
    offset += count;
  }
  return content;
}

export function* lines(fd, size) {
  const chunk = Buffer.alloc(64 * 1024);
  let parts = [];
  let length = 0;
  for (let offset = 0; offset < size; ) {
    const count = readSync(fd, chunk, 0, Math.min(chunk.length, size - offset), offset);
    if (!count) throw new InputError('input_changed_during_import');
    offset += count;
    let start = 0;
    while (start < count) {
      const newline = chunk.indexOf(10, start);
      const ending = newline !== -1 && newline < count;
      const end = ending ? newline : count;
      length += end - start;
      if (length <= MAX_LINE && end > start) {
        parts.push(Buffer.from(chunk.subarray(start, end)));
      } else if (length > MAX_LINE) {
        parts = [];
      }
      if (ending) {
        yield length <= MAX_LINE ? Buffer.concat(parts, length) : new InputError('record_size_limit');
        parts = [];
        length = 0;
      }
      start = end + 1;
    }
  }
  if (length) {
    yield new InputError(length > MAX_LINE ? 'record_size_limit' : 'incomplete_line');
  }
}
