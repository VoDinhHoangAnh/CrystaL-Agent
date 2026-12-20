import { createHash } from 'node:crypto';
import { mkdtempSync, opendirSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { pathToFileURL } from 'node:url';
import { lines, readExport, withInput } from '../src/files.mjs';
import {
  canonicalJson,
  InputError,
  list,
  object,
  parseJson,
  requireValue,
  token,
} from '../src/validation.mjs';

// Diagnostic adapter for an immutable offline evidence bundle, scoped to Agent revision f2d9470.
export function receiptKey(key) {
  const hash = createHash('sha1')
    .update(Buffer.from('6ba7b8129dad11d180b400c04fd430c8', 'hex'))
    .update(token(key))
    .digest();
  hash[6] = (hash[6] & 15) | 80;
  hash[8] = (hash[8] & 63) | 128;
  const text = hash.subarray(0, 16).toString('hex');
  return [text.slice(0, 8), text.slice(8, 12), text.slice(12, 16), text.slice(16, 20), text.slice(20)].join(
    '-',
  );
}
function bytes(path) {
  return withInput(path, (fd, size) => readExport(fd, size));
}
const sha256 = (value) => createHash('sha256').update(value).digest('hex');
const archiveFile = /^(Auth|Network|Sysmon|Suspicious)(\.\d{6})?\.log$/;

function bundleFiles(root, relative = '', depth = 0, entries = []) {
  requireValue(depth <= 32, 'archive_directory_depth_limit');
  const dir = opendirSync(join(root, relative));
  try {
    for (let item = dir.readSync(); item; item = dir.readSync()) {
      const path = join(relative, item.name);
      if (item.isDirectory()) bundleFiles(root, path, depth + 1, entries);
      else if (archiveFile.test(item.name) || ['index.json', 'append.pending'].includes(item.name)) {
        requireValue(entries.length < 10000, 'archive_file_count_limit');
        entries.push(path);
      }
    }
  } finally {
    dir.closeSync();
  }
  return entries;
}

function scanArchives(root, files, receipts, pending) {
  const scratch = mkdtempSync(join(tmpdir(), 'aegispulse-receipts-'));
  let db;
  try {
    db = new DatabaseSync(join(scratch, 'audit.sqlite'));
    db.exec(
      'PRAGMA journal_mode=OFF; PRAGMA synchronous=OFF; PRAGMA cache_size=-8192; PRAGMA temp_store=FILE; ' +
        'CREATE TABLE records (segment INTEGER, identity TEXT, payload TEXT, receipt INTEGER, pending INTEGER); BEGIN',
    );
    const insert = db.prepare('INSERT INTO records VALUES (?,?,?,?,?)');
    const streams = files.map((file, segment) =>
      withInput(join(root, file), (fd, size) => {
        const hash = createHash('sha256');
        for (const line of lines(fd, size)) {
          if (line instanceof InputError) throw line;
          hash.update(line).update('\n');
          const record = object(parseJson(line));
          const receipt = receiptKey(record.dedupe_key);
          const identity = sha256(record.dedupe_key);
          const payload = sha256(canonicalJson(record));
          insert.run(
            segment,
            identity,
            payload,
            Number(receipts.has(receipt)),
            Number(pending?.identity === identity && pending.payload === payload),
          );
        }
        return { file: basename(file), recordStreamSha256: hash.digest('hex') };
      }),
    );
    db.exec(
      'CREATE INDEX record_identity ON records(identity,payload); ' +
        'CREATE TABLE identities AS SELECT identity,min(rowid) AS first_row,count(DISTINCT payload) AS variants FROM records GROUP BY identity; ' +
        'CREATE UNIQUE INDEX identities_key ON identities(identity); COMMIT',
    );
    const stats = db
      .prepare(
        'WITH classified AS (' +
          'SELECT segment,receipt,pending,variants,first_row,r.rowid AS record_row, ' +
          'row_number() OVER (PARTITION BY r.identity,payload ORDER BY r.rowid) AS occurrence ' +
          'FROM records r JOIN identities i ON i.identity=r.identity) ' +
          'SELECT segment,count(*) AS records, ' +
          'sum(receipt) AS receiptMatches, ' +
          'count(*) FILTER (WHERE variants=1 AND receipt=1) AS agentConfirmedCommitted, ' +
          'count(*) FILTER (WHERE variants=1 AND receipt=0 AND pending=1) AS pending, ' +
          'count(*) FILTER (WHERE variants=1 AND receipt=0 AND pending=0) AS unverified, ' +
          'count(*) FILTER (WHERE occurrence>1) AS identicalDuplicates, ' +
          'count(*) FILTER (WHERE variants>1 AND occurrence=1) AS conflictingPayloadVariants, ' +
          'count(*) FILTER (WHERE variants>1 AND occurrence=1 AND record_row<>first_row) AS contentConflicts, ' +
          'count(*) FILTER (WHERE variants>1) AS conflictingRecords ' +
          'FROM classified GROUP BY segment',
      )
      .all();
    const bySegment = new Map(stats.map(({ segment, ...row }) => [segment, row]));
    return {
      categories: streams.map((stream, segment) => ({
        records: 0,
        receiptMatches: 0,
        agentConfirmedCommitted: 0,
        pending: 0,
        unverified: 0,
        identicalDuplicates: 0,
        conflictingPayloadVariants: 0,
        conflictingRecords: 0,
        contentConflicts: 0,
        ...bySegment.get(segment),
        ...stream,
      })),
      conflictingIdentities: db.prepare('SELECT count(*) AS n FROM identities WHERE variants>1').get().n,
      pendingPayloadConflict: Boolean(
        pending &&
          db
            .prepare('SELECT 1 FROM records WHERE identity=? AND payload<>? LIMIT 1')
            .get(pending.identity, pending.payload),
      ),
    };
  } finally {
    try {
      db?.close();
    } finally {
      rmSync(scratch, { recursive: true, force: true });
    }
  }
}

export function auditReceipts(root) {
  const entries = bundleFiles(root).sort();
  const indexes = entries.filter((file) => basename(file) === 'index.json');
  requireValue(indexes.length === 1, 'receipt_index_ambiguous_or_missing');
  const indexBytes = bytes(join(root, indexes[0]));
  const index = object(parseJson(indexBytes));
  requireValue(index.version === 1 && index.initialized === true, 'unsupported_receipt_index');
  const keys = list(index.keys, 200000);
  requireValue(
    keys.every((key) => typeof key === 'string' && /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(key)),
    'invalid_receipt_key',
  );
  const receipts = new Set(keys);
  requireValue(receipts.size === keys.length, 'duplicate_receipt_key');
  const pendings = entries.filter((file) => basename(file) === 'append.pending');
  requireValue(pendings.length <= 1, 'pending_ambiguous');
  let pending = null;
  let pendingHash = null;
  if (pendings.length) {
    const content = bytes(join(root, pendings[0]));
    const split = content.indexOf(10);
    requireValue(split > 0 && content.at(-1) === 10, 'invalid_pending_journal');
    const header = object(parseJson(content.subarray(0, split)));
    const payload = object(parseJson(content.subarray(split + 1)));
    requireValue(
      header.version === 1 && header.key === receiptKey(payload.dedupe_key),
      'pending_identity_mismatch',
    );
    pending = { identity: sha256(payload.dedupe_key), payload: sha256(canonicalJson(payload)) };
    pendingHash = sha256(content);
  }
  const files = entries.filter((file) => archiveFile.test(basename(file)));
  requireValue(files.length > 0, 'archive_files_missing');
  const { categories, conflictingIdentities, pendingPayloadConflict } = scanArchives(
    root,
    files,
    receipts,
    pending,
  );
  // Verify the control snapshot did not change while archives were inspected.
  requireValue(
    JSON.stringify(entries) === JSON.stringify(bundleFiles(root).sort()),
    'archive_file_set_changed',
  );
  requireValue(indexBytes.equals(bytes(join(root, indexes[0]))), 'receipt_index_changed');
  if (pendingHash)
    requireValue(pendingHash === sha256(bytes(join(root, pendings[0]))), 'pending_journal_changed');
  const allRecordsAgentCommitted =
    !pendingPayloadConflict &&
    categories.some((row) => row.records > 0) &&
    categories.every((row) => row.pending === 0 && row.unverified === 0 && row.conflictingRecords === 0);
  return {
    sourceRevision: 'f2d9470ae323580b31ef8ec62463c1f2f51a7aaf',
    receiptIndexVerified: true,
    receiptCount: receipts.size,
    indexSha256: sha256(indexBytes),
    categories,
    conflictingIdentities,
    pendingPayloadConflict,
    allRecordsAgentCommitted,
    exitCode: allRecordsAgentCommitted ? 0 : 2,
  };
}
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    const result = auditReceipts(process.argv[2]);
    console.log(JSON.stringify(result, null, 2));
    process.exitCode = result.exitCode;
  } catch (error) {
    console.error(
      JSON.stringify({ error: error instanceof InputError ? error.message : 'receipt_audit_failed' }),
    );
    process.exitCode = 1;
  }
}
