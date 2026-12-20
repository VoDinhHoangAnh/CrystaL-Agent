import { basename } from 'node:path';
import { authExport, decode } from './contract.mjs';
import { lines, readExport, withInput } from './files.mjs';
import { now, recordWriter, statuses, transaction, withImportWriter } from './store.mjs';
import { InputError, parseJson, requireValue } from './validation.mjs';

export const formats = ['jsonl', 'auth-export'];

export function errorCode(error) {
  if (error instanceof InputError) return error.message;
  const code = error.code;
  if (typeof code === 'string' && /^[A-Z][A-Z0-9_]{1,60}$/.test(code)) return code;
  return 'engine_failure';
}

export function importFile(db, path, format = 'jsonl') {
  requireValue(formats.includes(format), 'invalid_import_format');
  requireValue(
    !/^(?:pbra\.json|index\.json|reverse\.idx|append\.pending|agent-id)$/i.test(basename(path)),
    'agent_internal_file',
  );
  return withImportWriter(db, () => importWithWriter(db, path, format));
}

function importWithWriter(db, path, format) {
  const startedAt = now();
  const importId = db
    .prepare("INSERT INTO imports(format,started_at,state) VALUES (?,?,'in_progress')")
    .run(format, startedAt).lastInsertRowid;
  const counters = Object.fromEntries(statuses.map((status) => [status, 0]));
  let ordinal = 0;
  let metadata = null;

  try {
    return transaction(db, () => {
      const key = db.prepare('SELECT grouping_key FROM engine_config WHERE id=1').get().grouping_key;
      const write = recordWriter(db);
      const outcome = db.prepare('INSERT INTO outcomes VALUES (?,?,?,?)');
      const classify = (read) => {
        ordinal++;
        let status;
        let reason = null;
        try {
          status = write(read(), importId, ordinal, startedAt) ? 'accepted' : 'duplicate';
        } catch (error) {
          if (!(error instanceof InputError)) throw error;
          status = error.status;
          reason = error.message;
        }
        outcome.run(importId, ordinal, status, reason);
        counters[status]++;
      };
      withInput(path, (fd, size) => {
        if (format === 'auth-export') {
          let analysis;
          try {
            analysis = authExport(parseJson(readExport(fd, size)), key);
          } catch (error) {
            classify(() => {
              throw error;
            });
            return;
          }
          metadata = { truncated: analysis.truncated, retainedEvents: analysis.retainedEvents };
          for (const finding of analysis.findings)
            classify(() => {
              if (finding instanceof InputError) throw finding;
              return { findings: [finding] };
            });
          return;
        }

        for (const line of lines(fd, size))
          classify(() => {
            if (line instanceof InputError) throw line;
            return decode(parseJson(line), key);
          });
      });
      const summary = { total: ordinal, ...counters };
      db.prepare("UPDATE imports SET state='complete',finished_at=?,summary=?,metadata=? WHERE id=?").run(
        now(),
        JSON.stringify(summary),
        metadata ? JSON.stringify(metadata) : null,
        importId,
      );
      return { importId, ...summary, ...(metadata ? { metadata } : {}) };
    });
  } catch (error) {
    db.prepare("UPDATE imports SET state='failed',finished_at=?,error=? WHERE id=?").run(
      now(),
      errorCode(error),
      importId,
    );
    throw error;
  }
}
