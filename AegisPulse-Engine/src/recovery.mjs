import { now, transaction, withImportWriter } from './store.mjs';
import { integer, requireValue } from './validation.mjs';

export function hasRecoveryLedger(db) {
  return Boolean(
    db.prepare("SELECT 1 FROM sqlite_schema WHERE type='table' AND name='import_recovery'").get(),
  );
}

export function acknowledgeRecovery(db, { run, retry }) {
  integer(run, 1);
  integer(retry, run + 1);
  return withImportWriter(
    db,
    () =>
      transaction(db, () => {
        db.exec(
          'CREATE TABLE IF NOT EXISTS import_recovery (' +
            'import_id INTEGER PRIMARY KEY REFERENCES imports(id), ' +
            'retry_id INTEGER NOT NULL REFERENCES imports(id) CHECK (retry_id>import_id), ' +
            'acknowledged_at TEXT NOT NULL) STRICT',
        );
        const original = db.prepare('SELECT state,format FROM imports WHERE id=?').get(run);
        const recovered = db.prepare('SELECT state,format FROM imports WHERE id=?').get(retry);
        requireValue(original?.state === 'in_progress', 'recovery_requires_unfinished_import');
        requireValue(
          recovered?.state === 'complete' && recovered.format === original.format,
          'recovery_requires_completed_retry',
        );
        requireValue(
          !db.prepare('SELECT 1 FROM outcomes WHERE import_id=? LIMIT 1').get(run),
          'recovery_import_has_outcomes',
        );
        const previous = db.prepare('SELECT * FROM import_recovery WHERE import_id=?').get(run);
        requireValue(!previous || previous.retry_id === retry, 'recovery_acknowledgement_conflict');
        const acknowledgedAt = previous?.acknowledged_at ?? now();
        if (!previous)
          db.prepare('INSERT INTO import_recovery VALUES (?,?,?)').run(run, retry, acknowledgedAt);
        return { importId: run, state: 'abandoned', retryImportId: retry, acknowledgedAt };
      }),
    0,
  );
}
