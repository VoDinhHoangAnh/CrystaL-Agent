import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { basename, join } from 'node:path';
import { correlations } from '../src/correlation.mjs';
import { importFile } from '../src/ingest.mjs';
import { health, statistics } from '../src/query.mjs';
import { openStore } from '../src/store.mjs';

const [root] = process.argv.slice(2);
const names = ['Auth.log', 'Network.log', 'Sysmon.log'];
const files = readdirSync(root, { recursive: true })
  .filter((file) => names.includes(basename(file)))
  .sort();
const before = files.map((file) =>
  createHash('sha256')
    .update(readFileSync(join(root, file)))
    .digest('hex'),
);
const db = openStore(null, { memory: true });
try {
  const run = () =>
    files.map((file) => ({
      file: basename(file),
      bytes: statSync(join(root, file)).size,
      ...importFile(db, join(root, file)),
    }));
  const first = run();
  const repeated = run();
  const agents = db.prepare('SELECT DISTINCT agent FROM events').all();
  const eventTypes = {};
  const quality = {};
  for (const { agent } of agents) {
    for (const item of statistics(db, agent).events) {
      eventTypes[item.name] = (eventTypes[item.name] ?? 0) + item.count;
    }
    for (const kind of ['process-parent', 'process-network', 'authentication-group']) {
      let after;
      quality[kind] ??= { supported: 0, unresolved: 0, omittedMissingContext: 0 };
      const metrics = quality[kind];
      do {
        const result = correlations(db, { kind, agent, limit: 500, after });
        for (const item of result.items) metrics[item.state]++;
        if (after == null) metrics.omittedMissingContext += result.omittedMissingContext ?? 0;
        after = result.next;
      } while (after != null);
    }
  }
  const after = files.map((file) =>
    createHash('sha256')
      .update(readFileSync(join(root, file)))
      .digest('hex'),
  );
  const issues = db
    .prepare(
      'SELECT status,reason,count(*) AS count FROM outcomes WHERE reason IS NOT NULL ' +
        'GROUP BY status,reason ORDER BY status,reason',
    )
    .all();
  const integrity = health(db);
  const unchanged = before.every((hash, i) => hash === after[i]);
  assert.equal(files.length, names.length);
  assert.ok(first.every((entry) => entry.total > 0 && entry.accepted === entry.total));
  assert.ok(repeated.every((entry, i) => entry.duplicate === first[i].accepted && entry.accepted === 0));
  assert.ok(unchanged && integrity.ok);
  console.log(
    JSON.stringify(
      {
        first,
        repeated,
        agentCount: agents.length,
        eventTypes,
        quality,
        findings: db.prepare('SELECT kind,count(*) AS count FROM findings GROUP BY kind').all(),
        issues,
        unchanged,
        health: integrity,
      },
      null,
      2,
    ),
  );
} finally {
  db.close();
}
