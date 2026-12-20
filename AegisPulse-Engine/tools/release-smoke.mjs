import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { event, finding, inputs } from '../test/fixtures.mjs';

const cli = resolve(process.argv[2], 'src/cli.mjs');
const root = mkdtempSync(join(tmpdir(), 'pulse-release-'));
const db = join(root, 'smoke.sqlite');
function run(command, args = [], expected = 0) {
  const r = spawnSync(process.execPath, [cli, command, '--db', db, ...args], { encoding: 'utf8' });
  assert.equal(r.status, expected, r.stderr);
  return JSON.parse(expected === 1 ? r.stderr : r.stdout);
}
try {
  assert.equal(run('init').initialized, true);
  const input = join(root, 'synthetic.jsonl');
  writeFileSync(
    input,
    inputs([
      event('e'),
      finding(2, { evidence: [{ event_id: 'e' }] }),
      finding(1, { evidence: [{ event_id: 'e' }] }),
    ]),
  );
  assert.equal(run('import', ['--input', input]).accepted, 3);
  assert.equal(run('import', ['--input', input]).duplicate, 3);
  assert.equal(run('events', ['--agent', 'synthetic-A']).items[0].provenance.agentCommit, 'unverified');
  assert.equal(run('findings', ['--agent', 'synthetic-A', '--finding', 'case-1']).items[0].revision, 2);
  assert.equal(
    run('evidence', ['--agent', 'synthetic-A', '--finding', 'case-1', '--revision', '1']).items[0].finding
      .revision,
    1,
  );
  assert.equal(
    run('evidence', ['--agent', 'synthetic-A', '--finding', 'case-1', '--history']).items.length,
    2,
  );
  assert.equal(run('health').ready, true);
  const sqlite = new DatabaseSync(db);
  try {
    sqlite.exec(
      "INSERT INTO imports(format,started_at,state) VALUES ('jsonl','2024-03-01T00:00:00Z','in_progress')",
    );
  } finally {
    sqlite.close();
  }
  assert.equal(run('health', [], 2).ready, false);
  const retry = run('import', ['--input', input]);
  assert.equal(retry.duplicate, 3);
  assert.equal(run('recover', ['--run', '3', '--retry', String(retry.importId)]).state, 'abandoned');
  assert.equal(run('status').items[2].recovery.retryImportId, retry.importId);
  assert.equal(run('health').ready, true);
  console.log(
    'Packaged CLI initialize, import/re-import, events, latest/history/exact evidence, recovery and health PASS.',
  );
} finally {
  rmSync(root, { recursive: true });
}
