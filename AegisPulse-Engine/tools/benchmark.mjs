import assert from 'node:assert/strict';
import { closeSync, mkdirSync, openSync, statSync, statfsSync, writeFileSync, writeSync } from 'node:fs';
import os from 'node:os';
import { join, resolve } from 'node:path';
import { performance } from 'node:perf_hooks';
import { DatabaseSync } from 'node:sqlite';
import { correlations } from '../src/correlation.mjs';
import { importFile } from '../src/ingest.mjs';
import { health, queryEvents } from '../src/query.mjs';
import { openStore } from '../src/store.mjs';
import { auth, event } from '../test/fixtures.mjs';

const [sizeArgument, destination] = process.argv.slice(2);
const size = Number(sizeArgument);
assert.ok([10000, 100000, 1000000].includes(size) && destination);
const folder = resolve(destination);
mkdirSync(folder, { recursive: true });
const free = statfsSync(folder, { bigint: true });
const input = join(folder, 'synthetic.log');
const output = join(folder, 'synthetic.sqlite');
const sqlite = new DatabaseSync(':memory:');
const { version } = sqlite.prepare('SELECT sqlite_version() AS version').get();
sqlite.close();
const stamp = '2024-02-29T00:00:00.123456789Z';
const nextStamp = '2024-02-29T00:00:00.123456790Z';

function generate() {
  const started = performance.now();
  const fd = openSync(input, 'wx');
  try {
    let batch = [];
    for (let i = 0; i < size; i++) {
      const lane = i % 4;
      const family = Math.floor(i / 4);
      const agentId = `synthetic-${family % 8}`;
      const id = `evt-${i}`;
      const guid = `${(family + 1).toString(16).padStart(8, '0')}-0000-4000-8000-000000000001`;
      const child = `${guid.slice(0, -1)}2`;
      const pid = 1000 + family;
      let record;
      if (lane === 0) {
        record = event(id, {
          agentId,
          kind: 'process',
          facts: {
            process: {
              pid,
              process_guid: guid,
              started_at: stamp,
              action: 'create',
            },
          },
        });
      } else if (lane === 1) {
        record = event(id, {
          agentId,
          kind: 'process',
          eventTime: nextStamp,
          facts: {
            process: {
              pid: pid + 1,
              ppid: pid,
              process_guid: child,
              parent_process_guid: guid,
              started_at: nextStamp,
              action: 'create',
            },
          },
        });
      } else if (lane === 2) {
        record = event(id, {
          agentId,
          kind: 'network',
          eventTime: nextStamp,
          category: 'Network',
          facts: {
            network: {
              pid: pid + 1,
              process_guid: child,
              protocol: 'tcp',
              remote_ip: '192.0.2.2',
              remote_port: 443,
            },
          },
        });
      } else {
        record = auth(id, {
          agentId,
          authFacts: {
            target_account: `test-account-${Math.floor(family / 8) % 100}`,
          },
        });
      }
      batch.push(`${JSON.stringify(record)}\n`);
      if (batch.length === 512 || i === size - 1) {
        const bytes = Buffer.from(batch.join(''));
        for (let offset = 0; offset < bytes.length; ) {
          offset += writeSync(fd, bytes, offset, bytes.length - offset);
        }
        batch = [];
      }
    }
  } finally {
    closeSync(fd);
  }
  return performance.now() - started;
}

function measure(work) {
  const startCpu = process.cpuUsage();
  const start = performance.now();
  const result = work();
  const durationMs = performance.now() - start;
  const cpu = process.cpuUsage(startCpu);
  return {
    durationMs,
    cpuMs: (cpu.user + cpu.system) / 1000,
    peakRssKiB: process.resourceUsage().maxRSS,
    result,
  };
}

const generationMs = generate();
const db = openStore(output, { initialize: true });
try {
  const insert = measure(() => importFile(db, input));
  assert.equal(insert.result.accepted, size);
  assert.equal(insert.result.total, size);
  const firstStorageBytes = statSync(output).size;
  const samples = [];
  for (let i = 0; i < 100; i++) {
    const family = Math.floor((i * (size / 4 - 1)) / 100);
    const started = performance.now();
    const found = queryEvents(db, { agent: `synthetic-${family % 8}`, event: `evt-${family * 4 + 2}` });
    samples.push(performance.now() - started);
    assert.equal(found.items.length, 1);
  }
  samples.sort((a, b) => a - b);
  const correlation = measure(() => {
    const metrics = { parent: 0, network: 0, auth: 0 };
    const kinds = [
      ['process-parent', 'parent'],
      ['process-network', 'network'],
      ['authentication-group', 'auth'],
    ];
    for (let index = 0; index < 8; index++) {
      for (const [kind, name] of kinds) {
        let after;
        do {
          const page = correlations(db, { agent: `synthetic-${index}`, kind, after, limit: 500 });
          for (const item of page.items) metrics[name] += Number(item.state === 'supported');
          after = page.next;
        } while (after != null);
      }
    }
    return metrics;
  });
  assert.equal(correlation.result.parent, size / 4);
  assert.equal(correlation.result.network, size / 4);
  const duplicate = measure(() => importFile(db, input));
  assert.equal(duplicate.result.duplicate, size);
  assert.equal(duplicate.result.accepted, 0);
  const integrity = measure(() => health(db));
  assert.equal(integrity.result.ok, true);

  const report = {
    size,
    host: {
      platform: os.platform(),
      release: os.release(),
      architecture: os.arch(),
      cpu: os.cpus()[0]?.model,
      logicalCpus: os.availableParallelism(),
      ramBytes: os.totalmem(),
      freeBytesAtStart: Number(free.bavail * free.bsize),
      node: process.version,
      sqlite: version,
    },
    generationMs,
    inputBytes: statSync(input).size,
    firstStorageBytes,
    finalStorageBytes: statSync(output).size,
    query: { samples: samples.length, p50Ms: samples[49], p95Ms: samples[94], maxMs: samples.at(-1) },
    insert: { ...insert, eventsPerSecond: (size * 1000) / insert.durationMs },
    duplicate: { ...duplicate, eventsPerSecond: (size * 1000) / duplicate.durationMs },
    correlation,
    integrity,
  };
  writeFileSync(join(folder, 'benchmark.json'), `${JSON.stringify(report, null, 2)}\n`, { flag: 'wx' });
  console.log(JSON.stringify(report));
} finally {
  db.close();
}
