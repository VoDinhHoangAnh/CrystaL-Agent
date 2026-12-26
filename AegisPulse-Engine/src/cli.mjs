#!/usr/bin/env node
import { parseArgs } from 'node:util';
import { correlations } from './correlation.mjs';
import { errorCode, importFile } from './ingest.mjs';
import { runInventory } from './inventory-cli.mjs';
import { acknowledgeRecovery } from './recovery.mjs';
import {
  health,
  queryEvidence,
  queryEvents,
  queryFindings,
  queryImports,
  queryOutcomes,
  statistics,
} from './query.mjs';
import { openStore, transaction } from './store.mjs';
import { requireValue } from './validation.mjs';

const usage =
  'Usage: node src/cli.mjs <init|import|status|outcomes|events|findings|evidence|' +
  'correlations|stats|health|recover> --db <path> [options]\n' +
  '       node src/cli.mjs inventory --help';
const commands = {
  init: [],
  import: ['input', 'format'],
  status: ['after', 'limit'],
  outcomes: ['run', 'after', 'limit'],
  events: ['agent', 'type', 'source', 'severity', 'event', 'process', 'from', 'to', 'after', 'limit'],
  findings: [
    'agent',
    'finding',
    'kind',
    'rule',
    'severity',
    'evidence',
    'from',
    'to',
    'history',
    'revision',
    'after',
    'limit',
  ],
  evidence: ['agent', 'finding', 'kind', 'history', 'revision', 'after', 'limit'],
  correlations: ['agent', 'kind', 'after', 'limit'],
  stats: ['agent'],
  health: [],
  recover: ['run', 'retry'],
};

function number(value) {
  if (value == null) return undefined;
  requireValue(/^(?:0|[1-9]\d*)$/.test(value) && Number.isSafeInteger(+value), 'invalid_number_option');
  return Number(value);
}

function run(args) {
  const [command, ...argv] = args;
  if (command === 'inventory') return runInventory(argv);
  if (
    !command ||
    command === '--help' ||
    (Object.hasOwn(commands, command) && argv.length === 1 && argv[0] === '--help')
  ) {
    process.stdout.write(`${usage}\n`);
    return;
  }
  requireValue(Object.hasOwn(commands, command), 'unknown_command');
  const options = Object.fromEntries(
    ['db', ...commands[command]].map((name) => [
      name,
      { type: name === 'history' ? 'boolean' : 'string', multiple: true },
    ]),
  );
  const { values } = parseArgs({ args: argv, options, strict: true, allowPositionals: false });
  const opts = {};
  for (const [name, calls] of Object.entries(values)) {
    requireValue(calls.length === 1, 'duplicate_option');
    opts[name] = calls[0];
  }
  requireValue(opts.db, 'database_required');
  if (['events', 'findings', 'evidence', 'correlations', 'stats'].includes(command)) {
    requireValue(opts.agent, 'agent_required');
  }
  if (command === 'import') requireValue(opts.input, 'input_required');
  if (command !== 'correlations' || opts.kind !== 'authentication-group') opts.after = number(opts.after);
  opts.limit = number(opts.limit);
  opts.run = number(opts.run);
  opts.retry = number(opts.retry);
  opts.revision = number(opts.revision);
  const db = openStore(opts.db, {
    initialize: command === 'init',
    readOnly: !['init', 'import', 'recover'].includes(command),
  });
  try {
    let result;
    if (command === 'init') {
      result = { initialized: true, schemaVersion: 1 };
    } else if (command === 'import') {
      result = importFile(db, opts.input, opts.format);
    } else if (command === 'recover') {
      result = acknowledgeRecovery(db, opts);
    } else {
      const queries = {
        status: () => queryImports(db, opts),
        outcomes: () => queryOutcomes(db, opts),
        events: () => queryEvents(db, opts),
        findings: () => queryFindings(db, opts),
        evidence: () => queryEvidence(db, opts),
        correlations: () => correlations(db, opts),
        stats: () => statistics(db, opts.agent),
        health: () => health(db),
      };
      result = transaction(db, queries[command], 'DEFERRED');
    }
    process.stdout.write(`${JSON.stringify(result)}\n`);
    if (result.ok === false || result.ready === false) process.exitCode = 2;
  } finally {
    db.close();
  }
}

try {
  run(process.argv.slice(2));
} catch (error) {
  process.stderr.write(`${JSON.stringify({ error: errorCode(error) })}\n`);
  process.exitCode = 1;
}
