import { parseArgs } from 'node:util';
import {
  inventoryAgent,
  inventoryOrder,
  inventorySlot,
  inventorySnapshotId,
  readInventory,
} from './inventory-contract.mjs';
import {
  inventoryHealth,
  inventoryHistory,
  inventoryPackages,
  inventoryUnresolved,
  inventoryUpdates,
} from './inventory-query.mjs';
import { importInventory, inventoryDatabaseVersion, openInventory } from './inventory-store.mjs';
import { transaction } from './store.mjs';
import { requireValue, token } from './validation.mjs';

const optionsByCommand = {
  init: ['db'],
  verify: ['input'],
  import: ['db', 'input'],
  list: ['db', 'agent', 'snapshot', 'after', 'limit'],
  history: ['db', 'agent', 'after', 'limit'],
  changes: ['db', 'agent', 'snapshot', 'after', 'limit'],
  updates: ['db', 'agent', 'snapshot', 'after', 'limit'],
  unresolved: ['db', 'agent', 'snapshot', 'after', 'limit'],
  health: ['db', 'agent'],
};
const usage =
  'Usage: aegispulse inventory <init|verify|import|list|history|changes|updates|unresolved|health> [--db <inventory-db>] [--input <snapshot.inventory>] [--agent <id>] [--snapshot <id>] [--after <cursor>] [--limit <1..500>]';

export function runInventory([command, ...argv]) {
  if (!command || command === '--help' || (argv.length === 1 && argv[0] === '--help')) {
    process.stdout.write(usage + '\n');
    return;
  }
  requireValue(Object.hasOwn(optionsByCommand, command), 'unknown_inventory_command');
  const allowed = optionsByCommand[command];
  const options = Object.fromEntries(allowed.map((name) => [name, { type: 'string', multiple: true }]));
  const { values } = parseArgs({ args: argv, options, strict: true, allowPositionals: false });
  const opts = {};
  for (const [name, calls] of Object.entries(values)) {
    requireValue(calls.length === 1, 'duplicate_option');
    opts[name] = calls[0];
  }
  if (allowed.includes('db')) requireValue(opts.db, 'database_required');
  if (allowed.includes('input')) requireValue(opts.input, 'input_required');
  if (allowed.includes('agent')) inventoryAgent(opts.agent);
  if (opts.snapshot !== undefined) inventorySnapshotId(opts.snapshot);
  if (opts.after !== undefined) {
    if (command === 'history') inventoryOrder(opts.after);
    else if (command === 'updates') token(opts.after, 'invalid_inventory_cursor', 100);
    else inventorySlot(opts.after);
  }
  if (opts.limit !== undefined) {
    requireValue(/^[1-9]\d{0,2}$/.test(opts.limit) && +opts.limit <= 500, 'invalid_limit');
  }
  opts.limit = opts.limit === undefined ? 50 : Number(opts.limit);
  const input = opts.input ? readInventory(opts.input) : null;
  let result;
  if (command === 'verify') {
    const { agent_id, snapshot_id, complete, software, updates, sources, unresolved } = input.snapshot;
    result = {
      ok: true,
      agent_id,
      snapshot_id,
      digest: input.digest,
      complete,
      sources,
      software: software.length,
      updates: updates.length,
      ...(unresolved ? { unresolved: unresolved.length } : {}),
    };
  } else {
    const db = openInventory(opts.db, {
      initialize: command === 'init',
      readOnly: !['init', 'import'].includes(command),
    });
    try {
      const queries = {
        list: () => inventoryPackages(db, opts, false),
        changes: () => inventoryPackages(db, opts, true),
        history: () => inventoryHistory(db, opts),
        updates: () => inventoryUpdates(db, opts),
        unresolved: () => inventoryUnresolved(db, opts),
        health: () => inventoryHealth(db, opts.agent),
      };
      if (command === 'init') result = { initialized: true, schema_version: inventoryDatabaseVersion };
      else if (command === 'import') result = importInventory(db, input);
      else result = transaction(db, queries[command], 'DEFERRED');
    } finally {
      db.close();
    }
  }
  process.stdout.write(JSON.stringify(result) + '\n');
  if (result.ok === false) process.exitCode = 2;
}
