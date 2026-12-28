import { observationId, productId } from './inventory-contract.mjs';

function targetSnapshot(db, agent, snapshot) {
  if (snapshot) {
    return db
      .prepare('SELECT * FROM inventory_snapshots WHERE agent = ? AND snapshot_id = ?')
      .get(agent, snapshot);
  }
  return db
    .prepare('SELECT * FROM inventory_snapshots WHERE agent = ? ORDER BY ordered_at DESC LIMIT 1')
    .get(agent);
}

function page(rows, limit, key, convert) {
  const items = rows.slice(0, limit);
  return { items: items.map(convert), next: rows.length > limit ? items.at(-1)[key] : null };
}

export function inventoryHistory(db, { agent, after, limit }) {
  const rows = db
    .prepare(
      'SELECT ordered_at, metadata FROM inventory_snapshots WHERE agent = ? AND ordered_at < ? ORDER BY ordered_at DESC LIMIT ?',
    )
    .all(agent, after ?? '\uffff', limit + 1);
  return page(rows, limit, 'ordered_at', (row) => JSON.parse(row.metadata));
}

// Look up the latest observation per slot since the last complete scan of its source.
// A partial scan adds observed positives without implicitly erasing any other record.
const comparison = [
  'WITH prior_ranks AS (',
  ' SELECT p.slot, p.body, p.source_key, p.ordered_at,',
  ' row_number() OVER (PARTITION BY p.slot ORDER BY p.ordered_at DESC) AS rank',
  ' FROM inventory_software p',
  ' WHERE p.agent = :agent AND p.ordered_at < :target AND p.slot > :after AND NOT EXISTS (',
  '   SELECT 1 FROM inventory_sources c JOIN inventory_snapshots s USING (agent, ordered_at)',
  "   WHERE c.agent = p.agent AND c.source_key = p.source_key AND c.status = 'complete'",
  '   AND c.ordered_at > p.ordered_at AND c.ordered_at < :target AND s.started_at > substr(p.ordered_at, 1, 30)',
  ' )',
  '), prior AS (SELECT * FROM prior_ranks WHERE rank = 1), current AS (',
  ' SELECT slot, body, source_key FROM inventory_software WHERE agent = :agent AND ordered_at = :target AND slot > :after',
  '), slots AS (SELECT slot FROM prior UNION SELECT slot FROM current), compared AS (',
  ' SELECT slots.slot, prior.body AS prior_body, current.body AS current_body,',
  ' prior.ordered_at AS prior_order, s.status AS coverage_status',
  ' FROM slots LEFT JOIN prior USING (slot) LEFT JOIN current USING (slot)',
  ' LEFT JOIN inventory_sources s ON s.agent = :agent AND s.ordered_at = :target AND s.source_key = coalesce(current.source_key, prior.source_key)',
  ') SELECT * FROM compared',
].join('\n');

function observation(body) {
  if (!body) return null;
  const row = JSON.parse(body);
  return { ...row, observation_id: observationId(row), product_id: productId(row) };
}

function transition(prior, current, sourceComplete, overlapping) {
  if (!current || !prior || overlapping) {
    let status = 'unknown';
    if (!prior) status = 'installed';
    else if (!current && sourceComplete && !overlapping) status = 'removed';
    return { status, product_status: 'unknown', version_status: 'unknown' };
  }
  let product = 'unknown';
  if (prior.product_id !== null && current.product_id !== null) {
    if (prior.product_id !== current.product_id) product = 'changed';
    else if (prior.name !== current.name || prior.publisher !== current.publisher)
      product = 'metadata_corrected';
    else product = 'unchanged';
  }
  const version =
    prior.raw_version === null || current.raw_version === null
      ? 'unknown'
      : prior.raw_version === current.raw_version
        ? 'unchanged'
        : 'changed';
  let status = 'unknown';
  if (product === 'changed') status = 'product_changed';
  else if (product === 'metadata_corrected') status = 'metadata_corrected';
  else if (product === 'unchanged' && version !== 'unknown') {
    status = version === 'changed' ? 'version_changed' : 'unchanged';
  }
  return { status, product_status: product, version_status: version };
}

export function inventoryPackages(db, { agent, snapshot, after, limit }, changes) {
  const target = targetSnapshot(db, agent, snapshot);
  if (!target) return { snapshot: null, items: [], next: null };
  const rows = db
    .prepare(
      comparison +
        (changes
          ? ''
          : " WHERE current_body IS NOT NULL OR coverage_status IS NOT 'complete' OR substr(prior_order, 1, 30) >= :started") +
        ' ORDER BY slot LIMIT :take',
    )
    .all({
      agent,
      target: target.ordered_at,
      after: after ?? '',
      take: limit + 1,
      ...(changes ? {} : { started: target.started_at }),
    });
  return {
    snapshot: JSON.parse(target.metadata),
    ...page(rows, limit, 'slot', (row) => {
      const prior = observation(row.prior_body);
      const current = observation(row.current_body);
      const overlapping = row.prior_order?.slice(0, 30) >= target.started_at;
      if (changes) {
        return {
          slot_id: row.slot,
          ...transition(prior, current, row.coverage_status === 'complete', overlapping),
          previous_snapshot_id: row.prior_order?.slice(31) ?? null,
          previous: prior,
          current,
        };
      }
      return {
        ...(current ?? prior),
        presence: current ? 'observed' : 'unknown',
        last_observed_snapshot_id: current ? target.snapshot_id : row.prior_order.slice(31),
      };
    }),
  };
}

export function inventoryUpdates(db, { agent, snapshot, after, limit }) {
  const target = targetSnapshot(db, agent, snapshot);
  if (!target) return { snapshot: null, items: [], next: null };
  const rows = db
    .prepare(
      'SELECT evidence_key, body FROM inventory_updates WHERE agent = ? AND ordered_at = ? AND evidence_key > ? ORDER BY evidence_key LIMIT ?',
    )
    .all(agent, target.ordered_at, after ?? '', limit + 1);
  return {
    snapshot: JSON.parse(target.metadata),
    ...page(rows, limit, 'evidence_key', (row) => JSON.parse(row.body)),
  };
}

export function inventoryUnresolved(db, { agent, snapshot, after, limit }) {
  const target = targetSnapshot(db, agent, snapshot);
  if (!target) return { snapshot: null, items: [], next: null };
  const metadata = JSON.parse(target.metadata);
  if (metadata.schema_version < 3) return { snapshot: metadata, items: [], next: null };
  const rows = db
    .prepare(
      'SELECT slot, body FROM inventory_unresolved WHERE agent = ? AND ordered_at = ? AND slot > ? ORDER BY slot LIMIT ?',
    )
    .all(agent, target.ordered_at, after ?? '', limit + 1);
  return { snapshot: metadata, ...page(rows, limit, 'slot', (row) => JSON.parse(row.body)) };
}

export function inventoryHealth(db, agent) {
  const integrity = db.prepare('PRAGMA integrity_check(1)').get().integrity_check === 'ok';
  const foreignKeys = !db.prepare('PRAGMA foreign_key_check').get();
  const target = targetSnapshot(db, agent);
  return {
    ok: integrity && foreignKeys,
    integrity,
    foreign_keys: foreignKeys,
    latest: target ? JSON.parse(target.metadata) : null,
  };
}
