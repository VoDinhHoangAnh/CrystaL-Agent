PRAGMA application_id = 1128877654;
PRAGMA user_version = 1;

CREATE TABLE inventory_snapshots (
  agent TEXT NOT NULL,
  ordered_at TEXT NOT NULL,
  snapshot_id TEXT NOT NULL,
  started_at TEXT NOT NULL,
  payload_digest TEXT NOT NULL,
  fingerprint TEXT NOT NULL,
  metadata TEXT NOT NULL,
  PRIMARY KEY (agent, ordered_at),
  UNIQUE (agent, snapshot_id)
) STRICT, WITHOUT ROWID;

CREATE TABLE inventory_sources (
  agent TEXT NOT NULL,
  ordered_at TEXT NOT NULL,
  source_key TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('complete','partial','failed','not_applicable','unsupported')),
  PRIMARY KEY (agent, ordered_at, source_key),
  FOREIGN KEY (agent, ordered_at) REFERENCES inventory_snapshots(agent, ordered_at)
) STRICT, WITHOUT ROWID;

CREATE INDEX inventory_coverage ON inventory_sources(agent, source_key, ordered_at) WHERE status = 'complete';

CREATE TABLE inventory_software (
  agent TEXT NOT NULL,
  ordered_at TEXT NOT NULL,
  slot TEXT NOT NULL,
  source_key TEXT NOT NULL,
  body TEXT NOT NULL,
  PRIMARY KEY (agent, ordered_at, slot),
  FOREIGN KEY (agent, ordered_at, source_key) REFERENCES inventory_sources(agent, ordered_at, source_key)
) STRICT, WITHOUT ROWID;

CREATE INDEX inventory_software_source ON inventory_software(agent, source_key, ordered_at, slot);

CREATE TABLE inventory_updates (
  agent TEXT NOT NULL,
  ordered_at TEXT NOT NULL,
  evidence_key TEXT NOT NULL,
  source_key TEXT NOT NULL,
  body TEXT NOT NULL,
  PRIMARY KEY (agent, ordered_at, evidence_key),
  FOREIGN KEY (agent, ordered_at, source_key) REFERENCES inventory_sources(agent, ordered_at, source_key)
) STRICT, WITHOUT ROWID;
