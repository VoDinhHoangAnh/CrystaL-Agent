PRAGMA application_id = 1095781456;
PRAGMA user_version = 1;

CREATE TABLE engine_config (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  grouping_key BLOB NOT NULL CHECK (length(grouping_key) = 32)
) STRICT;

CREATE TABLE imports (
  id INTEGER PRIMARY KEY,
  format TEXT NOT NULL,
  started_at TEXT NOT NULL,
  finished_at TEXT,
  state TEXT NOT NULL CHECK (state IN ('in_progress', 'complete', 'failed')),
  error TEXT,
  summary TEXT,
  metadata TEXT
) STRICT;

CREATE TABLE outcomes (
  import_id INTEGER NOT NULL REFERENCES imports(id),
  ordinal INTEGER NOT NULL CHECK (ordinal > 0),
  status TEXT NOT NULL CHECK (status IN ('accepted','duplicate','rejected','conflicting','unsupported')),
  reason TEXT,
  PRIMARY KEY (import_id, ordinal)
) STRICT, WITHOUT ROWID;

CREATE TABLE events (
  seq INTEGER PRIMARY KEY,
  agent TEXT NOT NULL,
  event_id TEXT NOT NULL,
  source TEXT NOT NULL,
  source_key TEXT NOT NULL,
  event_type TEXT NOT NULL,
  event_time TEXT NOT NULL,
  observed_at TEXT NOT NULL,
  ingested_at TEXT NOT NULL,
  severity TEXT NOT NULL,
  process_instance TEXT,
  process_guid TEXT,
  process_key TEXT,
  parent_guid TEXT,
  parent_key TEXT,
  pid INTEGER,
  process_start TEXT,
  is_creation INTEGER NOT NULL,
  is_termination INTEGER NOT NULL,
  is_network INTEGER NOT NULL,
  auth_key TEXT,
  auth_bucket TEXT,
  fingerprint TEXT NOT NULL,
  body TEXT NOT NULL,
  import_id INTEGER NOT NULL,
  ordinal INTEGER NOT NULL,
  UNIQUE (agent, event_id),
  UNIQUE (agent, source, source_key),
  FOREIGN KEY (import_id, ordinal) REFERENCES outcomes(import_id, ordinal) DEFERRABLE INITIALLY DEFERRED
) STRICT;

CREATE INDEX events_time ON events(agent, event_time, seq);
CREATE INDEX events_agent_seq ON events(agent, seq);
CREATE INDEX events_type ON events(agent, event_type, seq);
CREATE INDEX events_source ON events(agent, source, seq);
CREATE INDEX events_severity ON events(agent, severity, seq);
CREATE INDEX events_instance ON events(agent, process_instance, seq);
CREATE INDEX events_guid ON events(agent, process_guid, seq);
CREATE INDEX events_process_key ON events(agent, process_key, seq);
CREATE INDEX events_provenance ON events(import_id, ordinal);
CREATE INDEX creation_guid ON events(agent, process_guid, event_time) WHERE is_creation = 1;
CREATE INDEX creation_key ON events(agent, process_key, event_time) WHERE is_creation = 1;
CREATE INDEX correlation_creation_seq ON events(agent, seq) WHERE is_creation = 1;
CREATE INDEX correlation_network_seq ON events(agent, seq) WHERE is_network = 1;
CREATE INDEX termination_guid ON events(agent, process_guid, event_time) WHERE is_termination = 1;
CREATE INDEX termination_key ON events(agent, process_key, event_time) WHERE is_termination = 1;
CREATE INDEX auth_groups ON events(agent, auth_key, auth_bucket, seq) WHERE auth_key IS NOT NULL;

CREATE TABLE findings (
  seq INTEGER PRIMARY KEY,
  agent TEXT NOT NULL,
  kind TEXT NOT NULL CHECK (kind IN ('assessment','authentication','behavior')),
  finding_id TEXT NOT NULL,
  revision INTEGER NOT NULL CHECK (revision >= -1),
  source_finding_id TEXT,
  rule_id TEXT NOT NULL,
  severity TEXT NOT NULL,
  event_time TEXT,
  ingested_at TEXT NOT NULL,
  fingerprint TEXT NOT NULL,
  body TEXT NOT NULL,
  import_id INTEGER NOT NULL,
  ordinal INTEGER NOT NULL,
  UNIQUE (agent, kind, finding_id, revision),
  UNIQUE (agent, kind, source_finding_id),
  FOREIGN KEY (import_id, ordinal) REFERENCES outcomes(import_id, ordinal) DEFERRABLE INITIALLY DEFERRED
) STRICT;

CREATE INDEX findings_provenance ON findings(import_id, ordinal);
CREATE INDEX findings_agent_seq ON findings(agent, seq);

CREATE TABLE finding_rules (
  finding_seq INTEGER NOT NULL REFERENCES findings(seq),
  rule_id TEXT NOT NULL,
  PRIMARY KEY (finding_seq, rule_id)
) STRICT, WITHOUT ROWID;

CREATE TABLE evidence (
  finding_seq INTEGER NOT NULL REFERENCES findings(seq),
  position INTEGER NOT NULL,
  event_id TEXT,
  source TEXT,
  source_key TEXT,
  CHECK ((event_id IS NOT NULL AND source IS NULL AND source_key IS NULL) OR
         (event_id IS NULL AND source IS NOT NULL AND source_key IS NOT NULL)),
  PRIMARY KEY (finding_seq, position)
) STRICT, WITHOUT ROWID;

CREATE INDEX evidence_event ON evidence(event_id, finding_seq);
CREATE INDEX evidence_source ON evidence(source, source_key, finding_seq);
