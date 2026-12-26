CREATE TABLE inventory_unresolved (
  agent TEXT NOT NULL,
  ordered_at TEXT NOT NULL,
  slot TEXT NOT NULL,
  source_key TEXT NOT NULL,
  body TEXT NOT NULL,
  PRIMARY KEY (agent, ordered_at, slot),
  FOREIGN KEY (agent, ordered_at, source_key) REFERENCES inventory_sources(agent, ordered_at, source_key)
) STRICT, WITHOUT ROWID;

PRAGMA user_version = 2;
