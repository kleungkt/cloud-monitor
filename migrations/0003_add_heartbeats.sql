-- Guest-side heartbeat for cross-layer outage detection
CREATE TABLE IF NOT EXISTS heartbeats (
  monitor_id INTEGER PRIMARY KEY,
  hostname TEXT NOT NULL DEFAULT '',
  boot_id TEXT NOT NULL DEFAULT '',
  uptime_seconds INTEGER NOT NULL DEFAULT 0,
  loadavg TEXT NOT NULL DEFAULT '',
  tailscale_ip TEXT NOT NULL DEFAULT '',
  source_ip TEXT NOT NULL DEFAULT '',
  agent_version TEXT NOT NULL DEFAULT '',
  payload TEXT NOT NULL DEFAULT '{}',
  received_at TEXT NOT NULL DEFAULT (datetime('now')),

  FOREIGN KEY (monitor_id) REFERENCES monitors(id)
);

CREATE INDEX IF NOT EXISTS idx_heartbeats_received_at ON heartbeats(received_at DESC);

INSERT OR IGNORE INTO settings (key, value) VALUES
  ('heartbeat_max_age', '180'),
  ('recovery_require_heartbeat_stale', '1');
