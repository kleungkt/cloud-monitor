-- Safe read-only monitoring controls and explicit-off threshold
INSERT OR IGNORE INTO settings (key, value) VALUES
  ('off_confirm_threshold', '2'),
  ('power_actions_enabled', '0');

UPDATE settings SET value='0' WHERE key='power_actions_enabled';
