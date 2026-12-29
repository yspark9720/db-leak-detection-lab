-- Run by the detector at every start.
-- One row per Zeek report. (uid, seq) makes a re-read from Kafka harmless.
CREATE TABLE IF NOT EXISTS flow_delta (
  uid text, seq int, ts timestamptz NOT NULL, peer text NOT NULL, db_sent bigint NOT NULL,
  PRIMARY KEY (uid, seq)
);
CREATE INDEX IF NOT EXISTS flow_delta_ts_idx ON flow_delta (ts);
-- One row per peer per 10-second window that had traffic, plus one for all peers together ('전체').
-- suspect: never used as an example of normal traffic.
-- expected: a big job that also came at this time in earlier weeks. Not reported, and not an example of ordinary traffic.
CREATE TABLE IF NOT EXISTS window_stat (
  window_start timestamptz, peer text, db_sent bigint NOT NULL,
  score double precision, limit_bytes double precision NOT NULL, is_anomaly boolean NOT NULL,
  buildup double precision NOT NULL DEFAULT 0, suspect boolean NOT NULL DEFAULT false, expected boolean NOT NULL DEFAULT false,
  PRIMARY KEY (window_start, peer)
);
-- finds the past of an address that rarely connects without reading everyone else's
CREATE INDEX IF NOT EXISTS window_stat_peer_idx ON window_stat (peer, window_start);
-- One row per finished connection to the DB. Sizes and result only.
-- checked: compared with the audit records (see check_unlogged in detector.py)
CREATE TABLE IF NOT EXISTS conn_seen (
  uid text PRIMARY KEY, ts timestamptz NOT NULL, peer text NOT NULL, port int NOT NULL, db_sent bigint NOT NULL,
  client_port int, ended timestamptz, checked boolean NOT NULL DEFAULT false
);
CREATE INDEX IF NOT EXISTS conn_seen_unchecked_idx ON conn_seen (ended) WHERE NOT checked AND db_sent >= 500000;
CREATE INDEX IF NOT EXISTS conn_seen_peer_ts_idx ON conn_seen (peer, ts);
-- What was detected, and why. account is empty for findings that come from traffic alone.
CREATE TABLE IF NOT EXISTS finding (
  window_start timestamptz, rule text, peer text, detail text NOT NULL, account text NOT NULL DEFAULT '',
  PRIMARY KEY (window_start, rule, peer, account)
);
-- One row per login and per table a statement touched, from the DB's own log. No query text and no values.
-- rows is empty when the DB did not count them; bytes is then what the connection carried, if known.
-- port: the client's port, which ties a record to its connection.
CREATE TABLE IF NOT EXISTS audit_event (
  session text, line int, ts timestamptz NOT NULL, account text NOT NULL, peer text NOT NULL, program text NOT NULL,
  class text NOT NULL, command text NOT NULL, object text NOT NULL, rows bigint, port int, bytes bigint,
  PRIMARY KEY (session, line)
);
CREATE INDEX IF NOT EXISTS audit_event_ts_idx ON audit_event (ts);
CREATE INDEX IF NOT EXISTS audit_event_account_ts_idx ON audit_event (account, ts);
-- 10-minute totals, kept for weeks. kind 'sent': bytes per address. kind 'rows': personal data rows per account.
CREATE TABLE IF NOT EXISTS slot_stat (
  kind text, name text, slot timestamptz, total bigint NOT NULL, peak bigint NOT NULL, PRIMARY KEY (kind, name, slot)
);
CREATE INDEX IF NOT EXISTS slot_stat_slot_idx ON slot_stat (slot);
-- How many rows of personal data each account reads at once, per day (Korean date).
CREATE TABLE IF NOT EXISTS habit (
  day date, account text, object text, size text, lookups bigint NOT NULL, rows bigint NOT NULL,
  PRIMARY KEY (day, account, object, size)
);
-- One row per incident, written by the agent (agent/agent.py). facts is everything the report was based on.
CREATE TABLE IF NOT EXISTS report (
  started_at timestamptz PRIMARY KEY, last_finding timestamptz NOT NULL, closed boolean NOT NULL,
  risk text NOT NULL, title text NOT NULL, body text NOT NULL, facts jsonb NOT NULL,
  written_by text NOT NULL, data_until timestamptz NOT NULL, updated_at timestamptz NOT NULL
);
-- The agent reads the evidence and writes reports. It cannot change or delete what was recorded.
GRANT SELECT ON flow_delta, window_stat, conn_seen, finding, report, audit_event, habit, slot_stat TO agent;
GRANT INSERT, UPDATE ON report TO agent;
GRANT SELECT ON ALL TABLES IN SCHEMA public TO grafana;
