#!/bin/bash
# Work accounts for the fake DB: one per job, so the records show who did what.
# Safe to run again: docker compose exec db bash /docker-entrypoint-initdb.d/20-accounts.sh
set -e
psql -q -v ON_ERROR_STOP=1 -U postgres -d shop -v pw="$WORK_PASSWORD" <<'SQL'
SELECT format('CREATE ROLE %I', r) FROM unnest(ARRAY['batch', 'report', 'cs01', 'cs02']) r
  WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = r) \gexec
ALTER ROLE batch LOGIN PASSWORD :'pw';
ALTER ROLE report LOGIN PASSWORD :'pw';
ALTER ROLE cs01 LOGIN PASSWORD :'pw';
ALTER ROLE cs02 LOGIN PASSWORD :'pw';
GRANT SELECT ON customers, orders TO batch, report, cs01, cs02;
-- One line per login (account, address, program). A read that is cut off leaves no audit line at all,
-- so the login is then the only trace of the account. Kept in the data volume; needs no restart.
ALTER SYSTEM SET log_connections = on;
SELECT pg_reload_conf() \g /dev/null
SQL
