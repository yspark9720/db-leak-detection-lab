#!/bin/bash
# Results store: sizes and scores only. Separate from the fake DB being watched.
# The tables are created by the detector (detector/schema.sql).
set -e
psql -v ON_ERROR_STOP=1 -U nad -d nad -v reader_pw="$READER_PASSWORD" <<'SQL'
CREATE ROLE grafana LOGIN PASSWORD :'reader_pw';
SQL
