#!/bin/bash
# Fake customer data, all generated. Nothing here comes from a real system.
set -e
psql -v ON_ERROR_STOP=1 -U postgres -d shop -v app_pw="$APP_PASSWORD" <<'SQL'
CREATE TABLE customers (
  id int PRIMARY KEY, name text, email text, phone text, address text, created_at timestamptz DEFAULT now()
);
CREATE TABLE orders (
  id bigserial PRIMARY KEY, customer_id int REFERENCES customers(id), amount int, created_at timestamptz DEFAULT now()
);
INSERT INTO customers (id, name, email, phone, address)
SELECT i, 'user_' || i, 'user_' || i || '@example.com',
       '000-' || lpad((i / 10000)::text, 4, '0') || '-' || lpad((i % 10000)::text, 4, '0'),
       md5(i::text) || ' ' || md5((i * 7)::text)
FROM generate_series(1, 200000) i;
CREATE ROLE app LOGIN PASSWORD :'app_pw';
GRANT SELECT ON customers TO app;
GRANT SELECT, INSERT ON orders TO app;
GRANT USAGE ON SEQUENCE orders_id_seq TO app;
SQL
