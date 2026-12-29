#!/bin/bash
# Normal traffic: small queries, one connection each, 1-4 seconds apart.
while true; do
  id=$((RANDOM * 6 % 200000 + 1))
  case $((RANDOM % 10)) in
    0) q="SELECT * FROM customers ORDER BY id LIMIT $((RANDOM % 80 + 20)) OFFSET $id" ;;
    1|2|3) q="INSERT INTO orders (customer_id, amount) VALUES ($id, $((RANDOM + 1000)))" ;;
    *) q="SELECT * FROM customers WHERE id = $id" ;;
  esac
  psql -qAt -c "$q" >/dev/null || echo "query failed" >&2
  sleep $((RANDOM % 4 + 1))
done
