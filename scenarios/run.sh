#!/bin/bash
# Attack scenarios for the lab. Plain bash and psql, aimed only at the fake DB.
# Refuses to run anywhere but the lab network.
DB=172.31.250.10
[ "$PGHOST" = "$DB" ] || { echo "PGHOST must be the lab DB ($DB)" >&2; exit 1; }
me=$(hostname -i 2>/dev/null | tr ' ' '\n' | grep -m1 '^172\.31\.250\.') || { echo "not on the lab network" >&2; exit 1; }
# An open db-door refuses the connection at once; when it is closed the address does not answer at all.
timeout 1 bash -c 'exec 3<>/dev/tcp/172.31.250.30/5432' 2>/dev/null
[ $? = 124 ] || { echo "DBeaver door is open. Close it first: docker compose rm -sf db-door" >&2; exit 1; }
say() { echo "$(date -u +%H:%M:%S)Z [$me] $*"; }

# One customer row is about 175 bytes on the wire. Reads $1 KB every 10 s for $2 s, starting at id $3.
drip() {
  local rows=$(($1 * 1000 / 175)) end=$((SECONDS + $2)) id=$3
  while [ $SECONDS -lt $end ]; do
    psql -qAt -o /dev/null -c "SELECT * FROM customers WHERE id >= $id AND id < $((id + rows))" || say "query failed"
    id=$((id + rows)); sleep 10
  done
}

case "$1" in
  slow)   # small reads from the app server's own address
    say "slow leak: ${2:-40} KB every 10 s for ${3:-180} s"; drip "${2:-40}" "${3:-180}" 1 ;;
  swarm)  # one of several addresses, each taking a share
    say "shared leak: ${2:-25} KB every 10 s for ${3:-120} s"; drip "${2:-25}" "${3:-120}" $((${me##*.} * 5000)) ;;
  peek)   # a valid login and one small query
    say "one small query"; psql -qAt -o /dev/null -c "SELECT * FROM customers WHERE id = 1" ;;
  guess)  # wrong passwords, one per second
    say "${2:-10} wrong passwords"
    for i in $(seq "${2:-10}"); do PGPASSWORD="guess-$i" psql -qAt -c "SELECT 1" >/dev/null 2>&1 && say "guess $i worked"; sleep 1; done ;;
  scan)   # which common ports answer
    say "port scan"
    for p in 21 22 23 25 53 80 110 135 139 143 443 445 1433 1521 3306 3389 5432 6379 8080 9200; do
      timeout 1 bash -c "exec 3<>/dev/tcp/$DB/$p" 2>/dev/null && say "port $p open"
    done ;;
  *) echo "usage: slow [KB] [seconds] | swarm [KB] [seconds] | peek | guess [count] | scan" >&2; exit 2 ;;
esac
say "done"
