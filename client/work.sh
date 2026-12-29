#!/bin/bash
# Normal work with fake data, on Korean time (UTC+9, no daylight saving).
#   work.sh batch    nightly backup, morning report, Monday report, month-end closing
#   work.sh staff    two people looking up customers one by one, weekdays 9 to 18
#   work.sh backup | daily | weekly | closing    run one job now
kst() { TZ=KST-9 date "$@"; }
say() { echo "$(kst '+%F %T') $*"; }
as() { PGUSER=$1 PGAPPNAME=$2 psql -qAt -o /dev/null -c "$3" || say "query failed: $1"; }

job() {
  say "job $1"
  case "$1" in
    backup)  as batch  nightly-backup "COPY customers TO STDOUT"; as batch nightly-backup "COPY orders TO STDOUT" ;;
    daily)   as report daily-report   "SELECT * FROM customers WHERE id % 20 = 0" ;;
    weekly)  as report weekly-report  "SELECT * FROM customers WHERE id % 5 = 0" ;;
    closing) as report month-closing  "SELECT * FROM customers WHERE id % 2 = 0" ;;
  esac
}

batch() {
  local last= now
  while true; do
    now=$(kst +%F\ %H:%M)
    if [ "$now" != "$last" ]; then
      last=$now
      case "${now#* }" in
        02:00) job backup ;;
        10:00) [ "$(kst +%u)" -le 5 ] && job daily ;;
        10:30) [ "$(kst +%u)" = 1 ] && job weekly ;;
        18:30) [ "$(TZ=KST-9 date -d tomorrow +%d)" = 01 ] && job closing ;;
      esac
    fi
    sleep 5
  done
}

person() {  # one look-up every 2 to 10 minutes, now and then a short list
  while true; do
    if [ "$(kst +%u)" -le 5 ] && [ "$(kst +%-H)" -ge 9 ] && [ "$(kst +%-H)" -lt 18 ]; then
      id=$((RANDOM * 6 % 200000 + 1))
      if [ $((RANDOM % 8)) = 0 ]; then as "$1" cs-desk "SELECT * FROM customers WHERE id BETWEEN $id AND $((id + RANDOM % 30 + 11))"
      else as "$1" cs-desk "SELECT * FROM customers WHERE id = $id"; fi
    fi
    sleep $((RANDOM % 480 + 120))
  done
}

case "$1" in
  batch) batch ;;
  staff) person cs01 & person cs02 & wait ;;
  backup|daily|weekly|closing) job "$1" ;;
  *) echo "usage: batch | staff | backup | daily | weekly | closing" >&2; exit 2 ;;
esac
