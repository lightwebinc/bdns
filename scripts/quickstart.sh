#!/usr/bin/env bash
# QUICKSTART.md, run end to end and checked: a stand-in chain, a development
# host, a zone created and changed, a proof of presence and of absence, the
# renderer writing the zone, and (when dnsmasq and dig are installed) a DNS
# answer that follows a change. `make quickstart-check` runs it, and so
# does CI. Everything it starts listens on loopback and is stopped at exit.
#
#   BIN         where bdns, devchain and devhost are (default ./bin)
#   QS_DIR      the working directory (default: a new temporary one, removed
#               at exit; a directory you name is kept)
#   CHAIN_PORT, HOST_PORT, DNS_PORT   default 8480, 8481, 8453
set -euo pipefail

BIN=${BIN:-$PWD/bin}
CHAIN_PORT=${CHAIN_PORT:-8480}
HOST_PORT=${HOST_PORT:-8481}
DNS_PORT=${DNS_PORT:-8453}
keep=1
if [ -z "${QS_DIR:-}" ]; then
  QS_DIR=$(mktemp -d)
  keep=0
fi
mkdir -p "$QS_DIR"
cd "$QS_DIR"
CHAIN=http://127.0.0.1:$CHAIN_PORT
HOST=http://127.0.0.1:$HOST_PORT
export BDNS_HOME=$QS_DIR/owner

pids=()
cleanup() {
  for p in "${pids[@]}"; do kill "$p" 2>/dev/null || true; done
  wait 2>/dev/null || true
  if [ "$keep" = 0 ]; then rm -r "$QS_DIR"; fi
}
trap cleanup EXIT

say() { printf '\n== %s\n' "$*"; }
fail() { echo "quickstart: $*" >&2; exit 1; }
# up NAME PID URL: wait until URL answers, or fail when the process is gone.
up() {
  for _ in $(seq 1 100); do
    curl -sf -o /dev/null "$3" && return 0
    kill -0 "$2" 2>/dev/null || fail "$1 stopped: see $QS_DIR/$1.log (is its port in use?)"
    sleep 0.1
  done
  fail "$1 did not answer at $3"
}

say "1. the stand-in chain and the development host"
"$BIN/devchain" -listen "127.0.0.1:$CHAIN_PORT" >devchain.log 2>&1 &
pids+=($!)
up devchain $! "$CHAIN/v1/tip"
"$BIN/devhost" -listen "127.0.0.1:$HOST_PORT" -headers "$CHAIN" >devhost.log 2>&1 &
pids+=($!)
up devhost $! "$HOST/healthz"

say "2. a home, and coin that is not money"
"$BIN/bdns" init -network regtest -chain "asset:$CHAIN" -settle "rpc:$CHAIN/rpc" -headers "$CHAIN" -hosts "$HOST"
"$BIN/bdns" fund -blocks 101
"$BIN/bdns" pool | tee pool.txt
grep -q 'record set chain outputs   1 ready' pool.txt || fail "the pool is not ready"

say "3. a zone, and records in it"
"$BIN/bdns" create -domain example.com | tee create.txt
"$BIN/bdns" set @ 3600 NS ns1.example.net.
"$BIN/bdns" set www 300 A 192.0.2.1
"$BIN/bdns" show | tee show.txt
grep -q '^www 300 A 192.0.2.1$' show.txt || fail "show does not list www"

say "4. proofs: present, and absent"
"$BIN/bdns" prove www A | tee prove.txt
grep -q '^present  www A' prove.txt || fail "no proof of presence"
"$BIN/bdns" prove nothing-here | tee absent.txt
grep -q '^absent ' absent.txt || fail "no proof of absence"

say "5. the renderer writes the zone"
zone=$(sed -n 's/^renderer   //p' create.txt)
[ -n "$zone" ] || fail "create printed no renderer line"
mkdir -p zones hosts
cat >render.json <<JSON
{
  "hosts": ["$HOST"],
  "headers": "$CHAIN",
  "network": "regtest",
  "chain": "asset:$CHAIN",
  "zones": [$zone],
  "backends": [
    {"kind": "knot", "dir": "$QS_DIR/zones", "reload": []},
    {"kind": "dnsmasq", "hostsdir": "$QS_DIR/hosts"}
  ],
  "poll_ms": 1000
}
JSON
"$BIN/bdns" render -config render.json -once
cat zones/example.com.zone
grep -q '^www 300 IN A 192.0.2.1$' zones/example.com.zone || fail "the zone file does not hold www"

say "6. a DNS server answers, and follows a change"
if command -v dnsmasq >/dev/null && command -v dig >/dev/null; then
  "$BIN/bdns" render -config render.json >render.log 2>&1 &
  pids+=($!)
  dnsmasq --keep-in-foreground --port="$DNS_PORT" --listen-address=127.0.0.1 --bind-interfaces \
    --no-resolv --no-hosts --hostsdir="$QS_DIR/hosts" --pid-file= >dnsmasq.log 2>&1 &
  dns=$!
  pids+=("$dns")
  ask() { dig +short +tries=1 +time=1 @127.0.0.1 -p "$DNS_PORT" www.example.com A 2>/dev/null || true; }
  # want ADDRESS: ask until the server answers it.
  want() {
    for _ in $(seq 1 100); do
      [ "$(ask)" = "$1" ] && { echo "www.example.com. A $1"; return 0; }
      kill -0 "$dns" 2>/dev/null || fail "dnsmasq stopped: see $QS_DIR/dnsmasq.log (is port $DNS_PORT in use?)"
      sleep 0.2
    done
    fail "the DNS server did not answer $1"
  }
  want 192.0.2.1
  "$BIN/bdns" set www 300 A 192.0.2.7
  want 192.0.2.7
else
  echo "dnsmasq or dig is not installed: skipped. The zone file above is what a DNS server loads."
fi

say "7. the history"
"$BIN/bdns" log | tee log.txt
grep -q '+ www 300 A 192.0.2.1' log.txt || fail "the log does not show the first change"

say "done"
