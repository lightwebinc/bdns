#!/usr/bin/env bash
# R134: real Knot DNS 3.6.2, two operators of one child zone, policy bdns-multi.
# Checks: (1) incremental keeps a DNSKEY loaded from the zone file, across a
# forced re-sign and a restart; (2) a catalog member moved from group
# bdns-child to bdns-multi starts keeping it; (3) cross-validation of the
# real signatures (cross.py). Throwaway containers on a private network,
# removed on exit.
set -euo pipefail
IMG=cznic/knot:v3.6.2@sha256:174b0fcb24c6c3bc5065c9d1ce46b588eec607a5f32bc40ff0cda60150f00bd9
HERE=$(cd "$(dirname "$0")" && pwd)
W=$(mktemp -d /var/tmp/r134ts-XXXX)
NET=r134ts-$$
trap 'docker rm -f r134-a r134-b r134-c >/dev/null 2>&1 || true; docker network rm $NET >/dev/null 2>&1 || true; docker run --rm -v "$W:/w" --entrypoint sh $IMG -c "rm -r /w/a /w/b /w/c" 2>/dev/null; rm -r "$W"' EXIT
docker network create --internal $NET >/dev/null

conf() { # $1 = initial group (used only by the catalog server)
cat <<EOF
server:
  listen: 0.0.0.0@53
database:
  storage: /var/lib/knot
policy:
  - id: bdns-child
    algorithm: ecdsap384sha384
    nsec3: off
    dnskey-ttl: 3600
    dnskey-management: incremental
    delete-delay: 14d
  - id: bdns-multi
    algorithm: ecdsap384sha384
    nsec3: off
    dnskey-ttl: 3600
    zsk-lifetime: 0
    dnskey-management: incremental
    delete-delay: 14d
    cds-cdnskey-publish: none
template:
  - id: default
    storage: /var/lib/knot/z
  - id: bdns-child
    storage: /var/lib/knot/z
    file: "%s.zone"
    zonefile-load: difference-no-serial
    zonefile-sync: -1
    journal-content: all
    serial-policy: unixtime
    dnssec-signing: on
    dnssec-policy: bdns-child
  - id: bdns-multi
    storage: /var/lib/knot/z
    file: "%s.zone"
    zonefile-load: difference-no-serial
    zonefile-sync: -1
    journal-content: all
    serial-policy: unixtime
    dnssec-signing: on
    dnssec-policy: bdns-multi
zone:
  - domain: catalog.invalid.
    file: catalog.zone
    catalog-role: interpret
    catalog-template: [ bdns-child, bdns-multi ]
EOF
}
catalog() { # $1 group, $2 serial
cat <<EOF
catalog.invalid. 0 SOA invalid. invalid. $2 3600 600 2147483646 0
catalog.invalid. 0 NS invalid.
version.catalog.invalid. 0 TXT "2"
m1.zones.catalog.invalid. 0 PTR kid.example.
group.m1.zones.catalog.invalid. 0 TXT "$1"
EOF
}
child() {
cat <<EOF
kid.example. 3600 SOA ns1.kid.example. hostmaster.kid.example. 1 3600 900 1209600 300
kid.example. 3600 NS ns1.kid.example.
ns1.kid.example. 3600 A 192.0.2.53
www.kid.example. 3600 A 192.0.2.80
EOF
}
start() { # $1 name, $2 group
  mkdir -p "$W/$1/z" "$W/$1/cfg"; conf > "$W/$1/cfg/knot.conf"; catalog "$2" 1 > "$W/$1/z/catalog.zone"; child > "$W/$1/z/kid.example.zone"
  chmod -R a+rwX "$W/$1"
  docker run -d --name "r134-$1" --network $NET -v "$W/$1/cfg:/config:ro" -v "$W/$1:/var/lib/knot" $IMG knotd -c /config/knot.conf >/dev/null
}
kc() { docker exec "r134-$1" knotc -c /config/knot.conf "${@:2}"; }
dig1() { docker exec "r134-$1" kdig +short @127.0.0.1 "${@:2}"; }
nkeys() { dig1 "$1" kid.example. DNSKEY | grep -c . || true; }
waitkeys() { for i in $(seq 1 60); do [ "$(nkeys "$1")" -ge "$2" ] && return 0; sleep 1; done; echo "FAIL: $1 has $(nkeys "$1") DNSKEY, want $2"; return 1; }
zsk() { dig1 "$1" kid.example. DNSKEY | awk '$1==256{print "kid.example. 3600 IN DNSKEY", $0}'; }

echo "== 1: two operators on bdns-multi"
start a bdns-multi; start b bdns-multi
waitkeys a 2; waitkeys b 2
zsk a > "$W/a.zsk"; zsk b > "$W/b.zsk"; [ -s "$W/a.zsk" ] && [ -s "$W/b.zsk" ]
cat "$W/b.zsk" >> "$W/a/z/kid.example.zone"; cat "$W/a.zsk" >> "$W/b/z/kid.example.zone"
kc a zone-reload kid.example. >/dev/null; kc b zone-reload kid.example. >/dev/null
waitkeys a 3; waitkeys b 3; echo "imported: a=$(nkeys a) b=$(nkeys b)"
kc a zone-sign kid.example. >/dev/null; kc b zone-sign kid.example. >/dev/null; sleep 3
echo "after zone-sign: a=$(nkeys a) b=$(nkeys b)"; [ "$(nkeys a)" = 3 ] && [ "$(nkeys b)" = 3 ]
docker restart r134-a r134-b >/dev/null; waitkeys a 3; waitkeys b 3; echo "after restart: a=$(nkeys a) b=$(nkeys b)"
for s in a b; do docker exec "r134-$s" kdig +dnssec @127.0.0.1 kid.example. DNSKEY > "$W/$s.dnskey.txt"; docker exec "r134-$s" kdig +dnssec @127.0.0.1 www.kid.example. A > "$W/$s.www.txt"; done
python3 -I "$HERE/knot-multisigner-cross.py" "$W/a.dnskey.txt" "$W/b.dnskey.txt" "$W/a.www.txt" "$W/b.www.txt"

echo "== 2: group move bdns-child -> bdns-multi"
start c bdns-child; waitkeys c 2
cat "$W/a.zsk" >> "$W/c/z/kid.example.zone"; kc c zone-reload kid.example. >/dev/null; sleep 4
echo "on bdns-child (now incremental) with a foreign ZSK in the file: c=$(nkeys c)"
catalog bdns-multi 2 > "$W/c/z/catalog.zone"; kc c zone-reload catalog.invalid. >/dev/null; sleep 6
echo "after the catalog change alone: c=$(nkeys c)"
kc c zone-reload kid.example. >/dev/null 2>&1 || true
waitkeys c 3 && echo "after the move: c=$(nkeys c): kept"
kc c zone-sign kid.example. >/dev/null; sleep 3; echo "after zone-sign: c=$(nkeys c)"; [ "$(nkeys c)" = 3 ]
echo "== 3: the renderer's pass: file gains the key and the catalog moves the group, one bare zone-reload"
docker rm -f r134-c >/dev/null; docker run --rm -v "$W:/w" --entrypoint sh $IMG -c "rm -r /w/c"
start c bdns-child; waitkeys c 2; sleep 2
cat "$W/a.zsk" >> "$W/c/z/kid.example.zone"; catalog bdns-multi 2 > "$W/c/z/catalog.zone"
kc c zone-reload >/dev/null; sleep 6
echo "after one bare zone-reload: c=$(nkeys c)"
kc c zone-reload >/dev/null; sleep 6
echo "after a second bare zone-reload: c=$(nkeys c)"
echo "== 4: the owner clears the keys: the file loses the foreign ZSK, catalog back to bdns-child, one bare zone-reload"
grep -v -F -f "$W/a.zsk" "$W/c/z/kid.example.zone" > "$W/c/z/kz" && cat "$W/c/z/kz" > "$W/c/z/kid.example.zone"; catalog bdns-child 3 > "$W/c/z/catalog.zone"
kc c zone-reload >/dev/null; sleep 6
echo "after one bare zone-reload: c=$(nkeys c) (want 2)"; [ "$(nkeys c)" = 2 ]
kc c zone-sign kid.example. >/dev/null; sleep 3; echo "after zone-sign: c=$(nkeys c)"
echo "== PASS"
