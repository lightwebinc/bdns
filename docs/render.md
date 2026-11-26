# bdns render: the renderer

`bdns render` is a daemon that runs beside an overlay host. It follows the
zones its operator names, verifies every state on its own machine, and
writes each zone as configuration for an ordinary DNS server: RFC 1035
master files and a catalog zone for Knot DNS, hosts files for dnsmasq. The
DNS server answers on port 53; the renderer answers nobody.

```text
bdns render -config FILE [-once]
```

It holds no key and spends nothing, so it takes no `-home`. `-once` renders
every zone once and exits 1 when a zone was not rendered, for tests and
for a run from a timer.

The records and the rules are in [spec.md](spec.md); the publisher's side
is in [command.md](command.md).

## 1. Configuration

One JSON file. An unknown key is refused.

```json
{
  "hosts": ["http://127.0.0.1:8280"],
  "headers": "https://headers.example.net",
  "engine": {
    "url": "http://127.0.0.1:8280",
    "ask_ttl_seconds": 600
  },
  "zones": [
    {
      "domain": "example.com",
      "origin": "5d1c7f0a9b3e4c62a8d0f1e2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6",
      "key": "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5",
      "record_set": "0f1e2d3c4b5a69788796a5b4c3d2e1f00112233445566778899aabbccddeeff0"
    },
    {
      "domain": "example.org",
      "origin": "9e8d7c6b5a493827161504f3e2d1c0bfae9d8c7b6a5948372615049382716050",
      "key": "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5",
      "soa": {
        "mname": "ns1.example.net",
        "rname": "hostmaster.example.net",
        "ttl": 3600,
        "refresh": 3600,
        "retry": 600,
        "expire": 604800,
        "minimum": 300
      }
    }
  ],
  "backends": [
    {
      "kind": "knot",
      "dir": "/var/lib/bdns/knot",
      "catalog": true,
      "catalog_zone": "bdns.catalog.invalid",
      "reload": ["knotc", "zone-reload"]
    },
    {
      "kind": "dnsmasq",
      "hostsdir": "/var/lib/bdns/hosts"
    }
  ],
  "refuse_file": "/etc/bdns/refuse",
  "listen": "127.0.0.1:9153",
  "poll_ms": 2000
}
```

| Key | Required | Default | Meaning |
| --- | --- | --- | --- |
| `hosts` | yes | | the overlay hosts whose lookup service (`ls_bdns`) is asked, in order: the first that answers a chain is read |
| `headers` | yes | | the header source every proof is checked against: `woc:main`, `woc:test`, `chaintracks:URL`, `bhs:URL`, `arcade:URL`, or the URL of an overlay bridge. Use the source the host's own module checks against (`BDNS_HEADERS_URL`) |
| `network` | no | what the source implies | `main`, `test` or `regtest`: the proof-of-work floor of a source that serves header fields |
| `chain` | no | none | a chain view (`woc:main`, `woc:test`, `asset:URL`) asked for the proof of a state the host answers without one, and for the transaction of a chain's anchor when a host keeps the first token mined and alone; each proof is checked against `headers`, each transaction against its txid. See section 2. Name it: without it, a chain whose first token a host took mined is not rendered (`verify`) |
| `engine.url` | no | none | the overlay engine on the same host. Set, the renderer asks it to carry each zone's topics (section 3) |
| `engine.ask_ttl_seconds` | no | 600 | an ask's lifetime, 10 to 604800; it is sent again at half of it |
| `zones[].domain` | yes | | the zone's name. An origin does not carry its domain: the operator says it here |
| `zones[].origin` | yes | | the origin's identifier, 64 lower-case hexadecimal digits |
| `zones[].key` | yes | | the origin's genesis key, 66 hexadecimal digits. It is pinned: an origin chain of another genesis key is never rendered |
| `zones[].record_set` | no | none | the origin's record set, 64 lower-case hexadecimal digits. Given, the first ask carries its topic too (section 3), so a new zone renders in one pass. It must be the origin's `base` when read: if not, the zone is not rendered (`no-record-set`) and the ask follows the `base` |
| `zones[].soa` | no | below | the SOA record's fields other than the serial (section 4) |
| `backends[]` | yes | | one or more back ends; every zone is written to each |
| `refuse_file` | no | none | the refusal list (section 6) |
| `listen` | no | none | an address for `/metrics` and `/health` (section 8). Loopback or a private address |
| `poll_ms` | no | 2000 | how often each zone's chains are read again, at least 100 |
| `workers` | no | 8 | how many zones are read and judged at once, 1 to 256 |
| `zone_timeout_seconds` | no | 30 | the bound on reading one zone's chains in one pass. A host or a zone that is slow holds no other zone back longer; the zone is `unreachable` for that pass |

Zones are by the operator's configuration in this version. The control
proof of spec section 11 (`_bdns.<domain>`) is not looked up. One origin is
one zone here: naming an origin twice is refused. A change of the file
takes a restart.

`bdns create` and `bdns origin add` print the zone entry ready to paste,
on the `renderer` line: the domain, the origin's identifier, its genesis
key and its record set. A publisher hands that line to each operator.

## 2. What is rendered

Every pass, for each zone, the renderer:

1. reads the origin's chain from the lookup service and verifies it from
   `seq` 0, exactly as `bdns show` does: each token's identifier, its place,
   continuity, the outpoint it spends, the lock, the signature, and its
   proof against the header source when it has one. The first token's
   anchor is read from the transaction that holds it, from the host's
   BEEF or, when the host keeps the first token mined and alone, from the
   `chain` view;
2. requires the origin's genesis key to be the pinned `key`;
3. reads and verifies the same way the record set chain the origin's state
   names (`base`);
4. reads the leaves object of each state it renders from and holds it to
   the state (checks C1 to C6). A state that fails C1 does not verify. One
   that fails one of C2 to C6 is in the chain, as a host keeps it (spec
   section 12.2): the zone stays as last rendered (`check`), and the next
   state that passes is rendered;
5. requires the record set's latest state to list the origin's commitment;
6. computes what the origin answers (spec section 6) and applies checks C3
   to C6 to it as one zone;
7. computes the serial: the origin state's `serial` plus the record set
   state's `seq`;
8. leaves out, and reports, each record set whose name, or a name in its
   data, would pass 255 bytes under the domain, and each record set with
   a record that is not data of its type (section 4);
9. hands the zone to every back end.

A chain is verified from `seq` 0 when the renderer first reads it, and
from its first state not known mined after that. Nothing a host says is
taken on its word: the `mined`, `renderable` and `held` members of a lookup
answer are not read.

**The latest state believed.** The state rendered is the latest the
renderer believes itself (spec section 12.3): one it knows mined, or an
unmined one while its own clock is at or before the state's `lapse`. An
unmined state past its `lapse` is passed over and the state before it is
rendered, as a host answers it. The SOA serial then goes back to that
state's, until the next state is published.

**Mined.** The renderer knows a state mined when the BEEF a host answers
it with carries a proof the headers hold, when the state after it carries
its proof, or when the `chain` view gives one. A host may hold a mined
token in the unmined form it first took, and the next state mined and
alone, which proves nothing of it: so the `chain` view is asked about
each state not known mined, the latest and any before it, about one token
at most every 30 seconds. Without `chain`, such a state is
passed over once its `lapse` is gone, until its successor arrives. Name a
`chain` where that matters.

**A zone that is not rendered stays as it was last rendered.** Its files
are not touched, whatever the reason but a refusal, and the reason is
reported: one log line when the reason changes, not one a pass, and the
`bdns_render_zone_not_rendered` metric. A renderer that never rendered the
zone writes nothing for it.

| Reason | When |
| --- | --- |
| `refused` | the refusal list names the zone. Its files are withdrawn (section 6) |
| `unreachable` | no overlay host answered |
| `no-chain` | no host holds a state it believes of the origin (does it carry the topic?) |
| `verify` | what a host answered does not verify from `seq` 0, or a leaves object is not its state's (check C1) |
| `not-origin` | the identifier is a record set's |
| `key` | the origin's genesis key is not the pinned one |
| `no-record-set` | no host holds a state it believes of the origin's record set, `base` names an origin, or `base` is not the zone entry's `record_set` |
| `not-accepted` | the record set's latest state does not list the origin's commitment |
| `critical` | a state of the origin or of the record set has a critical extension of a kind this version does not know |
| `lapsed` | every state read is unmined and past its `lapse` |
| `check` | the latest state of the origin or of the record set fails one of checks C2 to C6, or what the origin answers breaks one of C3 to C6; the line names it, as `check C4 (cname)`. The renderer decides this from the leaves itself, not from a host's `renderable` or `check` |
| `serial` | the origin's `serial` plus the record set's `seq` passes 4,294,967,295 |
| `backend` | a back end could not write the zone. One cause is a file at the zone's path that the renderer did not write (section 4): the line names the file |

A host that answers what does not verify ends the read of that chain: the
next host is not asked in its place. A host that does not answer, or that
holds nothing of the chain, is passed and the next is asked.

**An unknown critical extension stops the zone, not the state.** Version 1
defines no extension kind. A chain with a state that carries a critical
extension stays stopped while that state is in it, also when a later state
carries none, until a version that knows the kind is run. A host says the
same in its lookup answers (spec section 12.4).

## 3. Asking the engine for topics

An engine carries only the topics it is told to. With `engine.url` the
renderer tells it: one ask an origin, named `bdns-<origin identifier>`,
kept alive at half its lifetime.

| When | The ask carries |
| --- | --- |
| At start | `OVERLAY_TOPICS`: the origin's topic, `tm_bdns_<z>`; `BDNS_ZONES`: the origin's identifier. So the origin's states can arrive. With `record_set` in the zone entry, also the record set's topic and identifier |
| Once an origin state names its record set | also the record set's topic and identifier. When `record_set` named another, the ask is corrected to the origin's `base` |
| The ask changes | the new one replaces the old under the same name, and is sent once more 12 s later, so a late copy of the old one cannot stand |
| The zone is not rendered, or is refused | unchanged |
| The renderer stops | nothing is withdrawn: a restart asks again within the lifetime, and a zone taken out of the file lapses after it |

What it needs:

- The engine on the same host: an engine takes asks from loopback only.
- An engine with topics on demand and bdns's module mounted, whose
  `OVERLAY_TOPICS_DYNAMIC_KEYS` lists `OVERLAY_TOPICS` and `BDNS_ZONES`,
  with room for one ask a zone and a lifetime bound at or above
  `ask_ttl_seconds`.

An engine that refuses an ask (400, 403, 404, 405, 413) is logged at every
try (`ENGINE REFUSED`) and asked again at the refresh interval; nothing it
asked for is carried until the engine's settings allow it. An engine that
does not answer, or answers 5xx, is asked again from 1 s, doubling to half
the lifetime. Without `engine.url`, name every origin and record set in the
engine's own `BDNS_ZONES` and their topics in `OVERLAY_TOPICS`.

Two origins over one record set each ask for the record set's topic. With
`-once` each ask is sent once, in the pass; an ask that outlives the time
between runs keeps the topics carried.

## 4. The knot back end

```json
{"kind": "knot", "dir": "/var/lib/bdns/knot", "catalog": true, "reload": ["knotc", "zone-reload"]}
```

| Key | Default | Meaning |
| --- | --- | --- |
| `dir` | | where the files are written, an absolute path. The renderer creates it |
| `catalog` | false | keep a catalog zone of the zones written |
| `catalog_zone` | `bdns.catalog.invalid` | the catalog zone's name |
| `reload` | `["knotc", "zone-reload"]` | the command run after a file changed; `[]` runs nothing |
| `reload_timeout_seconds` | 60 | the bound on one run of the reload command |

**The zone file** is `<dir>/<domain>.zone`, an RFC 1035 master file:

```text
; bdns-render 1 example.com 5d1c7f0a9b3e4c62a8d0f1e2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6
; Written by bdns render from the zone's chains. Edits are overwritten.
$ORIGIN example.com.
@ 3600 IN SOA ns1.example.com. hostmaster.example.com. 7 3600 600 604800 300
@ 3600 IN NS ns1
@ 3600 IN NS ns2.example.net.
@ 3600 IN MX 10 mail
www 300 IN A 192.0.2.1
```

- The first line is the renderer's marker, with the domain and the origin.
- Each record is on one line with its TTL, in the order of the leaves' keys
  (RFC 4034 canonical name order, then type), a leaf's records in the
  leaf's order. A name relative to the origin is written relative; an
  absolute name ends in a dot.
- **Nothing a leaf holds reaches the file as text unless it reads back as
  the same bytes.** Each record is printed, the printed line is parsed
  again as a line of a master file under the zone's origin, and the result
  is compared with the record's bytes on the wire. A record that passes is
  written in its type's presentation form. Any other is written in RFC
  3597 form, `TYPE<n> \# <length> <hex>`, from the wire bytes, with each
  name in full: a type with no layout here, and data whose text has a line
  break or does not read back (a NULL record, say). Hexadecimal digits
  cannot start a line, a directive or a record of their own.
- **Data that is not data of its type is left out.** A record of a type
  the DNS library knows whose bytes do not read as that type and write
  back the same (an A record of three bytes, a DS cut short) is refused by
  a DNS server in any form, and the whole zone file with it. The record
  set that holds it is left out of the zone and reported, as one whose
  name is too long is. `bdns` never writes such data; another tool can.
- The same states give the same bytes on every renderer. A pass that
  changes nothing writes nothing.
- A file is written whole: a temporary file in the same directory, synced,
  renamed over the old one, and the directory synced. Its mode is 0644.
- **A file the renderer did not write is never replaced.** When
  `<domain>.zone` is there without the renderer's marker for that domain,
  the zone is not rendered (reason `backend`) and the log names the file.
  The same holds for the catalog file, whose refusal is a flush error, and
  for a hosts file. Move the file away or name another directory.

**The SOA record** is the renderer's; a state holds none (check C3).

| Field | Value | `soa` key |
| --- | --- | --- |
| serial | the origin state's `serial` plus the record set state's `seq` | none |
| MNAME | the first NS record at the apex, or `ns.<domain>` when the zone has none | `mname` |
| RNAME | `hostmaster.<domain>` | `rname` |
| the record's TTL | 3600 | `ttl` |
| refresh, retry, expire, minimum | 3600, 600, 604800, 300 | `refresh`, `retry`, `expire`, `minimum` |

A zero or absent `soa` key takes the default. A zone with no NS record at
its apex is written all the same, with one logged warning; Knot DNS loads
it with a warning of its own.

The serial rises with either chain: a new origin state raises `serial`, a
new record set state raises `seq` (spec section 6). Every renderer
computes the same serial for the same two states. A state passed over at
its `lapse` takes the serial back to the earlier state's; a server that
loads the whole file takes that, and a secondary or a cache that compares
serials keeps what it has until the serial passes it again (section 9).

**The catalog zone** (RFC 9432, version 2) is `<dir>/<catalog_zone>.zone`.
It lists the zones that have a file, so Knot DNS adds and drops zones with
no edit of its configuration:

```text
; bdns-render 1 catalog bdns.catalog.invalid
; Written by bdns render: the zones it wrote. Edits are overwritten.
$ORIGIN bdns.catalog.invalid.
@ 0 IN SOA invalid. invalid. 4 3600 600 2147483646 0
@ 0 IN NS invalid.
version 0 IN TXT "2"
adrvccseqvzvdawbkxvtwssfqfwr.zones 0 IN PTR example.com.
```

A member's label is the 28 letters of its origin's topic, so a domain
configured under another origin is a new member. The catalog's serial is
one more at each change of its members.

**The reload command** runs once after a pass in which a file changed, and
not otherwise. `knotc zone-reload` reloads every zone; with many zones,
measure it.

- One run is bounded by `reload_timeout_seconds`, and ends when the
  renderer is stopped. A process the command leaves behind that holds its
  output open does not extend the bound: its output is given up 2 s after
  the command ended or was killed. At most 64 KiB of output is kept.
- A run that fails is logged and counted (`bdns_render_reloads_total`) and
  run again after 1 s, then 2 s, doubling to a minute, not at every pass.
  One that works ends the wait.
- The file of a withdrawn zone is deleted once the catalog no longer lists
  it: after the reload, so the server is not sent looking for a file that
  is gone, and all the same when the reload fails or is waiting.

### Knot DNS configuration

```yaml
server:
    listen: 192.0.2.53@53

template:
  - id: bdns
    storage: /var/lib/bdns/knot
    file: "%s.zone"
    zonefile-load: whole
    zonefile-sync: -1
    journal-content: none

zone:
  - domain: bdns.catalog.invalid
    template: bdns
    catalog-role: interpret
    catalog-template: bdns
```

- `zonefile-load: whole` with `journal-content: none`: the file is the
  zone. Knot DNS then takes a file whose serial went back.
- `zonefile-sync: -1`: Knot DNS never writes the files.
- Knot DNS reads the directory and never writes it. The renderer writes
  it, and runs the reload command: its user needs the right to use Knot's
  control socket.
- Without `catalog`, name each zone in Knot's own `zone` section with the
  template.

The integration test (section 10) runs this configuration against Knot DNS
3.6.2: a zone taken from an empty directory through the catalog, a change
with a greater serial and with a lower one, a second
zone joining, a zone withdrawn and brought back.

Any server that loads RFC 1035 master files can read the zone files (NSD,
BIND 9). Only Knot DNS is tested.

## 5. The dnsmasq back end

```json
{"kind": "dnsmasq", "hostsdir": "/var/lib/bdns/hosts"}
```

One hosts file a zone, `<hostsdir>/<domain>.hosts`, with the zone's A and
AAAA records, each name in full:

```text
# bdns-render 1 example.com 5d1c7f0a9b3e4c62a8d0f1e2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6
# Written by bdns render from the zone's chains. Edits are overwritten.
192.0.2.10 example.com
192.0.2.1 www.example.com
2001:db8::1 www.example.com
```

Every other type, and a wildcard name, cannot be held by a hosts file.
They are left out and counted (`bdns_render_dnsmasq_not_representable`),
not an error. A hosts file carries no TTL: dnsmasq answers with the one
its `--local-ttl` sets.

**dnsmasq answers reverse lookups from hosts files.** Every address in a
hosts file is also answered as a PTR record, with the first name the files
give that address. So on a resolver node, the owner of a zone rendered
here can make that resolver answer the reverse lookup of any address the
zone lists, its own or anyone's, with a name of the zone. Seen with
dnsmasq 2.92: after `192.0.2.1 www.example.com` and
`2001:db8::1 www.example.com`, a PTR query for either address is answered
`www.example.com.`, and one for an address no file lists is not. This back
end is for zones the resolver's operator chose to trust with that; the
renderer does not filter addresses.

Run dnsmasq with the directory:

```sh
dnsmasq --hostsdir=/var/lib/bdns/hosts
```

On Linux dnsmasq watches the directory and reads a file when it is written
or renamed into place, so the renderer signals nothing. With dnsmasq 2.92
an address that left a file, and a file that was removed, stop being
answered at once; check this on an older dnsmasq before relying on it. The
integration test runs it as
`dnsmasq --no-daemon --no-resolv --no-hosts --port=<high port> --listen-address=127.0.0.1 --bind-interfaces --hostsdir=<dir>`.

## 6. The refusal list

The node's operator decides what it renders. `refuse_file` names a list,
one entry a line, `kind:value`; blank lines and lines starting with `#`
are skipped, and so is what follows ` #` on a line.

```text
# refused on this node
origin:5d1c7f0a9b3e4c62a8d0f1e2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6
domain:example.org # asked for on the first of the month
key:02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5
```

| Entry | Refuses |
| --- | --- |
| `origin:<identifier>` | the zone of that origin |
| `domain:<name>` | that domain, and every configured domain under it |
| `key:<hex>` | a zone whose pinned key, origin owner, or record set genesis key or owner is that key |

The file is read again when its time or size changes, with no restart.

**A line that is not an entry is said, not dropped.** An entry is one of
the three kinds with a well-formed value: 64 hexadecimal digits, a domain
name, a compressed public key in 66. Any other line, and a line of more
than 1,024 bytes, refuses nothing: it is logged once for each load with
its line number (`REFUSAL LIST`), counted in
`bdns_render_refusal_list_problems`, and makes `bdns render -once` exit 1.
Every other line of the list applies. A list that cannot be read leaves
the last one in force, and is reported the same way.

A refused zone is withdrawn from every back end at the next pass:

- **knot, with a catalog**: the catalog stops listing the zone, the reload
  command runs, and the zone file is removed. Knot DNS drops the zone and
  answers `REFUSED` for it, as for any zone it does not serve.
- **knot, without a catalog**: the zone file is removed. A server that has
  the zone loaded answers it until the zone is taken out of the server's
  configuration; the renderer says so in its log. Use the catalog.
- **dnsmasq**: the hosts file is removed.

An answer that says the name is refused (an Extended DNS Error, RFC 8914)
is not written in this version: the zone is not served, and the answer
does not say why.

A zone taken off the list is rendered again at the next pass. A refused
zone's topics are still asked for: a key entry is judged from the chain.

## 7. Restarts

Nothing is kept but the files. At start each back end reconciles its
directory with the configured zones:

- a file with the renderer's marker for a domain no longer configured, or
  configured under another origin, is withdrawn as a running renderer
  withdraws a zone: at the first pass the catalog stops listing it, the
  reload command runs, and then the file is deleted. Nothing is deleted
  at start while the catalog on disk still lists it;
- a configured zone's file stays, and the catalog lists it: a zone stays
  on the state it was last rendered at until a pass renders it again;
- a temporary file a stopped renderer left is removed;
- nothing else in the directory is touched, and neither is any file
  without the marker, at start or at a withdrawal.

Each chain is then read and verified from `seq` 0 again.

## 8. Metrics, health, logs

`listen` serves `GET /health` (`200 ok`: the renderer runs; it does not
say a zone is rendered) and `GET /metrics` in Prometheus form, with the Go
runtime's and the process's own.

| Metric | Labels | Meaning |
| --- | --- | --- |
| `bdns_render_build_info` | `version` | the running build |
| `bdns_render_zone_serial` | `zone` | the SOA serial last rendered since start: the origin state's `serial` plus the record set state's `seq` |
| `bdns_render_zone_origin_seq`, `bdns_render_zone_record_set_seq` | `zone` | the `seq` of the two states last rendered since start |
| `bdns_render_zone_last_render_timestamp_seconds` | `zone` | when the zone was last rendered at a new state; 0 before the first since start |
| `bdns_render_zone_not_rendered` | `zone`, `reason` | 1 for the reason the zone is not rendered now (section 2), else 0 |
| `bdns_render_zone_leaves` | `zone` | record sets written at the state last rendered |
| `bdns_render_zone_leaves_skipped` | `zone` | record sets left out: a name would pass 255 bytes, or the data is not data of its type |
| `bdns_render_zone_unmined` | `zone` | 1 while a state rendered is not known mined |
| `bdns_render_zone_lapsed_passed_over` | `zone` | 1 while a later state is passed over, unmined and past its `lapse` |
| `bdns_render_polls_total` | `zone`, `result` | reads of a zone's chains: `ok`, `error` (no host answered) |
| `bdns_render_asks_total` | `zone`, `result` | asks sent to the engine: `ok`, `failed` |
| `bdns_render_ask_ok` | `zone` | 1 when the engine took the zone's last ask |
| `bdns_render_backend_errors_total` | `backend` | writes, removals and reloads a back end failed |
| `bdns_render_reloads_total` | `backend`, `result` | runs of the reload command: `ok`, `failed` |
| `bdns_render_refusal_list_problems` | | lines of the refusal list in force that are not entries; 1 when the list cannot be read |
| `bdns_render_dnsmasq_not_representable` | `zone` | record sets a hosts file cannot hold |
| `bdns_render_pass_seconds` | | one pass over every zone |

Alert on `bdns_render_zone_not_rendered == 1` for any reason, on
`bdns_render_ask_ok == 0`, on `bdns_render_refusal_list_problems > 0`, on
failed reloads, and on a
`bdns_render_zone_last_render_timestamp_seconds` that falls behind a zone
known to change.

The log is on standard error: a line for each new state rendered, for each
change of a zone's reason, for each record set left out, for each ask's
change of outcome, and for each back end error.

## 9. What is not done in this version

- **No control proof.** Zones come from the configuration alone.
- **No Extended DNS Error** for a refused zone (section 6).
- **No DNSSEC.** The zone is not signed, and `signing` is not read.
- **No members, host records or attached records**: version 1 admits none.
- **The serial can go back.** When an unmined state is passed over at
  its `lapse`, the zone and its serial are the earlier state's. Knot DNS
  as configured above answers the earlier records at once; a secondary by
  zone transfer, or anything else that compares serials, keeps the later
  ones until a new state raises the serial past them.
- **A renderer that starts while the latest state fails a check renders
  nothing**, where a renderer that was running stays on the state before
  it: which pairs of origin and record set states stood together is not
  in the chains.
- **Withdrawal without a catalog** leaves a loaded zone answering
  (section 6).
- **The dnsmasq back end answers reverse lookups** for every address a
  rendered zone lists (section 5).
- **A file removed by hand comes back at the zone's next state or at a
  restart**, not at the next pass: a pass writes a zone only when its
  states changed.
- **One host is read at a time.** A second host is asked only when the
  first does not answer or holds nothing; hosts are not compared.
- **A chain is kept in memory whole** and verified from `seq` 0 at every
  start.
- **Reload is `knotc zone-reload` for every zone**, and its cost with many
  zones is not measured here.
- **A change of the configuration takes a restart.**

## 10. Tests

`go test ./...` covers the master file writer with golden files (each
parsed back and held to the zone on the wire), data that reads as lines of
a master file, a fuzz target over any type and bytes
(`go test -fuzz FuzzMasterFile ./internal/render`), the
catalog, the hosts file, reconciling a directory at start, the refusal
list, and the renderer end to end against bdns's module: two renderers
that write the same files, a change rendered before its block, a state
that fails a check, two origins over one record set, a refused zone, and a
record set that drops an origin's commitment.

The back ends against real servers, when Docker and `dnsmasq` are there:

```sh
BDNS_TEST_KNOT=1 go test -run Integration ./internal/render
```

It starts the Knot DNS image, pinned by digest, on a high loopback port,
and `dnsmasq` unprivileged on another, and removes both when it ends.
