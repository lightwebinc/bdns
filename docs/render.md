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
| `headers` | yes | | the header source every proof is checked against: `woc:main`, `woc:test`, `chaintracks:URL`, `bhs:URL`, `arcade:URL`, `wallet:URL`, or the URL of an overlay bridge. Use the source the host's own module checks against (`BDNS_HEADERS_URL`). With `members.org`, one that serves header fields: not an overlay bridge's URL (section 5.6) |
| `network` | no | what the source implies | `main`, `test` or `regtest`: the proof-of-work floor of a source that serves header fields |
| `chain` | no | none | a chain view (`woc:main`, `woc:test`, `asset:URL`) asked for the proof of a state the host answers without one, and for the transaction of a chain's anchor when a host keeps the first token mined and alone; each proof is checked against `headers`, each transaction against its txid. See section 2. Name it: without it, a chain whose first token a host took mined is not rendered (`verify`). With `members.org`, its spends must come from a node: `asset:URL`, or `spend=asset:URL` in a list (section 5.6) |
| `engine.url` | no | none | the overlay engine on the same host. Set, the renderer asks it to carry each zone's topics (section 3) |
| `engine.ask_ttl_seconds` | no | 600 | an ask's lifetime, 10 to 604800; it is sent again at half of it |
| `zones[].domain` | yes | | the zone's name. An origin does not carry its domain: the operator says it here |
| `zones[].origin` | yes | | the origin's identifier, 64 lower-case hexadecimal digits |
| `zones[].key` | yes | | the origin's genesis key, 66 hexadecimal digits. It is pinned: an origin chain of another genesis key is never rendered |
| `zones[].record_set` | no | none | the origin's record set, 64 lower-case hexadecimal digits. Given, the first ask carries its topic too (section 3), so a new zone renders in one pass. It must be the origin's `base` when read: if not, the zone is not rendered (`no-record-set`) and the ask follows the `base` |
| `zones[].soa` | no | below | the SOA record's fields other than the serial (section 4) |
| `backends[]` | yes | | one or more back ends; every zone is written to each |
| `refuse_file` | no | none | the refusal list (section 7) |
| `listen` | no | none | an address for `/metrics` and `/health` (section 9). Loopback or a private address |
| `members` | no | none | how names with a member rule are answered (section 5) |
| `watch` | no | none | the certificate watcher (section 5.7) |
| `poll_ms` | no | 2000 | how often each zone's chains are read again, at least 100 |
| `workers` | no | 8 | how many zones are read and judged at once, 1 to 256 |
| `zone_timeout_seconds` | no | 30 | the bound on reading one zone's chains in one pass. A host or a zone that is slow holds no other zone back longer; the zone is `unreachable` for that pass |

Zones are by the operator's configuration in this version. The control
proof of spec section 11 (`_bdns.<domain>`) is not looked up. One origin is
one zone here: naming an origin twice is refused, and one file names at
most 2,048 zones. A change of the file takes a restart.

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
   the state (checks C1 to C7). A state that fails C1 does not verify. One
   that fails one of C2 to C7 is in the chain, as a host keeps it (spec
   section 12.2): the zone stays as last rendered (`check`), and the next
   state that passes is rendered;
5. requires the record set's latest state to list the origin's commitment;
6. computes what the origin answers (spec section 6) and applies checks C3
   to C7 to it as one zone;
7. computes the serial: the origin state's `serial` plus the record set
   state's `seq`. A signed origin state renders the record set state it
   covers, not the latest, and its signatures are verified (section 10);
8. leaves out, and reports, each record set whose name, or a name in its
   data, would pass 255 bytes under the domain, and each record set with
   a record that is not data of its type (section 4);
9. answers each name with a member rule from its members (section 5),
   and leaves the member rule leaves themselves out: they are not DNS
   records;
10. hands the zone to every back end.

A chain is verified from `seq` 0 when the renderer first reads it. After
that each pass reads what follows the states it holds, and its latest
state again while that one is not known mined. Nothing a host says is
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
| `refused` | the refusal list names the zone. Its files are withdrawn (section 7) |
| `unreachable` | no overlay host answered, for the chains or for the zone's member records |
| `no-chain` | no host holds a state it believes of the origin (does it carry the topic?) |
| `verify` | what a host answered does not verify from `seq` 0, or a leaves object is not its state's (check C1) |
| `not-origin` | the identifier is a record set's |
| `key` | the origin's genesis key is not the pinned one |
| `no-record-set` | no host holds a state it believes of the origin's record set, `base` names an origin, or `base` is not the zone entry's `record_set` |
| `not-accepted` | the record set's latest state does not list the origin's commitment |
| `critical` | a state of the origin or of the record set has a critical extension of a kind this version does not know |
| `lapsed` | every state read is unmined and past its `lapse` |
| `check` | the latest state of the origin or of the record set fails one of checks C2 to C7, or what the origin answers breaks one of C3 to C7; the line names it, as `check C4 (cname)`. Or the state fails the guard check (spec section 5.1): it changes a protected name without the guard's signature; the line says `fails the guard check`. The renderer decides both from the leaves itself, not from a host's `renderable` or `check` |
| `serial` | the origin's `serial` plus the record set's `seq` passes 4,294,967,295 |
| `backend` | a back end could not write the zone. One cause is a file at the zone's path that the renderer did not write (section 4): the line names the file. Another is a signed zone, or a child zone, given to a dnsmasq back end (section 10) |
| `dnssec` | a signed origin state's signatures do not sign what the renderer writes for the record set state it covers, or it covers a state that is not in the record set's chain or not believed (section 10) |
| `no-sigs` | no host answers a signed origin state's signatures object whole (spec section 13, `sigs`) |

A host that answers what does not verify ends the read of that chain: the
next host is not asked in its place. A host that does not answer, or that
holds nothing of the chain, is passed and the next is asked.

**An unknown critical extension stops the zone, not the state.** This
version knows one kind, 1 (`signed`), in an origin state (section 10). A
chain with a state that carries a critical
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
- An engine with topics on demand and bdns's module mounted
  ([overlay-engine](https://github.com/lightwebinc/overlay-engine), its
  `docs/configuration.md`, "Topics on demand"): `OVERLAY_TOPICS_DYNAMIC_FILE`
  set, and `OVERLAY_TOPICS_DYNAMIC_KEYS` listing `OVERLAY_TOPICS` and
  `BDNS_ZONES`, with room for one ask a zone and a lifetime bound at or
  above `ask_ttl_seconds`.

An engine that refuses an ask (400, 403, 404, 405, 413) is logged at every
try (`ENGINE REFUSED`) and asked again at the refresh interval; nothing it
asked for is carried until the engine's settings allow it. An engine that
does not answer, or answers 5xx, is asked again from 1 s, doubling to half
the lifetime. Without `engine.url`, name every origin and record set in the
engine's own `BDNS_ZONES` and their topics in `OVERLAY_TOPICS`.

The site's and its bucket's topics are the local checker's to
ask for, not the renderer's (section 5.4): the checker reads the site and
its advertisements.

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
| `catalog_groups` | false | name each signed zone's catalog group, `bdns-presigned`, and each child zone's, `bdns-child`, or `bdns-multi` for one whose cut carries keys (RFC 9432 section 4.4.2), so Knot DNS takes that template for it (section 10). Needs `catalog`. Set it once the server's configuration has the templates below |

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

**The SOA record** is the renderer's; a state holds none (check C3). A
signed zone's SOA is its signatures object's, and the `soa` setting is
ignored for it (section 10).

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
serials keeps what it has until the serial passes it again (section 11).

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
aucssaatonmgqtmtmshmcqrisgla.zones 0 IN PTR example.com.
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
- For signed zones, add the `bdns-presigned` template of section 10 to
  `template` and to `catalog-template`, and set `catalog_groups`.

The integration test (section 12) runs this configuration against Knot DNS
3.6.2: a zone taken from an empty directory through the catalog, a change
with a greater serial and with a lower one, a second
zone joining, a zone withdrawn and brought back.

Any server that loads RFC 1035 master files can read the zone files (NSD,
BIND 9). Only Knot DNS is tested.

## 5. Names with a member rule

A name with a member rule (spec section 4.1) has no addresses of its own:
its addresses are its members'. The renderer decides them at every pass,
and writes them with the records that follow them. The member rule leaf
itself (type 65534) is never written: not to a zone file, not to a hosts
file. In a signed zone such a name is a cut, and what this section writes
goes into its child zone (section 10.1), not the signed zone.

```json
{
  "members": {
    "ttl_seconds": 60,
    "fresh_recheck": true,
    "last_good_seconds": 600,
    "allow_ranges": [],
    "challenge_port": 80,
    "checker": "http://127.0.0.1:9180",
    "checker_token_file": "/etc/bdns/checker.token",
    "checker_timeout_seconds": 30
  }
}
```

| Key | Default | Meaning |
| --- | --- | --- |
| `ttl_seconds` | 60 | the lifetime of a member address set and of the records below, 1 to 60. A server is challenged again once a lifetime, or half of one with `fresh_recheck` |
| `fresh_recheck` | true | a grant name's server whose last verdict is half a lifetime old is asked about again with `fresh=1`, so the checker's cache adds nothing to how long a removed server is answered (section 5.2). False asks once a lifetime and takes the verdict the checker holds |
| `last_good_seconds` | 600 | how long a name answers its last good set when every admitted server fails, 0 to 86400; 0 answers nothing then |
| `allow_ranges` | none | address ranges (CIDR, either family) a member may name although the public-address rule refuses them |
| `challenge_port` | 80 | the port a grant member's address is challenged on, over plain HTTP |
| `checker` | none | the local checker's base URL, a loopback address and port (section 5.4), with no userinfo, query or fragment. Without it, a member name answers no member (`no-checker`) |
| `checker_token_file` | none | a file holding a bearer token the checker is asked with. A file readable by group or others is refused: make it `0600` |
| `checker_timeout_seconds` | 30 | the bound on one request to the checker, 1 to 600 |

### 5.1 Every pass, for each name with a member rule

1. **The records.** The renderer asks the lookup service for the live
   members, host records, findings and challenges of the origin's chain
   and of its record set's (spec section 13), and holds each to its
   writer itself: the carrier output is the canonical PushDrop of the
   record under the writer's `attach` or `host` key, its field signature
   verifies, an attached record is of the chain asked about, and it is
   live by the renderer's clock. One that does not hold is left out and
   counted (`bdns_render_records_bad`). The carrier's funding is the
   host's to check: a record's signature binds only its signer. The
   `hosts` question without a `name` can answer a host record whose member
   has expired; the renderer counts a host record only while a live
   member on its own chain names its host. A host that does not answer
   leaves the zone as it was last rendered (`unreachable`), for at most
   `last_good_seconds` since the records were last read (or since start);
   past that, the zone is rendered with its member names answering no
   member, and a `grant` name carries `CAA 0 issue ";"`. **The record host
   is trusted for removal, not for admission.** Each record's signature
   and expiry are checked here and the rule is read from the state, so a
   host cannot add an address the records do not admit; it can withhold a
   record, and the member it carries is then not answered by this node.
2. **The binding.** `_bweb.<name> TXT "v=bweb1 site=<id>"` names the site
   (spec section 11). A name with no binding, or one whose texts name two
   sites, answers no member (`no-binding`): there is nothing to challenge
   against. The binding is the owner's leaf and is written as it stands. A name
   whose bound site, or the name itself, the refusal list names (`site:`,
   `host:`, section 7) answers no member (`denied`) and is not challenged.
3. **The rule.** For `grant`, a member counts when its writer is one of
   the rule's keys or, for a grant naming a borg organization, holds the
   name's permission in it (section 5.6; else `not-granted`, or
   `org-unread` when the organization could not be read), and a live host record of its
   host is there (else `no-host`); its servers are the host record's
   addresses, each challenged at `http://<address>:<challenge_port>`. For
   `advert`, the members are the site's live serving advertisements, as
   the checker reads and verifies them; each address an advertisement's
   host name resolves to is a server of its own, with a verdict of its
   own. Member records at an `advert` name are not read. At a cut of a
   signed origin (section 10), a member whose host record lists no TLS
   key (spec section 10, key 10) is not answered (`no-tls-key`), and
   each server is asked with its host's pins (section 5.4).
4. **The site** is the checker's: its record, its bucket, its host name
   and its documents (section 5.4). A site the checker does not know
   gives no verdict (`no-site`): a name not answered before answers no
   member (the 404 row of section 5.4).
5. **The public-address rule.** An address that is loopback,
   private, link-local, multicast, documentation or unspecified, in
   either family; in IPv4, "this network" (0.0.0.0/8), shared
   (RFC 6598), an IETF protocol assignment (192.0.0.0/24), the 6to4
   relay, benchmarking (198.18.0.0/15) or reserved (240.0.0.0/4); or in
   IPv6, IPv4-compatible, in a NAT64 prefix, the discard prefix, Teredo
   or 6to4, is not answered and not
   asked about (`address`), unless `allow_ranges` holds it. An advert
   address the checker answers is held to the same rule here. The spec has
   no field for allowed ranges in a zone's records in this version, so
   the list is the operator's. A host name is resolved by the checker
   and written as addresses, never as a CNAME.
6. **The challenge.** Every node runs its own, through the
   local checker beside it, never another node's word: a server is asked
   about before its address is first answered, again once its verdict is
   half a lifetime old with `fresh=1` (`fresh_recheck`; once a lifetime,
   taking the checker's cached verdict, without it), and
   with `fresh=1` at once when a new finding names its host. A
   finding removes nothing by itself, and one whose fresh challenge could
   not be judged is acted on again at the next pass. A server that fails
   is not answered from that pass (`challenge`). When the checker cannot
   judge (503, or no answer), each server keeps its last verdict, which
   counts for three lifetimes at most from when the renderer received it
   (`unjudged`). Health only removes: a server is answered only when
   the records admit it and its own challenge passed.
7. **The answer.** The addresses of the servers that passed. When every
   admitted server fails, the name answers its **last good set**: the
   servers it answered last, as far as the rule still admits them and the
   public-address rule still lets them through, for at most
   `last_good_seconds` after they last passed; then nothing. Never an
   address outside the rule.

### 5.2 What is written

| Record | From | At |
| --- | --- | --- |
| `<name> A`, `AAAA` | the answered servers' addresses, TTL `ttl_seconds` | every member name |
| `<name> CAA 0 issue "<ca>; accounturi=<account>; validationmethods=<methods>"` | each answered member's host record with a `ca`, deduplicated; `accounturi` and `validationmethods` left out when empty. With none: `<name> CAA 0 issue ";"`, which forbids issuance | `grant` names |
| `<name> HTTPS 1 . alpn=<protocols> port=<port> ipv4hint=... ipv6hint=...` | one record for each port and protocols of the answered members' host records, with those servers' addresses as hints; `port` left out at 443, `alpn` when there are no protocols | `grant` names |
| `_acme-challenge.<name> TXT` | each text of each live challenge whose writer is an answered member at the name | `grant` names |
| `_<port>._tcp.<name> TLSA 3 1 1 <hash>` | each distinct TLS key hash (host record key 10) of the answered members, at their host record's port | `grant` names at a cut of a signed origin, in the child zone |
| `_bweb.<name> TXT` | the owner's binding leaf, as it stands | every bound name |

At a `grant` name the renderer's CAA, HTTPS and `_acme-challenge` TXT
replace any leaf of the owner's of the same name and type: they follow
admission. At an `advert` name only the addresses are the renderer's: an
advertisement carries no authority, account or protocols, so the
renderer writes no CAA (absence allows any authority, as for any name
without CAA), and the owner's own CAA leaf there, if any, is written as
it stands. This is the unprotected mode.

The dnsmasq back end takes the A and AAAA records alone: a hosts file
holds nothing else (section 6). CAA, HTTPS and `_acme-challenge` reach
Knot DNS only.

A change of the answered set rewrites the zone file with the same SOA
serial: the serial is the chains' (spec section 6), and the members are
not on them. Knot DNS as configured in section 4 (`zonefile-load: whole`,
`journal-content: none`) loads a changed file at the same serial (seen
with 3.6.2 and 3.4.6). A secondary by zone transfer does not see it until the
serial rises.

**How long a removed server is answered.** Two caches stand
between a server that stops passing and the resolvers: the checker keeps
each verdict up to 60 s (section 5.4), and a resolver keeps the address
for its TTL, `ttl_seconds`.

| | In the zone file | At a resolver, end to end |
| --- | --- | --- |
| `fresh_recheck` true (the default) | until the verdict is half a lifetime old, then the next pass (`poll_ms`) and the fresh challenge: about 30 s at 60 s | about 1.5 lifetimes: about 90 s at 60 s |
| `fresh_recheck` false | up to about two lifetimes: the renderer asks once a lifetime, and the checker may answer a verdict it took up to 60 s before (59 s was measured at 60 s, against one lifetime meant) | about three lifetimes |

With `fresh_recheck` each address of a grant name is challenged about
twice a lifetime instead of once, by every renderer. Freshness is each
address's own: in one pass the stale addresses are asked in a request
with `fresh=1` and the others in one without, each at most 16 addresses.
An address is asked fresh for staleness at most once a half lifetime,
so one the checker keeps leaving unjudged (its verdict stays old) costs
one fresh challenge a half lifetime, not one a pass. The first question
about an address is not asked fresh: the checker's cached verdict, if any,
stands for half a lifetime. An `advert` name's servers are asked for
(`/v1/advertised`) once a lifetime and not fresh: an advertisement's own
changes reach the checker through `ls_bweb`, and its servers' verdicts
keep the checker's 60 s, so the row with `fresh_recheck` false is theirs.

### 5.3 Two renderers

Admission is a function of the records, which every renderer reads
alike. Health is each renderer's own: two renderers whose challenges of
one server disagree answer different sets for a while, and each answers
only servers the records admit. The last good set is each
renderer's own, from its own passes.

### 5.4 The local checker

The serving challenge is bweb's, and bdns does not carry bweb's code: a
**local checker** on the same host runs it and answers verdicts. bdns owns
the contract below; [bweb](https://github.com/lightwebinc/bweb) implements
it as `bweb check` (its `docs/check.md`). The checker
reads the site's record and its advertisements, takes their topics and
the bucket's, holds the reference store a challenge compares
with, and challenges each server at its exact address with the site's
host name as `Host`.

**Where.** It listens on loopback only. The renderer names it in
`members.checker` (`http://127.0.0.1:<port>`); with
`members.checker_token_file` every question carries
`Authorization: Bearer <token>`.

**`GET /v1/check?site=<64 hex>&name=<name>&addr=<ip>&addr=<ip>...&port=<n>[&fresh=1]`**,
for a grant name. `name` is the grant name in full, which the checker
sends in `Host` and names in TLS: a site record of bweb's version 2 holds
its names as hashes only. The renderer sends the admitted members' addresses that
passed the public-address rule (section 5.1), and `port` is
`challenge_port`. One request names at most 16
addresses (the checker's `max_addrs`): the renderer asks a longer
question in requests of at most 16 and merges the answers. A request the
checker cannot judge leaves its own addresses unjudged and the others'
verdicts stand. The checker challenges each exact address at
`http://<address>:<port>` and keeps each verdict up to 60 s, per site,
address and port; `fresh=1` asks for a new challenge whatever it holds
(a finding, or a verdict half a lifetime old with `fresh_recheck`).

**The TLS key, at a signed front door.** For a grant name at a cut of a
signed origin the renderer adds `tls_port=<the host
record's port>` and one `pin=<64 hex>` for each hash of the host record's
key 10 (at most 4), and asks one host's pins and port at a time. For each
address the checker then tries a TLS handshake at
`<address>:<tls_port>` with SNI `name`, verifying no chain, and answers
`"tls": "<64 hex>"`, the SHA-256 of the leaf certificate's
SubjectPublicKeyInfo, or `"tls": ""` when no handshake completed. The
renderer fails a passing verdict that has no `tls` member (a checker that
does not know pins) or whose `tls` is not a pin. No handshake is accepted
only for a server not yet answered at the name: a new member holds no
certificate for the name before it is answered (below). A server in the
name's last good set, answered at the signed name or before it was
signed, fails without a completed handshake showing a listed key, so a
member cannot list a key it does not hold and black-hole the name's
`TLSA` clients, and a name moves from unsigned to signed only with
handshakes.

`tls_port` is the member's own port from its host record: the checker
dials a port the member chose, on an address the member chose, limited
only by the public-address rule and `members.allow_ranges`, which lets
more through. Operators keep `allow_ranges` to the ranges they expect
members in.

**`GET /v1/advertised?site=<64 hex>[&fresh=1]`**, for an advert name. One
entry for each live, verified advertisement of the site and each address
its URL's host resolves to, each challenged at its own pinned address.
The checker keeps each verdict up to 60 s, per site, advertised URL,
address and port. The renderer applies the public-address rule to each
address and answers
only those that pass both. One URL listed twice at one address is one
server.

Both answer `200` with:

```json
{
  "site": "<64 hex>",
  "servers": [
    {"address": "192.0.2.10", "port": 80, "url": "http://192.0.2.10:80", "pass": true,
     "checked": "2026-11-27T12:00:00Z", "samples": 3, "passed": 3, "reason": ""}
  ]
}
```

| Member | Meaning |
| --- | --- |
| `site` | the site asked about |
| `address`, `port` | the exact address challenged, and its port |
| `url` | the origin read: `http://<address>:<port>` for a check, the advertisement's URL for an advertised entry |
| `pass` | the verdict: every sample passed |
| `checked` | when the checker made the challenge (RFC 3339) |
| `samples`, `passed` | reads made, reads that held |
| `reason` | why a failed one failed, the first failure; why an unjudged one could not be judged |
| `unjudged` | optional, `true`: the checker cannot judge this address now (with `pass` false and a `reason`). Not a failure |
| `tls` | present when the question named a `pin`: the presented key's SPKI SHA-256 in hex, or `""` when no handshake completed |

| Status | Meaning | The renderer |
| --- | --- | --- |
| 200 | verdicts | takes each, stamped when its answer arrived |
| 200, an entry with `unjudged` | that address cannot be judged now | keeps that address's last verdict, three lifetimes at most, as for a 503; the others are taken |
| 400 | a bad question | logs it; nothing changes |
| 404 | the checker does not know the site, or the site's record holds no proof that verifies | counts `no-site`. An advert name answers no member. A grant name's servers get no verdict, as for a 503: one never judged is not answered, and one that passed keeps its last verdict, three lifetimes at most, then the `last_good_seconds` bound of section 5.1 |
| 503, or no answer | the checker cannot judge now (its store, its headers, a site still arriving) | keeps each last verdict, three lifetimes at most; the `last_good_seconds` bound of section 5.1 applies |

**`GET /v1/observe?site=<64 hex>&name=<name>[&path=<p>]...[&fresh=1]`**,
for the profile ([profile.md](profile.md)), asked by `bdns profile`,
`probe`, `explain` and `plan`, never by the renderer. What a reader should
observe of the site at the name, computed by the checker's own serving
code from the site's record and the store; it never fetches a server. At
most 16 paths, each starting with `/`, with no query or fragment; none
asks for `/` and `/manifest.json`. `200` answers:

```json
{"site": "<64 hex>", "name": "www.example.com", "state": "<txid>.<vout>",
 "urls": [{"path": "/", "status": 200, "etag": "\"<hex>\"",
           "headers": {"cache-control": "no-cache", "content-type": "text/html"}, "location": ""}],
 "manifest": "<base64 of /manifest.json, or empty>"}
```

| Member | Meaning |
| --- | --- |
| `state` | the site token read |
| `status`, `etag` | the path's status and ETag; a missing key is the site's 404 |
| `headers` | exactly the headers the site's record decides (its header rules and `Content-Type`), names in lower case |
| `location` | a redirect rule's target, else empty |
| `manifest` | the bytes of `/manifest.json` when it is answered 200 and asked for |

`404` is a site the checker does not know, `400` a name the site's record
does not answer to, `503` a checker that cannot judge now. The answer is
bounded to 4 MiB as read, and while it is decoded to 16 `urls` of at most
64 `headers` each; an answer past a bound is refused.

**A site still arriving.** The checker asks the engine for a site's topic
at its first question about it, and its record may take a while to
arrive: for its first 30 s, an unknown site answers `503`, then `404`. A
new site's name answers no member in the meantime (nothing was judged),
and none is blamed.

**Addresses are matched parsed.** The checker answers addresses
normalized: an IPv4-mapped address as dotted IPv4, IPv6 in its canonical
form. The renderer matches each entry to what it asked by the parsed,
unmapped address (and, for `/v1/advertised`, the URL), never by the
text. A host record's IPv4-mapped address is its IPv4 address, asked
about and written once. An entry for an address not asked about is
ignored.

**Duplicates.** Two entries for one address asked about (for
`/v1/advertised`, one URL and address) that agree count once. Two that
disagree, in `pass` or in `unjudged`, fail closed: the server fails.

A verdict counts from when the renderer received the answer that carried
it, not from `checked` and not from the start of the pass: the two clocks
need not agree, and a verdict the checker held for up to 60 s adds at
most that to its age. Strings the checker supplies (`reason`, `url`, an
error answer) are quoted in the renderer's log lines.

**The challenge proves the address, not the HTTPS port.** The checker
reads over plain HTTP on `challenge_port`; the host record's port and
protocols are written to the HTTPS record as the host says, unchallenged.
A server that answers the site on port 80 and nothing on its HTTPS port
passes.

**Why plain HTTP for a grant member.** A host record holds addresses, not
a name. A new member holds no certificate for the front-door name before
it is answered: `dns-01` needs the `_acme-challenge` texts the renderer
writes only for answered members, and `http-01` needs the name to resolve
to it. A challenge over TLS for the name would never let a first member
in. The challenge proves the bytes, not the TLS identity, so it reads
over plain HTTP on `challenge_port`. A member's server answers the site
there.

### 5.5 Costs

A front-door name costs this renderer two topics of its own, the origin's
and the record set's (`bdns_render_name_topics`), and one question to the
checker a lifetime (two for a grant name with `fresh_recheck`), more on a
finding. The site's and the bucket's topics
and the challenges themselves are the checker's, and bweb counts them.
Measure both on the node.

### 5.6 Grants through a borg organization

A grant may name a borg organization (spec section 4.1): it then admits,
beside its listed keys, every writer the organization grants
`bdns/write/<domain>/<name>`. The renderer reads that itself, with borg's
own decision procedure (borg `enforce.Decider`, borg docs/packages.md,
one for each hall): the organization's chain from every host of
`members.org.hosts`, each answer checked against `headers`, and each grant
held current by `chain`. A renderer never takes another's word for it.

Two sources must serve what the reader needs, and the configuration is
refused otherwise:

- `headers` serves header fields, so the reader can read a block's hash
  by height: `chaintracks:URL`, `arcade:URL` (bheaderd's chaintracks),
  `bhs:URL` or `woc:<network>`. A bare URL (an overlay bridge's native
  routes) is refused.
- `chain` answers spends from a node (`asset:URL`, or `spend=asset:URL` in
  a list such as `woc:main,spend=asset:URL`): a grant is current while its
  output is unspent, and each "unspent" is read as of that node's best
  block. WhatsOnChain cannot report the block its spend answer is as of.

A hall takes one of 64 reader slots once a read in it has completed; past
64, the hall used least recently gives its slot up, and with it what its
reader remembered.

```json
"members": {
  "checker": "http://127.0.0.1:9180",
  "org": { "hosts": ["https://overlay-a.example.net", "https://overlay-b.example.org"] }
}
```

| Key | Default | Meaning |
| --- | --- | --- |
| `members.org.hosts` | none | overlay hosts that carry the organizations' halls (`ls_borg`), two or more independent ones (one host could withhold a revoking token unseen), every one asked. Without them, a grant naming an organization answers its listed keys only (`org-unread` for the rest), and says so in the log once. Needs `chain` |
| `members.org.allow_seconds` | half of `ttl_seconds` | how long an allow is reused, and how often an organization's latest token is read again while every writer asked about is allowed: 1 to `ttl_seconds` |
| `members.org.deny_seconds` | 10, at most `allow_seconds` | how long a deny, or a failed read of an organization, is reused, and how often the latest token is read again while a writer is denied: it bounds the reads a writer the organization does not grant costs, and how long a writer just granted waits once the hosts hold the granting token |
| `members.org.timeout_seconds` | 10 | the bound on one request to a host, 1 to 120 |

An answer is reused only while the organization stands at the tip it was
read at: a new token of the organization reads every writer again. A
revoked grant is answered at most `allow_seconds` past the hosts holding
the token that revoked it, plus a record lifetime in resolvers. borg
publishes a token to the hosts a while after its block (its `delay`), so
both bounds count from the hosts, not from the block.

It fails closed. A read that cannot be completed (no host answers the
organization's chain or the writer's grants, an answer does not verify,
its policy set cannot be read whole) admits no writer through the organization, with one exception
that mirrors the zone's own records (section 5.1): a writer allowed when
the organization was last read stays admitted through failed reads for at
most `last_good_seconds` from that read, and only while no later token of
the organization is verified: a revoking token whose policy set a host
withholds ends it. A grant the spend source cannot
show unspent is not current, as borg's reader judges it: that writer is
denied at once, not kept. Past it, the name answers its listed keys only. The
renderer remembers the latest organization token it verified while it
runs, and a host set that answers an older one is refused.

### 5.7 The certificate watcher

With a `watch` block ([configuration.md](configuration.md) section 3.4a)
the renderer follows Certificate Transparency logs (RFC 6962) and reports
each certificate, or precertificate, for a `grant` name that admission
does not allow. At each pass it hands the watcher, for every grant name
in full, the admitted members' host records: their TLS key hashes (key
10) and their authorities (`ca`). A logged certificate whose names cover
the grant name (the name itself, or a wildcard one label above it) is
reported:

| Reason | When |
| --- | --- |
| `key` | the name's admitted members list TLS keys, and none is the certificate's (SHA-256 of its SubjectPublicKeyInfo) |
| `issuer` | the certificate's issuer is not one of their authorities, matched through `issuers`; a name that admits no member allows none, as its `CAA 0 issue ";"` says |

A logged certificate shows its issuer, names and key, never the account
that asked for it: without pinned keys the watcher can compare issuers
and nothing more. At a signed front door every member lists its keys
(spec section 10), so every certificate for the name carries a listed key
or is reported. An unsigned name whose members list no key is held to its
issuers alone.

Each finding is one log line (`watch: zone ... certificate for ...`) and
`bdns_watch_findings_total`. A certificate and its precertificate, or one
certificate in two logs, is reported once while the watcher remembers
it (4,096 at most). A log is read from where `state_file` says, up to
`max_batches` batches of `batch` entries a round; a log the file does
not name is read from its size when first seen (or from 0 with
`from_start`), so a new watcher does not walk a log's history. A log that
fails is logged once and read again next round.

**What a log must hold to.** A log is asked over `https` only and no
redirect is followed. With a `public_key`, each signed tree head's
signature (SHA-256 with ECDSA or RSA over RFC 6962 section 3.5's tree
head structure) is verified, and one that does not verify is not used
(`bdns_watch_sth_bad_total`, a log line). A tree head smaller than one
the log showed before, or than the position kept, is reported
(`bdns_watch_log_shrunk_total`, a log line) and the position is not
moved back: a log only grows. A certificate entry that does not parse is
passed over and counted (`bdns_watch_parse_errors_total`, a log line with
its index).

**Which logs.** The watcher reads the logs its operator names and no
others: there is no built-in list. Name the logs the authorities in the
zone's host records submit to (an authority's documentation lists them,
and browsers' log lists say which are current), at least two run by
different operators, each with its `public_key`. The watcher does not
check the entries it reads against the tree head (inclusion and
consistency proofs): a log that serves entries outside its tree is not
caught here.

The watcher reports; it changes no answer. A finding is the operator's
to act on (the owner removes the member, a host rolls its key). Publishing
findings as records or as notices is not done in this version.

## 6. The dnsmasq back end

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

A member name's addresses (section 5) are A and AAAA records like any
other, and reach the hosts file. A signed zone is refused (section 10). Every other type, and a wildcard name,
cannot be held by a hosts file.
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
`dnsmasq --no-daemon --no-resolv --no-hosts --port=<high port> --listen-address=127.0.0.1 --bind-interfaces --hostsdir=<dir> --conf-file=/dev/null --pid-file= --log-facility=-`.

## 7. The refusal list

The node's operator decides what it renders. `refuse_file` names a list,
one entry a line, `kind:value`; blank lines are skipped, and so is
everything from a `#` on. It is the bweb web node's deny list format
(bweb `docs/configuration.md`, "The deny list"), so one file can serve a
renderer and a web node on the same host: each acts on the kinds that are
its own and passes over the others.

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
| `owner:<hex>` | the same as `key:` (the web node's name for a publisher's key) |
| `site:<id>` | every name bound to that site (`_bweb.<name>`, 64 hexadecimal digits): it answers no member, so no address, CAA issuer, HTTPS record or challenge text (`denied`). The rest of the zone is rendered. A site named by its bucket's name is kept for the web node and matches no binding |
| `host:<name>` | that one front-door name, in full: it answers no member (`denied`) |
| `root:<hex>`, `sha256:<hex>` | nothing here: content a renderer never serves. Kept so the web node's list reads without problems |
| `h:<hex>` | any entry above by the SHA-256 of its text, `kind:value` in lower case, a name written without its trailing dot, so a list of the worst content can be shared without being a directory of it. `bweb abuse hash` computes it for `site:`, `owner:` and `host:`; for `origin:`, `domain:` and `key:` take `printf 'domain:bad.example' \| sha256sum` |

The file is read again when its time or size changes, with no restart.

**A line that is not an entry is said, not dropped.** An entry is one of
the kinds above with a well-formed value: 64 hexadecimal digits, a domain
name, a compressed public key in 66, a site. Any other line, and a line of 1,024
bytes or more, refuses nothing: it is logged once for each load with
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

**No Extended DNS Error of the blocked or censored kind.** Knot
DNS 3.6.2 has no setting that attaches an Extended DNS Error (RFC 8914)
of its choosing to a zone: a withdrawn zone is answered `REFUSED` with
EDE 20, Not Authoritative, as for any zone the server does not hold, and
a zone refused by its query ACL module (`mod-queryacl`) is answered
`NOTAUTH` with none. Both were seen with the pinned image. So the renderer
cannot make the server say "blocked" (15) or "censored" (16): a refusal
reads as a zone the server does not serve. Doing so would take a module
of Knot's own or a server in front of it.

A zone taken off the list is rendered again at the next pass. A refused
zone's topics are still asked for: a key entry is judged from the chain.

## 8. Restarts

Nothing is kept but the files. At start each back end reconciles its
directory with the configured zones:

- a file with the renderer's marker for a domain no longer configured, or
  configured under another origin, is withdrawn as a running renderer
  withdraws a zone: at the first pass the catalog stops listing it, the
  reload command runs, and then the file is deleted. Nothing is deleted
  at start while the catalog on disk still lists it. A hosts file of
  such a domain is removed at start;
- a configured zone's file stays, and the catalog lists it: a zone stays
  on the state it was last rendered at until a pass renders it again;
- a child zone's file (section 10.1) stays while a configured zone of the
  same origin has a domain the child's is under; the first pass that
  renders that zone withdraws the children it no longer has;
- a temporary file a stopped renderer left is removed;
- nothing else in the directory is touched, and neither is any file
  without the marker, at start or at a withdrawal.

Each chain is then read and verified from `seq` 0 again.

## 9. Metrics, health, logs

`listen` serves `GET /health` (`200 ok`: the renderer runs; it does not
say a zone is rendered) and `GET /metrics` in Prometheus form, with the Go
runtime's and the process's own.

| Metric | Labels | Meaning |
| --- | --- | --- |
| `bdns_render_build_info` | `version` | the running build |
| `bdns_render_zone_serial` | `zone` | the SOA serial last rendered since start: the origin state's `serial` plus the record set state's `seq` |
| `bdns_render_zone_origin_seq`, `bdns_render_zone_record_set_seq` | `zone` | the `seq` of the two states last rendered since start |
| `bdns_render_zone_last_render_timestamp_seconds` | `zone` | when the zone was last rendered at a new state, or at a change of what its member names answer; 0 before the first since start |
| `bdns_render_zone_not_rendered` | `zone`, `reason` | 1 for the reason the zone is not rendered now (section 2), else 0 |
| `bdns_render_zone_leaves` | `zone` | record sets written at the state last rendered |
| `bdns_render_zone_leaves_skipped` | `zone` | record sets left out: a name would pass 255 bytes, or the data is not data of its type |
| `bdns_render_zone_unmined` | `zone` | 1 while a state rendered is not known mined |
| `bdns_watch_findings_total` | `zone`, `name`, `reason` | certificates the watcher reported, by reason: `key`, `issuer` (section 5.7) |
| `bdns_watch_log_next_entry` | `log` | the next entry the watcher reads of a log |
| `bdns_watch_log_errors_total` | `log` | rounds in which a log could not be read |
| `bdns_watch_parse_errors_total` | `log` | certificate entries that did not parse, passed over |
| `bdns_watch_log_shrunk_total` | `log` | rounds in which a log's tree head showed fewer entries than seen before |
| `bdns_watch_sth_bad_total` | `log` | tree heads whose signature did not verify under the log's `public_key`, not used |
| `bdns_render_zone_signatures_expire_timestamp_seconds` | `zone` | a signed zone: the earliest expiration of the RRSIGs last rendered, in Unix seconds; 0 for a zone not signed (section 10) |
| `bdns_render_zone_lapsed_passed_over` | `zone` | 1 while a later state is passed over, unmined and past its `lapse` |
| `bdns_render_polls_total` | `zone`, `result` | passes over a zone: `error` when the zone was `unreachable` (section 2), else `ok` |
| `bdns_render_asks_total` | `zone`, `result` | asks sent to the engine: `ok`, `failed` |
| `bdns_render_ask_ok` | `zone` | 1 when the engine took the zone's last ask |
| `bdns_render_backend_errors_total` | `backend` | writes, removals and reloads a back end failed |
| `bdns_render_reloads_total` | `backend`, `result` | runs of the reload command: `ok`, `failed` |
| `bdns_render_refusal_list_problems` | | lines of the refusal list in force that are not entries; 1 when the list cannot be read |
| `bdns_render_dnsmasq_not_representable` | `zone` | record sets a hosts file cannot hold |
| `bdns_render_pass_seconds` | | one pass over every zone |
| `bdns_render_members` | `zone`, `name`, `state` | members of a member name at the last pass: `admitted` (the rule admits it and it has a host record, or a live advertisement), `answered` (one of its addresses is answered) |
| `bdns_render_members_refused` | `zone`, `name`, `reason` | members not answered at the last pass, by reason: `not-granted`, `org-unread`, `no-host`, `no-binding`, `no-site`, `no-checker`, `denied`, `no-tls-key`; and addresses, by `address`, `challenge`, `unjudged` (section 5.1) |
| `bdns_render_challenges_total` | `zone`, `result` | verdicts the local checker answered: `passed`, `failed`; and `error`, a question or an address it could not judge (no answer, an answer that is not verdicts such as a 503 or a 404, an entry marked `unjudged`) |
| `bdns_render_challenge_seconds` | `result` | the time of the checker's answer, observed once for each verdict it carried and once for a question that failed |
| `bdns_render_last_good_total` | `zone` | passes in which a name answered its last good set |
| `bdns_render_name_last_good` | `zone`, `name` | 1 while a name answers its last good set |
| `bdns_render_name_topics` | `zone`, `name` | bdns topics a member name costs this renderer (section 5.5); the checker's are counted by bweb |
| `bdns_render_records_bad` | `zone` | records a host answered at the last pass that do not hold to their writer and were left out |

Alert on `bdns_render_zone_not_rendered == 1` for any reason, on
`bdns_render_name_last_good == 1`, on
`bdns_render_members{state="answered"} == 0` for a name that has members,
on a rising `bdns_render_challenges_total{result="error"}`, on
`bdns_render_ask_ok == 0`, on `bdns_render_refusal_list_problems > 0`, on
failed reloads, on a `bdns_render_zone_signatures_expire_timestamp_seconds`
above 0 that comes within a week of the clock, and on a
`bdns_render_zone_last_render_timestamp_seconds` that falls behind a zone
known to change.

The log is on standard error: a line for each new state rendered, for each
change of a zone's reason, for each record set left out, for each ask's
change of outcome, for each back end error, for each change of what a
member name answers, and for each change of a server's challenge verdict.

## 10. Signed zones (DNSSEC)

A **signed origin state** (spec section 6.1) carries the zone's DNSKEY set
and commits to a signatures object: the SOA, an RRSIG over every set the
zone is authoritative for, and the NSEC chain, made by the publisher
(`bdns sign`, [command.md](command.md)). The renderer serves the
publisher's signatures as they were made and signs nothing: a server that
holds no key can then refuse an answer but not forge one. The keys are
ECDSA P-384, algorithm 14.

**Pairing.** A signed origin state names the record set state whose answer
was signed (key 22, `covers`), and the renderer renders that state and no
other. When the record set moves on, the zone keeps answering the covered
state whole until a signed origin state covers the new one: a later record
set state is never rendered unsigned. The log says so when it renders
(`the record set's latest state, seq N, waits for a signed origin state
that covers it`). The covered state is held as the latest is: it must be a
state of the record set's chain that this renderer believes, and its
leaves pass checks C1 to C7 and the guard check. A latest record set state
that fails a check does not stop a signed origin that covers an earlier
one. The record set's latest state must still list the origin's
commitment (`not-accepted`).

**What is verified, on this machine.** The renderer asks the hosts, in
order, for the state's signatures object (spec section 13, `sigs`), holds
it to the state (keys 20 and 21, and each RRSIG's key tag a key of key 19:
`zonerec.Origin.CheckSigs`), then verifies it against what it writes for
the covered state:

| Check | Refused when |
| --- | --- |
| the serial | the object was made for another serial than the origin state's `serial` plus the covered state's `seq` |
| the sets | the object signs a set the renderer does not write, or a set it writes has no RRSIG. The sets are every record set written but a delegation's NS and its glue (a delegation's DS is signed), the SOA and the DNSKEY set; the SOA set and the DNSKEY set must be among them |
| each RRSIG | it is not algorithm 14, by the zone's apex, of the set's type, labels and TTL, or does not verify under a key of key 19 over the set as the renderer writes it |
| the NSEC chain | it is not one NSEC record for each name with a signed set and each cut, in canonical order, the last naming the apex, each with exactly its name's types, each signed as above |

A state that fails one is not rendered (reason `dnssec`): the zone stays
as it was last rendered, the earlier signed state whole, and the next
signed state that passes is rendered. A state whose object no host answers
whole is not rendered either (`no-sigs`), and is asked for again at every
pass: hosts take the object's pieces after the state at times (spec
section 12.5). A host's `renderable` is not read. A verdict is kept while
the origin and record set states stay the same, so a pass that changes
nothing verifies nothing again.

The renderer does not judge an RRSIG's validity period: an expired
signature is the publisher's to renew, and serving the zone without it
would not help. The earliest expiration of what it renders is
`bdns_render_zone_signatures_expire_timestamp_seconds`, and the log line of
each new state names it. Alert on it.

**What is written.** The zone file is section 4's, with the object's SOA
(the operator's `soa` setting is ignored for a signed zone), then the
DNSKEY set, every RRSIG and every NSEC record exactly as signed, one a
line, each name in full:

```text
@ 3600 IN SOA ns1.example.net. hostmaster.example.com. 7 3600 600 2419200 300
@ 300 IN A 192.0.2.1
www 300 IN NS ns1.example.net.
www 300 IN DS 54321 14 2 2102...
example.com.	3600	IN	DNSKEY	257 3 14 H2Er...
example.com.	300	IN	RRSIG	A 14 2 300 20270312080000 20270115070000 51119 example.com. oQYR...
example.com.	300	IN	NSEC	ns1.example.com. A NS SOA RRSIG NSEC DNSKEY
```

A record whose presentation form does not read back as the same bytes is
written in RFC 3597 form, as in section 4.

**The dnsmasq back end refuses a signed zone.** A hosts file holds no
signature, so dnsmasq would answer the zone unsigned under its DS, and
validating resolvers would refuse it. The renderer writes no hosts file
for a signed zone, removes the one it wrote before the zone was signed,
and reports the zone `backend` with the line `dnsmasq back end: a signed
zone is not written to a hosts file`. The knot back end beside it writes
the zone all the same. Name only knot back ends for signed zones.

**Knot DNS.** The server serves the file as it is and signs nothing: the
`bdns-presigned` template, picked for a signed zone through its catalog
group (`catalog_groups`):

```yaml
template:
  - id: bdns
    storage: /var/lib/bdns/knot
    file: "%s.zone"
    zonefile-load: whole
    zonefile-sync: -1
    journal-content: none
  - id: bdns-presigned
    storage: /var/lib/bdns/knot
    file: "%s.zone"
    zonefile-load: whole
    zonefile-sync: -1
    journal-content: none
    dnssec-signing: off
    dnssec-validation: on

zone:
  - domain: bdns.catalog.invalid
    template: bdns
    catalog-role: interpret
    catalog-template: [ bdns, bdns-presigned ]
```

- `dnssec-signing: off`: the publisher signs, never the server.
- `dnssec-validation: on`: Knot DNS checks the signatures again as it
  loads the file, and keeps the zone it served when a file does not
  validate. The renderer has verified them already; this guards against a
  file changed on the disk.
- `zonefile-load: whole` and `journal-content: none`, as section 4: a
  signed state passed over at its `lapse` takes the serial back, and the
  file is the zone.

A secondary by zone transfer takes the zone as it is, signatures and all,
with `dnssec-signing: off`, and holds no key.

**Lifetimes** are the publisher's (`bdns sign`, config.json's `signing`
block): signatures valid 56 days and made again at 35 days left by
default, so a signer that is off for four weeks leaves a margin of a week.
A lab that rolls keys in hours sets shorter ones (valid 6 hours, signed
every 2, DNSKEY TTL 300). The renderer adds none of its own. A secondary
should hold the zone at least as long as the signatures last
(`expire-min-interval` on Knot DNS), or set a larger SOA expire with
`bdns sign -expire`.

### 10.1 Child zones

In a signed origin a name with a member rule is the name of a cut, with
NS and DS leaves (spec section 6.1, "At a cut"). Its members' records are
made at each pass and nobody can sign them ahead, so they are not the
signed zone's: the renderer writes them in a **child zone** at the cut,
which the operator's server signs with keys of its own. The parent keeps
the delegation (NS, DS and glue), signed by the publisher.

| In the child zone `<cut>.<domain>` | From |
| --- | --- |
| apex NS | the cut's NS leaves: a name at or below the cut becomes the child's, any other relative name absolute under the parent |
| glue | A and AAAA leaves below the cut, renamed under the child. Glue at the cut's own name stays the parent's: the child's apex addresses are its members' |
| `_bweb` TXT | the binding `_bweb.<cut>` TXT, which C5 lets through in a signed origin (spec section 8, rule 7). The parent never serves it, and `bdns sign` does not sign it there |
| apex DNSKEY, other operators' | the cut's keys, a DNSKEY leaf at the cut (spec section 8, rule 8), when several operators sign the child (below). The parent never serves them, and `bdns sign` does not sign them there |
| apex A, AAAA, CAA, HTTPS and `_acme-challenge` TXT | the members phase (section 5), as for any member name |
| SOA | the operator's `soa`, as for an unsigned zone (section 4); the serial is the parent's. Knot DNS sets its own (`serial-policy`) |

No DS, RRSIG or NSEC record is written in it, and no DNSKEY but the
cut's keys: the server signs, with keys of its own.
Each child zone is a catalog member under a label of its own (28 letters
of a hash over the origin and the child's domain, never the parent's
label), in group `bdns-child` with `catalog_groups`, or `bdns-multi`
when its cut carries keys (below, "Several operators"). Its file's marker
line ends in `child`.

**The DS.** The child's server makes its keys; its KSK's DS goes into the
signed origin's own leaves at the cut (`bdns cut -ds ... <cut> NS...`,
[command.md](command.md)), and the state is signed as it is written.
Until that DS is published, a resolver finds the child insecure under a
parent with no DS, or bogus under a DS for other keys: publish the DS of the key the server signs with before the
child's first members matter. On Knot DNS:

```sh
keymgr <cut>.<domain>. ds
```

Take the algorithm 14 line with digest type 4 (SHA-384).

**Several operators** (RFC 8901 model 2). Each renderer writes its own
child zone and its own server signs it with its own keys. For every
answer to validate, whichever operator a resolver asks and whichever
operator's DNSKEY set it holds, every operator's DNSKEY set must hold
every operator's ZSK. The chain carries them: the owner names every
operator's KSK in the cut's DS and every operator's ZSK in the **cut's
keys** (spec section 8, C5 rule 8), with `bdns cut -ds ... -dnskey ...`
([command.md](command.md)). Each renderer writes the cut's keys at the
child's apex, of TTL 3600, and puts the child in catalog group
`bdns-multi`; the server keeps them beside its own
(`dnskey-management: incremental`, below) and signs the DNSKEY set with
its own KSK and everything else with its own ZSK. A resolver holding
operator A's set then holds B's ZSK, and B's answers validate.

| Operator's DNSKEY set | Holds |
| --- | --- |
| A's | A's KSK, A's ZSK, B's ZSK |
| B's | B's KSK, B's ZSK, A's ZSK |

Every operator signs with ECDSA P-384, algorithm 14, with a KSK and a ZSK
of its own; no operator signs with a combined key (CSK). The cut's keys
take ZSKs of algorithm 14 alone, beside DS of algorithm 14 alone (RFC
4035 section 2.2 would have an operator sign with every algorithm of its
DNSKEY set and of the parent's DS). Each operator takes its keys from its
server:

```sh
keymgr <cut>.<domain>. ds             # its KSK's DS, for -ds
keymgr <cut>.<domain>. list           # its keys: the ZSK's key tag
keymgr <cut>.<domain>. dnskey <tag>   # the ZSK's DNSKEY, for -dnskey
```

**One operator, or several.** A cut without keys is a single operator's:
its child zone is in group `bdns-child`, whose policy rolls the ZSK on
Knot DNS's own clock, as before. The first cut with keys moves every
operator's child zone to `bdns-multi`, whose policy keeps the cut's keys
and rolls no ZSK on its own; `-dnskey none` moves it back. The server
keeps its keys across the move: they are the zone's, in its one key
database, and both policies are P-384.

**Changes, in order.** `bdns cut` replaces the NS and DS of the cut, and
its keys when `-dnskey` is given. Every change is a cut. A wait starts
when **every operator's server serves** the new records, checked with
`dig @<server> <cut>.<domain> DNSKEY` for keys and `dig @<parent server>
<cut>.<domain> DS` for the DS, not when a renderer writes them: a server
loads and signs after the renderer's write. The DS wait is the TTL of the
DS at the parent (the cut's `-ttl`); the DNSKEY wait is 3600 seconds, the
cut's keys' TTL.

| Change | Cuts |
| --- | --- |
| add operator C | 1. DS and keys with C's, NS without C. 2. Once every server serves them, wait the larger of the DS TTL and the DNSKEY TTL. 3. NS with C |
| remove operator C | 1. NS without C. 2. Once every server serves it, wait the NS TTL. 3. DS and keys without C's. 4. Once every server serves them, C takes the origin's zone out of its renderer's `zones` and restarts it: the renderer withdraws the parent and its child zones from its catalog (section 7), and Knot DNS drops them |
| a ZSK roll at A (RFC 8901 section 6.2) | 1. A makes its new ZSK, published but not active (`keymgr ... generate` with `publish` set and `active` not). 2. Keys with both of A's ZSKs. 3. Once every server serves both, wait the DNSKEY TTL; A makes the new one active and retires the old. 4. Wait the zone's largest TTL; keys without A's old ZSK |
| a KSK roll at A | 1. A makes its new KSK, which signs A's set beside the old. 2. DS with both of A's KSKs. 3. Once the parent's servers serve it, wait the DS TTL; A retires the old KSK. 4. DS without it. No other operator changes |

**Check it from outside.** The renderer does not read its server's keys.
Each operator compares `dig @<server> <cut>.<domain> DNSKEY` with the cut's
keys (`bdns show`): every key of the cut's keys must be in every
operator's answer. A server that dropped them (a child left in
`bdns-child`, or a `bdns-multi` policy without
`dnskey-management: incremental`) shows here first.

**NSEC.** Every operator's server makes its own NSEC chain (`nsec3: off`
in both policies), RFC 8901 section 5.1's single method. The chains
match while the operators' child zones do; their members can differ,
since each renderer answers the members its own checker passes (section
5), and a resolver may then cache one operator's denial. This is so with
one key set too.

**What is not a child zone.** A name with a member rule that is not a cut
(no NS leaves at it) answers no member in a signed zone, and the log says
so once: `bdns sign` refuses such a rule, so only a state signed elsewhere
has one. No child zone is written at or below another configured zone
that sits below the parent, of any origin: that namespace is the other
zone's. Nor is one whose name passes 253 bytes or whose file name,
`<domain>.zone`, passes 255. The log says so once for each. Two configured
zones never write one child zone: the first pass's owner keeps it.

**Withdrawal and restarts.** A child zone the next rendered state no
longer has (its rule or its cut gone, or the zone no longer signed) is
withdrawn as a zone is (section 7), and so are a refused zone's children.
At a restart the knot back end keeps a child's file while a configured
zone under the same origin has a domain the child's is under (section 8);
the first pass that renders the parent withdraws the kept children it no
longer has.

**The dnsmasq back end refuses a child zone** (`backend`, `a child zone of
a signed origin is not written to a hosts file`): it signs nothing. **So
does a knot back end without `catalog_groups`** (`backend`, `a child zone
of a signed origin is not written without catalog_groups`): Knot DNS would
load it under its default template, unsigned, and under the DS the parent
publishes every validating resolver would find it bogus. The parent is
written all the same. A signed zone itself needs no group: its file
carries the publisher's signatures, and Knot DNS serves them as written
under the plain `bdns` template (`bdns-presigned` adds the check on load).

**Knot DNS** signs a child zone under the `bdns-child` template, with a
P-384 policy and the lifetimes the publisher's signatures have (D9: valid
56 days, made again at 35 days left), or under `bdns-multi` when its cut
carries keys:

```yaml
policy:
  - id: bdns-child
    algorithm: ecdsap384sha384
    nsec3: off
    rrsig-lifetime: 56d
    rrsig-refresh: 35d
    dnskey-management: incremental
    delete-delay: 14d
  - id: bdns-multi
    algorithm: ecdsap384sha384
    nsec3: off
    rrsig-lifetime: 56d
    rrsig-refresh: 35d
    dnskey-ttl: 3600
    zsk-lifetime: 0
    dnskey-management: incremental
    delete-delay: 14d
    cds-cdnskey-publish: none

template:
  - id: bdns-child
    storage: /var/lib/bdns/knot
    file: "%s.zone"
    zonefile-load: difference-no-serial
    zonefile-sync: -1
    journal-content: all
    serial-policy: unixtime
    dnssec-signing: on
    dnssec-policy: bdns-child
  - id: bdns-multi
    storage: /var/lib/bdns/knot
    file: "%s.zone"
    zonefile-load: difference-no-serial
    zonefile-sync: -1
    journal-content: all
    serial-policy: unixtime
    dnssec-signing: on
    dnssec-policy: bdns-multi

zone:
  - domain: bdns.catalog.invalid
    template: bdns
    catalog-role: interpret
    catalog-template: [ bdns, bdns-presigned, bdns-child, bdns-multi ]
```

- `dnssec-signing: on` with either policy: the server signs, ECDSA P-384
  (algorithm 14), NSEC.
- `zonefile-load: difference-no-serial` and `journal-content: all`: the
  renderer's file is the zone's content, and Knot DNS keeps its signatures
  and its serial in the journal across a reload, raising the serial at
  each change (`serial-policy: unixtime`), whatever serial the file has.
- `zonefile-sync: -1`: Knot DNS never writes the file back; the renderer
  owns it.

Both policies keep the DNSKEY records of the file:

- `dnskey-management: incremental`: the server keeps the DNSKEY records
  of the file, the cut's keys, beside its own, and drops one when the file
  drops it. The default, `full`, deletes them at every signing. A child of
  one operator has none in its file, so for it nothing changes. It is in
  `bdns-child` too because a child moves between the groups in one
  renderer pass, and Knot DNS reloads the member's file before it applies
  the catalog's new group: under `full` the moving zone's first load would
  drop the keys it was moved for, and they would come back only at the
  next reload (measured on Knot DNS 3.6.2, 2026-12-17).
- `delete-delay: 14d`: Knot DNS refuses `incremental` without it. A key
  the server rolled out stays in its key database this long, so that a
  server stopped for maintenance still removes that key's DNSKEY record
  from the zone when it comes back; shorter than an outage, and the record
  can stay behind.

`bdns-multi` adds three settings, for a child signed by several operators:
- `zsk-lifetime: 0`: no ZSK roll the owner has not published first: a
  roll on the server's own clock signs with a ZSK no other operator's
  DNSKEY set holds. A ZSK roll is made by hand (above).
- `dnskey-ttl: 3600`: the cut's keys are of TTL 3600 (`bdns cut` writes
  them so), and one record set has one TTL.
- `cds-cdnskey-publish: none`: the DS set is the owner's, written with
  `bdns cut`; a CDS of one operator names its own KSK alone, and a parent
  that read it would drop the others' (RFC 8901 section 8).

Back up Knot DNS's key database (`/var/lib/knot/keys` by default) as the
child's signing keys: a server that loses them signs with new ones, and
the parent's DS must change to match.

**An older renderer** does not know kind 1 and stops the zone at the first
signed state (reason `critical`): it never serves a signed zone's records
unsigned under a DS.

## 11. What is not done in this version

- **No control proof.** Zones come from the configuration alone.
- **No Extended DNS Error of the blocked or censored kind** for a refused
  zone: Knot DNS cannot be made to attach one (section 7).
- **A child zone needs `catalog_groups`** on a knot back end, and is
  refused without it (`backend`, section 10.1): no back end writes a
  child zone its server would serve unsigned.
- **No child zone inside another configured zone, or too long to write.**
  A child zone whose domain is at or below another configured zone's
  (one below the parent, of any origin), or whose name passes 253 bytes
  or whose file name, `<domain>.zone`, passes 255, is not written; the
  log says so once (section 10.1).
- **The child zone's DS is the operator's to publish** (section 10.1):
  the renderer does not read the server's keys, and a KSK roll in the
  child needs a new signed origin state with the new DS.
- **The cut's keys are the owner's to keep current** (section 10.1,
  "Several operators"): the renderer writes them and does not compare them
  with any server's keys; a ZSK roll at one operator takes a cut before
  and after it.
- **The renderer never signs.** A signed zone carries the publisher's
  signatures, as made (section 10).
- **Member changes keep the serial** (section 5.2).
- **No member rule beyond `grant` and `advert`**, and no admission
  parameters in a rule (spec section 4.1).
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
  (section 7).
- **The dnsmasq back end answers reverse lookups** for every address a
  rendered zone lists (section 6).
- **A zone file or hosts file removed by hand comes back at the zone's
  next state, at a change of what its member names answer, or at a
  restart**, not at the next pass: a pass writes a zone only when what it
  renders changed. The catalog file comes back at the next pass.
- **One host is read at a time.** A second host is asked only when the
  first does not answer or holds nothing; hosts are not compared.
- **A chain is kept in memory whole** and verified from `seq` 0 at every
  start.
- **Reload is `knotc zone-reload` for every zone**, and its cost with many
  zones is not measured here.
- **A change of the configuration takes a restart.**

## 12. Tests

`go test ./...` covers the master file writer with golden files (each
parsed back and held to the zone on the wire), data that reads as lines of
a master file, a fuzz target over any type and bytes
(`go test -fuzz FuzzMasterFile ./internal/render`), the
catalog, the hosts file, reconciling a directory at start, the refusal
list, and the renderer end to end against bdns's module: two renderers
that write the same files, a change rendered before its block, a state
that fails a check, two origins over one record set, a refused zone, and a
record set that drops an origin's commitment.

Version 2's members on the same rig (`cmd/bdns/render_v2_test.go`), with
member, host, finding and challenge records on carriers the rig's host
admits, a fake local checker that answers the contract of section 5.4 and
fails the addresses a test names, and an allowed range of `127.0.0.0/8`:

| Case | Shown by |
| --- | --- |
| An ungranted member | a member of a key the grant does not list is never answered, never sent to the checker, and neither its CAA authority nor its challenge texts are written |
| A failing server, a finding | a server the checker fails is answered within its lifetime and gone at the first pass after it, and back once it passes; a verdict half a lifetime old is asked for again with `fresh=1` and a recent one is not asked for (`fresh_recheck`); a finding against a good member asks for one fresh challenge of its address at once and removes nothing |
| Refused ranges | a host record of loopback, private, link-local, multicast and documentation addresses in both families answers none of them and none reaches the checker; loopback addresses of the allowed range are answered; an advertised address in a refused range is not answered (`TestPublic` holds the rule itself to addresses of most ranges) |
| The last good set | every server stopped answers the last good set, then nothing past `last_good_seconds`, with `CAA 0 issue ";"` |
| CAA and challenge texts | CAA names exactly the answered members' authorities, deduplicated; `_acme-challenge` only their texts |
| HTTPS and the binding | HTTPS records follow each host record's port and protocols; `_bweb.<name>` names the site |
| The guard | a state that changes a protected name without the guard's signature is admitted by the host and rendered by neither of two renderers; the next state that passes is (`TestRenderGuard`) |
| Advert | `TestRenderAdvertPinned`: an advertisement whose host name resolves to three addresses, one failing its own challenge and one in a refused range, answers the one that passes both; a checker answering 503 leaves the last verdicts; a record host that stops answering holds the zone for `last_good_seconds`, then its member names answer no member |

The back ends against real servers, when Docker and `dnsmasq` are there:

```sh
BDNS_TEST_KNOT=1 go test -run Integration ./internal/render
```

It starts the Knot DNS image, pinned by digest, on a high loopback port,
and `dnsmasq` unprivileged on another, and removes both when it ends. With
`BDNS_TEST_KNOT=1` set, a host without docker fails the Knot tests, and
one without `dnsmasq` the dnsmasq test: they do not pass by skipping.

Signed zones (section 10):

| Case | Shown by |
| --- | --- |
| Verify | `TestVerifySigned`: the publisher's object (`internal/zonesign`) over a zone with a wildcard, a delegation with glue and a DS, and a member name at a cut verifies, and the file written validates from the DS by a resolver's checks apart from both (`internal/dnssectest`) |
| Refusals | `TestVerifySignedRefuses`: a tampered RRSIG (a set's, the DNSKEY set's, an NSEC record's), an RRSIG under a key not in key 19, no SOA set, no DNSKEY set, a set written with no RRSIG, the object of another record set state (a set added, a set gone, a TTL changed), another serial, an NSEC record missing; `TestCheckSigsKeyTag`: a key tag of no key of key 19 |
| Pairing | `TestCovered`: the covered state is rendered, not the latest; one passed over at its `lapse` or not in the chain is `dnssec`; a covered tip that fails a check is `check` |
| End to end | `TestRenderSigned` (`cmd/bdns`): `bdns sign` on the rig, the renderer writes a zone that validates from the DS, with the object's SOA over the operator's; a record set change no signed state covers leaves the file as it was; `bdns keep -sign` brings the change; a host that answers no `sigs` renders nothing (`no-sigs`) |
| Catalog groups | `TestCatalogGroups`: a signed zone is in group `bdns-presigned` with `catalog_groups`, kept across a restart, and none without it |
| Child zones | `TestChildOf`: the child's apex NS, glue and binding, names rebased, no DS, no glue at the cut, the members at its apex; `TestChildLabel`: a child's catalog label is neither its parent's nor another child's; `TestKnotChildren`: group `bdns-child`, kept across a restart under its parent's origin, withdrawn under another; `TestKnotRefusesUngroupedChild`: without `catalog_groups` a child zone is refused and not written, a signed zone is written; `TestChildZonesRefused`: no child inside another configured zone below the parent, none too long, each logged, a configured zone above the parent not in the way; `TestDnsmasqRefusesChild` |
| C5 rule 7 | `TestSignedCutBinding` (`zonerec`): `_bweb.<cut>` TXT passes in a signed origin only; any other type there, any other name below the cut, refused; `TestCutBinding` (`zonesign`): never signed in the parent |
| C5 rule 8 | `TestSignedCutKeys` (`zonerec`): a DNSKEY leaf of key 19's form at a cut passes in a signed origin only; at the apex, off a cut, below one, of algorithm 13, revoked, short, or with a name, refused (`renderer-type`); CDS and CDNSKEY stay refused; `TestCutKeys` (`zonesign`): never signed in the parent, whose NSEC at the cut names NS and DS |
| Several operators | `TestMultiSigner`: two operators, each signing the child as Knot DNS does with `dnskey-management: incremental`; a ZSK roll at B, pre-published, validates across operators at every step and against the step before's sets, and fails when B signs with a ZSK A's cached set lacks; `TestKnotMultiGroup`: a child whose cut carries keys is in group `bdns-multi`, kept across a restart, and back in `bdns-child` once they are gone; the cut's keys are in the child's file and not the parent's; every answer of either operator validates under either's DNSKEY set from the parent's DS (`internal/dnssectest`), and without the import B's answers fail under A's set; `TestChildNoKeys`: no cut's keys, no DNSKEY in the child; `TestCutKeys` (`cmd/bdns`): `bdns cut -dnskey`; against Knot DNS 3.6.2 itself, `scripts/knot-multisigner-check.sh` (Docker, dnspython): two servers each keep the other's ZSK from the file across a forced re-sign and a restart, the four answers cross-validate, a member moved between the groups in one bare `knotc zone-reload` keeps its keys, and a key cleared from the file leaves the zone in one |
| Child end to end | `TestRenderSignedChild` (`cmd/bdns`): a cut with glue, DS, member rule and binding written with `bdns set -origin`, `grant` and `bind`, each signed as written; the parent validates and holds no `_bweb`; the child zone holds NS, glue, binding and `CAA 0 issue ";"`; without `catalog_groups` the child is refused (`backend`, logged) and the parent written; a restart keeps it; dropping the rule withdraws it |

`TestDNSSECIntegration`, under the same `BDNS_TEST_KNOT=1`, runs Knot DNS
3.6.2 with section 10's templates and a validating Unbound (Alpine's
package on a pinned Alpine, built once) whose trust anchors are the
zones' KSKs, on a Docker network of its own:

| Asked | Answer |
| --- | --- |
| a name, the wildcard, the SOA and a missing name of the signed zone | NOERROR or NXDOMAIN, with AD |
| a name whose RRSIG was tampered with after signing, in a zone served under the plain template | SERVFAIL; with CD, the data and no AD; the zone's other names keep AD |
| a tampered file under `bdns-presigned` | Knot DNS refuses to load it (`DNSSEC, validation failed`) and keeps answering the zone it had, with AD |

`TestChildIntegration`, the same way, runs Knot DNS 3.6.2 with section
10.1's `bdns-child` template and an Unbound whose one trust anchor is the
parent's KSK. The renderer writes two child zones; Knot DNS signs them;
the parent carries the DS of one child's KSK (from `keymgr ... ds`) and a
DS of no key at the other, and is signed by the publisher:

| Asked | Answer |
| --- | --- |
| the member's address, the binding, the CAA and the DS of the child with its key's DS | NOERROR with AD, through the parent's DS |
| a name of the parent | NOERROR with AD |
| the member's address in the child under a DS for another key | SERVFAIL; with CD, the data and no AD |
