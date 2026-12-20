# The profile

Status: version 1, draft. It freezes when a receipt or an outcome that
names a profile digest is first published on a chain that is kept.

A name's **profile** is everything a reader should observe at the name for
a state of its chains, as one document: its DNS records, the TLS keys and
authorities its servers may present, what the bound site answers, and the
manifest its bindings call for. It is a pure function of public records
and of the local checker's answer to `/v1/observe` (render.md section
5.4), so two parties that read the same records compute the same bytes.

`bdns profile` prints it, `bdns probe` compares what the name's servers
answer with it, `bdns explain` names the record behind each part of it,
and `bdns plan` shows what a write would change before it is signed
([command.md](command.md)).

## 1. How it is computed

A profiler reads and verifies the zones a renderer's configuration names
exactly as `bdns render` does (render.md), and writes nothing. It differs
in one way: **a member name answers every server its records admit,
unchallenged.** A grant name's servers are the admitted members' host
record addresses that pass the public-address rule; an advert name's are
the advertised servers the checker lists, whatever its verdict. Local
health (the challenge, the last good set) is a node's own, differs between
honest renderers, and is not in the profile. What a server answers is
therefore a subset of the profile's member records, never more.

## 2. The document

Canonical JSON: the members below in this order, no insignificant space,
no HTML escaping, every list sorted as stated, every map with its keys
sorted. Members marked optional are left out when empty.

| Member | Value |
| --- | --- |
| `v` | 1 |
| `name` | the name in full, lower case, no final dot |
| `zone` | the zone (a child zone at a signed cut) holding the name |
| `state` | the configured zone's origin token and record set token rendered, `<txid>.<vout> <txid>.<vout>` as the renderer names outpoints |
| `dns` | every record set at the name and at each name made of it with one or more `_` labels put first (`_bweb.www`, `_443._tcp.www`), sorted by owner then type: `name` (in full), `type` (mnemonic, or `TYPE<n>`), `ttl`, `data` (each record's presentation form, sorted) |
| `tls` (optional) | for a member name: `signed` (a cut of a signed origin), `servers` sorted by address then writer (`address`, `port`, `host`, `writer`, `sha256`: the host record's key 10 hashes), `issuers` (the CAA issue values the host records call for, sorted), `protocols` (ALPN, sorted) |
| `http` (optional) | for a name bound to a site, the checker's answer: `site`, `state` (the site token), `urls` sorted by path (`path`, `status`, `etag`, `headers` with lower-case names, `location`), `manifest_sha256` (of the stored `/manifest.json`, or empty) |
| `manifest` (optional) | the `metanet` object the `_overlay` and `_trust` bindings at the name call for (bcommon `docs/bindings.md`): `overlays` and `trust` |

**Digests.** The profile's digest is the SHA-256 of the whole encoding.
The DNS digest is the SHA-256 of the encoding of `dns` alone: what a
render receipt names (bdns version 4), the same for every honest renderer
of the state.

## 3. What a probe holds a server to

| Part | Held to |
| --- | --- |
| A record set at a name with no member rule | exactly the profile's records and TTL, from every nameserver |
| A, AAAA, CAA, HTTPS, TLSA at a member name; `_acme-challenge` | a subset of the profile's (HTTPS compared without its address hints); CAA `0 issue ";"` is always allowed: it forbids issuance |
| TLS | each address a nameserver answered: when its host record lists keys, the presented key's SPKI SHA-256 is one of them, no authority trusted; otherwise the certificate verifies against the roots |
| HTTP | each sampled path: the status, the ETag, every header the site's record decides, the redirect, and no `Set-Cookie` (a finding names the cookies, never their values) |
| Addresses | only global unicast addresses are probed unless the prober allows others; a skipped address is noted, not a finding |
| Manifest | `/manifest.json`'s SHA-256 equals the stored object's, and its `metanet.overlays` and `metanet.trust` equal what the bindings call for |

A probe is the prober's word. A server can tell a prober from a reader
where it can tell them apart at all; probes from several places it has not
seen raise the cost of lying.
