# Changelog

All notable changes. Versions follow [semantic versioning](https://semver.org);
until 1.0, a minor release may change the configuration.

## 0.18.1 - 2026-12-20

### Fixed

- The header client now carries the configured network (bcommon v0.60.0):
  with a `chaintracks:`, `arcade:`, `bhs:`, `wallet:` or `woc:` header
  source on a test or regtest chain, proofs were held to the mainnet floor
  and refused, so `fund` and proof checks failed there. They now pass.

## 0.18.0 - 2026-12-20

### Changed

- The guard protects every label of bcommon's binding registry (`_bweb`,
  `_bdns`, `_overlay`, `_trust`, and any label added there), not only
  `_bweb` (spec section 5.1; derived configuration, step C1), and every
  leaf at a wildcard name and every DNAME, which can answer for a binding
  name below them. A change of
  any binding needs the guard's signature. The renderer and `bdns bind`
  read and write `_bweb` through bcommon's `binding` package, in the same
  one form as before.
- Pins borg v0.15.0 (the custody key), bcommon (now v0.59.0) and bcommon devkit
  v0.3.0, the versions overlay-engine pins, so a release passes
  `pin-check` (tracker R170). No quickstart counts group members: no
  expected output changes.
- Pins bcommon v0.59.0 (package `binding`).

### Added

- Host record key 10 (spec section 10, version 4): 1 to 4 SHA-256 hashes
  of the TLS keys the host may present, optional, added above the last
  key so earlier records keep their bytes. `bdns host -tls` sets it from
  hashes or PEM files. At a cut of a signed origin a member that lists no
  key is not answered (`no-tls-key`), its servers are asked with their
  pins (checker contract, `name`, `tls_port`, `pin`, the verdict's `tls`;
  no handshake passes only a server not yet answered at the name),
  and the child zone carries `_<port>._tcp.<name> TLSA 3 1 1` for the
  answered members' keys (derived configuration, step C2).

- `bdns prove` reads the state's leaves after a proof that holds and
  applies checks C2 to C7 and the guard check, exiting 5 when one fails
  (tracker R62); `-no-leaves` skips the read.

- The profile and the commands that read it (derived configuration,
  step C5; [docs/profile.md](docs/profile.md)): `bdns profile` computes
  what a reader should observe at a name, as one canonical document with a
  digest; `bdns probe` compares what the name's nameservers and servers
  answer with it; `bdns explain` names the record behind each part;
  `bdns plan COMMAND` shows what a write would change, with the checks
  across services, and signs nothing. They read a renderer's
  configuration; members count as the records admit them, before local
  health. The checker contract gains `GET /v1/observe` (render.md section
  5.4), which bweb 0.20.0's checker answers. The probe skips addresses
  that are not global unicast unless `-allow-private` is given, asks only
  well-formed paths, and names cookies without their values.

- The certificate watcher (derived configuration step C6, requirement
  B19, tracker R62): with a `watch` block the renderer follows
  Certificate Transparency logs (RFC 6962) and reports each certificate
  or precertificate for a grant name whose key no admitted member's host
  record lists, or whose issuer is not one of their authorities
  (render.md section 5.7; `bdns_watch_findings_total`). It reports and
  changes no answer. Logs are read over `https` with no redirect; a log's
  optional `public_key` verifies each signed tree head; a tree head that
  shrinks, and an entry that does not parse, are reported and counted.

### Upgrade

- A signed front door needs every member's host record to list its TLS
  key (`bdns host -tls`) and a checker that knows pins (bweb 0.20.0): a
  member without a key, or a checker that leaves `tls` out, answers no
  member there.
- Hosts and renderers upgrade together: a host of 0.17.0 admits a change
  of an `_overlay` or `_trust` binding without the guard's signature,
  which this release refuses.

## 0.17.0 - 2026-12-19

### Changed

- Pins borg v0.14.0 and bcommon v0.54.0, the first tagged releases of borg
  version 2 (the borg pin was an untagged commit of its v2 branch).
- borg version 2. A grant naming a borg organization names it
  `[hall, origin]`: member rule byte 4, the hall's length, the hall, the
  organization's 36-byte origin, then the keys (spec section 4.1, golden
  vector `member_rule_grant_org`). Byte 3, which named an organization by
  its identity key, is retired and refused: a zone holding one must write
  the grant again with `bdns grant -org ORIGIN -hall HALL`, where `-org`
  is now the origin, 72 hexadecimal digits.
- The renderer reads organizations with borg version 2's reader, one for
  each hall (64 kept, the least recently used given up past that), every
  host of `members.org.hosts` asked.
  `members.org.hosts` must name two or more independent hosts: one host
  could withhold a revoking token unseen. A spend answer carries its
  spender and proof from `chain`, and every block an answer is as of is
  checked against `headers`.

### Upgrade

- With `members.org.hosts` set, the configuration is refused unless
  `headers` serves header fields (a bare URL, an overlay bridge's native
  routes, does not: use `chaintracks:URL`, `arcade:URL` for bheaderd's
  chaintracks, `bhs:URL` or `woc:<network>`) and `chain` answers spends
  from a node (`asset:URL`, or `spend=asset:URL` in a list): each
  "unspent" is read as of that node's best block. A zone with a byte-3
  grant must write it again with `bdns grant -org ORIGIN -hall HALL`.

## 0.16.4 - 2026-12-17

### Changed

- An in-zone nameserver and its glue stand in one chain (spec section 8,
  C5 rule 9): what an origin answers is refused (`cut`) when the NS
  leaves that name a nameserver are of one chain, the origin's own or
  the record set's, and a leaf that answers for its address is of the
  other, or when NS leaves of both chains name it. Each chain's guard
  reads its own leaves alone, so glue split from its NS was guarded by
  neither (R137). A wildcard answers for a nameserver only while it has
  no leaf of its own. Commands that write a state refuse the split; a
  renderer leaves the zone as it was last rendered.

## 0.16.3 - 2026-12-17

### Added

- A child zone signed by several operators validates whichever operator
  answers (RFC 8901 model 2). The cut's keys, a DNSKEY leaf of ZSKs at a
  cut of a signed origin (spec section 8, C5 rule 8), name every
  operator's ZSK; `bdns cut -dnskey` (repeated) writes them, of TTL
  3600, once the cut has its member rule. A cut without `-dnskey` keeps
  them, `-dnskey none` clears them. Each renderer writes them into its
  child zone's DNSKEY set and never into the parent; `bdns sign` never
  signs them there.
- Catalog group and Knot DNS template `bdns-multi` (render.md section
  10.1): a child zone whose cut carries keys is in it, under a policy
  that rolls no ZSK on its own (`zsk-lifetime: 0`), publishes no CDS
  (`cds-cdnskey-publish: none`) and sets `dnskey-ttl: 3600`. Add it to
  every operator's Knot DNS before publishing keys. A child zone without
  keys stays in `bdns-child`, which keeps its automatic ZSK roll.

### Changed

- The `bdns-child` policy, as well as `bdns-multi`, sets
  `dnskey-management: incremental` and `delete-delay: 14d` (render.md
  section 10.1): Knot DNS reloads a member's file before it applies a
  catalog group change, so under `full` a child moving to `bdns-multi`
  dropped the keys it was moved for until the next reload. Knot DNS
  refuses `incremental` without `delete-delay`. A child of one operator
  has no DNSKEY in its file, so it serves as before. Update every
  operator's `bdns-child` policy. Proven against Knot DNS 3.6.2 with
  `scripts/knot-multisigner-check.sh`.

### Security

- The guard protects DNSKEY leaves, the cut's keys, as it does NS and DS
  (spec section 5.1): a thief of the owner's key alone could otherwise
  add a ZSK of his own to every operator's DNSKEY set.

### Upgrading

- Check C3 lets the cut's keys through in a signed origin: ZSKs of
  algorithm 14, beside DS of algorithm 14 alone. A host of 0.16.1 or
  before marks such a state `renderer-type`: upgrade every host that
  carries a signed origin before publishing them.

## 0.16.2 - 2026-12-17

### Changed

- `bdns withdraw` and the split `bdns fund` builds the pool with pay
  the network's rate with a floor of 20 satoshis, and keep change of 20
  satoshis or more (both were 100). A one-coin withdrawal paid 100
  satoshis where the rate asks 20, and change under 100 went to the
  miner. A `floor` or `dust` set in the `fee` block still applies to
  every transaction; a token's transactions are unchanged. `-sats`
  under 20 is refused (was under 100).
- bcommon v0.52.2 (was v0.52.0). v0.52.1 reads a wallet's answer to a
  send by its status, not by the absence of an error; v0.52.2 has
  `walletfund` wait for a chain view that has not indexed a payment's
  block yet. bdns calls neither path today (`fund -pay` takes the BEEF
  the wallet answers, `withdraw` hands a payment over); the pin keeps
  bdns on the release the other applications build with.

## 0.16.1 - 2026-12-17

### Security

- The guard protects glue (spec section 5.1): a leaf that can answer for
  the address of a nameserver an NS record names relative to the origin,
  at the apex or at a cut. That is an A, AAAA or CNAME at the
  nameserver's name, an A, AAAA or CNAME at a wildcard above it, and a
  DNAME above it. Changing glue moved a delegation without touching its
  NS or DS, so the owner's key alone could send a guarded zone to other
  servers. The NS leaves of both states name the glue
  (`zonerec.ProtectedIn`); hosts and `bdns` apply the one rule.
- A refusal names glue it touches, marked `(glue)`: `refused: ... this
  changes a protected name: ns1.example.com A (glue)`.

### Upgrading

- A host of 0.15.1 to 0.16.0 admits a change of glue without the guard,
  and so decides such a state differently from an upgraded host.
  Upgrade every host.

## 0.16.0 - 2026-12-17

### Added

- `bdns fund -pay S [-wallet URL]`: a BRC-100 wallet (BSV Desktop over
  `json+http://127.0.0.1:PORT`, or the home's `wallet_url`) pays the
  fund address and hands the payment back, which is taken at once. It
  replaces paying the address by hand and then `fund -txid`; the wallet
  keeps the change.
- `bdns withdraw [-wallet URL] [-sats N] [-yes]`: the wallet's free coin
  goes back to the home's own BRC-100 wallet as a BRC-29 payment to its
  identity key. It takes no destination of the caller's choosing.
  Nothing is spent without `-yes`, and the pool's outputs are never
  paid. The withdrawal is recorded with its notice before the payment
  is sent, and `-redeliver TXID` hands it to the wallet again if the
  wallet did not take it.

### Changed

- bcommon v0.52.0 (was v0.51.1): `walletfund`.

### Fixed

- A payment taken before its block (`fund -beef`) waited in the pool for
  ever: no command collected its proof. `bdns fund`, `bdns pool` and
  every publishing command now collect it, as they collect a split's,
  and `fund -wait` waits for it.

## 0.15.1 - 2026-12-17

### Security

- The guard protects every NS and DS leaf, at the apex or below it, in
  any state (spec section 5.1). A cut's NS and DS are a child zone's
  delegation, and in a signed origin a member rule stands there: they
  were not protected, so the owner's key alone could move a guarded name
  to other servers and sign the move with the ZSK the same wallet
  derives. An unsigned zone's cuts had the same gap.
- `bdns cut`, `cut -ds` and `cut -drop` on a guarded origin need
  `-guard`, and exit 5 without it, naming the records. `sign`, `keep
  -sign` and `roll` change no leaf and need no guard.

### Upgrading

- A host before 0.15.1 still admits a change of an NS or DS below the
  apex without the guard, and so decides such a state differently from
  an upgraded host. Upgrade every host.

### Changed

- Documentation: the README, user guide section 14, limits section 6
  and render.md describe signing as built (`sign`, `keep -sign`,
  `roll`, `cut`, `key bundle`) and child zones; render.md section 10.1
  covers a child zone served by several operators.

## 0.15.0 - 2026-12-17

### Added

- The signatures object of a signed origin state (spec section 6.1),
  magic `bds` 0x01: the SOA to write, the signed sets and the NSEC
  records in RFC 4034 canonical order, each with 1 to 4 P-384 RRSIGs,
  names relative as a leaf's (`zonerec.DecodeSigs`, `Sigs.Encode`).
  `Origin.CheckSigs` holds it to its state: keys 20 and 21, and every
  RRSIG's key tag names a key of key 19. New refusal labels `soa`,
  `set`, `nsec`, `rrsig` and `key-tag`. Golden vectors `signatures` and
  `origin_signed_sigs`, with real RRSIGs.
- Hosts know kind 1, `signed`, in an origin state (spec sections 6.1
  and 12.5): a signed state no longer stops its chain on a host. It is
  admitted with checks C2 to C7 and the guard check, as any other, and
  is renderable unless one marks it. A host's `renderable` does not
  mean the signatures were verified: a server of the zone verifies the
  object itself. Admission does not need the
  signatures object. Kind 1 in a record set state, and any other
  critical kind, still stop the chain (`zonerec.HostKnows`,
  `State.HostStops`).
- The lookup question `sigs`: a signed origin state's signatures
  object, its pieces in order, as `leaves` answers the leaves object,
  which is unchanged. Ordered replay takes a signed state's signatures
  pieces before its token; a peer that does not answer them whole is
  noted, not a gap. A later walk asks again for the objects of kept
  signed states that lack them, and takes the pieces rule 10 admits.

- `bdns sign`: the publisher signs what an origin answers, as the
  renderer writes it (`render.Written`), and publishes a signed origin
  state: keys 19 to 22, the `signed` extension and the signatures object,
  in pieces after the leaves pieces. ECDSA P-384 (algorithm 14), NSEC.
  The ZSK is made from the home's wallet at each signing; the KSK from the
  KSK source signs the DNSKEY set, whose signature is otherwise carried
  from the state before. Neither key is written anywhere. Lifetimes in
  config.json's `signing` block, 56 days and a new signature at 35 days
  left by default.
- `bdns roll zsk`, `bdns roll ksk`, `bdns roll status`: RFC 7583 key
  rolls, ZSK by pre-publish and KSK by double DS, one step a run, each
  held to its wait so every resolver's cache still validates; the KSK
  roll prints the DS records to add and to remove at the parent.
- `bdns cut`: delegates a name to a child zone, its NS and DS records in
  one state of an origin's own leaves, where a signed origin lets a member
  rule through at the cut; `-ds` takes DS data or a DS, CDS, DNSKEY or
  CDNSKEY record, held to RFC 8624's algorithms and digest types 2 and 4;
  `-drop` removes the delegation and its glue.
- `bdns keep -sign`: signs a signed origin again when its record set moves
  on or its signatures are due.
- Every state written to a signed origin's own leaves is signed.
- `bdns key bundle`: pre-signed bundles. In one session the KSK signs
  each signed origin's DNSKEY set ahead, a quarter's worth by default,
  with staggered validity; signing carries the next one as each falls
  due, so the KSK source is needed once a span or when the DNSKEY set
  changes. Ordinary RRSIGs, kept in `state.json`; `keep -sign` warns 30
  days before a bundle runs out.
- `internal/zonesign` (the signer) and `internal/dnssectest` (a resolver's
  validation for tests, apart from the signer).
- The renderer knows kind 1, `signed` (render.md section 10). A signed
  origin renders only the record set state it covers (key 22): a later
  record set state waits, never rendered unsigned. The renderer reads the
  signatures object (`sigs`), holds it to the state, and verifies every
  RRSIG over the sets it writes, the SOA and DNSKEY sets among them, and
  the NSEC chain; any failure is the new reason `dnssec`, an object no
  host answers whole `no-sigs`, and the zone stays as last rendered. The
  object's SOA is written, the operator's `soa` ignored. The DNSKEY set,
  RRSIGs and NSEC records are written as signed. New metric
  `bdns_render_zone_signatures_expire_timestamp_seconds`.
- Knot back end key `catalog_groups`: a signed zone's catalog member is in
  group `bdns-presigned`, the Knot DNS template that signs nothing and
  validates on load (render.md section 10).
- The dnsmasq back end refuses a signed zone (`backend`) and removes its
  hosts file: a hosts file would serve it unsigned under its DS.
- Check C5 rule 7 (owner ruling 2026-12-17): in a signed origin, the
  binding of a cut's name, `_bweb.<cut>` TXT, is let through below the
  cut; nothing else below a cut is. `bdns sign` does not sign it in the
  parent (`Leaf.IsCutBinding`).
- Child zones (render.md section 10.1): a member name at a cut of a
  signed origin gets a child zone `<cut>.<domain>` with the cut's NS,
  the glue below it, the binding and the members' records. The server
  signs it (Knot DNS template `bdns-child`, P-384 policy, catalog group
  `bdns-child` under a label of its own). Kept across a restart while its
  parent is configured under its origin, withdrawn once the origin no
  longer has it. The dnsmasq back end refuses one (`backend`), and so
  does a knot back end without `catalog_groups`: Knot DNS would serve it
  unsigned under the parent's DS. No child zone is written inside
  another configured zone's namespace, or when its name or file name
  would not fit.

### Changed

- An origin's pieces may carry 16,777,216 bytes in 128 pieces, the
  signatures object's bound, which is a record set's leaves object's
  (key 21, `sigsize`, 1 to 16,777,216). An origin's piece is now held
  to key 6's bound, as a record set's, so an object over it is refused
  as `range`, not `piece`. A host holds the object's pieces as leaves
  pieces, and a kept signed state names them, so they stop counting
  against the 256 pieces no state names (`zonerec.CutSigs`).
- A signed chain needs version 3 hosts (spec section 6.1): a host up to
  0.14.0 names no signatures object, so its pieces stay loose there and
  fill the 256 after a few signed states, and it refuses a piece of an
  origin's object over 1,048,576 bytes (`piece`); the chain stops on
  that host. A 0.14.0 host, whose key 21 stopped at 4,194,304, also
  refuses a signed state whose `sigsize` is greater (`range`). Upgrade
  every host before a signed state is published. Nothing on the wire
  changes for older hosts.

### Fixed

- A host on a low-height chain (regtest, a development chain) refused
  an unmined token that spends a signed origin state: `script`,
  `element size 601 exceeds max allowed size 520`. Admission ran the
  spent output under mainnet's activation heights, which put every
  output mined below height 620,538 before Genesis. The new
  `BDNS_NETWORK` (`main` by default, `test`, `regtest`, `teratestnet`)
  gives the module the network's heights (`regtest` and `teratestnet`
  as Teranode runs them), for a topic's manager and for ordered replay
  (`zonerec.Admitter.Heights`). `devhost` takes them from `-network`.
  Mainnet is unchanged. A host on Teranode regtest sets
  `BDNS_NETWORK=regtest`.

## 0.14.0 - 2026-12-17

### Fixed

- A home on BSV Desktop (`-wallet json+http://127.0.0.1:3321`) opens:
  bcommon v0.51.1 asks the Desktop for the identity key in the form it
  takes. With v0.51.0 the Desktop refused the first call (400, "The
  protocolID[1] parameter must be at least 5 length"), so `init` failed.

### Added

- Signed origin states in the codec (spec section 6.1): the origin's
  keys 19 to 22 (`dnskeys`, `sigs`, `sigsize`, `covers`), the `signed`
  extension of kind 1, and the refusal label `signed`. Key 14 stays
  empty. Check C5 lets a member rule through at a cut's own name in a
  signed origin (`Origin.Check`, `Origin.Answer`). Golden vectors
  `origin_signed` and `origin_signed_leaves`. Hosts and the renderer do
  not know kind 1 yet, so a signed state still stops its chain there; no
  command writes one.

## 0.13.1 - 2026-12-16

### Changed

- Pins borg v0.13.0, the versions overlay-engine carries; 0.13.0 was tagged without them and is not released.

## 0.13.0 - 2026-12-16

### Fixed

- An image built for arm64 carried amd64 binaries (the published
  image is amd64 only). The builder stage set defaults on `TARGETOS`
  and `TARGETARCH`, which replace the platform BuildKit passes. The
  arguments are now declared without a value, and the build fails if
  a binary's architecture is not its platform's.

### Changed

- Domains are unlinkable by default. A new home with `-wallet` and no
  `-context` is given a random context, so its publisher key and fund
  address are unrelated to any other home's on the wallet; `init -linked`
  keeps the shared key of a home with no context. `create` in a home that
  holds a zone already, and `origin add`, are refused (exit 2) unless
  given `-linked`, and say that the domains can then be grouped.
  `init -repin -context ""` on a home with a wallet and a context takes
  `-linked`. `init` on a home whose `config.json` was lost takes the
  context its `state.json` records.
  Homes made before keep their context and key.
- `bdns fund` notes that each home is paid in a transaction that pays no
  other home: bdns never spends two homes' coin together, and a payment
  to two homes ties them on chain.

### Added

- docs/spec.md section 6.1: a proposal for signed origin states (DNSSEC,
  ECDSA P-384): optional keys 19 to 22 for the DNSKEYs, the signatures
  object and the state it covers, a critical extension `signed` (kind 1),
  and the delegation of a child zone at a cut. Key 14 stays empty, so every
  host of any version keeps admitting a chain that turns signed. Not
  implemented: no tool writes these keys and no host admits them.
- A home's DNSSEC keys (ECDSA P-384, algorithm 14) are made from wallets:
  an HMAC under `[2, "bdns dnssec key"]` naming the home's context, the
  role (KSK or ZSK) and a generation, expanded with HKDF-SHA-384 and
  reduced to a P-384 key as FIPS 186-5 A.2.1 says (docs/command.md section
  1). The ZSK comes from the home's wallet; the KSK from a KSK source kept
  apart (`ksk_wallet`: a key file or another wallet), so a stolen home
  wallet cannot sign a DNSKEY set resolvers accept. The home's own wallet
  as the KSK source is refused without `-hot-ksk`. No private key is
  written to disk; a key is used through `crypto.Signer`.
- `bdns key ksk` makes the KSK and records its public half, so the KSK
  source can stay offline; `bdns key show` prints the ZSK and the recorded
  KSKs with their DS (digest types 2 and 4), reading only. Nothing signs a
  zone yet.

## 0.12.0 - 2026-12-15

### Upgrading

- A home used from a container needs `BDNS_HOST_ID` (a value that stays
  the same across restarts) before the upgrade, then one command with
  `-take-lease`: a container made again has a new host name and no machine
  identity, so the lease refuses it otherwise.

### Added

- A home is used from one host at a time. Besides the lock, which excludes
  other processes on the same host, the first command that opens a home
  writes a lease naming its host (bcommon `homelock`), and a command on
  another host, `bdns keep` included, is refused (exit 2) until one command
  is run there with `-take-lease`. A container sets `-host-id`
  (`BDNS_HOST_ID`), a value that stays the same across restarts.

## 0.11.2 - 2026-12-15

### Changed

- bcommon v0.51.0 (was v0.50.0): the latest release. Nothing bdns uses
  from it changes.
- borg v0.12.2 (was v0.12.1): the latest release, at or above the version
  the overlay engine links.

## 0.11.1 - 2026-12-14

Go 1.27.5; no other change.

## 0.11.0 - 2026-12-09

### Changed

- bcommon v0.50.0 (was v0.49.0). A desktop wallet application
  (`json+http://`) is sent the `Originator` header as `bdns`, as the Go SDK
  sends it; 0.10.0 sent `http://bdns`. A wallet that keeps its grants by
  originator asks for them once again.
- A context is one name: a `/` in it is refused at `init -context`, and in
  the `config.json` of a home that has no key on record and holds no coin.
  0.10.0 took one, and made a key label of more segments from it; a home
  made that way, with its key in `state.json` or coin in its wallet, keeps
  opening on that key, with a note. Its coin and chains stay reachable.
- A home's publisher key and context are kept in `state.json` from the
  first command that opens the home, not from its first write. A `context`
  changed, added or taken away after that is refused, so a home that was
  paid before it wrote cannot leave its coin under another key.
- `init -context NAME` on a home that exists exits 2 when NAME is not the
  home's context. It changed nothing before, without saying so.
- `init -context NAME -repin` gives a home that holds nothing another
  context: no chain, pool output, record or coin. It is the way back from
  a first command run with a mistaken `context`. A home that holds any of
  those keeps its context (exit 2).
- A new guard that is the identity key of the home's own wallet is refused
  at `guard set` (exit 2) in a home whose publisher key is not that
  identity: a state names its guard, so it would publish the identity. A
  chain that already names that key as its guard is written as before,
  signed by it: change it for a guard of its own with
  `bdns guard set -guard WALLETURL NEWKEY`.

### Fixed

- A coin locked to another key than the home signs with no longer stops
  every write: it is passed over with a note, left in the wallet, and the
  next coin is tried.
- A context mismatch in a home whose `state.json` names a key and no
  context no longer says the home was made with no context, unless that is
  the key of one.
- A coin is checked where it is spent: one locked to another key than the
  home signs with is refused with its cause, where the transaction would
  have failed at the node. This covers a home paid under 0.10.0 whose
  context changed before its first write.
- The documents say that `-guard` and `guard` take `json+http://` as
  `wallet_url` does.

## 0.10.0 - 2026-12-08

### Added

- `context` in `config.json`, set by `bdns init -context NAME`. A home with
  a context writes its chains under the wallet's context key for
  `bdns/zone/<context>` (bcommon `contextkey`), so two homes on one wallet
  write under keys only the wallet can tie together. A wallet gave every
  home the same publisher key before, whatever the home; a home with no
  context still gets that key, unchanged, and keeps its chains. A home with
  a context also holds its coin under the context's key, so its fund
  address is its own.
- `wallet_url` and `-guard` take `json+http://127.0.0.1:3321`: a desktop
  wallet application reached over the JSON form of the BRC-100 interface
  (bcommon `jsonwallet`). A plain `http` URL is the wallet wire, as before.

### Changed

- bcommon v0.49.0 (was v0.46.1).

## 0.9.0 - 2026-12-08

### Added

- The module's lookup service is an ordered replayer (bcommon
  `module.Replayer`). An overlay engine that runs catch-up now repairs a host
  that missed states of a chain from its peers: for each state above the
  host's own, the leaves pieces it lacks and then the token, in `seq` order,
  then the live members and the challenges, findings and host records. It
  asks the peer's `ls_bdns` only the questions that already exist. See
  [docs/configuration.md](docs/configuration.md) section 1, "Ordered replay".
- `BDNS_CHAIN`, an optional chain view (`woc:main`, `woc:test`, `asset:URL`)
  for the module. A replay reads a chain tree from it, the parent of a
  chain's first token, so a host that holds nothing of a chain can be
  leveled too. Without it, replay repairs every state but the first.

## 0.8.0 - 2026-12-08

### Changed

- bcommon v0.46.1 (was v0.45.0).
- The refusal list is read by bcommon's `denylist`, the one parser the web
  node and the storage provider use too. The entries and their meaning are
  unchanged. A `host:` entry may be a single label or an address, as a web
  node reads it, and is no longer a problem of the list here.

## 0.7.0 - 2026-12-08

### Changed

- A header source may be a BRC-100 wallet: `wallet:URL` asks the wallet's HTTP
  interface for the headers the wallet itself follows, each held to its proof of
  work (bcommon v0.44.0, was v0.43.0).
- The module reads its header source by bcommon's `headers.ModuleSource`
  (bcommon v0.43.0, was v0.42.0): the rule is the one it had, `BDNS_HEADERS_URL`,
  else the host's `OVERLAY_CHAIN_TRACKER_URL` when that is a native source.
- The chain view, the header source, the settlement leg and the fee policy
  are read through bcommon's `chaincfg` (it was bstore's). bdns no longer
  depends on bstore. No setting changes.

## 0.6.0 - 2026-12-08

### Changed

- A refusal is bcommon's `module.Refused` (bcommon v0.42.0, was v0.40.0), and
  no longer always final. overlay-engine answers a final one `400`, and
  catch-up does not ask for it again. One the host may admit later is "not
  yet", which an engine that reads deferrals answers `503` and asks for
  again: `unmined`, `orphan`, `no-leaves`, `mismatch`, `writer`, `full`,
  `expiry`,
  `unnamed`, an unmined state that is `lapsed`, and a `fork` against a rival
  that is not mined. Before, every one of these was final, so a state that
  arrived before its leaves, or while the host's headers lagged, was never
  asked for again by catch-up.
- `host-config` (a bound below its floor, a previous coin out of range) is a
  fault of the host and no longer a refusal: it is still counted and logged,
  and answered `500`.
- borg v0.10.0 (was v0.9.0), bstore v0.42.0 (was v0.40.0).

## 0.5.0 - 2026-12-06

### Added

- The refusal list reads the bweb web node's deny list format, so one file
  can serve a renderer and a web node on the same host. `owner:` is the
  same as `key:`; `site:` refuses every name bound to that site and
  `host:` one front-door name (they answer no member, reason `denied`);
  `root:` and `sha256:` are passed over; `h:` is the SHA-256 of any other
  entry. Everything from a `#` on is a comment, as the web node reads it.

## 0.4.3 - 2026-12-06

### Changed

- go-sdk v1.7.11 (was v1.7.8). The SDK now refuses a merkle path that
  lists one offset twice in a level when it reads a BEEF, as `@bsv/sdk`
  already did. No bdns code change.

## 0.4.2 - 2026-11-28

### Added

- A quickstart for one machine ([QUICKSTART.md](QUICKSTART.md)), with the
  two development commands it uses: `cmd/devchain`, a stand-in chain
  (bcommon devkit's), and `cmd/devhost`, a development overlay host that
  runs bdns's module in memory. Neither is for a network.
  `scripts/quickstart.sh` runs the walk and checks every step
  (`make quickstart-check`, and a CI job). `make build` builds all three
  binaries.

### Changed

- Documentation and comment wording, and the help text of
  `bdns_render_last_good_total`. No behavior change.

## 0.4.1 - 2026-11-27

### Changed

- The renderer's organization reads are borg's own `enforce.Decider`
  (borg v0.9.0) in place of bdns's copy of the same logic; behavior and
  `members.org` are unchanged.

## 0.4.0 - 2026-11-27

### Fixed

- Organization grants (`members.org`): an allow kept through a failed read
  stands only while no later organization token is verified, so hosts
  that withhold a revoking token's policy set cannot keep a revoked
  writer; no host answering a writer's grants is a failed read, not a
  cached deny; a view never goes back to an earlier token; the caches are
  bounded; `last_good_seconds` 0 keeps no allow at all.

### Added

- A grant may name a borg organization (spec section 4.1, member rule byte
  3): it then admits, beside its listed keys, every writer the
  organization grants `bdns/write/<domain>/<name>`. Each renderer reads
  that itself with borg's reader (new `members.org`, docs/render.md
  section 5.6), checked against its headers and its chain view's spends,
  and fails closed (new refusal reason `org-unread`). `bdns grant -org KEY
  -hall HALL` writes it, `bdns grant -drop -org KEY` removes it. A host or
  renderer of an earlier release fails such a state at check C7: the host
  keeps it marked not renderable, and the renderer stays on the state
  before it. Roll the engine and the renderers before a zone uses it.

- Renderer `members.fresh_recheck` (default true): a grant name's server
  whose last verdict is half a lifetime old is asked about again with
  `fresh=1`, so the checker's 60 s cache no longer stretches how long a
  removed server is answered (about two lifetimes in the zone before;
  docs/render.md section 5.2 has the bounds). Freshness is per address,
  and an address is asked fresh at most once a half lifetime.
- `module` deletes the carriers of replaced and expired records from the
  host's storage (`DeleteOutput`, as bsecret and bstore do), so a restore
  no longer reads every carrier ever admitted. Each delete is bounded to
  5 s, at most 1,024 failed ones are kept to retry, and a carrier the
  index keeps is never deleted. New counter `bdns_carriers_deleted_total`.

### Fixed

- `bdns show`, `log`, `prove` and `follow` apply the guard check as the
  renderer does. A state that fails it is marked (`not rendered: fails
  the guard check`, `check` `guard`); `show` prints the state that renders
  and exits 5, as for checks C2 to C7, and `prove` exits 5. `show` also
  marks a latest state after one with an unknown critical extension, which
  the renderer does not render either (`stopped_by`).
- Two records in one place with the same expiry: the lower txid is kept,
  on admission and at a restore alike (spec section 12.7, rule 9). Before,
  admission kept the first seen and a restore the lower txid.
- A read whose host answers no ls_bdns lookup (an overlay-bridge facade,
  or an engine without the bdns module) says so and names the host, and
  suggests `-host` an overlay engine.
- docs/render.md: Knot DNS 3.4.6 also loads a changed zone at the same
  serial.

## 0.3.0 - 2026-11-27

### Added

- Spec and `zonerec` for version 2's records (spec sections 4.1, 5.1, 9,
  10, 11, 12.7). Member and host records ride carriers on the zone's
  topic, like leaves pieces. Their expiry is bounded: a member or finding
  at most 1 hour ahead, a challenge text 10 minutes, a host record 1 day.
  A **member rule** leaf (type 65534) grants keys or opens a name to
  adverts, checked by the new C7 (`member-rule`). An optional **guard**
  key (record set keys 13 and 14, origin keys 17 and 18) protects
  `_bweb`, CAA, member rules and the apex NS: `zonerec.CheckGuard`, label
  `guard`. New attached kinds and bodies: finding `{1: host key}`, and
  challenge (kind 8) `{1: texts}` for `_acme-challenge`. The host record
  gains key 9, its ACME validation methods (RFC 8657). Golden vectors and
  fuzz targets for each. Version 1 states have none of the new keys and
  decode as before: the `record_set` and `origin` vectors are unchanged.
- Hosts and tools apply C7 wherever they applied C2 to C6.
- `module` admits members, findings, challenges and host records on the
  zone's topic (spec section 12.7): carrier, signature, expiry bound per
  kind, a live member behind each finding, challenge and host record
  (`unnamed`), one live record per writer, kind and name replaced only by
  a later expiry (`held`), at most 16 live findings per writer (`full`).
  New refusal labels `expiry` and `unnamed`. Records are dropped at their
  expiry and rebuilt at a restore.
- Rule 17, the guard check, at state admission: a state that changes a
  protected name without its guard's signature is kept and marked
  `guard`. It runs whether or not C2 to C7 mark the state, and a state
  either marks is never the reference, so a protected change hidden in an
  unrenderable state does not carry over to the next. A restored host
  learns the verdicts again from the leaves it holds.
- `ls_bdns` answers `members`, `findings`, `challenges` and `hosts`: the
  live records' carriers as outputs, narrowed by `name` and the new `host`
  member (spec section 13).
- `bdns render` answers names with a member rule (`docs/render.md`
  section 5, new `members` block). It reads the zone's members, host
  records, findings and challenges itself and holds each to its writer's
  signature; admits a member by the rule (`grant`: the writer is a granted
  key; `advert`: a live bweb advertisement for the bound site); refuses
  addresses in loopback, private, link-local, multicast, documentation,
  unspecified and reserved ranges in both families unless
  `members.allow_ranges` lists one; and asks the **local checker** on
  loopback (`members.checker`, the contract in `docs/render.md` section
  5.4, implemented by `bweb check`) for each server's serving challenge,
  before an address is answered, once a lifetime after, and fresh at once
  on a new finding, which removes nothing by itself. A checker that
  cannot judge (503) leaves the last verdicts, three lifetimes at most.
  bdns imports no bweb code. Lifetimes are at most 60 s.
  When every admitted server fails, a name answers its last good set for
  at most `last_good_seconds`, then nothing. Written: A and AAAA; for a
  grant name CAA (`issue "<ca>; accounturi=...; validationmethods=..."`,
  or `issue ";"` with no member), HTTPS from the host records' ports and
  protocols, and `_acme-challenge` texts of answered members. Member rule
  leaves are never written. The dnsmasq back end takes the addresses.
- The renderer applies the guard check (spec section 5.1) from the
  leaves: a marked state is not rendered (`check`), on every node alike.
- The host record's protocols are ALPN identifiers of letters, digits and
  `-._/`, and its account URI characters without `;` (spec section 10):
  a renderer writes both into HTTPS and CAA records. The renderer builds
  those records from the DNS library's types, never from text, and a
  grant name that cannot build its CAA forbids issuance.
- An advert name answers, of the checker's verdicts for each
  advertisement and resolved address, those that passed and pass the public-address rule. A record host that does not answer
  holds the zone for at most `last_good_seconds`; then its member names
  answer no member.
- Renderer metrics: `bdns_render_members`, `bdns_render_members_refused`,
  `bdns_render_challenges_total`, `bdns_render_challenge_seconds`,
  `bdns_render_last_good_total`, `bdns_render_name_last_good`,
  `bdns_render_name_topics`, `bdns_render_records_bad`.
- Metrics: `bdns_admitted_total` gains the record kinds,
  `bdns_expired_total{kind}`, gauges `bdns_members`, `bdns_findings`,
  `bdns_challenges`, `bdns_hosts`; `bdns_unrenderable_total` presets
  `member-rule` and `guard`.
- Publisher commands (`docs/command.md` section 4): `bdns grant` and
  `grant -drop` write a name's member rule; `bdns advert` opens a name to
  adverts and prints the unprotected mode's warning; `bdns bind`
  writes the `_bweb` binding; `bdns guard new`, `guard set` and
  `guard drop` make and name the guard. Each takes the flags `set` takes.
- The guard key lives apart from the home: a key file (mode 0600, from
  `bdns guard new`) or a BRC-100 wallet's URL, named by `-guard` or
  `config.json` `guard`. Every write of a chain with a guard that changes
  a protected name is signed by the guard too and held to the guard check
  before it is sent; without the guard, or with another key, it is
  refused with exit 5, naming each protected name it changes, and nothing
  is signed. `bdns show` prints the guard. `guard set` takes the new
  guard only as a key file or wallet URL, never a bare public key, and
  has it sign a fresh message first, so no chain names a guard nobody can
  sign for. A guard key file is never a symbolic link, and one inside the
  home draws a warning.
- `grant` and `advert` refuse a name with A, AAAA or CNAME records of the
  same scope, naming them.
- A command waits for a home another bdns process holds, up to
  `lock_wait_seconds` (default 60), before it says the home is in use.
- Web host commands (`docs/command.md` section 5): `bdns host` (the host
  record), `bdns member`, `bdns challenge` and `bdns finding`, written by
  the home's publisher key on carriers funded from new pool lots, attach
  and host (`pool.attach`, `pool.host`, `fund -attach`, `fund -host`);
  `bdns keep`, a daemon that writes each member, host record and
  challenge again before half its lifetime is left, and tops the pool up
  in the background. A pass holds the home's lock to mint and save only,
  never over the sends, so an ACME hook's `bdns challenge` runs during
  one. A finding is kept until a host takes it, and `keep` sends it
  again. `host`, `member` and `challenge` write a live record again only
  when it changed or is due, or with `-force`. A home that writes under
  its identity is refused by every web host command.

### Changed

- `docs/render.md`: sections 5 to 10 are now 6 to 11. A refused zone gets
  no Extended DNS Error of the blocked kind: Knot DNS 3.6.2 has no
  setting for one, and answers a withdrawn zone `REFUSED` with EDE 20.
- The member body is `{1: host key}`. The rule moved to the member rule
  leaf, which the zone's owner writes. The host record's key 9 is new.
  No host admitted either record, so no record kept anywhere changes.
- Outputs under the retired tags `62 64 04` and `62 64 05` are now
  `zonerec.ClaimRetired`, still refused `unsupported`, as is an attached
  record of a kind version 2 does not admit.
- Spec 12.7 rule 10: a finding that replaces one of its writer's own is
  not counted against the bound, so a writer at 16 can still renew.
- `zonerec.View` gains `GuardedBefore`, `Record`, `MembersOf` and
  `Findings`.
- The state after a guarded one no longer carries the guard signature
  of the state before: a command clears it, and signs anew when needed.
- The local checker contract (`docs/render.md` section 5.4), as `bweb
  check` implements it: a `/v1/check` request names at most 16 addresses,
  and the renderer asks a longer question in several and merges the
  answers; an entry marked `"unjudged": true` keeps that address's last
  verdict, as a 503 does, and is not a failure; an unknown site answers
  503 for its first 30 s, then 404, as does a proof that does not verify.
  Verdicts are matched by the parsed, unmapped address, never by text.
  Two verdicts on one address (one URL and address for an advert name)
  that disagree fail closed; advert servers are one for each URL and
  unmapped address; a host record's IPv4-mapped address is its IPv4
  address. Each verdict counts from when its answer arrived.
- `members.checker` refuses a URL with userinfo, a query or a fragment,
  and `members.checker_token_file` a file readable by group or others.
  Checker-supplied strings are quoted in log lines.

- A home writes its chains under a **publisher key** made from an HMAC its
  wallet computes, not under the identity: the identity appears in no
  record set, origin, lock or piece, and the `_bdns` record names the
  publisher key. A home written by 0.2.0 or earlier keeps the identity for
  its chains and says so on every command (command.md, "The publisher
  key").

## 0.2.0 - 2026-11-26

### Added

- `bdns create` and `bdns origin add` print the renderer's zone entry,
  ready to paste: domain, origin, key and record set.
- `render`: a zone entry may name its `record_set`. The first ask then
  carries the record set's topic, so a new zone renders after one
  `bdns confirm`, not two. A `record_set` that is not the origin's `base`
  is not rendered (`no-record-set`), and the ask follows the `base`.
- `confirm -repiece`: mint an earlier state's leaves pieces again from
  `objects/`, one leaves output each, for a host that refuses the state
  sent alone. The carriers are kept under `pieces/`, so a later run spends
  nothing more.
- `module`: `Refused` has `Refused() bool`. A host that knows the
  convention answers a refusal with a 4xx, not a 500, so a publisher can
  tell refused from broken.

### Fixed

- A host that missed earlier states could not be brought level: `confirm`
  sent only the latest state, which the host refused as `orphan`. Now
  `confirm`, and the send step of every publishing command, asks the host
  what it holds and sends each state it lacks in its mined form, oldest
  first, with its pieces, then the latest. Earlier tokens are read from the
  chain view; pieces from `pieces/`, from another host that holds the
  state, or with `-repiece` minted again. At most 1,000 states a run.
- `log` showed a middle state as `unmined` when the host held it unmined
  and the next state mined and alone. Readers (`show`, `log`, `prove`,
  `follow`, `render`) now ask the chain view once for each state still
  unmined, not only the latest, and hold the proof to the headers. The
  renderer asks about one token at most every 30 seconds.
- `prove -scope` takes the domain the home keeps for an origin, as
  `set -scope` does.

## 0.1.1 - 2026-11-26

### Fixed

- A chain whose first token a host took already mined did not verify: the
  host keeps the proven token without the transaction of its anchor. The
  reader (`show`, `log`, `prove`, `render`) now reads that transaction
  from its own chain view, held to the anchor's txid.
- One state that failed a check of C2 to C6, written by a tool that
  skipped the publisher's checks, stopped its chain for good: hosts refused
  it, and so refused every later state as `orphan`. A host now admits such
  a state and keeps it, marked not renderable (`renderable` false and a
  `check` label in the `state` and `proof` answers, no proof), and the next
  state follows it. A state that fails C1 is still refused (spec section
  12.2, rules 15 and 16). `log` and `follow` mark the state and go on;
  `show` and `prove` on such a latest state print the check and exit 5;
  `render` keeps the zone as last rendered (`check`) and renders the next
  good state.

## 0.1.0 - 2026-11-26

### Added

- Repository scaffolding: module, `make verify`, CI.
- `zonerec`: the record codec of `docs/spec.md`: names, record data, leaves, the
  root and its proofs of presence and absence, the four records, identifiers,
  topics and the checks C1 to C6.
- `module`: the overlay module of `docs/spec.md` sections 12 and 13:
  `tm_bdns_<z>` for each chain `BDNS_ZONES` names, admitting a record set's or
  an origin's state tokens (honored before they mine, until `lapse`; first
  seen, mined wins) and the leaves pieces that carry each state's leaves
  object, and `ls_bdns` (`state`, `log`, `leaves`, `proof`).
- `zonerec`: state tokens (`tx.go`), the leaves piece, admission (`Admit`,
  with its refusal labels) and the byte form of a proof (`Proof`).
- `bdns`, the publisher's command (`docs/command.md`): `init`, `fund` and
  `pool` (a pool of mined outputs, so that a publish makes no funding and
  waits for no block), `create`, `origin add`, `set`, `delete`, `import`,
  `confirm`, and the reads `show`, `log`, `follow` (`docs/follow.md`) and
  `prove`, each verified locally. Zone file presentation form is read with
  `github.com/miekg/dns`, in the command only.
- `bdns render`, the renderer (`docs/render.md`): a daemon that follows the
  zones its configuration names on an overlay host, verifies both chains of
  each from `seq` 0 as `bdns show` does, applies the checks to what the origin
  answers, and writes RFC 1035 master files with a catalog zone (RFC 9432) for
  Knot DNS and hosts files for dnsmasq. A state that does not pass is not
  rendered and the zone stays as it was; a refusal list withdraws a zone. It
  asks its engine for each zone's topics, serves Prometheus metrics and a
  health path, and `-once` renders every zone once.

### Changed

- The reads' verification moved from `cmd/bdns` to `internal/chainread`, which
  the renderer shares. The commands behave as before.
- `module`: an unknown critical extension stops the chain, not the state:
  `ls_bdns` answers every state at or after it as not renderable, with no
  proof (`docs/spec.md` section 12.4). Admission is unchanged.
- `docs/spec.md` section 6: the rendered SOA serial is the origin state's
  `serial` plus the record set state's `seq`.

### Fixed

- `bdns render`: a record reaches a master file as text only when the text
  reads back as the record's bytes, else in RFC 3597 form; data that is not
  data of its type is left out and reported. A failed reload backs off and
  no longer holds back withdrawn files; the reload command is bounded. The
  refusal list is validated. A restart withdraws stale zones through the
  catalog before deleting their files. Zones are read several at once, each
  under a deadline. A file the renderer did not write is never replaced.
