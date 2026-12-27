# Limits

Every bound a publisher, a web host or an operator can meet in bdns, with
its value as the code has it, and every known gap. The settings that move
a bound are in [configuration.md](configuration.md); the rules behind the
bounds are in [spec.md](spec.md).

bdns is experimental software. Nothing in the record specification is
frozen, and a later release may change any value below.

## 1. Kinds of bound

| Kind | Who applies it | What happens at the bound |
| --- | --- | --- |
| record bound | everyone: the codec (`zonerec`) refuses to write and to read past it | the command exits before anything is signed; a host refuses the submission with a label (section 4) |
| host bound | an overlay host that mounts the module | the submission is refused with a label, final or "not yet" (section 4) |
| command bound | the `bdns` command | the command exits with a code and a message ([command.md](command.md) section 2) |
| renderer bound | `bdns render` | the configuration is refused at start, or a record set is left out and reported |

## 2. The bounds

### 2.1 Names and records

| Bound | Value |
| --- | --- |
| a label | 1 to 63 bytes |
| a name relative to the origin, its labels with their length bytes | 200 bytes |
| an absolute name on the wire, its root byte included | 255 bytes |
| a wildcard label `*` | the first label only |
| a record type | 1 to 65535 |
| a TTL | 0 to 2147483647 |
| records in one leaf (one name, type and scope) | 1 to 64, distinct |
| parts of one record's data | 1 to 16 |
| a byte part of a record's data | 1 to 4,096 bytes |
| a leaf, encoded | 16,384 bytes |
| a state record, an attached record or a host record, encoded | 16,384 bytes |

A cut's keys (spec section 8, C5 rule 8) are one leaf, so 1 to 64 ZSKs.
What fits a DNS answer is less. An operator's DNSKEY answer holds its own
KSK and every key of the cut's keys, about 112 bytes each, and one RRSIG
by its KSK of about 145, beside about 45 bytes of header, question and
EDNS. So about 8 of the cut's keys stay under 1,232 bytes, the EDNS size
most resolvers ask for: 8 operators, or 4 with every one mid-ZSK-roll.
During a KSK roll at that operator its answer holds two KSKs and two
RRSIGs, about 257 bytes more, and about 6 of the cut's keys fit. A
larger answer is truncated over UDP and asked again over TCP (RFC 7766);
RFC 8901 section 10 asks operators to be ready to send and take larger
DNSKEY answers.

A name that is legal relative to the origin can still pass 255 bytes once
a renderer writes it under the domain. The renderer leaves that record
set out and reports it ([render.md](render.md) section 2).

### 2.2 A record set and an origin

| Bound | Record set | Origin's own leaves |
| --- | --- | --- |
| leaves | 1,048,576 | 4,096 |
| the leaves object | 16 MiB (16,777,216 bytes) | 1 MiB (1,048,576 bytes) |
| leaves pieces, at 128 KiB (131,072 bytes) a piece | 128 | 8 |
| a signed origin state's signatures object (spec section 6.1) | | 16 MiB (16,777,216 bytes), in at most 128 pieces of the same form: a record set's leaves object's bound |
| RRSIGs of one signed set or NSEC record | | 1 to 4, algorithm 14 |
| origins a record set accepts (`accepts`) | 64 | |
| the SOA serial an origin carries | | 1 to 4,294,967,295, greater in every state |
| extensions in a state | 8, each body at most 1,024 bytes | the same |
| `seq`, `lapse`, an expiry | at most 2^53 - 1 | the same |
| a guard's signature | at most 72 bytes | the same |

A renderer writes the serial as the origin state's `serial` plus the
record set state's `seq`. When that sum passes 4,294,967,295 the zone is
not rendered (reason `serial`). The command refuses to build an origin
state past serial 4,294,967,295.

### 2.3 Records a web host writes

| Bound | Value |
| --- | --- |
| an attached record's body | 8,192 bytes |
| attached kinds a host admits | member, finding, challenge. Every other kind is refused (`unsupported`) |
| a member's expiry | at most 1 hour ahead of the host's clock |
| a finding's expiry | at most 1 hour ahead |
| a challenge's expiry | at most 10 minutes ahead |
| a host record's expiry | at most 1 day ahead |
| live records of one writer, kind and name on a topic | 1. A later one replaces it only with a later expiry, or the same expiry and a lower txid |
| live findings of one writer on a topic | 16 |
| a challenge's texts | 1 to 4, each 1 to 255 characters of `A-Z a-z 0-9 _ -`, distinct |
| a host record's addresses | 1 to 32, IPv4 or IPv6, none IPv4-mapped |
| a host record's port | 1 to 65535 |
| ALPN protocols | 0 to 8, each 1 to 32 characters |
| ACME validation methods | 0 to 8, each 1 to 32 characters; none without a certificate authority |
| the certificate authority's domain | 253 bytes |
| the account URI | 512 bytes; none without a certificate authority |
| the location | three upper-case letters |
| a host record's TLS key hashes | 0 to 4, each a SHA-256 of 32 bytes, distinct |
| keys one grant lists | 1 to 64; 0 to 64 when the grant names an organization |
| organizations one grant names | 1 |
| the permission a grant asks of an organization, `bdns/write/<domain>/<name>` | the resource part at most 192 bytes; a longer name admits no writer through the organization |

`bdns keep` sets each expiry a little short of its bound, so a host whose
clock is behind still admits the record: 1 minute short for a member and
a host record, 30 seconds for a challenge. It writes each record again
when half its lifetime or less is left.

### 2.4 An overlay host

| Bound | Value | Setting |
| --- | --- | --- |
| chains one host carries | 4,096 | none; `BDNS_ZONES` lists them |
| a submission the module reads | 262,144 bytes | `BDNS_MAX_BEEF`, upward only |
| a state token's BEEF | 196,608 bytes | none |
| a leaves piece's BEEF, the carrier and its funding transaction | 196,608 bytes | none |
| a record carrier's BEEF, the same | 196,608 bytes | none |
| satoshis in any output a submission carries | 2^53 - 1 | none |
| leaves pieces a chain holds that no kept state names | 256 | none |
| piece bytes kept in memory before the host's storage can be read | 64 MiB | none |
| a lookup question | 4,096 bytes | none |
| outputs in one lookup answer (`limit`) | 0 to 1,000; 0 is 1,000 | none |
| states an ordered replay asks a peer for in one question | 64 | none |
| records an ordered replay asks a peer for in one question | 256 | none |
| leaves at one name in one proof | 64 | none |
| a proof, encoded | 2 MiB | none |
| failed carrier deletions kept to try again | 1,024; the oldest beyond are given up until the next restart | none |

A carrier's BEEF holds the whole split that funded it. The command keeps
a split to 1,000 outputs for that reason.

A host keeps every chain from seq 0 with no gap, and every piece it
admitted. Nothing prunes a chain's history.

### 2.5 Topics

| Thing | Form |
| --- | --- |
| a chain's topic | `tm_bdns_` and 28 letters `a` to `z`: the first 16 bytes of the identifier in base 26 |
| the lookup service | `ls_bdns`, one for every chain a host carries |
| topics for one zone | two: its origin's and its record set's. A second origin over the same record set adds one |

Two identifiers that agree in their first 16 bytes give one topic. A
host refuses to carry both.

### 2.6 The command

| Bound | Value | Setting |
| --- | --- | --- |
| new states one chain takes | one a block: the next state is built only on a mined one | none; `-wait` waits instead of exiting 3 |
| how long an unmined state is believed | 6 hours from when it was built | `lapse_seconds` |
| outputs in one split | 1,000 | the `pool` depths |
| satoshis in a chain output, a fee coin | at least 200, at least 100 | `pool.chain_sats`, `pool.fee_sats` |
| a state's leaves object one publish can carry at the default depths | 16 pieces, 2 MiB | `pool.leaves_record_set`, `pool.leaves_origin` |
| tokens the home keeps of each chain | the latest two; earlier ones are read back from the chain view | none |
| earlier states sent to one host in one run to bring it level | 1,000 | none; run `bdns confirm` again |
| processes that have one home open for writing | 1; another waits 60 seconds, then exits 1 | `lock_wait_seconds` |
| keys a home writes its chains under | 1, the publisher key | none; a second zone takes a home of its own (on a shared wallet `init` gives it a context of its own), or `-linked` to group it with the first |
| hosts one web host's home writes a host record for | 1 | none |
| record types with a name in their data that `bdns set` and `bdns import` write | NS, CNAME, PTR, DNAME, MX, SRV, SVCB, HTTPS. Another such type is refused; a type with no name in its data is written from its wire bytes | none |

### 2.7 The renderer

| Bound | Value |
| --- | --- |
| zones in one configuration | 2,048 |
| a configured domain | 240 bytes |
| a member address set's TTL | 1 to 60 seconds |
| addresses in one question to the local checker | 16 |
| a line of the refusal list | under 1,024 bytes |
| origins rendered as one zone | 1: naming an origin twice is refused |

The ranges of every renderer setting are in
[configuration.md](configuration.md) section 3.

## 3. Time

Nothing a publisher writes expires once it has mined: a mined state
stands until the next state replaces it. Two things do run out.

| What | When | What then |
| --- | --- | --- |
| an unmined state | at its `lapse`, 6 hours after it was built by default | a host keeps it and stops answering it: questions are answered from the state before. A renderer passes it over the same way. A host refuses the unmined token from then on (`lapsed`, "not yet") and admits the mined one. `bdns confirm` sends the token to the settlement leg again, and its mined form to the hosts once it has a block |
| a member, a host record, a challenge | at its expiry: 1 hour, 1 day, 10 minutes at most | a host stops answering it and drops it, within 10 seconds. `bdns keep` writes each again before then |
| a finding | at its expiry, 1 hour at most | dropped. It is written once and not renewed |

Of two unmined states at one seq, a host keeps the first it admitted. A
mined state replaces an unmined rival. A mined state is never replaced: a
host does not follow a reorganization of the chain it took a proof from.

## 4. Refusal labels

A host refuses a submission for the first rule it breaks and names the
rule with a fixed label. The same labels count in `bdns_refused_total`.
The `bdns` command prints the host's answer after `host URL:`, in one of
two forms:

```text
bdns: refused, <label>: <detail>
bdns: not yet, <label>: <detail>
```

| Form | Meaning | A host answers | Send it again? |
| --- | --- | --- | --- |
| `refused` | final for this object on this topic | a refusal of the object (400) | no: the same bytes are refused again. Publish a corrected state or record |
| `not yet` | the host may admit the same bytes later | "send it again" (503) | yes: `bdns confirm` for a state, `bdns keep` for a record |

### 4.1 Not yet

These read something outside the submission: the host's headers, its
clock, or what else the topic holds.

| Label | The host | Usual cause |
| --- | --- | --- |
| `unmined` | cannot verify a proof against its headers | the host's headers lag the block, or the host and the publisher name different chains |
| `orphan` | does not hold the state before this one | the host missed earlier states; the command brings it level and sends again |
| `no-leaves` | does not hold the state's whole leaves object | the pieces have not arrived, or an earlier state's are gone from the home: `bdns confirm -repiece` |
| `mismatch` | holds pieces that do not join into the object the state commits to | a piece with other bytes holds a place |
| `writer` | sees a leaves piece signed by a key that may not sign the chain's next state | the state that names the new owner has not arrived |
| `full` | holds 256 pieces of the chain that no kept state names, or 16 live findings of the writer | publish the states that name the pieces; wait for findings to lapse |
| `expiry` | sees a record's expiry further ahead of its clock than the kind allows | the writer's clock is ahead of the host's |
| `unnamed` | holds no live member that names what the record is about | a host record or a challenge sent before its member, or after the member lapsed |
| `lapsed`, for a state | sees an unmined state past its `lapse` | the state took longer than `lapse_seconds` to mine; the mined token is admitted |
| `fork`, against an unmined rival | already holds another unmined state at this seq | two states built on one state; the one mined first wins |

### 4.2 Final: what the topic holds

| Label | The host |
| --- | --- |
| `fork`, against a mined rival | holds a mined state at this seq |
| `lapsed`, for a record | sees an attached or host record already past its expiry |
| `held` | already holds a piece at this place, or a record of the same writer, kind and name that expires as late. The command counts a host that answers this as having the record |
| `zone` | carries another chain on this topic |
| `not-bdns` | finds no output that claims a bdns record |
| `unsupported` | sees a retired tag, or an attached record of a kind it does not admit |

### 4.3 Final: the transaction

| Label | What is wrong |
| --- | --- |
| `beef` | not one well-formed BEEF of the shape the kind needs, over its bound, or an output above 2^53 - 1 satoshis |
| `shape` | the outputs claim more than one kind, two tokens, or a carrier is not one input and one output |
| `lock` | an output script is not the canonical one for its key |
| `token-input` | the token does not spend the token before it, or at seq 0 a chain output of the genesis key |
| `anchor` | the first token does not spend the outpoint its state names |
| `continuity` | the state is of another chain, or its seq is not one more |
| `serial` | an origin's serial is not greater than the state before |
| `recovery` | an origin's `recovery` differs from the state before |
| `signature` | a field signature is not strict or does not verify under its signer |
| `script` | an unmined token's input does not unlock the output it spends, under the activation heights of the host's network (`BDNS_NETWORK`) |
| `mineable` | a carrier could be mined |
| `unlock` | a carrier's unlocking script is not one canonical signature |
| `funding` | a carrier does not spend a funding output of its key, or does not carry its value |
| `piece` | a leaves piece is not a piece of its object; on a version 2 host, also an origin's object over 1 MiB |

### 4.4 Final: the record

| Label | What is wrong |
| --- | --- |
| `too-large`, `cbor`, `key-type`, `magic`, `missing`, `type`, `range`, `list` | the record is not a well-formed record of its kind, or a field is absent, of the wrong type, or out of range |
| `label`, `name`, `part`, `data`, `leaf`, `order`, `duplicate` | a name, a record's data, or the leaves object is malformed |
| `scope`, for a malformed scope | a leaf's scope is not empty or 32 bytes that are not all zero. An origin's own leaf with a well-formed scope is section 4.5 |
| `key` | not a canonical compressed public key |
| `genesis`, `id` | the owner at seq 0 is not the genesis key, or the identifier is not the one the genesis key and anchor give |
| `extension` | an extension is malformed |
| `signed` | a signed origin state's keys 19 to 22 are malformed (a DNSKEY not 100 bytes of flags 256 or 257, protocol 3, algorithm 14; none with flags 257), not present together, or disagree with the `signed` extension (spec section 6.1) |
| `member`, `finding`, `challenge` | the body of an attached record is not of its form |
| `soa`, `set`, `nsec`, `rrsig`, `key-tag` | a signatures object is not of its form (spec section 6.1): its SOA, a signed set, an NSEC record, an RRSIG (algorithm 14, the set's type, a 96-byte signature), or a key tag that names no key of the state. The codec's labels: a host does not read the object in this version |
| `address`, `protocol`, `ca`, `account`, `methods`, `location`, `tls` | a field of a host record breaks its rule (section 2.3) |

The command holds every record to the same codec before it signs, so a
record written by `bdns` does not meet these at a host.

### 4.5 Admitted and marked, not refused

A state whose leaves object is the one it commits to, but whose leaves
fail a check, is admitted and kept, so the chain stays whole. It is
marked, counted in `bdns_unrenderable_total`, and not rendered. A host
gives no proof against it. The next state that passes is rendered.

| Label | Check | What the leaves hold |
| --- | --- | --- |
| `scope` | C2 | an origin's own leaf with a scope |
| `renderer-type` | C3 | a leaf of a type the renderer writes (SOA and the DNSSEC types), or of a type that is not zone data; in a signed origin a cut's keys (a DNSKEY leaf of ZSKs of key 19's form at a cut, beside DS of algorithm 14 alone) pass |
| `cname` | C4 | a CNAME at the apex, beside another type, or of more than one record |
| `cut` | C5 | a leaf at or below a delegation, other than its NS, its DS and its glue, and, in a signed origin, its member rule, its binding (`_bweb.<cut>` TXT) and its keys (DNSKEY) |
| `no-name` | C6 | data of a type that names a host with no name in it |
| `member-rule` | C7 | a member rule that is malformed, at a wildcard, or beside an A, AAAA or CNAME |
| `guard` | the guard check | a protected name changed without the guard's signature |

The `bdns` command applies the same checks before it signs and exits 5
with the label, so these marks come from another tool or from a state
signed without the guard. `bdns show` exits 5 on a marked latest state.

A state with a critical extension of a kind the host does not know is
also admitted and marked, and so is every state after it. The one kind
defined is 1, `signed`, of a signed origin state (spec section 6.1). This
version's host knows it: a signed state is checked as any other and is
not marked for the extension. A host's `renderable` does not mean the
signatures were verified (spec section 6.1). This version's renderer
knows kind 1 too, and verifies every signature itself before it serves
a signed state ([render.md](render.md) section 10).

### 4.6 Not a verdict

| Label | Meaning |
| --- | --- |
| `host-config` | a fault of the host: a BEEF bound below its floor, no view of the topic, a previous coin out of range. Counted and logged, and returned as an error, not as a refusal |
| `other` | an error with no label, returned as it is |
| `proof`, `present` | not admission labels: a proof that does not hold, in `bdns prove` (exit 6) |

## 5. What is trusted

| Party | Trusted for | Not trusted for |
| --- | --- | --- |
| an overlay host, by a reader | answering, and answering its latest state. It can withhold a newer state or a record | any content: every token is verified from seq 0, every proof against the reader's headers, every leaf against its state |
| the header source | the chain's block headers. Every proof rests on it | |
| the chain view | whether an output is spent, and finding a transaction or a proof | the proof itself, which is checked against the headers |
| the settlement leg | sending a transaction to be mined | |
| the overlay engine, by the module | running SPV on each BEEF before the module sees it, and showing a topic one submission at a time | |
| the host's clock | `lapse` and record expiries | |
| the host that answers member records, by a renderer | removal: it can withhold a record | admission: each record's signature and expiry are checked by the renderer |
| the local checker, by a renderer | its verdict on each server | |
| the operator's configuration, by a renderer | which domain an origin is, and its genesis key | |
| the home | the wallet, the publisher key derived from it, the pool, and the domain names, which are in no record | |

A read asks one host: the first that answers. Hosts are not compared, so
a reader that must notice a withheld state reads from more than one with
`-host`.

Keys are secp256k1, as compressed public keys of 33 bytes, 66
hexadecimal digits. Record identifiers and leaf hashes are SHA-256. A
guard is a second secp256k1 key. Without a guard, whoever holds the home
can change every name; with one, a protected name needs both. Every NS
and DS record is protected, and so is glue (an A or AAAA record of a
nameserver in the zone, or a wildcard, CNAME or DNAME that answers for
it), so a delegation cannot be moved with the home alone (spec section
5.1). A nameserver named by an absolute name in the zone's own domain is
not glue: an origin does not carry its domain, so its address records
are not protected; name an in-zone nameserver relative to the origin.
Each chain's guard reads its own leaves, so an in-zone nameserver's NS
records and its glue stand in one chain, the origin's own leaves or the
record set's: an origin that answers with them split is not rendered
(spec section 8, C5 rule 9), and the zone stays as it was last rendered.

## 6. Not built

Each of these is a to-do or a seam. None has a date.

### Records and hosts

| Gap | State |
| --- | --- |
| DNSSEC | built: the publisher signs (`bdns sign`, `keep -sign`, `roll`, `key bundle`, `cut`), hosts admit and answer signed states and their signatures objects, and the renderer verifies every RRSIG and serves the publisher's signatures ([render.md](render.md) section 10). Not built: NSEC3, keys of the publisher other than algorithm 14, CDS and CDNSKEY (the DS at the parent is the publisher's to send to the registrar). A child zone signed by several operators (RFC 8901 model 2) is built: the cut's keys carry every operator's ZSK ([render.md](render.md) section 10.1, "Several operators"); they are a protected name. DNSSEC types are never leaves but the cut's keys, the origin's `signing` field stays empty, and a signed chain needs version 3 hosts and renderers first |
| a change of owner | the record rules admit a state that names a new owner, signed by the owner before. The `bdns` command has no command that writes one |
| the recovery key | `-recovery` records the SHA-256 of a key in an origin. A host only checks that it stays the same. Nothing uses it to replace a lost owner key |
| a lost key | a lost wallet cannot write its chains again, and a lost guard key cannot change a protected name or the guard again. Back both up |
| removing a zone | no command retires a chain. Records can be deleted; the chain and its history stay on every host that carries it |
| attached kinds beyond member, finding and challenge | kinds 2, 3, 4, 6 and 7 have numbers assigned (a nameserver advertisement, a render receipt, an objection, a report, an outcome). A host refuses each (`unsupported`) |
| extensions | one kind is defined: 1, `signed`, in an origin state (spec section 6.1). Any other critical kind stops a chain |
| member rules | `grant` and `advert` only, with no admission parameters, and never at a wildcard name |
| types with a name in their data, beyond those in section 2.6 | refused by `bdns set` and `bdns import`: there is no layout for them |
| `$INCLUDE` in a master file | not followed by `bdns import` |
| payment to a host | none. The module has no price and no payment: a host carries the chains its operator lists. What a publisher pays is miner fees ([user-guide.md](user-guide.md) section 13) |
| a host joining a chain late, or one that missed states | by replay, each state's pieces and then its token. A bdns topic is never synchronized as unspent outputs. An overlay engine that runs catch-up repairs a host from its peers through the module's replayer ([configuration.md](configuration.md) section 1, "Ordered replay"); `bdns confirm` does the same from the publisher. A chain's first state comes by replay only to a host with a chain view (`BDNS_CHAIN`) |
| pruning | a host cannot drop a piece it admitted, and keeps every state |
| reorganizations | a host does not follow one: a mined state it admitted is never replaced |
| a host for a network | this repository holds the module and a development host for one machine. A host for a network is an overlay engine that mounts the module |

### The renderer

[render.md](render.md) section 11 has the full list. In short:

| Gap | State |
| --- | --- |
| the control proof | `bdns create` prints the `_bdns.<domain>` TXT record. No renderer looks it up: zones come from the operator's configuration alone |
| comparing hosts | one host is read at a time |
| a member change | rewrites the zone file at the same serial, so a secondary by zone transfer does not see it |
| the serial | can go back when an unmined state is passed over at its `lapse` |
| a refused zone | its files are withdrawn. The renderer attaches no DNS error that says why |
| a configuration change | takes a restart |
| DNS servers tested | Knot DNS and dnsmasq. The zone file is an RFC 1035 master file; other servers are not tested |
| the dnsmasq back end | holds A and AAAA records only, and no wildcard name. Read [render.md](render.md) section 6 before using it on a resolver |

### The command

| Gap | State |
| --- | --- |
| one home on two machines | not supported: the pool and the coin are files, and two copies would spend one output twice |
| listing what a host carries | no command. A read names one chain |
| platforms | release binaries are for Linux and macOS, amd64 and arm64 |
