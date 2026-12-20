# bdns record specification

Status: draft for versions 1 to 3. Nothing here is frozen yet: everything
here freezes when the first token is minted on a chain that is kept.

This file states the records, their encodings, the root a state commits to
and its proofs, then admission (which transactions a host accepts, section
12) and lookup, with the byte form of a proof (section 13).

## 1. Common rules

Every record is a canonical CBOR map with unsigned-integer keys, read with
bcommon's record rules:

1. At most 16 KiB. A leaves piece (section 12.1) and the signatures object
   (section 6.1) have their own bounds.
2. Valid CBOR, a definite-length map, unsigned-integer keys.
3. Key 0 is the record's four-byte magic; the last byte is its version.
4. Then each defined key in key order: present (or, for a key its table
   marks optional, absent), of its type, within its own rule. A record is
   refused for the first rule it breaks, with a fixed label
   (`zonerec.Reason`).
5. Then, in a state record, the rules that join keys, in this order: `owner`
   equals `genesis` at `seq` 0 (label `genesis`), then `id` is the
   identifier section 7 gives (label `id`), then, in an origin state, the
   signed rule of section 6.1 (label `signed`).
6. Keys above the last a version defines are preserved verbatim and ignored.

One record has one encoding: an encoder refuses what the decoder refuses,
and whatever the decoder accepts re-encodes to the same bytes.

**Adding a key.** A later version adds a key to a record only above the
record's last key, and only as optional: absent from every record an
earlier version wrote. So a record an earlier version wrote decodes, and
re-encodes to its own bytes, and an earlier reader reads a later record as
its own, preserving and ignoring the new keys (rule 6). Version 2 adds the
record set state's keys 13 and 14 and the origin state's keys 17 and 18
this way (section 5.1): version 1 states are on a chain already. Version 3
adds the origin state's keys 19 to 22 the same way (section 6.1), and
version 4 the host record's key 10 (section 10). The member
body (section 9) and the host record's key 9 (section 10) are amendments,
not additions: no host has admitted either record, so none is kept
anywhere.

| Record | Magic | Carried as | Signed by |
| --- | --- | --- | --- |
| Record set state | `bdr` 0x01 | a chain token | the record set's owner |
| Origin state | `bdo` 0x01 | a chain token | the origin's owner |
| Attached record | `bda` 0x01 | a carrier (section 12.7) | its writer |
| Host record | `bdh` 0x01 | a carrier (section 12.7) | the host |
| Leaves piece (section 12.1) | `bdl` 0x01 | a carrier | its writer |
| Signatures object (section 6.1) | `bds` 0x01 | leaves pieces | its RRSIGs, by the zone's DNSSEC keys |

A key is a canonical compressed secp256k1 public key, 33 bytes, never the
`anyone` key. A time is seconds since the Unix epoch, 1 to 2^53 - 1. A
`seq` and an extension's `kind` are at most 2^53 - 1.

**Ascending** means the bytewise order of the raw values (a byte string's
bytes, a text string's UTF-8 bytes), a shorter value first when it is the
start of a longer one. The one exception is a leaf's record data (section
4), which ascends by its encoded bytes.

## 2. Names

A **label** is a CBOR text string of 1 to 63 bytes of lower-case letters,
digits, hyphen and underscore, or the single byte `*`. `*` is allowed only
as the first label of a name, wherever the name stands: a leaf's name, an
attached record's name, or a name in record data.

A name is a CBOR array of labels, leftmost first.

A **relative name** is a name whose wire length (its labels and their
length bytes, no root byte) is at most 200 bytes. The empty array is the
origin itself (the apex). A relative name never ends in the origin's own
labels by intent: the origin is not known to a record.

An **absolute name** is the same array form, read as a full domain name. Its
wire length with the root byte is at most 255 bytes. The empty array is the
root.

## 3. Record data

A resource record's data is a CBOR array of 1 to 16 **parts**. A part is
either:

- a byte string of 1 to 4,096 bytes: wire-format bytes, copied as they are;
- an array `[form, name]`: `form` is 0 for a name relative to the origin
  and 1 for an absolute name, and `name` is a name of section 2.

Two byte-string parts are never adjacent (an encoder joins them). The wire
form of the data is the parts in order, each name written uncompressed with
its root byte, with the origin's labels appended when `form` is 0.

A name is always written as one name part: a byte part never carries a
name or a piece of one. This is a tool's rule. Nothing can check it, since
the codec does not know record types.

The rules about types are the checks' (section 8), not the codec's.

## 4. Leaves, the root, and proofs

A **leaf** is one record set in the DNS sense: every record of one name
and type. It is the canonical CBOR array

```text
[ name, type, ttl, data, scope ]
```

| Item | Type | Rule |
| --- | --- | --- |
| name | relative name | section 2 |
| type | unsigned | 1 to 65,535 |
| ttl | unsigned | 0 to 2,147,483,647 |
| data | array | 1 to 64 record data values (section 3), distinct, in ascending order of their encoded bytes |
| scope | byte string | empty, or the 32-byte identifier of the one origin this leaf stands under; 32 zero bytes are refused |

A leaf encodes to at most 16 KiB.

**Leaf key.** The bytes: for each label from the last to the first, the
label's bytes then one zero byte; then one more zero byte; then the type as
two big-endian bytes; then the scope, or 32 zero bytes when it is empty.
Leaves are ordered by their keys as byte strings, and no two leaves of a
state share a key.

No label holds a zero byte, so this order of names is RFC 4034 section
6.1's canonical order: a renderer's NSEC chain follows the leaves. The
**name prefix** of a name is its key without the type and the scope; a leaf
is at a name exactly when its key starts with the name's prefix.

**Root.** RFC 6962 over the leaves in key order, each leaf's hash being
`commit.HashLeaf` of its encoding (bcommon `commit`). The root of no
leaves is RFC 6962's empty root, SHA-256 of the empty string.

**Proof of presence.** The leaf, its index, the state's `count`, and the
RFC 6962 audit path. A verifier recomputes the root. A proof is checked
against the `count` of a signed state: the root alone does not fix the
count. The byte form of a proof is section 13's, written with the
lookup service.

**Proof of absence** of a key `k`, against a state with `count` leaves:

| Case | Proof |
| --- | --- |
| `count` is 0 | nothing; the root is the empty root |
| `k` sorts before every leaf | leaf 0 with its path, and its key is greater than `k` |
| `k` sorts after every leaf | leaf `count - 1` with its path, and its key is less than `k` |
| otherwise | leaves `i` and `i + 1` with their paths, and key `i` < `k` < key `i + 1` |

"No record of any type at a name" is the absence of every key with that
name prefix: the same proof, with the two neighbors' keys on either side
of the prefix range.

### 4.1 The member rule leaf

A **member rule** decides which members (section 9) a name answers. It is
a leaf of type 65,534, the last of RFC 6895's private-use types (65,280 to
65,534), at that name: in the root and the proofs like any leaf, and
scoped like any leaf, so one record set may grant one origin keys it does
not grant another (section 6). It is not a DNS record, and a renderer
never writes it as one. A zone keeps its own private-use data under the
other types of that range: a leaf of type 65,534 is a member rule or is
refused by C7.

| Item | Rule |
| --- | --- |
| name | no wildcard label |
| ttl | 0 |
| data | exactly one record of exactly one byte part: the rule's byte, then what the rule names |

| Rule | Byte | Keys after the byte | A member at the name is admitted when |
| --- | --- | --- | --- |
| `grant` | 1 | 1 to 64 keys (section 1), 33 bytes each, distinct, ascending | its writer is one of the keys |
| `grant`, naming an organization | 4 | the length of a borg organization's hall in one byte, the hall identifier (borg docs/spec.md, 12 to 42 bytes), the organization's origin (36 bytes: the outpoint its chain began on, a txid in hash byte order then the index as four bytes little endian), then 0 to 64 keys as for byte 1 | its writer is one of the keys, or holds the permission below in the organization now (the renderer's read) |
| `advert` | 2 | none | it is a live bweb serving advertisement for the site the name is bound to (the renderer's rule) |

Both grant forms are the `grant` rule: byte 4 adds an organization, named
`[hall, origin]` as borg version 2 names one, to the keys. Byte 3, which
named an organization by its identity key (borg version 1), is retired: a
leaf with it is refused. The permission a writer must hold is the borg permission
`bdns/write/<domain>/<name>` (borg docs/spec.md section 5A.2), where
`<domain>` is the zone's domain and `<name>` the rule's owner name in
full, both in lower case with no final dot; at the apex the two are the
same. An organization may grant `bdns/write/<domain>/*` for every name of
the zone. A name whose permission is longer than borg's 192 byte resource
admits no writer through the organization. The organization is the owner's
choice, made in the leaf; who holds the permission is the organization's,
read by each renderer for itself (render.md section 5.6). Admission does
not read it, so it stays a function of the chains.

A name with no member rule answers no member. A name with a member rule
has no A, AAAA or CNAME leaf beside it (check C7, section 8): its
addresses are its members' or fixed, never both.

Why a leaf of a private type, not a leaf form of its own: the leaf array,
its key, the root, the proofs, the leaves object and check C1 stay what
version 1 wrote, so a version 1 host still admits a state that carries a
member rule and proves it present or absent. A new leaf form would change
how the leaves object decodes, and a version 1 host would refuse every
such state at C1, which would stop the chain on it.

## 5. Record set state

Magic `bdr` 0x01. Last key 14. Keys 13 and 14 are optional (section 1,
"Adding a key"): a state with neither names no guard.

| Key | Field | Type | Rule |
| --- | --- | --- | --- |
| 1 | id | 32 bytes | section 7; the same in every state of a chain |
| 2 | seq | unsigned | 0 for the first state, then one more each state; at most 2^53 - 1 |
| 3 | genesis | key | the owner at `seq` 0; the same in every state |
| 4 | owner | key | who signs this state. Equal to `genesis` at `seq` 0 |
| 5 | anchor | 36 bytes | the outpoint the first state spent: txid in hash byte order, then `uint32be(vout)`; the same in every state |
| 6 | root | 32 bytes | section 4 |
| 7 | count | unsigned | number of leaves, 0 to 1,048,576 |
| 8 | data | 32 bytes | SHA-256 of the leaves object (below) |
| 9 | size | unsigned | bytes of the leaves object, 1 to 16,777,216 |
| 10 | accepts | array of 32 bytes | 0 to 64 commitments to origins (section 6), distinct, ascending |
| 11 | extensions | array | 0 to 8 extensions (below) |
| 12 | lapse | time | an unmined state is not believed after this |
| 13 | guard | key, optional | the second key, from this state on (section 5.1) |
| 14 | guard signature | byte string, optional | 1 to 72 bytes: the field signature of the guard of the state before (section 5.1) |

**The leaves object** is the canonical CBOR array of the state's leaves in
key order. It travels beside the token, not in it, cut into leaves pieces
(section 12.1). `data` and `size` commit to its bytes, `root` and `count` to
its leaves.

**An extension** is the array `[kind, critical, body]`: `kind` unsigned,
`critical` a boolean, `body` a byte string of at most 1,024 bytes.
Extensions are distinct by kind and ascending by kind. Version 3 defines
one kind, 1 (`signed`), for an origin state alone (section 6.1); in a
record set state no version defines a kind. A reader that meets a kind it does not know with `critical` true
stops rendering that chain at that state, and at every state after it
(section 12.4), and says so; with `critical` false it ignores the
extension.

**A change of owner** is a state whose `owner` differs from the previous
state's, signed by the previous owner's key.

### 5.1 The guard

A state that names a `guard` makes some names **protected**: a later state
that changes one needs the guard's field signature as well as the owner's.
A thief of the owner's key alone then cannot move a name to his own site or
servers. Record set and origin states each have a guard, over their own
leaves. An origin's own leaves win over the record set's (section 6), so a
publisher that protects a name sets a guard on both. An in-zone nameserver
and its glue stand in one chain (section 8, C5 rule 9), so that chain's
guard covers both: a thief of the other chain's key alone who writes an
address for it holds the zone as it was last rendered, and cannot move
it.

**Protected names.** A leaf is protected when it is:

- at a name whose first label is a registered binding label (`_bweb`,
  `_bdns`, `_overlay`, `_trust`, and every label bcommon's binding
  registry adds: section 11), of any type;
- of type CAA (257);
- a member rule (section 4.1);
- of type NS (2), DS (43) or DNSKEY (48), at the apex or at any name
  below it;
- at a wildcard name, of any type, and of type DNAME (39) at any name:
  a wildcard can answer for a binding name that has no leaf of its own
  (a TXT directly, a CNAME by sending the reader elsewhere), and a DNAME
  answers for every name below it;
- glue: a leaf that can answer for the address of a nameserver in the
  zone (below).

Why every NS and DS: they are a zone's delegation, the apex's and each
cut's. In a signed origin a member rule stands at a cut (section 8, C5
rule 6) and its members are the child zone's, so moving the cut's NS or
DS moves the guarded name to other servers; a thief of the owner's key
alone could do so and sign it with the ZSK the same wallet derives. In
an unsigned zone a cut's NS moves every name under it the same way. A
DNSKEY leaf stands only at a cut, as the cut's keys (section 8, C5 rule
8), and every operator's server keeps them in its DNSKEY set: a thief who
added a ZSK of his own there could sign the child zone's answers.

**Glue.** A nameserver is in the zone when a record of an NS leaf, at
the apex or at a cut, is a single name part relative to the origin
(`form` 0), as in section 8, C5 rule 3; call its name G. A nameserver
written as an absolute name is not (C5 rule 4). Then a leaf is glue, and
protected, when it is:

- of type A (1), AAAA (28) or CNAME (5) at G, or at a wildcard name
  `*.P` where P is an ancestor of G (G less one or more first labels,
  the apex included), which answers for G when G has no leaf of its own;
- of type DNAME (39) at an ancestor of G, which answers for every name
  below it.

Changing glue moves a delegation as surely as changing its NS: the NS
still names G, and G's address is the thief's. Which names are G
depends on the NS leaves, so for a change the NS leaves of both states,
the guarded state before and the new one, name glue. The NS leaves are
protected themselves, so the two states name the same nameservers unless
the change is protected anyway; reading both only names, in a refusal,
the glue an NS change leaves behind. An A leaf at a name no NS record
names is not glue, and an NS that later names it is a protected change.
A leaf's scope is not read: glue is matched by name alone.

Version 3 protects these and no more. Release 0.18.0 protects every
registered binding label, every wildcard leaf and every DNAME (earlier
releases: a TXT at a wildcard, and a DNAME only as glue); earlier releases protected `_bweb` alone, so a
change of another binding without the guard's signature is admitted by
them and refused from 0.18.0 (a host and a renderer upgrade together).
Release 0.16.1 protected every NS
and DS and glue but not DNSKEY, which no earlier release let stand as a
leaf; releases 0.15.1 to 0.16.0 protected every NS and DS but not glue;
version 2, and version 3 in release 0.15.0, protected NS at the apex
alone. A host of those releases admits a change of glue, or refuses the
cut's keys (C3), so every host is upgraded. Release 0.16.4 adds C5 rule
9; a renderer before it renders glue written in the other chain from its
NS.
This is a stricter admission rule inside version 3, not a new version.
More protected names would be a later version's, written on the chain,
so that the check stays a function of the chain alone.

**A protected change.** A state changes a protected name when its
protected leaves, encoded and in key order, are not byte for byte those of
the guarded state before it (below), glue read from the NS leaves of
both, or when its `guard` is not that state's: named, changed or
dropped. So the guard protects itself.

**The guarded state before** a state is the latest earlier state of the
chain that neither the guard check nor checks C2 to C7 (section 12.2, rule
16) marked; at `seq` 1 and later it is the state before unless that one was
marked. Its `guard` is the one that
counts, never the guard of the last state a node rendered, so every node
decides alike. A marked state is never the reference: a thief who writes a
state without the signature, then another that changes nothing beside it,
is marked twice. Nor is a state with a critical extension of a kind the
host does not know: neither check reads its leaves (section 12.4), so its
protected leaves cannot be read either.

**The signature.** Key 14 is the strict low-S DER signature, under
`derive(guard, "guard")` of the chain's own protocol (section 7), the
`guard` being the guarded state before's, over

```text
SHA-256(tag || record' || spent outpoint)
```

where `record'` is the state record without key 14 (key 18 for an origin),
the same canonical map less that one pair, and the spent outpoint is the
token's (section 7). The owner's token signature covers the record with
key 14. So a guard's signature is good for one state at one place in the
chain.

**The check** (`zonerec.CheckGuard`) is a function of the state, the
guarded state before (none at `seq` 0), their leaves and the outpoint the
token spends. It marks the state, label `guard`, when:

1. the state carries a guard signature and the guarded state before names
   no guard, or there is none;
2. the state carries a guard signature that is not strict low-S DER or does
   not verify as above;
3. the state carries no guard signature, the guarded state before names a
   guard, and the state makes a protected change.

Otherwise it passes, a verified signature on a state that changes nothing
protected included. A marked state is admitted and not rendered (section
12.2, rule 17): the token is on chain whatever a host decides, and the
chain goes on through it.

## 6. Origin state

Magic `bdo` 0x01. Last key 22. Keys 17 and 18 are optional, as a record
set's keys 13 and 14. Keys 19 to 22 are optional and present together, in
a signed origin state (section 6.1).

| Key | Field | Type | Rule |
| --- | --- | --- | --- |
| 1 | id | 32 bytes | section 7 |
| 2 | seq | unsigned | as section 5 |
| 3 | genesis | key | as section 5 |
| 4 | owner | key | as section 5 |
| 5 | anchor | 36 bytes | as section 5 |
| 6 | base | 32 bytes | the identifier of the record set this origin answers with |
| 7 | secret | 32 bytes | opens the record set's commitment to this origin |
| 8 | serial | unsigned | the SOA serial, 1 to 4,294,967,295; greater than the previous state's. A chain at the maximum serial cannot advance: a new origin is made |
| 9 | root | 32 bytes | over this origin's own leaves, section 4 |
| 10 | count | unsigned | 0 to 4,096 |
| 11 | data | 32 bytes | SHA-256 of this origin's leaves object |
| 12 | size | unsigned | 1 to 1,048,576 |
| 13 | recovery | byte string | empty, or 32 bytes: SHA-256 of a key that may replace a lost owner key. The same in every state |
| 14 | signing | array of byte strings | empty in every version: the zone's signing keys are key 19 (section 6.1) |
| 15 | extensions | array | as section 5 |
| 16 | lapse | time | as section 5 |
| 17 | guard | key, optional | as section 5's key 13 |
| 18 | guard signature | byte string, optional | as section 5's key 14, over the record without key 18 |
| 19 | dnskeys | array of byte strings, optional | section 6.1 |
| 20 | sigs | 32 bytes, optional | section 6.1 |
| 21 | sigsize | unsigned, optional | section 6.1 |
| 22 | covers | 36 bytes, optional | section 6.1 |

An origin's own leaves carry an empty `scope`: they stand under this origin
by being in it (check C2, section 8).

**The commitment** a record set lists for an origin is

```text
SHA-256("bdns origin commitment v1" || origin identifier || secret)
```

An origin answers with a record set only while the record set's latest
state lists that commitment. A record set may list values that open to no
origin.

**What an origin answers.** The record set's leaves with an empty scope,
then its leaves with this origin's identifier as scope, then this origin's
own leaves. Of leaves of the same name and type, the later in that list
wins: a scoped leaf over an unscoped one, and the origin's own over both.
The leaf that wins replaces the other whole; records are not merged.

Checks C3 to C7 (section 8) hold over each state alone and over what an
origin answers, read as one zone whatever scope a leaf was written with. An
origin whose answer breaks one is not rendered, and the renderer says so.

A leaf whose name, or a name in its data, would pass 255 bytes on the wire
under an origin's domain is not answered under that origin, and the
renderer reports it.

**The rendered serial.** The SOA serial a renderer writes is the origin
state's `serial` plus the record set state's `seq`, the two states being
the ones rendered. Every renderer computes it the same way, and it rises
with either chain: a new origin state raises `serial`, a new record set
state raises `seq`. A renderer that goes back to an earlier state, because
an unmined state passed its `lapse` (section 12.3), writes that state's
lower serial. A sum over 4,294,967,295 is not rendered, and the renderer
says so.

An origin does not carry its domain. A node learns the domain from its
operator's configuration or from the control proof (section 11).

### 6.1 Signed origin states

Version 3. A **signed origin state** carries the zone's DNSSEC signing
keys and a commitment to the signatures over what it answers, so a reader
can check that a server's answer is the publisher's. The signing key stays
outside the chain; the chain names the public keys and fixes which
signatures belong to which state. Every key is ECDSA P-384, DNSSEC
algorithm 14 (RFC 6605).

**Where the keys go.** Key 14 stays empty in every version. A version 2
decoder refuses a non-empty key 14, so a state that filled it would be
refused by every host not yet upgraded, and the chain would stop there on
those hosts instead of staying whole (section 12.4). The keys are added
above the last key, optional (section 1, "Adding a key"):

| Key | Field | Type | Rule |
| --- | --- | --- | --- |
| 19 | dnskeys | array of byte strings, optional | 1 to 4 DNSKEY RDATA (RFC 4034 section 2.1), distinct, ascending: flags 256 or 257, protocol 3, algorithm 14 (ECDSA P-384), a 96-byte key; 100 bytes each. At least one has flag 257 (label `signed`; more than 4, `list`) |
| 20 | sigs | 32 bytes, optional | SHA-256 of the signatures object (below) |
| 21 | sigsize | unsigned, optional | bytes of the signatures object, 1 to 16,777,216 |
| 22 | covers | 36 bytes, optional | the outpoint of the record set state whose answer was signed: txid in hash byte order, then `uint32be(vout)` |

**The signed rule** (label `signed`), the last rule that joins keys
(section 1, rule 5): keys 19 to 22 are present together or not at all; a
state that has them carries an extension of kind 1, `signed`, critical,
with an empty body; and a state that has an extension of kind 1 has the
keys. A reader that does not know kind 1 stops rendering the chain at that
state (section 12.4), so it never serves the zone unsigned under a DS, and
every host, of any version, still admits and keeps the state. A host or
renderer that knows kind 1 applies rules 15 to 17 of section 12.2 to a
signed state as to any other, with C5 as below. The code is
`zonerec.DecodeOrigin`; `zonerec.Origin.SetDNSSEC` writes the keys and the
extension together.

**A host's `renderable` is not "safe to serve".** A host of this version
knows kind 1: it marks a signed state `renderable` when checks C2 to C7
and the guard check pass, and answers `proof` from the state's leaves
alone. It does not need, decode or verify the signatures object. So a
host's `renderable` means the state is admitted for the chain and its
leaves pass their checks, nothing more. A consumer that serves the zone
(the renderer) verifies the signatures object itself (below, "What a
renderer checks") and does not serve a signed state on a host's word.

The decoder holds key 19 to its form only: that a key is a point of P-384
is the renderer's to find, when an RRSIG does not verify under it.

**At a cut** (check C5, section 8). In a signed origin, NS and DS leaves at
a cut's own name are the delegation of a child zone, and a member rule at
that name is let through: its members are the child zone's (render.md).
So is a TXT leaf at `_bweb.<cut>`, the binding of the cut's name (section
11), one label below the cut: a renderer reads it for the child zone and
never serves it in the parent, and a signer does not sign it there. No
other leaf below a cut is let through. Nor is a DNSKEY leaf at the cut,
but the cut's keys (below).
"In a signed origin" is the origin state's own leaves when the state is
signed (`zonerec.Origin.Check`), and what a signed origin answers
(`zonerec.Origin.Answer`). A record set state does not know which origins
answer with it, so its own leaves are checked by version 2's C5, and a
member rule at a cut in a record set is refused there (`cut`): a publisher
writes the cut and its member rule in the signed origin's own leaves.
Under a guard the cut's NS and DS leaves, its keys and its glue are
protected names (section 5.1), as its member rule and binding are.

**Several operators** (RFC 8901 model 2). A child zone carried by several
operators is signed by each operator's server with keys of its own, each
with a KSK and a ZSK of its own: no operator signs with a combined key
(CSK). The cut's DS leaf names every operator's KSK, and the **cut's
keys**, a DNSKEY leaf at the cut's own name (section 8, C5 rule 8), name
every operator's ZSK: its active one and any it has published ahead of a
roll. Each renderer writes the cut's keys into the child zone's apex
DNSKEY set, and each operator's server keeps them beside its own keys and
signs the set with its own KSK (render.md section 10.1). So every
operator's DNSKEY set holds every operator's ZSK, and a resolver that
holds any one of them validates any operator's answers. Every operator
signs with algorithm 14, and the cut's DS are of algorithm 14 alone: a
key of another algorithm in a DNSKEY set would ask that operator to sign
every set with it too, and a DS of another algorithm would ask every
operator to sign its DNSKEY set with it (RFC 4035 section 2.2). The cut's
keys are 1 to 64 records, a leaf's bound. This is a check of version 3,
not a new version: a host of release 0.16.1 or before marks a state with
the cut's keys `renderer-type`, so its guard reference (section 5.1)
differs from an upgraded host's, and every host that carries a signed
origin is upgraded before the cut's keys are first published.

**The signatures object** is a record (section 1), magic `bds` 0x01, last
key 4, read by section 1's rules with a bound of 16,777,216 bytes in place
of 16 KiB. It travels beside the token, as a leaves object does, cut into
leaves pieces (section 12.1) whose `data` and `size` are keys 20 and 21.
The code is `zonerec.DecodeSigs`.

| Key | Field | Type | Rule |
| --- | --- | --- | --- |
| 1 | serial | unsigned | 1 to 4,294,967,295: the rendered SOA serial it was made for (section 6), the origin state's `serial` plus the covered state's `seq` |
| 2 | soa | array | `[mname, rname, refresh, retry, expire, minimum, ttl]`: `mname` and `rname` absolute names (section 2); the five numbers unsigned 32-bit, 0 to 4,294,967,295, with their RFC 1035 meaning (label `soa`). The renderer writes this SOA and ignores its operator's |
| 3 | sets | array | the signed record sets, each `[name, type, rrsigs]`: `name` a relative name (section 2); `type` 1 to 65,535, not RRSIG (46) or NSEC (47) (label `set`); `rrsigs` 1 to 4 RRSIGs (below), distinct, ascending (label `rrsig`). In RFC 4034 canonical order: ascending by the name's prefix (section 4), then by type (label `order`), no two of one name and type (label `duplicate`) |
| 4 | denial | array | the NSEC records, each `[name, nsec, rrsigs]`: `name` a relative name; `nsec` NSEC RDATA (below) (label `nsec`); `rrsigs` as in `sets`, over type NSEC. Ascending by the name's prefix, one for each name (labels `order`, `duplicate`) |

Names in `sets` and `denial` are relative names, the form of a leaf's
name: one name codec and one check read both, and the renderer joins the
zone's domain, as it does for leaves. No bound applies to the number of
sets or NSEC records beyond the object's bytes. RRSIG is never signed, and
NSEC records are the denial's, so neither type is a set.

**An RRSIG** is RFC 4034 section 3.1 RDATA: the type covered, which is the
set's type (NSEC in `denial`); algorithm 14; labels; original TTL;
expiration; inception; key tag; the signer's name, uncompressed; then the
96-byte P-384 signature, r then s (RFC 6605). **NSEC RDATA** is RFC 4034
section 4.1's: the next domain name, uncompressed, then one or more type
bitmap windows in ascending window order, each of 1 to 32 bytes whose last
byte is not zero.

**Held to its state** (`zonerec.Origin.CheckSigs`): the object is `sigsize`
bytes and hashes to `sigs` (label `mismatch`); it decodes as above, with
its labels; and every RRSIG's key tag (RFC 4034 appendix B) is the tag of a
key of key 19 (label `key-tag`). These are checks of form. That a signature
verifies, and that `serial` is the covered state's, are the renderer's
(below).

**Its bound.** 16,777,216 bytes, in at most 128 pieces: the leaves
piece's form and cutting (section 12.1), and 16,777,216 / 131,072 is 128.
It is a record set's bound for its leaves object, the greatest a piece's
`size` names (key 6), so a zone's signatures are held to no smaller bound
than its records. Signatures and NSEC records run several times the
record bytes they cover: about 130 bytes for each P-384 RRSIG, and an NSEC
record with its own RRSIG for each name. The bound is set at its greatest
now: raising it later would make older hosts refuse new states,
whose pieces they would refuse (section 12.1).

**Hosting.** A host admits the object's pieces by the leaves piece's rules
(section 12.2) and holds them as it holds leaves pieces (section 12.5). A
piece does not say which of its state's objects it carries: an origin's
piece is held to the greater bound, 16,777,216 bytes, a record set's. A
kept signed state names its signatures object as it names its leaves
object, so the object's pieces stop counting against the pieces no kept
state names (section 12.2, rule 12).

**A signed chain needs version 3 hosts.** Every host that carries an
origin is upgraded to version 3 before a signed state of it is published.
A version 2 host admits a signed state, as section 12.4 says, and stops
rendering the chain there, but it does not read keys 20 and 21, so no kept
state names the signatures object's pieces there. They stay loose on that
host and count against its 256 (section 12.2, rule 12): after a few signed
states the host refuses the writer's next pieces (`full`), then the states
that need them (`no-leaves`), and every later state as `orphan`. A piece of
an object over 1,048,576 bytes it refuses at once (`piece`). The chain
stops on that host for good. Nothing on the wire changes for version 2
hosts; the cure is the upgrade.

**What a renderer checks** (render.md): every RRSIG verifies under a key of
key 19 over the record set it renders for the covered state; the SOA set
and the DNSKEY set are among the signed sets; a set it renders that has no
RRSIG, or an RRSIG it cannot verify, marks the origin state, label
`dnssec`, and it is not rendered. Until the next signed state arrives the
renderer answers the covered state whole, never a later record set state
unsigned. A signed state never names a serial below the one before it.

**Data a server would refuse.** A record set whose data is not well formed
for its type, for a type the renderer knows, is left out of what is written
for a DNS server, and the renderer reports it: a server refuses a whole zone
file for one such record. This is a renderer's rule, not an admission rule,
and two renderers that know different types can differ on it. A publisher's
tool refuses to write such data, so a difference needs a writer that went
around the tool.

## 7. Identifiers, derivations, tags, topics

| What | Value |
| --- | --- |
| Record set identifier | `SHA-256("bdns record set id v1" \|\| genesis \|\| anchor)`, the anchor being key 5's 36 bytes |
| Origin identifier | `SHA-256("bdns origin id v1" \|\| genesis \|\| anchor)` |
| BRC-43 protocol, record set | `[1, "bdns records"]` |
| BRC-43 protocol, origin | `[1, "bdns origin"]` |
| BRC-43 protocol, attached and host records | `[1, "bdns member"]` |
| Token lock and field signature | key id `state` |
| The outputs of the tree that pays for a chain's first token | key id `chain` |
| Attached record carrier lock and field signature, and the trees that fund them, under `[1, "bdns member"]` | key id `attach` |
| Host record carrier lock and field signature, and the trees that fund them, under `[1, "bdns member"]` | key id `host` |
| A guard's field signature (section 5.1), under the chain's own protocol | key id `guard` |
| Leaves piece carrier lock and field signature, and the trees that fund them, under the chain's own protocol | key id `leaves` |
| Record set token tag | `62 64 01` (`"bd"` 0x01) |
| Funding-output tag | `62 64 02` |
| Origin token tag | `62 64 03` |
| Retired: an attached record tag, never written (section 12) | `62 64 04` |
| Retired: a host record tag, never written (section 12) | `62 64 05` |

Derivations are BRC-42 with BRC-43's `anyone` counterparty, as in bstore
and bweb.

**Token.** A transaction with exactly one claiming output of 1 satoshi:

```text
<derive(owner, "state")> OP_CHECKSIG <tag> <state record> <signature> OP_2DROP OP_DROP
```

The lock is always the state's own `owner`'s. The signature is the signer's
strict low-S DER signature over

```text
SHA-256(tag || record || spent outpoint)
```

under the signer's `state` key, the spent outpoint being the one the token
spends, as 36 bytes: the txid in hash byte order, then `uint32be(vout)`. It
is the previous token's outpoint, or `anchor` at `seq` 0. So a signature is
good for one place in the chain: the output copied into a transaction that
spends anything else does not verify. The signer is `owner`, so that key is the locking key, except
at a change of owner, where the signer is the previous state's owner and the
key is `derive(previous owner, "state")`. A
token at `seq` > 0 spends the token at `seq - 1`. A token at `seq` 0 spends
exactly one output of the owner's chain tree, and `anchor` is that
outpoint.

**Topic.** `tm_bdns_<z>`, where `<z>` is the first 16 bytes of the
identifier read as a big-endian number and written in base 26 with the
digits `a` to `z`, padded on the left with `a` to 28 letters. The lookup
service is `ls_bdns`.

## 8. Checks a tool and a renderer apply

These are not the codec's. They are a pure function of a state and its
leaves object. They run in number order, each over all the leaves in key
order, and the first refusal is the result.

| Who | Fails C1 | Fails one of C2 to C7 |
| --- | --- | --- |
| a tool that publishes | signs nothing | signs nothing |
| a host (section 12.2) | refuses the state | admits and keeps it, marked not renderable |
| a renderer or a reader | does not verify | does not render it; the chain goes on through it |

| # | Label | Refused |
| --- | --- | --- |
| C1 | `mismatch`, or the decoder's own | a leaves object that is not `size` bytes or does not hash to `data` (`mismatch`); then one that does not decode as section 5's leaves object within the state's bounds (the decoder's label); then one that does not hold `count` leaves under `root` (`mismatch`) |
| C2 | `scope` | in an origin state, a leaf with a non-empty scope |
| C3 | `renderer-type` | a leaf of type SOA (6) or of a DNSSEC type (RRSIG 46, NSEC 47, DNSKEY 48, NSEC3 50, NSEC3PARAM 51): a renderer writes these, but a cut's keys in a signed origin (C5 rule 8). Also OPT 41, CDS 59, CDNSKEY 60, TKEY 249, TSIG 250 and 251 to 255: these are not zone data |
| C4 | `cname` | a leaf of type CNAME (5) at the apex; one that holds more than one record; one at a name that has a leaf of another type under the same scope |
| C5 | `cut` | a leaf at or below a name, other than the apex, that has a leaf of type NS (2), but for the exceptions below |
| C6 | `no-name` | a leaf of type NS, CNAME, MX (15), PTR (12), SRV (33), DNAME (39), SVCB (64) or HTTPS (65) with a record whose data holds no name part |
| C7 | `member-rule` | a member rule leaf (type 65,534) not of section 4.1's form; or one at a name that has an A, AAAA or CNAME leaf under the same scope |

**C5 in full.** An NS leaf off the apex is a cut.

1. A cut cuts every leaf an origin could answer beside it: a leaf of the
   same scope, and any leaf when either scope is empty.
2. NS leaves at the cut's own name are let through, and so is DS (43) at
   the cut's own name; both are protected (section 5.1). DS below the cut
   is refused.
3. An A or AAAA leaf at or below the cut is let through only as glue: a
   record of the cut's NS leaf is a single name part, relative to the
   origin (`form` 0), equal to the leaf's name. Under a guard, glue is
   protected (section 5.1).
4. A nameserver written as an absolute name has no glue here: an origin
   does not carry its domain, so the name cannot be known to be in it.
5. An NS leaf below a cut is refused.
6. In a signed origin (section 6.1), a member rule leaf at the cut's own
   name is let through. Under a guard the cut's NS and DS leaves and
   its glue are protected names (section 5.1), as its member rule is.
7. In a signed origin, a TXT leaf at `_bweb.<cut>`, one label below the
   cut, is let through: it is the binding of the cut's name (section 11),
   the child zone's. A renderer never serves it in the parent zone and a
   signer never signs it there. Any other type at `_bweb.<cut>`, and any
   `_bweb` name deeper below the cut, is refused.
8. In a signed origin, a DNSKEY (48) leaf at the cut's own name, every
   record a ZSK of section 6.1's key 19 form (flags 256, protocol 3,
   algorithm 14, a 96-byte P-384 key), beside a DS leaf at that name every
   record of which is of algorithm 14, passes C3 and is let through: the
   **cut's keys**, every operator's ZSK that each operator's copy of the
   child zone carries (section 6.1, "Several operators"). A renderer never
   serves it in the parent zone and a signer never signs it there. A
   DNSKEY leaf anywhere else, with a record of another form, beside no DS
   or a DS of another algorithm, or in an unsigned origin is refused by
   C3. It is protected (section 5.1).
9. Over what an origin answers (section 6), a nameserver in the zone
   (section 5.1, "Glue"), G, stands in one chain: the NS leaves that name
   G are all the origin's own or all the record set's, and so is every
   leaf that can answer for G's address, an A, AAAA or CNAME leaf at G,
   one at a wildcard name `*.P` (P an ancestor of G) while G has no leaf
   of its own, or a DNAME leaf at an ancestor of G. Each chain's guard
   reads its own leaves alone, so glue in the other chain from its NS
   would be guarded by neither. A state alone is one chain, so the rule
   reads only what an origin answers (`zonerec.Answer`).

Over what an origin answers (section 6), C3 to C7 are applied with every
leaf read as of one scope.

The guard check (section 5.1) is not one of these: it reads two states.

## 9. Attached record

Magic `bda` 0x01. Last key 6. It rides a carrier on the topic of the zone
it attaches to (section 12.7). Version 1 admits no kind; version 2 admits
member, finding and challenge.

| Key | Field | Type | Rule |
| --- | --- | --- | --- |
| 1 | zone | 32 bytes | the identifier of the record set or origin it attaches to |
| 2 | kind | unsigned | 1 to 65,535. Assigned: 1 member; 2 nameserver advertisement; 3 render receipt; 4 objection; 5 finding; 6 report; 7 outcome; 8 challenge |
| 3 | writer | key | who signs it |
| 4 | name | relative name | the name it is about; the empty name for the zone |
| 5 | expiry | time | not believed after this; when admitted, at most the kind's bound past the host's clock (below) |
| 6 | body | byte string | at most 8,192 bytes; its form is the kind's |

| Kind | Body | Expiry at most |
| --- | --- | --- |
| 1 member | `{1: host key}`: the host (section 10) whose addresses the writer offers for `name` | 1 hour ahead |
| 5 finding | `{1: host key}`: a host behind `name` that the writer says fails | 1 hour ahead |
| 8 challenge | `{1: texts}`: 1 to 4 text strings, each 1 to 255 bytes of `A` to `Z`, `a` to `z`, `0` to `9`, `-` and `_` (base64url without padding), distinct, ascending | 10 minutes ahead |

Each body is the canonical CBOR map of exactly its key: a different body is
a different kind. Every other kind's body is opaque to this version.

**A member** offers its host's addresses for `name`. Which members a name
answers is the zone's member rule at `name` (section 4.1), not the
member's: the rule is the owner's to decide, so the body names no rule.

**A finding** makes a renderer run its own challenge of the host at once.
It removes nothing by itself: a finding is its writer's word, and a removal
on a word would be a way to evict a rival. Findings are bounded for each
writer (section 12.7).

**A challenge** holds the texts its writer, a member of `name`, wants at
`_acme-challenge.<name>` (section 11). It is answered only while its
writer's member at `name` is admitted. Several texts let one member prove a
name and its wildcard at once.

The bounds on expiry limit a writer that is lost: a removal is on sight
anyway (by the zone's next state, or by a failed challenge at the
renderer).

**The renderer's own challenge** is bweb's serving challenge, run on the
renderer's host by a **local checker** on loopback
(`bweb check`), never taken from another node. bdns owns the contract,
stated in [render.md](render.md) section 5.4: `GET /v1/check` with the
site and the admitted members' addresses that pass the public-address
rule, for a `grant` name; `GET /v1/advertised` with the site, for an
`advert` name, one verdict for each advertisement and address; `fresh=1`
for a finding; `503` when the checker cannot judge, and the renderer then
keeps its last verdicts, bounded. The checker, not the renderer, reads the
site's record, its advertisements and its bucket.

## 10. Host record

Magic `bdh` 0x01. Last key 10 (key 10 optional, added by version 4). A host record rides a carrier on the topic of
a zone one of whose members names its host (section 12.7), not a topic of
its own: it names no zone, and a host offers the same record on every zone
it serves. Version 1 admits none.

| Key | Field | Type | Rule |
| --- | --- | --- | --- |
| 1 | host | key | who signs it |
| 2 | addresses | array of byte strings | 1 to 32 addresses of 4 or 16 bytes, distinct, ascending; an IPv4-mapped IPv6 address (`::ffff:0:0/96`) is refused |
| 3 | port | unsigned | 1 to 65,535 |
| 4 | protocols | array of text | 0 to 8 ALPN identifiers of 1 to 32 bytes of `A` to `Z`, `a` to `z`, `0` to `9`, `-`, `.`, `/` and `_`, distinct, ascending (label `protocol`): a renderer writes them in an HTTPS record's `alpn` list as they are |
| 5 | ca | text | the certificate authority's CAA domain, or empty: a lower-case name in dotted form of at most 253 bytes, with no trailing dot and at least two labels, each 1 to 63 letters, digits and hyphens with no hyphen first or last, the last label not all digits |
| 6 | account | text | the account URI at that authority, at most 512 bytes, or empty; empty when `ca` is empty. Only URI characters (RFC 3986: letters, digits and `-._~:/?#[]@!$&'()*+,=%`), never `;`, space, quote, backslash or a control character, since a renderer writes it in a CAA value as it is (label `account`) |
| 7 | location | text | an IATA metro code, three upper-case letters, or empty |
| 8 | expiry | time | not believed after this; when admitted, at most 1 day past the host's clock |
| 9 | methods | array of text | 0 to 8 ACME validation methods (RFC 8657), such as `dns-01`, each 1 to 32 bytes of lower-case letters, digits and hyphens, beginning and ending with a letter or digit, distinct, ascending; empty when `ca` is empty (label `methods`) |
| 10 | tls | array of byte strings, optional | 1 to 4 SHA-256 hashes of the DER SubjectPublicKeyInfo of a TLS key the host may present, 32 bytes each, distinct, ascending (label `tls`). Absent when the host lists none: an empty array is refused, so a record has one encoding. Up to four, so the next key is listed before it is used |

**A TLS key at a signed front door.** At a `grant` name that is a cut of a
signed origin (its members are the child zone's, section 8), a member
whose host record lists no TLS key is not answered (`no-tls-key`): a
client that checks the rendered `TLSA` would fail against it, and so
would the name for every such client. At any other name key 10 renders
nothing; bdns's own clients may still read it. A roll: list the next key,
wait two lifetimes of the address set (RFC 7671 section 8.1), deploy it,
drop the old one. A renewal keeps the key (Caddy `reuse_private_keys`),
or every renewal is a roll.

## 11. Texts in DNS

| Record | Text |
| --- | --- |
| The control proof | `_bdns.<domain> TXT "v=bdns1 zone=<z> key=<hex>"`: `<z>` is the origin's 28 letters, `<hex>` its genesis key in 66 lower-case hexadecimal digits |
| The binding to a bweb site | `_bweb.<name> TXT "v=bweb1 site=<id>"` |
| Any other binding | `_<label>.<name> TXT "v=<label><version> field=value ..."`, in the one form and with the labels of bcommon's binding registry (bcommon `docs/bindings.md`, package `binding`): `_overlay` and `_trust` are written into the domain's `/manifest.json` by the publisher's tool. bdns renders a binding as the text it is and protects it (section 5.1); it never reads a binding of another service at admission |
| The authorities of a front-door name | `<name> CAA 0 issue "<ca>; accounturi=<account>; validationmethods=<method>,<method>"`, one for each distinct `ca`, `account` and `methods` of the admitted members' host records with a `ca`; `accounturi` is left out when `account` is empty, and `validationmethods` when `methods` is. With no such member: `<name> CAA 0 issue ";"` |
| A challenge text | `_acme-challenge.<name> TXT "<text>"`, one for each text of each live challenge of an admitted member of `<name>` |
| The TLS keys of a signed front door | `_<port>._tcp.<name> TLSA 3 1 1 <hash>`, in the child zone at the cut, one for each distinct key 10 hash of each answered member's host record, at that record's `port`, with the address set's lifetime. `3 1 1` is DANE-EE, SPKI, SHA-256, the form RFC 7671 section 5.1 recommends |

## 12. Admission

A host admits one chain's records on the chain's topic, `tm_bdns_<z>`, for
each identifier its operator names. One topic is one chain: a record set's
or an origin's, whichever the identifier is. It admits two things: the
chain's **state tokens** and the **leaves pieces** that carry each state's
leaves object. Version 2 also admits attached and host records, each on a
carrier (section 12.7); version 1 refuses them (`unsupported`).

A verdict depends on the submission's own bytes, the host's block headers,
the host's clock (for `lapse` and a record's `expiry` alone), and what the
topic holds, and on nothing else:

- the state the host keeps at the `seq` before the submitted one;
- the state the host keeps at the submitted `seq`, if any (a rival);
- the guarded state before the submitted one (section 5.1);
- the leaves pieces the host holds;
- the attached and host records the host keeps (section 12.7).

Every refusal is raised, never returned as an empty admission, so a refused
transaction can be submitted again: a state refused while its leaves were
on their way, or while the host's headers lagged, is admitted when offered
again. A host decides one submission at a time for a topic: the rules that
read the topic (first seen, the place of a piece) mean nothing otherwise,
and a host whose engine decides two submissions for one topic at once does
not conform. The code is `zonerec.Admit`; each refusal has a fixed label
(`zonerec.Reason`).

A transaction claims one kind, by its outputs' first push after
`<key> OP_CHECKSIG`: a token tag (`62 64 01` or `62 64 03`), or the magic of
a leaves piece, an attached record or a host record. A transaction with an
output that claims a retired tag (`62 64 04` or `62 64 05`, section 7) is
refused (`unsupported`). One with a token and a piece, or with two tokens,
is refused (`shape`), and so is one that claims an attached or host record
beside anything else. One that claims nothing is refused (`not-bdns`).

### 12.1 The leaves piece

A leaves object is cut every 131,072 bytes into **pieces**, numbered from 0,
so one object has one cutting: every piece but the last is 131,072 bytes. A
record set's object is at most 128 pieces and an origin's at most 8. A
signed origin state's signatures object (section 6.1) is cut the same way
into pieces of the same form, at most 128. A piece is a record, magic
`bdl` 0x01, last key 8, read by section 1's rules with a bound of 131,584
bytes in place of 16 KiB.

| Key | Field | Type | Rule |
| --- | --- | --- | --- |
| 1 | zone | 32 bytes | the chain's identifier |
| 2 | genesis | key | the chain's genesis key |
| 3 | anchor | 36 bytes | the chain's anchor, as section 5's key 5 |
| 4 | writer | key | who signs the piece |
| 5 | data | 32 bytes | SHA-256 of the whole leaves object: the state's `data`; or of the whole signatures object: a signed origin state's `sigs` |
| 6 | size | unsigned | bytes of the whole object, 1 to 16,777,216: the state's `size`, or `sigsize` |
| 7 | index | unsigned | which piece, 0 to 127 |
| 8 | bytes | byte string | 1 to 131,072 bytes: the object from byte `index` x 131,072 |

Then the rules that join keys, in this order: `zone` is the identifier
`genesis` and `anchor` give, as a record set's or as an origin's (label
`id`), which also says which chain the piece is of; then (label `piece`)
`index` is below the number of pieces `size` gives, and `bytes` is
exactly that piece's length. An origin's `size` has key 6's bound, as a
record set's: its greater object, the signatures object, has a record
set's bound (section 6.1), and a piece does not say which object it
carries. Version 2 held an origin's `size` to 1,048,576 (`piece`).

A piece rides a **carrier** (bcommon `carrier.Mint`, as bstore's and bweb's
carriers): a transaction that is never mined, with exactly one input,
spending one output of the writer's mined funding tree, and exactly one
output, a PushDrop of one field (the piece) with the writer's field
signature over `SHA-256(piece)`, carrying the whole value of the output it
spends; `nLockTime = 4102444800` with `nSequence = 0`. The output is locked
to `derive(writer, "leaves")` under the chain's own protocol (section 7),
and the tree's outputs are
`<derive(writer, "leaves")> OP_CHECKSIG <62 64 02> OP_DROP`.

A piece cannot be checked against `data` alone, so a host holds the whole
object to the state when the state arrives. A host that holds the pieces of
an object needs none of them again: a state whose leaves object an earlier
state already brought (a change of owner, say) is published with its token
alone.

### 12.2 What is admitted

| Kind | BEEF | Admitted |
| --- | --- | --- |
| State token, mined | BEEF V1 or V2, never Atomic: exactly the token and one transaction an input of it spends, each proven by its minimal path, or by one merged path when both are in one block (bcommon `chaintoken` token shape); at most 196,608 bytes | the token output |
| State token, unmined | BEEF V1, V2 or Atomic: the token, unproven, and exactly the transactions its inputs spend, each carried whole and proven, every BUMP naming at its lowest level exactly the txids of the transactions it proves; at most 196,608 bytes | the token output |
| Leaves piece | the carrier and its funding tree with the tree's one minimal path (bcommon carrier shape); at most 196,608 bytes | the carrier's output |

A token whose own transaction the BEEF proves is read as mined, any other
as unmined. Before any rule below, a submission over the host's BEEF bound,
one that is not exactly one well-formed BEEF with its subject carried
whole, and one that carries an output of more than 2^53 - 1 satoshis are
refused (`beef`).

**State token.** The rules, in order, with their labels:

1. `shape`: the token output is not a PushDrop of exactly two fields (the
   tag, the record) and a signature holding 1 satoshi.
2. `beef`: the BEEF is not the shape above, or is over its bound.
3. The record's own rules (sections 1, 5 and 6), with their labels, read as
   the chain the tag names.
4. `zone`: `id` is not this topic's identifier.
5. `lock`: the output script is not, byte for byte, the canonical PushDrop
   locked to `derive(owner, "state")`.
6. The input.
   At `seq` 0: `anchor` when no transaction in the BEEF is the anchor's;
   `token-input` when not exactly one input spends an output of that
   transaction, or that output is not
   `<derive(genesis, "chain")> OP_CHECKSIG <62 64 02> OP_DROP`; `anchor`
   when that output's index is not the anchor's.
   Past `seq` 0: `token-input` unless exactly one input spends an output,
   of a transaction the BEEF carries, that claims a token of the same tag,
   and that output reads as a state under rules 1, 3 and 5. That state is
   the **state before**.
7. Continuity with the state before, past `seq` 0: `continuity` unless
   `id`, `genesis` and `anchor` are the same and `seq` is one more; for an
   origin, `serial` unless `serial` is greater, then `recovery` unless
   `recovery` is the same.
8. `signature`: the field signature is not strict low-S DER, or does not
   verify over `SHA-256(tag || record || spent outpoint)` under
   `derive(signer, "state")`, the spent outpoint being the one rule 6 found
   (section 7). The signer is `owner`; when `owner` differs from the state
   before's, it is the state before's `owner`.
9. `unmined`: a proof the BEEF carries (the token's own when it is mined,
   and each other transaction's) does not verify against the host's headers.
10. `script`, for an unmined token: an input does not unlock the output it
    spends. Every input is run against that output, read from the
    transactions the BEEF carries, by a script interpreter under the rules
    of the next block (go-sdk `spv.VerifyScripts`), which also refuses
    outputs worth more than the inputs. Nobody has mined an unmined token,
    so nobody else has run its scripts: without this rule anyone could copy
    the owner's token output into a transaction that names the same input
    and unlocks nothing, and be first seen. A host applies it whatever its
    engine verified. A mined token's scripts were the miner's to run.
11. `lapsed`: the token is unmined and the host's clock is past `lapse`.
12. `orphan`, past `seq` 0: the host does not keep a state at `seq - 1`, or
    the one it keeps is not the output this token spends.
13. `fork`: the host keeps another token at this `seq`, and that one is
    mined or this one is unmined.
14. `no-leaves`: the host does not hold every piece of the object of this
    state's `data` and `size`.
15. Check C1 (section 8) over the state and the pieces joined in order,
    with its labels: `mismatch`, or the decoder's own. A state that fails
    C1 is refused: the host does not hold the object the state commits to,
    so it has nothing it could keep for the state. For a state with a
    critical extension of a kind the host does not know, only the first
    part of C1 (the object is `size` bytes and hashes to `data`, label
    `mismatch`), and rules 16 and 17 are not applied (section 12.4).
16. Checks C2 to C7 (section 8), with their labels, over the leaves C1
    read. A state that fails one is **admitted**, not refused, and is
    marked **not renderable** with the label of the check it fails
    (`scope`, `renderer-type`, `cname`, `cut`, `no-name` or
    `member-rule`). The token is
    on chain whatever a host decides, so a host that refused it would
    refuse every later state of the chain as `orphan`, on every host,
    for good. Kept, the state holds the chain together: the next state
    follows it by the rules above and is checked on its own. The mark is
    of that state alone, unlike a critical extension (section 12.4), which
    stops the chain at and after it. A host answers a marked state with
    `renderable` false and `check` naming the label, and gives no proof
    against it (section 13).
17. The guard check (section 5.1), with label `guard`, against the guarded
    state before, its leaves, and the outpoint rule 6 found. It runs
    whether or not rule 16 marked the state. A state that fails is
    admitted and marked as rule 16 marks; a state carries one label, rule
    16's when both apply. A host keeps, for each chain, the latest state
    that neither rule 16 nor this rule marked: the guarded state before of
    the states after it. A state rule 16 marks is never the reference, so
    a protected change hidden in a state that also fails C2 to C7 does not
    become the base a later clean state is compared with.

A token's other inputs pay its fee and are not read, but for an unmined
token's BEEF carrying what they spend.

**Leaves piece.** The rules, in order:

1. `shape`: not exactly one input and exactly one output.
2. `beef`: the BEEF is not the carrier and its funding tree with the tree's
   minimal path, or is over its bound.
3. The piece's own rules (section 12.1), with their labels.
4. `zone`: `zone` is not this topic's identifier.
5. `mineable`: `nLockTime < 4102444800`, or the input's `nSequence` is
   `0xFFFFFFFF`.
6. `unlock`: the input's unlocking script is not exactly one minimal push of
   a strict low-S DER signature followed by the sighash byte `0x41`.
7. `lock`: the output script is not the canonical one-field signed PushDrop
   locked to `derive(writer, "leaves")`.
8. `signature`: the field signature is not strict low-S DER, or does not
   verify over `SHA-256(piece)` under that key.
9. `funding`: the output the input spends, read from the funding tree in
   the BEEF, is not a funding output locked to the same key, or the
   carrier's output does not carry exactly its value.
10. `writer`: the writer is not a key that may sign a successor of a state
    at the chain's tip. With no state kept that is `genesis`. Otherwise it
    is the `owner` of the latest state kept, or, while that state is
    unmined and the host's clock is at or before its `lapse`, the `owner`
    of the state before it (`genesis` when there is none). Once an unmined
    state's `lapse` has passed, the owner before it writes no more.
11. `held`: the host already holds a piece of this `data`, `size` and
    `index`. The first piece a host admits for a place is the one it keeps,
    so no later piece changes an object a state was admitted with. A writer
    who published a wrong piece changes the object.
12. `full`: the host already holds 256 pieces of this chain that no kept
    state names. A piece of an object a kept state commits to (its `data`
    and `size`, or a signed origin state's `sigs` and `sigsize`) never
    counts, and a piece stops counting when its state is
    admitted.

Only a key that may sign the chain's next state fills a host with pieces,
and with at most 256 that nothing names: two record sets' objects of the
greatest size. A host cannot drop a piece it admitted, so a writer who
fills the bound with pieces of objects he publishes no state for has
stopped his own chain on that host until states name them.

### 12.3 Honored on sight

A state is admitted before it is mined: rules 9 and 10 ask of an unmined
token that every transaction its inputs spend is mined and that its inputs
unlock them, and rule 11 that its `lapse` has not passed. So a state rests
on at most one unmined token, its own: an unmined state's successor is
published once the state has mined.

A host answers from the latest state it **believes**: a state whose token
it knows mined, or an unmined one while its clock is at or before the
state's `lapse`. An unmined state past its `lapse` is kept and not
answered; the host answers from the state before it (section 13).

A host knows a token mined when:

- the token was admitted with its own proof (rule 9); or
- a successor was admitted, whose BEEF proves the token; or
- the host's own storage holds the token with a proof that verifies against
  the host's headers. A host asks its storage about an unmined state at
  most every 30 seconds.

An engine shows a topic's manager a transaction once, so sending a mined
token again does not tell a host it mined: a host learns it from its own
proof source or from the next state.

**First seen, mined wins** (rule 13). Of two unmined tokens at one `seq`
the host keeps the first it admitted, and refuses the other whatever its
`lapse`, also after the first one's `lapse` has passed. A mined token is
admitted over an unmined one, which the host then no longer keeps or
answers. A mined token is never replaced: a host does not follow a
reorganization of the chain it took a proof from.

### 12.4 An unknown critical extension

A state with a critical extension of a kind the host does not know is
admitted and kept, so the chain stays whole on every host whatever version
it runs, and is marked: lookups say it cannot be rendered and give no proof
against it (section 13). The extension may change what leaves mean, so the
host holds only the object's bytes to the state (rule 15), and applies no
check of C2 to C7 (rule 16), nor the guard check (rule 17).

The extension stops the chain, not the state. Every state after it is
admitted by the rules above, with the checks of rules 15 and 16, and is
marked the same way,
also when it carries no such extension: a host and a renderer render
nothing at or after that state until they run a version that knows the
kind. They do not skip the state and carry on.

### 12.5 What a host keeps, and what it does not check

A host keeps a chain from `seq` 0 with no gap (rule 12), and every piece it
admits. It reads a piece's bytes from its own storage; while it cannot yet
(before its index is restored at startup) it keeps in memory only the
bytes of pieces no kept state names, which is what admitting their state
needs, and at most 64 MiB of them. Every input that spends an output the
topic holds is retained, so no admitted output is deleted when something
spends it.

A host does not check, at admission, that an origin's `base` is a record
set it carries, that the record set lists the origin's commitment, or
checks C3 to C7 over what an origin answers: a record set and an origin are
separate topics, and those are the renderer's checks (section 6). It does
not check `recovery` beyond its staying the same, or `signing`. Of a
signed origin state (section 6.1) it checks the form of keys 19 to 22 and
the signed rule, which are the decoder's. It admits and holds the pieces of
the state's signatures object as leaves pieces, and a kept signed state
names them (rule 12 of section 12.2). Admitting the state does not need
the signatures object: rule 14 asks for the leaves object alone, and the
object's pieces may arrive before the state or after it. The `sigs`
question (section 13) answers the object once the host holds it whole. A
host that does not know kind 1 holds only the leaves object to the state
(section 12.4) and does not read the signatures object. A version 2 host
names no signatures object, so a signed chain stops on it (section 6.1,
"A signed chain needs version 3 hosts").

A host never synchronizes a bdns topic as unspent outputs: a state is
admitted only after the state before it and its pieces, which such a sync
carries in no order. A host joins a chain by taking, from `seq` 0, each
state's pieces and then its token in its mined shape. A host that holds a
chain up to some `seq` is brought level the same way, from the state after
it: the module's lookup service is an ordered replayer that asks a sibling
host `log`, `leaves`, `sigs` and the records questions of section 13 for
what its own host lacks. A signed origin state's signatures pieces are
taken before its token when the sibling answers them whole; as admission
does not need them, a sibling that does not answer them whole does not
stop the chain. A later walk asks again for the signatures object of each
signed state the host keeps without it, and takes the pieces rule 10
admits then: while their writer may still write the chain's next state.

### 12.6 Configuration

| Variable | Meaning |
| --- | --- |
| `BDNS_ZONES` | the identifiers of the record sets and origins the host carries, each 64 lower-case hexadecimal digits, comma separated; at most 4,096. Two identifiers that give one topic are refused |
| `BDNS_HEADERS_URL` | the http or https URL of a native header source (`/v1/root/<height>`, `/v1/tip`) proofs are checked against; else `OVERLAY_CHAIN_TRACKER_URL` when it is an http or https URL |
| `BDNS_MAX_BEEF` | the largest submission the module reads, at least 262,144 (the default). A token, a piece and a record each keep their own bound of 196,608 |
| `BDNS_CHAIN` | optional: a chain view (`woc:main`, `woc:test`, `asset:URL`) a replay reads a chain tree from, the parent of a chain's first token |
| `BDNS_NETWORK` | the network the host follows, `main` (the default), `test`, `regtest` or `teratestnet`: the activation heights under which an unmined token's scripts run (label `script`) |

### 12.7 Attached and host records

Version 2. An attached record of kind member, finding or challenge
(section 9), and a host record (section 10), each ride a **carrier**, as a
leaves piece does (section 12.1): a transaction that is never mined, with
exactly one input, spending one output of the writer's mined funding tree,
and exactly one output, a PushDrop of one field (the record) with the
writer's field signature over `SHA-256(record)`, carrying the whole value
of the output it spends; `nLockTime = 4102444800` with `nSequence = 0`. The
writer is an attached record's `writer` and a host record's `host`. Under
`[1, "bdns member"]` (section 7) the output is locked to
`derive(writer, "attach")` for an attached record and
`derive(host, "host")` for a host record, and the tree's outputs are
`<that key> OP_CHECKSIG <62 64 02> OP_DROP`.

A record is honored on sight and needs no block: its signature binds only
its signer. It lapses at its own `expiry`, and its writer renews it by
writing it again with a later one. It rides the zone's own topic: a host
record the topic of the zone whose member names it. So a front-door name
costs no topic for each host.

The rules, in order:

1. `shape`: not exactly one input and exactly one output.
2. `beef`: the BEEF is not the carrier and its funding tree with the tree's
   minimal path (bcommon carrier shape), or is over 196,608 bytes.
3. The record's own rules (sections 1, 9 and 10), with their labels.
4. `zone`: an attached record's `zone` is not this topic's identifier.
5. `unsupported`: an attached record of a kind other than member, finding
   or challenge.
6. `mineable`, `unlock`, `lock`, `signature` and `funding`: the leaves
   piece's rules 5 to 9, under the record's key.
7. `lapsed`: the host's clock is past `expiry`. `expiry`: `expiry` is
   more than the record's bound past the host's clock (sections 9 and 10).
8. `unnamed`: a challenge, when the host keeps no live member of the same
   writer and `name`; a finding, when it keeps no live member at `name`
   naming the finding's host; a host record, when it keeps no live member
   on the topic naming its `host`.
9. `held`: the host keeps a live record of the same writer, kind and
   `name` (of the same `host`, for a host record) that this one does not
   supersede. This one supersedes it with a later `expiry`, or with the
   same `expiry` and a lower txid (compared as written in hex, its display
   form). Otherwise this one replaces it. A host that restores its records
   from storage applies the same rule, so every host keeps the same record
   whatever order it saw the carriers in.
10. `full`: a finding, when the host keeps 16 live findings of its writer on
    the topic, not counting the one this finding replaces: a writer at the
    bound still renews the findings it has.

A host keeps a record until its `expiry` or until a later one replaces it,
and nothing else removes it. A writer that leaves stops renewing; the
zone's owner removes a member on sight by its next state (section 4.1).
Admission does not read the member rule: it is the record set's, which may
be another topic, and the renderer applies it.

A record's carrier is never spent, so a host's storage holds it as an
unspent output until the host deletes it. A host deletes the carrier of a
record replaced or past its `expiry` (the Go overlay engine's storage
does, through `DeleteOutput`, within 10 s), and of one a restore leaves
out: otherwise every carrier ever admitted is read again at each
restore. A host whose storage cannot delete keeps them, answers none of
them, and reads each at every restore.

## 13. Lookup

`ls_bdns` answers every chain a host carries. A question is one JSON
object of at most 4,096 bytes, with no member but these, each spelled
exactly as here (`Kind` is not `kind`) and none twice:

```text
{"kind": ..., "zone": "<hex>", "from": n, "limit": n, "seq": n,
 "name": ["label", ...], "type": n, "scope": "<hex>", "host": "<hex>"}
```

`zone` is the chain's identifier in 64 lower-case hexadecimal digits and is
always there.

| Kind | Answer |
| --- | --- |
| `state` | freeform: the latest state the host believes (section 12.3), as the object below |
| `log` | the chain's states from `seq` `from` (0 when absent) up to the latest state the host believes, in `seq` order, at most `limit` (1 to 1,000; 1,000 when absent or 0): the token outputs. A reader pages by asking again from the last `seq` it got, plus one |
| `leaves` | the leaves object of the state at `seq` (the latest when absent): its pieces' outputs in index order. Nothing for a `seq` above the latest state the host believes |
| `sigs` | the signatures object (section 6.1) of the state at `seq` (the latest when absent), as `leaves` answers the leaves object. Nothing for a state that is not a signed origin state, or while the host does not hold the object whole |
| `proof` | freeform: a proof against the latest state the host believes, for `name` (an array of labels; no labels is the apex) and `type`, with `scope` when the leaf has one; or, with `type` absent or 0, for every leaf at `name` |
| `members` | the live members (section 12.7): at `name` when it is there, naming `host` when it is there |
| `findings` | the live findings, narrowed as `members` |
| `challenges` | the live challenges, at `name` when it is there |
| `hosts` | the live host records: of `host` when it is there; with `name`, only those of hosts a live member at `name` names |

`log`, `leaves`, `sigs` and the four records questions are answered as
outputs the engine hydrates with their BEEF: a records answer is the carriers'
outputs, each carrying its record, which a reader holds to its writer's
field signature itself. **Live** is the host's clock at or before the
record's `expiry`. A records answer is in the order of the records' names
(as section 4 orders leaf keys), then of their writers' keys, bytewise; a
host record has no name and orders by its host key. It is at most `limit`
records (1 to 1,000; 1,000 when absent or 0) from the entry `from` of that
order (0 when absent), counting from 0. A records question reads no state:
it is answered whether or not the host believes a state of the chain.

A chain the host does not carry, or holds nothing it believes of, is
an empty answer (no outputs; a freeform result of `null`), not an error. A
question that is not one JSON object of these members, has another `kind`,
a member twice, a `zone` that is not an identifier, a `limit` out of range, or for a proof
no `name`, a `name` section 2 refuses, a `scope` that is not 32 bytes in
hexadecimal and not all zero, or a `scope` with no `type`, is an error. So
is a `host` that is not a key (section 1) in 66 lower-case hexadecimal
digits, a `host` in a question other than `members`, `findings` or
`hosts`, and a records question whose `name` section 2 refuses.

**The state answer.**

| Member | Meaning |
| --- | --- |
| `zone` | the identifier |
| `chain` | `record-set` or `origin` |
| `seq` | the state's `seq` |
| `token` | the state's token, `<txid>.<vout>`; `log` from `seq` with `limit` 1 gives its bytes |
| `mined` | whether the host knows the token mined (section 12.3) |
| `height` | its block, when the host knows it |
| `lapse` | the state's `lapse` |
| `renderable` | false when the state, or a state before it in the chain, has a critical extension of a kind the host does not know (section 12.4), or when the state itself fails one of checks C2 to C7 (rule 16 of section 12.2) or the guard check (rule 17). For a signed origin state it says nothing of the signatures object, which the host does not verify: it is not "safe to serve" (section 6.1); a server verifies the object itself |
| `critical` | the kind of the first such extension in the chain, when there is one |
| `check` | the label of the check of C2 to C7, or `guard`, the state fails, when it fails one and no critical extension stops the chain at or before it. A state that fails a check marks only itself: the next state's answer has no `check` unless it fails one too |
| `held` | the highest `seq` the host keeps: above `seq` while an unmined state past its `lapse` is not answered |

A `log` answer is the tokens alone and carries no mark: a reader that
needs to know whether a state is renderable reads its leaves and applies
the checks itself.

**The proof answer** is the state answer's members and, when `renderable`
is true and only then, `count` and `root` (hexadecimal) of that state and
`proof`, the proof's byte form in base64. A reader holds the proof to the `root` and
`count` of the state record it has verified itself, not to the answer's.

**The byte form of a proof** is the canonical CBOR array

```text
[ form, name, type, scope, present, before, after ]
```

| Item | Type | Rule |
| --- | --- | --- |
| form | unsigned | 0: the one leaf of `name`, `type` and `scope`. 1: every leaf at `name`, whatever its type and scope |
| name | relative name | section 2 |
| type | unsigned | 1 to 65,535 for form 0; 0 for form 1 |
| scope | byte string | empty, or 32 bytes that are not all zero; empty for form 1 |
| present | array | the leaves there, in key order, each a proven leaf: at most 1 for form 0, at most 64 for form 1 |
| before | proven leaf, or null | the leaf next before |
| after | proven leaf, or null | the leaf next after |

A **proven leaf** is the array `[leaf, index, path]`: the leaf as section 4's
array (itself, not a byte string of it), its index (below 1,048,576), and
its RFC 6962 audit path, an array of at most 20 32-byte strings, leaf to
root. A proof is at most 2,097,152 bytes. A name of more than 64 leaves is
refused as a whole (`too-large`): its leaves are asked for one key at a
time.

The **span** of a proof is, for form 0, the one key of `name`, `type` and
`scope` (section 4), and for form 1 every key with the name's prefix. A
proof holds against a state of `count` leaves under `root` when:

- `present` is empty and `before` and `after` are section 4's proof of
  absence of the span; or
- form 0, `present` is one proven leaf, under the root at its index
  (section 4), whose key is the span's, and `before` and `after` are null;
  or
- form 1, and every leaf of `present` is under the root at its index with a
  key in the span; their indices are consecutive; `before` is null when the
  first index is 0, and otherwise a proven leaf under the root at the first
  index less one whose key sorts before the span; `after` is null when the
  last index is `count - 1`, and otherwise a proven leaf under the root at
  the last index plus one whose key sorts after the span.

So one byte form answers both ways: what is at a name, with the proof that
there is nothing else there, or that nothing is. `zonerec.Proof` reads,
writes and verifies it.

A host rebuilds its index from its unspent rows at startup, walking each
chain's spent tokens back to `seq` 0 through its own storage; where two
tokens stand at one `seq` (an unmined token a mined one replaced stays in
the host's storage) it keeps the mined one, and of two stored pieces of one
`data`, `size` and `index` (which admission refuses, so only an engine that
does not conform stores them) the one of the lowest txid. It does not keep
a state's verdict (rules 16 and 17) across a restart: it learns it again
from the leaves when it is first needed, in `seq` order from `seq` 0 when
the chain names a guard, since the guarded state before depends on every
verdict before it, and from the state's own leaves alone when no state
names a guard or carries a guard signature, since the guard check then
passes every such state whatever its reference. Of
the attached and host records stored it leaves out those past their
`expiry` and keeps, for each writer, kind and name, the latest `expiry`,
else the lowest txid. It reads a
piece's bytes back through its storage when it joins an object or builds a
proof. It builds a state's leaves into a tree once, whoever asks meanwhile
waiting for that one build, and a build that failed is not tried again
until the chain's states change. It holds no lock of its index while it
reads its storage or its headers.
