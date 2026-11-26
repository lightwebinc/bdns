# bdns record specification

Status: draft for version 1. Private. Nothing here is published, so nothing
is frozen yet; everything here freezes when the first token is minted on a
chain that is kept.

This file states the records, their encodings, the root a state commits to
and its proofs. Admission (which transactions a host accepts) and lookup,
with the byte form of a proof, are sections 12 and 13, written with the
module.

## 1. Common rules

Every record is a canonical CBOR map with unsigned-integer keys, read with
bcommon's record rules:

1. At most 16 KiB.
2. Valid CBOR, a definite-length map, unsigned-integer keys.
3. Key 0 is the record's four-byte magic; the last byte is its version.
4. Then each defined key in key order: present, of its type, within its own
   rule. A record is refused for the first rule it breaks, with a fixed
   label (`zonerec.Reason`).
5. Then, in a state record, the rules that join keys, in this order: `owner`
   equals `genesis` at `seq` 0 (label `genesis`), then `id` is the
   identifier section 7 gives (label `id`).
6. Keys above the last a version defines are preserved verbatim and ignored.

One record has one encoding: an encoder refuses what the decoder refuses,
and whatever the decoder accepts re-encodes to the same bytes.

| Record | Magic | Carried as | Signed by |
| --- | --- | --- | --- |
| Record set state | `bdr` 0x01 | a chain token | the record set's owner |
| Origin state | `bdo` 0x01 | a chain token | the origin's owner |
| Attached record | `bda` 0x01 | a PushDrop | its writer |
| Host record | `bdh` 0x01 | a PushDrop | the host |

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

## 5. Record set state

Magic `bdr` 0x01. Last key 12.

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

**The leaves object** is the canonical CBOR array of the state's leaves in
key order. It travels beside the token, not in it. `data` and `size`
commit to its bytes, `root` and `count` to its leaves.

**An extension** is the array `[kind, critical, body]`: `kind` unsigned,
`critical` a boolean, `body` a byte string of at most 1,024 bytes.
Extensions are distinct by kind and ascending by kind. Version 1 defines
no kind. A reader that meets a kind it does not know with `critical` true
stops rendering that chain at that state and says so; with `critical`
false it ignores the extension.

**A change of owner** is a state whose `owner` differs from the previous
state's, signed by the previous owner's key.

## 6. Origin state

Magic `bdo` 0x01. Last key 16.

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
| 14 | signing | array of byte strings | reserved for the zone's signing keys; empty in version 1 |
| 15 | extensions | array | as section 5 |
| 16 | lapse | time | as section 5 |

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

Checks C3 to C6 (section 8) hold over each state alone and over what an
origin answers, read as one zone whatever scope a leaf was written with. An
origin whose answer breaks one is not rendered, and the renderer says so.

A leaf whose name, or a name in its data, would pass 255 bytes on the wire
under an origin's domain is not answered under that origin, and the
renderer reports it.

An origin does not carry its domain. A node learns the domain from its
operator's configuration or from the control proof (section 11).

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
| Attached record lock and field signature | key id `attach` |
| Host record lock and field signature | key id `host` |
| Record set token tag | `62 64 01` (`"bd"` 0x01) |
| Funding-output tag | `62 64 02` |
| Origin token tag | `62 64 03` |
| Attached record tag | `62 64 04` |
| Host record tag | `62 64 05` |

Derivations are BRC-42 with BRC-43's `anyone` counterparty, as in bstore
and bweb.

**Token.** A transaction with exactly one claiming output of 1 satoshi:

```text
<derive(owner, "state")> OP_CHECKSIG <tag> <state record> <signature> OP_2DROP OP_DROP
```

The signature is the signer's strict low-S DER signature over
`SHA-256(tag || record)` under the locking key. The signer is `owner`,
except at a change of owner, where it is the previous state's owner. A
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

| # | Label | Refused |
| --- | --- | --- |
| C1 | `mismatch`, or the decoder's own | a leaves object that is not `size` bytes or does not hash to `data` (`mismatch`); then one that does not decode as section 5's leaves object within the state's bounds (the decoder's label); then one that does not hold `count` leaves under `root` (`mismatch`) |
| C2 | `scope` | in an origin state, a leaf with a non-empty scope |
| C3 | `renderer-type` | a leaf of type SOA (6) or of a DNSSEC type (RRSIG 46, NSEC 47, DNSKEY 48, NSEC3 50, NSEC3PARAM 51): a renderer writes these. Also OPT 41, CDS 59, CDNSKEY 60, TKEY 249, TSIG 250 and 251 to 255: these are not zone data |
| C4 | `cname` | a leaf of type CNAME (5) at the apex; one that holds more than one record; one at a name that has a leaf of another type under the same scope |
| C5 | `cut` | a leaf at or below a name, other than the apex, that has a leaf of type NS (2), but for the exceptions below |
| C6 | `no-name` | a leaf of type NS, CNAME, MX (15), PTR (12), SRV (33), DNAME (39), SVCB (64) or HTTPS (65) with a record whose data holds no name part |

**C5 in full.** An NS leaf off the apex is a cut.

1. A cut cuts every leaf an origin could answer beside it: a leaf of the
   same scope, and any leaf when either scope is empty.
2. NS leaves at the cut's own name are let through, and so is DS (43) at
   the cut's own name. DS below the cut is refused.
3. An A or AAAA leaf at or below the cut is let through only as glue: a
   record of the cut's NS leaf is a single name part, relative to the
   origin (`form` 0), equal to the leaf's name.
4. A nameserver written as an absolute name has no glue here: an origin
   does not carry its domain, so the name cannot be known to be in it.
5. An NS leaf below a cut is refused.

Over what an origin answers (section 6), C3 to C6 are applied with every
leaf read as of one scope.

## 9. Attached record

Magic `bda` 0x01. Last key 6. Specified here so the envelope is fixed;
version 1 admits no kind.

| Key | Field | Type | Rule |
| --- | --- | --- | --- |
| 1 | zone | 32 bytes | the identifier of the record set or origin it attaches to |
| 2 | kind | unsigned | 1 to 65,535. Assigned: 1 member; 2 nameserver advertisement; 3 render receipt; 4 objection; 5 finding; 6 report; 7 outcome |
| 3 | writer | key | who signs it |
| 4 | name | relative name | the name it is about; the empty name for the zone |
| 5 | expiry | time | not believed after this |
| 6 | body | byte string | at most 8,192 bytes; its form is the kind's |

A member's body (kind 1) is the canonical CBOR map `{1: host key, 2: rule}`,
with `rule` 1 for `grant` and 2 for `advert`, and no other key: a different
body is a different kind. Every other kind's body is opaque to this
version.

## 10. Host record

Magic `bdh` 0x01. Last key 8. Specified here so a member can name a host;
version 1 admits none.

| Key | Field | Type | Rule |
| --- | --- | --- | --- |
| 1 | host | key | who signs it |
| 2 | addresses | array of byte strings | 1 to 32 addresses of 4 or 16 bytes, distinct, ascending; an IPv4-mapped IPv6 address (`::ffff:0:0/96`) is refused |
| 3 | port | unsigned | 1 to 65,535 |
| 4 | protocols | array of text | 0 to 8 ALPN identifiers of 1 to 32 bytes, distinct, ascending |
| 5 | ca | text | the certificate authority's CAA domain, or empty: a lower-case name in dotted form of at most 253 bytes, with no trailing dot and at least two labels, each 1 to 63 letters, digits and hyphens with no hyphen first or last, the last label not all digits |
| 6 | account | text | the account URI at that authority, at most 512 bytes, or empty; empty when `ca` is empty (label `account`) |
| 7 | location | text | an IATA metro code, three upper-case letters, or empty |
| 8 | expiry | time | not believed after this |

## 11. Texts in DNS

| Record | Text |
| --- | --- |
| The control proof | `_bdns.<domain> TXT "v=bdns1 zone=<z> key=<hex>"`: `<z>` is the origin's 28 letters, `<hex>` its genesis key in 66 lower-case hexadecimal digits |
| The binding to a bweb site | `_bweb.<name> TXT "v=bweb1 site=<id>"` |
