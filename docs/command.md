# The bdns command

`bdns` is a zone publisher's tool. It mints a zone's chains, changes their
records, and reads them back from an overlay host, verified on the
publisher's machine. The records and the rules are in [spec.md](spec.md);
the stream of changes is in [follow.md](follow.md).

```text
bdns <command> [flags] [arguments]
```

Every command takes `-home DIR` (default `$BDNS_HOME`, else `~/.bdns`),
`-take-lease` and `-host-id ID` (default `$BDNS_HOST_ID`; the home's lease,
section 1) and `-h` for its own flags. Flags come before arguments. The
exceptions take a renderer's configuration file and no home: `bdns render`,
the renderer ([render.md](render.md)), and `bdns profile`, `probe` and
`explain` (section 4). `bdns version` prints the version.

## 1. The home

A home is one publisher's directory, mode 0700. One process at a time
opens it for writing; the read commands (`show`, `log`, `follow`, `prove`)
take no lock. A command that finds the home held waits for it, up to
`lock_wait_seconds` (default 60), then exits 1 saying it is in use.

| Path | Holds |
| --- | --- |
| `config.json` | the chain view, the settlement leg, the header source, the overlay hosts, the pool's depths |
| `wallet/` | the identity (`identity.json`) and its coin (`wallet.json`) |
| `state.json` | the pool of ready outputs, the chains this home writes, the DNSSEC keys on record and in use, and a web host's host record and the records it renews |
| `objects/` | each state's leaves object, and each signed origin state's signatures object, named by its SHA-256 |
| `pieces/` | the carriers of the latest two states' leaves pieces |
| `records/` | a web host's: the latest carrier of each record it renews |
| `withdrawals/` | the notice of each withdrawal, `TXID.json` (section 4, withdraw) |
| `lock` | held by the process that has the home open |
| `lease` | the host that uses the home ([below](#one-host-at-a-time)) |

Back up the home. The wallet makes the publisher key that every chain it
mints is signed with (below), and `state.json` holds the pool, the chains'
latest tokens and the domain names, which are in no record.

### One host at a time

A home holds coin and the record of what it spent, so it is used from one
host at a time; two hosts would each spend what the other already spent.
The `lock` excludes other processes on the same host only: it does not
reach across hosts on a shared or synchronized file tree. So the first
command that opens the home also writes the file `lease`, naming this
host, and the lease stays when the command ends. A command on another host
is refused (exit 2) with the name of the host that holds the lease; so is
`bdns keep`, which then stops rather than skipping the pass.

To move a home to another host:

1. Stop every command that uses it on the old host, `bdns keep` included.
2. Bring the files across (wait for the synchronized folder, or copy the
   whole directory).
3. Run one command that opens the home on the new host with `-take-lease`,
   for example `bdns pool -take-lease`. Later commands need no flag.

A host with no lasting identity of its own, above all a container (a new
host name each time it is made), sets `-host-id` (`BDNS_HOST_ID`) to a
value that stays the same across restarts. A lease taken under a host id
is that identity's alone, so the first run with a new or changed host id
takes the lease with `-take-lease`.

The lease is a record, not an arbiter: two hosts that start on a home with
no lease in the same moment can both succeed, and on a tree that is copied
rather than shared a host sees the other's lease only once it has been
copied. The rules are bcommon's
[`homelock`](https://github.com/lightwebinc/bcommon/blob/main/docs/configuration.md#home-lock-homelock).

### config.json

An unknown key is refused.

| Key | Meaning | Default |
| --- | --- | --- |
| `arcade_key` | the bearer token of an arcade or ARC leg | none |
| `chain` | the chain view: `woc:main`, `woc:test` or `asset:URL` (a node) | `woc:<network>` |
| `context` | this home's context, set by `init -context`: the publisher key is then the wallet's key for it and for no other home (below). It is kept in `state.json` from the first command that opens the home and cannot change after that | none: the key a wallet gives every home with no context |
| `fee` | the miner fee policy, as bcommon's fee block | 100 satoshis per 1,000 bytes |
| `guard` | where the guard key is when `-guard` names none: a key file or a wallet URL, `http://` or `json+http://` (section 4, guard). Kept here, the guard is on the home's machine: it then guards against a theft of the wallet alone | none |
| `headers` | the header source that proofs are checked against | `woc:<network>` |
| `hosts` | the overlay hosts: every state is submitted to each, and a read asks the first that answers. A host a read asks must answer the lookup service `ls_bdns` (an overlay engine): an overlay-bridge facade takes submissions and answers `/lookup` with 404, so a home whose only host is a facade cannot read; name an engine too, or read with `-host` | none |
| `ksk_wallet` | the KSK source, kept apart from the home: a key file or a wallet URL, as `guard` takes them (DNSSEC signing keys, below) | none: `-ksk-wallet` names it |
| `lapse_seconds` | how long a state is believed before it mines (spec section 5, `lapse`) | 21600 |
| `lock_wait_seconds` | how long a command waits for the home while another bdns process holds it | 60 |
| `network` | `main`, `test` or `regtest` | set by `init` |
| `pool` | the pool's depths, section 3 | section 3 |
| `rpc_pass_file`, `rpc_user` | the credentials of an `rpc:` leg | none |
| `settle` | the settlement leg: `arcade:main`, `arcade:test`, `arcade:URL`, `arc:URL`, `rpc:URL` or `tcp:host:port` | the network's public arcade |
| `signing` | how long the signatures `bdns sign` makes last (section 4, sign): `dnskey_ttl`, `inception_seconds`, `lifetime_seconds`, `refresh_seconds` | 3600, 3600, 4838400 (56 days), 3024000 (35 days) |
| `wallet_url` | a BRC-100 wallet on this machine that holds the identity: `http://127.0.0.1:PORT` for a service wallet on the wallet wire, `json+http://127.0.0.1:3321` for a desktop wallet application | none: a key file in the home |

A regtest chain has no public services: it names `chain`, `settle` and
`headers`.

### The identity

By default the identity is a key file in the home, `wallet/identity.json`,
made by `bdns init`. With `wallet_url` the identity is a BRC-100 wallet
on a loopback address: a service wallet reached over the wallet wire, or,
with the `json+` prefix, a desktop wallet application reached over the
JSON form of the same interface. Every key and every signature is asked of
it, and only the coin is kept in the home.

The wallet's own key, which the fee coins and the change are paid to, is
derived under the protocol `[1, "bdns fund"]`, key id `fund`, counterparty
self. It appears in no record. In a home with a `context` (below) that key
is derived from the context's key and not from the identity, so each such
home has a fund address of its own.

### The publisher key

The identity appears in no chain. Every record set and origin a home
writes names the **publisher key** as its genesis and owner, and every lock
and signature of the chain is derived from that key as the specification
says. The publisher key is a private key made from an HMAC the wallet
computes under its own root, with counterparty self. Only the wallet makes
it again, and nobody without the wallet's root can tie it to the identity.
`state.json` records its public half, and a wallet that gives another is
refused.

| Home | The HMAC |
| --- | --- |
| with a `context` | bcommon's context key for the label `bdns/zone/<context>`: protocol `[2, "bstack context key"]`, key id `1`, over the bytes `bstack context key v1`, a line feed and the label |
| with none | protocol `[2, "bdns publisher"]`, key id `1`, over the bytes `bdns publisher key v1` |

A context is a name of the publisher's choosing for what the home holds,
usually the zone's domain without its last dot: lowercase letters, digits
and `.`, `_`, `-` between them, 255 at most. It is one name: a `/` is
refused. It is in no record. Two homes
with different contexts write under keys nobody but the wallet can tie
together, on one wallet or on two, and each is paid at its own fund
address. Coin still tells what coin tells: two homes funded from one
payment, or from one wallet's coins, are tied by that.

What this hides, exactly: the identity, and with contexts, one home from
another. The chains of one home share the publisher key, and their pool
outputs come from shared transactions, so they can be grouped with each
other.

**Domains are unlinkable by default.** One home holds one zone: a record
set and its origin. A second domain takes a home of its own, and on a
shared wallet that home has a context of its own, since a wallet gives
every home that has no context the same publisher key. bdns makes this
the default:

| Where | Default | To group on purpose |
| --- | --- | --- |
| `init` with `-wallet` and no `-context` | a random context, `home-` and 20 hexadecimal digits, printed and kept in `config.json` | `-linked`: no context |
| `create` in a home that holds a zone | refused, exit 2 | `-linked` |
| `origin add` | refused, exit 2 | `-linked` |

A home with a key file of its own (no `-wallet`) has an identity no other
home has, and so a publisher key no other home has, with or without a
context.

bdns never spends two homes' coin in one transaction: each home spends
only the coin in its own `wallet/`, paid to its own fund address. What
ties two homes together on chain is how they are paid. Pay each home in a
transaction that pays no other home, from coins that were never spent
together with another home's payment; a wallet that picks its own coins
and returns change to itself may join them, so pay from separate funds
where the grouping matters. `bdns fund` says so each time it prints the
fund address.

Other things a reader can compare across zones: a guard key and a
recovery key are written in a zone's state, so the same one in two homes
groups them; use one of each for each home. States published at the same
moments can be grouped by their timing.

A home keeps the context it was made with. The first command that opens
the home writes its publisher key and context to `state.json`; from then
on a `context` that is changed, added or taken away in `config.json` makes
every command exit 1, before the home is paid as well as after. A coin is
checked again where it is spent: one paid to another key than the home
signs with is passed over with a note naming the cause, stays in the
wallet, and the next coin is tried. One made without a context
keeps the key it has; to move a zone to a context, make a new home and
publish the zone from it.

The ways back from a mismatch:

| The home | What to do |
| --- | --- |
| `context` in `config.json` was edited | set it back to the context the error names |
| the first command ran with a mistaken context, and the home holds no chain, pool output, record or coin | `bdns init -context NAME -repin` (`-context ""` for none): the home forgets its key and the next command keeps the new one. Coin paid to the old key's address and never taken in with `bdns fund` is spent only under the old context |
| it holds any of those | it keeps its context. A zone moves to another by a new home that publishes it |
| made by 0.10.0 with a `/` in its context | it keeps opening on its key, with a note, as long as `state.json` names that key or its wallet holds coin. A new home takes no `/` |
| its coin was paid under a context that `state.json` did not record (0.10.0, context changed before the first write) | the coin is passed over and stays in the wallet. A new home on the same wallet with the context the coin was paid under takes it in with `bdns fund -txid TXID` and spends it |

A home written before the publisher key existed (bdns 0.2.0 and earlier)
goes on writing its chains under the identity, since its chains and pool
outputs are already there, and every command says so.

### DNSSEC signing keys

A home's DNSSEC keys, the ones that sign its zones (`sign`, spec.md section
6.1), are made from wallets the way the publisher key is, so nothing of a
private key is written to disk and the wallets are what to back up. There
are two sources:

| Key | Made from | Needed |
| --- | --- | --- |
| ZSK, signs every record set but the DNSKEY set | the home's own wallet | at every signing |
| KSK, signs the DNSKEY set; its DS is at the parent | the **KSK source**, kept apart: a key file (`bdns guard new` makes one) or another BRC-100 wallet's URL, named by `ksk_wallet` or `-ksk-wallet` | only to sign the DNSKEY set and to roll the KSK |

Why two: a resolver trusts the zone's keys only through the DNSKEY set the
KSK signs. With the KSK apart, a stolen home wallet gives the thief the
ZSK and the chains, but not a DNSKEY set of their own keys, so validating
resolvers refuse a forged key set. The DS at the parent, held through the
registrar, is the third factor. The KSK source uses its own root with the
home's context, so one source serves several homes, each with a KSK of its
own, and nothing on the chain ties them. A KSK source that is the home's
own wallet is refused, except with `-hot-ksk` (a lab or a test).

`bdns key ksk` makes a KSK from the source and records its public half and
generation in `state.json`; `bdns key show` and a DS for the parent read
the record, so the source can stay offline.

A key is held in memory while it is used and is used through Go's
`crypto.Signer`, so a hardware module can hold one instead without a
change to what signs. Every key is ECDSA P-384, DNSSEC algorithm 14. The
derivation is fixed, the same for both sources:

| Step | Value |
| --- | --- |
| HMAC | protocol `[2, "bdns dnssec key"]`, key id `1`, counterparty self, over the bytes `bdns dnssec key v1`, a line feed, the home's context (empty for a home with none), a line feed, the role, a line feed and the generation in decimal |
| role | `ksk` (DNSKEY flags 257) or `zsk` (flags 256) |
| generation | 1 to 4294967295; a roll takes the next |
| expand | HKDF with SHA-384 (RFC 5869): the 32-byte HMAC as input key, an empty salt, info `bdns dnssec key v1 p-384`, 56 bytes out |
| reduce | FIPS 186-5 A.2.1: the 56 bytes read big-endian as `c`; the private key is `(c mod (n - 1)) + 1`, `n` the P-384 order |
| DNSKEY | flags by role, protocol 3, algorithm 14, the public key as X then Y, 48 bytes each (RFC 6605) |

So the HMAC message for the first KSK of context `example.com` is
`bdns dnssec key v1\nexample.com\nksk\n1`. Every home with a context of its
own has keys of its own; every home with no context on one wallet shares
the keys a wallet gives such a home, as it shares the publisher key.

Test vector (`internal/dnskey`): from the HMAC whose bytes are `00 01 02
... 1f`, the private key is

```text
7d098e8bddda1aea9956170e9211893430a0a429cb2f32a44f33a7dfd626b6846fc2263e77e4157382c537b84792f811
```

and as a KSK of `example.com` (generation 1):

```text
example.com. 3600 IN DNSKEY 257 3 14 30xgZCWWuwcq8t9rgLTadOR9Zh80Kk8F7JygsbBJg5nzPBlIEq3/ptqt24CqBbme1G263EMWdVe5b2OrDqoVNH7zuWEbX+L3Xp4T+od1Gw53VWeg4sFrXmWgmjP2O7Nm ; key tag 64662
example.com. 3600 IN DS 64662 14 2 959448665082d4428e603362e88948d23cefa8b3e216bdc24f34efef6e62de35
```

What holding a source means: whoever has its root, or can have it compute
this HMAC, can make its keys. For the home's wallet that is the ZSK, and
they could already write the zone's chains under the publisher key; for
the KSK source it is the KSK. A BRC-100 wallet
answers `createHmac` with the HMAC itself, so a wallet over the wire hands
it to `bdns`, as it does for the publisher key. A key is not the
publisher key: DNSSEC has no algorithm for its curve.

## 2. Exit codes

| Code | Meaning |
| --- | --- |
| 0 | done |
| 1 | failed: anything not named below, such as a network that does not answer or a token the network refused |
| 2 | a command line or a configuration that cannot be used |
| 3 | not mined yet: a transaction this command needs mined has no block. Nothing was built on it; run the command again after the block, or with `-wait` |
| 4 | the pool is too shallow: the depths are printed, and `bdns fund` builds it |
| 5 | a static check refused the state: the check's label is printed, and nothing was signed. For `show` and `prove`: the chain's latest state fails one of checks C2 to C7 (spec section 8) or the guard check (spec section 5.1). It is printed with the check, and is not rendered |
| 6 | what a host answered does not verify, or a proof does not hold |
| 7 | an overlay host did not take what was published: the state is kept and mined all the same, and `bdns confirm` sends it again |

## 3. The pool: no publish waits for a block

A publishing command spends outputs that are already mined. It makes no
funding of its own and waits for no block: when the pool cannot give what
it needs, the command stops at once with exit code 4 and the depths.

| Output | Key | Spent by | Default depth |
| --- | --- | --- | --- |
| record set chain output | key id `chain`, record set protocol | a new record set's first token: it is the chain's anchor and pays for the token | 1 |
| origin chain output | key id `chain`, origin protocol | a new origin's first token | 2 |
| record set leaves output | key id `leaves`, record set protocol | the carrier of one leaves piece (one for each 128 KiB of a state's leaves object) | 16 |
| origin leaves output | key id `leaves`, origin protocol | the carrier of one leaves piece | 16 |
| fee coin | the wallet's own key | every token after a chain's first | 8 |
| attach output | key id `attach`, protocol `[1, "bdns member"]` | the carrier of one member, finding or challenge a web host writes or renews (section 5) | 0 |
| host output | key id `host`, protocol `[1, "bdns member"]` | the carrier of one host record | 0 |

`bdns fund` makes them all in one transaction, a **split**, paid for by the
wallet's largest coin. The outputs are ready once the split has a block:
`bdns fund`, `bdns pool` and every publishing command ask for its proof
once and take it. A chain output
holds `pool.chain_sats` satoshis (default 1000), a fee coin `pool.fee_sats`
(default 1000), and a leaves, attach or host output 1.

A publisher's home needs no attach or host output; a web host's sets
`pool.attach` and `pool.host` (section 5).

The `pool` block of `config.json`:

```json
{
  "pool": {
    "attach": 0,
    "chain_sats": 1000,
    "fee_sats": 1000,
    "fees": 8,
    "host": 0,
    "leaves_origin": 16,
    "leaves_record_set": 16,
    "origins": 2,
    "record_sets": 1
  }
}
```

A token's change returns to the wallet when `bdns confirm`, or the next
publishing command, takes the token's proof, and is a fee coin again
while it can pay a fee. So one fee coin pays for several states, one
state a block.

A wallet coin is recorded in `state.json` as taken before it leaves
`wallet.json`, and every file is synced with its directory before
anything is sent. A command stopped part way loses nothing: the next one
returns a coin that no recorded transaction spends.

A token or a split that the network refuses is dropped, and what it took
goes back: its coin to the wallet, its chain output and leaves outputs to
the pool. Two things do not go back. An output the network shows spent by
another transaction is recorded as spent (`spent` in `state.json`) and
reported. The leaves outputs of a state whose pieces a host was already
sent stay spent, since a host reads another carrier on the same output as
a conflict.

A state is published before it mines (spec section 12.3), and the state
after it is built only on a mined one. So one chain takes one new state a
block. A command that finds the latest state unmined says so and exits
with code 3; `-wait D` makes it wait up to `D` instead. Changes that
belong together go in one state: `bdns import`.

## 4. Commands

### init

```text
bdns init -hosts URLS [-network main|test|regtest] [-chain SPEC] [-settle SPEC]
          [-headers SPEC] [-wallet URL] [-context NAME [-repin]] [-linked]
```

Creates the home: the identity and `config.json`. An existing identity is
kept and an existing `config.json` is not overwritten. Prints the identity
key. `-wallet URL` names a BRC-100 wallet on this machine instead of
making a key file. `-context NAME` gives the home a context (section 1,
the publisher key): use one for each home, the zone's domain for a home
that holds one zone. NAME is one name, with no `/`. On a home that
exists, `-context` changes nothing: a NAME that is not the home's context
exits 2 and says so, unless `-repin` is given and the home holds no chain,
pool output, record or coin (section 1); then the home takes NAME.

A new home with `-wallet` and no `-context` is given a random context,
named on standard error, so that its publisher key is unrelated to any
other home's (section 1, domains are unlinkable by default). `-linked`
gives it no context instead: the key the wallet gives every home with
none. A home whose `config.json` was lost takes the context its
`state.json` records; one whose `wallet/` holds coin and that has no
`state.json` is refused until `-context NAME` or `-linked` names it.
`-repin -context ""` on a home with a wallet and a context takes
`-linked` as well.

### fund

```text
bdns fund [-txid TXID | -beef FILE [-refuse-unmined] | -pay S [-wallet URL] | -blocks N | -from H [-to H]]
          [-wait D] [-no-split] [-record-sets N] [-origins N]
          [-leaves-record-set N] [-leaves-origin N] [-fees N] [-attach N] [-host N]
```

Takes a payment to the fund address into the wallet, then tops the pool up
to its depths with one split. With no flags it only tops up, and prints
the identity, the publisher key, the fund address and the pool.

| Flag | Meaning |
| --- | --- |
| `-txid` | take a mined payment by its txid: fetched with its proof, the proof checked against the headers |
| `-beef` | take a payment handed over as BEEF, a file or `-` for standard input |
| `-refuse-unmined` | with `-beef`, take a mined payment only |
| `-pay S` | ask a BRC-100 wallet to pay `S` satoshis to the fund address, and take the payment it hands back |
| `-wallet URL` | with `-pay`, the wallet that pays (`json+http://127.0.0.1:PORT`); default the home's `wallet_url` |
| `-blocks`, `-from`, `-to` | coinbase, only on a regtest chain you run |
| `-no-split` | take the payment and build nothing |
| `-wait D` | wait up to `D` for the split's block, or for the block of a payment taken before it mined; exit 3 if it has none by then |
| the depth flags | a depth for this run, in place of the configuration's |

`-pay` replaces paying the address by hand and then `-txid`: the wallet
asks its user to approve the payment, picks the coins and keeps the
change, and hands back the payment as BEEF, which is taken as `-beef`
takes it. A payment taken before its block waits in the pool until it
mines; `bdns fund`, `bdns pool` and every publishing command collect its
proof, and the next `bdns fund` builds the pool from it. A wallet that made a payment and did not hand it over
(one held for review) names its txid: take it with `-txid` once it has
a block (exit 3).

Run it ahead of time, or in the background with `-wait`. Without `-wait`
it returns as soon as the split is sent. It prints a note on standard
error each time: pay the fund address in a transaction that pays no other
home (section 1).

### withdraw

```text
bdns withdraw [-wallet URL] [-sats N] [-yes]
bdns withdraw -redeliver TXID [-wallet URL]
```

Pays the wallet's free coin back to the home's BRC-100 wallet: the
home's `wallet_url`, or `-wallet URL`, on this machine (loopback only).
The payment is BRC-29 to the identity key that wallet answers. withdraw
takes no address and no key, so a command line cannot send the home's
coin anywhere else.

| Flag | Meaning |
| --- | --- |
| `-sats N` | pay `N` satoshis and keep the change; default every free coin, less the fee |
| `-yes` | pay; without it, print what would be paid and spend nothing |
| `-redeliver TXID` | hand an earlier withdrawal to the wallet again; spends nothing |
| `-wallet URL` | the wallet paid (`json+http://127.0.0.1:PORT` or the wire); default `wallet_url` |

Only free coin is paid: mined wallet coins locked to this home's key.
The pool's outputs (chain, leaves, attach and host), coins another
command took, and payments, splits or change not mined yet stay where
they are. A withdrawal pays the network's rate, at least 20 satoshis (a
one-coin withdrawal pays 20, not the 100 a token's transaction pays),
and keeps change of 20 satoshis or more; a `floor` or `dust` in the
`fee` block stands in their place. `-sats` under that dust threshold is
refused. The withdrawal
is recorded in the home with its notice before it is sent, and the
notice is then copied to `withdrawals/TXID.json`. Then it is handed to
the wallet (`internalizeAction`). If the wallet does not take it,
nothing is lost: the coin is paid on chain, and `-redeliver` hands it
over again. `-redeliver` hands over only a withdrawal the home recorded,
which it sends first if a stopped run did not, or a notice whose
transaction the chain view shows. A notice the network refused is
marked so and is never handed over. A withdrawal not yet sent is sent again by `bdns fund`, as a
split is, and its change enters the wallet once it mines.

Coin paid back to the wallet is the wallet's: once the wallet spends it
with other coin, the home and the wallet are tied together on chain.

### pool

```text
bdns pool [-json]
```

Prints, for each kind of output, how many are ready and how many wait for
a block. With `-json`, one object:

```json
{"record_sets":{"ready":1,"pending":0},"origins":{"ready":2,"pending":0},
 "leaves_record_set":{"ready":16,"pending":0},"leaves_origin":{"ready":16,"pending":0},
 "attach":{"ready":0,"pending":0},"host":{"ready":0,"pending":0},
 "fees":{"ready":9,"pending":0},"wallet":{"outputs":9,"satoshis":9999996753}}
```

A fee coin is any mined wallet coin that can pay a small token's fee.

### create

```text
bdns create [-domain NAME] [-recovery PUBKEY] [-linked]
```

Mints a record set and one origin over it, each a chain of its own: the
origin's `base` is the record set, and the record set's `accepts` lists
the origin's commitment. Prints both identifiers and topics, the control
proof of spec section 11, and the identifiers as a host's `BDNS_ZONES`
takes them:

```text
record set <64 hexadecimal digits>
topic      tm_bdns_<28 letters>
origin     <64 hexadecimal digits>
topic      tm_bdns_<28 letters>
txt        _bdns.example.com. TXT "v=bdns1 zone=<28 letters> key=<66 hexadecimal digits>"
renderer   {"domain":"example.com","origin":"<origin>","key":"<genesis key>","record_set":"<record set>"}
hosts      BDNS_ZONES=<record set>,<origin>
```

The `renderer` line is the zone entry of a renderer's configuration
([render.md](render.md) section 1), ready to paste. With its
`record_set`, a new zone renders after one `bdns confirm`.

`-domain` is kept in the home, so that later commands may name the origin
by it, and is in no record. `-recovery` is a public key that may replace a
lost owner key; its SHA-256 goes in the origin.

A home holds one zone. In a home that holds one already, `create` exits 2
unless `-linked` is given; with it, both zones are written under the same
publisher key, can be grouped by anyone, and the command says so.

A host admits a chain only when its operator carries the chain's topic. A
host that does not yet is reported (exit 7), and `bdns confirm` sends the
states again once it does.

### origin add

```text
bdns origin add -linked [-zone ID] [-domain NAME] [-recovery PUBKEY] [-wait D]
```

Mints a second origin over a record set of this home: a new origin chain,
and a new state of the record set that lists its commitment beside the
others. It prints the new origin's lines as `create` does, its `renderer`
line among them. The two domains share the publisher key and the record
set, so anyone who knows both can group them: without `-linked` the
command exits 2.

### set, delete

```text
bdns set    [-zone ID | -origin ID] [-scope ORIGIN] [-wait D] [-guard KEY] NAME TTL TYPE RECORD...
bdns delete [-zone ID | -origin ID] [-scope ORIGIN] [-wait D] [-guard KEY] NAME [TYPE]
```

`set` writes one record set in zone file form, one argument for each
record, and replaces every record of that name and type:

```text
bdns set www 300 A 192.0.2.1 192.0.2.2
bdns set @ 3600 MX "10 mail" "20 backup.example.net."
bdns set @ 300 TXT '"v=spf1 -all"'
bdns set -origin example.com api 60 A 192.0.2.9
bdns set -scope example.org shop 60 A 192.0.2.81
```

`delete` removes the record set of a name and type, or with no type every
record set of the name.

| Flag | The leaf goes to |
| --- | --- |
| neither | the record set, with no scope: every origin over it answers the leaf |
| `-scope ORIGIN` | the record set, scoped to one origin |
| `-origin ID` | the origin's own leaves |

A chain is named by its identifier or by the domain the home keeps for
it; `-zone` may be left out when the home holds one record set.

**Names.** `@` is the origin. A leaf's name is relative to the origin. A
name in a record's data is relative to the origin when it is written
without a trailing dot and absolute when it ends in one, and is always
encoded as a name part (spec section 3), never as bytes:

| Type | Data |
| --- | --- |
| NS, CNAME, PTR, DNAME | the name |
| MX | the preference, then the name |
| SRV | priority, weight and port, then the name |
| SVCB, HTTPS | the priority, the target name, then the parameters |
| a type with no name in its data (A, AAAA, TXT, CAA, DS, TLSA and others, or `TYPE<n>` in RFC 3597's form) | its wire bytes |
| any other type whose data carries a name | refused: bdns has no layout for it yet |

Names are read in lower case.

**Checks before signing.** The new state is held to the checks of spec
section 8 (C1 to C7), and then to C3 to C7 over what each origin of this
home would answer with it (spec section 6). A state a check refuses is not
signed: the command prints the check and its label, takes nothing from
the pool, and exits with code 5. So is a protected change of a chain with
a guard that the guard does not sign (guard, below).

### import

```text
bdns import [-zone ID | -origin ID] [-scope ORIGIN] [-domain NAME] [-wait D] [-guard KEY] ZONEFILE
```

Reads an RFC 1035 master file for the domain into one new state. It
replaces every leaf of the place the flags name (as `set`) and leaves the
others. Names at or under the domain, a leaf's own and those in data, are
written relative to the origin; any other name in data stays absolute.
SOA, RRSIG, NSEC, DNSKEY, NSEC3, NSEC3PARAM, CDS and CDNSKEY records are
left out, with a note for each type: a renderer writes them. NS records
at the apex are kept. `$INCLUDE` is not followed, and the records of one
name and type must share one TTL.

### cut

```text
bdns cut [-origin ID] [-wait D] [-guard KEY] [-ttl N] [-ds RECORD]... [-digest 2|4] [-dnskey RECORD|none]... NAME NS...
bdns cut -drop [-origin ID] [-wait D] [-guard KEY] NAME
```

Delegates NAME to a child zone: its NS records, its DS records and, for a
child signed by several operators, the cut's keys, in one new state of an
origin's own leaves (`-origin`, by default the home's one origin),
replacing the NS and DS records NAME had, and its keys when `-dnskey` is
given. Why the origin's own
leaves: a record set does not know which origins answer with it, so a
member rule at a cut is let through only there (spec section 6.1, "At a
cut"), and the DS that ties the child's keys to the parent's belongs with
the delegation. Why one command: NS and DS go in the same state, so no
signed state names the cut without its DS.

| Flag | Meaning |
| --- | --- |
| `-ds` | a DS of the child, repeated for more: DS data (`TAG ALG TYPE DIGEST`, the digest in one or more groups of hexadecimal digits) or a whole DS, CDS, DNSKEY or CDNSKEY record of the child's apex. With no `-ds` the delegation is insecure, and says so once the state is written |
| `-digest` | the digest type of a DS made from a DNSKEY: 2 (SHA-256, the default) or 4 (SHA-384) |
| `-dnskey` | the cut's keys, repeated for more: each operator's ZSK (and any it has published ahead of a roll), as DNSKEY data (`256 3 14 KEY`) or a whole DNSKEY or CDNSKEY record of the child's apex. They replace the keys NAME had. Without `-dnskey` a cut keeps the keys it has; `-dnskey none` clears them, alone. A cut without keys is a single operator's |
| `-ttl` | the NS and DS records' TTL, default 3600. The cut's keys are of TTL 3600 whatever `-ttl` is: the `bdns-multi` policy's `dnskey-ttl` ([render.md](render.md) section 10.1), since the server's keys and the cut's are one record set of one TTL |
| `-drop` | removes NAME's NS, DS and keys, and the glue under it |

A DS is held to what a resolver can use; anything else exits 2:

| Field | Taken |
| --- | --- |
| algorithm | 8, 10, 13, 14, 15 or 16, the algorithms RFC 8624 has a signer use or a validator support. Algorithm 0, the RFC 8078 delete form, in any of the four record forms, is refused: a cut with no `-ds` is the insecure delegation. The P-384 rule is for the keys `bdns` makes; a child zone's keys are its operator's |
| digest type | 2 (SHA-256, 32 bytes) or 4 (SHA-384, 48 bytes), the digest that long. SHA-1 (1) is refused, RFC 8624 |
| a DNSKEY or CDNSKEY | protocol 3, flags with ZONE and SEP (257), not REVOKE (RFC 5011) |
| at a cut with keys | algorithm 14 only: every operator signs with one algorithm (RFC 4035 section 2.2, RFC 8901 section 4) |

A `-dnskey` is held to the form of the cut's keys (spec section 8, C5
rule 8); anything else exits 2:

| Field | Taken |
| --- | --- |
| flags | 256, a ZSK. Every operator signs with a KSK and a ZSK of its own; its KSK is named by its DS, and no operator signs with a combined key (CSK) |
| protocol | 3 |
| algorithm | 14, ECDSA P-384 |
| key | 96 bytes |

The cut's keys need, and otherwise exit 2:

- the cut's member rule (`bdns grant -origin` after the first `cut`):
  without it no child zone is written, and the keys would reach nobody;
- `-ds`, every one of algorithm 14, in the same run, whether the keys are
  given or kept: check C3 holds the cut's keys to such a DS set.

Why the chain carries them: each operator's server signs its copy of the
child with its own keys, and a resolver that holds one operator's DNSKEY
set validates another's answers only when that set holds the other's ZSK
(RFC 8901 model 2). Each renderer writes the cut's keys into its child
zone, and its server keeps them beside its own
([render.md](render.md) section 10.1, "Several operators", with the order
of cuts to add or remove an operator and to roll a key).

The apex is no cut (exit 2): its NS records are written with `bdns set`.
On an origin with a guard, a cut's NS, DS and keys and its glue are
protected names (spec section 5.1): `cut`, `cut -ds`, `cut -dnskey` and
`cut -drop`, and `set -origin` of glue, each need `-guard`, as `guard`
below says, and exit 5 without it, naming the records. In a signed origin
the state is signed as it is written: the DS is signed by the ZSK, and the
NS, any glue and the cut's keys are not. A name the origin answers at or
under the cut, other than its NS, DS, glue, member rule and the cut's
keys, is refused by check C5 (exit 5), whichever chain it is on.

Glue, an A or AAAA record of an NS target under the cut, is written with
`bdns set -origin`, and the cut's member rule with `bdns grant -origin`
after the cut. `-drop` of a cut that still has a member rule exits 2:
`bdns grant -origin -drop NAME` first, since in a signed origin a member
rule is let through only at a cut. `-drop` removes every A and AAAA
record at or under the cut in the origin's own leaves, and names each:
C5 lets only glue stand there, and without the cut it would be served,
and signed, as the parent's own data.

### grant, advert

```text
bdns grant  [-zone ID | -origin ID] [-scope ORIGIN] [-wait D] [-guard KEY] NAME KEY...
bdns grant  [flags] -org ORIGIN -hall HALL NAME [KEY...]
bdns grant  -drop [flags] [-org ORIGIN] NAME [KEY...]
bdns advert [-zone ID | -origin ID] [-scope ORIGIN] [-wait D] [-guard KEY] NAME
```

A name with a **member rule** (spec section 4.1) answers its members'
addresses, decided by the renderer at every pass ([render.md](render.md)
section 5), and has no A, AAAA or CNAME record of its own in the same
place: `grant` and `advert` refuse such a name, naming those records, and
sign nothing. Delete them first.

| Command | Member rule at NAME |
| --- | --- |
| `grant NAME KEY...` | `grant`: the keys are added to the ones NAME grants. The renderer answers members whose writer is a listed key |
| `grant -org ORIGIN -hall HALL NAME [KEY...]` | `grant`, naming the borg organization `[HALL, ORIGIN]`: the renderer also answers members whose writer the organization grants `bdns/write/<zone>/<name>` (spec section 4.1). It replaces any organization the grant named; listed keys are added as above |
| `grant -drop NAME KEY...` | the keys are taken off the grant; with no key and no organization left, the rule is removed |
| `grant -drop -org ORIGIN NAME` | the organization is taken off the grant; with no key left, the rule is removed |
| `grant -drop NAME` | the rule is removed, `grant` or `advert`: NAME answers no member |
| `advert NAME` | `advert`: the live bweb servers that advertise the site NAME is bound to |

With `-org`, the organization grants who may write a member: an admin
of it grants a web host's writer key the permission, for one name
(`bdns/write/example.com/www.example.com`) or every name of the zone
(`bdns/write/example.com/*`), with borg's own commands, and revokes it
the same way, with no new state of the zone. `-org` is the
organization's origin, 72 hexadecimal digits (the outpoint its chain began
on), and `-hall` the hall its chain lives in. One organization, and one role in it, may
grant both a bdns name and the bweb site behind it (`bweb/write/<site>`
and the like): the permissions differ by service.

A key is 66 hexadecimal digits: a web host's writer key, which its home
prints as `writer` (section 5). The flags place the rule as `set` does, so
one origin may grant other keys than its siblings (`-scope`, or `-origin`).

**`advert` is the unprotected mode**, and the command says so every
time, in these words:

```text
warning: shop.example.com is an advert name, the unprotected mode. It answers any
bweb server that advertises the site bound at _bweb.shop.example.com and passes the
renderer's challenge: servers you did not choose, whose operators you do
not know. A reader that cannot verify what it is served may reach them.
Its CAA is yours alone to set, and no CAA allows any authority. A grant
name (bdns grant) answers only the writers you list.
```

### bind

```text
bdns bind [-zone ID | -origin ID] [-scope ORIGIN] [-wait D] [-guard KEY] [-ttl N] NAME SITE
bdns bind -drop [flags] NAME
```

Writes the binding of NAME to a bweb site, `_bweb.<NAME> TXT "v=bweb1
site=<SITE>"` (spec section 11), SITE the site's identifier in 64
hexadecimal digits, TTL 300 unless `-ttl`. It replaces NAME's binding.
`-drop` removes it, and a member name with no binding answers no member.

### guard

```text
bdns guard new  FILE
bdns guard set  [-zone ID | -origin ID] [-guard KEY] [-wait D] NEWKEY
bdns guard drop [-zone ID | -origin ID] [-guard KEY] [-wait D]
```

The **guard** (spec section 5.1) is a second key. Once a chain names one,
a state that changes a protected name needs the guard's signature as well
as the owner's: a thief of the home alone cannot move a name to his own
site or servers. The protected names are every `_bweb` name, CAA, member
rules, every NS and DS (the apex's and each cut's), glue and a TXT at a
wildcard name; the guard itself is protected too, so changing or
dropping it needs it. Glue is what answers for the address of a
nameserver an NS record names relative to the zone (`ns1`, not
`ns1.example.com.`): its A and AAAA records, and a CNAME there, a
wildcard A, AAAA or CNAME above it, or a DNAME above it. A refusal marks
it `(glue)`.

The home never holds the guard. `-guard KEY` (or `guard` in
`config.json`) names where it is, read for the one signature a command
needs:

| KEY | The guard is |
| --- | --- |
| a file | a private key, 64 hexadecimal digits on one line, mode 0600 or tighter (`bdns guard new` makes one); a regular file, never a symbolic link. Kept on a removable disk or another machine, it is on this one only while a protected change is signed. A key file inside the home is used with a warning: a thief of the home has it too |
| `http://127.0.0.1:PORT` | a BRC-100 service wallet on this machine, on the wallet wire: the guard is its identity key, and it is asked for the signature |
| `json+http://127.0.0.1:PORT` | a desktop wallet application's JSON interface on this machine, the same way |

A new guard is never the home's own wallet (`wallet_url`). A state
names its guard key, and a wallet's guard key is its identity key: the
state would publish the identity that the publisher key keeps off the
chain, and it would guard nothing the wallet cannot sign alone. `guard
set` with such a guard exits 2; use a key file or another wallet. A chain
that already names the home's own wallet as its guard (0.10.0 allowed it)
is written as before, with `-guard` naming that wallet; change it for a
guard of its own with `bdns guard set -guard WALLETURL NEWKEY`.

`guard new FILE` makes a key file, never over an existing one, and prints
its public key. `guard set NEWKEY` names a guard on the record set (or
with `-origin`, on an origin). NEWKEY is a key file or a wallet URL, as
`-guard` takes, never a bare public key: before the state is written, the
new guard signs a fresh message under its `guard` key of the chain's
protocol, and the signature is checked against its key. A guard nobody
can sign for would freeze every protected name for good, so a key the
command cannot sign with is refused (exit 2). An origin's own leaves win over its record set's (spec
section 6), so a publisher that protects a name guards the record set and
each origin. `guard drop` removes it.

**A protected change without the guard is refused, by name.** Every
command that writes a state (`set`, `delete`, `import`, `cut`, `grant`,
`advert`, `bind`, `guard`) compares the protected leaves and the guard of
the new state with the latest state's (`sign`, `keep -sign` and `roll`
change no leaf, so they need no guard). When the chain names a guard and
they differ, the command reads the guard key, checks that it is the
chain's guard, signs, and holds the state to the guard check before
anything is sent. With no guard key, or another key, it exits with code
5, signs nothing, and names what the change touches:

```text
bdns: refused: record set 5d1c7f0a9b3e has a guard, and this changes a protected name:
_bweb.www.example.com TXT. The guard key must sign it too: -guard FILE or -guard URL;
nothing was signed
```

A change of an unprotected name needs no guard. `bdns show` prints the
chain's guard. A lost guard key cannot change a protected name again, nor
the guard: back it up as the wallet is.

### confirm

```text
bdns confirm [-zone ID | -origin ID] [-wait D] [-repiece]
```

For each chain of the home, or the one named:

- when its latest token has mined: records the proof, returns the token's
  change to the wallet, and sends the token in its mined form (the token
  and the transaction it spends, each proven) to every host that does not
  hold it;
- when it has not: sends it again to the settlement leg and, unmined, to
  the hosts that have not taken it, and exits with code 3.

Every publishing command does the first half for the chain it writes
before it builds a state. A host that already holds a token unmined
learns that it mined from its own proof source or from the next state's
BEEF (spec section 12.3), not from being sent it again; the mined form is
what a host that holds nothing of the token admits.

**A host that lacks earlier states is brought level.** Such a host would
refuse the latest state as `orphan` (spec section 12.2, rule 12). So
before the latest state goes to a host that did not take the state before
it, `confirm` (and the send step of every publishing command) asks the
host what it holds (the `state` question) and sends each state after
that, oldest first, in its mined form, each after its leaves pieces. Then
it sends the latest state as above.

- **The tokens.** The home keeps the latest two. An earlier token is read
  from the chain view by walking back: each token spends the one before
  it. Each step is held to the chain (a state of the same chain at one
  `seq` less, which the next follows), and each proof is the chain view's,
  checked against the header source. At most 1,000 states are sent to one
  host in one run.
- **The pieces.** A host also needs every piece of a state's leaves object
  (rule 14), unless it holds them from another state of the same object.
  They are taken from, in order:

| Source | Cost | When |
| --- | --- | --- |
| `pieces/` | none | the latest two states, and carriers an earlier `-repiece` minted |
| another host of `config.json` that holds the state (its `leaves` answer) | none: the same carriers, held to the state's `data` and `size` | any state |
| new carriers, from the object under `objects/` | one leaves output of the pool a piece | only with `-repiece`, and only when the host refuses the token sent alone |

A carrier spends a leaves output, and the home does not keep which output
an old state's carriers spent, so a carrier cannot be rebuilt as it was.
A state whose pieces neither the home nor another host has is first sent
alone: the host may hold its object from an earlier state. A host that
lacks them refuses it (`no-leaves`), and the line says to run
`bdns confirm -repiece`. With `-repiece` the refused token gets new
carriers and goes again. They are written under `pieces/` and recorded
(`repieced` in `state.json`) with the outputs they spend before anything
is sent, so a later run whose send must be tried again sends the same
carriers and spends nothing more.

### show, log

```text
bdns show [-zone ID | -origin ID] [-host URL] [-json]
bdns log  [-zone ID | -origin ID] [-host URL] [-from SEQ] [-json]
```

`show` prints the chain's latest state and its records; `log` prints
every state: seq, token, mined or not, owner, and the leaves it added
(`+`), removed (`-`) and changed (`~`) from the state before it. `-zone`
takes any chain's identifier.

Nothing a host says is believed. Each read:

1. takes the chain's tokens from seq 0 (`log`) and holds each to its
   identifier, its place, continuity with the state before it, the
   outpoint it spends, its lock and its field signature. The first
   token's anchor must be a chain output of the genesis key, read from
   the transaction that holds it: from the host's BEEF, or, when the host
   keeps the token mined and alone (a host that first took it mined
   does), from this home's chain view, held to the anchor's txid;
2. reads a token as mined when its own BEEF proves it, when the next
   state's BEEF proves it, or when this home's chain view has its proof,
   every proof checked against this home's header source;
3. takes the leaves object of each state it prints (`leaves`), holds each
   piece to the state's `data`, `size` and its index, and applies checks
   C1 to C7;
4. applies the guard check (spec section 5.1) to each state it prints,
   against the guarded state before it, as the renderer does.

A state that fails C1 does not verify (exit 6). A state that fails one of
C2 to C7, written by a tool that skipped the checks, or the guard check,
written without the guard's signature, is in the chain: a host admits it
and marks it not renderable (spec section 12.2, rules 16 and 17). The read
goes on through it, and decides this from the leaves itself, not from the
host's mark:

| Command | A state that fails one of C2 to C7, or the guard check |
| --- | --- |
| `log` | prints it with `fails check C4 (cname): not rendered`, or `not rendered: fails the guard check`, after its line, and goes on. The next state's change is against its leaves |
| `show` | when it is the latest state: prints it and its leaves with `status not rendered: ...`, then the state that renders (`renders`: the latest that passes every check, with its leaves, or none), and exits 5. `-json` adds a `check` member with the label (`guard` for the guard check) and a `renders` member: `seq`, `token` and `leaves`, with no `seq` when no state renders. A latest state after one with a critical extension this version does not know is printed with `status not rendered: the state at seq N has a critical extension ...` and the state that renders before it (`-json`: `stopped_by` with `seq` and `kind`), and exits 0 as for that state itself |
| `prove` | when it is the latest state: a host gives no proof against it; prints the check and exits 5 |
| `follow` | adds a `check` member to its line ([follow.md](follow.md)) |

The owner mends it with the next state, as any change: `bdns delete` or
`bdns set` on the home's latest state.

What a read cannot check is that the host answered its latest state: a
host can withhold a newer one.

### follow

```text
bdns follow [-zone ID | -origin ID] [-host URL] [-from SEQ] [-interval D] [-once]
```

Streams the chain's changes as JSON lines. See [follow.md](follow.md).

### profile, probe, explain

```text
bdns profile -config FILE [-path P]... [-json] NAME
bdns probe -config FILE [-ns HOST:PORT]... [-port N] [-roots FILE] [-allow-private] [-path P]... [-json] NAME
bdns explain -config FILE [-json] URL
```

They read the zones a renderer's configuration names (`bdns render`'s
file; back ends are not needed and nothing is written) and take no
`-home`. `profile` prints NAME's profile ([profile.md](profile.md)) and its
digest; `-json` prints the canonical document alone. `probe` computes the
profile, then asks each nameserver (`-ns`, default the zone's apex NS
names with their glue) for every record set, connects to each answered
address at `-port` (443) and holds its TLS key to the host records'
hashes, fetches the profile's paths (`-path`, default `/` and
`/manifest.json`) and reads `/manifest.json` against the bindings. An
address that is not global unicast (loopback, private, link-local,
shared), answered or a zone nameserver's, is skipped with a note unless
`-allow-private` is given, so a record cannot point the probe into the
prober's own network. A path starts with `/` and holds no backslash,
query, fragment or control character, from `-path` or from the checker.
It prints each difference and exits 1 when there is one; for `Set-Cookie`
it prints the cookie names, never their values. It publishes nothing. `explain` names, for what a reader sees at URL, the record behind
it: the zone and its states, the binding, each admitted member with its
member record, their TLS keys and authorities, members refused and why,
and from the checker the path's status, redirect and headers with the site
token that decides them.

```text
$ bdns explain -config render.json https://www.example.com/docs/
name      www.example.com                          zone example.com, origin state <outpoint>
binding   _bweb                                    site <id>, record set state <outpoint>
member    192.0.2.10                               member record <outpoint>, host <key>, writer <key>
tls key   sha256 <hash>                            host record key 10, host <key>
authority ca.example, account <uri>                host record keys 5, 6, 9, host <key>
object    /docs/ 200 "<etag>"                      site token <outpoint>
redirect  none
header    cache-control: no-cache                  site record, site token <outpoint>
```

### plan

```text
bdns plan [-json] [-config FILE] COMMAND ARGS...
```

Runs a write command (`set`, `delete`, `import`, `grant`, `advert`,
`bind`, `cut`, `guard set`, `guard drop`; any other is refused) as far as the leaves it would write and prints the difference
from the latest state instead of signing it: each record set added (`+`),
removed (`-`) or changed (`~`), which of them the guard protects, and the
checks across services (spec section 11): a site a `_bweb` binding names
is known to the local checker and its record answers the name, and a
name's `/manifest.json` agrees with its `_overlay` and `_trust` bindings.
`-config` names the renderer configuration whose checker is asked; without
it those checks are not made and the plan says so. Nothing is signed, paid
or sent. `-json` prints the machine form alone.

```text
$ bdns plan -config render.json set -home ~/.bdns www2 300 A 192.0.2.9
plan     example.com: 1 change(s), nothing signed
+ dns www2.example.com A: ttl 300: 192.0.2.9
check    site www.example.com: ok: site <id> answers the name, token <outpoint>
```

### prove

```text
bdns prove [-zone ID | -origin ID] [-scope ORIGIN] [-host URL] [-out FILE] [-state-out FILE] [-no-leaves] NAME [TYPE]
bdns prove -verify FILE -state FILE
```

Asks a host for a proof that the record set of a name and type is in the
latest state, or is not; with no type, for every record set of the name.
The proof is verified here against the root and count of the latest
state, which is itself verified as `show` verifies it, and must answer
the question asked. Prints `present` with the records, or `absent`, and
exits with code 6 when the proof does not hold. When the latest state
fails one of checks C2 to C7, or the guard check, a host gives no proof against it: `prove`
reads its leaves, prints the check, and exits with code 5. A proof a host
does give is held to the state's root, and then `prove` reads the state's
leaves too and applies the same checks: a state that fails one exits 5
although the proof holds, since no renderer writes it. `-no-leaves` skips
that read (the proof alone, as before 0.18.0).

`-scope` names an origin by its identifier or by the domain the home
keeps for it, as `set -scope` does.

`-out` writes the proof's bytes (spec section 13) and `-state-out` the
state token's BEEF. `prove -verify` holds a kept proof to the state record
a kept BEEF carries; it needs no home, and does not check the state's
place in its chain.

### key show, key ksk

```text
bdns key show [-zone DOMAIN] [-zsk N] [-ttl N]
bdns key ksk [-zone DOMAIN] [-generation N] [-ksk-wallet SRC] [-hot-ksk] [-ttl N]
```

The home's DNSSEC keys (section 1), as records at the zone's apex, each
DNSKEY with its role, generation and key tag in a comment. `-zone`
defaults to the home's context.

`key show` prints the ZSK of generation `-zsk` (default 1), made from the
home's wallet, then each KSK on record with its DS records, digest types 2
(SHA-256) and 4 (SHA-384), the form a registrar takes. It needs no KSK
source. It only reads: no lock, no lease (`-take-lease` exits 2), nothing
written; it opens the identity's key file and not the wallet's coin. A home whose wallet or context does not give the publisher key on
record is refused, as every command refuses it.

`key ksk` makes the KSK of generation `-generation` (default 1) from the
KSK source (`-ksk-wallet`, else `ksk_wallet`), records its public half in
`state.json` and prints its DNSKEY and DS. With no source, or a source
whose identity key is the home's own wallet's, it exits 2 and says why,
unless `-hot-ksk` is given; a KSK made so is marked "from the hot wallet".
`-hot-ksk` with a KSK source named (flag or `ksk_wallet`) exits 2, and so
does `-take-lease`: `key ksk` never moves another host's lease. A
generation already on record from another source exits 1: that source
alone makes it again. Both commands exit 1 on a `ksk` list in `state.json`
whose generations are not ascending and distinct, or whose keys are not
P-384 keys. `bdns sign` signs with them, and `bdns roll ksk` rolls to a
newer generation.

### key bundle

```text
bdns key bundle [-origin ID] [-ksk-wallet SRC] [-span D]
```

A session with the KSK source that makes, for each signed origin of the
home (or `-origin`), the DNSKEY set's signatures ahead: a **pre-signed
bundle**, as the root zone's KSK ceremonies make one. Why: under the
default lifetimes the DNSKEY set's signature falls due every three weeks,
and a KSK source kept offline should not be fetched that often. With a
bundle it is fetched once a span, or when the DNSKEY set changes.

| | |
| --- | --- |
| signatures | one for each `lifetime_seconds - refresh_seconds` of `-span` (default 90 days), rounded up: 5 by default, 64 at most |
| signature `i` | valid from the session plus `i` periods, less `inception_seconds`, for `lifetime_seconds`: each takes over as the one before falls due |
| over | the DNSKEY set the key set (`dnssec` in `state.json`) and `dnskey_ttl` give now, signed by the signing KSK |
| kept | in `state.json` (`bundles`), one bundle for each domain, replacing the one before. The signatures are public: each is published in the signatures object as it is carried |

Nothing on the wire changes: a bundle's signature is an ordinary RRSIG
over the DNSKEY set, carried as any other (`bdns sign`, "The keys"). It
prints, for each domain, when the bundle stops serving: when its last
signature falls due. A change of the DNSKEY set or of its TTL leaves the
bundle unused; `bdns key bundle` after the change makes one over the new
set. A key roll changes the DNSKEY set at each step that signs with the
KSK, so run `bdns key bundle` after a roll's last step, in the same
session with the KSK source. `bdns keep -sign` warns, at most once an hour,
when the bundle is over another set than the one served, or serves less
than 30 more days.

### sign

```text
bdns sign [-origin ID] [-domain NAME] [-wait D] [-ksk-wallet SRC] [-ksk]
          [-mname NAME] [-rname NAME] [-soa-ttl N] [-refresh N] [-retry N] [-expire N] [-minimum N]
```

Signs what an origin answers with its record set's latest state, and
publishes it as the origin's next state: a **signed origin state** (spec
section 6.1). Why the publisher signs, and not the server: a server that
holds no key can then refuse an answer but not forge one. The state
carries the DNSKEY set (key 19), the SHA-256 and size of the **signatures
object** (keys 20 and 21), the token of the record set state it covers
(key 22) and the critical extension `signed`. The object is kept under
`objects/` and published in pieces after the leaves pieces, each on an
origin leaves output of the pool.

What is signed is what a renderer writes, read by the renderer's own
code: what the origin answers, without its member rules, under the
domain the home keeps for the origin (`-domain` names it when the home
keeps none). A leaf a renderer would leave out exits 5: it would be
served unsigned. Then:

| Signed | By |
| --- | --- |
| every set the zone is authoritative for, the SOA among them | the ZSK |
| the DNSKEY set | the KSK |
| the NSEC chain: one NSEC for each name with a signed set and each cut, in RFC 4034 canonical order; NSEC, not NSEC3, since the names are on the chain anyway | the ZSK |
| a delegation's NS and its glue | nothing: the child zone's |
| the binding of a cut's name, `_bweb.<cut>` TXT (spec section 8, C5 rule 7) | nothing: the child zone's, which the renderer writes it in |
| a delegation's DS | the ZSK |

A name with a member rule answers what the renderer makes at each pass,
which nobody can sign ahead: in a signed origin it must be the name of a
cut, whose child zone the renderer writes and the operator's server signs
(spec section 6.1, "At a cut"; [render.md](render.md) section 10.1). Its
binding goes at `_bweb.<cut>`, in the origin's own leaves (`bdns bind
-origin`); put the DS of the child's KSK at the cut. A member rule
anywhere else exits 5 and signs nothing.

**The keys.** At the first signing the DNSKEY set is ZSK generation 1 and
the latest KSK on record (`bdns key ksk` first; with none, exit 2), kept
in `state.json` (`dnssec`). The ZSK is made from the home's wallet at
each signing. The KSK signs the DNSKEY set at the first signing, when the
set changed, when its signature has less than `refresh_seconds` left and
the KSK source is at hand, and with `-ksk`. Otherwise the latest signed
state's signature over the same set is carried, held to the set and to
the clock, with a warning once it is due; once it has run out, only the
KSK signs (exit 2 with no source). The KSK source is `-ksk-wallet`, else
`ksk_wallet`, else the home's own wallet for a KSK recorded with
`-hot-ksk`; one that does not give the KSK on record exits 1.

When the DNSKEY set's signature is due and the home holds a pre-signed
bundle over the same set (`bdns key bundle`), the bundle's signature that
is valid now and runs out last takes over, with no KSK source: the
summary says so. The KSK signs in its place only when the bundle has no
signature that is not due and the KSK source is at hand.

**The SOA** names each field the flags name, else the latest signed
state's, else what the renderer writes by default: `mname` the first
apex NS target, `rname` `hostmaster.<domain>`, refresh 3600, retry 600,
expire 604800, minimum 300, TTL 3600. A signed zone's renderer writes this
SOA and not its operator's. The serial is the origin state's `serial`
plus the covered record set state's `seq` (spec section 6), and a signed
state never names a lower one than the state before it. NSEC records take
the lesser of the minimum and the SOA's TTL (RFC 9077).

**Lifetimes**, from config.json's `signing` block:

| Key | Meaning | Default |
| --- | --- | --- |
| `lifetime_seconds` | how long a signature is valid from the signing | 4838400 (56 days) |
| `refresh_seconds` | `bdns keep -sign` signs again when less than this is left | 3024000 (35 days) |
| `inception_seconds` | how far back a signature's inception is put, for clocks behind | 3600 |
| `dnskey_ttl` | the DNSKEY set's TTL | 3600 |

The defaults ride out a signer that is off for four weeks: a new
signature every three weeks while it runs, five weeks of margin when it
stops. A lab that rolls keys in hours sets, for one, `lifetime_seconds`
21600 and `refresh_seconds` 14400 (valid 6 hours, signed every 2) and a
`dnskey_ttl` of 300.

**Every later state of a signed origin is signed.** `set`, `delete`,
`import`, `grant`, `advert`, `bind` and `guard` on a signed origin's own
leaves sign the state they write in the same way, carrying the DNSKEY
set's signature; when it cannot be carried they exit 2 and say so, and
`bdns sign -ksk-wallet SRC` comes first. A new state of the record set is
not signed by itself: until the origin's next signed state, a renderer
answers the state it covers whole. `bdns sign`, or `bdns keep -sign`,
signs it.

### roll

```text
bdns roll zsk [-propagation D] [-ksk-wallet SRC] [-wait D]
bdns roll ksk [-generation N] [-propagation D] [-ds-ttl D] [-ksk-wallet SRC] [-wait D]
bdns roll status
```

Rolls the home's ZSK or KSK by RFC 7583, in three steps. Each run does
the next step, signs every signed origin of the home with the key set the
step leaves, records the step in `state.json` (`dnssec.roll`) and prints
when the next step may run. Why steps with waits: a resolver may hold the
old DNSKEY set, the old data or the old DS until their TTLs run out, and
whatever it holds must still validate. A run before the wait has passed
exits 1 and says how long is left; a roll of the other key while one is
under way exits 2.

| Roll | Step | What changes | The next step waits |
| --- | --- | --- | --- |
| ZSK, pre-publish | 1, publish | the next ZSK generation joins the DNSKEY set; the old ZSK still signs | `-propagation` + the DNSKEY set's TTL, the greater of the one served before the step and after |
| | 2, active | the new ZSK signs; the old stays in the DNSKEY set | `-propagation` + the greatest TTL of a signed set served since step 1: each origin's state before step 1 and the one before it, and what each step served |
| | 3, retire | the old ZSK leaves the DNSKEY set | |
| KSK, double DS | 1, ds | nothing in the zone: the new KSK's DS records are printed, to add at the parent beside the old | `-propagation` + `-ds-ttl` |
| | 2, swap | the new KSK replaces the old in the DNSKEY set and signs it | `-propagation` + the DNSKEY set's TTL, the greater of the one served before the step and after |
| | 3, done | the old KSK's DS records are printed, to remove at the parent | |

A roll reads the TTLs of each origin's latest state and of the state
before it, and keeps the greatest seen from step 1 on (`dnssec.roll.ttl`).
A TTL lowered further back, within the old TTL of step 1, is not seen,
and data the old ZSK signed could outlive the step 2 wait: lower a TTL
no sooner before a ZSK roll than the old TTL, unless in the latest state.

`-propagation` (default 1 hour) is how long a signed state takes to reach
every server, beyond the TTLs; `-ds-ttl` (default 24 hours) is the
parent's DS TTL. A step that changes the DNSKEY set (ZSK 1 and 3, KSK 2)
is signed by the KSK, so it needs the KSK source (`-ksk-wallet`, else
`ksk_wallet`); ZSK 2 carries the DNSKEY set's signature.

A KSK roll takes a KSK already on record: `bdns key ksk -generation N`
first, from the source that will hold it, which may be another source
than the old KSK's. `-generation` names it, by default the first on
record above the signing one. Step 1 makes the new KSK from the source
before the parent is told of it, and step 2 is run once the parent
serves the new DS: the wait is the least, not a check of the parent.

Every origin's latest state must be mined before a step signs (exit 3,
or `-wait`). A step whose hosts did not take a state (exit 7) is
recorded all the same, and `bdns confirm` sends the state again. A run
stopped part way through a step, one origin signed and another not, keeps
the roll at the step before and does the step again. `roll status`
prints the key set and the roll under way.

A roll changes the DNSKEY set, so a pre-signed bundle made before it is
of no use after it (`bdns key bundle`): run `bdns key bundle` after a
roll's last step, in the same session with the KSK source.

## 5. A web host

A web host serves a site under its publisher's name: the publisher grants
the host's key (`bdns grant`), and the host's own home writes where its
server answers and offers it for the name. A host's home is a home like
any other (`bdns init`, `bdns fund`), and holds no chain.

### The writer key and the funding

**The writer is the home's publisher key** (section 1): it signs each
member, finding and challenge, and the host record names it as the host.
So the key a publisher grants is that key, one home serves one host, and
the identity appears in no record. Every command of this section prints
it as `writer`.

Each record rides a **carrier** (spec section 12.7), as a leaves piece
does: a transaction that is never mined, spending one output of the
home's pool, an attach output for a member, finding or challenge, a host
output for a host record. Those outputs are made and mined ahead of time
by `bdns fund` like every other (section 3): a record never makes its
funding and never waits for a block. A web host's `config.json`
sets their depths:

```json
{"pool": {"chain_sats": 1000, "fee_sats": 1000, "fees": 8,
          "leaves_origin": 16, "leaves_record_set": 16,
          "origins": 2, "record_sets": 1, "attach": 64, "host": 8}}
```

A `pool` block replaces the defaults whole: a key left out is 0, and a
block without `chain_sats` and `fee_sats` is refused.

A member is written again about every 30 minutes, so one name takes about
48 attach outputs a day, and a host record 2 host outputs a day for each
zone. A carrier's BEEF holds the split it spends, and a split holds at
most 1,000 outputs.

### host

```text
bdns host [-addr IP,...] [-port N] [-alpn LIST] [-ca DOMAIN] [-account URI]
          [-methods LIST] [-location IATA] [-tls LIST] [-force]
bdns host -drop
```

Sets this home's **host record** (spec section 10): the server's
addresses, its HTTPS port (443 unless `-port`), ALPN protocols, the
certificate authority's CAA domain, the account URI there, the ACME
validation methods (RFC 8657) and an IATA metro code. The first needs
`-addr`; later ones change only the fields their flags name. The record
is held to the spec's rules before it is kept.

`-tls` lists the TLS keys the server may present, at most four, each the
SHA-256 of the key's SubjectPublicKeyInfo in 64 hexadecimal digits or a
PEM file (certificate, public key or private key) whose key is hashed;
`-tls ""` lists none. At a signed front door a member that lists none is
not answered, and the renderer writes `TLSA 3 1 1` from them (spec
section 10). To roll a key, list the next beside the current one, wait
two lifetimes of the address set, deploy it, then list it alone. The
hash of a key in a file:

```text
openssl x509 -in cert.pem -pubkey -noout | openssl pkey -pubin -outform der | sha256sum
```

A host record goes on the topic of a zone whose member names its host,
after the member: a host refuses it before (`unnamed`). So `host` writes
it on each zone where a member of this home names this host, and
`member` writes it on a new zone after the member. `-drop` stops renewing
it.

**Run again, nothing is spent for nothing.** `host`, `member` and
`challenge` write a record again (one pool output) only when it is new,
changed, or due (half its lifetime or less left), or with `-force`. A
live record that is none of those is only sent to the hosts that lack it.

**A home that writes under its identity** (bdns 0.2.0 or earlier, section
1) is refused by every command of this section: its records would name
the identity. A web host takes a new home.

### member

```text
bdns member [-host KEY] [-force] ZONE NAME
bdns member -drop ZONE NAME
```

Writes a **member** of NAME (spec section 9): this home offers its host's
addresses for NAME of ZONE, the identifier of the record set (or the
origin) whose member rule grants NAME; `bdns create` prints both. NAME is
relative to the zone's origin, `@` its apex. `-host KEY` names another
host's key, whose own home writes the host record. A renderer answers the
member's addresses only when its writer is granted, the host record is
live, and its own challenge of the server passes ([render.md](render.md)
section 5).

`-drop` stops renewing the member, its challenges, and the host record on
that zone when no other member of this home names it: each lapses at its
expiry, within the hour. The publisher removes a member on sight with the
next state (`bdns grant -drop`).

### challenge

```text
bdns challenge [-force] ZONE NAME TEXT...
bdns challenge -drop ZONE NAME
```

Writes 1 to 4 texts for `_acme-challenge.<NAME>` (spec section 9, kind
challenge), each up to 255 base64url characters: the values an ACME
`dns-01` validation asks for. A renderer answers them only while this
home's member at NAME is answered, so the home must keep that member. A
challenge lasts 10 minutes, and `bdns keep` renews it until `-drop`. An
ACME client's hook runs `challenge` before the validation and
`challenge -drop` after it.

### finding

```text
bdns finding ZONE NAME HOST
```

Says that HOST, a host key behind NAME, fails (spec section 9). A
renderer challenges that host at once; a finding removes nothing by
itself. It is written once, lasts an hour, and is not renewed. The home
keeps its carrier until a host takes it (`bdns keep` sends it again) or
it lapses, then forgets it. A host keeps at most 16 live findings of one
writer.

### keep

```text
bdns keep [-interval D] [-once] [-sign]
```

Keeps the home's records alive without a person: a daemon. Each pass,
every 30 seconds unless `-interval`:

1. tops the pool up, without waiting for the split's block, when the
   attach or host outputs fall under half of `pool.attach` or
   `pool.host`;
2. writes again each member, host record and challenge with half its
   lifetime or less left, members first, each with an expiry a minute
   short of its bound (30 seconds for a challenge), so a host whose
   clock is a little behind still admits it;
3. sends each record's latest carrier to every host that has not taken
   it.

| Record | Expiry at most | Written again when less than this is left |
| --- | --- | --- |
| member | 1 hour | 30 minutes |
| challenge | 10 minutes | 5 minutes |
| host record | 1 day | 12 hours |

With `-sign`, each pass first signs again each signed origin of the home
(`bdns sign`) whose record set has a later state than the one it covers,
or whose ZSK signatures have less than `refresh_seconds` left. The DNSKEY
set's signature is renewed from the pre-signed bundle (`bdns key
bundle`), else made again only when the KSK source is at hand
(`ksk_wallet`, or a KSK from the home's own wallet) and answers. When
that signature alone is due and neither renews it, nothing is
published, since carrying the same signature into a new state would change
nothing a resolver sees and would spend a fee each pass; `keep` warns, at
most once an hour for each origin, until the KSK signs or the signature
runs out. An origin whose latest state waits for its block is
signed at a later pass. The signing holds the home's lock while its state
is sent.

A pass holds the home's lock for steps 1 and 2 only, then lets it go
before it sends, and takes it again for a moment to record which hosts
took what. So a `challenge` an ACME hook runs during a pass waits at most
for a mint, never for the hosts (the wait is bounded by
`lock_wait_seconds`). A host that already holds a later record of the
same writer, kind and name (refused `held`) counts as having it. `-once`
runs one pass, and exits with code 7 when a host did not take a record. Run it under the service manager beside the
web server.
