# The bdns command

`bdns` is a zone publisher's tool. It mints a zone's chains, changes their
records, and reads them back from an overlay host, verified on the
publisher's machine. The records and the rules are in [spec.md](spec.md);
the stream of changes is in [follow.md](follow.md).

```text
bdns <command> [flags] [arguments]
```

Every command takes `-home DIR` (default `$BDNS_HOME`, else `~/.bdns`) and
`-h` for its own flags. Flags come before arguments. The one exception is
`bdns render`, the renderer, which takes a configuration file and no home:
[render.md](render.md).

## 1. The home

A home is one publisher's directory, mode 0700. One process at a time
opens it for writing; the read commands (`show`, `log`, `follow`, `prove`)
take no lock.

| Path | Holds |
| --- | --- |
| `config.json` | the chain view, the settlement leg, the header source, the overlay hosts, the pool's depths |
| `wallet/` | the identity (`identity.json`) and its coin (`wallet.json`) |
| `state.json` | the pool of ready outputs and the chains this home writes |
| `objects/` | each state's leaves object, named by its SHA-256 |
| `pieces/` | the carriers of the latest two states' leaves pieces |
| `lock` | held by the process that has the home open |

Back up the home. The wallet is the identity that every chain it mints is
signed with, and `state.json` holds the pool, the chains' latest tokens
and the domain names, which are in no record.

### config.json

An unknown key is refused.

| Key | Meaning | Default |
| --- | --- | --- |
| `arcade_key` | the bearer token of an arcade or ARC leg | none |
| `chain` | the chain view: `woc:main`, `woc:test` or `asset:URL` (a node) | `woc:<network>` |
| `fee` | the miner fee policy, as bcommon's fee block | 100 satoshis per 1,000 bytes |
| `headers` | the header source that proofs are checked against | `woc:<network>` |
| `hosts` | the overlay hosts: every state is submitted to each, and a read asks the first that answers | none |
| `lapse_seconds` | how long a state is believed before it mines (spec section 5, `lapse`) | 21600 |
| `network` | `main`, `test` or `regtest` | set by `init` |
| `pool` | the pool's depths, section 3 | section 3 |
| `rpc_pass_file`, `rpc_user` | the credentials of an `rpc:` leg | none |
| `settle` | the settlement leg: `arcade:URL`, `arc:URL` or `rpc:URL` | the network's public arcade |
| `wallet_url` | a BRC-100 wallet on this machine that holds the identity | none: a key file in the home |

A regtest chain has no public services: it names `chain`, `settle` and
`headers`.

### The identity

By default the identity is a key file in the home, `wallet/identity.json`,
made by `bdns init`. With `wallet_url` the identity is a BRC-100 wallet
reached over the wallet wire on a loopback address (a daemon's wallet):
every key and every signature is asked of it, and only the coin is kept
in the home.

The wallet's own key, which the fee coins and the change are paid to, is
derived under the protocol `[1, "bdns fund"]`, key id `fund`, counterparty
self. It appears in no record.

### The publisher key

The identity appears in no chain. Every record set and origin a home
writes names the **publisher key** as its genesis and owner, and every lock
and signature of the chain is derived from that key as the specification
says. The publisher key is a private key made from an HMAC the wallet
computes under its own root: protocol `[2, "bdns publisher"]`, key id `1`,
counterparty self, over the bytes `bdns publisher key v1`. Only the wallet
makes it again, and nobody without the wallet's root can tie it to the
identity. `state.json` records its public half, and a wallet that gives
another is refused.

What this hides, exactly: the identity. The chains of one home share the
publisher key, and their pool outputs come from shared transactions, so
they can be grouped with each other. A set of domains that must not be
grouped takes a home of its own.

A home written before the publisher key existed (bdns 0.2.0 and earlier)
goes on writing its chains under the identity, since its chains and pool
outputs are already there, and every command says so.

## 2. Exit codes

| Code | Meaning |
| --- | --- |
| 0 | done |
| 1 | failed: anything not named below, such as a network that does not answer or a token the network refused |
| 2 | a command line or a configuration that cannot be used |
| 3 | not mined yet: a transaction this command needs mined has no block. Nothing was built on it; run the command again after the block, or with `-wait` |
| 4 | the pool is too shallow: the depths are printed, and `bdns fund` builds it |
| 5 | a static check refused the state: the check's label is printed, and nothing was signed. For `show` and `prove`: the chain's latest state fails one of checks C2 to C6 (spec section 8). It is printed with the check, and is not rendered |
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

`bdns fund` makes them all in one transaction, a **split**, paid for by the
wallet's largest coin. The outputs are ready once the split has a block:
`bdns fund`, `bdns pool` and every publishing command ask for its proof
once and take it. A chain output
holds `pool.chain_sats` satoshis (default 1000), a fee coin `pool.fee_sats`
(default 1000) and a leaves output 1.

The `pool` block of `config.json`:

```json
{
  "pool": {
    "chain_sats": 1000,
    "fee_sats": 1000,
    "fees": 8,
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
          [-headers SPEC] [-wallet URL]
```

Creates the home: the identity and `config.json`. An existing identity is
kept and an existing `config.json` is not overwritten. Prints the identity
key. `-wallet URL` names a BRC-100 wallet on this machine instead of
making a key file.

### fund

```text
bdns fund [-txid TXID | -beef FILE | -blocks N | -from H [-to H]] [-wait D]
          [-no-split] [-record-sets N] [-origins N] [-leaves-record-set N]
          [-leaves-origin N] [-fees N]
```

Takes a payment to the fund address into the wallet, then tops the pool up
to its depths with one split. With no flags it only tops up, and prints
the identity, the publisher key, the fund address and the pool.

| Flag | Meaning |
| --- | --- |
| `-txid` | take a mined payment by its txid: fetched with its proof, the proof checked against the headers |
| `-beef` | take a payment handed over as BEEF, a file or `-` for standard input |
| `-refuse-unmined` | with `-beef`, take a mined payment only |
| `-blocks`, `-from`, `-to` | coinbase, only on a regtest chain you run |
| `-no-split` | take the payment and build nothing |
| `-wait D` | wait up to `D` for the split's block; exit 3 if it has none by then |
| the depth flags | a depth for this run, in place of the configuration's |

Run it ahead of time, or in the background with `-wait`. Without `-wait`
it returns as soon as the split is sent.

### pool

```text
bdns pool [-json]
```

Prints, for each kind of output, how many are ready and how many wait for
a block. With `-json`, one object:

```json
{"record_sets":{"ready":1,"pending":0},"origins":{"ready":2,"pending":0},
 "leaves_record_set":{"ready":16,"pending":0},"leaves_origin":{"ready":16,"pending":0},
 "fees":{"ready":9,"pending":0},"wallet":{"outputs":9,"satoshis":9999996753}}
```

A fee coin is any mined wallet coin that can pay a small token's fee.

### create

```text
bdns create [-domain NAME] [-recovery PUBKEY]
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

A host admits a chain only when its operator carries the chain's topic. A
host that does not yet is reported (exit 7), and `bdns confirm` sends the
states again once it does.

### origin add

```text
bdns origin add [-zone ID] [-domain NAME] [-recovery PUBKEY] [-wait D]
```

Mints a second origin over a record set of this home: a new origin chain,
and a new state of the record set that lists its commitment beside the
others. It prints the new origin's lines as `create` does, its `renderer`
line among them.

### set, delete

```text
bdns set    [-zone ID | -origin ID] [-scope ORIGIN] [-wait D] NAME TTL TYPE RECORD...
bdns delete [-zone ID | -origin ID] [-scope ORIGIN] [-wait D] NAME [TYPE]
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
section 8 (C1 to C6), and then to C3 to C6 over what each origin of this
home would answer with it (section 6). A state a check refuses is not
signed: the command prints the check and its label, takes nothing from
the pool, and exits with code 5.

### import

```text
bdns import [-zone ID | -origin ID] [-scope ORIGIN] [-domain NAME] [-wait D] ZONEFILE
```

Reads an RFC 1035 master file for the domain into one new state. It
replaces every leaf of the place the flags name (as `set`) and leaves the
others. Names at or under the domain, a leaf's own and those in data, are
written relative to the origin; any other name in data stays absolute.
SOA, RRSIG, NSEC, DNSKEY, NSEC3, NSEC3PARAM, CDS and CDNSKEY records are
left out, with a note for each type: a renderer writes them. NS records
at the apex are kept. `$INCLUDE` is not followed, and the records of one
name and type must share one TTL.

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
   C1 to C6.

A state that fails C1 does not verify (exit 6). A state that fails one of
C2 to C6, written by a tool that skipped the checks, is in the chain: a
host admits it and marks it not renderable (spec section 12.2). The read
goes on through it, and decides this from the leaves itself, not from the
host's mark:

| Command | A state that fails one of C2 to C6 |
| --- | --- |
| `log` | prints it with `fails check C4 (cname): not rendered` after its line, and goes on. The next state's change is against its leaves |
| `show` | when it is the latest state: prints it, its leaves and the check, and exits 5. `-json` adds a `check` member with the label |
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

### prove

```text
bdns prove [-zone ID | -origin ID] [-scope ORIGIN] [-host URL] [-out FILE] [-state-out FILE] NAME [TYPE]
bdns prove -verify FILE -state FILE
```

Asks a host for a proof that the record set of a name and type is in the
latest state, or is not; with no type, for every record set of the name.
The proof is verified here against the root and count of the latest
state, which is itself verified as `show` verifies it, and must answer
the question asked. Prints `present` with the records, or `absent`, and
exits with code 6 when the proof does not hold. When the latest state
fails one of checks C2 to C6 a host gives no proof against it: `prove`
reads its leaves, prints the check, and exits with code 5. A proof a host
does give is held to the state's root; `prove` does not read the leaves
to apply the checks then.

`-scope` names an origin by its identifier or by the domain the home
keeps for it, as `set -scope` does.

`-out` writes the proof's bytes (spec section 13) and `-state-out` the
state token's BEEF. `prove -verify` holds a kept proof to the state record
a kept BEEF carries; it needs no home, and does not check the state's
place in its chain.
