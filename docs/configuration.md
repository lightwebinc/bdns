# Configuration

Every setting of bdns, read from the code. bdns has three places where
settings live, and they do not overlap:

| Part | Where its settings are | Section |
| --- | --- | --- |
| the overlay module (`module/`), mounted by an overlay host | the host's environment | 1 |
| the `bdns` command, a publisher's or a web host's tool | a home directory, `config.json` in it, and flags | 2 |
| `bdns render`, the renderer | one JSON file named by `-config` | 3 |

`bdns follow` has flags only (section 4). The two development commands,
`devchain` and `devhost`, are in section 5.

The commands and what they do are in [command.md](command.md) and
[render.md](render.md). The bounds that no setting changes are in
[limits.md](limits.md).

## 1. The overlay module

A Go overlay host mounts the module and hands it the host's environment.
The module reads seven variables. A value it cannot use stops the module
from mounting: the factory returns the error, and the host decides what a
failed module means.

| Variable | Default | Meaning | When it is wrong |
| --- | --- | --- | --- |
| `BDNS_ZONES` | none | the chains this host carries: identifiers of record sets and origins, each 64 lower-case hexadecimal digits, comma separated. Each is one topic, `tm_bdns_<28 letters>`. An identifier named twice counts once | upper-case digits or another length: `BDNS_ZONES: "..." is not an identifier, 64 lower-case hex digits`. More than 4,096: refused. Two identifiers whose first 16 bytes agree share a topic and are refused. Empty: the module mounts with no topic, and `ls_bdns` answers for no chain |
| `BDNS_HEADERS_URL` | none | the header source every proof is checked against: the base URL of a native source, one that answers `/v1/root/<height>` and `/v1/tip` (an overlay bridge, or `devchain`) | not an `http` or `https` URL: refused. The forms a home takes (`woc:main`, `bhs:URL` and the others) are not URLs and are refused here |
| `OVERLAY_CHAIN_TRACKER_URL` | none | the host's own setting. The module uses it as the header source when `BDNS_HEADERS_URL` is empty and this is an `http` or `https` URL | neither is usable: `BDNS_HEADERS_URL is required` |
| `BDNS_MAX_BEEF` | `262144` | the largest submission the module reads, in bytes | not a whole number, or below 262144: refused. A larger value admits nothing more: a state token, a leaves piece and a record carrier are each bounded at 196,608 bytes whatever this is ([limits.md](limits.md) section 2) |
| `BDNS_CHAIN` | none | a chain view an ordered replay reads a chain's first parent from (its chain tree, which no host stores): `woc:main`, `woc:test` or `asset:URL` (a node's asset API), as the renderer's `chain` (section 3.1). Every proof it gives is checked against the header source | another form: refused, `BDNS_CHAIN: ...`. Absent: a host that holds nothing of a chain is not given its first state by replay, and so none after it; a host that holds the first state needs no chain view |
| `BDNS_NETWORK` | `main` | the network the host follows: `main`, `test`, `regtest` or `teratestnet`. An unmined token's scripts run under that network's activation heights: each output it spends is before Genesis, before Chronicle or after, by the height of the block that mined it. `regtest` and `teratestnet` are Teranode's heights of those names (Genesis 100 and Chronicle 200; Genesis 1 and Chronicle 2) | another value: refused, `BDNS_NETWORK: "..." is not one of main, regtest, teratestnet, test`. Left at `main` on a low-height chain (regtest, a development chain): every output there is before mainnet's Genesis, where a script element is at most 520 bytes, so an unmined token that spends a signed origin state is refused `script` (`element size 601 exceeds max allowed size 520`); a mined one is admitted |
| `OVERLAY_SYNC_PEERS` | none | the host's own setting, read only to refuse it: entries separated by `;`, each `topic=...` | an entry that names a topic starting `tm_bdns_` is refused. A bdns topic is never synchronized as unspent outputs: a state is admitted only after the state before it and its leaves |

A source that is wrong but answers is not noticed at start. A proof that
does not verify against it is refused with the label `unmined`, which a
host answers "send it again" ([limits.md](limits.md) section 4). A
renderer and a publisher should name the same chain's headers as the host.

Two more things an overlay host sets for bdns are the host's own, not the
module's. With topics on demand, `bdns render` asks the engine for
`OVERLAY_TOPICS` and `BDNS_ZONES` itself ([render.md](render.md) section
3). Without, the operator lists every origin and record set in
`BDNS_ZONES` and their topics in the engine's `OVERLAY_TOPICS`.
`bdns create` prints the `BDNS_ZONES` value for a new zone.

Fixed in the module, with no setting:

| What | Value |
| --- | --- |
| how often records past their expiry are dropped, and their carriers deleted from the host's storage | every 10 seconds |
| how often the host's storage is asked whether an unmined latest state has mined | at most every 30 seconds for each chain |
| the module's name in a host's module list | `bdns` |
| the lookup service | `ls_bdns` |

The module keeps no state of its own on disk: it rebuilds its index from
the host's storage at start.

### Ordered replay

A bdns topic is never synchronized as unspent outputs. A host that missed
something on a chain is repaired by ordered replay instead: the module's
lookup service is a replayer (bcommon `module.Replayer`), and an overlay
engine that runs catch-up calls it for each `tm_bdns_` topic and each peer.
The module asks the peer's `ls_bdns` the questions of
[spec.md](spec.md) section 13 and answers what to submit, in order. The
engine submits each object through the topic's ordinary admission, so
every rule of spec.md section 12 holds for a replayed object as for a
published one.

| Phase | Asks the peer | Answers |
| --- | --- | --- |
| states | `log` from the host's latest state (from the one before it while the latest is not known mined), 64 states a question; `leaves` at the `seq` of each state whose leaves object the host does not hold whole; `sigs` at the `seq` of each signed origin state whose signatures object it does not hold whole | for each state above the host's own, in `seq` order: the leaves pieces the host lacks, the signatures pieces it lacks, then the token. A signatures object the peer does not answer whole is noted, not a gap: admission does not need it, and the token is answered all the same. Then `sigs` at the `seq` of each signed state the host keeps without its whole signatures object, at most 16 a call: the pieces the host lacks that the rules admit now. A piece of a past owner is refused (`writer`) and noted. A mined token comes in the BEEF of the token and its parent, which the module assembles |
| members | `members`, 256 records a question | each live member the host does not keep |
| records | `challenges`, `findings` and `hosts`, 256 records a question | each live record the host does not keep and admits now |

Each phase ends before the next begins, so a member is admitted before
the records that need it. Everything is held to the admission rules before
it is answered. The module stops a chain at the first state it cannot
answer and reports it as a gap, with a line for the host's log; the next
walk tries again. The engine bounds the questions and objects of one call;
a walk that needs more goes on from its cursor in the next call.

What replay does not repair:

| Case | Why |
| --- | --- |
| a chain's first state, on a host with no `BDNS_CHAIN` | its token needs the chain tree as its parent, and a peer stores a mined token alone. A peer whose answer carries the tree needs no chain view |
| a state whose leaves object the peer does not answer whole | a state is admitted only after its leaves |
| a mined state whose parent no answer and no storage proves | a peer that took the parent before it mined may still store it without its proof |
| a mined state where the host keeps another mined state at that `seq` | a host does not follow a reorganization ([limits.md](limits.md) section 6) |
| a record past its expiry, or one the host keeps a later record in the place of | the host would refuse it |

A mined state the peer holds where the host's latest state is unmined is
answered: admission replaces the unmined one by it.

### Metrics

The module registers these with the host. Each label value is preset at
zero.

| Metric | Labels | Counts |
| --- | --- | --- |
| `bdns_admitted_total` | `kind` | admissions: `record-set`, `origin`, `leaves`, `member`, `finding`, `challenge`, `host` |
| `bdns_refused_total` | `reason` | refusals, by label ([limits.md](limits.md) section 4) |
| `bdns_unrenderable_total` | `check` | states admitted and marked not renderable: `scope`, `renderer-type`, `cname`, `cut`, `no-name`, `member-rule`, `guard` |
| `bdns_expired_total` | `kind` | records dropped at their expiry: `member`, `finding`, `challenge`, `host` |
| `bdns_carriers_deleted_total` | `result` | carriers of replaced or expired records deleted from the host's storage: `ok`, `error` |
| `bdns_lookups_total` | `kind` | questions: `state`, `log`, `leaves`, `sigs`, `proof`, `members`, `hosts`, `findings`, `challenges` |
| `bdns_zones`, `bdns_states`, `bdns_pieces` | | gauges: chains carried, states kept, leaves pieces held |
| `bdns_members`, `bdns_findings`, `bdns_challenges`, `bdns_hosts` | | gauges: live records of each kind |

## 2. The bdns command

### 2.1 The home

Every command but `render`, `profile`, `probe` and `explain` works in a
home: one directory, mode 0700. Those four read a renderer's configuration
(section 3).

| Setting | Default | Meaning |
| --- | --- | --- |
| `-home DIR` | `$BDNS_HOME`, else `~/.bdns` | the home this command uses |
| `BDNS_HOME` | none | the home when `-home` is not given |
| `-host-id ID` | `$BDNS_HOST_ID`, else none | this host's identity for the home's lease, in place of the machine identifier and host name: for a host with no lasting identity of its own, above all a container. Keep it the same across restarts (the deployment's name for the instance) and different between instances. Hashed before it is written ([command.md](command.md#one-host-at-a-time)) |
| `BDNS_HOST_ID` | none | `-host-id` when it is not given. With `BDNS_HOME`, the only environment variables the command reads |
| `-take-lease` | off | move the home's lease to this host, once ([command.md](command.md#one-host-at-a-time)) |

A command run on a directory with no `config.json` exits 2:
`no home at DIR: bdns init creates it`.

| Path | Holds | Made by |
| --- | --- | --- |
| `config.json` | the settings of section 2.2 | `bdns init` |
| `wallet/identity.json` | the identity key, when the home holds it | `bdns init` |
| `wallet/wallet.json` | the wallet's coin | `bdns init`, `bdns fund` |
| `state.json` | the pool, the chains this home writes with their domains, the DNSSEC keys on record and in use, a web host's host record and the records it renews | `bdns fund` and every later command that changes it |
| `objects/` | each state's leaves object, and each signed origin state's signatures object, named by its SHA-256 | a publishing command, `bdns sign` |
| `pieces/` | the carriers of the latest two states' leaves pieces, and those `confirm -repiece` made | a publishing command |
| `records/` | a web host's: the latest carrier of each record it renews | `bdns member`, `host`, `challenge`, `finding` |
| `withdrawals/` | the notice of each withdrawal, `TXID.json` | `bdns withdraw -yes` |
| `lock` | held by the process that has the home open | any command |
| `lease` | the host that uses the home | the first command that opens it, and `-take-lease` |

One process at a time opens a home for writing. Files are written with
mode 0600. A home holds spend state: it is used from one host at a time,
which its lease enforces, and backed up ([command.md](command.md) section 1).

### 2.2 config.json

One JSON object. `bdns init` writes it once and never overwrites it:
later changes are made by editing the file. An unknown key, or a value a
check refuses, makes every command exit 2 and name the file.

| Key | Default | Meaning | When it is wrong |
| --- | --- | --- | --- |
| `network` | set by `init -network` (`main`) | `main`, `test` or `regtest`: the fund address form and the defaults below | another value: `network is main, test or regtest` |
| `hosts` | set by `init -hosts` | the overlay hosts, `http` or `https` URLs. Every state and record is submitted to each. A read asks them in order and takes the first that answers | not a URL: refused. Empty: a publish is built, sent for mining and submitted nowhere (`config.json names no overlay host`), and a read exits 2. A host that takes submissions but does not answer `ls_bdns` cannot be read from: name one that does, or read with `-host` |
| `chain` | `woc:<network>` on `main` and `test` | the chain view, where transactions, proofs and spends are read: `woc:main`, `woc:test` or `asset:URL` (a node's asset API) | on `regtest` with none: `a regtest chain has no public chain view: set chain asset:URL` |
| `settle` | `arcade:<network>` on `main` and `test`, a public arcade | the settlement leg tokens and splits are sent to for mining: `arcade:main`, `arcade:test`, `arcade:URL`, `arc:URL` or `rpc:URL` (a node) | another form: refused. On `regtest` with none: refused, set `rpc:URL` |
| `headers` | `woc:<network>` on `main` and `test` | the header source every proof is checked against: `woc:main`, `woc:test`, `chaintracks:URL`, `bhs:URL`, `arcade:URL`, `wallet:URL` (a BRC-100 wallet's HTTP interface: the headers the wallet itself follows), or the base URL of a native source | another form: refused. On `regtest` with none: refused. A source for another chain: proofs do not verify, and reads exit 6 |
| `arcade_key` | none | the bearer token sent to an `arcade:` or `arc:` leg | the leg refuses what is sent |
| `rpc_user`, `rpc_pass_file` | none | the user of an `rpc:` leg, and a file that holds its password | a file that cannot be read: refused |
| `wallet_url` | none: the identity is a key file in the home | a BRC-100 wallet on this machine that holds the identity: a plain `http` URL is a service wallet on the wallet wire, `json+http://127.0.0.1:3321` a desktop wallet application's JSON interface, asked under the originator `bdns` (0.10.0 sent `http://bdns` in the `Originator` header: a wallet that keeps its grants by originator asks once again). Only the coin is then kept in the home | not `localhost` or a loopback address: refused |
| `context` | none: the publisher key a wallet gives every home with no context. A new home with `wallet_url` and no `-context` is given a random one, `home-` and 20 hexadecimal digits, unless `init -linked` | set by `init -context`. The publisher key is the wallet's context key for `bdns/zone/<context>` ([command.md](command.md) section 1) | not a label: refused. A `/` in it: refused at `init`, and in a home with no key on record and no coin; a home 0.10.0 made with one keeps opening. Changed, added or taken away after the first command that opened the home: every command exits 1, `the wallet or the home's context changed`; set it back, or in a home that holds nothing use `bdns init -context NAME -repin` ([command.md](command.md) section 1). Set on a home that writes under its identity key: refused |
| `guard` | none | where the guard key is when `-guard` names none: a key file or a loopback wallet URL, `http://` or `json+http://` as `wallet_url` takes them, never the home's own wallet as a new guard ([command.md](command.md) section 4, guard) | a file that is a symbolic link, is readable by group or others, or does not hold 64 hexadecimal digits: the command exits 2 |
| `ksk_wallet` | none: `bdns key ksk` names it with `-ksk-wallet` | the KSK source, kept apart from the home: a key file or a loopback wallet URL, as `guard` takes them ([command.md](command.md) section 1, DNSSEC signing keys). Needed only to make, sign with or roll the KSK | a URL that is not loopback: refused. The home's own wallet: `key ksk` exits 2 unless `-hot-ksk` |
| `signing` | `dnskey_ttl` 3600, `inception_seconds` 3600, `lifetime_seconds` 4838400 (56 days), `refresh_seconds` 3024000 (35 days) | how long the signatures `bdns sign` makes last, and when `bdns keep -sign` makes them again ([command.md](command.md) section 4, sign) | a time over 31622400 seconds (366 days), a `dnskey_ttl` over 2147483647, or `refresh_seconds` not less than `lifetime_seconds`: refused. `0` reads as the default |
| `lapse_seconds` | `21600` (6 hours) | how long a state this home publishes is believed before it mines. Each new state carries the time it was built plus this | `0` reads as the default. Too short for the state to mine in: hosts and renderers go back to the state before it until they learn that it mined ([limits.md](limits.md) section 3) |
| `lock_wait_seconds` | `60` | how long a command waits for a home another `bdns` process holds | `0` reads as the default. Past it the command exits 1: `the home is in use by another bdns process` |
| `pool` | section 2.3 | the pool's depths | section 2.3 |
| `fee` | section 2.4 | the miner fee policy | section 2.4 |

`init` checks the same rules before it writes the file, so a regtest home
names `-chain`, `-settle` and `-headers`:

```console
$ bdns init -network regtest -chain asset:http://127.0.0.1:8480 \
    -settle rpc:http://127.0.0.1:8480/rpc -headers http://127.0.0.1:8480 \
    -hosts http://127.0.0.1:8481
```

The public services a `main` or `test` home defaults to are WhatsOnChain
(`woc:`) for the chain view and the headers, and a public arcade for
settlement. Each is a setting. Every proof is checked against the header
source whichever chain view gave it. What cannot be checked is a chain
view's word that an output is unspent.

### 2.3 The pool block

`bdns fund` builds the pool to these depths in one transaction, a split
([command.md](command.md) section 3). `init` writes the defaults.

| Key | Default | Meaning |
| --- | --- | --- |
| `record_sets` | `1` | record set chain outputs kept ready: one for each new record set |
| `origins` | `2` | origin chain outputs: one for each new origin |
| `leaves_record_set` | `16` | record set leaves outputs: one for each 128 KiB of a published state's leaves object |
| `leaves_origin` | `16` | origin leaves outputs, the same for an origin's own leaves |
| `fees` | `8` | fee coins: one pays for each state after a chain's first |
| `attach` | `0` | a web host's: one for each member, finding or challenge written or renewed |
| `host` | `0` | a web host's: one for each host record written or renewed |
| `chain_sats` | `1000` | satoshis a chain output holds: a first token's satoshi and its fee |
| `fee_sats` | `1000` | satoshis a fee coin holds |

A leaves, attach or host output holds 1 satoshi. That is fixed.

| Wrong value | Result |
| --- | --- |
| a negative depth | `pool: a depth is not negative` |
| depths that add up to more than 1000 | `pool: N outputs, at most 1000` |
| `chain_sats` below 200 or `fee_sats` below 100 | `pool: chain_sats is at least 200 and fee_sats at least 100` |
| every key absent or zero | read as the defaults above, not as an empty pool |
| a block that names some keys and leaves out `chain_sats` or `fee_sats` | refused, as those then read as 0. Keep every key `init` wrote |
| a depth too low for the work | the command that needs an output exits 4 and prints the depths; `bdns fund` builds more |

The depth flags of `bdns fund` (section 2.5) replace a depth for one run
and are held to the same checks.

### 2.4 The fee block

Optional. Absent, a transaction pays 100 satoshis per 1,000 bytes, at
least 100 satoshis, and change under 100 satoshis goes to the fee.

| Key | Default | Meaning |
| --- | --- | --- |
| `rate` | `{"satoshis": 100, "bytes": 1000}` | the miner fee rate |
| `floor` | `100` | the least fee one transaction pays, in satoshis |
| `dust` | `100` | the least change kept as an output, in satoshis |
| `max_rate` | `{"satoshis": 100, "bytes": 1000}` | the most the rate may be; a rate above it is lowered to it |
| `max_tx` | none | the most fee one transaction may pay, in satoshis |
| `source` | `static` | `static`, the rates above, or `arc`: the policy a broadcaster publishes |
| `policy_urls` | the `settle` leg, when it is `arcade:` or `arc:` | with `source` `arc`, the broadcasters whose policy is read |
| `min_rate` | `{"satoshis": 100, "bytes": 1000}` | with `source` `arc`, the least a live rate is taken as |

A transaction that only moves coin (`bdns withdraw`, and the split that
`bdns fund` builds the pool with) pays the same rate with a floor of 20
satoshis and keeps change of 20 satoshis or more, where this block does
not set `floor` or `dust`: its fee is measured on the signed
transaction, so the 100-satoshi padding a token's transaction carries
would only be cost. A `floor` or `dust` written here applies to every
transaction.

A `source` that is neither, or `arc` with no `policy_urls` and an `rpc:`
leg, is refused when the home is opened.

### 2.5 Flags

Flags come before arguments. Every command below but `render`, `profile`,
`probe` and `explain` also takes `-home` (section 2.1; `plan` passes it to the command it wraps), and each takes `-h`. What each command does, and what its arguments
are, is in [command.md](command.md) section 4; the flag lists there match
the code.

| Command | Flag | Default | Meaning |
| --- | --- | --- | --- |
| `init` | `-hosts` | none; required for a new home | overlay hosts, comma separated |
| | `-network` | `main` | `main`, `test` or `regtest` |
| | `-chain`, `-settle`, `-headers` | section 2.2 | written to `config.json` |
| | `-wallet` | none | written as `wallet_url` |
| | `-context` | none | written as `context`, lowercased. One name, no `/`. On a home that exists it changes nothing, and a name that is not the home's context exits 2 |
| | `-repin` | off | with `-context`, on a home that exists and holds no chain, pool output, record or coin: the home takes that context. Otherwise exits 2. To no context (`-context ""`) on a home with `wallet_url`: takes `-linked` |
| | `-linked` | off | with `-wallet` and no `-context`: no context, so the home writes under the key the wallet gives every home with none and can be grouped with them. Without it such a home is given a random context |
| `fund` | `-txid` | none | take a mined payment to the fund address by its txid |
| | `-beef` | none | take a payment handed over as BEEF: a file, or `-` for standard input |
| | `-refuse-unmined` | off | with `-beef`, take a mined payment only |
| | `-pay` | none | have a BRC-100 wallet on this machine pay this many satoshis to the fund address, and take the payment it hands back |
| | `-wallet` | `wallet_url` in `config.json` | with `-pay`, the wallet that pays |
| | `-blocks` | `0` | regtest only, with `settle` `rpc:URL` and `chain` `asset:URL`: blocks to mine to the fund address |
| | `-from`, `-to` | `0`; `-to` defaults to the tip | regtest only: block heights to take coinbase from |
| | `-no-split` | off | take the payment and build nothing |
| | `-wait` | `0`: do not wait | wait this long for the split's block; exit 3 if it has none by then |
| | `-record-sets`, `-origins`, `-leaves-record-set`, `-leaves-origin`, `-fees`, `-attach`, `-host` | the `pool` block | a depth for this run |
| `pool` | `-json` | off | print one JSON object |
| `withdraw` | `-sats` | every free coin, less the fee | pay this many satoshis back to the home's BRC-100 wallet and keep the change |
| | `-yes` | off | pay; without it the command prints what it would pay and spends nothing |
| | `-redeliver` | none | hand an earlier withdrawal to the wallet again, by its txid; spends nothing |
| | `-wallet` | `wallet_url` in `config.json` | the wallet paid; loopback only |
| `create` | `-domain` | none | the origin's domain, kept in the home only |
| | `-recovery` | none | a public key, 66 hexadecimal digits; its SHA-256 goes in the origin |
| | `-linked` | off | in a home that holds a zone already: write this one too, under the same publisher key. Without it the command exits 2 |
| `origin add` | `-linked` | off; required | the new domain is grouped with the record set's others on purpose. Without it the command exits 2 |
| | `-zone` | the one record set the home holds | the record set |
| | `-domain`, `-recovery` | none | as `create` |
| | `-wait` | `0` | wait this long for the record set's latest state to mine |
| `set`, `delete`, `import`, `grant`, `advert`, `bind` | `-zone` | the one record set the home holds | the record set: its identifier, or an origin's domain |
| | `-origin` | none | write an origin's own leaves; takes no `-zone` and no `-scope` |
| | `-scope` | none | write a record set leaf only one origin answers |
| | `-wait` | `0` | wait this long for the latest state to mine; without it the command exits 3 |
| | `-guard` | `guard` in `config.json` | the guard key for a protected change |
| `import` | `-domain` | the domain the home keeps | the domain the file is for |
| `grant` | `-org`, `-hall` | none | a borg organization's origin (72 hexadecimal digits) and its hall; they go together |
| | `-drop` | off | take keys, or with `-org` the organization, off the grant; with neither, remove the member rule |
| `bind` | `-ttl` | `300` | the binding's TTL in seconds |
| | `-drop` | off | remove the binding |
| `cut` | `-origin` | the home's one origin | the origin whose own leaves hold the delegation |
| | `-wait`, `-guard` | as `set` | as `set` |
| | `-ds` | none: the delegation is insecure | a DS of the child zone, repeated for more: its data, or a whole DS, CDS, DNSKEY or CDNSKEY record |
| | `-digest` | `2` | the digest type of a DS made from a DNSKEY: 2 (SHA-256) or 4 (SHA-384) |
| | `-dnskey` | none: the cut keeps the keys it has | an operator's ZSK, for a child zone signed by several operators, repeated for more; `none` clears the cut's keys |
| | `-ttl` | `3600` | the TTL of the NS and DS records |
| | `-drop` | off | remove the delegation, its keys and its glue |
| `guard set`, `guard drop` | `-zone`, `-origin`, `-wait`, `-guard` | as `set` | no `-scope`: a guard is a chain's |
| `confirm` | `-zone`, `-origin` | every chain of the home | one chain |
| | `-wait` | `0` | wait this long for a block |
| | `-repiece` | off | mint an earlier state's leaves pieces again for a host that lacks them, one leaves output each |
| `show`, `log`, `follow`, `prove` | `-zone`, `-origin` | the one record set the home holds | the chain to read |
| | `-host` | `hosts` in `config.json`, in order | the one overlay host to ask |
| `show`, `pool` | `-json` | off | one JSON object |
| `log` | `-from` | `0` | the first seq to print |
| | `-json` | off | one JSON object a line |
| `follow` | `-from`, `-interval`, `-once` | `0`, `30s`, off | section 4 |
| `prove` | `-scope` | none | the leaf's scope: an origin |
| | `-out`, `-state-out` | none | write the proof's bytes, and the state token's BEEF, to files |
| | `-verify`, `-state` | none | check a kept proof against a kept state; needs no home |
| | `-no-leaves` | off | do not read the state's leaves to apply the checks: the proof alone |
| `host` | `-addr` | none; required the first time | the server's addresses, comma separated |
| | `-port` | `443` | the HTTPS port |
| | `-alpn`, `-ca`, `-account`, `-methods`, `-location` | none | ALPN protocols, the certificate authority's CAA domain, the account URI there, ACME validation methods, an IATA metro code |
| | `-tls` | none | the TLS keys the server may present, at most 4, comma separated: each the SHA-256 of a key's SubjectPublicKeyInfo in 64 hexadecimal digits, or a PEM file whose key is hashed. `""` lists none |
| | `-force` | off | write the record again although it is live, unchanged and not due |
| | `-drop` | off | stop renewing the host record |
| `member` | `-host` | this home's publisher key | another host's key |
| | `-force`, `-drop` | off | as `host` |
| `challenge` | `-force`, `-drop` | off | as `host` |
| `keep` | `-interval` | `30s` | the time between passes |
| | `-once` | off | run one pass and exit; exit 7 when a host did not take a record |
| | `-sign` | off | sign the home's signed origins again when their record set moves on or their signatures are due |
| `key show` | `-zone` | the home's context | the zone's apex |
| | `-zsk` | `1` | the ZSK's generation |
| | `-ttl` | `3600` | the TTL the records are printed with |
| `key ksk` | `-zone`, `-ttl` | as `key show` | as `key show` |
| | `-generation` | `1` | the KSK's generation; a roll takes the next |
| | `-ksk-wallet` | `ksk_wallet` in `config.json` | the KSK source: a key file or a wallet URL |
| | `-hot-ksk` | off | take the KSK from the home's own wallet: for a lab or a test |
| `key bundle` | `-origin` | every signed origin of the home | one origin |
| | `-ksk-wallet` | `ksk_wallet` in `config.json` | the KSK source |
| | `-span` | `2160h` (90 days) | how long the bundle serves |
| `sign` | `-origin` | the home's one origin | the origin to sign |
| | `-domain` | the domain the home keeps | the origin's domain, when the home keeps none for it |
| | `-wait` | `0` | wait this long for the origin's latest state to mine |
| | `-ksk-wallet` | `ksk_wallet` in `config.json` | the KSK source |
| | `-ksk` | off | have the KSK sign the DNSKEY set even when its signature is not due |
| | `-mname`, `-rname`, `-soa-ttl`, `-refresh`, `-retry`, `-expire`, `-minimum` | the latest signed state's, else the renderer's defaults (section 3.2) | the SOA's fields |
| `roll zsk`, `roll ksk` | `-propagation` | `1h` | how long a signed state takes to reach every server, beyond the TTLs |
| | `-ksk-wallet` | `ksk_wallet` in `config.json` | the KSK source |
| | `-wait` | `0` | wait this long for each origin's latest state to mine |
| `roll ksk` | `-generation` | the next KSK on record | the KSK rolled in |
| | `-ds-ttl` | `24h` | the DS TTL at the parent |
| `render` | `-config` | none; required | the renderer's configuration file (section 3) |
| | `-once` | off | render every zone once and exit 1 when a zone was not rendered |
| `profile`, `probe`, `explain` | `-config` | none; required | a renderer's configuration file (section 3); back ends are not needed |
| | `-json` | off | print the machine form |
| `profile`, `probe` | `-path` | `/` and `/manifest.json` | a path whose answer the profile holds, repeated for more, at most 16 |
| `probe` | `-ns` | the zone's apex NS names with their glue | a nameserver to ask, `host:port`, repeated for more |
| | `-port` | `443` | the HTTPS port |
| | `-roots` | the system's | a PEM file of authorities for a server whose key is not pinned |
| | `-allow-private` | off | probe addresses that are not global unicast (loopback, private, link-local) |
| `plan` | `-config` | none | a renderer's configuration, whose checker is asked for the checks across services; without it those checks are not made |
| | `-json` | off | print the machine form |

`guard new FILE`, `finding ZONE NAME HOST` and `roll status` take no flag
of their own.
A duration is written as Go writes one: `30s`, `10m`, `2h`.

Exit codes are in [command.md](command.md) section 2.

## 3. The renderer

`bdns render -config FILE` reads one JSON file. It takes no home and
reads no environment variable. An unknown key or a refused value stops it
at start with exit 2 and the file's name. A change of the file takes a
restart. What each key does is in [render.md](render.md) section 1; this
table adds the bounds and what a wrong value does.

### 3.1 Top level

| Key | Default | Bounds | When it is wrong |
| --- | --- | --- | --- |
| `hosts` | none; required | one or more `http` or `https` URLs | empty, or not a URL: refused |
| `headers` | none; required | the forms of `headers` in section 2.2 | another form: refused. The wrong chain's: every zone is `verify` |
| `network` | what `headers` implies | `main`, `test`, `regtest` | another value: refused |
| `chain` | none | `woc:main`, `woc:test`, `asset:URL` | another form: refused. Absent: a chain whose first token a host took mined is not rendered, and `members.org` is refused |
| `engine.url` | none | an `http` or `https` URL | not a URL: refused. Absent: the operator names the topics in the engine's own settings |
| `engine.ask_ttl_seconds` | `600` | 10 to 604800 | outside: refused. Set without `engine.url`: refused. Above the engine's own bound: the engine refuses each ask, logged as `ENGINE REFUSED` |
| `zones` | none; required | 1 to 2,048 entries | none, or more: refused |
| `backends` | none; required | one or more | none: refused |
| `refuse_file` | none | a path | a file that cannot be read at start: refused. Section 3.5 |
| `listen` | none | `address:port` | not an address and a port: refused. Absent: no `/metrics` and no `/health` |
| `poll_ms` | `2000` | at least 100 | below 100: refused |
| `workers` | `8` | 1 to 256 | outside: refused |
| `zone_timeout_seconds` | `30` | 1 to 3600 | outside: refused. Too low for a slow host: the zone is `unreachable` for the pass |
| `members` | section 3.3 | | |
| `watch` | section 3.4a | | |

`0` for `poll_ms`, `workers`, `zone_timeout_seconds` and
`engine.ask_ttl_seconds` reads as the default.

### 3.2 zones

| Key | Default | Bounds | When it is wrong |
| --- | --- | --- | --- |
| `domain` | none; required | a lower-case domain of at least two labels, at most 240 bytes, with or without a trailing dot | not a domain, too long, or named twice: refused |
| `origin` | none; required | 64 lower-case hexadecimal digits | malformed, or named by two zones: refused. A record set's identifier: the zone is `not-origin` |
| `key` | none; required | the origin's genesis key, 66 hexadecimal digits | malformed: refused. Not the chain's genesis key: the zone is `key` and never rendered |
| `record_set` | none | 64 lower-case hexadecimal digits, not the origin's | malformed: refused. Not the origin's `base`: the zone is `no-record-set` |
| `soa.mname`, `soa.rname` | the first apex NS target, or `ns.<domain>`; `hostmaster.<domain>` | full domain names | not a domain: refused |
| `soa.ttl`, `soa.refresh`, `soa.retry`, `soa.expire`, `soa.minimum` | `3600`, `3600`, `600`, `604800`, `300` | at most 2147483647 | above: refused. `0` reads as the default |

`bdns create` and `bdns origin add` print a zone entry ready to paste, on
the `renderer` line.

### 3.3 members

How a name with a member rule is answered ([render.md](render.md)
section 5).

| Key | Default | Bounds | When it is wrong |
| --- | --- | --- | --- |
| `ttl_seconds` | `60` | 1 to 60 | outside: refused |
| `fresh_recheck` | `true` | `true`, `false` | |
| `last_good_seconds` | `600` | 0 to 86400 | outside: refused. `0` answers nothing when every admitted server fails |
| `allow_ranges` | none | CIDR ranges, either family | not a CIDR range: refused |
| `challenge_port` | `80` | 1 to 65535 | outside: refused |
| `checker` | none | an `http` or `https` URL on a loopback address, with a port, no path, no userinfo, no query, no fragment | any other: refused. Absent: every member name answers no member (`no-checker`) |
| `checker_token_file` | none | a file not readable by group or others, not empty | a looser mode, an empty file, or set without `checker`: refused |
| `checker_timeout_seconds` | `30` | 1 to 600 | outside: refused |
| `org.hosts` | none | `http` or `https` URLs | not a URL: refused. Set without `chain`: refused. Absent: a grant that names an organization admits its listed keys only |
| `org.allow_seconds` | half of `ttl_seconds`, at least 1 | 1 to `ttl_seconds` | outside, or set without `org.hosts`: refused |
| `org.deny_seconds` | 10, or `allow_seconds` when that is less | 1 to `allow_seconds` | outside, or set without `org.hosts`: refused |
| `org.timeout_seconds` | `10` | 1 to 120 | outside, or set without `org.hosts`: refused |

### 3.4 backends

| Key | Kind | Default | When it is wrong |
| --- | --- | --- | --- |
| `kind` | | none; required | not `knot` or `dnsmasq`: refused |
| `dir` | `knot` | none; required | not an absolute path, or another back end's directory: refused. On a `dnsmasq` back end: refused |
| `catalog` | `knot` | `false` | without it, a withdrawn zone stays loaded in a server that has it |
| `catalog_zone` | `knot` | `bdns.catalog.invalid` | not a domain, also a configured zone, or set without `catalog`: refused |
| `reload` | `knot` | `["knotc", "zone-reload"]` | `[]` runs nothing. A command that fails is run again after 1 second, doubling to a minute |
| `reload_timeout_seconds` | `knot` | `60` | below 0 or above 3600: refused. `0` reads as the default |
| `catalog_groups` | `knot` | `false` | set without `catalog`: refused. Names each signed zone's catalog group, `bdns-presigned`, and each child zone's, `bdns-child` ([render.md](render.md) section 10). Without it a child zone is refused (`backend`): Knot DNS would serve it unsigned |
| `hostsdir` | `dnsmasq` | none; required | not an absolute path, or another back end's directory: refused. On a `knot` back end: refused |

### 3.4a watch

Optional: the certificate watcher ([render.md](render.md) section 5.7).

| Key | Default | Rule | When it is wrong |
| --- | --- | --- | --- |
| `logs` | none; required | RFC 6962 logs, each an object: `url`, the log's base URL up to `/ct/v1` (`https://ct.example.net/2026/`), and `public_key`, optional, the log's key as PEM or base64 DER (ECDSA or RSA), with which a tree head whose signature does not verify is not used | none; a URL that is not `https`, or has a query; a key that is neither PEM nor base64 DER of an ECDSA or RSA key: refused |
| `state_file` | none; required | where each log's next entry is kept across restarts | absent: refused |
| `issuers` | none | a CAA domain (a host record's `ca`) mapped to the issuer names its certificates carry, organization or common name, compared without case: `{"ca.example.org": ["Example CA"]}` | an authority mapped to no name: refused. An authority not mapped allows nothing: its certificates are reported |
| `poll_seconds` | `60` | how often each log is asked for its new entries | outside 1 to 86400: refused |
| `batch` | `256` | the most entries one `get-entries` asks for | outside 1 to 1000: refused |
| `max_batches` | `64` | the most batches one log is read in a round | outside 1 to 10000: refused |
| `from_start` | `false` | a log new to the state file is read from entry 0; else from its size when first seen | |

### 3.5 The refusal list

`refuse_file` names the operator's deny list: what this renderer will not
render. One entry a line, `kind:value`. Blank lines are skipped, and so
is everything from a `#` on. The file is read again when its time or size
changes.

| Entry | Value | Refuses |
| --- | --- | --- |
| `origin:` | 64 hexadecimal digits | the zone of that origin |
| `domain:` | a domain | that domain and every configured domain under it |
| `key:`, `owner:` | a compressed public key, 66 hexadecimal digits | a zone whose pinned key, origin owner, or record set genesis key or owner is that key |
| `site:` | a bweb site: its identifier, 64 hexadecimal digits, matches a binding | every name bound to that site answers no member |
| `host:` | a domain | that one name answers no member |
| `root:`, `sha256:` | 64 hexadecimal digits | nothing here; they are a web node's |
| `h:` | 64 hexadecimal digits | any entry above, named by the SHA-256 of its text `kind:value` in lower case |

| Wrong | Result |
| --- | --- |
| a line that is not an entry, or a line of 1,024 bytes or more | it refuses nothing. It is logged with its line number, counted in `bdns_render_refusal_list_problems`, and makes `render -once` exit 1. Every other line applies |
| a file that cannot be read after start | the last list read stays in force, and that is reported the same way |

The file has the format of the bweb web node's deny list, so one file can
serve both on one host ([render.md](render.md) section 7). The overlay
module has no deny list: a host carries the chains its operator names in
`BDNS_ZONES` and no others.

### 3.6 Fixed in the renderer

| What | Value |
| --- | --- |
| how often the chain view is asked for one unmined token's proof | at most every 30 seconds |
| addresses in one question to the local checker | at most 16 |
| how long a server keeps its last verdict when the checker cannot judge | three times `ttl_seconds` |
| output kept from one run of the reload command | 64 KiB |
| a zone file's and a hosts file's mode | 0644 |

## 4. The follower

`bdns follow` prints a chain's changes as JSON lines for another program
to read ([follow.md](follow.md)). It reads the home's `config.json` for
its hosts, header source and chain view, takes no lock, and has no
settings file of its own.

| Flag | Default | Meaning | When it is wrong |
| --- | --- | --- | --- |
| `-zone`, `-origin` | the one record set the home holds | the chain | a home with several and none named: exit 2 |
| `-host` | `hosts` in `config.json`, in order | the one host to ask | a host that does not answer: noted on standard error and asked again at the next interval |
| `-from` | `0` | the first seq to print. The whole chain is verified from seq 0 whatever this is | |
| `-interval` | `30s` | how often the host is asked | zero or less: exit 2 |
| `-once` | off | print what the host holds now and stop | with it, any failure ends the command |

A record set and each origin over it are separate chains: run one
`follow` for each.

## 5. The development commands

`devchain` and `devhost` stand in for a chain and an overlay host on one
machine ([QUICKSTART.md](../QUICKSTART.md)). They are for a laptop, never
for a network.

| Command | Flag | Default | Meaning |
| --- | --- | --- | --- |
| `devchain` | `-listen` | `:8080`, every interface | the address to serve on. Name a loopback address, as the quickstart does |
| | `-height` | `700` | the height of the tip before anything is mined |
| | `-journal` | none | a file every accepted RPC call is appended to, and replayed from at start |
| | `-version` | | print the version and exit |
| `devchain fund` | `-wallet` | none; required | pay a BRC-100 wallet coin of a running `devchain`: `http://127.0.0.1:3301` (the wallet wire) or `json+http://127.0.0.1:3321` (a desktop wallet's JSON interface). Nothing it pays is money |
| | `-chain` | `http://127.0.0.1:8080` | the `devchain`'s base URL |
| | `-sats` | `100000000` | satoshis to pay the wallet |
| `devhost` | `-headers` | none; required | the header source, in the forms of `headers` in section 2.2 |
| | `-listen` | `127.0.0.1:8481` | the address to serve on |
| | `-network` | `regtest` | `main`, `test` or `regtest`: the header source's network, and the activation heights an unmined token's scripts run under, as `BDNS_NETWORK` |
| | `-version` | | print the version and exit |

`devhost` carries every chain it is sent, keeps everything in memory, and
has no access control. It serves `/submit`, `/lookup` and `/healthz`.

One variable is read by the tests only: `BDNS_TEST_KNOT=1` runs the back
ends against real servers ([render.md](render.md) section 12).
