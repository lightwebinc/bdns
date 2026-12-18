# bdns user guide

This guide is for a person who runs a DNS zone with the `bdns` command:
how to install it, make a home, publish a zone, change it, and have a
nameserver answer it. [QUICKSTART.md](../QUICKSTART.md) runs the same
steps on one machine with a stand-in chain and no coin.
[command.md](command.md) is the reference for every command,
[configuration.md](configuration.md) for every setting, and
[limits.md](limits.md) for every bound and gap.

bdns is experimental software. Formats and behavior may change between
releases: pin a version.

## 1. What this is

A zone in bdns is a chain of signed records on a BSV overlay. You publish
each change as one new state. Every overlay host that carries the zone
admits the state by the same rules, and a renderer beside a host verifies
it and writes an ordinary zone file for a DNS server.

| Word | Meaning |
| --- | --- |
| home | a directory holding one publisher's wallet, settings and pool. Secret |
| identity | the wallet's key. It appears in no record |
| publisher key | the key every chain of a home is written under, derived from the wallet |
| record set | a chain of states holding the zone's records |
| origin | a second chain over a record set: it carries the SOA serial and may hold leaves of its own. One origin is one zone to a renderer |
| state | one version of a chain's records, carried by a token: a transaction that spends the token before it |
| leaf | one name, type and scope with its records; what `bdns set` writes |
| leaves object | all the leaves of one state, sent to hosts in pieces of 128 KiB |
| pool | outputs mined ahead of time that publishing spends, so no publish waits for a block |
| overlay host | a server that carries a zone's topics, admits its states and answers lookups |
| renderer | `bdns render`: follows zones on a host and writes files for a DNS server |
| guard | a second key that must also sign a change to a protected name |
| web host | a home that offers a server's addresses for a name a publisher granted to it |

## 2. Install

```console
$ go install github.com/lightwebinc/bdns/cmd/bdns@latest
$ bdns version
```

Go 1.27.4 or later. Or take a binary from the
[releases](https://github.com/lightwebinc/bdns/releases) (Linux and
macOS, amd64 and arm64), or the image `ghcr.io/lightwebinc/bdns:<version>`,
whose entry point is `bdns`. In a container, mount a volume and name it
with `-home` or `BDNS_HOME`.

From a clone, `make build` writes `bin/bdns`.

## 3. A home and its identity

You need the URL of at least one overlay host whose operator will carry
your zone. On the main network nothing else is required: the header
source and the chain view default to WhatsOnChain and the settlement leg
to a public arcade. Each is a setting, and a node of your own is the
better choice where you have one ([configuration.md](configuration.md)
section 2.2).

```console
$ bdns init -hosts https://overlay.example.net
identity 03caf4...deb9
config /home/you/.bdns/config.json
```

| You want | Flag |
| --- | --- |
| another home directory | `-home DIR`, or `BDNS_HOME` in the environment |
| the test network | `-network test` |
| your own node, broadcaster or header source | `-chain`, `-settle`, `-headers` |
| the identity in a BRC-100 wallet on this machine, not a key file | `-wallet http://127.0.0.1:PORT` (a service wallet), or `-wallet json+http://127.0.0.1:3321` (a desktop wallet application) |
| a publisher key of this home's own, named, when several homes share a wallet | `-context example.com`: one name, with no `/`. With `-wallet` and no `-context`, `init` makes a random one |
| this home to share the key of every home on the wallet that has no context | `-linked` (its domains can then be grouped with theirs) |

`init` never overwrites an existing wallet or `config.json`. To change a
setting later, edit `config.json`. The context is the exception: the first
command that opens the home keeps its publisher key and context in
`state.json`, and a changed `context` is refused from then on. A home that
holds no chain and no coin yet takes another with
`bdns init -context NAME -repin`.

The home is the zone. Its wallet makes the publisher key, and
`state.json` holds the pool and the domain names. Back it up
(section 17), and use it from one machine at a time.

## 4. Fund the pool

Publishing spends outputs that are already mined. `bdns fund` makes them.

1. Print the fund address. With an empty wallet the command prints it,
   says how much the pool needs, and exits 4:

   ```console
   $ bdns fund
   identity     <identity key>
   publisher    <publisher key>
   fund address <address>
   ...
   bdns: the wallet has no mined coin of 11277 satoshis to build the pool from: pay <address>, then bdns fund -txid or -beef
   ```

2. Pay the fund address from your own wallet, in one output of at least
   the amount the message names. A BRC-100 wallet on this host (BSV
   Desktop) can pay it for you, and step 3 is then done as well:

   ```console
   $ bdns fund -pay 12000 -wallet json+http://127.0.0.1:3321
   ```

   The wallet asks you to approve the payment. The home's `wallet_url`
   is used when `-wallet` is left out. Pay each home in a transaction of its
   own, from coins never spent with another home's payment: one payment
   to two homes ties them together. 11277 satoshis is the figure at the
   default depths and fee; section 13 says what it is made of.

3. Take the payment and build the pool:

   ```console
   $ bdns fund -txid <txid of the payment> -wait 30m
   ```

   `-txid` takes a mined payment. If your wallet hands you the payment
   as BEEF, use `-beef FILE`. `-wait` waits for the block of the split,
   the one transaction that makes the pool's outputs.

4. Check it:

   ```console
   $ bdns pool
   record set chain outputs   1 ready, 0 waiting for a block
   origin chain outputs       2 ready, 0 waiting for a block
   record set leaves outputs  16 ready, 0 waiting for a block
   origin leaves outputs      16 ready, 0 waiting for a block
   attach outputs             0 ready, 0 waiting for a block
   host outputs               0 ready, 0 waiting for a block
   fee coins                  ...
   wallet                     ...
   ```

   An output that waits for a block is not ready yet: run `bdns pool`
   again after the split's block.

Run `bdns fund` again whenever a command says the pool is too shallow
(exit 4). With no flags it tops the pool up from the coin the wallet
holds.

To take the wallet's free coin back into your BRC-100 wallet, run
`bdns withdraw` to see what it would pay, then `bdns withdraw -yes`.
It pays only the home's own wallet (`wallet_url` or `-wallet`), and
never the pool's outputs.

## 5. Create a zone

```console
$ bdns create -domain example.com
record set <64 hexadecimal digits>
topic      tm_bdns_<28 letters>
origin     <64 hexadecimal digits>
topic      tm_bdns_<28 letters>
txt        _bdns.example.com. TXT "v=bdns1 zone=<28 letters> key=<66 hexadecimal digits>"
renderer   {"domain":"example.com","origin":"<origin>","key":"<key>","record_set":"<record set>"}
hosts      BDNS_ZONES=<record set>,<origin>
```

`create` mints two chains, a record set and one origin over it, and
publishes the first state of each. Keep the output.

| Line | Give it to |
| --- | --- |
| `hosts` | each overlay host's operator. A host admits a chain only once its operator carries the topic |
| `renderer` | each operator who runs a renderer for the zone: it is the zone entry of the renderer's configuration |
| `txt` | nobody yet: no renderer looks the control proof up ([limits.md](limits.md) section 6) |

A host that does not carry the topics yet is reported, and the command
exits 7. The states are kept and mined all the same. Run `bdns confirm`
once the operator has added the zone.

`-domain` is kept in the home only, so later commands can name the zone
by it. No record holds it.

Domains are unlinkable by default: a second domain takes a home of its
own (`bdns init -home DIR`, then `fund` and `create` there). To serve a
second domain from the same records on purpose, make it a second origin:
`bdns origin add -linked -domain example.org`. Both domains are then
under one publisher key and one record set, and anyone who knows both can
group them. It needs one origin chain output from the pool, and its own
`renderer` line goes to the operators. A second `create` in one home takes
`-linked` too.

## 6. Add and change records

`set` writes one record set, in zone file form, and replaces every record
of that name and type:

```console
$ bdns set @ 3600 NS ns1.example.net. ns2.example.net.
$ bdns set www 300 A 192.0.2.1 192.0.2.2
$ bdns set www 300 AAAA 2001:db8::1
$ bdns set @ 3600 MX "10 mail" "20 backup.example.net."
$ bdns set @ 300 TXT '"v=spf1 -all"'
```

| Rule | |
| --- | --- |
| `@` | the zone's own name |
| a name with no trailing dot | relative to the zone: `mail` is `mail.example.com` |
| a name with a trailing dot | absolute |
| one argument | one record; quote a record that has spaces |
| SOA | never set: the renderer writes it |

Remove a record set, or every record of a name:

```console
$ bdns delete www AAAA
$ bdns delete www
```

Put a whole zone file in one state:

```console
$ bdns import -domain example.com example.com.zone
```

`import` replaces every leaf in the place it writes, not only the names
in the file. A member rule, a `_bweb` binding or a delegation that the
file does not hold is removed with the rest. SOA and DNSSEC records in
the file are left out with a note. `$INCLUDE` is not followed.

Each command is one state, and a chain takes one new state a block
(section 7). Changes that belong together go in one `import`.

**Checks before signing.** A change that would break the zone is refused
before anything is signed or spent, with exit 5 and the check's label:

```console
$ bdns set @ 300 CNAME other.example.net.
bdns: refused by check C4 (cname): zonerec: a CNAME at the apex, beside another type, or of more than one record: leaf 1 is at the apex; nothing was signed
```

The labels are in [limits.md](limits.md) section 4.5.

**Where a leaf goes.** With no flag a leaf goes to the record set, and
every origin over it answers it. `-scope ORIGIN` writes a record set leaf
that one origin answers. `-origin ID` writes the origin's own leaves,
which win over the record set's. A home with one zone needs none of them.

## 7. Publish and confirm

Every command of section 6 publishes. There is no separate publish step.
A publish does three things and prints each:

```console
$ bdns set www 300 A 192.0.2.7
record set f4a7d568e8ab seq 3: token <txid> sent for mining
host https://overlay.example.net: record set f4a7d568e8ab seq 3: 1 leaves piece(s), token <txid> admitted
```

1. It signs the new state and saves it in the home.
2. It sends the token to the settlement leg to be mined.
3. It sends the leaves pieces, then the unmined token, to every host in
   `config.json`.

A host admits the state before it mines, and a renderer renders it at
its next pass. The state is believed unmined for 6 hours (`lapse_seconds`), by
which time it should have a block.

**One state a block.** The next state is built only on a mined one. A
command run while the latest state has no block exits 3 and changes
nothing:

```text
bdns: record set f4a7d568e8ab: its latest state, seq 3 (token <txid>), is not mined yet, and the next state is built on a mined one: run this again after its block, or with -wait
```

Run it again after the block, or give it `-wait 30m`.

**Confirm.** `bdns confirm` finishes what a publish started, for every
chain of the home:

| The latest token | `confirm` |
| --- | --- |
| has mined | records its proof, returns its change to the wallet, and sends the mined token to every host that does not hold it |
| has not | sends it to the settlement leg and to the hosts again, and exits 3 |

Run `confirm` after a publish that exited 7, after an overlay host was
added to `config.json`, and after any command that was interrupted. It
also brings a host that missed earlier states level, oldest first.

| Exit | Meaning | Do |
| --- | --- | --- |
| 0 | done | |
| 3 | a needed transaction has no block yet | run again later, or use `-wait` |
| 4 | the pool is too shallow | `bdns fund` |
| 5 | a check refused the state; nothing was signed | fix the change |
| 7 | a host did not take what was published | read the host's line (section 16), then `bdns confirm` |

## 8. Renew before expiry

**A mined state does not expire.** It stands until you publish the next
one. There is nothing to renew for a zone's own records.

Two things do run out ([limits.md](limits.md) section 3):

| What | Lifetime | Renewed by |
| --- | --- | --- |
| an unmined state | 6 hours from when it was built (`lapse_seconds`) | nothing renews it. If it has not mined by then, hosts answer the state before it until they learn that it mined. `bdns confirm` sends it for mining again |
| a web host's member, host record and challenge (section 10) | 1 hour, 1 day, 10 minutes at most | `bdns keep`, a daemon in the web host's home |

`bdns keep` writes each record again when half its lifetime or less is
left, sends each to the hosts that lack it, and tops the pool up when the
attach or host outputs fall under half their depth. Run it under the
service manager:

```console
$ bdns keep
```

A web host whose `keep` stops drops out of the name within the hour, as
its member lapses.

## 9. Delegate a child zone

A delegation is an NS record set at a name below the apex. Publish the
NS, the glue for a nameserver inside the child, and the child's DS if it
is signed:

```console
$ bdns set child 3600 NS ns1.child ns2.example.net.
$ bdns set ns1.child 3600 A 192.0.2.53
$ bdns set child 3600 DS "12345 14 2 49FD46E6C4B45C55D4AC49FD46E6C4B45C55D4AC49FD46E6C4B45C55D4AC49FD"
```

The DS is the child's own data, taken from the child's operator. bdns
stores it as it is given and checks nothing in it.

Nothing else may stand at or below the delegated name: only its NS, its
DS, and A or AAAA records for a nameserver the NS names. Anything else is
refused before signing:

```console
$ bdns set www.child 300 A 192.0.2.9
bdns: refused by check C5 (cut): zonerec: a leaf at or below a delegation: leaf 4, www.child type 1 under child; nothing was signed
```

The child zone itself is another zone: its owner publishes it, with bdns
or with any DNS server.

In a signed zone (section 14), a name whose addresses are its members'
(section 10) must be such a delegation, written in the origin's own
leaves with `bdns cut`, which puts the NS and DS in one state and holds
each DS to what a resolver can use, with its binding beside it at
`_bweb.<name>`:

```console
$ bdns cut -ds "<the DS of the child's key>" shop ns.shop
$ bdns set -origin example.com ns.shop 300 A 192.0.2.54
$ bdns grant -origin example.com shop 02c6...
$ bdns bind -origin example.com shop SITE
```

The renderer writes the child zone `shop.example.com` with the members'
records, and its DNS server signs it with keys of its own; the DS is the
one that server gives for its key ([render.md](render.md) section 10.1).
The binding is the child zone's: it is not served or signed in yours.
`bdns cut -drop shop` removes the delegation and its glue, after `bdns
grant -origin example.com -drop shop`.

When several operators carry the zone, each one's server signs its own
copy of the child zone with its own keys. For every answer to validate
whichever server a resolver asks, every copy must carry every operator's
zone-signing key. Once the cut has its member rule, name them all in one
`bdns cut`: a `-ds` for each operator's key-signing key, and a `-dnskey`
for each operator's zone-signing key (flags 256; every operator uses a
separate key-signing and zone-signing key, P-384):

```console
$ bdns cut -ds "<A's DS>" -ds "<B's DS>" -dnskey "<A's ZSK>" -dnskey "<B's ZSK>" shop ns.shop ns.operator-b.example.
```

Each operator's renderer writes the keys into its child zone, and its
server keeps them beside its own under the `bdns-multi` template. A later
`bdns cut` without `-dnskey` keeps the keys; `-dnskey none` clears them.
Each operator gives you its two records, and you run `bdns cut` again
whenever one of them adds, rolls or drops a key: [render.md](render.md)
section 10.1, "Several operators", has the order of the steps and the
waits between them. Under a guard each such change needs `-guard`. One
operator needs no `-dnskey`, and its server rolls its own keys.

The NS at the apex names the servers that answer your zone. The apex is
delegated to them by the parent zone, at your registrar, as for any DNS
zone. bdns does not do that step.

## 10. Grant writers

By default only your home writes your zone. A **member rule** lets other
keys offer their servers' addresses for one name, without a new state
from you each time a server comes or goes. The renderer decides at every
pass which of them a name answers ([render.md](render.md) section 5).

A name with a member rule has no A, AAAA or CNAME of its own. Delete
those first.

### The publisher

| Command | Effect |
| --- | --- |
| `bdns grant shop KEY...` | members written by these keys may answer `shop` |
| `bdns grant -org ORIGIN -hall HALL shop` | also the writers a borg organization grants `bdns/write/<domain>/<name>` |
| `bdns grant -drop shop KEY...` | take keys off; with none left the rule is removed |
| `bdns grant -drop shop` | remove the rule: `shop` answers no member |
| `bdns bind shop SITE` | bind `shop` to a bweb site, 64 hexadecimal digits: `_bweb.shop TXT "v=bweb1 site=<SITE>"` |
| `bdns advert shop` | answer any bweb server that advertises the bound site. This is the unprotected mode, and the command warns every time |

A KEY is a web host's writer key, 66 hexadecimal digits: the `publisher`
line its home prints. A grant lists at most 64 keys.

A renderer answers a member only when the name is bound to a site and
the server passes the renderer's own challenge of it. That challenge is
run by a local checker beside the renderer, which bdns does not include:
without one, a member name answers no member
([render.md](render.md) section 5.4).

### The web host

A web host has a home of its own, with no zone in it. Its pool needs
attach and host outputs:

```console
$ bdns init -home /var/lib/bdns-web -hosts https://overlay.example.net
$ export BDNS_HOME=/var/lib/bdns-web
$ bdns fund                           # prints the fund address and the publisher key
$ bdns fund -txid <txid> -attach 64 -host 8 -wait 30m
```

Send the `publisher` key to the zone's publisher, who grants it. Then:

```console
$ bdns host -addr 192.0.2.10,2001:db8::10 -alpn h2 -ca ca.example.net
$ bdns member <zone identifier> shop
host https://overlay.example.net: member shop on f4a7d568e8ab: carrier <txid> admitted, until 2026-01-01T13:00:00Z
host https://overlay.example.net: host record on f4a7d568e8ab: carrier <txid> admitted, until 2026-01-02T12:00:00Z
$ bdns keep
```

| Command | Writes |
| --- | --- |
| `host` | where the server answers: addresses, HTTPS port (443), ALPN, the certificate authority and account, an IATA metro code. The first run needs `-addr` |
| `member ZONE NAME` | this home's offer of its host for NAME. ZONE is the record set's identifier, which `bdns create` printed |
| `challenge ZONE NAME TEXT...` | 1 to 4 texts for `_acme-challenge.<NAME>`, for an ACME `dns-01` validation; `challenge -drop` after it |
| `finding ZONE NAME HOST` | a claim that another host behind NAME fails. A renderer challenges that host at once; nothing is removed by the finding itself |
| `keep` | renews all of the above but findings (section 8) |

`member -drop ZONE NAME` stops renewing, and the member lapses within the
hour. The publisher removes a writer at once with `bdns grant -drop`.

To make the depths lasting, set `attach` and `host` in the `pool` block
of the web host's `config.json`, and keep the keys `init` wrote there. A
`pool` block that holds only those two is refused, since `chain_sats` and
`fee_sats` then read as 0:

```json
{
  "pool": {
    "attach": 64,
    "chain_sats": 1000,
    "fee_sats": 1000,
    "fees": 8,
    "host": 8,
    "leaves_origin": 16,
    "leaves_record_set": 16,
    "origins": 2,
    "record_sets": 1
  }
}
```

## 11. Protect names with a guard

A guard is a second key. Once a chain names one, a change to a protected
name needs the guard's signature as well as the home's. A thief of the
home alone cannot then move a name to other servers.

Protected: every `_bweb` name, CAA records, member rules, every NS and DS
record (the apex's and each delegated name's, `bdns cut`), glue, a TXT at
a wildcard name, and the guard itself. Glue is the address of a
nameserver inside the zone: the A and AAAA records of `ns1` when an NS
record names `ns1` (relative, no trailing dot), and a wildcard, CNAME or
DNAME that could answer for it. A refusal marks it `(glue)`. Write an
in-zone nameserver relative: as `ns1.example.com.` it is not glue, and
its address is not protected. Keep an in-zone nameserver's NS records
and its addresses in one chain, both in the origin's own leaves
(`-origin`) or both in the record set: each chain's guard sees its own
records only, so a renderer does not render a split (check C5) and keeps
the zone as it was last rendered. A command that writes a state refuses
the split for the origins this home holds; another home's origin over the
same record set meets it only when rendered. NS records of both chains
that name one in-zone nameserver, an apex NS in one and a cut's in the
other, are a split too.

```console
$ bdns guard new /media/usb/example.guard
guard 03189681...33b4
$ bdns guard set /media/usb/example.guard
$ bdns guard set -origin example.com /media/usb/example.guard
```

| Rule | |
| --- | --- |
| the key file | a private key as 64 hexadecimal digits, mode 0600, a regular file. Keep it off the machine that holds the home |
| or a wallet | `http://127.0.0.1:PORT`, a BRC-100 service wallet on this machine, or `json+http://127.0.0.1:PORT`, a desktop wallet application: the guard is its identity key. Not the home's own wallet: as a new guard it is refused, since the chain would name the identity |
| guard both chains | an origin's own leaves win over the record set's, so set the guard on the record set and on each origin |
| a protected change | add `-guard FILE` or `-guard URL`. Without it the command exits 5 and names what the change touches |
| an unprotected change | needs no guard |
| removing it | `bdns guard drop -guard FILE` |

```console
$ bdns set @ 300 CAA '0 issue "ca.example.net"'
bdns: refused: record set f4a7d568e8ab has a guard, and this changes a protected name: example.com CAA. The guard key must sign it too: -guard FILE or -guard URL; nothing was signed
$ bdns set -guard /media/usb/example.guard @ 300 CAA '0 issue "ca.example.net"'
signed by the guard too: example.com CAA
```

A lost guard key cannot change a protected name again, nor the guard.
Back it up apart from the home.

## 12. Render a zone and follow changes

### A nameserver

`bdns render` runs beside an overlay host, on the machine of whoever
operates the nameserver. It holds no key and takes no home. It verifies
every state itself and writes a zone file for Knot DNS, or a hosts file
for dnsmasq.

A minimal configuration, with the `renderer` line of `bdns create` as its
zone entry:

```json
{
  "hosts": ["http://127.0.0.1:8280"],
  "headers": "woc:main",
  "chain": "woc:main",
  "zones": [
    {"domain": "example.com", "origin": "<origin>", "key": "<key>", "record_set": "<record set>"}
  ],
  "backends": [
    {"kind": "knot", "dir": "/var/lib/bdns/knot", "catalog": true}
  ]
}
```

```console
$ bdns render -config /etc/bdns/render.json -once    # render once; exit 1 if a zone was not rendered
$ bdns render -config /etc/bdns/render.json          # keep following
```

| Thing | Value |
| --- | --- |
| the zone file | `<dir>/example.com.zone`, an RFC 1035 master file |
| the SOA | written by the renderer. Its serial is the origin state's `serial` plus the record set state's `seq`, so it rises with every state |
| after a file changes | the `reload` command runs, `knotc zone-reload` by default |
| how often the host is read | every 2 seconds (`poll_ms`) |
| a zone that cannot be rendered | stays as last rendered, and the reason is logged and counted |

The Knot DNS configuration that goes with it, the dnsmasq back end, names
with members, the refusal list and the metrics are in
[render.md](render.md). Every key and its range is in
[configuration.md](configuration.md) section 3.

The renderer pins the `key` of the zone entry: an origin chain of another
genesis key is never rendered. That key is your publisher key.

### Another program

`bdns follow` prints one JSON line for each state, with what it added,
removed and changed, verified as `bdns show` verifies it:

```console
$ bdns follow -once
{"zone":"<id>","seq":2,"txid":"<txid>","mined":true,"added":[{"name":"www","type":"A","ttl":300,"records":["192.0.2.1"]}],"removed":[],"changed":[]}
$ bdns follow -from 3 -interval 10s
```

A reader that stopped after seq `n` resumes with `-from n+1`. A record
set and each origin are separate chains: follow each with `-zone` or
`-origin`. The line format is in [follow.md](follow.md).

## 13. What it costs

bdns has no price list. What you pay is miner fees and the small amounts
locked in the pool's outputs, all from the home's wallet, which you fund
by paying its fund address (section 4). Transactions are sent to be mined
through the settlement leg (`settle`).

| Cost | Amount at the defaults | When |
| --- | --- | --- |
| a chain output | 1,000 satoshis (`pool.chain_sats`) | one for each new record set and each new origin; it pays for the chain's first token |
| a fee coin | 1,000 satoshis (`pool.fee_sats`) | one pays the miner fee of each later state; its change returns to the wallet when the state mines and pays for further states |
| a leaves output | 1 satoshi | one for each 128 KiB of a published state's leaves object, and of a signed origin state's signatures object |
| an attach or host output | 1 satoshi | a web host's: one for each member, challenge, finding or host record written or renewed |
| the miner fee | 100 satoshis per 1,000 bytes, at least 100 satoshis a transaction (`fee`) | each split and each state token |

The default pool is 3 chain outputs, 8 fee coins and 32 leaves outputs:
11,032 satoshis in outputs, plus the split's own miner fee. `bdns fund`
asks for one mined coin of 11,277 satoshis to build it, and names the
figure for your depths when the wallet holds less. A leaves, attach or host carrier is never
mined and pays no miner fee.

A web host that keeps one name alive writes its member about every 30
minutes, so about 48 attach outputs a day for each name, and 2 host
outputs a day for each zone its host record is on.

**No payment to a host.** The overlay module in this repository has no
price and takes no payment: a host carries the zones its operator lists.
Whether an operator charges for carrying or serving a zone is outside
this software.

## 14. DNSSEC

The publisher signs the zone; the renderer and the DNS server sign
nothing of it. A signed origin state carries the DNSKEY set and commits
to the signatures, so a server that holds no key can refuse an answer but
not forge one. Every key is ECDSA P-384, algorithm 14
([command.md](command.md) section 1, "DNSSEC signing keys"; spec section
6.1).

| Key | Made from | Needed |
| --- | --- | --- |
| ZSK | the home's wallet | at every signing |
| KSK | the KSK source, kept apart: a key file or another wallet (`ksk_wallet` or `-ksk-wallet`) | to sign the DNSKEY set, and to roll the KSK |

Upgrade every overlay host that carries the zone, and every renderer,
before the first signed state: an older host or renderer stops the chain
at it.

```console
$ bdns key ksk -ksk-wallet /media/usb/example.ksk   # prints the KSK's DNSKEY and DS
$ bdns sign -ksk-wallet /media/usb/example.ksk      # the first signed state
$ bdns keep -sign                                   # signs again as the zone and the clock need
```

| Step | |
| --- | --- |
| the DS at the parent | give the DS `key ksk` or `bdns key show` prints to your registrar, after the first signed state has reached the servers |
| a change of the record set | not served until a signed state covers it: the renderer answers the covered state whole. `bdns sign`, or `bdns keep -sign`, signs it |
| a change of the origin's own leaves | `set`, `delete`, `import`, `cut`, `grant`, `advert`, `bind` and `guard` sign the state they write |
| lifetimes | signatures are valid 56 days and made again at 35 days left, by default (`signing` in `config.json`) |
| the KSK source offline | `bdns key bundle` signs the DNSKEY set ahead for a span (90 days by default), so the source is fetched once a span |
| key rolls | `bdns roll zsk` and `bdns roll ksk`, three steps each with waits; `bdns roll status` |
| the nameserver | Knot DNS, with the `bdns-presigned` template ([render.md](render.md) section 10). The dnsmasq back end refuses a signed zone |
| a name whose addresses are its members' | must be a delegated name with a child zone (section 9) |

Alert on `bdns_render_zone_signatures_expire_timestamp_seconds`: the
renderer serves signatures as they were made, and an expired one is the
publisher's to renew.

DNSSEC records are never leaves: DNSKEY, RRSIG, NSEC, NSEC3, NSEC3PARAM,
CDS and CDNSKEY are refused (check C3, `renderer-type`), and `bdns import`
leaves them out. A DS at a delegated name is a leaf, the parent's record.
NSEC3 is not made.

Apart from DNSSEC, each state is signed by the owner's key and mined, and
`bdns prove` gives a proof that a name is or is not in the latest state.
Those are checked by `bdns` and by a renderer, not by a DNS resolver.

## 15. Check what a host holds

Nothing a host says is taken on its word: each read verifies every token
from the chain's first, every proof against your header source, and the
leaves against their state.

| Question | Command |
| --- | --- |
| what is the latest state, and its records? | `bdns show` |
| what does one particular host hold? | `bdns show -host https://overlay.example.net` |
| the same for the origin | `bdns show -origin example.com` |
| every state and what each changed | `bdns log` |
| is this name in the zone, provably? | `bdns prove www A` |
| is this name absent? | `bdns prove nothing-here` |
| did every host take the latest state? | `bdns confirm` |

```console
$ bdns show
zone     <record set>
chain    record-set
topic    tm_bdns_<28 letters>
host     https://overlay.example.net
seq      2
token    <txid>.0
mined    yes, at height 806
owner    <publisher key>
accepts  <commitment>
leaves   2 leaves under root <root>
@ 3600 NS ns1.example.net.
www 300 A 192.0.2.1
```

`show` and `log` take `-json`. A read asks the hosts of `config.json` in
order and takes the first that answers, so to compare hosts, ask each
with `-host`. A read can name any chain by its identifier with `-zone`,
not only the home's own.

What a read cannot show is a newer state a host withholds. A lower `seq`
on one host than on another is the sign.

| Exit | Meaning |
| --- | --- |
| 5 | the latest state fails a check and is not rendered; `show` prints it and the state that does render |
| 6 | what the host answered does not verify, or a proof does not hold |

## 16. Troubleshooting

### By exit code

| Exit | First thing to check |
| --- | --- |
| 1 | the message: a service that did not answer, a token the network refused, or `the home is in use by another bdns process` |
| 2 | the command line, or `config.json`; `homelock: the home ... is leased to the host ...`: the home is used from another host. If nothing there uses it any more, run one command with `-take-lease` ([command.md](command.md#one-host-at-a-time)) |
| 3 | wait for the block, then run it again or use `-wait` |
| 4 | `bdns fund`; raise a depth in `pool` if it keeps happening |
| 5 | the check's label in the message |
| 6 | the host, and that your `headers` is for the same chain as the host's |
| 7 | the host's line, below |

### By refusal label

A host's refusal is printed after `host URL:`. `not yet` means send it
again later; `refused` means the same bytes will be refused again.

```text
host https://overlay.example.net: ...: bdns: not yet, unnamed: no live member names what the record is about: ...
```

| Label | Form | What to do |
| --- | --- | --- |
| `unmined` | not yet | the host's headers do not reach the block yet. Wait, then `bdns confirm`. If it persists, the host checks against another chain's headers |
| `orphan` | not yet | the host lacks earlier states. `bdns confirm` brings it level |
| `no-leaves` | not yet | the host lacks the state's leaves. `bdns confirm`; if the line says so, `bdns confirm -repiece`, which spends one leaves output a piece |
| `lapsed` | not yet, for a state | the state passed its `lapse` unmined. `bdns confirm` sends it for mining again; raise `lapse_seconds` if blocks are slow |
| `fork` | not yet, or refused | the host holds another state at this seq. Against an unmined rival, the one mined first wins. Against a mined one, the chain has moved on: do not use one home from two machines |
| `expiry` | not yet | a record expires further ahead than the host's clock allows. Check this machine's clock |
| `unnamed` | not yet | a host record, challenge or finding with no live member behind it. Run `bdns member` first; `bdns keep` sends it again |
| `full` | not yet | the host holds its bound of unnamed pieces or of your findings. Publish the state the pieces belong to; wait for findings to lapse |
| `writer` | not yet | a leaves piece from a key that may not write the chain's next state. Check that this home owns the chain |
| `held` | refused | the host already holds this piece, or a record that expires as late. Nothing to do: the command counts the host as having it |
| `zone` | refused | the submission went to another chain's topic |
| `beef` | refused | the submission is over a bound or not of the shape its kind needs ([limits.md](limits.md) section 2.4) |
| `unsupported` | refused | a record kind the host does not admit |

A host that does not carry the zone's topic is not a refusal of this
kind: ask its operator to add the `hosts` line of `bdns create`. A read
of such a host says it holds nothing of the chain and asks whether it
carries the topic.

Every label, with which are final, is in [limits.md](limits.md)
section 4.

### A zone that does not render

The renderer's log and its `bdns_render_zone_not_rendered` metric name
the reason. The publisher's side of the common ones:

| Reason | Publisher's fix |
| --- | --- |
| `no-chain`, `no-record-set` | the host does not hold the chain: `bdns confirm`, and check that the operator carries both topics |
| `key` | the zone entry's `key` is not your publisher key: send the `renderer` line again |
| `not-accepted` | the record set no longer lists the origin |
| `check` | the latest state fails a check or lacks the guard's signature: publish a state that passes |
| `lapsed` | no state has mined within its `lapse`: `bdns confirm` |
| `dnssec` | a signed state's signatures do not sign what the renderer writes: `bdns sign` again |
| `no-sigs` | no host the renderer reads answers a signed state's signatures object whole. The renderer asks again at every pass, since a host may take the object's pieces after the state (spec section 12.5); a later signed state (`bdns sign`) brings an object of its own |
| `backend` | for a signed zone: a dnsmasq back end, or a child zone on a knot back end without `catalog_groups` ([render.md](render.md) section 10) |

The full table is in [render.md](render.md) section 2.

## 17. Back up

| What | Why |
| --- | --- |
| the whole home, after `init` and after each `fund` and `create` | the wallet makes the publisher key every chain is signed under; `state.json` holds the pool, the chains' latest tokens and the domain names, which are in no record |
| the guard key, apart from the home | without it a protected name cannot change again |
| the KSK source, apart from the home | without it the DNSKEY set cannot be signed again once its signature runs out, and the DS at the parent must change |
| the output of `bdns create` | the identifiers and the `renderer` line |

A lost wallet cannot write its chains again, and nothing in this version
replaces a lost owner key ([limits.md](limits.md) section 6).
