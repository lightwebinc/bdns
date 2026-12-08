# Quickstart: a zone on one machine

A zone published, proven and answered by a DNS server, on one machine in
about five minutes, with no coin and no Docker: a private regtest chain
stands in for the network and a development host stands in for an overlay
engine.

| Step | What happens |
| --- | --- |
| 1 | Start the stand-in chain and the development host |
| 2 | Make a home and fund it with coin that is not money |
| 3 | Create a zone and put records in it |
| 4 | Prove a name is in the zone, and prove another is not |
| 5 | Render the zone as a file a DNS server loads |
| 6 | Answer it with a DNS server, change a record, and watch the answer follow |
| 7 | Read the zone's history back |

You need [Go](https://go.dev/dl/) 1.27.4 or later and this repository. Step 6
also uses `dnsmasq` and `dig` (packages `dnsmasq-base` and `dnsutils` on
Debian and Ubuntu); without them, stop at step 5.

`scripts/quickstart.sh` runs every step below and checks each result;
`make quickstart-check` builds and runs it.

**What this is not.** `devchain` has no proof of work and no peers:
nothing it mines is money and its proofs mean nothing outside it.
`devhost` keeps everything in memory, carries every zone it is sent and
has no access control. The quickstart runs both on loopback; they are for
a laptop, never for a network. A real host is an overlay engine that mounts this
repository's `module` package:
[overlay-engine](https://github.com/lightwebinc/overlay-engine), whose own
quickstart publishes a zone to the engine with `bdns`.

## 1. Start the chain and the host

```sh
make build        # bin/bdns, bin/devchain, bin/devhost
export PATH=$PWD/bin:$PATH
mkdir -p /tmp/bdns-quickstart && cd /tmp/bdns-quickstart

devchain -listen 127.0.0.1:8480 &
devhost  -listen 127.0.0.1:8481 -headers http://127.0.0.1:8480 &
```

The chain mines every transaction at once, so nothing in this walk waits
for a block.

## 2. A home, and its funding

```sh
export BDNS_HOME=$PWD/owner
bdns init -network regtest -chain asset:http://127.0.0.1:8480 \
  -settle rpc:http://127.0.0.1:8480/rpc -headers http://127.0.0.1:8480 \
  -hosts http://127.0.0.1:8481
bdns fund -blocks 101
bdns pool
```

`fund -blocks` is coinbase: only on a regtest chain you run. A coinbase
spends after 100 more blocks, which is why it mines 101. `bdns pool` shows
the outputs every later command spends, made ahead of time. On a real
network you pay the fund address from your own wallet instead
([docs/command.md](docs/command.md), section 3).

## 3. A zone, and records in it

```sh
bdns create -domain example.com | tee create.txt
bdns set @ 3600 NS ns1.example.net.
bdns set www 300 A 192.0.2.1
bdns show
```

`create` mints the zone's two chains, a record set and an origin over it,
and prints the line a renderer's configuration takes. Each `set` is one
signed state: the host admits it, and `show` reads it back and verifies
every token from the first on this machine.

## 4. Present, and absent

```sh
bdns prove www A            # present, with the records
bdns prove nothing-here     # absent: no record of any type
```

Each proof is checked here against the root of the latest state, which is
itself verified from the chain's first token. Nothing the host says is
taken on its word.

## 5. Render the zone

```sh
mkdir -p zones hosts
cat > render.json <<JSON
{
  "hosts": ["http://127.0.0.1:8481"],
  "headers": "http://127.0.0.1:8480",
  "network": "regtest",
  "chain": "asset:http://127.0.0.1:8480",
  "zones": [$(sed -n 's/^renderer   //p' create.txt)],
  "backends": [
    {"kind": "knot", "dir": "$PWD/zones", "reload": []},
    {"kind": "dnsmasq", "hostsdir": "$PWD/hosts"}
  ],
  "poll_ms": 1000
}
JSON
bdns render -config render.json -once
cat zones/example.com.zone
```

The renderer holds no key. It follows the zone on the host, verifies it as
`show` does, pins the owner's key from the configuration, and writes an
ordinary zone file (for Knot DNS) and a hosts file (for dnsmasq). `-once`
renders and exits; without it the renderer keeps following.

## 6. A DNS server answers, and follows a change

```sh
bdns render -config render.json &
dnsmasq --keep-in-foreground --port=8453 --listen-address=127.0.0.1 --bind-interfaces \
  --no-resolv --no-hosts --hostsdir=$PWD/hosts --pid-file= &

dig +short @127.0.0.1 -p 8453 www.example.com A     # 192.0.2.1
bdns set www 300 A 192.0.2.7
dig +short @127.0.0.1 -p 8453 www.example.com A     # 192.0.2.7, a moment later
```

The DNS server is ordinary software reading ordinary files: it knows
nothing of the chain. Every record it answers was verified by the renderer
first.

## 7. The history

```sh
bdns log
```

Every state of the zone, with what each added (`+`), removed (`-`) and
changed (`~`).

## Clean up

```sh
kill %1 %2 %3 %4
cd / && rm -r /tmp/bdns-quickstart
```

## What changes on a real network

| Here | On a network |
| --- | --- |
| `devchain` | the BSV network: `bdns init` without `-chain`, `-settle` and `-headers` uses public services, or name your own |
| `fund -blocks` | pay the home's fund address from your wallet, then `bdns fund -txid` |
| `devhost` | overlay hosts whose operators carry the zone's topics; `bdns create` prints the line a host's configuration takes |
| every change mined at once | a chain takes one new state a block; a change is answered before its block ([docs/spec.md](docs/spec.md), section 12.3) |
| dnsmasq on a high port | Knot DNS with a catalog zone, or the server you run ([docs/render.md](docs/render.md), section 4) |

The next things to try are a second key on the names that matter
(`bdns guard`, [docs/command.md](docs/command.md)) and a name that answers
a website's servers (`bdns grant`, `bdns bind`; [docs/render.md](docs/render.md),
section 5), which needs the site's local checker beside the renderer.
