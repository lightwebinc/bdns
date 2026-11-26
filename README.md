# bdns

DNS whose zones are published by their owners and whose servers compete. A
zone is a chain of signed records carried by a BSV overlay. Every operator
that takes the zone receives each change once, renders it for an ordinary DNS
server, and answers on port 53.

> Experimental and private. Nothing here is frozen.

## What is built

| Piece | What | Where |
| --- | --- | --- |
| record codec | the records, their leaves, the root and its proofs, admission | `zonerec/`, [docs/spec.md](docs/spec.md) |
| overlay module | admits a zone's records on a host and answers lookups (`tm_bdns_<z>`, `ls_bdns`) | `module/` |
| `bdns` | a publisher's command: create a zone, change its records, read them back verified | `cmd/bdns/`, [docs/command.md](docs/command.md) |
| `bdns render` | the renderer: follows zones on an overlay host, verifies each state, and writes Knot DNS zone files with a catalog zone, and dnsmasq hosts files | `internal/render/`, [docs/render.md](docs/render.md) |

A follower of another kind reads the stream `bdns follow` prints:
[docs/follow.md](docs/follow.md).

## Build

```sh
make build    # bin/bdns
make verify   # format, vet, tidy, third-party licenses, tests
```

Report a vulnerability privately: [SECURITY.md](SECURITY.md). Contributing:
[CONTRIBUTING.md](CONTRIBUTING.md).
