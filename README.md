# bdns

[![CI](https://github.com/lightwebinc/bdns/actions/workflows/ci.yml/badge.svg)](https://github.com/lightwebinc/bdns/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/lightwebinc/bdns)](https://github.com/lightwebinc/bdns/releases)
[![Go Reference](https://pkg.go.dev/badge/github.com/lightwebinc/bdns.svg)](https://pkg.go.dev/github.com/lightwebinc/bdns)
[![Go version](https://img.shields.io/github/go-mod/go-version/lightwebinc/bdns)](go.mod)
[![License](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)

> [!WARNING]
> **Experimental software.** bdns is part of [bstack](https://github.com/lightwebinc/bstack),
> the applications and patterns built on [BSV Layered Multicast](https://github.com/lightwebinc/bsv-multicast).
> It is published to be built on and improved. Interfaces, formats and behavior may change
> rapidly between releases; pin an exact version. Nothing in the record
> specification is frozen yet ([docs/spec.md](docs/spec.md)).

DNS whose zones are published by their owners and whose servers compete. A
zone is a chain of signed records carried by a BSV overlay. Every operator
that takes the zone receives each change once, renders it for an ordinary DNS
server, and answers on port 53.

![A publisher signs a zone's changes, overlay hosts carry them, and each operator's bdns renderer verifies them for an ordinary DNS server](docs/figures/zone.svg)

## What is built

| Piece | What | Where |
| --- | --- | --- |
| record codec | the records, their leaves, the root and its proofs, admission | `zonerec/`, [docs/spec.md](docs/spec.md) |
| overlay module | admits a zone's records on a host and answers lookups (`tm_bdns_<z>`, `ls_bdns`) | `module/` |
| `bdns` | a publisher's command: create a zone, change its records, read them back verified | `cmd/bdns/`, [docs/command.md](docs/command.md) |
| DNSSEC | the publisher signs: `bdns sign` publishes a signed origin state, `bdns keep -sign` keeps it signed, `bdns roll` rolls the keys, `bdns cut` delegates a child zone. ECDSA P-384 keys, the ZSK from the home's wallet, the KSK from a source kept apart | `internal/dnskey/`, `internal/zonesign/`, [docs/command.md](docs/command.md) sections 1 and 4 |
| `bdns render` | the renderer: follows zones on an overlay host, verifies each state and each signature, and writes Knot DNS zone files with a catalog zone, child zones its server signs, and dnsmasq hosts files. With a `watch` block it also follows Certificate Transparency logs and reports each certificate logged for a granted name that its members' host records do not allow | `internal/render/`, `internal/watch/`, [docs/render.md](docs/render.md) |
| the profile | what a reader should observe at a name, computed from the records: `bdns profile` prints it, `bdns probe` compares the name's servers with it, `bdns explain` names the record behind each part, and `bdns plan` shows what a write would change before it is signed | `internal/profile/`, [docs/profile.md](docs/profile.md) |

A follower of another kind reads the stream `bdns follow` prints:
[docs/follow.md](docs/follow.md).

## Try it

[QUICKSTART.md](QUICKSTART.md): a zone published, proven and answered by a
DNS server on one machine in about five minutes, with no coin and no
Docker. A stand-in chain (`cmd/devchain`) and a development host
(`cmd/devhost`) take the network's place.

## Install

| Form | Where |
| --- | --- |
| Binary | each [release](https://github.com/lightwebinc/bdns/releases): Linux and macOS, amd64 and arm64, with `SHA256SUMS` and the licenses in every tarball |
| Image | `ghcr.io/lightwebinc/bdns:<version>` (distroless, non-root; its entry point is `bdns`) |
| Source | below |

```console
$ go install github.com/lightwebinc/bdns/cmd/bdns@latest
```

Go 1.27.4 or later. Or from a clone:

```console
$ make build          # bin/bdns, and the quickstart's bin/devchain and bin/devhost
$ make docker-build   # the image, built locally
```

## What it runs with

| Part | What |
| --- | --- |
| an overlay host | a Go overlay host that mounts `module/`, which is written to bcommon's `module` contract, carries each zone's topics and answers `ls_bdns` ([docs/spec.md](docs/spec.md) sections 12 and 13): [overlay-engine](https://github.com/lightwebinc/overlay-engine). This repository holds the module and a development host for one machine (`cmd/devhost`), not a host for a network |
| a header source and a chain view | every proof is checked against block headers from a source the reader names, `woc:main` or a node of its own ([docs/command.md](docs/command.md) section 1, [docs/render.md](docs/render.md) section 1) |
| coin | a publisher's home keeps a pool of mined outputs, so no publish waits for a block ([docs/command.md](docs/command.md) section 3) |
| a DNS server | Knot DNS or dnsmasq reads what the renderer writes ([docs/render.md](docs/render.md) sections 4 and 6) |
| a local checker | only for a name answered from its members: the serving challenge is [bweb](https://github.com/lightwebinc/bweb)'s, run beside the renderer as `bweb check` ([docs/render.md](docs/render.md) section 5.4) |

## Documentation

| If you want to | Read |
| --- | --- |
| Try it on one machine | [QUICKSTART.md](QUICKSTART.md) |
| Run a zone step by step, with costs and troubleshooting | [docs/user-guide.md](docs/user-guide.md) |
| Publish a zone, change its records and read them back | [docs/command.md](docs/command.md) |
| Serve a site behind a publisher's name | [docs/command.md](docs/command.md) section 5 |
| Run the renderer beside a DNS server | [docs/render.md](docs/render.md) |
| Check what a name should answer, and what its servers do answer | [docs/profile.md](docs/profile.md) |
| Follow a zone's changes from another program | [docs/follow.md](docs/follow.md) |
| Look up a setting, its default and what a wrong value does | [docs/configuration.md](docs/configuration.md) |
| See every bound, every refusal label and what is not built | [docs/limits.md](docs/limits.md) |
| Implement a compatible publisher, host or renderer | [docs/spec.md](docs/spec.md) |
| See what changed in a release | [CHANGELOG.md](CHANGELOG.md) |

## Build and test

```console
$ make verify             # gofmt, vet, go.mod tidy, third-party licenses, tests
$ make quickstart-check   # QUICKSTART.md, run end to end and checked
```

The back ends against real servers, when Docker and `dnsmasq` are there
([docs/render.md](docs/render.md) section 12):

```console
$ BDNS_TEST_KNOT=1 go test -run Integration ./internal/render
```

## Security

Report a vulnerability privately: [SECURITY.md](SECURITY.md). Contributing:
[CONTRIBUTING.md](CONTRIBUTING.md).

## License

Apache 2.0; see [LICENSE](LICENSE), [NOTICE](NOTICE) and
[LICENSE-THIRD-PARTY](LICENSE-THIRD-PARTY).
