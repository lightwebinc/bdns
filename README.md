# bdns

DNS whose zones are published by their owners and whose servers compete. A
zone is a chain of signed records carried by a BSV overlay. Every operator
that takes the zone receives each change once, renders it for an ordinary DNS
server, and answers on port 53.

> Experimental and private. Nothing is built yet, and nothing here is frozen.

## Planned pieces

| Piece | What |
| --- | --- |
| `bdns` | a publisher's command: create a zone, change its records |
| renderer | turns a zone's verified records into configuration for a DNS server; dnsmasq first |
| overlay module | admits a zone's records on a host |

Report a vulnerability privately: [SECURITY.md](SECURITY.md). Contributing:
[CONTRIBUTING.md](CONTRIBUTING.md).
