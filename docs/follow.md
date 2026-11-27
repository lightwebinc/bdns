# bdns follow: the stream of changes

`bdns follow` prints one JSON object a line for each state of one chain,
as an overlay host answers them and as this machine verifies them.
Anything that keeps a copy of a zone reads it. `bdns render`
([render.md](render.md)) does not: it reads the lookup service itself.

```text
bdns follow [-zone ID | -origin ID] [-host URL] [-from SEQ] [-interval D] [-once]
```

| Flag | Meaning |
| --- | --- |
| `-zone`, `-origin` | the chain: its identifier, or the domain the home keeps for it |
| `-host` | the overlay host to ask (default: the configuration's, in order) |
| `-from SEQ` | the first seq to print (default 0). A reader that stopped after seq `n` resumes with `-from n+1` |
| `-interval D` | how often the host's `log` is asked (default 30s) |
| `-once` | print what the host holds now and stop |

A record set and each origin over it are separate chains: follow each
with its own command.

## The line

This format is a stable interface. Members are written in this order, and
none is left out but `check`. A later version may add members after `changed`; a
reader ignores a member it does not know.

```json
{"zone":"<id>","seq":5,"txid":"<txid>","mined":true,"added":[],"removed":[],"changed":[{"name":"www","type":"A","ttl":600,"records":["192.0.2.1"]}]}
```

| Member | Type | Meaning |
| --- | --- | --- |
| `zone` | string | the chain's identifier, 64 lower-case hexadecimal digits |
| `seq` | number | the state's `seq` |
| `txid` | string | the state's token transaction, 64 lower-case hexadecimal digits |
| `mined` | boolean | whether the token is known mined: its proof, checked against this home's headers, is in its own BEEF, in the next state's, or in this home's chain view |
| `added` | array of leaves | leaves this state has that the state before it had none of that name, type and scope |
| `removed` | array of leaves | leaves the state before it had that this state has not, as they were |
| `changed` | array of leaves | leaves of a name, type and scope both states have whose TTL or records differ, as this state has them |
| `check` | string | only when the state fails one of checks C2 to C7 (spec section 8), or the guard check (spec section 5.1): the check's label, such as `cname`, or `guard`. The state is in the chain and is not rendered |

The three arrays are in the order of the leaves' keys (spec section 4).
At seq 0 the state before is empty: every leaf is in `added`.

A **leaf** is one record set:

```json
{"name":"shop","type":"A","ttl":60,"scope":"<origin id>","records":["192.0.2.81"]}
```

| Member | Type | Meaning |
| --- | --- | --- |
| `name` | string | the name relative to the origin, in dotted form; `@` is the origin itself |
| `type` | string | the type's mnemonic (`A`, `MX`), or `TYPE<n>` for a type with none |
| `ttl` | number | the TTL in seconds |
| `scope` | string | the identifier of the one origin the leaf stands under; left out when the leaf has no scope |
| `records` | array of strings | each record's data in zone file form, in the leaf's order (ascending by encoding, spec section 4) |

A name in a record's data is written relative to the origin with no
trailing dot (`@` for the origin itself) and absolute with one, as
`bdns set` reads it: `10 mail`, `20 backup.example.net.`. Data of a type
with no known presentation form is written in RFC 3597's form,
`\# <length> <hexadecimal>`.

## When a line is printed

- Once for each state, in `seq` order, when the host first answers it. A
  state is answered before it mines (spec section 12.3), so its first
  line may say `"mined":false`.
- Again, with the same `seq` and `txid` and `"mined":true`, when the
  state is first known mined.
- Again, with the same `seq` and another `txid`, when the host answers a
  different token at that seq: a mined token replaced an unmined one
  (first seen, mined wins). That line replaces the earlier line of its
  seq and every line after it.

Each line's `added`, `removed` and `changed` are against the state at
`seq - 1` as it stands when the line is printed, so a reader applies a
repeated line the same way as the first.

A reader that must act only on mined states waits for the line that says
`"mined":true`. An unmined state that passes its `lapse` time is no
longer answered by the host, and no line says so: a reader that acts on
unmined states reads `lapse` from `bdns show -json` when it must know.

## What is verified

Before the first line, the whole chain is read from seq 0 and every token
is held to the chain's rules, as `bdns show` does ([command.md](command.md),
section 4); `-from` chooses what is printed, not what is verified. Each
state printed has its leaves object read and held to the state (checks C1
to C7) and to the guard check, as the renderer applies them. A state that
fails one of them is printed with `check`, and
the stream goes on: its changes are in the chain, and the next state's are
against them. A reader that serves a copy keeps serving the state before
it until a line with no `check`. A state with a critical extension this version does not know ends
the stream with an error: its leaves cannot be read.

## Exit

`follow` runs until it is interrupted, and then exits with code 0. A host
that does not answer is noted on standard error and asked again at the
next interval. An answer that does not verify ends it with code 6. With
`-once`, any failure ends it.
