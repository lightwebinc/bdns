# Changelog

All notable changes. Versions follow [semantic versioning](https://semver.org);
until 1.0, a minor release may change the configuration.

## Unreleased

### Added

- Repository scaffolding: module, `make verify`, CI.
- `zonerec`: the record codec of `docs/spec.md`: names, record data, leaves, the
  root and its proofs of presence and absence, the four records, identifiers,
  topics and the checks C1 to C6.
- `module`: the overlay module of `docs/spec.md` sections 12 and 13:
  `tm_bdns_<z>` for each chain `BDNS_ZONES` names, admitting a record set's or
  an origin's state tokens (honored before they mine, until `lapse`; first
  seen, mined wins) and the leaves pieces that carry each state's leaves
  object, and `ls_bdns` (`state`, `log`, `leaves`, `proof`).
- `zonerec`: state tokens (`tx.go`), the leaves piece, admission (`Admit`,
  with its refusal labels) and the byte form of a proof (`Proof`).
- `bdns`, the publisher's command (`docs/command.md`): `init`, `fund` and
  `pool` (a pool of mined outputs, so that a publish makes no funding and
  waits for no block), `create`, `origin add`, `set`, `delete`, `import`,
  `confirm`, and the reads `show`, `log`, `follow` (`docs/follow.md`) and
  `prove`, each verified locally. Zone file presentation form is read with
  `github.com/miekg/dns`, in the command only.
