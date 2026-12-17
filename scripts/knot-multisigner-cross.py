"""R134 cross-validation of real Knot signatures (RFC 8901 model 2).

argv: a.dnskey.txt b.dnskey.txt a.www.txt b.www.txt (kdig +dnssec output).
Each operator's DNSKEY set must validate under its own KSK, hold both ZSKs,
and every operator's www answer must validate under either operator's set.
"""
import sys
import dns.dnssec
import dns.message
import dns.name
import dns.rrset
import dns.rdatatype

ZONE = dns.name.from_text("kid.example.")


def load(path):
    text = open(path).read()
    rrsets = {}
    for line in text.splitlines():
        if not line or line.startswith(";"):
            continue
        f = line.split()
        if len(f) < 5 or f[2] != "IN":
            continue
        rr = dns.rrset.from_text(f[0], int(f[1]), f[2], f[3], " ".join(f[4:]))
        key = (rr.name, rr.rdtype, rr[0].type_covered if rr.rdtype == dns.rdatatype.RRSIG else None)
        if key in rrsets:
            rrsets[key].union_update(rr)
        else:
            rrsets[key] = rr
    return rrsets



def pick(rrsets, rdtype, covered=None):
    for (name, t, c), rr in rrsets.items():
        if t == rdtype and c == covered:
            return rr
    raise SystemExit(f"missing {dns.rdatatype.to_text(rdtype)} {covered}")


sets = {}
for op, path in (("a", sys.argv[1]), ("b", sys.argv[2])):
    r = load(path)
    keys = pick(r, dns.rdatatype.DNSKEY)
    sig = pick(r, dns.rdatatype.RRSIG, dns.rdatatype.DNSKEY)
    zsks = [k for k in keys if k.flags == 256]
    ksks = [k for k in keys if k.flags == 257]
    assert len(zsks) == 2 and len(ksks) == 1, (op, len(zsks), len(ksks))
    dns.dnssec.validate(keys, sig, {ZONE: keys})
    sets[op] = keys
    print(f"{op}: DNSKEY set of 1 KSK + 2 ZSKs validates under its own KSK")

assert {k.to_text() for k in sets["a"] if k.flags == 256} == {k.to_text() for k in sets["b"] if k.flags == 256}
print("both sets hold the same two ZSKs")

for op, path in (("a", sys.argv[3]), ("b", sys.argv[4])):
    r = load(path)
    www = pick(r, dns.rdatatype.A)
    sig = pick(r, dns.rdatatype.RRSIG, dns.rdatatype.A)
    for view in ("a", "b"):
        dns.dnssec.validate(www, sig, {ZONE: sets[view]})
        print(f"www answer from {op} validates under {view}'s DNSKEY set")
print("cross-validation PASS")
