// Package present turns DNS presentation form (RFC 1035 master file syntax)
// into bdns leaves and back. It is the one place a DNS library is used: the
// command and the renderer import it, the codec and the module never do.
//
// A name in a record's data is written as a name part (docs/spec.md section
// 3), never as bytes: relative to the origin when it is written without a
// trailing dot, absolute when it ends in one. A type that carries a name and
// that this package has no layout for is refused, so no name is ever copied
// into a byte part.
package present

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"reflect"
	"sort"
	"strconv"
	"strings"

	"github.com/miekg/dns"

	"github.com/lightwebinc/bdns/zonerec"
)

// relative is the origin a single record set is parsed under: a name that
// ends in it was written without a trailing dot. "~" is in no bdns label,
// so no name a leaf can hold ends in it.
const relative = "~bdns~relative~."

// ErrNamedType is a record type whose data carries a name in a layout this
// package does not know.
var ErrNamedType = errors.New("present: the type's data carries a name bdns has no layout for yet")

// Type reads a record type: a mnemonic (A, MX) or TYPE<n>.
func Type(s string) (uint16, error) {
	u := strings.ToUpper(s)
	if t, ok := dns.StringToType[u]; ok && t != 0 {
		return t, nil
	}
	if rest, ok := strings.CutPrefix(u, "TYPE"); ok {
		if n, err := strconv.ParseUint(rest, 10, 16); err == nil && n != 0 {
			return uint16(n), nil
		}
	}
	return 0, fmt.Errorf("not a record type: %q", s)
}

// TypeName is a type's mnemonic, or TYPE<n>.
func TypeName(t uint16) string {
	if s, ok := dns.TypeToString[t]; ok {
		return s
	}
	return "TYPE" + strconv.Itoa(int(t))
}

// labels are a domain name's labels in lower case. The root has none.
func labels(fqdn string) []string {
	out := dns.SplitDomainName(fqdn)
	for i := range out {
		out[i] = strings.ToLower(out[i])
	}
	return out
}

// under reports the labels of name below domain, both fully qualified.
func under(name, domain string) ([]string, bool) {
	n, d := labels(name), labels(domain)
	if len(n) < len(d) {
		return nil, false
	}
	for i := range d {
		if n[len(n)-len(d)+i] != d[i] {
			return nil, false
		}
	}
	return n[:len(n)-len(d)], true
}

// Owner reads a leaf's name: "@" is the apex, a name without a trailing dot
// is relative to the origin, and a name with one must be at or under
// domain, which is then needed.
func Owner(name, domain string) (zonerec.Name, error) {
	if name == "" || strings.ContainsAny(name, " \t\r\n\"();") {
		return nil, fmt.Errorf("not a name: %q", name)
	}
	fq := relative
	if name != "@" {
		fq = name
		if !strings.HasSuffix(name, ".") {
			fq = name + "." + relative
		}
	}
	return owner(fq, relative, domain)
}

// owner is a parsed owner name as a relative name: under rel when it was
// written relative, else under domain.
func owner(fq, rel, domain string) (zonerec.Name, error) {
	l, ok := under(fq, rel)
	if !ok {
		if domain == "" {
			return nil, fmt.Errorf("%s is a full name: a leaf's name is relative to the origin (or name the domain)", fq)
		}
		if l, ok = under(fq, dns.Fqdn(strings.ToLower(domain))); !ok {
			return nil, fmt.Errorf("%s is not at or under %s", fq, domain)
		}
	}
	n := zonerec.Name(l)
	if err := n.Check(); err != nil {
		return nil, fmt.Errorf("name %s: %w", fq, err)
	}
	return n, nil
}

// namePart is a name in a record's data: relative when it is at or under
// rel, else absolute.
func namePart(fq, rel string) zonerec.Part {
	if l, ok := under(fq, rel); ok {
		return zonerec.Rel(l...)
	}
	return zonerec.Abs(labels(fq)...)
}

func be16(v ...uint16) []byte {
	out := make([]byte, 0, 2*len(v))
	for _, x := range v {
		out = binary.BigEndian.AppendUint16(out, x)
	}
	return out
}

// rdata is a record's data on the wire, uncompressed.
func rdata(rr dns.RR) ([]byte, error) {
	buf := make([]byte, 1<<16+512)
	off, err := dns.PackRR(rr, buf, 0, nil, false)
	if err != nil {
		return nil, err
	}
	// The owner name, then type, class, TTL and length: ten bytes.
	head, err := dns.PackDomainName(rr.Header().Name, make([]byte, 256), 0, nil, false)
	if err != nil {
		return nil, err
	}
	head += 10
	if head > off {
		return nil, errors.New("present: short record")
	}
	return buf[head:off], nil
}

// named reports a record whose data has a name field.
func named(rr dns.RR) bool {
	v := reflect.Indirect(reflect.ValueOf(rr))
	return v.Kind() == reflect.Struct && namedType(v.Type())
}

func namedType(t reflect.Type) bool {
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		if f.Name == "Hdr" {
			continue
		}
		if tag := f.Tag.Get("dns"); strings.Contains(tag, "domain-name") || strings.Contains(tag, "host") {
			return true
		}
		if f.Anonymous && f.Type.Kind() == reflect.Struct && namedType(f.Type) {
			return true
		}
	}
	return false
}

// data is one record's data as parts, names under rel written relative.
func data(rr dns.RR, rel string) (zonerec.Data, error) {
	svcb := func(v *dns.SVCB) (zonerec.Data, error) {
		raw, err := rdata(rr)
		if err != nil {
			return nil, err
		}
		n, err := dns.PackDomainName(v.Target, make([]byte, 256), 0, nil, false)
		if err != nil || len(raw) < 2+n {
			return nil, fmt.Errorf("present: SVCB target: %v", err)
		}
		d := zonerec.Data{zonerec.Raw(raw[:2]), namePart(v.Target, rel)}
		if rest := raw[2+n:]; len(rest) > 0 {
			d = append(d, zonerec.Raw(rest))
		}
		return d, nil
	}
	switch v := rr.(type) {
	case *dns.NS:
		return zonerec.Data{namePart(v.Ns, rel)}, nil
	case *dns.CNAME:
		return zonerec.Data{namePart(v.Target, rel)}, nil
	case *dns.PTR:
		return zonerec.Data{namePart(v.Ptr, rel)}, nil
	case *dns.DNAME:
		return zonerec.Data{namePart(v.Target, rel)}, nil
	case *dns.MX:
		return zonerec.Data{zonerec.Raw(be16(v.Preference)), namePart(v.Mx, rel)}, nil
	case *dns.SRV:
		return zonerec.Data{zonerec.Raw(be16(v.Priority, v.Weight, v.Port)), namePart(v.Target, rel)}, nil
	case *dns.SOA:
		// Never kept (check C3 refuses it), and read so that the check is
		// what refuses it.
		raw, err := rdata(rr)
		if err != nil || len(raw) < 20 {
			return nil, fmt.Errorf("present: SOA: %v", err)
		}
		return zonerec.Data{namePart(v.Ns, rel), namePart(v.Mbox, rel), zonerec.Raw(raw[len(raw)-20:])}, nil
	case *dns.SVCB:
		return svcb(v)
	case *dns.HTTPS:
		return svcb(&v.SVCB)
	}
	if named(rr) {
		return nil, fmt.Errorf("%w: %s", ErrNamedType, TypeName(rr.Header().Rrtype))
	}
	raw, err := rdata(rr)
	if err != nil {
		return nil, err
	}
	if len(raw) == 0 {
		return nil, fmt.Errorf("present: a %s record with no data", TypeName(rr.Header().Rrtype))
	}
	return zonerec.Data{zonerec.Raw(raw)}, nil
}

// Leaf reads one record set from its presentation form: a name, a TTL, a
// type, and one argument for each record's data, as in
//
//	www 300 A 192.0.2.1 192.0.2.2
//	@ 3600 MX "10 mail"
//
// A name in the data is relative to the origin unless it ends in a dot.
// domain, when set, lets the leaf's own name be written in full.
func Leaf(name, ttl, typ string, records []string, domain string) (*zonerec.Leaf, error) {
	t, err := Type(typ)
	if err != nil {
		return nil, err
	}
	n, err := Owner(name, domain)
	if err != nil {
		return nil, err
	}
	if len(records) == 0 {
		return nil, errors.New("a record set needs at least one record")
	}
	leaf := &zonerec.Leaf{Name: n, Type: t}
	for i, r := range records {
		if strings.ContainsAny(r, "\r\n") {
			return nil, fmt.Errorf("record %d holds a line break", i+1)
		}
		zp := dns.NewZoneParser(strings.NewReader("@ "+ttl+" IN "+TypeName(t)+" "+r+"\n"), relative, "")
		rr, ok := zp.Next()
		if err := zp.Err(); err != nil {
			return nil, fmt.Errorf("record %d: %w", i+1, err)
		}
		if !ok || rr == nil {
			return nil, fmt.Errorf("record %d: nothing read", i+1)
		}
		if _, more := zp.Next(); more {
			return nil, fmt.Errorf("record %d: more than one record", i+1)
		}
		if rr.Header().Rrtype != t {
			return nil, fmt.Errorf("record %d: read as %s", i+1, TypeName(rr.Header().Rrtype))
		}
		d, err := data(rr, relative)
		if err != nil {
			return nil, fmt.Errorf("record %d: %w", i+1, err)
		}
		leaf.TTL = rr.Header().Ttl
		leaf.Data = append(leaf.Data, d)
	}
	if err := leaf.SortData(); err != nil {
		return nil, err
	}
	if _, err := leaf.Encode(); err != nil {
		return nil, err
	}
	return leaf, nil
}

// skipped are the types a master file may hold that a state does not: a
// renderer writes the SOA and the DNSSEC records.
var skipped = map[uint16]bool{dns.TypeSOA: true, dns.TypeRRSIG: true, dns.TypeNSEC: true, dns.TypeDNSKEY: true,
	dns.TypeNSEC3: true, dns.TypeNSEC3PARAM: true, dns.TypeCDS: true, dns.TypeCDNSKEY: true}

// Zone reads an RFC 1035 master file for domain into leaves in key order.
// Names at or under domain, a leaf's own and those in data, are written
// relative to the origin; any other name in data stays absolute. SOA and
// DNSSEC records are left out, one note for each type. $INCLUDE is not
// followed.
func Zone(r io.Reader, domain, file string) (leaves []*zonerec.Leaf, notes []string, err error) {
	if !zonerec.ValidDomain(strings.TrimSuffix(strings.ToLower(domain), ".")) {
		return nil, nil, fmt.Errorf("not a domain: %q", domain)
	}
	origin := dns.Fqdn(strings.ToLower(domain))
	zp := dns.NewZoneParser(r, origin, file)
	byKey := map[string]*zonerec.Leaf{}
	left := map[uint16]int{}
	for rr, ok := zp.Next(); ok; rr, ok = zp.Next() {
		h := rr.Header()
		if h.Class != dns.ClassINET {
			return nil, nil, fmt.Errorf("%s: class %s is not IN", h.Name, dns.ClassToString[h.Class])
		}
		if skipped[h.Rrtype] {
			left[h.Rrtype]++
			continue
		}
		n, err := owner(h.Name, origin, "")
		if err != nil {
			return nil, nil, fmt.Errorf("%s is not at or under %s", h.Name, domain)
		}
		d, err := data(rr, origin)
		if err != nil {
			return nil, nil, fmt.Errorf("%s %s: %w", h.Name, TypeName(h.Rrtype), err)
		}
		k := string(zonerec.LeafKey(n, h.Rrtype, nil))
		l := byKey[k]
		if l == nil {
			l = &zonerec.Leaf{Name: n, Type: h.Rrtype, TTL: h.Ttl}
			byKey[k] = l
			leaves = append(leaves, l)
		} else if l.TTL != h.Ttl {
			return nil, nil, fmt.Errorf("%s %s: records of one name and type have TTLs %d and %d", h.Name, TypeName(h.Rrtype), l.TTL, h.Ttl)
		}
		l.Data = append(l.Data, d)
	}
	if err := zp.Err(); err != nil {
		return nil, nil, err
	}
	for _, l := range leaves {
		if err := l.SortData(); err != nil {
			return nil, nil, fmt.Errorf("%s %s: %w", l.Name, TypeName(l.Type), err)
		}
		if _, err := l.Encode(); err != nil {
			return nil, nil, fmt.Errorf("%s %s: %w", l.Name, TypeName(l.Type), err)
		}
	}
	zonerec.SortLeaves(leaves)
	types := make([]int, 0, len(left))
	for t := range left {
		types = append(types, int(t))
	}
	sort.Ints(types)
	for _, t := range types {
		notes = append(notes, fmt.Sprintf("left out %d %s record(s): a renderer writes them", left[uint16(t)], TypeName(uint16(t)))) //nolint:gosec // a record type
	}
	return leaves, notes, nil
}

// nameText is a name part as it is written: relative with no trailing dot
// ("@" for the origin), absolute with one.
func nameText(p zonerec.Part) string {
	s := strings.Join(p.Name, ".")
	switch {
	case p.Absolute:
		return s + "."
	case s == "":
		return "@"
	}
	return s
}

// generic is data of no known layout: RFC 3597's form for bytes alone, and
// its parts when a name is among them.
func generic(d zonerec.Data) string {
	if !d.HasName() {
		var raw []byte
		for _, p := range d {
			raw = append(raw, p.Bytes...)
		}
		return fmt.Sprintf(`\# %d %s`, len(raw), hex.EncodeToString(raw))
	}
	out := make([]string, 0, len(d))
	for _, p := range d {
		if p.IsName {
			out = append(out, "name:"+nameText(p))
		} else {
			out = append(out, "bytes:"+hex.EncodeToString(p.Bytes))
		}
	}
	return strings.Join(out, " ")
}

// unpack is the presentation form of data given as wire bytes.
func unpack(typ uint16, raw []byte) (string, bool) {
	msg := make([]byte, 0, 11+len(raw))
	msg = append(msg, 0) // the root as the owner
	msg = binary.BigEndian.AppendUint16(msg, typ)
	msg = binary.BigEndian.AppendUint16(msg, dns.ClassINET)
	msg = binary.BigEndian.AppendUint32(msg, 0)
	msg = binary.BigEndian.AppendUint16(msg, uint16(len(raw))) //nolint:gosec // at most 4,096 bytes a part, 16 parts
	msg = append(msg, raw...)
	rr, off, err := dns.UnpackRR(msg, 0)
	if err != nil || off != len(msg) || rr == nil {
		return "", false
	}
	if _, ok := rr.(*dns.RFC3597); ok {
		return "", false
	}
	return strings.TrimPrefix(rr.String(), rr.Header().String()), true
}

// shape reports data of exactly the given parts: true for a name part.
func shape(d zonerec.Data, names ...bool) bool {
	if len(d) != len(names) {
		return false
	}
	for i, p := range d {
		if p.IsName != names[i] {
			return false
		}
	}
	return true
}

// Record is one record's data in presentation form, as Leaf reads it.
func Record(typ uint16, d zonerec.Data) string {
	if s, ok := layout(typ, d); ok {
		return s
	}
	return generic(d)
}

// Master is one record as an RFC 1035 master file holds it under origin,
// the origin's labels leftmost first: the type as the file names it and
// the data after it. It is Record's form (a relative name stays relative,
// for a file that sets $ORIGIN) only when that text, read back as one line
// of a master file under origin, is exactly the data's wire bytes. Any
// other data is written in RFC 3597 form, TYPE<n> and \# <length> <hex>
// over the wire bytes with each name in full: nothing a leaf holds reaches
// the file as text unless a parser gives the same bytes back.
//
// It is false when a name would pass 255 bytes under origin, and when the
// data is not data of its type, for a type this package knows the layout
// of (WellFormed): a server that knows the type refuses such a record in
// any form, and with it the whole file.
func Master(typ uint16, d zonerec.Data, origin []string) (typeText, text string, ok bool) {
	wire := d.Wire(origin)
	if wire == nil {
		return "", "", false
	}
	if s, ok := layout(typ, d); ok && readsBack(typ, s, origin, wire) {
		return TypeName(typ), s, true
	}
	if !wellFormed(typ, wire) {
		return "", "", false
	}
	return "TYPE" + strconv.Itoa(int(typ)), fmt.Sprintf(`\# %d %s`, len(wire), hex.EncodeToString(wire)), true
}

// WellFormed reports whether the data, on the wire under origin, is data
// of its type: for a type with a layout in the DNS library, the bytes read
// as that layout and write back the same. Data of a type the library does
// not know is always well formed. False too when a name would pass 255
// bytes under origin.
func WellFormed(typ uint16, d zonerec.Data, origin []string) bool {
	wire := d.Wire(origin)
	return wire != nil && wellFormed(typ, wire)
}

func wellFormed(typ uint16, wire []byte) bool {
	if _, known := dns.TypeToRR[typ]; !known {
		return true
	}
	msg := make([]byte, 0, 11+len(wire))
	msg = append(msg, 0)
	msg = binary.BigEndian.AppendUint16(msg, typ)
	msg = binary.BigEndian.AppendUint16(msg, dns.ClassINET)
	msg = binary.BigEndian.AppendUint32(msg, 0)
	msg = binary.BigEndian.AppendUint16(msg, uint16(len(wire))) //nolint:gosec // at most 4,096 bytes a part, 16 parts
	msg = append(msg, wire...)
	rr, off, err := dns.UnpackRR(msg, 0)
	if err != nil || off != len(msg) || rr == nil {
		return false
	}
	back, err := rdata(rr)
	return err == nil && bytes.Equal(back, wire)
}

// readsBack reports whether text, as the data of one record line of type
// typ in a master file under origin, parses to exactly wire, and leaves
// the line after it as it is: the text is read with a known record on the
// next line, which must come back whole.
func readsBack(typ uint16, text string, origin []string, wire []byte) bool {
	if strings.ContainsAny(text, "\r\n\x00") {
		return false
	}
	name := dns.Fqdn(strings.Join(origin, "."))
	zp := dns.NewZoneParser(strings.NewReader("@ 0 IN "+TypeName(typ)+" "+text+"\nnext 7 IN A 192.0.2.1\n"), name, "")
	rr, ok := zp.Next()
	if !ok || zp.Err() != nil || rr == nil {
		return false
	}
	next, ok := zp.Next()
	if !ok || zp.Err() != nil {
		return false
	}
	if a, isA := next.(*dns.A); !isA || a.Hdr.Name != "next."+name || a.Hdr.Ttl != 7 || a.A.String() != "192.0.2.1" {
		return false
	}
	if _, more := zp.Next(); more || zp.Err() != nil {
		return false
	}
	h := rr.Header()
	if h.Rrtype != typ || h.Class != dns.ClassINET || h.Name != name || h.Ttl != 0 {
		return false
	}
	got, err := rdata(rr)
	return err == nil && bytes.Equal(got, wire)
}

// layout is the data in the presentation form of its type, when its parts
// are the type's.
func layout(typ uint16, d zonerec.Data) (string, bool) {
	switch typ {
	case dns.TypeNS, dns.TypeCNAME, dns.TypePTR, dns.TypeDNAME:
		if shape(d, true) {
			return nameText(d[0]), true
		}
	case dns.TypeMX:
		if shape(d, false, true) && len(d[0].Bytes) == 2 {
			return fmt.Sprintf("%d %s", binary.BigEndian.Uint16(d[0].Bytes), nameText(d[1])), true
		}
	case dns.TypeSRV:
		if shape(d, false, true) && len(d[0].Bytes) == 6 {
			b := d[0].Bytes
			return fmt.Sprintf("%d %d %d %s", binary.BigEndian.Uint16(b), binary.BigEndian.Uint16(b[2:]), binary.BigEndian.Uint16(b[4:]), nameText(d[1])), true
		}
	case dns.TypeSVCB, dns.TypeHTTPS:
		if (shape(d, false, true) || shape(d, false, true, false)) && len(d[0].Bytes) == 2 {
			// The parameters are read with the root as the target.
			raw := append(append([]byte{}, d[0].Bytes...), 0)
			if len(d) == 3 {
				raw = append(raw, d[2].Bytes...)
			}
			if s, ok := unpack(typ, raw); ok {
				f := strings.SplitN(s, " ", 3)
				if len(f) >= 2 {
					f[1] = nameText(d[1])
					return strings.Join(f, " "), true
				}
			}
		}
	default:
		if shape(d, false) {
			return unpack(typ, d[0].Bytes)
		}
	}
	return "", false
}

// Records are a leaf's records in presentation form, in the leaf's order.
func Records(l *zonerec.Leaf) []string {
	out := make([]string, 0, len(l.Data))
	for _, d := range l.Data {
		out = append(out, Record(l.Type, d))
	}
	return out
}

// RRs are a leaf's records under domain (lower case, no trailing dot) as
// the DNS library holds them, read from each record's wire bytes and not
// from text, so what a signer signs is exactly what the leaf holds. A type
// the library does not know is an RFC 3597 record. It fails for data that
// does not fit under domain or is not data of its type (render.Fit leaves
// such a leaf out).
func RRs(l *zonerec.Leaf, domain string) ([]dns.RR, error) {
	origin := labels(domain)
	owner := dns.Fqdn(strings.Join(append(append([]string{}, l.Name...), origin...), "."))
	out := make([]dns.RR, 0, len(l.Data))
	for i, d := range l.Data {
		wire := d.Wire(origin)
		if wire == nil || len(wire) > 0xffff {
			return nil, fmt.Errorf("%s %s record %d: a name would pass 255 bytes under %s", l.Name, TypeName(l.Type), i+1, domain)
		}
		h := dns.RR_Header{Name: owner, Rrtype: l.Type, Class: dns.ClassINET, Ttl: l.TTL, Rdlength: uint16(len(wire))}
		rr, off, err := dns.UnpackRRWithHeader(h, wire, 0)
		if err != nil || off != len(wire) {
			return nil, fmt.Errorf("%s %s record %d: not data of its type", l.Name, TypeName(l.Type), i+1)
		}
		if back, err := rdata(rr); err != nil || !bytes.Equal(back, wire) {
			return nil, fmt.Errorf("%s %s record %d: not data of its type", l.Name, TypeName(l.Type), i+1)
		}
		out = append(out, rr)
	}
	return out, nil
}

// RecordSet is one record set at name built from records as the DNS library
// holds them, not from text: each record's data is packed to the wire and
// read into parts, so nothing a value holds can become another field or
// record. The records' own owner names and TTLs are not read; duplicates
// are dropped.
func RecordSet(name zonerec.Name, ttl uint32, rrs []dns.RR) (*zonerec.Leaf, error) {
	if len(rrs) == 0 {
		return nil, errors.New("a record set needs at least one record")
	}
	leaf := &zonerec.Leaf{Name: append(zonerec.Name(nil), name...), Type: rrs[0].Header().Rrtype, TTL: ttl}
	seen := map[string]bool{}
	for i, rr := range rrs {
		h := rr.Header()
		if h.Rrtype != leaf.Type {
			return nil, fmt.Errorf("record %d is a %s in a %s record set", i+1, TypeName(h.Rrtype), TypeName(leaf.Type))
		}
		h.Name, h.Class, h.Ttl = relative, dns.ClassINET, ttl
		d, err := data(rr, relative)
		if err != nil {
			return nil, fmt.Errorf("record %d: %w", i+1, err)
		}
		b, err := d.Encode()
		if err != nil {
			return nil, fmt.Errorf("record %d: %w", i+1, err)
		}
		if !seen[string(b)] {
			seen[string(b)] = true
			leaf.Data = append(leaf.Data, d)
		}
	}
	if err := leaf.SortData(); err != nil {
		return nil, err
	}
	if _, err := leaf.Encode(); err != nil {
		return nil, err
	}
	return leaf, nil
}
