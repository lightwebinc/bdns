package zonerec

import (
	"crypto/sha256"
	"testing"
)

func a(name Name, scope []byte) *Leaf {
	return &Leaf{Name: name, Type: TypeA, TTL: 60, Data: []Data{{Raw([]byte{192, 0, 2, 1})}}, Scope: scope}
}

func typed(name Name, typ uint16, scope []byte, d ...Data) *Leaf {
	if len(d) == 0 {
		d = []Data{{Raw([]byte{1})}}
	}
	return &Leaf{Name: name, Type: typ, TTL: 60, Data: d, Scope: scope}
}

func TestCheckLeaves(t *testing.T) {
	x, y := h32(1), h32(2)
	sub := Name{"sub"}
	ns := func(scope []byte, targets ...Part) *Leaf {
		var d []Data
		for _, p := range targets {
			d = append(d, Data{p})
		}
		return typed(sub, TypeNS, scope, d...)
	}
	for _, tc := range []struct {
		name   string
		leaves []*Leaf
		reason string
	}{
		{"the fixtures", setLeaves(), ""},
		{"the origin's own fixtures", ownLeaves(), ""},
		{"no leaves", nil, ""},

		{"C3 SOA", []*Leaf{typed(nil, TypeSOA, nil)}, "renderer-type"},
		{"C3 RRSIG", []*Leaf{typed(Name{"a"}, TypeRRSIG, nil)}, "renderer-type"},
		{"C3 NSEC", []*Leaf{typed(Name{"a"}, TypeNSEC, nil)}, "renderer-type"},
		{"C3 DNSKEY", []*Leaf{typed(nil, TypeDNSKEY, nil)}, "renderer-type"},
		{"C3 NSEC3", []*Leaf{typed(Name{"a"}, TypeNSEC3, nil)}, "renderer-type"},
		{"C3 NSEC3PARAM", []*Leaf{typed(nil, TypeNSEC3PARAM, nil)}, "renderer-type"},
		{"C3 OPT", []*Leaf{typed(nil, TypeOPT, nil)}, "renderer-type"},
		{"C3 CDS", []*Leaf{typed(nil, TypeCDS, nil)}, "renderer-type"},
		{"C3 CDNSKEY", []*Leaf{typed(nil, TypeCDNSKEY, nil)}, "renderer-type"},
		{"C3 TKEY", []*Leaf{typed(Name{"a"}, TypeTKEY, nil)}, "renderer-type"},
		{"C3 TSIG", []*Leaf{typed(Name{"a"}, TypeTSIG, nil)}, "renderer-type"},
		{"C3 IXFR", []*Leaf{typed(Name{"a"}, 251, nil)}, "renderer-type"},
		{"C3 AXFR", []*Leaf{typed(Name{"a"}, 252, nil)}, "renderer-type"},
		{"C3 MAILB", []*Leaf{typed(Name{"a"}, 253, nil)}, "renderer-type"},
		{"C3 MAILA", []*Leaf{typed(Name{"a"}, 254, nil)}, "renderer-type"},
		{"C3 ANY", []*Leaf{typed(Name{"a"}, 255, nil)}, "renderer-type"},
		{"C3 lets DS, 248 and 256 through", []*Leaf{typed(Name{"a"}, TypeDS, nil), typed(Name{"a"}, 248, nil), typed(Name{"a"}, 256, nil)}, ""},

		{"C4 CNAME beside A", []*Leaf{a(Name{"w"}, nil), typed(Name{"w"}, TypeCNAME, nil, Data{Abs("t")})}, "cname"},
		{"C4 CNAME beside A, both scoped", []*Leaf{a(Name{"w"}, x[:]), typed(Name{"w"}, TypeCNAME, x[:], Data{Abs("t")})}, "cname"},
		{"C4 CNAME alone", []*Leaf{typed(Name{"w"}, TypeCNAME, nil, Data{Abs("t")})}, ""},
		{"C4 CNAME beside A under another scope", []*Leaf{a(Name{"w"}, nil), typed(Name{"w"}, TypeCNAME, x[:], Data{Abs("t")})}, ""},
		{"C4 CNAME beside A at another name", []*Leaf{a(Name{"v"}, nil), typed(Name{"w"}, TypeCNAME, nil, Data{Abs("t")})}, ""},
		{"C4 CNAME at the apex", []*Leaf{typed(nil, TypeCNAME, nil, Data{Abs("t")})}, "cname"},
		{"C4 CNAME at the apex, scoped", []*Leaf{typed(nil, TypeCNAME, x[:], Data{Abs("t")})}, "cname"},
		{"C4 CNAME of two records", []*Leaf{typed(Name{"w"}, TypeCNAME, nil, Data{Abs("t")}, Data{Abs("u")})}, "cname"},

		{"C5 NS at the apex cuts nothing", []*Leaf{typed(nil, TypeNS, nil, Data{Abs("ns")}), a(Name{"w"}, nil), a(nil, nil)}, ""},
		{"C5 a cut alone", []*Leaf{ns(nil, Abs("ns", "example", "net"))}, ""},
		{"C5 TXT at the cut", []*Leaf{ns(nil, Abs("ns")), typed(sub, 16, nil)}, "cut"},
		{"C5 MX below the cut", []*Leaf{ns(nil, Abs("ns")), typed(Name{"m", "sub"}, TypeMX, nil, Data{Raw([]byte{0, 1}), Abs("mx")})}, "cut"},
		{"C5 a leaf far below the cut", []*Leaf{ns(nil, Abs("ns")), typed(Name{"a", "b", "c", "sub"}, 16, nil)}, "cut"},
		{"C5 DS at the cut", []*Leaf{ns(nil, Abs("ns")), typed(sub, TypeDS, nil)}, ""},
		{"C5 DS below the cut", []*Leaf{ns(nil, Abs("ns")), typed(Name{"a", "sub"}, TypeDS, nil)}, "cut"},
		{"C5 glue the cut names", []*Leaf{ns(nil, Rel("ns1", "sub")), a(Name{"ns1", "sub"}, nil), typed(Name{"ns1", "sub"}, TypeAAAA, nil)}, ""},
		{"C5 glue at the cut itself", []*Leaf{ns(nil, Rel("sub")), a(sub, nil)}, ""},
		{"C5 an address the cut does not name", []*Leaf{ns(nil, Rel("ns1", "sub")), a(Name{"ns2", "sub"}, nil)}, "cut"},
		{"C5 an address the cut names as absolute", []*Leaf{ns(nil, Abs("ns1", "sub")), a(Name{"ns1", "sub"}, nil)}, "cut"},
		{"C5 a nameserver's other type", []*Leaf{ns(nil, Rel("ns1", "sub")), typed(Name{"ns1", "sub"}, 16, nil)}, "cut"},
		{"C5 a cut below a cut", []*Leaf{ns(nil, Abs("ns")), typed(Name{"deep", "sub"}, TypeNS, nil, Data{Abs("ns")})}, "cut"},
		{"C5 a sibling of the cut", []*Leaf{ns(nil, Abs("ns")), a(Name{"subx"}, nil), a(Name{"su"}, nil)}, ""},
		{"C5 a scoped cut and a leaf for every origin", []*Leaf{ns(x[:], Abs("ns")), typed(Name{"a", "sub"}, 16, nil)}, "cut"},
		{"C5 a cut for every origin and a scoped leaf", []*Leaf{ns(nil, Abs("ns")), typed(Name{"a", "sub"}, 16, x[:])}, "cut"},
		{"C5 a cut and a leaf under two scopes", []*Leaf{ns(x[:], Abs("ns")), typed(Name{"a", "sub"}, 16, y[:])}, ""},
		{"C5 the cut under two scopes", []*Leaf{ns(nil, Abs("ns")), ns(x[:], Abs("ns"))}, ""},

		{"C6 NS as bytes", []*Leaf{typed(nil, TypeNS, nil, Data{Raw([]byte("\x02ns\x00"))})}, "no-name"},
		{"C6 CNAME as bytes", []*Leaf{typed(Name{"w"}, TypeCNAME, nil)}, "no-name"},
		{"C6 MX as bytes", []*Leaf{typed(nil, TypeMX, nil)}, "no-name"},
		{"C6 PTR as bytes", []*Leaf{typed(Name{"1"}, TypePTR, nil)}, "no-name"},
		{"C6 SRV as bytes", []*Leaf{typed(Name{"_s", "_tcp"}, TypeSRV, nil)}, "no-name"},
		{"C6 DNAME as bytes", []*Leaf{typed(Name{"d"}, TypeDNAME, nil)}, "no-name"},
		{"C6 SVCB as bytes", []*Leaf{typed(Name{"s"}, TypeSVCB, nil)}, "no-name"},
		{"C6 HTTPS as bytes", []*Leaf{typed(nil, TypeHTTPS, nil)}, "no-name"},
		{"C6 one record of two with no name", []*Leaf{typed(nil, TypeMX, nil, Data{Raw([]byte{0, 1}), Abs("mx")}, Data{Raw([]byte{0, 2, 0})})}, "no-name"},
		{"C6 HTTPS to the root", []*Leaf{typed(nil, TypeHTTPS, nil, Data{Raw([]byte{0, 1}), Abs()})}, ""},
		{"C6 TXT as bytes", []*Leaf{typed(nil, 16, nil)}, ""},

		{"C3 before C4", []*Leaf{a(Name{"w"}, nil), typed(Name{"w"}, TypeCNAME, nil, Data{Abs("t")}), typed(Name{"z"}, TypeSOA, nil)}, "renderer-type"},
		{"C4 before C5", []*Leaf{ns(nil, Abs("ns")), typed(sub, 16, nil), a(Name{"w"}, nil), typed(Name{"w"}, TypeCNAME, nil, Data{Abs("t")})}, "cname"},
		{"C4 before C6", []*Leaf{typed(nil, TypeMX, nil), a(Name{"w"}, nil), typed(Name{"w"}, TypeCNAME, nil, Data{Abs("t")})}, "cname"},
		{"C5 before C6", []*Leaf{typed(nil, TypeMX, nil), ns(nil, Abs("ns")), typed(sub, 16, nil)}, "cut"},
	} {
		err := CheckLeaves(tc.leaves)
		if got := Reason(err); got != tc.reason && !(tc.reason == "" && err == nil) {
			t.Errorf("%s: %v (%s), want %q", tc.name, err, got, tc.reason)
		}
		number := map[string]string{"renderer-type": "C3", "cname": "C4", "cut": "C5", "no-name": "C6"}[tc.reason]
		if err != nil && checkNumber(err) != number {
			t.Errorf("%s: check %s, want %s", tc.name, checkNumber(err), number)
		}
	}
}

func TestCheckState(t *testing.T) {
	s, object := recordSet(t)
	leaves, err := s.Check(object)
	if err != nil || len(leaves) != len(setLeaves()) {
		t.Fatalf("the fixture: %v", err)
	}
	o, own := origin(t)
	if _, err := o.Check(own); err != nil {
		t.Fatalf("the origin fixture: %v", err)
	}
	other, err := EncodeLeaves(setLeaves()[1:], MaxSetCount, MaxSetSize)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		edit   func(*RecordSet)
		object []byte
		reason string
	}{
		{"C1 size", func(s *RecordSet) { s.Size++ }, object, "mismatch"},
		{"C1 data", func(s *RecordSet) { s.Data[0] ^= 1 }, object, "mismatch"},
		{"C1 count", func(s *RecordSet) { s.Count++ }, object, "mismatch"},
		{"C1 root", func(s *RecordSet) { s.Root[31] ^= 1 }, object, "mismatch"},
		{"C1 another object", func(*RecordSet) {}, other, "mismatch"},
		{"C1 no object", func(*RecordSet) {}, nil, "mismatch"},
	} {
		s, _ := recordSet(t)
		tc.edit(s)
		if _, err := s.Check(tc.object); Reason(err) != tc.reason {
			t.Errorf("%s: %v (%s), want %s", tc.name, err, Reason(err), tc.reason)
		}
	}
	// C1: an object the state commits to and the decoder refuses keeps the
	// decoder's label.
	s, _ = recordSet(t)
	junk := append([]byte{0x98, 0x0a}, object[1:]...) // a head that is not canonical
	s.Data, s.Size = sha256.Sum256(junk), uint64(len(junk))
	if _, err := s.Check(junk); Reason(err) != "cbor" {
		t.Errorf("C1 an object that does not decode: %v", err)
	} else if _, ok := Failed(err); ok {
		t.Error("C1 is a CheckFailure")
	}
	// C1 comes first: a state that does not match refused leaves is a
	// mismatch, and one that matches them is refused for the leaves.
	bad := append(setLeaves(), typed(Name{"zzz"}, TypeSOA, nil))
	SortLeaves(bad)
	if object, err = s.Commit(bad); err != nil {
		t.Fatal(err)
	}
	// C2 to C6 are a CheckFailure, returned with the leaves: a host admits
	// the state and does not render it.
	if l, err := s.Check(object); Reason(err) != "renderer-type" || len(l) != len(bad) {
		t.Errorf("C3 on a committed object: %v", err)
	} else if f, ok := Failed(err); !ok || f.Number != "C3" || f.Label() != "renderer-type" {
		t.Errorf("C3 is not a CheckFailure: %v", err)
	}
	s.Count++
	if _, err := s.Check(object); Reason(err) != "mismatch" {
		t.Errorf("C1 before C3: %v", err)
	} else if _, ok := Failed(err); ok {
		t.Error("C1 is a CheckFailure")
	}

	// C2: an origin's own leaves carry no scope; it comes after C1 and
	// before C3. A record set's leaves may carry one.
	scoped := append(ownLeaves(), typed(Name{"zzz"}, TypeSOA, originID[:]))
	SortLeaves(scoped)
	if own, err = EncodeLeaves(scoped, MaxOriginCount, MaxOriginSize); err != nil {
		t.Fatal(err)
	}
	if o.Root, err = Root(scoped); err != nil {
		t.Fatal(err)
	}
	o.Count, o.Data, o.Size = uint64(len(scoped)), sha256.Sum256(own), uint64(len(own))
	if _, err := o.Check(own); Reason(err) != "scope" {
		t.Errorf("C2 an own leaf with a scope: %v", err)
	} else if f, ok := Failed(err); !ok || f.Number != "C2" {
		t.Errorf("C2 is not a CheckFailure: %v", err)
	}
	o.Count++
	if _, err := o.Check(own); Reason(err) != "mismatch" {
		t.Errorf("C1 before C2: %v", err)
	}
	if _, err := o.Commit(scoped); Reason(err) != "scope" {
		t.Errorf("committing an own leaf with a scope: %v", err)
	}
	var many []*Leaf
	for i := 0; i <= MaxOriginCount; i++ {
		many = append(many, typed(Name{"n" + string(rune('a'+i%26)) + string(rune('a'+i/26%26)) + string(rune('a'+i/676))}, 16, nil))
	}
	SortLeaves(many)
	if _, err := o.Commit(many); Reason(err) != "too-large" {
		t.Errorf("an origin of 4,097 leaves: %v", err)
	}
	if object, err = s.Commit(many); err != nil {
		t.Fatalf("a record set of 4,097 leaves: %v", err)
	}
	o.Data, o.Size, o.Count, o.Root = s.Data, s.Size, MaxOriginCount, s.Root
	if _, err := o.Check(object); Reason(err) != "too-large" {
		t.Errorf("an origin checked against 4,097 leaves: %v", err)
	}
	// A state of no leaves.
	if object, err = s.Commit(nil); err != nil || s.Root != EmptyRoot || s.Count != 0 || s.Size != 1 {
		t.Fatalf("no leaves: %v", err)
	}
	if _, err := s.Check(object); err != nil {
		t.Errorf("no leaves: %v", err)
	}
	if _, err := s.Encode(); err != nil {
		t.Errorf("a state of no leaves: %v", err)
	}
}
