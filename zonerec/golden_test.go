package zonerec

import (
	"encoding/hex"
	"encoding/json"
	"flag"
	"os"
	"sort"
	"testing"
)

var update = flag.Bool("update", false, "rewrite testdata/golden.json from the fixtures")

const goldenFile = "testdata/golden.json"

// golden is every value of the fixtures another implementation must
// reproduce: the encoded records and leaves, and what is derived from them.
func golden(t *testing.T) map[string]string {
	s, setObject := recordSet(t)
	o, ownObject := origin(t)
	out := map[string]string{
		"record_set_leaves":      hex.EncodeToString(setObject),
		"record_set_root":        hex.EncodeToString(s.Root[:]),
		"record_set_id":          hex.EncodeToString(s.ID[:]),
		"record_set_topic":       Topic(s.ID),
		"origin_leaves":          hex.EncodeToString(ownObject),
		"origin_root":            hex.EncodeToString(o.Root[:]),
		"origin_id":              hex.EncodeToString(o.ID[:]),
		"origin_topic_letters":   TopicLetters(o.ID),
		"origin_topic":           Topic(o.ID),
		"origin_commitment":      hex.EncodeToString(b32(o.Commitment())),
		"empty_root":             hex.EncodeToString(EmptyRoot[:]),
		"leaf_first_key":         hex.EncodeToString(setLeaves()[0].Key()),
		"leaf_last_key":          hex.EncodeToString(setLeaves()[len(setLeaves())-1].Key()),
		"wire_mx_at_example_com": hex.EncodeToString(setLeaves()[1].Data[0].Wire([]string{"example", "com"})),
	}
	for name, r := range map[string]interface{ Encode() ([]byte, error) }{
		"record_set": s, "origin": o, "attached": attached(), "member": member(), "host": host(),
		"leaf_first": setLeaves()[0], "leaf_last": setLeaves()[len(setLeaves())-1],
	} {
		raw, err := r.Encode()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		out[name] = hex.EncodeToString(raw)
	}
	answer, err := Answer(setLeaves(), ownLeaves(), o.ID)
	if err != nil {
		t.Fatal(err)
	}
	var keys string
	for _, l := range answer {
		keys += hex.EncodeToString(l.Key()) + "\n"
	}
	out["answer_keys"] = keys
	return out
}

// The encodings are frozen: a change to any byte of a record, a leaf, a
// root, an identifier or a topic fails here. Run with -update only for a
// change the specification makes.
func TestGolden(t *testing.T) {
	got := golden(t)
	if *update {
		raw, err := json.MarshalIndent(got, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(goldenFile, append(raw, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := os.ReadFile(goldenFile)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{}
	if err := json.Unmarshal(raw, &want); err != nil {
		t.Fatal(err)
	}
	var names []string
	for k := range got {
		names = append(names, k)
	}
	for k := range want {
		if _, ok := got[k]; !ok {
			names = append(names, k)
		}
	}
	sort.Strings(names)
	for _, k := range names {
		if got[k] != want[k] {
			t.Errorf("%s changed:\n got %s\nwant %s", k, got[k], want[k])
		}
	}
}

// The vectors decode to the fixtures: the file is read, not only written.
func TestGoldenDecodes(t *testing.T) {
	raw, err := os.ReadFile(goldenFile)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{}
	if err := json.Unmarshal(raw, &want); err != nil {
		t.Fatal(err)
	}
	b := func(k string) []byte {
		x, err := hex.DecodeString(want[k])
		if err != nil || len(x) == 0 {
			t.Fatalf("%s: %v", k, err)
		}
		return x
	}
	s, err := DecodeRecordSet(b("record_set"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Check(b("record_set_leaves")); err != nil {
		t.Fatalf("record set: %v", err)
	}
	o, err := DecodeOrigin(b("origin"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := o.Check(b("origin_leaves")); err != nil {
		t.Fatalf("origin: %v", err)
	}
	if !o.AnswersWith(s) || Topic(o.ID) != want["origin_topic"] || Topic(s.ID) != want["record_set_topic"] {
		t.Fatal("the origin does not answer with the record set, or a topic differs")
	}
	if _, err := DecodeAttached(b("attached")); err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeMember(b("member")); err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeHost(b("host")); err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeLeaf(b("leaf_last")); err != nil {
		t.Fatal(err)
	}
}
