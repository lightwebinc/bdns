package render

import (
	"encoding/hex"
	"errors"

	"github.com/lightwebinc/bcommon/denylist"

	"github.com/lightwebinc/bdns/zonerec"
)

// Refusals is what a renderer refuses to render: a zone by its origin's
// identifier, by its domain, or by an owner key, and a front-door name by
// the site it is bound to or by the name itself. It is the host's deny
// file (bcommon's denylist), so one file serves a web node, a storage
// provider and a renderer on a host that runs them: "origin:<hex>",
// "domain:<name>" and "key:<hex>" are the renderer's own; "owner:<hex>" is
// the same as "key:", "site:<id>" refuses every name bound to that site,
// "host:<name>" refuses that one front-door name, and "h:<hex>" is the
// SHA-256 of any other entry's text. "root:" and "sha256:" name content a
// renderer never serves and are passed over.
//
// A domain entry refuses that domain and every domain under it. A key
// entry refuses a zone whose origin or record set has that genesis key or
// that owner now.
//
// A line that is not an entry is not dropped in silence: it is a problem
// of the list (Problems), and every other line applies.
type Refusals = denylist.List

// refusalKinds are the kinds a renderer acts on.
var refusalKinds = []string{"origin", "domain", "key", "owner", "site", "host", "h"}

// OpenRefusals reads a refusal list; an empty path is a list that refuses
// nothing. A file that cannot be read is an error; a line that is not an
// entry is a problem of the list.
func OpenRefusals(path string) (*Refusals, error) {
	return denylist.Open(path, denylist.Options{Acts: refusalKinds, Check: refusalRule})
}

// refusalRule is what a renderer asks of an entry beyond the file's
// grammar: a key no zone can be refused by, and a domain no zone can have,
// are mistakes worth saying.
func refusalRule(kind, value string) error {
	switch kind {
	case "key", "owner":
		if b, err := hex.DecodeString(value); err != nil || zonerec.CheckKey(b) != nil {
			return errors.New("a key is a compressed public key, 66 hexadecimal digits, and not the anyone key")
		}
	case "domain":
		if !zonerec.ValidDomain(value) {
			return errors.New("not a domain")
		}
	}
	return nil
}

// Hashed is the h: form of an entry: the SHA-256 of "kind:value" in lower
// case, as the web node computes it.
func Hashed(kind, value string) string { return denylist.Hashed(kind, value) }
