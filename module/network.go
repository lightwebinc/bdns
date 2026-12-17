package module

import (
	"fmt"
	"sort"
	"strings"

	"github.com/bsv-blockchain/go-sdk/script/interpreter/scriptflag"
)

// DefaultNetwork is BDNS_NETWORK's default.
const DefaultNetwork = "main"

// networks are the activation heights of the networks BDNS_NETWORK names.
// An unmined token's scripts are run with them: each output it spends
// takes its era (before Genesis, before Chronicle, after) from the height
// of the block that mined it on that network. Mainnet's heights put any
// output of a low-height chain before Genesis, where a script element is
// at most 520 bytes, and a signed origin state's record is longer.
//
// main and test are go-sdk's presets. regtest and teratestnet are
// go-chaincfg's RegressionNetParams and TeraTestNetParams, which Teranode
// takes for its network setting of those names: BIP0066Height,
// BIP0065Height, CSVHeight, UahfForkHeight, DaaForkHeight,
// GenesisActivationHeight and ChronicleActivationHeight. go-chaincfg has no
// P2SH height; 0 is taken. For an unmined spend only Genesis and Chronicle
// matter: the others are compared with the spending block's height, which
// for a block not yet mined is above all of them.
var networks = map[string]scriptflag.ActivationHeights{
	"main": scriptflag.MainNetActivationHeights,
	"test": scriptflag.TestNetActivationHeights,
	"regtest": {
		BIP66:     1251,
		BIP65:     1351,
		CSV:       576,
		Genesis:   100,
		Chronicle: 200,
	},
	"teratestnet": {
		Genesis:   1,
		Chronicle: 2,
	},
}

// Networks are the names BDNS_NETWORK takes, sorted.
func Networks() []string {
	out := make([]string, 0, len(networks))
	for n := range networks {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// Heights are the activation heights of a network BDNS_NETWORK names; ""
// is DefaultNetwork.
func Heights(network string) (*scriptflag.ActivationHeights, error) {
	if network == "" {
		network = DefaultNetwork
	}
	h, ok := networks[network]
	if !ok {
		return nil, fmt.Errorf("BDNS_NETWORK: %q is not one of %s", network, strings.Join(Networks(), ", "))
	}
	return &h, nil
}
