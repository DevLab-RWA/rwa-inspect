package detect

import (
	"slices"
	"sort"

	"github.com/devlab-rwa/rwa-inspect/pkg/collect"
	"github.com/devlab-rwa/rwa-inspect/pkg/report"
	"github.com/ethereum/go-ethereum/common"
)

// Contract is an address together with the code it runs
type Contract struct {
	Address common.Address
	Proxy   Proxy
	funcs   map[collect.Selector]bool
	behind  map[collect.Selector]bool // functions of the implementation alone
	// Listed is false when the functions cannot be read from the code
	Listed bool
	// Partial is true when the contract also runs code the tool could not read
	Partial bool
	// Evidence is the code read
	Evidence report.Evidence
}

// Load reads the code and follows a proxy to its implementation. witness is a function the
// contract is known to have; without it in the list, the list is not trusted.
func Load(r *collect.Reader, address common.Address, witness string) *Contract {
	c := &Contract{Address: address, Proxy: FindProxy(r, address, witness)}
	code, evidence := r.Code(address)
	c.Evidence = evidence
	c.funcs = Functions(code)
	switch {
	case c.Proxy.facets != nil:
		for s := range c.Proxy.facets {
			c.funcs[s] = true
		}
	case c.Proxy.Implementation != (common.Address{}):
		var implementation []byte
		implementation, c.Evidence = r.Code(c.Proxy.Implementation)
		if target, ok := Delegate(implementation); ok {
			implementation, c.Evidence = r.Code(target)
		}
		own := Functions(implementation)
		c.behind = own
		for s := range own {
			c.funcs[s] = true
		}
		c.Partial = Forwards(implementation) || Delegates(implementation) && !callsLibrary(implementation) &&
			!slices.ContainsFunc(delegating, func(s string) bool { return own[collect.SelectorOf(s)] })
	}
	c.Partial = c.Partial || c.Proxy.Status == report.Undetermined
	c.Listed = c.funcs[collect.SelectorOf(witness)]
	return c
}

// delegating functions are a known reason to run other code
var delegating = []string{"upgradeTo(address)", "upgradeToAndCall(address,bytes)", "multicall(bytes[])"}

// Has tells whether the code has the function; a contract that cannot be listed may have any
func (c *Contract) Has(signature string) bool {
	return !c.Listed || c.funcs[collect.SelectorOf(signature)]
}

// Unrecognized returns the selectors without a known name, in order
func (c *Contract) Unrecognized(platform bool) []string {
	known := map[collect.Selector]bool{}
	if platform {
		for _, s := range setOnce {
			known[collect.SelectorOf(s)] = true
		}
	}
	list := []string{}
	for s := range c.funcs {
		if !benign[s] && !known[s] {
			list = append(list, s.String())
		}
	}
	sort.Strings(list)
	return list
}
