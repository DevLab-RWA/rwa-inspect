package detect

import (
	"bytes"
	"math/big"

	"github.com/devlab-rwa/rwa-inspect/pkg/collect"
	"github.com/devlab-rwa/rwa-inspect/pkg/report"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
)

// eip1967 slots are keccak256(label) - 1
func eip1967(label string) common.Hash {
	n := new(big.Int).SetBytes(crypto.Keccak256([]byte(label)))
	return common.BigToHash(n.Sub(n, big.NewInt(1)))
}

var (
	implementationSlot = eip1967("eip1967.proxy.implementation")
	adminSlot          = eip1967("eip1967.proxy.admin")
	beaconSlot         = eip1967("eip1967.proxy.beacon")
	// Slots of proxies older than ERC-1967
	zosImplementationSlot = crypto.Keccak256Hash([]byte("org.zeppelinos.proxy.implementation"))
	zosAdminSlot          = crypto.Keccak256Hash([]byte("org.zeppelinos.proxy.admin"))
	eip1822Slot           = crypto.Keccak256Hash([]byte("PROXIABLE"))
	// The slot in AbstractProxy.sol of T-REX, the ERC-3643 implementation
	trexSlot = common.HexToHash("0x821f3e4d3d679f19eacc940c87acf846ea6eae24a63058ea750304437a62aafc")
)

// Proxy patterns
const (
	Transparent  = "eip1967-transparent"
	UUPS         = "eip1967-uups"
	Plain1967    = "eip1967"
	Beacon       = "eip1967-beacon"
	ZeppelinOS   = "zeppelinos"
	EIP1822      = "eip1822"
	ERC3643Proxy = "erc3643-authority" // a separate contract names the implementation
	Diamond      = "eip2535-diamond"
	Clone        = "eip1167-clone"
	Named        = "named-target"       // the contract names its implementation in target() or implementation()
	Delegated    = "eip7702-delegation" // an account with a key that runs the code of a contract
)

// ByKey says how the key of an account in Proxy.Keys replaces the code
const ByKey = "key of an account with EIP-7702 code"

// Proxy says how the code of a contract can change
type Proxy struct {
	Status         report.Status
	Pattern        string
	Implementation common.Address
	Admin          common.Address
	Beacon         common.Address
	// Keys are accounts whose code the token runs; their keys can replace it (EIP-7702)
	Keys     []common.Address
	Reason   string
	Evidence []report.Evidence
	facets   map[collect.Selector]bool
}

var (
	clonePrefix = common.FromHex("363d3d373d3d3d363d73")
	cloneSuffix = common.FromHex("5af43d82803e903d91602b57fd5bf3")

	delegatedPrefix = []byte{0xef, 0x01, 0x00}
)

// Delegate returns the contract whose code an account runs under EIP-7702
func Delegate(code []byte) (common.Address, bool) {
	if len(code) != 23 || !bytes.HasPrefix(code, delegatedPrefix) {
		return common.Address{}, false
	}
	return common.BytesToAddress(code[3:]), true
}

// FindProxy recognizes proxies by code and storage slots. witness is a function the contract is
// known to have.
func FindProxy(r *collect.Reader, address common.Address, witness string) Proxy {
	p := findProxy(r, address, witness)
	if p.Pattern == Delegated {
		return p
	}
	for _, a := range []common.Address{p.Implementation, p.Beacon} {
		if a == (common.Address{}) {
			continue
		}
		code, evidence := r.Code(a)
		if _, ok := Delegate(code); ok {
			p.Status, p.Reason = report.Confirmed, ""
			p.Keys, p.Evidence = append(p.Keys, a), append(p.Evidence, evidence)
		}
	}
	return p
}

func findProxy(r *collect.Reader, address common.Address, witness string) Proxy {
	code, codeEvidence := r.Code(address)
	p := Proxy{Status: report.Confirmed, Evidence: []report.Evidence{codeEvidence}}
	if target, ok := Delegate(code); ok {
		p.Pattern, p.Implementation, p.Keys = Delegated, target, []common.Address{address}
		return p
	}
	if len(code) == 45 && bytes.HasPrefix(code, clonePrefix) && bytes.HasSuffix(code, cloneSuffix) {
		p.Pattern, p.Implementation = Clone, common.BytesToAddress(code[10:30])
		p.Status, p.Reason = report.NotFound, "the clone always runs the code of one contract"
		target, evidence := r.Code(p.Implementation)
		p.Evidence = append(p.Evidence, evidence)
		if Delegates(target) {
			p.Status, p.Reason = report.Undetermined, "the clone runs a contract that itself runs other code"
		}
		return p
	}
	if !Delegates(code) {
		p.Status = report.NotFound
		return p
	}
	slot := func(s common.Hash) common.Address {
		value, evidence := r.Storage(address, s)
		a, ok := collect.AsAddress(value[:])
		if !ok || a == (common.Address{}) {
			return common.Address{}
		}
		p.Evidence = append(p.Evidence, evidence)
		return a
	}

	if p.Implementation = slot(implementationSlot); p.Implementation != (common.Address{}) {
		p.Admin = slot(adminSlot)
		p.Pattern = Plain1967
		if p.Admin != (common.Address{}) {
			p.Pattern = Transparent
		} else if reply := r.Call(p.Implementation, "proxiableUUID()"); reply.OK() && bytes.Equal(reply.Output, implementationSlot[:]) {
			p.Pattern = UUPS
			p.Evidence = append(p.Evidence, reply.Evidence)
		}
		return p
	}
	if p.Beacon = slot(beaconSlot); p.Beacon != (common.Address{}) {
		p.Pattern = Beacon
		implementation, evidence, ok := r.Address(p.Beacon, "implementation()")
		p.Evidence = append(p.Evidence, evidence)
		if ok {
			p.Implementation = implementation
		}
		return p
	}
	if p.Implementation = slot(zosImplementationSlot); p.Implementation != (common.Address{}) {
		p.Pattern, p.Admin = ZeppelinOS, slot(zosAdminSlot)
		return p
	}
	for _, s := range []common.Hash{trexSlot, eip1822Slot} { // T-REX used both slots
		target := slot(s)
		if target == (common.Address{}) {
			continue
		}
		for _, g := range []string{"getTokenImplementation()", "getIRImplementation()"} {
			implementation, evidence, ok := r.Address(target, g)
			if !ok {
				continue
			}
			if code, _ := r.Code(implementation); Functions(code)[collect.SelectorOf(witness)] {
				p.Pattern, p.Implementation, p.Admin = ERC3643Proxy, implementation, target
				p.Evidence = append(p.Evidence, evidence)
				return p
			}
		}
		if code, _ := r.Code(target); s == eip1822Slot && Functions(code)[collect.SelectorOf(witness)] {
			p.Pattern, p.Implementation = EIP1822, target
			return p
		}
	}
	if reply := r.Call(address, "facets()"); reply.OK() {
		if p.facets = facetSelectors(reply.Output); p.facets != nil {
			p.Pattern = Diamond
			p.Evidence = append(p.Evidence, reply.Evidence)
			return p
		}
	}
	for _, g := range []string{"target()", "implementation()"} {
		target, evidence, ok := r.Address(address, g)
		if !ok || !Functions(code)[collect.SelectorOf(g)] {
			continue
		}
		if code, _ := r.Code(target); len(code) > 0 {
			p.Pattern, p.Implementation = Named, target
			p.Evidence = append(p.Evidence, evidence)
			return p
		}
	}
	p.Status, p.Reason = report.Undetermined, "the contract runs code of another contract in a way the tool does not know"
	return p
}

// facetSelectors decodes (address facet, bytes4[] selectors)[]; nil when the data has another shape
func facetSelectors(out []byte) map[collect.Selector]bool {
	number := func(b []byte, at uint64) (uint64, bool) {
		if at > uint64(len(b)) || uint64(len(b))-at < 32 {
			return 0, false
		}
		return collect.AsUint64(b[at : at+32])
	}
	start, ok := number(out, 0)
	if !ok || start != 32 {
		return nil
	}
	out = out[32:]
	count, ok := number(out, 0)
	if !ok || count == 0 || count > 256 {
		return nil
	}
	out = out[32:]
	found := map[collect.Selector]bool{}
	for i := uint64(0); i < count; i++ {
		at, ok := number(out, 32*i)
		if !ok || at > uint64(len(out)) {
			return nil
		}
		facet := out[at:]
		offset, ok := number(facet, 32)
		if !ok || offset > uint64(len(facet)) {
			return nil
		}
		n, ok := number(facet, offset)
		if !ok || n > 4096 || uint64(len(facet))-offset-32 < 32*n {
			return nil
		}
		for j := uint64(0); j < n; j++ {
			found[collect.Selector(facet[offset+32+32*j:][:4])] = true
		}
	}
	return found
}

// UpgradeCalls change nothing: they set the current implementation again
func (p Proxy) UpgradeCalls() []Function {
	if p.Pattern == Clone || p.Pattern == Delegated {
		return nil // no function changes which code runs
	}
	list := []Function{
		fn(report.Upgrade, "upgradeToAndCall(address,bytes)", p.Implementation, empty),
		fn(report.Upgrade, "upgradeTo(address)", p.Implementation),
	}
	if p.Pattern == Named {
		list = append(list, fn(report.Upgrade, "setTarget(address)", p.Implementation))
	}
	if p.Pattern == Diamond {
		list = []Function{fn(report.Upgrade, "diamondCut((address,uint8,bytes4[])[],address,bytes)", []uint64{}, common.Address{}, empty)}
	}
	return list
}

var upgradeCalls = append(Proxy{}.UpgradeCalls(), Proxy{Pattern: Diamond}.UpgradeCalls()...)
