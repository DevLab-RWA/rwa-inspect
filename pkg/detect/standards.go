package detect

import (
	"github.com/devlab-rwa/rwa-inspect/pkg/collect"
	"github.com/devlab-rwa/rwa-inspect/pkg/report"
	"github.com/ethereum/go-ethereum/common"
)

// Standard IDs
const (
	ERC20         = "erc-20"
	ERC7943       = "erc-7943"
	ERC3643       = "erc-3643"
	ERC1400       = "erc-1400"
	Ownable       = "ownable"
	Ownable2Step  = "ownable-2step"
	AccessControl = "access-control"
	Enumerable    = "access-control-enumerable"
	AdminRules    = "access-control-default-admin-rules"
	Pausable      = "pausable"
	FiatToken     = "fiat-token"
	Platform      = "devlab-rwa-platform"
)

// check is a call whose answer must have a given form
type check struct {
	signature string
	args      []any
	valid     func([]byte) bool
}

func isAddress(out []byte) bool { _, ok := collect.AsAddress(out); return ok }
func isUint(out []byte) bool    { _, ok := collect.AsUint(out); return ok }
func isBool(out []byte) bool    { _, ok := collect.AsBool(out); return ok }
func isList(out []byte) bool    { _, ok := collect.AsAddresses(out, 0); return ok }

var patterns = []struct {
	id           string
	interface165 string
	checks       []check
}{
	{ERC20, "", []check{{"totalSupply()", nil, isUint}, {"balanceOf(address)", []any{account}, isUint}, {"allowance(address,address)", []any{account, other}, isUint}}},
	{ERC7943, "3edbb4c4", []check{{"canTransfer(address,address,uint256)", []any{account, other, zero}, isBool}, {"getFrozenTokens(address)", []any{account}, isUint}}},
	{ERC3643, "", []check{{"identityRegistry()", nil, isAddress}, {"compliance()", nil, isAddress}, {"onchainID()", nil, isAddress}}},
	{ERC1400, "", []check{{"isControllable()", nil, isBool}, {"controllers()", nil, isList}}},
	{Ownable, "", []check{{"owner()", nil, isAddress}}},
	{Ownable2Step, "", []check{{"owner()", nil, isAddress}, {"pendingOwner()", nil, isAddress}}},
	{AccessControl, "", []check{{"hasRole(bytes32,address)", []any{anyRole, Stranger}, isBool}, {"getRoleAdmin(bytes32)", []any{anyRole}, isUint}}},
	{Enumerable, "", []check{{"hasRole(bytes32,address)", []any{anyRole, Stranger}, isBool}, {"getRoleMemberCount(bytes32)", []any{anyRole}, isUint}}},
	{AdminRules, "", []check{{"defaultAdmin()", nil, isAddress}, {"defaultAdminDelay()", nil, isUint}}},
	{Pausable, "", []check{{"paused()", nil, isBool}}},
	{FiatToken, "", []check{{"masterMinter()", nil, isAddress}, {"pauser()", nil, isAddress}, {"blacklister()", nil, isAddress}}},
}

// Standards checks the token against every known pattern
func Standards(r *collect.Reader, token *Contract) []report.Standard {
	var list []report.Standard
	for _, p := range patterns {
		s := report.Standard{ID: p.id, Status: report.Confirmed, Evidence: []report.Evidence{}}
		declared := false
		if p.interface165 != "" {
			reply := r.Call(token.Address, "supportsInterface(bytes4)", common.BytesToHash(common.RightPadBytes(common.FromHex(p.interface165), 32)))
			declared, _ = collect.AsBool(reply.Output)
			if reply.OK() {
				s.Evidence = append(s.Evidence, reply.Evidence)
			}
			// ERC-165 requires false for this ID; contracts that accept everything fail here
			invalid := r.Call(token.Address, "supportsInterface(bytes4)", common.HexToHash("0xffffffff"+zeros56))
			if yes, ok := collect.AsBool(invalid.Output); yes || !ok {
				declared = false
			}
			if !declared {
				s.Status = report.NotFound
			}
		}
		passed := 0
		for _, c := range p.checks {
			reply := r.Call(token.Address, c.signature, c.args...)
			if reply.OK() && c.valid(reply.Output) {
				passed++
				s.Evidence = append(s.Evidence, reply.Evidence)
			}
		}
		if passed < len(p.checks) {
			s.Status = report.NotFound
			if declared {
				s.Status, s.Reason = report.Undetermined, "the contract declares the interface, but its functions do not answer as expected"
			}
		} else if p.interface165 != "" && !declared {
			s.Status, s.Reason = report.Undetermined, "the functions answer, but the contract does not declare the interface"
		}
		if s.Status == report.NotFound {
			s.Evidence = []report.Evidence{}
		}
		list = append(list, s)
	}
	return list
}

const zeros56 = "00000000000000000000000000000000000000000000000000000000"

// Has tells whether a standard is confirmed
func Has(list []report.Standard, id string) bool {
	for _, s := range list {
		if s.ID == id {
			return s.Status == report.Confirmed
		}
	}
	return false
}

// PlatformParts are the contracts around a DevLab platform token
type PlatformParts struct {
	Controller common.Address
	Compliance common.Address
	Vault      common.Address
	Auditor    common.Address
	// Delay is nil for the version that changes the auditor at once
	Delay    *uint64
	Pending  *report.Pending
	Evidence []report.Evidence
}

// FindPlatform recognizes a DevLab platform token by links that point both ways
func FindPlatform(r *collect.Reader, token *Contract) (PlatformParts, bool) {
	var p PlatformParts
	read := func(to common.Address, signature string) (common.Address, bool) {
		a, evidence, ok := r.Address(to, signature)
		if ok {
			p.Evidence = append(p.Evidence, evidence)
		}
		return a, ok && a != (common.Address{})
	}
	if !token.Has("controllerMint(address,uint256)") || !token.Has("controllerBurn(address,uint256)") {
		return p, false
	}
	var ok bool
	if p.Controller, ok = read(token.Address, "supplyController()"); !ok {
		return p, false
	}
	if p.Compliance, ok = read(token.Address, "compliance()"); !ok {
		return p, false
	}
	if back, ok := read(p.Controller, "token()"); !ok || back != token.Address {
		return p, false
	}
	if p.Auditor, ok = read(p.Controller, "auditor()"); !ok {
		return p, false
	}
	if p.Vault, ok = read(p.Controller, "vault()"); !ok {
		return p, false
	}
	if reply := r.Call(p.Controller, "auditorChangeDelay()"); reply.OK() {
		if delay, ok := collect.AsUint64(reply.Output); ok {
			p.Delay = &delay
			p.Evidence = append(p.Evidence, reply.Evidence)
		}
	}
	if next, ok := read(p.Controller, "pendingAuditor()"); ok {
		reply := r.Call(p.Controller, "pendingAuditorEffectiveAt()")
		at, _ := collect.AsUint64(reply.Output)
		p.Pending = &report.Pending{Address: next.Hex(), EffectiveAt: at}
		p.Evidence = append(p.Evidence, reply.Evidence)
	}
	return p, true
}
