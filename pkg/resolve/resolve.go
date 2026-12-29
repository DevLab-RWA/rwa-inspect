// Package resolve finds out what stands behind an address that holds a right
package resolve

import (
	"bytes"

	"github.com/devlab-rwa/rwa-inspect/pkg/collect"
	"github.com/devlab-rwa/rwa-inspect/pkg/detect"
	"github.com/devlab-rwa/rwa-inspect/pkg/report"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
)

// Limits keep contracts that name each other from making the report endless
const (
	maxDepth = 4
	maxTree  = 100  // holders behind one address
	maxTotal = 3000 // holders in the report
)

var (
	dead        = common.HexToAddress("0x000000000000000000000000000000000000dEaD")
	firstModule = common.Address{19: 1}
)

// Resolver resolves each address once
type Resolver struct {
	r     *collect.Reader
	done  map[common.Address]result
	Notes []string
	total int
}

type result struct {
	holder   report.Holder
	evidence []report.Evidence
}

func New(r *collect.Reader) *Resolver {
	return &Resolver{r: r, done: map[common.Address]result{}}
}

// Holder follows an address through Safes, timelocks and owned contracts
func (v *Resolver) Holder(address common.Address) (report.Holder, []report.Evidence) {
	h, evidence := v.holder(address, 0)
	if v.total += size(h); v.total > maxTotal && len(h.Controllers) > 0 {
		v.cut(&h)
		return h, nil
	}
	return h, evidence
}

func size(h report.Holder) int {
	n := 1
	for _, c := range h.Controllers {
		n += size(c)
	}
	return n
}

func (v *Resolver) cut(h *report.Holder) {
	h.Controllers = nil
	v.Notes = append(v.Notes, "some addresses are shown without their controllers because there are too many")
}

func (v *Resolver) holder(address common.Address, depth int) (report.Holder, []report.Evidence) {
	if res, ok := v.done[address]; ok {
		return res.holder, res.evidence
	}
	h := report.Holder{Address: address.Hex(), Kind: report.Contract}
	if address == (common.Address{}) || address == dead {
		h.Kind = report.Renounced
		return h, nil
	}
	code, evidence := v.r.Code(address)
	list := []report.Evidence{evidence}
	target, delegated := detect.Delegate(code)
	switch {
	case len(code) == 0:
		h.Kind = report.EOA
	case delegated:
		h.Kind, h.DelegatedTo = report.EOA, target.Hex()
	case depth == maxDepth:
		v.Notes = append(v.Notes, "the chain of control behind "+address.Hex()+" is longer than the tool follows")
		return h, list
	default:
		// A placeholder stops a loop of contracts that own each other
		v.done[address] = result{h, list}
		if !v.safe(address, &h, &list) && !v.multisig(address, &h, &list) && !v.timelock(address, &h, &list, depth) && !v.compoundTimelock(address, &h, &list, depth) {
			v.owned(address, &h, &list, depth)
		}
	}
	v.done[address] = result{h, list}
	return h, list
}

func (v *Resolver) safe(address common.Address, h *report.Holder, list *[]report.Evidence) bool {
	threshold, owners := v.r.Call(address, "getThreshold()"), v.r.Call(address, "getOwners()")
	n, ok := collect.AsUint64(threshold.Output)
	members, ok2 := collect.AsAddresses(owners.Output, 0)
	count := uint64(len(members))
	if !ok || !ok2 || n == 0 || n > count {
		return false
	}
	h.Kind, h.Threshold, h.Owners = report.Safe, &n, &count
	*list = append(*list, threshold.Evidence, owners.Evidence)
	modules := v.r.Call(address, "getModulesPaginated(address,uint256)", firstModule, uint64(20))
	if found, ok := collect.AsAddresses(modules.Output, 0); ok && len(found) <= 20 && len(modules.Output) >= 64 {
		for _, m := range found {
			h.Modules = append(h.Modules, m.Hex())
		}
		if next, ok := collect.AsAddress(modules.Output[32:64]); !ok || next != (common.Address{}) && next != firstModule {
			v.Notes = append(v.Notes, "the Safe "+address.Hex()+" has more modules than the tool lists")
		}
		*list = append(*list, modules.Evidence)
	} else {
		v.Notes = append(v.Notes, "the modules of the Safe "+address.Hex()+" could not be read")
	}
	return true
}

// multisig reads the wallet design used before Safe
func (v *Resolver) multisig(address common.Address, h *report.Holder, list *[]report.Evidence) bool {
	required, owners := v.r.Call(address, "required()"), v.r.Call(address, "getOwners()")
	n, ok := collect.AsUint64(required.Output)
	members, ok2 := collect.AsAddresses(owners.Output, 0)
	count := uint64(len(members))
	if !ok || !ok2 || n == 0 || n > count {
		return false
	}
	h.Kind, h.Threshold, h.Owners = report.Multisig, &n, &count
	*list = append(*list, required.Evidence, owners.Evidence)
	return true
}

var proposerRole = crypto.Keccak256Hash([]byte("PROPOSER_ROLE"))

func (v *Resolver) timelock(address common.Address, h *report.Holder, list *[]report.Evidence, depth int) bool {
	reply := v.r.Call(address, "getMinDelay()")
	delay, ok := collect.AsUint64(reply.Output)
	if !reply.OK() || !ok {
		return false
	}
	role := v.r.Call(address, "PROPOSER_ROLE()")
	if !role.OK() || !bytes.Equal(role.Output, proposerRole[:]) {
		return false
	}
	h.Kind, h.DelaySeconds = report.Timelock, &delay
	*list = append(*list, reply.Evidence, role.Evidence)
	access := detect.NewAccess(v.r, detect.Load(v.r, address, "getMinDelay()"))
	v.Notes = append(v.Notes, access.Notes...)
	for _, c := range access.Candidates {
		if c.Mechanism == report.ByRole && c.Via == "PROPOSER_ROLE" {
			v.control(c.Address, h, list, depth)
			*list = append(*list, c.Evidence...)
		}
	}
	return true
}

func (v *Resolver) compoundTimelock(address common.Address, h *report.Holder, list *[]report.Evidence, depth int) bool {
	reply, grace := v.r.Call(address, "delay()"), v.r.Call(address, "GRACE_PERIOD()")
	delay, ok := collect.AsUint64(reply.Output)
	_, ok2 := collect.AsUint64(grace.Output)
	admin, evidence, ok3 := v.r.Address(address, "admin()")
	if !ok || !ok2 || !ok3 {
		return false
	}
	h.Kind, h.DelaySeconds = report.Timelock, &delay
	*list = append(*list, reply.Evidence, grace.Evidence, evidence)
	v.control(admin, h, list, depth)
	return true
}

func (v *Resolver) owned(address common.Address, h *report.Holder, list *[]report.Evidence, depth int) {
	if owner, evidence, ok := v.r.Address(address, "owner()"); ok {
		*list = append(*list, evidence)
		v.control(owner, h, list, depth)
	}
}

func (v *Resolver) control(address common.Address, h *report.Holder, list *[]report.Evidence, depth int) {
	c, evidence := v.holder(address, depth+1)
	if len(c.Controllers) > 0 && size(*h)+size(c) > maxTree {
		v.cut(&c)
		evidence = nil
	}
	h.Controllers = append(h.Controllers, c)
	*list = append(*list, evidence...)
}
