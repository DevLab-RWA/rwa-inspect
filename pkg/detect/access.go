package detect

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/devlab-rwa/rwa-inspect/pkg/collect"
	"github.com/devlab-rwa/rwa-inspect/pkg/report"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
)

// Limits keep a hostile contract from making the tool work without end
const (
	maxMembers    = 50
	maxRoles      = 64
	maxCandidates = 200
)

// Candidate is an address that may hold rights over a contract
type Candidate struct {
	Address   common.Address
	Mechanism report.Mechanism
	Via       string
	Evidence  []report.Evidence
	actions   []report.Action
}

func (c Candidate) fits(action report.Action) bool {
	for _, a := range c.actions {
		if a == action {
			return true
		}
	}
	return false
}

// Access is what is known about the rights over one contract
type Access struct {
	r          *collect.Reader
	Contract   *Contract
	Candidates []Candidate
	Roles      []report.Role
	Notes      []string
	members    map[common.Hash][]common.Address
}

// NewAccess finds the addresses with rights over a contract
func NewAccess(r *collect.Reader, c *Contract) *Access {
	a := &Access{r: r, Contract: c, members: map[common.Hash][]common.Address{}}
	for _, g := range getters {
		if !c.Has(g.signature) {
			continue
		}
		if address, evidence, ok := r.Address(c.Address, g.signature); ok {
			a.add(Candidate{address, g.mechanism, g.signature, []report.Evidence{evidence}, g.actions})
		}
	}
	if c.Has("controllers()") {
		if reply := r.Call(c.Address, "controllers()"); reply.OK() {
			if list, ok := collect.AsAddresses(reply.Output, 0); ok {
				for _, address := range list[:min(len(list), maxMembers)] {
					a.add(Candidate{address, report.ByAgent, "controllers()", []report.Evidence{reply.Evidence}, []report.Action{report.ForcedTransfer, report.Burn}})
				}
			}
		}
	}
	if a.Contract.Has("isAgent(address)") {
		a.fromLogs("isAgent(address)", "AgentAdded(address)", report.ByAgent, "agent",
			[]report.Action{report.Mint, report.Burn, report.Freeze, report.Pause, report.ForcedTransfer, report.Allowlist})
	}
	if a.Contract.Has("configureMinter(address,uint256)") {
		a.fromLogs("isMinter(address)", "MinterConfigured(address,uint256)", report.ByAddress, "isMinter(address)", []report.Action{report.Mint, report.Burn})
	}
	if a.hasRoles() {
		a.findRoles()
	}
	return a
}

// fromLogs lists addresses named by an event and keeps those the contract still confirms
func (a *Access) fromLogs(check, event string, mechanism report.Mechanism, via string, actions []report.Action) {
	if reply := a.r.Call(a.Contract.Address, check, Stranger); !reply.OK() {
		return
	} else if _, ok := collect.AsBool(reply.Output); !ok {
		return
	}
	logs, ok := a.r.Logs(a.Contract.Address, event)
	if !ok {
		a.note("the node did not give the full event history of %s, so addresses confirmed by %s could not be listed", a.Contract.Address.Hex(), check)
		return
	}
	seen := map[common.Address]bool{}
	for _, l := range logs {
		if len(l.Topics) != 2 {
			continue
		}
		address := common.BytesToAddress(l.Topics[1][:])
		if seen[address] {
			continue
		}
		seen[address] = true
		reply := a.r.Call(a.Contract.Address, check, address)
		if yes, _ := collect.AsBool(reply.Output); yes && len(seen) <= 4*maxMembers {
			a.add(Candidate{address, mechanism, via, []report.Evidence{collect.LogEvidence(a.Contract.Address, l), reply.Evidence}, actions})
		}
	}
	if len(seen) > 4*maxMembers {
		a.note("%s has more past addresses than the tool checks", a.Contract.Address.Hex())
	}
}

func (a *Access) add(c Candidate) {
	if len(a.Candidates) == maxCandidates {
		a.note("%s names more addresses than the tool checks", a.Contract.Address.Hex())
		return
	}
	a.Candidates = append(a.Candidates, c)
}

func (a *Access) note(format string, args ...any) {
	if n := fmt.Sprintf(format, args...); !slices.Contains(a.Notes, n) {
		a.Notes = append(a.Notes, n)
	}
}

func (a *Access) hasRoles() bool {
	if !a.Contract.Has("hasRole(bytes32,address)") {
		return false
	}
	reply := a.r.Call(a.Contract.Address, "hasRole(bytes32,address)", anyRole, Stranger)
	_, ok := collect.AsBool(reply.Output)
	return reply.OK() && ok
}

func (a *Access) findRoles() {
	a.addRole(common.Hash{}, "", nil)
	for _, name := range roleNames {
		if !a.Contract.Listed || !a.Contract.Has(name+"()") {
			continue
		}
		if reply := a.r.Call(a.Contract.Address, name+"()"); reply.OK() && len(reply.Output) == 32 {
			a.addRole(common.BytesToHash(reply.Output), name, []report.Evidence{reply.Evidence})
		}
	}
	if !a.enumerable() {
		logs, _ := a.r.Logs(a.Contract.Address, roleGranted)
		for _, l := range logs {
			if len(l.Topics) == 4 {
				a.addRole(l.Topics[1], "", nil)
			}
		}
	}
}

const roleGranted = "RoleGranted(bytes32,address,address)"

func (a *Access) enumerable() bool {
	if !a.Contract.Has("getRoleMemberCount(bytes32)") {
		return false
	}
	reply := a.r.Call(a.Contract.Address, "getRoleMemberCount(bytes32)", common.Hash{})
	_, ok := collect.AsUint64(reply.Output)
	return reply.OK() && ok
}

// addRole reads the members of a role once
func (a *Access) addRole(hash common.Hash, name string, evidence []report.Evidence) {
	if _, ok := a.members[hash]; ok {
		return
	}
	if len(a.members) == maxRoles {
		a.note("%s has more roles than the tool checks", a.Contract.Address.Hex())
		return
	}
	if name == "" {
		name = roleByKey[hash]
	}
	address := a.Contract.Address
	role := report.Role{Contract: address.Hex(), Hash: hash.Hex(), Name: name, Status: report.Confirmed, Members: []string{}, Evidence: append([]report.Evidence{}, evidence...)}
	if reply := a.r.Call(address, "getRoleAdmin(bytes32)", hash); reply.OK() && len(reply.Output) == 32 {
		role.AdminRole = hexutil.Encode(reply.Output)
		role.Evidence = append(role.Evidence, reply.Evidence)
	}
	members := []common.Address{}
	admin, adminEvidence, single := common.Address{}, report.Evidence{}, false
	if hash == (common.Hash{}) && a.Contract.Has("defaultAdminDelay()") {
		admin, adminEvidence, single = a.r.Address(address, "defaultAdmin()")
	}
	keep := func(member common.Address, evidence ...report.Evidence) {
		reply := a.r.Call(address, "hasRole(bytes32,address)", hash, member)
		if yes, _ := collect.AsBool(reply.Output); !yes {
			return
		}
		members = append(members, member)
		role.Members = append(role.Members, member.Hex())
		evidence = append(evidence, reply.Evidence)
		role.Evidence = append(role.Evidence, evidence...)
		a.add(Candidate{member, report.ByRole, RoleLabel(hash, name), evidence, roleActions(RoleLabel(hash, name))})
	}
	if single {
		// AccessControlDefaultAdminRules allows one holder
		role.Evidence = append(role.Evidence, adminEvidence)
		if admin != (common.Address{}) {
			keep(admin)
		}
	} else if a.enumerable() {
		reply := a.r.Call(address, "getRoleMemberCount(bytes32)", hash)
		count, _ := collect.AsUint64(reply.Output)
		role.Evidence = append(role.Evidence, reply.Evidence)
		for i := uint64(0); i < min(count, maxMembers); i++ {
			reply := a.r.Call(address, "getRoleMember(bytes32,uint256)", hash, i)
			if member, ok := collect.AsAddress(reply.Output); ok {
				keep(member, reply.Evidence)
			}
		}
		if uint64(len(members)) != count {
			role.Status, role.Reason = report.Undetermined, fmt.Sprintf("%d of %d members are listed", len(members), count)
		}
	} else {
		logs, ok := a.r.Logs(address, roleGranted)
		seen := map[common.Address]bool{}
		for _, l := range logs {
			if len(l.Topics) != 4 || l.Topics[1] != hash {
				continue
			}
			member := common.BytesToAddress(l.Topics[2][:])
			if !seen[member] && len(seen) < 4*maxMembers {
				seen[member] = true
				keep(member, collect.LogEvidence(address, l))
			}
		}
		switch {
		case !ok:
			role.Status, role.Reason = report.Undetermined, "the node did not give the full event history"
			a.note("the node did not give the full event history of %s, so role members could not be listed", address.Hex())
		case len(logs) == 0:
			role.Status, role.Reason = report.Undetermined, "the node returned no role events"
			a.note("the node returned no role events of %s; its history may be incomplete", address.Hex())
		case len(seen) == 4*maxMembers:
			role.Status, role.Reason = report.Undetermined, "the role has more past members than the tool checks"
		}
	}
	if hash == (common.Hash{}) {
		a.defaultAdmin(&role)
	}
	a.members[hash] = members
	a.Roles = append(a.Roles, role)
}

// defaultAdmin reads OpenZeppelin AccessControlDefaultAdminRules
func (a *Access) defaultAdmin(role *report.Role) {
	if !a.Contract.Has("defaultAdminDelay()") {
		return
	}
	reply := a.r.Call(a.Contract.Address, "defaultAdminDelay()")
	delay, ok := collect.AsUint64(reply.Output)
	if !reply.OK() || !ok {
		return
	}
	role.Delay = &delay
	role.Evidence = append(role.Evidence, reply.Evidence)
	reply = a.r.Call(a.Contract.Address, "pendingDefaultAdmin()")
	if len(reply.Output) == 64 {
		next, ok := collect.AsAddress(reply.Output[:32])
		at, ok2 := collect.AsUint64(reply.Output[32:])
		if ok && ok2 && at != 0 {
			role.Pending = &report.Pending{Address: next.Hex(), EffectiveAt: at}
			role.Evidence = append(role.Evidence, reply.Evidence)
		}
	}
}

// roleActions guesses the purpose of a role from its name. It only picks the label when the
// contract does not name the role it requires.
func roleActions(name string) []report.Action {
	for _, p := range []struct {
		part   string
		action report.Action
	}{
		{"MINT", report.Mint}, {"ISSUER", report.Mint}, {"BURN", report.Burn}, {"PAUSE", report.Pause}, {"FREEZE", report.Freeze},
		{"SEIZ", report.ForcedTransfer}, {"FORCED", report.ForcedTransfer}, {"UPGRADE", report.Upgrade}, {"KYC", report.Allowlist},
		{"BLACKLIST", report.Blocklist}, {"BLOCKLIST", report.Blocklist}, {"DENYLIST", report.Blocklist},
		{"WHITELIST", report.Allowlist}, {"ALLOWLIST", report.Allowlist}, {"DEFAULT_ADMIN", report.RoleAdmin},
	} {
		if strings.Contains(name, p.part) {
			return []report.Action{p.action}
		}
	}
	return nil
}

// RoleLabel is the name of a role or its hash
func RoleLabel(hash common.Hash, name string) string {
	if name == "" {
		name = roleByKey[hash]
	}
	if name == "" {
		return hash.Hex()
	}
	return name
}

func (a *Access) role(hash common.Hash) (report.Role, bool) {
	for _, r := range a.Roles {
		if r.Hash == hash.Hex() {
			return r, true
		}
	}
	return report.Role{}, false
}

var (
	errorString = collect.SelectorOf("Error(string)")
	errRole     = collect.SelectorOf("AccessControlUnauthorizedAccount(address,bytes32)")
	errOwner    = collect.SelectorOf("OwnableUnauthorizedAccount(address)")
	errManaged  = collect.SelectorOf("AccessManagedUnauthorized(address)")
	errPlain    = collect.SelectorOf("Unauthorized()")
	errPlatform = collect.SelectorOf("OnlySupplyController(address)")

	roleText    = regexp.MustCompile(`missing role (0x[0-9a-f]{64})`)
	blockedText = regexp.MustCompile(`(?i)(black|block|deny) ?list|blocked|sanction`)
	accessText  = regexp.MustCompile(`(?i)caller (is not|does not have) (the |an |a )?(owner|admin|master ?minter|minter|burner|pauser|blacklister|rescuer|controller|agent)|missing role|unauthori[sz]ed|not authori[sz]ed`)
)

// denial reads a revert that says the caller has no right
type denial struct {
	access  bool
	role    *common.Hash
	owner   bool
	managed bool
	blocked bool // the caller is on a list, which can be checked before the rights
}

func readDenial(out []byte) denial {
	if len(out) < 4 {
		return denial{}
	}
	switch collect.Selector(out[:4]) {
	case errRole:
		if len(out) == 68 {
			hash := common.BytesToHash(out[36:])
			return denial{access: true, role: &hash}
		}
	case errOwner:
		return denial{access: true, owner: true}
	case errManaged:
		return denial{access: true, managed: true}
	case errPlain, errPlatform:
		return denial{access: true}
	case errorString:
		text, _ := collect.AsString(out[4:])
		if m := roleText.FindStringSubmatch(text); m != nil {
			hash := common.HexToHash(m[1])
			return denial{access: true, role: &hash}
		}
		return denial{access: accessText.MatchString(text), blocked: blockedText.MatchString(text)}
	}
	return denial{}
}

// rejected accepts no answer or true: false and error codes are refusals
func rejected(reply collect.Reply) bool {
	if yes, ok := collect.AsBool(reply.Output); len(reply.Output) == 32 && !(ok && yes) {
		return true
	}
	return reply.Reverted
}

// Finding is the answer for one function: who can call it
type Finding struct {
	Function  Function
	Status    report.Status
	Mechanism report.Mechanism
	Via       string
	Holders   []common.Address
	Reason    string
	Evidence  []report.Evidence
}

// Probe simulates a call by a stranger and by every known address. A right is confirmed only
// when the known address passes the check that stops the stranger.
func (a *Access) Probe(f Function) []Finding {
	to := a.Contract.Address
	if f.SelfArgs != nil {
		if reply := a.r.CallFrom(Stranger, to, collect.Pack(f.Signature, f.SelfArgs...)); !rejected(reply) {
			return []Finding{{Function: f, Status: report.Confirmed, Mechanism: report.BySelf, Evidence: []report.Evidence{reply.Evidence}}}
		}
	}
	stranger := a.r.CallFrom(Stranger, to, f.Call())
	base := Finding{Function: f, Evidence: []report.Evidence{stranger.Evidence}}
	if !rejected(stranger) {
		base.Status, base.Mechanism = report.Confirmed, report.ByAnyone
		return []Finding{base}
	}
	gate := readDenial(stranger.Output)
	if gate.role != nil && a.hasRoles() {
		a.addRole(*gate.role, "", nil)
	}

	passed := map[common.Address]*collect.Reply{}
	tried := map[common.Address]bool{}
	for _, c := range a.Candidates {
		if tried[c.Address] {
			continue
		}
		tried[c.Address] = true
		reply := a.r.CallFrom(c.Address, to, f.Call())
		ok := !rejected(reply)
		if !ok && gate.access && !reply.Reverted {
			_, isBool := collect.AsBool(reply.Output)
			ok = !isBool // a number, for example the minted amount
		}
		if !ok && gate.access && reply.Reverted && len(reply.Output) >= 4 && c.Address != a.Contract.Proxy.Admin { // a proxy answers its admin itself
			later := readDenial(reply.Output) // refused after the check of rights, for example for a low balance
			ok = !later.access && !later.blocked && (gate.role == nil || a.member(*gate.role, c.Address))
		}
		if ok {
			passed[c.Address] = &reply
		}
	}

	if f.SelfArgs != nil && !gate.access {
		// A known address could pass only because it has a balance
		base.Status, base.Reason = report.Undetermined, "the function exists, but it is not clear whether only some addresses can call it"
		return []Finding{base}
	}
	groups := map[string]*Finding{}
	var order []string
	used := map[common.Address]bool{}
	var list []Finding
	if gate.role != nil {
		for _, c := range a.Candidates {
			if passed[c.Address] != nil {
				a.member(*gate.role, c.Address)
			}
		}
		list = append(list, a.byRole(base, *gate.role, passed))
		for _, member := range a.members[*gate.role] {
			used[member] = true
		}
	}
	take := func(match func(Candidate) bool) {
		for _, c := range a.Candidates {
			if passed[c.Address] == nil || used[c.Address] || !match(c) {
				continue
			}
			used[c.Address] = true
			key := string(c.Mechanism) + c.Via
			g := groups[key]
			if g == nil {
				copied := base
				copied.Evidence = append([]report.Evidence{}, base.Evidence...)
				copied.Status, copied.Mechanism, copied.Via = report.Confirmed, c.Mechanism, c.Via
				groups[key], order = &copied, append(order, key)
				g = &copied
			}
			g.Holders = append(g.Holders, c.Address)
			g.Evidence = append(append(g.Evidence, c.Evidence...), passed[c.Address].Evidence)
		}
	}
	take(func(c Candidate) bool { return gate.owner && c.Mechanism == report.ByOwner })
	take(func(c Candidate) bool { return c.fits(f.Action) })
	take(func(c Candidate) bool { return c.Mechanism == report.ByOwner })
	take(func(Candidate) bool { return true })
	if len(order) == 0 && len(list) > 0 {
		return list
	}
	if len(order) == 0 {
		base.Status = report.Undetermined
		base.Reason = "the function exists, but who can call it was not found"
		if gate.managed {
			base.Reason = "rights are kept in a separate AccessManager contract, which the tool does not read"
		}
		return []Finding{base}
	}
	if len(list) == 0 && a.authority() && !slices.ContainsFunc(order, func(key string) bool {
		return slices.ContainsFunc(groups[key].Holders, func(h common.Address) bool { return h != (common.Address{}) })
	}) {
		base.Status, base.Reason = report.Undetermined, "the owner is renounced, but the contract in authority() can allow other addresses"
		return []Finding{base}
	}
	for _, key := range order {
		list = append(list, *groups[key])
	}
	return list
}

// ProbeUpgrade finds who can replace the code of p by calling a function. A proxy answers its admin
// itself, so with an admin only functions of the implementation count, and only for others.
func (a *Access) ProbeUpgrade(p Proxy) []Finding {
	var list []Finding
	admin := p.Admin != (common.Address{})
	for _, f := range p.UpgradeCalls() {
		if admin && !a.Contract.behind[f.Selector()] || !admin && !(a.Contract.Listed && a.Contract.Has(f.Signature)) {
			continue
		}
		for _, finding := range a.Probe(f) {
			if admin && slices.Contains(finding.Holders, p.Admin) {
				finding.Holders = slices.DeleteFunc(finding.Holders, func(h common.Address) bool { return h == p.Admin })
				if len(finding.Holders) == 0 {
					continue
				}
			}
			list = append(list, finding)
		}
	}
	return list
}

func (a *Access) byRole(f Finding, hash common.Hash, passed map[common.Address]*collect.Reply) Finding {
	f.Mechanism, f.Via, f.Status = report.ByRole, RoleLabel(hash, ""), report.Confirmed
	role, known := a.role(hash)
	if !known {
		f.Status, f.Reason = report.Undetermined, "the members of the role could not be read"
		return f
	}
	if role.Name != "" {
		f.Via = role.Name
	}
	f.Evidence = append(f.Evidence, role.Evidence...)
	for _, member := range a.members[hash] {
		if reply := passed[member]; reply != nil {
			f.Holders = append(f.Holders, member)
			f.Evidence = append(f.Evidence, reply.Evidence)
		} else {
			f.Status, f.Reason = report.Undetermined, "a member of the role could not pass the simulated call"
		}
	}
	if role.Status != report.Confirmed {
		f.Status, f.Reason = report.Undetermined, role.Reason
		if len(f.Holders) > 0 {
			f.Reason = "listed addresses have the right, but there can be others: " + role.Reason
		}
	}
	return f
}

// member asks the contract and adds a member the event history did not show
func (a *Access) member(hash common.Hash, address common.Address) bool {
	if slices.Contains(a.members[hash], address) {
		return true
	}
	reply := a.r.Call(a.Contract.Address, "hasRole(bytes32,address)", hash, address)
	if yes, _ := collect.AsBool(reply.Output); !yes || !reply.OK() {
		return false
	}
	for i := range a.Roles {
		if r := &a.Roles[i]; r.Hash == hash.Hex() {
			r.Members, r.Evidence = append(r.Members, address.Hex()), append(r.Evidence, reply.Evidence)
			a.members[hash] = append(a.members[hash], address)
			return true
		}
	}
	return false
}

// authority finds a separate contract that can also give rights, as in DSAuth
func (a *Access) authority() bool {
	if !a.Contract.Has("authority()") {
		return false
	}
	address, _, ok := a.r.Address(a.Contract.Address, "authority()")
	if !ok || address == (common.Address{}) {
		return false
	}
	a.note("%s asks the contract %s who else has rights; those addresses are not listed", a.Contract.Address.Hex(), address.Hex())
	return true
}
