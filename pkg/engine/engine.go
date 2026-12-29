// Package engine inspects a token and builds the report
package engine

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/devlab-rwa/rwa-inspect/pkg/collect"
	"github.com/devlab-rwa/rwa-inspect/pkg/detect"
	"github.com/devlab-rwa/rwa-inspect/pkg/report"
	"github.com/devlab-rwa/rwa-inspect/pkg/resolve"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
)

// Options select what to inspect
type Options struct {
	Token common.Address
	// ChainID is compared with the node when it is not zero
	ChainID uint64
	// Block is nil for the last finalized block
	Block *uint64
	// Version of the calling program, for the report
	Version string
	// FullHistory reads events even when it takes thousands of requests and hours
	FullHistory bool
	// Progress is told how many blocks of a long event history are read
	Progress func(account common.Address, read, total uint64)
}

const fullHistoryRequests = 10_000

var (
	// ErrWrongChain means the node serves another network
	ErrWrongChain = errors.New("the RPC endpoint serves another chain")
	// ErrNoContract means there is no code at the address
	ErrNoContract = errors.New("there is no contract at this address")
	// ErrNotToken means the contract does not answer totalSupply()
	ErrNotToken = errors.New("the contract does not look like a token: totalSupply() gives no number")
	// ErrReorg means the block was replaced during the inspection
	ErrReorg = errors.New("the block was replaced while the token was read; run again")
)

type inspection struct {
	r        *collect.Reader
	resolver *resolve.Resolver
	report   *report.Report
	token    *detect.Contract
	access   *detect.Access
}

// Inspect reads the token at one block. It writes nothing and sends no transactions.
func Inspect(ctx context.Context, backend collect.Backend, opts Options) (*report.Report, error) {
	chain, err := backend.ChainID(ctx)
	if err != nil {
		return nil, fmt.Errorf("reading the chain ID: %w", err)
	}
	if opts.ChainID != 0 && opts.ChainID != chain {
		return nil, fmt.Errorf("%w: %d instead of %d", ErrWrongChain, chain, opts.ChainID)
	}
	header, note, err := pickBlock(ctx, backend, opts)
	if err != nil {
		return nil, err
	}

	r := collect.NewReader(ctx, backend, header.Number)
	r.Progress = opts.Progress
	if opts.FullHistory {
		r.LogRequests, r.LogTime = fullHistoryRequests, 0
	}
	in := &inspection{r: r, resolver: resolve.New(r), report: &report.Report{
		Schema: report.Schema,
		Tool:   report.Tool{Name: "rwa-inspect", Version: opts.Version},
		Subject: report.Subject{ChainID: chain, Address: opts.Token.Hex(), Block: header.Number,
			BlockHash: header.Hash.Hex(), BlockTime: header.Time},
		Roles: []report.Role{}, Dependencies: []report.Dependency{}, Limitations: []string{},
	}}
	if note != "" {
		in.limit(note)
	}
	if err := in.run(opts.Token); err != nil {
		return nil, err
	}

	again, err := backend.Header(ctx, hexutil.EncodeUint64(header.Number))
	if err != nil {
		return nil, fmt.Errorf("reading the block again: %w", err)
	}
	if again.Hash != header.Hash {
		return nil, ErrReorg
	}
	return in.report, nil
}

// pickBlock falls back to the latest block when the token is not in a finalized one
func pickBlock(ctx context.Context, backend collect.Backend, opts Options) (collect.Header, string, error) {
	hasCode := func(h collect.Header) (bool, error) {
		code, err := backend.Code(ctx, opts.Token, h.Number)
		if err != nil {
			return false, fmt.Errorf("reading the code at block %d: %w", h.Number, err)
		}
		return len(code) > 0, nil
	}
	if opts.Block != nil {
		h, err := backend.Header(ctx, hexutil.EncodeUint64(*opts.Block))
		if err != nil {
			return h, "", fmt.Errorf("reading block %d: %w", *opts.Block, err)
		}
		if ok, err := hasCode(h); err != nil || !ok {
			return h, "", errors.Join(err, noContract(ok, err))
		}
		return h, "", nil
	}
	note := "the node does not name a finalized block; the latest one was used and can still change"
	if h, err := backend.Header(ctx, "finalized"); err == nil {
		ok, err := hasCode(h)
		if ok {
			return h, "", nil
		}
		note = "the token is not in the last finalized block; the latest block was used and can still change"
		if err != nil {
			note = "the node does not keep the finalized block; the latest one was used and can still change"
		}
	}
	h, err := backend.Header(ctx, "latest")
	if err != nil {
		return h, "", fmt.Errorf("reading the latest block: %w", err)
	}
	if ok, err := hasCode(h); err != nil || !ok {
		return h, "", errors.Join(err, noContract(ok, err))
	}
	return h, note, nil
}

func noContract(ok bool, err error) error {
	if err == nil && !ok {
		return ErrNoContract
	}
	return nil
}

func (in *inspection) limit(notes ...string) {
	for _, n := range notes {
		if !slices.Contains(in.report.Limitations, n) {
			in.report.Limitations = append(in.report.Limitations, n)
		}
	}
}

func (in *inspection) run(address common.Address) error {
	r := in.r
	supply := r.Call(address, "totalSupply()")
	n, ok := collect.AsUint(supply.Output)
	if r.Err() != nil {
		return r.Err()
	}
	if !supply.OK() || !ok {
		return ErrNotToken
	}
	in.report.Subject.TotalSupply = n.String()
	in.identity(address)

	in.token = detect.Load(r, address, "transfer(address,uint256)")
	in.access = detect.NewAccess(r, in.token)
	in.report.Standards = detect.Standards(r, in.token)
	platform, isPlatform := detect.FindPlatform(r, in.token)
	status := report.Standard{ID: detect.Platform, Status: report.NotFound, Evidence: []report.Evidence{}}
	if isPlatform {
		status.Status, status.Evidence = report.Confirmed, platform.Evidence
		in.limit("the DevLab platform is recognized by its functions, not by comparing its code")
	}
	in.report.Standards = append(in.report.Standards, status)
	in.report.UnrecognizedFunctions = in.token.Unrecognized(isPlatform)

	found := map[report.Action][]report.Control{}
	in.probe(in.access, found, isPlatform)
	if isPlatform {
		in.platform(platform, found)
	} else {
		in.linked(found)
	}
	in.upgrade(found)
	in.report.Controls = in.controls(found)
	in.oracles(platform.Vault)
	in.disclosure()

	in.limit(in.resolver.Notes...)
	if !in.token.Listed {
		in.limit("the list of functions could not be read from the code, so missing actions are undetermined")
	}
	if n := len(in.report.UnrecognizedFunctions); n > 0 {
		in.limit(fmt.Sprintf("functions of the token the tool does not recognize: %d; they can give other powers", n))
	}
	in.limit(
		"only addresses the tool found are listed; a contract can have other holders of a right",
		"rights are confirmed by simulated calls, which a contract can detect and answer differently",
		"not every dependency on oracles, bridges and other contracts is found",
	)
	return r.Err()
}

func (in *inspection) identity(address common.Address) {
	s := &in.report.Subject
	if reply := in.r.Call(address, "name()"); reply.OK() {
		s.Name = in.text("name()", reply.Output)
	}
	if reply := in.r.Call(address, "symbol()"); reply.OK() {
		s.Symbol = in.text("symbol()", reply.Output)
	}
	if reply := in.r.Call(address, "decimals()"); reply.OK() {
		if n, ok := collect.AsUint64(reply.Output); ok && n <= 255 {
			d := uint8(n)
			s.Decimals = &d
		}
	}
	if reply := in.r.Call(address, "paused()"); reply.OK() {
		if paused, ok := collect.AsBool(reply.Output); ok {
			s.Paused = &paused
		}
	}
}

const maxText = 2048

func (in *inspection) text(source string, out []byte) string {
	s, _ := collect.AsString(out)
	if r := []rune(s); len(r) > maxText {
		in.limit(fmt.Sprintf("%s is cut to %d characters", source, maxText))
		return string(r[:maxText])
	}
	return s
}

// probe runs every known function of a contract
func (in *inspection) probe(access *detect.Access, found map[report.Action][]report.Control, isPlatform bool) {
	c := access.Contract
	if c.Listed {
		paused := in.r.Call(c.Address, "paused()")
		isPaused, _ := collect.AsBool(paused.Output)
		for _, f := range append(slices.Clone(detect.Known), detect.PauseCall(isPaused)) {
			if !c.Has(f.Signature) || isPlatform && detect.SetOnce(f.Signature) {
				continue
			}
			for _, finding := range access.Probe(f) {
				in.add(found, c.Address, finding)
			}
		}
	}
	in.report.Roles = append(in.report.Roles, access.Roles...)
	in.limit(access.Notes...)
}

// add joins findings that name the same holders for the same reason
func (in *inspection) add(found map[report.Action][]report.Control, contract common.Address, f detect.Finding) {
	control := report.Control{Action: f.Function.Action, Status: f.Status, Contract: contract.Hex(),
		Functions: []string{f.Function.Signature}, Mechanism: f.Mechanism, Via: f.Via, Holders: []report.Holder{},
		Reason: f.Reason, Evidence: f.Evidence}
	for _, address := range f.Holders {
		h, evidence := in.resolver.Holder(address)
		control.Holders = append(control.Holders, h)
		control.Evidence = append(control.Evidence, evidence...)
	}
	list := found[control.Action]
	for i, c := range list {
		same := c.Contract == control.Contract && c.Status == control.Status && c.Mechanism == control.Mechanism && c.Via == control.Via && c.Reason == control.Reason
		if same && slices.EqualFunc(c.Holders, control.Holders, func(a, b report.Holder) bool { return a.Address == b.Address }) {
			list[i].Functions = append(list[i].Functions, control.Functions...)
			list[i].Evidence = append(list[i].Evidence, control.Evidence...)
			return
		}
	}
	found[control.Action] = append(list, control)
}

// platform replaces the supply controller by the auditor whose signature it needs
func (in *inspection) platform(p detect.PlatformParts, found map[report.Action][]report.Control) {
	auditor, evidence := in.resolver.Holder(p.Auditor)
	for _, action := range []report.Action{report.Mint, report.Burn} {
		for i, c := range found[action] {
			if len(c.Holders) != 1 || c.Holders[0].Address != p.Controller.Hex() {
				continue
			}
			c.Mechanism, c.Via = report.ByAuditor, "auditor signature checked by SupplyController"
			c.Contract, c.Holders = p.Controller.Hex(), []report.Holder{auditor}
			c.Functions = []string{string(action)}
			c.Evidence = append(append(c.Evidence, p.Evidence...), evidence...)
			found[action][i] = c
		}
	}

	controller := detect.NewAccess(in.r, detect.Load(in.r, p.Controller, "auditor()"))
	inner := map[report.Action][]report.Control{}
	in.probe(controller, inner, true)
	for _, c := range inner[report.AuditorChange] {
		delay := uint64(0)
		if p.Delay != nil {
			delay = *p.Delay
		}
		c.DelaySeconds, c.Pending = &delay, p.Pending
		if delay == 0 {
			c.Reason = "the auditor can be changed at once"
		}
		c.Evidence = append(c.Evidence, p.Evidence...)
		found[report.AuditorChange] = append(found[report.AuditorChange], c)
	}
	in.depend("supply_controller", "supplyController()", p.Controller, p.Evidence)
	in.depend("compliance_registry", "compliance()", p.Compliance, p.Evidence)
	in.depend("vault", "supplyController().vault()", p.Vault, p.Evidence)
	in.registry(p.Compliance, "isAllowed(address)", found)
}

// linked follows the identity registry of an ERC-3643 token
func (in *inspection) linked(found map[report.Action][]report.Control) {
	if !detect.Has(in.report.Standards, detect.ERC3643) {
		return
	}
	for _, link := range []struct{ kind, getter string }{{"identity_registry", "identityRegistry()"}, {"compliance", "compliance()"}} {
		a, evidence, ok := in.r.Address(in.token.Address, link.getter)
		if ok && a != (common.Address{}) {
			in.depend(link.kind, link.getter, a, []report.Evidence{evidence})
			if link.kind == "identity_registry" {
				in.registry(a, "isVerified(address)", found)
			}
		}
	}
}

func (in *inspection) registry(address common.Address, witness string, found map[report.Action][]report.Control) {
	inner := map[report.Action][]report.Control{}
	in.probe(detect.NewAccess(in.r, detect.Load(in.r, address, witness)), inner, false)
	list := inner[report.Allowlist]
	if len(list) == 0 {
		list = []report.Control{{Action: report.Allowlist, Status: report.Undetermined, Contract: address.Hex(), Holders: []report.Holder{},
			Reason: "the token uses a registry, but who can change it was not found", Evidence: []report.Evidence{}}}
	}
	found[report.Allowlist] = append(found[report.Allowlist], list...)
}

func (in *inspection) depend(kind, via string, address common.Address, evidence []report.Evidence) {
	in.report.Dependencies = append(in.report.Dependencies, report.Dependency{Kind: kind, Address: address.Hex(), Status: report.Confirmed, Via: via, Evidence: evidence})
}

func (in *inspection) upgrade(found map[report.Action][]report.Control) {
	p := in.token.Proxy
	u := report.Upgradeability{Status: p.Status, Pattern: p.Pattern, Reason: p.Reason, Evidence: p.Evidence}
	if p.Implementation != (common.Address{}) {
		u.Implementation = p.Implementation.Hex()
	}
	control := report.Control{Action: report.Upgrade, Status: p.Status, Contract: in.token.Address.Hex(), Reason: p.Reason, Holders: []report.Holder{}, Evidence: p.Evidence}
	defer func() { in.report.Upgradeability = u }()
	if p.Status != report.Confirmed {
		if len(found[report.Upgrade]) > 0 {
			u.Status, u.Pattern, u.Reason = found[report.Upgrade][0].Status, "redirect", "the token can pass its calls to another contract"
			return
		}
		found[report.Upgrade] = append(found[report.Upgrade], control)
		return
	}
	n := len(found[report.Upgrade])
	hold := func(address common.Address, via string) *report.Holder {
		h, evidence := in.resolver.Holder(address)
		c := control
		c.Mechanism, c.Via, c.Holders = report.ByAdmin, via, []report.Holder{h}
		c.Evidence = append(slices.Clone(control.Evidence), evidence...)
		found[report.Upgrade] = append(found[report.Upgrade], c)
		return &h
	}
	for _, account := range p.Keys {
		hold(account, detect.ByKey)
	}
	access := in.access
	switch {
	case p.Admin != (common.Address{}):
		via := "proxy admin slot"
		if p.Pattern == detect.ERC3643Proxy {
			via = "implementation authority"
		}
		u.Admin = hold(p.Admin, via)
	case p.Beacon != (common.Address{}):
		u.Beacon = p.Beacon.Hex()
		access = detect.NewAccess(in.r, detect.Load(in.r, p.Beacon, "implementation()"))
	}
	for _, finding := range access.ProbeUpgrade(p) {
		in.add(found, access.Contract.Address, finding)
	}
	if len(found[report.Upgrade]) == n {
		control.Status, control.Reason = report.Undetermined, "the contract is a proxy, but who can upgrade it was not found"
		found[report.Upgrade] = append(found[report.Upgrade], control)
	}
}

// controls puts actions in order and says why the missing ones are missing
func (in *inspection) controls(found map[report.Action][]report.Control) []report.Control {
	var list []report.Control
	for _, action := range report.Actions {
		if len(found[action]) > 0 {
			list = append(list, found[action]...)
			continue
		}
		c := report.Control{Action: action, Status: report.NotFound, Contract: in.token.Address.Hex(), Holders: []report.Holder{},
			Reason: "the token has no function known for this action", Evidence: []report.Evidence{in.token.Evidence}}
		switch {
		case action == report.AuditorChange:
			c.Reason = "applies only to DevLab platform tokens"
		case !in.token.Listed:
			c.Status, c.Reason = report.Undetermined, "the list of functions could not be read from the code"
		case in.token.Proxy.Pattern == detect.Diamond:
			c.Status, c.Reason = report.Undetermined, "the token lists its functions itself, and the list can be incomplete"
		case in.token.Partial:
			c.Status, c.Reason = report.Undetermined, "the token also runs code the tool could not read"
		case len(in.report.UnrecognizedFunctions) > 0:
			c.Status, c.Reason = report.Undetermined, "no known function, but some functions are not recognized"
		}
		list = append(list, c)
	}
	return list
}

var oracleGetters = []string{"feed()", "oracle()", "priceFeed()", "priceOracle()", "aggregator()"}

func (in *inspection) oracles(vault common.Address) {
	places := []struct {
		address common.Address
		path    string
	}{{in.token.Address, ""}}
	if vault != (common.Address{}) {
		strategy, evidence, ok := in.r.Address(vault, "strategy()")
		if ok && strategy != (common.Address{}) {
			in.depend("price_strategy", "vault.strategy()", strategy, []report.Evidence{evidence})
			places = append(places, struct {
				address common.Address
				path    string
			}{strategy, "strategy."})
		}
	}
	for _, place := range places {
		for _, g := range oracleGetters {
			feed, evidence, ok := in.r.Address(place.address, g)
			if !ok || feed == (common.Address{}) {
				continue
			}
			d := report.Dependency{Kind: "oracle", Address: feed.Hex(), Status: report.Confirmed, Via: place.path + g, Evidence: []report.Evidence{evidence}}
			reply := in.r.Call(feed, "latestRoundData()")
			d.Evidence = append(d.Evidence, reply.Evidence)
			d.Status, d.Reason = report.Undetermined, "the address does not answer latestRoundData()"
			if reply.OK() && len(reply.Output) == 160 {
				at, ok := collect.AsUint64(reply.Output[96:128])
				if ok && at <= in.report.Subject.BlockTime {
					age := in.report.Subject.BlockTime - at
					d.UpdatedAt, d.AgeSeconds = &at, &age
					d.Status, d.Reason = report.Confirmed, ""
				} else {
					d.Reason = "the oracle reports a time after the block"
				}
			}
			in.report.Dependencies = append(in.report.Dependencies, d)
		}
	}
}

func (in *inspection) disclosure() {
	d := &in.report.Disclosure
	d.Status, d.Evidence = report.NotFound, []report.Evidence{}
	reply := in.r.Call(in.token.Address, "disclosureURI()")
	if !reply.OK() || len(reply.Output) < 64 {
		return
	}
	_, ok := collect.AsString(reply.Output)
	uri := in.text("disclosureURI()", reply.Output)
	d.Evidence = append(d.Evidence, reply.Evidence)
	switch {
	case !ok:
		d.Status, d.Reason = report.Undetermined, "disclosureURI() does not return a string"
	case uri == "":
		d.Reason = "disclosureURI() is empty"
	default:
		d.Status, d.URI = report.Confirmed, uri
	}
}
