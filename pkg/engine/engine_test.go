package engine

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/devlab-rwa/rwa-inspect/internal/fakechain"
	"github.com/devlab-rwa/rwa-inspect/pkg/collect"
	"github.com/devlab-rwa/rwa-inspect/pkg/detect"
	"github.com/devlab-rwa/rwa-inspect/pkg/report"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
)

var (
	tokenAt = common.HexToAddress("0x1000000000000000000000000000000000000001")
	boss    = common.HexToAddress("0x2000000000000000000000000000000000000002")
	helper  = common.HexToAddress("0x3000000000000000000000000000000000000003")
	head    = collect.Header{Number: 1000, Hash: common.Hash{1}, Time: 5000}
)

func chainWith(token *fakechain.Contract) *fakechain.Chain {
	return &fakechain.Chain{ID: 1, Block: head, Finalized: &head, Contracts: map[common.Address]*fakechain.Contract{tokenAt: token}}
}

func run(t *testing.T, c *fakechain.Chain) *report.Report {
	t.Helper()
	r, err := Inspect(context.Background(), c, Options{Token: tokenAt, Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := r.JSON()
	if err != nil {
		t.Fatal(err)
	}
	checkSchema(t, raw)
	return r
}

func find(t *testing.T, r *report.Report, action report.Action) report.Control {
	t.Helper()
	for _, c := range r.Controls {
		if c.Action == action {
			return c
		}
	}
	t.Fatal("no control for ", action)
	return report.Control{}
}

func owned() *fakechain.Contract {
	k := fakechain.Token()
	k.Set("owner()", fakechain.Address(boss))
	return k
}

func TestRightsNeedProof(t *testing.T) {
	denied := fakechain.Revert("Ownable: caller is not the owner")
	for name, c := range map[string]struct {
		mint func(common.Address, []byte) collect.CallResult
		want report.Status
		via  report.Mechanism
	}{
		"owner passes": {fakechain.Only(boss, denied), report.Confirmed, report.ByOwner},
		"owner passes the check, then fails": {func(from common.Address, _ []byte) collect.CallResult {
			if from == boss {
				return collect.CallResult{Output: fakechain.Revert("Pausable: paused"), Reverted: true}
			}
			return collect.CallResult{Output: denied, Reverted: true}
		}, report.Confirmed, report.ByOwner},
		"everyone fails for another reason": {func(common.Address, []byte) collect.CallResult {
			return collect.CallResult{Output: fakechain.Revert("cap exceeded"), Reverted: true}
		}, report.Undetermined, ""},
		"owner fails without a reason": {func(from common.Address, _ []byte) collect.CallResult {
			if from == boss {
				return collect.CallResult{Reverted: true}
			}
			return collect.CallResult{Output: denied, Reverted: true}
		}, report.Undetermined, ""},
		"returns false": {func(common.Address, []byte) collect.CallResult {
			return collect.CallResult{Output: fakechain.Uint(0)}
		}, report.Undetermined, ""},
		"anyone": {func(common.Address, []byte) collect.CallResult { return collect.CallResult{} }, report.Confirmed, report.ByAnyone},
	} {
		t.Run(name, func(t *testing.T) {
			k := owned()
			k.Func("mint(address,uint256)", c.mint)
			got := find(t, run(t, chainWith(k)), report.Mint)
			if got.Status != c.want || got.Mechanism != c.via {
				t.Errorf("got %s %q", got.Status, got.Mechanism)
			}
		})
	}
}

func TestOwnBalanceIsNotAPrivilege(t *testing.T) {
	k := owned()
	// The owner has a balance; burn(0) is refused
	k.Func("burn(uint256)", fakechain.Only(boss, fakechain.Revert("not enough tokens")))
	if got := find(t, run(t, chainWith(k)), report.Burn); got.Status != report.Undetermined {
		t.Errorf("%+v", got)
	}
}

func TestUnreadableCodeIsUndetermined(t *testing.T) {
	k := owned()
	k.Code = []byte{0x00}
	r := run(t, chainWith(k))
	for _, c := range r.Controls {
		want := report.Undetermined
		if c.Action == report.Upgrade || c.Action == report.AuditorChange {
			want = report.NotFound
		}
		if c.Status != want {
			t.Errorf("%s is %s", c.Action, c.Status)
		}
	}
}

func roleLog(block uint64, role common.Hash, member common.Address) collect.Log {
	return collect.Log{Block: block, Topics: []common.Hash{crypto.Keccak256Hash([]byte("RoleGranted(bytes32,address,address)")),
		role, common.BytesToHash(member[:]), {}}}
}

func TestRoleHistory(t *testing.T) {
	minter := crypto.Keccak256Hash([]byte("MINTER_ROLE"))
	k := fakechain.Token()
	k.Func("hasRole(bytes32,address)", func(_ common.Address, data []byte) collect.CallResult {
		if common.Hash(data[:32]) == minter && common.BytesToAddress(data[32:]) == boss {
			return collect.CallResult{Output: fakechain.Uint(1)}
		}
		return collect.CallResult{Output: fakechain.Uint(0)}
	})
	k.Func("mint(address,uint256)", func(from common.Address, _ []byte) collect.CallResult {
		reason := collect.Pack("AccessControlUnauthorizedAccount(address,bytes32)", from, minter)
		return collect.CallResult{Output: reason, Reverted: from != boss}
	})
	k.Logs = []collect.Log{roleLog(10, minter, boss), roleLog(900, minter, helper)}

	for name, c := range map[string]struct {
		limit, history uint64
		logs           []collect.Log
		created        uint64
		full           bool
		want           report.Status
		holders        int
	}{
		"whole range":        {0, 0, k.Logs, 0, false, report.Confirmed, 1},
		"short ranges":       {7, 0, k.Logs, 0, false, report.Confirmed, 1},
		"one block at once":  {1, 0, k.Logs, 0, false, report.Undetermined, 0},
		"full history":       {1, 0, k.Logs, 0, true, report.Confirmed, 1},
		"created later":      {1, 0, []collect.Log{roleLog(500, minter, boss)}, 500, false, report.Confirmed, 1},
		"history is missing": {0, 500, k.Logs, 0, true, report.Undetermined, 0},
		"node hides events":  {0, 0, nil, 0, false, report.Undetermined, 0},
	} {
		t.Run(name, func(t *testing.T) {
			token := *k
			token.Logs, token.Created = c.logs, c.created
			chain := chainWith(&token)
			chain.LogRange, chain.History = c.limit, c.history
			rep, err := Inspect(context.Background(), chain, Options{Token: tokenAt, FullHistory: c.full})
			if err != nil {
				t.Fatal(err)
			}
			got := find(t, rep, report.Mint)
			if got.Status != c.want || len(got.Holders) != c.holders || got.Via != "MINTER_ROLE" {
				t.Errorf("%s %s %v %s", got.Status, got.Via, got.Holders, got.Reason)
			}
		})
	}
}

func TestHostileRolesAreLimited(t *testing.T) {
	k := fakechain.Token()
	k.Set("hasRole(bytes32,address)", fakechain.Uint(1))
	for i := range 2000 {
		h := crypto.Keccak256Hash([]byte(fmt.Sprint(i)))
		k.Logs = append(k.Logs, roleLog(5, h, common.BytesToAddress(h[:])))
	}
	r := run(t, chainWith(k))
	if len(r.Roles) > 64 || !strings.Contains(strings.Join(r.Limitations, "\n"), "more roles than the tool checks") {
		t.Errorf("%d roles, %v", len(r.Roles), r.Limitations)
	}
}

func TestHolders(t *testing.T) {
	wallet := &fakechain.Contract{Calls: map[collect.Selector]func(common.Address, []byte) collect.CallResult{}, Code: []byte{1}}
	wallet.Set("required()", fakechain.Uint(2))
	wallet.Set("getOwners()", fakechain.List(boss, helper, tokenAt))
	fake := &fakechain.Contract{Calls: map[collect.Selector]func(common.Address, []byte) collect.CallResult{}, Code: []byte{1}}
	fake.Set("getThreshold()", fakechain.Uint(9)) // more than the owners
	fake.Set("getOwners()", fakechain.List(boss))
	compound := &fakechain.Contract{Calls: map[collect.Selector]func(common.Address, []byte) collect.CallResult{}, Code: []byte{1}}
	compound.Set("delay()", fakechain.Uint(60))
	compound.Set("GRACE_PERIOD()", fakechain.Uint(60))
	compound.Set("admin()", fakechain.Address(tokenAt))
	loop := &fakechain.Contract{Calls: map[collect.Selector]func(common.Address, []byte) collect.CallResult{}, Code: []byte{1}}
	loop.Set("owner()", fakechain.Address(boss))
	delegated := &fakechain.Contract{Code: append([]byte{0xef, 0x01, 0x00}, helper[:]...)}

	for name, c := range map[string]struct {
		holder *fakechain.Contract
		check  func(report.Holder) bool
	}{
		"key":             {nil, func(h report.Holder) bool { return h.Kind == report.EOA }},
		"delegated key":   {delegated, func(h report.Holder) bool { return h.Kind == report.EOA && h.DelegatedTo == helper.Hex() }},
		"old multisig":    {wallet, func(h report.Holder) bool { return h.Kind == report.Multisig && *h.Threshold == 2 && *h.Owners == 3 }},
		"impossible Safe": {fake, func(h report.Holder) bool { return h.Kind == report.Contract }},
		"other timelock": {compound, func(h report.Holder) bool {
			return h.Kind == report.Timelock && *h.DelaySeconds == 60 && len(h.Controllers) == 1
		}},
		"owns itself": {loop, func(h report.Holder) bool { return h.Kind == report.Contract && len(h.Controllers) == 1 }},
	} {
		t.Run(name, func(t *testing.T) {
			k := owned()
			k.Func("mint(address,uint256)", fakechain.Only(boss, nil))
			chain := chainWith(k)
			if c.holder != nil {
				chain.Contracts[boss] = c.holder
			}
			if got := find(t, run(t, chain), report.Mint); len(got.Holders) != 1 || !c.check(got.Holders[0]) {
				t.Errorf("%+v", got.Holders)
			}
		})
	}
}

func TestDisclosureAndOracle(t *testing.T) {
	k := fakechain.Token()
	k.Set("disclosureURI()", fakechain.Text("https://example.com/"+strings.Repeat("a", 5000)))
	k.Set("oracle()", fakechain.Address(helper))
	chain := chainWith(k)
	r := run(t, chain)
	if r.Disclosure.Status != report.Confirmed || len(r.Disclosure.URI) != 2048 {
		t.Errorf("%s, %d", r.Disclosure.Status, len(r.Disclosure.URI))
	}
	if len(r.Dependencies) != 1 || r.Dependencies[0].Status != report.Undetermined {
		t.Errorf("%+v", r.Dependencies)
	}
	k.Set("disclosureURI()", fakechain.Text(""))
	if r := run(t, chain); r.Disclosure.Status != report.NotFound || r.Disclosure.Reason == "" {
		t.Errorf("%+v", r.Disclosure)
	}
}

func TestBlocks(t *testing.T) {
	chain := chainWith(fakechain.Token())
	if r := run(t, chain); strings.Contains(strings.Join(r.Limitations, ""), "latest") {
		t.Error("a finalized block needs no warning")
	}
	old := collect.Header{Number: 5}
	chain.Contracts[tokenAt].Created = 10
	for name, finalized := range map[string]*collect.Header{"no tag": nil, "token is newer": &old} {
		chain.Finalized = finalized
		if r := run(t, chain); r.Subject.Block != head.Number || !strings.Contains(r.Limitations[0], "can still change") {
			t.Errorf("%s: %v", name, r.Limitations)
		}
	}
	early := uint64(5)
	broken := errors.New("node is down")
	for name, c := range map[string]struct {
		change func(*fakechain.Chain)
		opts   Options
		want   error
	}{
		"wrong chain":  {func(*fakechain.Chain) {}, Options{ChainID: 5}, ErrWrongChain},
		"no contract":  {func(c *fakechain.Chain) { c.Block.Number = 5; delete(c.Contracts, tokenAt) }, Options{Block: &early}, ErrNoContract},
		"not a token":  {func(c *fakechain.Chain) { delete(c.Contracts[tokenAt].Calls, collect.SelectorOf("totalSupply()")) }, Options{}, ErrNotToken},
		"reorg":        {func(c *fakechain.Chain) { c.Reorg, c.Finalized = true, nil }, Options{}, ErrReorg},
		"node failure": {func(c *fakechain.Chain) { c.Fail = broken }, Options{}, broken},
	} {
		chain := chainWith(fakechain.Token())
		c.change(chain)
		c.opts.Token = tokenAt
		if _, err := Inspect(context.Background(), chain, c.opts); !errors.Is(err, c.want) {
			t.Errorf("%s: got %v", name, err)
		}
	}
}

func TestDiamond(t *testing.T) {
	k := owned()
	transfer, mint := collect.SelectorOf("transfer(address,uint256)"), collect.SelectorOf("mint(address,uint256)")
	facets := fakechain.Uint(32)
	for _, n := range []uint64{1, 32, 7, 64, 4} { // one facet with four functions
		facets = append(facets, fakechain.Uint(n)...)
	}
	cut := collect.SelectorOf("diamondCut((address,uint8,bytes4[])[],address,bytes)")
	for _, s := range []collect.Selector{transfer, mint, cut, collect.SelectorOf("owner()")} {
		facets = append(facets, common.RightPadBytes(s[:], 32)...)
	}
	k.Set("facets()", facets)
	k.Func("mint(address,uint256)", fakechain.Only(boss, nil))
	k.Func("diamondCut((address,uint8,bytes4[])[],address,bytes)", fakechain.Only(boss, nil))
	k.Code = []byte{0xf4} // only passes calls on
	r := run(t, chainWith(k))
	if r.Upgradeability.Pattern != "eip2535-diamond" {
		t.Fatalf("%+v", r.Upgradeability)
	}
	for _, action := range []report.Action{report.Mint, report.Upgrade} {
		if c := find(t, r, action); c.Status != report.Confirmed || len(c.Holders) != 1 || c.Holders[0].Address != boss.Hex() {
			t.Errorf("%+v", c)
		}
	}
	// The token could leave a function out of its own list
	if c := find(t, r, report.Pause); c.Status != report.Undetermined || !strings.Contains(c.Reason, "lists its functions itself") {
		t.Errorf("%+v", c)
	}
}

func TestERC1400(t *testing.T) {
	k := fakechain.Token()
	k.Set("isControllable()", fakechain.Uint(1))
	k.Set("controllers()", fakechain.List(boss, helper))
	k.Func("controllerTransfer(address,address,uint256,bytes,bytes)", func(from common.Address, _ []byte) collect.CallResult {
		return collect.CallResult{Reverted: from != boss && from != helper}
	})
	r := run(t, chainWith(k))
	if c := find(t, r, report.ForcedTransfer); c.Status != report.Confirmed || c.Mechanism != report.ByAgent || len(c.Holders) != 2 {
		t.Errorf("%+v", c)
	}
	for _, s := range r.Standards {
		if s.ID == "erc-1400" && s.Status != report.Confirmed {
			t.Errorf("%+v", s)
		}
	}
}

func TestPlatformPriceFeed(t *testing.T) {
	at := func(n byte) common.Address { return common.Address{0: 0x40, 19: n} }
	controller, vault, strategy, feed, registry := at(1), at(2), at(3), at(4), at(5)
	k := owned()
	k.Set("supplyController()", fakechain.Address(controller))
	k.Set("compliance()", fakechain.Address(registry))
	only := fakechain.Only(controller, collect.Pack("OnlySupplyController(address)", boss))
	k.Func("controllerMint(address,uint256)", only)
	k.Func("controllerBurn(address,uint256)", only)
	chain := chainWith(k)
	contract := func(a common.Address, answers map[string][]byte) {
		c := &fakechain.Contract{Calls: map[collect.Selector]func(common.Address, []byte) collect.CallResult{}, Code: []byte{1}}
		for s, out := range answers {
			c.Set(s, out)
		}
		chain.Contracts[a] = c
	}
	round := append(append(append(append(fakechain.Uint(1), fakechain.Uint(2)...), fakechain.Uint(3)...), fakechain.Uint(head.Time-100)...), fakechain.Uint(1)...)
	contract(controller, map[string][]byte{"token()": fakechain.Address(tokenAt), "auditor()": fakechain.Address(helper), "vault()": fakechain.Address(vault),
		"auditorChangeDelay()": fakechain.Uint(60), "pendingAuditor()": fakechain.Address(boss), "pendingAuditorEffectiveAt()": fakechain.Uint(9000)})
	contract(vault, map[string][]byte{"strategy()": fakechain.Address(strategy)})
	contract(strategy, map[string][]byte{"feed()": fakechain.Address(feed)})
	contract(feed, map[string][]byte{"latestRoundData()": round})
	contract(registry, nil)
	chain.Contracts[controller].Func("scheduleAuditorChange(address)", func(from common.Address, _ []byte) collect.CallResult {
		return collect.CallResult{Reverted: from != boss}
	})
	chain.Contracts[controller].Set("owner()", fakechain.Address(boss))

	r := run(t, chain)
	last := r.Dependencies[len(r.Dependencies)-1]
	if last.Kind != "oracle" || last.Via != "strategy.feed()" || last.AgeSeconds == nil || *last.AgeSeconds != 100 {
		t.Errorf("%+v", last)
	}
	if c := find(t, r, report.Mint); c.Mechanism != report.ByAuditor || c.Holders[0].Address != helper.Hex() {
		t.Errorf("%+v", c)
	}
	c := find(t, r, report.AuditorChange)
	if c.Pending == nil || c.Pending.Address != boss.Hex() || c.Pending.EffectiveAt != 9000 || *c.DelaySeconds != 60 {
		t.Errorf("%+v", c)
	}
	if c := find(t, r, report.Allowlist); c.Status != report.Undetermined {
		t.Errorf("%+v", c)
	}
}

func TestERC3643Proxy(t *testing.T) {
	authority, logic := common.Address{19: 0x50}, common.Address{19: 0x51}
	for name, slot := range map[string]string{
		"current slot": "0x821f3e4d3d679f19eacc940c87acf846ea6eae24a63058ea750304437a62aafc",
		"old slot":     "0xc5f16f0fcc639fa48a6947836d9850f504798523bf8c9a3a87d5876cf622bcf7",
	} {
		t.Run(name, func(t *testing.T) {
			k := owned()
			k.Func("mint(address,uint256)", fakechain.Only(boss, nil))
			chain := chainWith(k)
			chain.Contracts[logic] = &fakechain.Contract{Code: k.Code}
			k.Code = []byte{0xf4}
			k.Storage[common.HexToHash(slot)] = common.BytesToHash(authority[:])
			a := &fakechain.Contract{Calls: map[collect.Selector]func(common.Address, []byte) collect.CallResult{}, Code: []byte{1}}
			a.Set("getTokenImplementation()", fakechain.Address(logic))
			a.Set("owner()", fakechain.Address(helper))
			chain.Contracts[authority] = a

			r := run(t, chain)
			u := r.Upgradeability
			if u.Pattern != "erc3643-authority" || u.Implementation != logic.Hex() || u.Admin.Controllers[0].Address != helper.Hex() {
				t.Errorf("%+v", u)
			}
			if c := find(t, r, report.Mint); c.Status != report.Confirmed {
				t.Errorf("%+v", c)
			}
			// A contract that names no implementation must not be taken for one
			delete(a.Calls, collect.SelectorOf("getTokenImplementation()"))
			if u := run(t, chain).Upgradeability; u.Status != report.Undetermined || u.Implementation != "" {
				t.Errorf("%+v", u)
			}
		})
	}
}

func TestAuthority(t *testing.T) {
	k := fakechain.Token()
	k.Set("owner()", fakechain.Address(common.Address{}))
	k.Set("authority()", fakechain.Address(helper))
	k.Func("mint(address,uint256)", fakechain.Only(common.Address{}, nil))
	r := run(t, chainWith(k))
	if c := find(t, r, report.Mint); c.Status != report.Undetermined || !strings.Contains(strings.Join(r.Limitations, ""), helper.Hex()) {
		t.Errorf("%+v", c)
	}
	k.Set("authority()", fakechain.Address(common.Address{}))
	if c := find(t, run(t, chainWith(k)), report.Mint); c.Status != report.Confirmed || c.Holders[0].Kind != report.Renounced {
		t.Errorf("%+v", c)
	}
}

func confirmed(c report.Control) bool { return c.Status == report.Confirmed }

func TestIncompleteCode(t *testing.T) {
	mint := func(k *fakechain.Contract) { k.Func("mint(address,uint256)", fakechain.Only(boss, nil)) }
	slots := func(k *fakechain.Contract) {
		k.Code = append(k.Code, 0xf4)
		k.Storage[crypto1967("implementation")] = common.BytesToHash(helper[:])
	}
	for name, c := range map[string]struct {
		change func(*fakechain.Contract)
		want   report.Status
	}{
		"extension": {func(k *fakechain.Contract) {
			code := k.Code
			mint(k)
			k.Code = append(slices.Clone(code), 0xf4)
		}, report.Undetermined},
		"function in the proxy": {func(k *fakechain.Contract) { mint(k); slots(k) }, report.Confirmed},
		"code after a map": {func(k *fakechain.Contract) {
			n := len(k.Code)
			k.Code = append(k.Code, 0xa1)
			mint(k)
			n = len(k.Code) - n
			k.Code = append(k.Code, byte(n>>8), byte(n))
		}, report.Confirmed},
	} {
		k := owned()
		c.change(k)
		chain := chainWith(k)
		chain.Contracts[helper] = owned()
		if got := find(t, run(t, chain), report.Mint); got.Status != c.want {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

func crypto1967(label string) common.Hash {
	h := crypto.Keccak256Hash([]byte("eip1967.proxy." + label))
	h[31]-- // no borrow for these labels
	return h
}

func TestFalseRights(t *testing.T) {
	minter := crypto.Keccak256Hash([]byte("MINTER_ROLE"))
	for name, c := range map[string]struct {
		change func(*fakechain.Contract)
		action report.Action
		check  func(report.Control) bool
	}{
		"redeem needs a balance": {func(k *fakechain.Contract) {
			k.Func("redeem(uint256)", func(from common.Address, data []byte) collect.CallResult {
				return collect.CallResult{Output: fakechain.Revert("ERC20: burn amount exceeds balance"), Reverted: from != boss && data[31] != 0}
			})
		}, report.Burn, func(c report.Control) bool { return confirmed(c) && c.Mechanism == report.BySelf }},
		"error code": {func(k *fakechain.Contract) { k.Set("mint(address,uint256)", fakechain.Uint(9)) }, report.Mint,
			func(c report.Control) bool { return c.Status == report.Undetermined }},
		"amount returned": {func(k *fakechain.Contract) {
			k.Func("mint(address,uint256)", func(from common.Address, _ []byte) collect.CallResult {
				if from == boss {
					return collect.CallResult{Output: fakechain.Uint(1001)}
				}
				return collect.CallResult{Output: fakechain.Revert("Ownable: caller is not the owner"), Reverted: true}
			})
		}, report.Mint, confirmed},
		"blocked owner": {func(k *fakechain.Contract) {
			k.Func("mint(address,uint256)", func(from common.Address, _ []byte) collect.CallResult {
				reason := "caller is not a minter"
				if from == boss {
					reason = "sender is blacklisted"
				}
				return collect.CallResult{Output: fakechain.Revert(reason), Reverted: true}
			})
		}, report.Mint, func(c report.Control) bool { return c.Status == report.Undetermined }},
		"batch freeze": {func(k *fakechain.Contract) {
			k.Func("batchSetAddressFrozen(address[],bool[])", fakechain.Only(boss, nil))
		}, report.Freeze, confirmed},
		"the proxy answers its admin": {func(k *fakechain.Contract) {
			k.Func("mint(address,uint256)", func(from common.Address, _ []byte) collect.CallResult {
				reason := "caller is not a minter"
				if from == boss {
					reason = "Cannot call fallback function from the proxy admin"
				}
				return collect.CallResult{Output: fakechain.Revert(reason), Reverted: true}
			})
			k.Code = append(k.Code, 0xf4)
			k.Storage[crypto1967("implementation")] = common.BytesToHash(helper[:])
			k.Storage[crypto1967("admin")] = common.BytesToHash(boss[:])
		}, report.Mint, func(c report.Control) bool { return c.Status == report.Undetermined }},
	} {
		k := owned()
		c.change(k)
		chain := chainWith(k)
		chain.Contracts[helper] = owned()
		if got := find(t, run(t, chain), c.action); !c.check(got) {
			t.Errorf("%s: %+v", name, got)
		}
	}

	// The owner passes too, although the contract names only the role
	k := owned()
	k.Set("hasRole(bytes32,address)", fakechain.Uint(0))
	k.Set("getRoleMemberCount(bytes32)", fakechain.Uint(0))
	k.Func("mint(address,uint256)", func(from common.Address, _ []byte) collect.CallResult {
		if from == boss {
			return collect.CallResult{Output: fakechain.Uint(1001)}
		}
		return collect.CallResult{Output: collect.Pack("AccessControlUnauthorizedAccount(address,bytes32)", from, minter), Reverted: true}
	})
	if !slices.ContainsFunc(run(t, chainWith(k)).Controls, func(c report.Control) bool {
		return c.Action == report.Mint && c.Mechanism == report.ByOwner && len(c.Holders) == 1
	}) {
		t.Error("the owner is missing")
	}
}

func TestRoleBehindAnotherCheck(t *testing.T) {
	minter := crypto.Keccak256Hash([]byte("MINTER_ROLE"))
	for name, member := range map[string]bool{"blocked owner": false, "member without events": true} {
		k := owned()
		k.Func("hasRole(bytes32,address)", func(_ common.Address, d []byte) collect.CallResult {
			n := uint64(0)
			if member && common.Hash(d[:32]) == minter && common.BytesToAddress(d[32:]) == boss {
				n = 1
			}
			return collect.CallResult{Output: fakechain.Uint(n)}
		})
		k.Func("mint(address,uint256)", func(from common.Address, _ []byte) collect.CallResult {
			if from != boss {
				return collect.CallResult{Output: collect.Pack("AccessControlUnauthorizedAccount(address,bytes32)", from, minter), Reverted: true}
			}
			return collect.CallResult{Output: fakechain.Revert("sender is blacklisted"), Reverted: !member}
		})
		c := find(t, run(t, chainWith(k)), report.Mint)
		if confirmed(c) || c.Via != "MINTER_ROLE" || (len(c.Holders) == 1) != member {
			t.Errorf("%s: %+v", name, c)
		}
	}
}

func TestExtensionBehindProxy(t *testing.T) {
	for code, want := range map[string]report.Status{
		"365f80375f80365f545af4": report.Undetermined, // copies the whole call and passes it on
		"f4":                     report.Undetermined, // runs other code for no known reason
		"73111111111111111111111111111111111111111163aabbccddf4": report.NotFound, // a linked library
	} {
		k := owned()
		k.Code = append(k.Code, 0xf4)
		k.Storage[crypto1967("implementation")] = common.BytesToHash(helper[:])
		chain := chainWith(k)
		logic := owned()
		logic.Code = append(logic.Code, common.FromHex(code)...)
		chain.Contracts[helper] = logic
		if c := find(t, run(t, chain), report.Mint); c.Status != want {
			t.Errorf("%s: %+v", code, c)
		}
	}
}

func TestOldStateIsMissing(t *testing.T) {
	chain := chainWith(owned())
	chain.Finalized, chain.History = &collect.Header{Number: head.Number - 200}, head.Number-128
	if r := run(t, chain); r.Subject.Block != head.Number || !strings.Contains(r.Limitations[0], "does not keep") {
		t.Error(r.Subject.Block, r.Limitations)
	}
}

// Timelocks that propose to each other in layers must not multiply in the report
func TestHolderTreeIsLimited(t *testing.T) {
	const width = 20
	k := owned()
	k.Func("mint(address,uint256)", fakechain.Only(boss, nil))
	chain := chainWith(k)
	at := func(layer, i int) common.Address { return common.Address{0: 0x50, 1: byte(layer), 19: byte(i + 1)} }
	proposer := crypto.Keccak256Hash([]byte("PROPOSER_ROLE"))
	lock := func(next int) *fakechain.Contract {
		c := fakechain.Token()
		yes := func(ok bool, n uint64) collect.CallResult {
			if !ok {
				n = 0
			}
			return collect.CallResult{Output: fakechain.Uint(n)}
		}
		c.Set("getMinDelay()", fakechain.Uint(1))
		c.Set("PROPOSER_ROLE()", proposer[:])
		c.Func("hasRole(bytes32,address)", func(_ common.Address, d []byte) collect.CallResult {
			return yes(common.Hash(d[:32]) == proposer && d[44] == 0x50, 1)
		})
		c.Func("getRoleMemberCount(bytes32)", func(_ common.Address, d []byte) collect.CallResult {
			return yes(common.Hash(d[:32]) == proposer, width)
		})
		c.Func("getRoleMember(bytes32,uint256)", func(_ common.Address, d []byte) collect.CallResult {
			return collect.CallResult{Output: fakechain.Address(at(next, int(d[63])))}
		})
		return c
	}
	chain.Contracts[boss] = lock(1)
	for layer := 1; layer <= 3; layer++ {
		for i := range width {
			chain.Contracts[at(layer, i)] = lock(layer + 1)
		}
	}
	r := run(t, chain)
	raw, err := r.JSON()
	if err != nil || len(raw) > 4<<20 || !strings.Contains(strings.Join(r.Limitations, ""), "too many") {
		t.Error(len(raw), err, r.Limitations)
	}
}

func upgrades(t *testing.T, c *fakechain.Chain) (list []string) {
	t.Helper()
	for _, c := range run(t, c).Controls {
		if c.Action != report.Upgrade {
			continue
		}
		line := string(c.Status) + " " + string(c.Mechanism)
		for _, h := range c.Holders {
			line += " " + h.Address
		}
		list = append(list, strings.TrimSpace(line))
	}
	return list
}

// A proxy with an admin can run a token that also replaces its code itself
func TestTwoWaysToUpgrade(t *testing.T) {
	const upgrade = "upgradeToAndCall(address,bytes)"
	admin := common.Address{19: 0x40}
	denied := fakechain.Revert("Ownable: caller is not the owner")
	byAdmin := "confirmed proxy_admin " + admin.Hex()
	pass := func(who ...common.Address) func(common.Address, []byte) collect.CallResult {
		return func(from common.Address, _ []byte) collect.CallResult {
			return collect.CallResult{Output: denied, Reverted: !slices.Contains(who, from)}
		}
	}
	for name, c := range map[string]struct {
		owner  common.Address
		inCode bool // the implementation has the function, not only the proxy
		pass   []common.Address
		want   []string
	}{
		"owner of the token":        {boss, true, []common.Address{admin, boss}, []string{byAdmin, "confirmed owner " + boss.Hex()}},
		"nobody known":              {boss, true, []common.Address{admin}, []string{byAdmin, "undetermined"}},
		"the admin is the owner":    {admin, true, []common.Address{admin}, []string{byAdmin}},
		"a function of the proxy":   {boss, false, []common.Address{admin}, []string{byAdmin}},
		"anyone, a forgotten check": {boss, true, []common.Address{admin, boss, detect.Stranger}, []string{byAdmin, "confirmed anyone"}},
	} {
		t.Run(name, func(t *testing.T) {
			k := fakechain.Token()
			k.Set("owner()", fakechain.Address(c.owner))
			k.Func(upgrade, pass(c.pass...))
			k.Code = append(k.Code, 0xf4)
			k.Storage[crypto1967("implementation")] = common.BytesToHash(helper[:])
			k.Storage[crypto1967("admin")] = common.BytesToHash(admin[:])
			chain := chainWith(k)
			chain.Contracts[helper] = owned()
			if c.inCode {
				chain.Contracts[helper].Func(upgrade, nil)
			}
			if got := upgrades(t, chain); !slices.Equal(got, c.want) {
				t.Errorf("got %q, want %q", got, c.want)
			}
		})
	}
}

func delegatedTo(a common.Address) []byte { return append([]byte{0xef, 0x01, 0x00}, a[:]...) }

// The key of an account with EIP-7702 code can replace the code at any time
func TestDelegatedAccounts(t *testing.T) {
	account, logic := common.Address{19: 0x60}, common.Address{19: 0x61}
	mint := func() *fakechain.Contract {
		k := owned()
		k.Func("mint(address,uint256)", fakechain.Only(boss, fakechain.Revert("Ownable: caller is not the owner")))
		return k
	}
	for name, c := range map[string]struct {
		change  func(*fakechain.Chain, *fakechain.Contract)
		pattern string
		want    []string
	}{
		"token": {func(_ *fakechain.Chain, k *fakechain.Contract) { k.Code = delegatedTo(logic) },
			"eip7702-delegation", []string{"confirmed proxy_admin " + tokenAt.Hex()}},
		"target of a clone": {func(c *fakechain.Chain, k *fakechain.Contract) {
			c.Contracts[account] = &fakechain.Contract{Code: delegatedTo(logic)}
			k.Code = slices.Concat(common.FromHex("363d3d373d3d3d363d73"), account[:], common.FromHex("5af43d82803e903d91602b57fd5bf3"))
		}, "eip1167-clone", []string{"confirmed proxy_admin " + account.Hex()}},
		"implementation": {func(c *fakechain.Chain, k *fakechain.Contract) {
			c.Contracts[account] = &fakechain.Contract{Code: delegatedTo(logic)}
			k.Code = []byte{0xf4}
			k.Storage[crypto1967("implementation")] = common.BytesToHash(account[:])
			k.Storage[crypto1967("admin")] = common.BytesToHash(helper[:])
		}, "eip1967-transparent", []string{"confirmed proxy_admin " + account.Hex(), "confirmed proxy_admin " + helper.Hex()}},
	} {
		t.Run(name, func(t *testing.T) {
			k := mint()
			chain := chainWith(k)
			chain.Contracts[logic] = mint()
			c.change(chain, k)
			if got := upgrades(t, chain); !slices.Equal(got, c.want) {
				t.Errorf("got %q, want %q", got, c.want)
			}
			r := run(t, chain)
			if u := r.Upgradeability; u.Status != report.Confirmed || u.Pattern != c.pattern {
				t.Errorf("%+v", u)
			}
			if c := find(t, r, report.Upgrade); c.Via != detect.ByKey || c.Holders[0].Kind != report.EOA || c.Holders[0].DelegatedTo != logic.Hex() {
				t.Errorf("%+v", c)
			}
			if c := find(t, r, report.Mint); !confirmed(c) || c.Holders[0].Address != boss.Hex() {
				t.Errorf("%+v", c)
			}
			if c := find(t, r, report.Pause); c.Status != report.NotFound {
				t.Errorf("%+v", c)
			}
		})
	}
}

func TestManyModules(t *testing.T) {
	module, last := common.Address{19: 0x70}, common.Address{19: 1}
	for name, c := range map[string]struct {
		next common.Address
		more bool
	}{"all": {last, false}, "no list": {common.Address{}, false}, "more": {module, true}} {
		safe := &fakechain.Contract{Calls: map[collect.Selector]func(common.Address, []byte) collect.CallResult{}, Code: []byte{1}}
		safe.Set("getThreshold()", fakechain.Uint(1))
		safe.Set("getOwners()", fakechain.List(helper))
		page := slices.Concat(fakechain.Uint(64), fakechain.Address(c.next), fakechain.Uint(1), fakechain.Address(module))
		safe.Set("getModulesPaginated(address,uint256)", page)
		k := owned()
		k.Func("mint(address,uint256)", fakechain.Only(boss, nil))
		chain := chainWith(k)
		chain.Contracts[boss] = safe
		r := run(t, chain)
		if h := find(t, r, report.Mint).Holders[0]; h.Kind != report.Safe || len(h.Modules) != 1 {
			t.Errorf("%s: %+v", name, h)
		}
		if strings.Contains(strings.Join(r.Limitations, ""), "more modules") != c.more {
			t.Errorf("%s: %q", name, r.Limitations)
		}
	}
}

func TestEndlessAnswers(t *testing.T) {
	for name, size := range map[string]int{"one long answer": 4 << 20, "many answers": 100 << 10} {
		k := owned()
		for _, f := range detect.Known {
			k.Set(f.Signature, make([]byte, size))
		}
		for i := range 64 { // roles add more calls
			h := crypto.Keccak256Hash([]byte(fmt.Sprint(i)))
			k.Logs = append(k.Logs, roleLog(5, h, common.BytesToAddress(h[:])))
		}
		_, err := Inspect(context.Background(), collect.Limit(chainWith(k)), Options{Token: tokenAt})
		if !errors.Is(err, collect.ErrTooMuchData) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := Inspect(context.Background(), collect.Limit(chainWith(owned())), Options{Token: tokenAt}); err != nil {
		t.Error(err)
	}
}
