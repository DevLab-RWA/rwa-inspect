// Package e2e inspects contracts deployed to a local Anvil node
package e2e

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/devlab-rwa/rwa-inspect/pkg/collect"
	"github.com/devlab-rwa/rwa-inspect/pkg/engine"
	"github.com/devlab-rwa/rwa-inspect/pkg/report"
	"github.com/devlab-rwa/rwa-inspect/schema"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
)

// The first Anvil account, which the node signs for
const key = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266"

var (
	listening = regexp.MustCompile("Listening on (127\\.0\\.0\\.1:[0-9]+)")
	deployed  = regexp.MustCompile("Deployed to: (0x[0-9a-fA-F]{40})")
)

func platformDir(t *testing.T) string {
	t.Helper()
	dir, err := filepath.Abs("../../.deps/rwa-platform-evm/contracts")
	if err != nil {
		t.Fatal(err)
	}
	_, err = os.Stat(filepath.Join(dir, "lib", "openzeppelin-contracts"))
	for _, tool := range []string{"anvil", "forge"} {
		if err == nil {
			_, err = exec.LookPath(tool)
		}
	}
	if err != nil {
		if os.Getenv("REQUIRE_E2E") != "" {
			t.Fatal(err)
		}
		t.Skip("run make e2e")
	}
	return dir
}

func startAnvil(t *testing.T, hardfork string) string {
	t.Helper()
	cmd := exec.Command("anvil", "--port", "0", "--chain-id", "31337", "--hardfork", hardfork, "--disable-code-size-limit", "--gas-limit", "1000000000")
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	address := make(chan string, 1)
	go func() {
		for s := bufio.NewScanner(out); s.Scan(); {
			if m := listening.FindStringSubmatch(s.Text()); m != nil {
				address <- m[1]
			}
		}
	}()
	select {
	case a := <-address:
		return "http://" + a
	case <-time.After(30 * time.Second):
		t.Fatal("anvil did not start")
		return ""
	}
}

func forge(t *testing.T, dir string, env []string, args ...string) string {
	t.Helper()
	return tool(t, "forge", dir, env, args...)
}

func tool(t *testing.T, name, dir string, env []string, args ...string) string {
	t.Helper()
	cmd := exec.Command(name, args...)
	cmd.Dir, cmd.Env = dir, append(os.Environ(), env...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%s %s: %v\n%s", name, args[0], err, out)
	}
	return string(out)
}

func inspect(t *testing.T, url string, token common.Address) *report.Report {
	t.Helper()
	backend, err := collect.NewHTTPBackend(url)
	if err != nil {
		t.Fatal(err)
	}
	var first []byte
	var rep *report.Report
	for range 2 {
		rep, err = engine.Inspect(context.Background(), backend, engine.Options{Token: token, ChainID: 31337, Version: "test"})
		if err != nil {
			t.Fatal(err)
		}
		raw, err := rep.JSON()
		if err != nil {
			t.Fatal(err)
		}
		if first != nil && !bytes.Equal(first, raw) {
			t.Error("two runs at one block give different reports")
		}
		first = raw
	}
	if err := schema.ValidateReport(first); err != nil {
		t.Errorf("the report breaks its schema: %v", err)
	}
	return rep
}

// summary is one line per control: status, mechanism, via, holders
func summary(r *report.Report, action report.Action) string {
	var lines []string
	for _, c := range r.Controls {
		if c.Action != action {
			continue
		}
		parts := []string{string(c.Status)}
		if c.Mechanism != "" {
			parts = append(parts, string(c.Mechanism))
		}
		if c.Via != "" {
			parts = append(parts, c.Via)
		}
		for _, h := range c.Holders {
			parts = append(parts, string(h.Kind)+":"+h.Address)
		}
		lines = append(lines, strings.Join(parts, " "))
	}
	return strings.Join(lines, "; ")
}

func expect(t *testing.T, r *report.Report, want map[report.Action]string) {
	t.Helper()
	for action, line := range want {
		if got := summary(r, action); got != line {
			t.Errorf("%s:\n got %s\nwant %s", action, got, line)
		}
	}
}

func standards(r *report.Report) []string {
	var ids []string
	for _, s := range r.Standards {
		if s.Status == report.Confirmed {
			ids = append(ids, s.ID)
		}
	}
	return ids
}

func TestSamples(t *testing.T) {
	platformDir(t) // has the contract libraries
	url := startAnvil(t, "prague")
	out := forge(t, "contracts", nil, "create", "Samples.sol:Samples", "--rpc-url", url, "--broadcast", "--unlocked", "--from", key,
		"--gas-limit", "900000000", "--constructor-args", key)
	m := deployed.FindStringSubmatch(out)
	if m == nil {
		t.Fatal(out)
	}
	samples := common.HexToAddress(m[1])
	backend, err := collect.NewHTTPBackend(url)
	if err != nil {
		t.Fatal(err)
	}
	head, err := backend.Header(context.Background(), "latest")
	if err != nil {
		t.Fatal(err)
	}
	get := func(name string) common.Address {
		t.Helper()
		a, _, ok := collect.NewReader(context.Background(), backend, head.Number).Address(samples, name+"()")
		if !ok {
			t.Fatal("no sample ", name)
		}
		return a
	}
	safe, timelock := get("safe").Hex(), get("timelock").Hex()

	t.Run("ownable", func(t *testing.T) {
		r := inspect(t, url, get("ownable"))
		expect(t, r, map[report.Action]string{
			report.Mint:          "confirmed owner owner() eoa:" + key,
			report.Burn:          "confirmed token_holder",
			report.RoleAdmin:     "confirmed owner owner() eoa:" + key,
			report.Pause:         "not_found",
			report.Freeze:        "not_found",
			report.Upgrade:       "not_found",
			report.AuditorChange: "not_found",
		})
		if !slices.Contains(standards(r), "ownable-2step") || r.Upgradeability.Status != report.NotFound {
			t.Errorf("standards %v, upgradeability %s", standards(r), r.Upgradeability.Status)
		}
	})
	t.Run("renounced owner", func(t *testing.T) {
		expect(t, inspect(t, url, get("renounced")), map[report.Action]string{
			report.Mint: "confirmed owner owner() renounced:0x0000000000000000000000000000000000000000",
		})
	})
	t.Run("roles, paused, no enumeration", func(t *testing.T) {
		r := inspect(t, url, get("roles"))
		hidden := crypto.Keccak256Hash([]byte("a role without a known name")).Hex()
		expect(t, r, map[report.Action]string{
			report.Mint:      "confirmed role MINTER_ROLE safe:" + safe,
			report.Pause:     "confirmed role " + hidden + " eoa:" + key,
			report.Burn:      "confirmed role BURNER_ROLE",
			report.RoleAdmin: "confirmed role DEFAULT_ADMIN_ROLE eoa:" + key,
		})
		h := r.Controls[0].Holders[0]
		if *h.Threshold != 3 || *h.Owners != 5 || len(h.Modules) != 1 {
			t.Errorf("Safe: %+v", h)
		}
	})
	t.Run("open mint and hostile name", func(t *testing.T) {
		r := inspect(t, url, get("open"))
		expect(t, r, map[report.Action]string{report.Mint: "confirmed anyone"})
		var text strings.Builder
		if err := r.Text(&text); err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(text.String(), "Open ?[31m<b>red? (OPN)\n") {
			t.Errorf("%q", text.String()[:40])
		}
	})
	t.Run("rights the tool cannot see", func(t *testing.T) {
		r := inspect(t, url, get("hidden"))
		expect(t, r, map[report.Action]string{report.Mint: "undetermined", report.Freeze: "undetermined"})
		if len(r.UnrecognizedFunctions) != 2 { // feed() and secretPower()
			t.Error(r.UnrecognizedFunctions)
		}
		if len(r.Dependencies) != 1 || r.Dependencies[0].Address != get("feed").Hex() || r.Dependencies[0].AgeSeconds == nil {
			t.Errorf("%+v", r.Dependencies)
		}
	})
	t.Run("transparent proxy behind a timelock", func(t *testing.T) {
		r := inspect(t, url, get("transparent"))
		u := r.Upgradeability
		if u.Pattern != "eip1967-transparent" || u.Implementation != get("ownable").Hex() {
			t.Fatalf("%+v", u)
		}
		owner := u.Admin.Controllers[0]
		if owner.Address != timelock || owner.Kind != report.Timelock || *owner.DelaySeconds != 172800 {
			t.Errorf("%+v", owner)
		}
		if len(owner.Controllers) != 1 || owner.Controllers[0].Address != safe || owner.Controllers[0].Kind != report.Safe {
			t.Errorf("proposers: %+v", owner.Controllers)
		}
		expect(t, r, map[report.Action]string{report.Upgrade: "confirmed proxy_admin proxy admin slot contract:" + u.Admin.Address})
	})
	t.Run("transparent proxy of a token that upgrades itself", func(t *testing.T) {
		token := get("twoWays")
		r := inspect(t, url, token)
		expect(t, r, map[report.Action]string{report.Upgrade: "confirmed proxy_admin proxy admin slot contract:" + r.Upgradeability.Admin.Address +
			"; confirmed owner owner() eoa:" + key})
		// The owner does it without the timelock
		tool(t, "cast", ".", nil, "send", "--rpc-url", url, "--unlocked", "--from", key, token.Hex(), "upgradeToAndCall(address,bytes)", r.Upgradeability.Implementation, "0x")
	})
	t.Run("account with EIP-7702 code", func(t *testing.T) {
		const account = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8" // the second one of Anvil
		code := inspect(t, url, get("uups")).Upgradeability.Implementation
		tool(t, "cast", ".", nil, "send", "--rpc-url", url, "--mnemonic", "test test test test test test test test test test test junk",
			"--mnemonic-index", "1", "--auth", code, account, "setUp(address)", key)
		r := inspect(t, url, common.HexToAddress(account))
		expect(t, r, map[report.Action]string{report.Upgrade: "confirmed proxy_admin key of an account with EIP-7702 code eoa:" + account,
			report.RoleAdmin: "confirmed owner owner() eoa:" + key})
		if u := r.Upgradeability; u.Pattern != "eip7702-delegation" || u.Implementation != code {
			t.Errorf("%+v", u)
		}
	})
	t.Run("other proxies", func(t *testing.T) {
		uups := inspect(t, url, get("uups"))
		expect(t, uups, map[report.Action]string{report.Upgrade: "confirmed owner owner() eoa:" + key})
		beacon := inspect(t, url, get("beacon"))
		expect(t, beacon, map[report.Action]string{report.Upgrade: "confirmed owner owner() safe:" + safe})
		clone := inspect(t, url, get("clone"))
		expect(t, clone, map[report.Action]string{report.Upgrade: "not_found", report.Pause: "not_found"})
		unknown := inspect(t, url, get("unknown"))
		expect(t, unknown, map[report.Action]string{report.Upgrade: "undetermined", report.Mint: "undetermined", report.Freeze: "undetermined"})
		for want, r := range map[string]*report.Report{"eip1967-uups": uups, "eip1967-beacon": beacon, "eip1167-clone": clone, "": unknown} {
			if r.Upgradeability.Pattern != want {
				t.Errorf("pattern %q, want %q", r.Upgradeability.Pattern, want)
			}
		}
	})
	t.Run("ERC-3643 rights", func(t *testing.T) {
		r := inspect(t, url, get("permissioned"))
		agent := "confirmed agent agent eoa:" + key
		expect(t, r, map[report.Action]string{
			report.Mint: agent, report.Burn: agent, report.Freeze: agent, report.ForcedTransfer: agent,
			report.Allowlist: "confirmed owner owner() safe:" + safe + "; " + agent,
			report.RoleAdmin: "confirmed owner owner() safe:" + safe,
		})
		if !slices.Contains(standards(r), "erc-3643") {
			t.Error(standards(r))
		}
	})
	t.Run("not a token", func(t *testing.T) {
		for address, want := range map[common.Address]error{get("safe"): engine.ErrNotToken, {19: 0xEE}: engine.ErrNoContract} {
			if _, err := engine.Inspect(context.Background(), backend, engine.Options{Token: address}); !errors.Is(err, want) {
				t.Errorf("got %v, want %v", err, want)
			}
		}
	})
}

func TestPlatform(t *testing.T) {
	platform := platformDir(t)
	field := func(out, name string) string {
		t.Helper()
		m := regexp.MustCompile("(?m)^ *" + name + " +(0x[0-9a-fA-F]{40})").FindStringSubmatch(out)
		if m == nil {
			t.Fatalf("no %s in\n%s", name, out)
		}
		return m[1]
	}
	const auditor, operator = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8", "0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC"
	for name, delay := range map[string]string{"delayed auditor change": "3600", "immediate auditor change": "0"} {
		t.Run(name, func(t *testing.T) {
			url := startAnvil(t, "cancun")
			out := forge(t, platform, []string{"AUDITOR=" + auditor, "COMPLIANCE_OPERATOR=" + operator, "AUDITOR_CHANGE_DELAY=" + delay},
				"script", "script/Deploy.s.sol:Deploy", "--rpc-url", url, "--broadcast", "--non-interactive", "-vv")
			r := inspect(t, url, common.HexToAddress(field(out, "token")))
			signed := "confirmed auditor_signature auditor signature checked by SupplyController eoa:" + auditor
			admin := "confirmed role DEFAULT_ADMIN_ROLE eoa:" + key
			expect(t, r, map[report.Action]string{
				report.Mint: signed, report.Burn: signed, report.Freeze: admin, report.ForcedTransfer: admin, report.RoleAdmin: admin,
				report.Pause:         "confirmed role PAUSER_ROLE eoa:" + key,
				report.Allowlist:     "confirmed role COMPLIANCE_ROLE eoa:" + operator,
				report.AuditorChange: admin,
				report.Blocklist:     "not_found",
				report.Upgrade:       "not_found",
			})
			for _, id := range []string{"erc-20", "erc-7943", "access-control-default-admin-rules", "devlab-rwa-platform"} {
				if !slices.Contains(standards(r), id) {
					t.Errorf("no %s in %v", id, standards(r))
				}
			}
			if r.Upgradeability.Status != report.NotFound || r.Disclosure.Status != report.NotFound || len(r.UnrecognizedFunctions) != 0 {
				t.Errorf("%s, %s, %v", r.Upgradeability.Status, r.Disclosure.Status, r.UnrecognizedFunctions)
			}
			c := r.Controls[len(r.Controls)-1]
			want := uint64(3600)
			if delay == "0" {
				want = 0
			}
			if c.DelaySeconds == nil || *c.DelaySeconds != want || (c.Reason != "") != (want == 0) {
				t.Errorf("auditor change: %+v", c)
			}
			for _, d := range r.Dependencies {
				if d.Kind == "supply_controller" && d.Address != field(out, "supplyController") {
					t.Error(d.Address)
				}
			}
		})
	}
}
