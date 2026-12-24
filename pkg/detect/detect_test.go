package detect

import (
	"bytes"
	"testing"

	"github.com/devlab-rwa/rwa-inspect/pkg/collect"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
)

// The values are from the text of ERC-1967
func TestSlots(t *testing.T) {
	for label, want := range map[string]string{
		"eip1967.proxy.implementation": "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc",
		"eip1967.proxy.admin":          "0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103",
		"eip1967.proxy.beacon":         "0xa3f0ad74e5423aebfd80d3ef4346578335a9a72aeaee59ff6cb3582b35133d50",
	} {
		if got := eip1967(label).Hex(); got != want {
			t.Errorf("%s: %s", label, got)
		}
	}
}

func TestInterfaceID(t *testing.T) {
	var id collect.Selector
	for _, s := range []string{"canSend(address)", "canReceive(address)", "canTransfer(address,address,uint256)", "getFrozenTokens(address)",
		"setFrozenTokens(address,uint256)", "forcedTransfer(address,address,uint256)"} {
		for i, b := range collect.SelectorOf(s) {
			id[i] ^= b
		}
	}
	if id.String() != "0x3edbb4c4" {
		t.Error(id)
	}
}

// The IPFS hash has the byte 0xf4
const metadata = "a2646970667358221220f4ababababababababababababababababababababababababababababababab64736f6c63430800140033"

func TestFunctions(t *testing.T) {
	for name, c := range map[string]struct {
		code string
		want []string
	}{
		"solidity":                    {"8063a9059cbb1461002a57", []string{"0xa9059cbb"}},
		"leading zero":                {"8062fdd58e1461002a57", []string{"0x00fdd58e"}},
		"via-ir":                      {"63a9059cbb0361002a57", []string{"0xa9059cbb"}},
		"vyper":                       {"63a9059cbb81141561002a57", []string{"0xa9059cbb"}},
		"search step, not a function": {"8063a9059cbb1161002a57", nil},
		"constant":                    {"63a9059cbb60e01b", nil},
		"inside push data":            {"6a8063a9059cbb1461002a57", nil},
		"cut push":                    {"63a905", nil},
		"metadata":                    {"00" + metadata, nil},
		"after a stop":                {"005b8063a9059cbb1461002a57", []string{"0xa9059cbb"}},
	} {
		got := Functions(common.FromHex(c.code))
		if len(got) != len(c.want) {
			t.Errorf("%s: %v", name, got)
		}
		for _, w := range c.want {
			if !got[collect.Selector(common.FromHex(w))] {
				t.Errorf("%s: no %s in %v", name, w, got)
			}
		}
	}
}

func TestDelegates(t *testing.T) {
	for code, want := range map[string]bool{"f4": true, "f2": true, "60f4": false, "00f4": false, "005bf4": true, "": false,
		"00" + metadata: false, "6001" + metadata: true} {
		if Delegates(common.FromHex(code)) != want {
			t.Error(code)
		}
	}
}

func facetData(selectors ...collect.Selector) []byte {
	word := func(n uint64) []byte { return collect.Pack("", n)[4:] }
	out := bytes.Join([][]byte{word(32), word(1), word(32), word(7), word(64), word(uint64(len(selectors)))}, nil)
	for _, s := range selectors {
		out = append(out, common.RightPadBytes(s[:], 32)...)
	}
	return out
}

func TestFacets(t *testing.T) {
	a, b := collect.SelectorOf("a()"), collect.SelectorOf("b()")
	got := facetSelectors(facetData(a, b))
	if len(got) != 2 || !got[a] || !got[b] {
		t.Error(got)
	}
	if facetSelectors(facetData(a, b)[:200]) != nil {
		t.Error("cut data must be rejected")
	}
}

func TestReadDenial(t *testing.T) {
	role := crypto.Keccak256Hash([]byte("X"))
	text := func(s string) []byte { return collect.Pack("Error(string)", []byte(s)) }
	for name, c := range map[string]struct {
		out    []byte
		access bool
		role   bool
	}{
		"role error":   {collect.Pack("AccessControlUnauthorizedAccount(address,bytes32)", account, role), true, true},
		"role text":    {text("AccessControl: account 0x00 is missing role " + role.Hex()), true, true},
		"owner":        {collect.Pack("OwnableUnauthorizedAccount(address)", account), true, false},
		"minter":       {text("FiatToken: caller is not a minter"), true, false},
		"agent":        {text("AgentRole: caller does not have the Agent role"), true, false},
		"not verified": {text("caller is not verified"), false, false},
		"balance":      {collect.Pack("ERC20InsufficientBalance(address,uint256,uint256)", account, zero, one), false, false},
		"empty":        {nil, false, false},
		"cut":          {collect.Pack("AccessControlUnauthorizedAccount(address,bytes32)", account, role)[:40], false, false},
	} {
		d := readDenial(c.out)
		if d.access != c.access || (d.role != nil) != c.role || d.role != nil && *d.role != role {
			t.Errorf("%s: %+v", name, d)
		}
	}
}

func FuzzDecode(f *testing.F) {
	f.Add(facetData(collect.SelectorOf("a()")))
	f.Add(collect.Pack("", []common.Address{account})[4:])
	f.Fuzz(func(t *testing.T, raw []byte) {
		facetSelectors(raw)
		readDenial(raw)
		Functions(raw)
		Delegates(raw)
		collect.AsString(raw)
		collect.AsAddresses(raw, 0)
		collect.AsAddresses(raw, 1)
	})
}

func TestForwards(t *testing.T) {
	for code, want := range map[string]bool{
		"365f80375f80365f545af4": true,
		"363d3d37f4":             true,
		"366000604051375af4":     true,
		"365f8037":               false,
		"80368337f4":             false, // fills memory with zeros
	} {
		if Forwards(common.FromHex(code)) != want {
			t.Error(code)
		}
	}
}
