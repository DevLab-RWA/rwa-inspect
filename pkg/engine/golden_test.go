package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/devlab-rwa/rwa-inspect/internal/tape"
	"github.com/devlab-rwa/rwa-inspect/pkg/collect"
	"github.com/devlab-rwa/rwa-inspect/schema"
	"github.com/ethereum/go-ethereum/common"
)

const golden = "../../testdata/golden"

var goldenTokens = map[string]struct {
	chainID uint64
	token   common.Address
}{
	"usdc":  {1, common.HexToAddress("0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48")},
	"usdt":  {1, common.HexToAddress("0xdac17f958d2ee523a2206206994597c13d831ec7")},
	"buidl": {1, common.HexToAddress("0x7712c34205737192402172409a8f7ccef8aa2aec")},
	"ousg":  {1, common.HexToAddress("0x1b19c19393e2d034d8ff31ff34c81252fcbbee92")},
	"usdy":  {1, common.HexToAddress("0x96f6ef951840721adbf46ac996b59e0235cb985c")},
	"paxg":  {1, common.HexToAddress("0x45804880de22913dafe09f4980848ece6ecbaf78")},
	"ustb":  {1, common.HexToAddress("0x43415eb6ff9db7e26a15b704e7a3edce97d31c4e")},
	// UUPS proxy
	"weeth": {1, common.HexToAddress("0xcd5fe23c85820f7b72d0926fc9b05b43e359b7ee")},
	// ERC-3643 on Base
	"fsbriegcd": {8453, common.HexToAddress("0x7eaf99d8dc12e898110abec0bba05eb1d76abb05")},
}

// node reads the endpoint from RPC_URL_<chain ID>
func node(t *testing.T, chainID uint64) *collect.HTTPBackend {
	t.Helper()
	name := fmt.Sprintf("RPC_URL_%d", chainID)
	url := os.Getenv(name)
	if url == "" {
		t.Skip("set ", name)
	}
	b, err := collect.NewHTTPBackend(url)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestGolden inspects real tokens from saved node answers. RECORD=1 saves them again.
func TestGolden(t *testing.T) {
	for name, g := range goldenTokens {
		t.Run(name, func(t *testing.T) {
			answers, want := filepath.Join(golden, name+".rpc.json"), filepath.Join(golden, name+".report.json")
			opts := Options{Token: g.token, ChainID: g.chainID, Version: "golden"}
			if os.Getenv("RECORD") != "" {
				rec := tape.Record(node(t, g.chainID))
				raw := build(t, rec, opts)
				if err := os.WriteFile(want, raw, 0o644); err != nil {
					t.Fatal(err)
				}
				if err := rec.Save(answers); err != nil {
					t.Fatal(err)
				}
			}
			saved, err := tape.Load(answers)
			if err != nil {
				t.Fatal(err)
			}
			expected, err := os.ReadFile(want)
			if err != nil {
				t.Fatal(err)
			}
			raw := build(t, saved, opts)
			if !bytes.Equal(raw, expected) {
				t.Errorf("the report differs from %s", want)
			}
			checkSchema(t, raw)
		})
	}
}

// TestGoldenLive repeats the saved reports on an archive node
func TestGoldenLive(t *testing.T) {
	if os.Getenv("LIVE") == "" {
		t.Skip("set LIVE=1 and RPC_URL_<chain ID> to compare with an archive node")
	}
	for name, g := range goldenTokens {
		t.Run(name, func(t *testing.T) {
			live := node(t, g.chainID)
			raw, err := os.ReadFile(filepath.Join(golden, name+".report.json"))
			if err != nil {
				t.Fatal(err)
			}
			var want struct{ Subject struct{ Block uint64 } }
			if err := json.Unmarshal(raw, &want); err != nil {
				t.Fatal(err)
			}
			got := build(t, live, Options{Token: g.token, ChainID: g.chainID, Block: &want.Subject.Block, Version: "golden"})
			if !bytes.Equal(got, raw) {
				t.Error("the live report differs; a node with more history can list more holders")
			}
		})
	}
}

func build(t *testing.T, backend collect.Backend, opts Options) []byte {
	t.Helper()
	rep, err := Inspect(context.Background(), backend, opts)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := rep.JSON()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func checkSchema(t *testing.T, raw []byte) {
	t.Helper()
	if err := schema.ValidateReport(raw); err != nil {
		t.Errorf("the report breaks its schema: %v", err)
	}
}
