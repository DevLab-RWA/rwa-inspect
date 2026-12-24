package main

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

const usdc = "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48"

func TestArguments(t *testing.T) {
	existing := filepath.Join(t.TempDir(), "report.json")
	if err := os.WriteFile(existing, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	const rpc = "http://127.0.0.1:1"
	emptySettings(t)
	for name, c := range map[string]struct {
		args []string
		code int
	}{
		"nothing":         {nil, exitUsage},
		"help":            {[]string{"help"}, exitOK},
		"command help":    {[]string{"token", "-h"}, exitOK},
		"version":         {[]string{"version"}, exitOK},
		"unknown command": {[]string{"wallet"}, exitUsage},
		"no address":      {[]string{"token", "--rpc", rpc}, exitUsage},
		"two addresses":   {[]string{"token", usdc, usdc, "--rpc", rpc}, exitUsage},
		"short address":   {[]string{"token", "0x12", "--rpc", rpc}, exitUsage},
		"wrong checksum":  {[]string{"token", strings.Replace(usdc, "A0b", "a0B", 1), "--rpc", rpc}, exitUsage},
		"no rpc":          {[]string{"token", usdc}, exitUsage},
		"bad rpc":         {[]string{"token", usdc, "--rpc", "ws://x"}, exitUsage},
		"bad format":      {[]string{"token", usdc, "--rpc", rpc, "--format", "html"}, exitUsage},
		"bad block":       {[]string{"token", usdc, "--rpc", rpc, "--block", "latest"}, exitUsage},
		"network and rpc": {[]string{"token", usdc, "--rpc", rpc, "--network", "base"}, exitUsage},
		"unknown network": {[]string{"token", usdc, "--network", "moon"}, exitUsage},
		"no key":          {[]string{"token", usdc, "--network", "base"}, exitUsage},
		"unknown flag":    {[]string{"token", usdc, "--key", "1"}, exitUsage},
		"no folder":       {[]string{"token", usdc, "--rpc", rpc, "--out", filepath.Join(filepath.Dir(existing), "none", "a.json")}, exitUsage},
		"file exists":     {[]string{"token", usdc, "--rpc", rpc, "--out", existing}, exitUsage},
	} {
		var stdout, stderr bytes.Buffer
		if code := run(c.args, strings.NewReader(""), &stdout, &stderr); code != c.code {
			t.Errorf("%s: exit %d, %s", name, code, &stderr)
		}
	}
	if raw, _ := os.ReadFile(existing); string(raw) != "keep" {
		t.Error("the existing file was changed")
	}
}

// emptySettings keeps the tests away from the user's own key
func emptySettings(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	for _, name := range []string{"HOME", "XDG_CONFIG_HOME", "AppData"} {
		t.Setenv(name, dir)
	}
	t.Setenv(keyVariable, "")
}

func TestEndpoint(t *testing.T) {
	emptySettings(t)
	const node = "https://node.example/token"
	if _, err := (settings{InfuraKey: "saved", Nodes: map[uint64]string{10: node, 100: node}}).save(); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		variable, network, url string
		chainID                uint64
	}{
		{"", "base", "https://base-mainnet.infura.io/v3/saved", 8453},
		{"", "optimism", node, 10},
		{"", "100", node, 100},
		{" abc123 ", "optimism", "https://optimism-mainnet.infura.io/v3/abc123", 10},
		{"abc123", "8453", "https://base-mainnet.infura.io/v3/abc123", 8453},
		{"abc123", "100", node, 100},
	} {
		t.Setenv(keyVariable, c.variable)
		if url, id, err := endpoint(c.network); err != nil || url != c.url || id != c.chainID {
			t.Errorf("%+v: %s, %d, %v", c, url, id, err)
		}
	}
	t.Setenv(keyVariable, "https://mainnet.infura.io/v3/abc123")
	for _, network := range []string{"base", "101"} {
		if _, _, err := endpoint(network); err == nil || strings.Contains(err.Error(), "abc123") {
			t.Error(err)
		}
	}
}

func TestSetup(t *testing.T) {
	emptySettings(t)
	status := http.StatusOK
	node := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		io.WriteString(w, `{"result":"0x7a69"}`)
	}))
	defer node.Close()
	try := func(answer string) (int, string) {
		var out bytes.Buffer
		return run([]string{"setup"}, strings.NewReader(answer), &out, &out), out.String()
	}

	for _, answer := range []string{"", "\n", "my key\n", "abc/def+secret=\n", "ws://node.example/secret\n"} {
		if code, out := try(answer); code != exitUsage || strings.Contains(out, "secret") {
			t.Errorf("%q: exit %d, %s", answer, code, out)
		}
	}
	status = http.StatusPaymentRequired
	if code, out := try(node.URL + "/secret\n"); code != exitFailed || strings.Contains(out, "secret") {
		t.Errorf("exit %d, %s", code, out)
	}
	path, err := settingsPath()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); err == nil {
		t.Fatal("a node that failed was saved")
	}

	status = http.StatusOK
	if code, out := try("  " + node.URL + "/secret  \r\n"); code != exitOK || strings.Contains(out, "secret") || !strings.Contains(out, "--network 31337") {
		t.Fatalf("exit %d, %s", code, out)
	}
	if url, _, err := endpoint("31337"); err != nil || url != node.URL+"/secret" {
		t.Error(url, err)
	}
	if info, err := os.Stat(path); err != nil || runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Error(info, err)
	}

	if err := os.WriteFile(path, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _ := try(node.URL); code != exitFailed {
		t.Errorf("damaged settings: exit %d", code)
	}
}

type transport func(*http.Request) (*http.Response, error)

func (f transport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestSetupKeys(t *testing.T) {
	emptySettings(t)
	old := http.DefaultTransport
	defer func() { http.DefaultTransport = old }()
	http.DefaultTransport = transport(func(r *http.Request) (*http.Response, error) {
		id := map[string]string{"base-mainnet.infura.io": "0x2105", "scroll-mainnet.infura.io": "0x82750"}[r.URL.Host]
		if id == "" {
			id = "0x1"
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{"result":"` + id + `"}`))}, nil
	})
	for _, c := range []struct{ answer, network, url string }{
		{"https://node.example/old", "ethereum", "https://node.example/old"},
		{"newkey", "ethereum", "https://mainnet.infura.io/v3/newkey"},
		{"https://scroll-mainnet.infura.io/v3/other", "534352", "https://scroll-mainnet.infura.io/v3/other"},
		{"https://base-mainnet.infura.io/v3/third", "base", "https://base-mainnet.infura.io/v3/third"},
	} {
		var out bytes.Buffer
		if code := run([]string{"setup"}, strings.NewReader(c.answer+"\n"), &out, &out); code != exitOK || !strings.HasSuffix(out.String(), "--network "+c.network+"\n") {
			t.Errorf("exit %d, %s", code, &out)
		}
		if url, _, err := endpoint(c.network); err != nil || url != c.url {
			t.Errorf("%s: %s, %v", c.network, url, err)
		}
	}
}

func TestSetupKeepsOtherNodes(t *testing.T) {
	emptySettings(t)
	old := http.DefaultTransport
	defer func() { http.DefaultTransport = old }()
	http.DefaultTransport = transport(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{"result":"0x2105"}`))}, nil
	})
	const node = "https://node.example/a"
	if _, err := (settings{Nodes: map[uint64]string{1: node, 8453: node}}).save(); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if code := run([]string{"setup"}, strings.NewReader("https://base-mainnet.infura.io/v3/key\n"), &out, &out); code != exitOK || !strings.Contains(out.String(), "saved node for: base\n") {
		t.Fatal(code, &out)
	}
	if url, _, err := endpoint("ethereum"); err != nil || url != node {
		t.Error(url, err)
	}
}
