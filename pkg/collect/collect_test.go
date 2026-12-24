package collect

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
)

func serve(t *testing.T, answers ...string) (*HTTPBackend, *int) {
	t.Helper()
	n := 0
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if !json.Valid(body) {
			t.Errorf("invalid request %s", body)
		}
		answer := answers[min(n, len(answers)-1)]
		n++
		if code, rest, ok := strings.Cut(answer, "!"); ok {
			if status, err := strconv.Atoi(code); err == nil {
				w.WriteHeader(status)
				answer = rest
			}
		}
		io.WriteString(w, answer)
	}))
	t.Cleanup(s.Close)
	b, err := NewHTTPBackend(s.URL + "/secret-key")
	if err != nil {
		t.Fatal(err)
	}
	b.pause = 10
	return b, &n
}

func TestCallReverts(t *testing.T) {
	for name, c := range map[string]struct {
		answer string
		data   string
		fails  bool
	}{
		"data":              {`{"error":{"code":3,"message":"execution reverted","data":"0x82b42900"}}`, "0x82b42900", false},
		"nested data":       {`{"error":{"code":-32015,"message":"VM execution error.","data":{"data":"0x82b42900"}}}`, "0x82b42900", false},
		"prefixed data":     {`{"error":{"code":-32015,"message":"reverted","data":"Reverted 0x82b42900"}}`, "0x82b42900", false},
		"no data":           {`{"error":{"code":-32000,"message":"execution reverted"}}`, "0x", false},
		"invalid opcode":    {`{"error":{"code":-32000,"message":"invalid opcode: INVALID"}}`, "0x", false},
		"node has no state": {`{"error":{"code":-32000,"message":"missing trie node"}}`, "", true},
		"not JSON":          {"<html>", "", true},
		"no result":         {"{}", "", true},
	} {
		b, _ := serve(t, c.answer)
		res, err := b.Call(context.Background(), common.Address{}, common.Address{}, []byte{1, 2, 3, 4}, 1)
		if (err != nil) != c.fails {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if err == nil && (!res.Reverted || common.Bytes2Hex(res.Output) != strings.TrimPrefix(c.data, "0x")) {
			t.Errorf("%s: %+v", name, res)
		}
	}
}

func TestRetries(t *testing.T) {
	const ok = `{"result":"0x1"}`
	for name, c := range map[string]struct {
		answers  []string
		requests int
		fails    bool
	}{
		"status 429":   {[]string{"429!slow down", ok}, 2, false},
		"rate limit":   {[]string{`{"error":{"code":15,"message":"rate limit"}}`, ok}, 2, false},
		"429 in JSON":  {[]string{`429!{"message":"slow down"}`, ok}, 2, false},
		"lagging node": {[]string{`{"error":{"code":-32000,"message":"historical state ab is not available"}}`, ok}, 2, false},
		"no old state": {[]string{`{"error":{"code":-32000,"message":"missing trie node ab"}}`}, stateAttempts, true},
		"gives up":     {[]string{"429!"}, attempts, true},
		"daily limit":  {[]string{"402!{}", ok}, 1, true},
		"refused key":  {[]string{"401!account disabled", ok}, 1, true},
		"slow query":   {[]string{`{"error":{"code":-32005,"message":"query timeout exceeded"}}`, ok}, 1, true},
		"real failure": {[]string{`{"error":{"code":-32601,"message":"no such method"}}`, ok}, 1, true},
	} {
		b, n := serve(t, c.answers...)
		_, err := b.ChainID(context.Background())
		if (err != nil) != c.fails || *n != c.requests {
			t.Errorf("%s: %d requests, %v", name, *n, err)
		}
	}
}

func TestEndpointStaysPrivate(t *testing.T) {
	b, err := NewHTTPBackend("http://127.0.0.1:1/secret-key")
	if err != nil {
		t.Fatal(err)
	}
	b.pause = 1
	if _, err := b.ChainID(context.Background()); err == nil || strings.Contains(err.Error(), "secret-key") {
		t.Error(err)
	}
	for _, s := range []string{"", "localhost:8545", "ws://localhost", "file:///etc/passwd", "http://secret-key\x7f"} {
		if _, err := NewHTTPBackend(s); err == nil || strings.Contains(err.Error(), "secret-key") {
			t.Errorf("%q: %v", s, err)
		}
	}
}

func TestDecode(t *testing.T) {
	if s, ok := AsString(common.RightPadBytes([]byte("MKR"), 32)); !ok || s != "MKR" {
		t.Error(s)
	}
	if s, ok := AsString(Pack("", []byte("a\xffb"))[4:]); !ok || s != "a\xef\xbf\xbdb" {
		t.Errorf("%q", s)
	}
	a := common.Address{1}
	if list, ok := AsAddresses(Pack("", []common.Address{a, {}})[4:], 0); !ok || len(list) != 2 || list[0] != a {
		t.Error(list)
	}
	dirty := common.LeftPadBytes(a[:], 32)
	dirty[0] = 1
	if _, ok := AsAddress(dirty); ok {
		t.Error("dirty upper bytes must be rejected")
	}
	if _, ok := AsBool(Pack("", uint64(2))[4:]); ok {
		t.Error("2 is not a bool")
	}
}

func TestSlowsDown(t *testing.T) {
	b, _ := serve(t, "429!", `{"result":"0x1"}`)
	if _, err := b.ChainID(context.Background()); err != nil || b.gap == 0 {
		t.Error(b.gap, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	b.gap = time.Hour
	if _, err := b.ChainID(ctx); !errors.Is(err, context.Canceled) {
		t.Error(err)
	}
}

func TestRateLimitInRevert(t *testing.T) {
	b, n := serve(t, `{"error":{"code":3,"message":"execution reverted: rate limit hit","data":"0x"}}`)
	if res, err := b.Call(context.Background(), common.Address{}, common.Address{}, []byte{1, 2, 3, 4}, 1); err != nil || !res.Reverted || *n != 1 {
		t.Error(res, err, *n)
	}
}

func TestLongLogRanges(t *testing.T) {
	for name, refuse := range map[string]func(http.ResponseWriter){
		"limit exceeded": func(w http.ResponseWriter) { io.WriteString(w, `{"error":{"code":-32005,"message":"limit exceeded"}}`) },
		"slow":           func(http.ResponseWriter) { time.Sleep(100 * time.Millisecond) },
		"status 504":     func(w http.ResponseWriter) { w.WriteHeader(http.StatusGatewayTimeout) },
	} {
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var q struct {
				Method string
				Params []json.RawMessage
			}
			var p struct{ FromBlock, ToBlock hexutil.Uint64 }
			if err := json.NewDecoder(r.Body).Decode(&q); err != nil {
				t.Error(err)
			}
			if q.Method != "eth_getLogs" {
				io.WriteString(w, `{"error":{"code":-32000,"message":"no"}}`)
			} else if err := json.Unmarshal(q.Params[0], &p); err != nil {
				t.Error(err)
			} else if p.ToBlock-p.FromBlock >= 5000 {
				refuse(w)
			} else {
				io.WriteString(w, `{"result":[]}`)
			}
		}))
		b, err := NewHTTPBackend(s.URL)
		if err != nil {
			t.Fatal(err)
		}
		b.pause, b.client.Timeout = 1, 50*time.Millisecond
		if _, ok := NewReader(context.Background(), b, 20000).Logs(common.Address{1}, "A()"); !ok {
			t.Error(name)
		}
		s.Close()
	}
}

func TestRedirectIsNotFollowed(t *testing.T) {
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("another server was contacted") }))
	defer other.Close()
	node := httptest.NewServer(http.RedirectHandler(other.URL, http.StatusTemporaryRedirect))
	defer node.Close()
	b, err := NewHTTPBackend(node.URL + "/secret-key")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.ChainID(context.Background()); err == nil || !strings.Contains(err.Error(), "redirects") {
		t.Error(err)
	}
}
