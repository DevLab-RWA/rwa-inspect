package collect

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
)

const (
	maxResponseBytes = 16 << 20
	attempts         = 7
	stateAttempts    = 3
	logAttempts      = 2
)

// HTTPBackend is a read-only JSON-RPC client. Its errors never contain the endpoint URL,
// which often holds an API key.
type HTTPBackend struct {
	endpoint string
	client   *http.Client
	pause    time.Duration // before the first repeat
	gap      time.Duration // between requests; grows while the node limits them
	last     time.Time
}

// NewHTTPBackend accepts http and https endpoints
func NewHTTPBackend(endpoint string) (*HTTPBackend, error) {
	u, err := url.Parse(endpoint)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, errors.New("the RPC endpoint must be an http or https URL")
	}
	return &HTTPBackend{endpoint: endpoint, client: &http.Client{Timeout: 30 * time.Second, CheckRedirect: noRedirect}, pause: 500 * time.Millisecond}, nil
}

// A redirect would show the key to another server
func noRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

func (b *HTTPBackend) ChainID(ctx context.Context) (uint64, error) {
	var out hexutil.Uint64
	err := b.request(ctx, &out, "eth_chainId")
	return uint64(out), err
}

func (b *HTTPBackend) Header(ctx context.Context, block string) (Header, error) {
	var out *struct {
		Number *hexutil.Uint64 `json:"number"`
		Hash   *common.Hash    `json:"hash"`
		Time   *hexutil.Uint64 `json:"timestamp"`
	}
	if err := b.request(ctx, &out, "eth_getBlockByNumber", block, false); err != nil {
		return Header{}, err
	}
	if out == nil || out.Number == nil || out.Hash == nil || out.Time == nil {
		return Header{}, fmt.Errorf("the node has no block %s", block)
	}
	return Header{uint64(*out.Number), *out.Hash, uint64(*out.Time)}, nil
}

func (b *HTTPBackend) Code(ctx context.Context, account common.Address, block uint64) ([]byte, error) {
	var out hexutil.Bytes
	err := b.request(ctx, &out, "eth_getCode", account, hexutil.Uint64(block))
	return out, err
}

func (b *HTTPBackend) Storage(ctx context.Context, account common.Address, slot common.Hash, block uint64) (common.Hash, error) {
	var out hexutil.Bytes
	if err := b.request(ctx, &out, "eth_getStorageAt", account, slot, hexutil.Uint64(block)); err != nil {
		return common.Hash{}, err
	}
	return common.BytesToHash(out), nil
}

func (b *HTTPBackend) Call(ctx context.Context, from, to common.Address, data []byte, block uint64) (CallResult, error) {
	var out hexutil.Bytes
	err := b.request(ctx, &out, "eth_call", map[string]any{"from": from, "to": to, "data": hexutil.Bytes(data)}, hexutil.Uint64(block))
	var e *rpcError
	if errors.As(err, &e) && e.reverted() {
		return CallResult{e.revertData(), true}, nil
	}
	return CallResult{Output: out}, err
}

func (b *HTTPBackend) Logs(ctx context.Context, account common.Address, topics []common.Hash, from, to uint64) ([]Log, error) {
	var out []struct {
		Topics []common.Hash  `json:"topics"`
		Data   hexutil.Bytes  `json:"data"`
		Block  hexutil.Uint64 `json:"blockNumber"`
		Index  hexutil.Uint64 `json:"logIndex"`
	}
	err := b.request(ctx, &out, "eth_getLogs", map[string]any{"address": account, "topics": []any{topics},
		"fromBlock": hexutil.Uint64(from), "toBlock": hexutil.Uint64(to)})
	var e *rpcError
	var t temporaryError
	if errors.As(err, &e) || errors.As(err, &t) && !errors.Is(err, errTooFast) && ctx.Err() == nil || errors.Is(err, errTooLong) {
		return nil, ErrTooManyLogs // nodes have no common code for this and some just do not answer in time
	} else if err != nil {
		return nil, err
	}
	list := make([]Log, len(out))
	for i, l := range out {
		list[i] = Log{l.Topics, l.Data, uint64(l.Block), uint64(l.Index)}
	}
	return list, nil
}

type rpcError struct {
	Code    int             `json:"code"`
	Message string          `json:"message"`
	Data    json.RawMessage `json:"data"`
}

func (e *rpcError) Error() string {
	return fmt.Sprintf("the node returned error %d: %.200q", e.Code, e.Message)
}

func (e *rpcError) message() string { return strings.ToLower(e.Message) }

// reverted tells a contract failure from a node failure
func (e *rpcError) reverted() bool {
	for _, s := range []string{"revert", "invalid opcode", "stack underflow", "stack overflow", "invalid jump", "out of gas", "vm execution error", "write protection"} {
		if strings.Contains(e.message(), s) {
			return true
		}
	}
	return e.Code == 3
}

var hexData = regexp.MustCompile(`0x[0-9a-fA-F]*`)

// revertData finds the data in a string or in a nested object
func (e *rpcError) revertData() []byte {
	data, err := hexutil.Decode(hexData.FindString(string(e.Data)))
	if err != nil {
		return nil
	}
	return data
}

func (e *rpcError) limited(method string) bool {
	for _, s := range []string{"rate limit", "too many requests", "request limit", "requests per"} {
		if strings.Contains(e.message(), s) {
			return true
		}
	}
	// For events -32005 often means that the range is too long
	return e.Code == 429 || e.Code == -32005 && method != "eth_getLogs" && !strings.Contains(e.message(), "timeout")
}

type temporaryError struct{ error }

var errTooLong = fmt.Errorf("the response exceeds %d bytes", maxResponseBytes)

func (e temporaryError) Unwrap() error { return e.error }

var errTooFast = errors.New("the node limits how often it can be asked; try again later")

// errNoState can be passing: one of the machines behind a service lags
var errNoState = errors.New("the node does not have the state of this block; try again or use an archive node")

func wait(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(d):
		return nil
	}
}

func (b *HTTPBackend) request(ctx context.Context, out any, method string, params ...any) error {
	if params == nil {
		params = []any{}
	}
	body, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
	if err != nil {
		return err
	}
	pause := b.pause
	for n := 1; ; n++ {
		if err := wait(ctx, time.Until(b.last.Add(b.gap))); err != nil {
			return fmt.Errorf("%s: %w", method, err)
		}
		b.last = time.Now()
		err = b.send(ctx, out, method, body)
		var t temporaryError
		if err == nil {
			b.gap -= b.gap / 4
			return nil
		}
		if n == attempts || !errors.As(err, &t) || errors.Is(err, errNoState) && n == stateAttempts ||
			method == "eth_getLogs" && !errors.Is(err, errTooFast) && n == logAttempts {
			return fmt.Errorf("%s: %w", method, err)
		}
		if errors.Is(t, errTooFast) {
			b.gap = min(b.gap+b.pause/5, 8*b.pause)
		}
		if err := wait(ctx, pause); err != nil {
			return fmt.Errorf("%s: %w", method, err)
		}
		pause *= 2
	}
}

func (b *HTTPBackend) send(ctx context.Context, out any, method string, body []byte) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, b.endpoint, bytes.NewReader(body))
	if err != nil {
		return errors.New("invalid RPC endpoint")
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := b.client.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err // drops the URL
		}
		return temporaryError{fmt.Errorf("no answer from the node, check your internet connection: %w", err)}
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return temporaryError{errors.New("the response was cut off")}
	}
	if len(raw) > maxResponseBytes {
		return errTooLong
	}

	switch resp.StatusCode {
	case http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther, http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
		return errors.New("the node redirects to another address; check that the address is complete and starts with https")
	case http.StatusPaymentRequired:
		return errors.New("the limit of your RPC plan is used up; try again later")
	case http.StatusTooManyRequests:
		return temporaryError{errTooFast}
	}

	var reply struct {
		Result json.RawMessage `json:"result"`
		Error  *rpcError       `json:"error"`
	}
	if err := json.Unmarshal(raw, &reply); err != nil {
		if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
			return errors.New("the RPC service refused access; check the key")
		}
		err = fmt.Errorf("HTTP status %d, the response is not JSON-RPC", resp.StatusCode)
		if resp.StatusCode >= 500 {
			return temporaryError{err}
		}
		return err
	}
	if reply.Error != nil {
		if reply.Error.reverted() {
			return reply.Error
		}
		if reply.Error.limited(method) {
			return temporaryError{errTooFast}
		}
		if m := reply.Error.message(); strings.Contains(m, "historical state") || strings.Contains(m, "missing trie node") || strings.Contains(m, "header not found") {
			return temporaryError{errNoState}
		}
		return reply.Error
	}
	if len(reply.Result) == 0 {
		return fmt.Errorf("HTTP status %d without a result", resp.StatusCode)
	}
	if err := json.Unmarshal(reply.Result, out); err != nil {
		return errors.New("unexpected result type")
	}
	return nil
}
