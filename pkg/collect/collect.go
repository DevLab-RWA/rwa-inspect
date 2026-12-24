// Package collect reads the chain at one block and keeps every read as evidence
package collect

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/devlab-rwa/rwa-inspect/pkg/report"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/crypto"
)

// Header is the part of a block the report needs
type Header struct {
	Number uint64
	Hash   common.Hash
	Time   uint64
}

// CallResult is the outcome of eth_call. A revert is a result, not an error.
type CallResult struct {
	Output   []byte
	Reverted bool
}

// Log is one event
type Log struct {
	Topics []common.Hash
	Data   []byte
	Block  uint64
	Index  uint64
}

// Backend reads a node. HTTPBackend implements it.
type Backend interface {
	ChainID(ctx context.Context) (uint64, error)
	// Header takes a hex number or a tag such as "finalized"
	Header(ctx context.Context, block string) (Header, error)
	Code(ctx context.Context, account common.Address, block uint64) ([]byte, error)
	Storage(ctx context.Context, account common.Address, slot common.Hash, block uint64) (common.Hash, error)
	Call(ctx context.Context, from, to common.Address, data []byte, block uint64) (CallResult, error)
	// Logs returns events whose first topic is one of topics
	Logs(ctx context.Context, account common.Address, topics []common.Hash, from, to uint64) ([]Log, error)
}

// ErrTooManyLogs tells the reader to ask for a shorter range
var ErrTooManyLogs = errors.New("the log range is too large")

// Reader makes every read at one block. The first node failure stops it: later reads
// return nothing and Err reports the failure.
type Reader struct {
	ctx     context.Context
	backend Backend
	block   uint64
	err     error
	calls   map[string]Reply
	codes   map[common.Address][]byte
	logs    map[string]logReply
	// LogRequests and LogTime limit the reading of long event histories. 0 is no time limit.
	LogRequests uint64
	LogTime     time.Duration
	logTime     time.Duration // spent
	// Progress is told how many blocks of a long history are read
	Progress func(account common.Address, read, total uint64)
}

type logReply struct {
	list []Log
	ok   bool
}

func NewReader(ctx context.Context, backend Backend, block uint64) *Reader {
	return &Reader{ctx: ctx, backend: backend, block: block, calls: map[string]Reply{},
		codes: map[common.Address][]byte{}, logs: map[string]logReply{}, LogRequests: maxLogRequests, LogTime: maxLogTime}
}

// Err is the first node failure
func (r *Reader) Err() error { return r.err }

// Reply is a call with its evidence
type Reply struct {
	CallResult
	Evidence report.Evidence
}

// OK means the call returned
func (r Reply) OK() bool { return !r.Reverted }

// Call calls from the zero address
func (r *Reader) Call(to common.Address, signature string, args ...any) Reply {
	return r.CallFrom(common.Address{}, to, Pack(signature, args...))
}

// CallFrom runs a read-only call as any sender
func (r *Reader) CallFrom(from, to common.Address, data []byte) Reply {
	key := string(from[:]) + string(to[:]) + string(data)
	if reply, ok := r.calls[key]; ok {
		return reply
	}
	if r.err != nil {
		return Reply{CallResult: CallResult{Reverted: true}}
	}
	res, err := r.backend.Call(r.ctx, from, to, data, r.block)
	if err != nil {
		r.err = err
		return Reply{CallResult: CallResult{Reverted: true}}
	}
	reply := Reply{res, report.Evidence{Kind: "call", To: to.Hex(), Input: hexutil.Encode(data),
		Output: hexutil.Encode(res.Output), Reverted: res.Reverted, Block: r.block}}
	if from != (common.Address{}) {
		reply.Evidence.From = from.Hex()
	}
	r.calls[key] = reply
	return reply
}

// Address calls a getter without arguments that returns an address
func (r *Reader) Address(to common.Address, signature string) (common.Address, report.Evidence, bool) {
	reply := r.Call(to, signature)
	if !reply.OK() {
		return common.Address{}, reply.Evidence, false
	}
	a, ok := AsAddress(reply.Output)
	return a, reply.Evidence, ok
}

// Code returns the runtime code
func (r *Reader) Code(account common.Address) ([]byte, report.Evidence) {
	code, ok := r.codes[account]
	if !ok && r.err == nil {
		if code, r.err = r.backend.Code(r.ctx, account, r.block); r.err == nil {
			r.codes[account] = code
		}
	}
	return code, report.Evidence{Kind: "code", To: account.Hex(), Input: "0x", Output: crypto.Keccak256Hash(code).Hex(), Block: r.block}
}

// Storage reads one slot
func (r *Reader) Storage(account common.Address, slot common.Hash) (common.Hash, report.Evidence) {
	var value common.Hash
	if r.err == nil {
		value, r.err = r.backend.Storage(r.ctx, account, slot, r.block)
	}
	return value, report.Evidence{Kind: "storage", To: account.Hex(), Input: slot.Hex(), Output: value.Hex(), Block: r.block}
}

const (
	maxLogRequests = 600
	maxLogTime     = time.Minute
)

// Logs returns all events of an account up to the block. It is false when the node does not
// give the whole history; that does not stop the reader.
func (r *Reader) Logs(account common.Address, signatures ...string) ([]Log, bool) {
	key := account.Hex() + fmt.Sprint(signatures)
	if reply, ok := r.logs[key]; ok {
		return reply.list, reply.ok
	}
	if r.err != nil {
		return nil, false
	}
	topics := make([]common.Hash, len(signatures))
	for i, s := range signatures {
		topics[i] = crypto.Keccak256Hash([]byte(s))
	}
	list, ok := r.history(account, topics)
	sort.SliceStable(list, func(i, j int) bool {
		if list[i].Block != list[j].Block {
			return list[i].Block < list[j].Block
		}
		return list[i].Index < list[j].Index
	})
	if !ok {
		list = nil
	}
	r.logs[key] = logReply{list, ok}
	return list, ok
}

// history reads backwards in ranges the node accepts. It stops early when the rest would take too
// many requests.
func (r *Reader) history(account common.Address, topics []common.Hash) ([]Log, bool) {
	all, err := r.backend.Logs(r.ctx, account, topics, 0, r.block)
	if err == nil {
		return all, true
	} else if !errors.Is(err, ErrTooManyLogs) {
		return nil, false
	}
	spent, start := r.logTime, time.Now()
	defer func() { r.logTime = spent + time.Since(start) }()
	first := r.created(account)
	total := r.block + 1 - first
	left, size := total, total // blocks still to read and blocks per request
	for budget := r.LogRequests; left > 0; budget-- {
		if budget == 0 || r.ctx.Err() != nil || r.LogTime != 0 && spent+time.Since(start) > r.LogTime {
			return nil, false
		}
		size = min(size, left)
		list, err := r.backend.Logs(r.ctx, account, topics, first+left-size, first+left-1)
		switch {
		case err == nil:
			all = append(all, list...)
			if left -= size; left/size >= budget {
				return nil, false
			}
			if r.Progress != nil {
				r.Progress(account, total-left, total)
			}
		case errors.Is(err, ErrTooManyLogs) && size > 1:
			size = shorter(size)
		default:
			return nil, false
		}
	}
	return all, true
}

// shorter is the next round number below n: nodes limit ranges to 10000, 5000, 2000 and so on
func shorter(n uint64) uint64 {
	unit := uint64(1)
	for unit*10 < n {
		unit *= 10
	}
	switch {
	case n > 5*unit:
		return 5 * unit
	case n > 2*unit:
		return 2 * unit
	}
	return unit
}

// created finds the block where the code appeared. It is 0 when the node does not keep old state.
func (r *Reader) created(account common.Address) uint64 {
	without, with := uint64(0), r.block
	for with-without > 1 {
		middle := without + (with-without)/2
		code, err := r.backend.Code(r.ctx, account, middle)
		if err != nil {
			return 0
		}
		if len(code) > 0 {
			with = middle
		} else {
			without = middle
		}
	}
	if without == 0 {
		return 0
	}
	return with
}

// LogEvidence describes one event
func LogEvidence(account common.Address, l Log) report.Evidence {
	input := []byte{}
	for _, t := range l.Topics {
		input = append(input, t[:]...)
	}
	return report.Evidence{Kind: "log", To: account.Hex(), Input: hexutil.Encode(input), Output: hexutil.Encode(l.Data), Block: l.Block}
}
