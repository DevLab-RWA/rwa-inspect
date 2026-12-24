// Package tape records what a node answered and plays it back in tests
package tape

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"

	"github.com/devlab-rwa/rwa-inspect/pkg/collect"
	"github.com/ethereum/go-ethereum/common"
)

type entry struct {
	Value json.RawMessage `json:"value,omitempty"`
	Error string          `json:"error,omitempty"`
}

// Tape is a collect.Backend over saved answers. With a live backend it records.
type Tape struct {
	live    collect.Backend
	entries map[string]entry
}

func Record(live collect.Backend) *Tape { return &Tape{live, map[string]entry{}} }

func Load(path string) (*Tape, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	t := &Tape{}
	return t, json.Unmarshal(raw, &t.entries)
}

func (t *Tape) Save(path string) error {
	raw, err := json.MarshalIndent(t.entries, "", " ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(raw, '\n'), 0o644)
}

const tooManyLogs = "too many logs"

func play[T any](t *Tape, key string, live func() (T, error)) (T, error) {
	var value T
	if t.live != nil {
		value, err := live()
		e := entry{}
		if errors.Is(err, collect.ErrTooManyLogs) {
			e.Error = tooManyLogs
		} else if err != nil {
			e.Error = "failed"
		} else if e.Value, err = json.Marshal(value); err != nil {
			return value, err
		}
		t.entries[key] = e
		return value, err
	}
	e, ok := t.entries[key]
	switch {
	case !ok:
		return value, fmt.Errorf("the tape has no answer for %s", key)
	case e.Error == tooManyLogs:
		return value, collect.ErrTooManyLogs
	case e.Error != "":
		return value, errors.New(e.Error)
	}
	return value, json.Unmarshal(e.Value, &value)
}

func (t *Tape) ChainID(ctx context.Context) (uint64, error) {
	return play(t, "chain", func() (uint64, error) { return t.live.ChainID(ctx) })
}

func (t *Tape) Header(ctx context.Context, block string) (collect.Header, error) {
	return play(t, "header "+block, func() (collect.Header, error) { return t.live.Header(ctx, block) })
}

func (t *Tape) Code(ctx context.Context, a common.Address, block uint64) ([]byte, error) {
	return play(t, fmt.Sprintf("code %s %d", a.Hex(), block), func() ([]byte, error) { return t.live.Code(ctx, a, block) })
}

func (t *Tape) Storage(ctx context.Context, a common.Address, slot common.Hash, block uint64) (common.Hash, error) {
	return play(t, "storage "+a.Hex()+" "+slot.Hex(), func() (common.Hash, error) { return t.live.Storage(ctx, a, slot, block) })
}

func (t *Tape) Call(ctx context.Context, from, to common.Address, data []byte, block uint64) (collect.CallResult, error) {
	return play(t, fmt.Sprintf("call %s %s %x", from.Hex(), to.Hex(), data), func() (collect.CallResult, error) { return t.live.Call(ctx, from, to, data, block) })
}

func (t *Tape) Logs(ctx context.Context, a common.Address, topics []common.Hash, from, to uint64) ([]collect.Log, error) {
	return play(t, fmt.Sprintf("logs %s %v %d-%d", a.Hex(), topics, from, to), func() ([]collect.Log, error) { return t.live.Logs(ctx, a, topics, from, to) })
}
