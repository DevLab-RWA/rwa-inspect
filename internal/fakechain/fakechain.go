// Package fakechain is an in-memory chain for tests
package fakechain

import (
	"bytes"
	"context"
	"errors"
	"slices"

	"github.com/devlab-rwa/rwa-inspect/pkg/collect"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
)

// Contract answers calls by selector
type Contract struct {
	Code    []byte
	Storage map[common.Hash]common.Hash
	Calls   map[collect.Selector]func(from common.Address, data []byte) collect.CallResult
	Logs    []collect.Log
	Created uint64
}

type Chain struct {
	ID        uint64
	Contracts map[common.Address]*Contract
	Block     collect.Header
	// Finalized is nil when the node has no such tag
	Finalized *collect.Header
	// LogRange is the longest range the node accepts, 0 for any
	LogRange uint64
	// History is the oldest block with logs and state
	History uint64
	Reorg   bool
	Fail    error
	headers int
}

// Token starts a contract with ERC-20 functions
func Token() *Contract {
	c := &Contract{Storage: map[common.Hash]common.Hash{}, Calls: map[collect.Selector]func(common.Address, []byte) collect.CallResult{}}
	c.Set("totalSupply()", Uint(1000))
	c.Set("balanceOf(address)", Uint(0))
	c.Set("allowance(address,address)", Uint(0))
	c.Set("transfer(address,uint256)", Uint(1))
	return c
}

// Set gives a function a fixed answer and adds it to the code
func (c *Contract) Set(signature string, out []byte) {
	c.Func(signature, func(common.Address, []byte) collect.CallResult { return collect.CallResult{Output: out} })
}

// Func adds a function to the code
func (c *Contract) Func(signature string, f func(from common.Address, data []byte) collect.CallResult) {
	s := collect.SelectorOf(signature)
	c.Calls[s] = f
	// DUP1 PUSH4 selector EQ PUSH2 target JUMPI
	c.Code = append(c.Code, bytes.Join([][]byte{{0x80, 0x63}, s[:], {0x14, 0x61, 0, 0, 0x57}}, nil)...)
}

// Only lets one address call, others get the reason
func Only(who common.Address, reason []byte) func(common.Address, []byte) collect.CallResult {
	return func(from common.Address, _ []byte) collect.CallResult {
		return collect.CallResult{Output: reason, Reverted: from != who}
	}
}

func Uint(n uint64) []byte               { return collect.Pack("", n)[4:] }
func Address(a common.Address) []byte    { return collect.Pack("", a)[4:] }
func List(list ...common.Address) []byte { return collect.Pack("", list)[4:] }
func Text(s string) []byte               { return collect.Pack("", []byte(s))[4:] }

// Revert is Error(string) data
func Revert(reason string) []byte { return collect.Pack("Error(string)", []byte(reason)) }

func (c *Chain) ChainID(context.Context) (uint64, error) { return c.ID, c.Fail }

func (c *Chain) Header(_ context.Context, block string) (collect.Header, error) {
	if block == "finalized" {
		if c.Finalized == nil {
			return collect.Header{}, errors.New("unknown tag")
		}
		return *c.Finalized, nil
	}
	h := c.Block
	if c.headers++; c.Reorg && c.headers > 1 {
		h.Hash = crypto.Keccak256Hash(h.Hash[:])
	}
	return h, nil
}

func (c *Chain) Code(_ context.Context, a common.Address, block uint64) ([]byte, error) {
	if block < c.History {
		return nil, errors.New("missing trie node")
	}
	if k := c.Contracts[a]; k != nil && block >= k.Created {
		return k.Code, nil
	}
	return nil, nil
}

func (c *Chain) Storage(_ context.Context, a common.Address, slot common.Hash, _ uint64) (common.Hash, error) {
	if k := c.Contracts[a]; k != nil {
		return k.Storage[slot], nil
	}
	return common.Hash{}, nil
}

func (c *Chain) Call(_ context.Context, from, to common.Address, data []byte, _ uint64) (collect.CallResult, error) {
	k := c.Contracts[to]
	if k == nil {
		return collect.CallResult{}, nil
	}
	f := k.Calls[collect.Selector(data[:4])]
	if f == nil {
		return collect.CallResult{Reverted: true}, nil
	}
	return f(from, data[4:]), nil
}

func (c *Chain) Logs(_ context.Context, a common.Address, topics []common.Hash, from, to uint64) ([]collect.Log, error) {
	if c.LogRange != 0 && to-from+1 > c.LogRange || from < c.History {
		return nil, collect.ErrTooManyLogs
	}
	var list []collect.Log
	if k := c.Contracts[a]; k != nil {
		for _, l := range k.Logs {
			if l.Block >= from && l.Block <= to && slices.Contains(topics, l.Topics[0]) {
				list = append(list, l)
			}
		}
	}
	return list, nil
}
