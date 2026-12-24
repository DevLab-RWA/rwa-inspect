package collect

import (
	"math/big"
	"strings"
	"unicode/utf8"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
)

// Selector is the first four bytes of a function signature hash
type Selector [4]byte

func (s Selector) String() string { return "0x" + common.Bytes2Hex(s[:]) }

// SelectorOf hashes a signature such as "owner()"
func SelectorOf(signature string) Selector { return Selector(crypto.Keccak256([]byte(signature))[:4]) }

// Pack encodes a call. Arguments are addresses, hashes, uint64, bool, []byte and slices of
// addresses or uint64.
func Pack(signature string, args ...any) []byte {
	head, tail := []byte{}, []byte{}
	word := func(n uint64) []byte { return common.LeftPadBytes(new(big.Int).SetUint64(n).Bytes(), 32) }
	dynamic := func(length int, body []byte) {
		head = append(head, word(uint64(32*len(args)+len(tail)))...)
		tail = append(append(tail, word(uint64(length))...), body...)
	}
	for _, arg := range args {
		switch v := arg.(type) {
		case common.Address:
			head = append(head, common.LeftPadBytes(v[:], 32)...)
		case common.Hash:
			head = append(head, v[:]...)
		case uint64:
			head = append(head, word(v)...)
		case bool:
			n := uint64(0)
			if v {
				n = 1
			}
			head = append(head, word(n)...)
		case []byte:
			dynamic(len(v), common.RightPadBytes(v, (len(v)+31)/32*32))
		case []common.Address:
			var body []byte
			for _, a := range v {
				body = append(body, common.LeftPadBytes(a[:], 32)...)
			}
			dynamic(len(v), body)
		case []uint64:
			var body []byte
			for _, n := range v {
				body = append(body, word(n)...)
			}
			dynamic(len(v), body)
		default:
			panic("collect.Pack: unsupported argument in " + signature)
		}
	}
	sel := SelectorOf(signature)
	return append(append(sel[:], head...), tail...)
}

// AsUint decodes a single uint256
func AsUint(out []byte) (*big.Int, bool) {
	if len(out) != 32 {
		return nil, false
	}
	return new(big.Int).SetBytes(out), true
}

// AsUint64 decodes a single unsigned integer that fits 64 bits
func AsUint64(out []byte) (uint64, bool) {
	n, ok := AsUint(out)
	if !ok || !n.IsUint64() {
		return 0, false
	}
	return n.Uint64(), true
}

// AsBool accepts only 0 and 1
func AsBool(out []byte) (value, ok bool) {
	n, ok := AsUint64(out)
	return n == 1, ok && n <= 1
}

// AsAddress decodes a single address with clean upper bytes
func AsAddress(out []byte) (common.Address, bool) {
	if len(out) != 32 || common.BytesToHash(out[:12]) != (common.Hash{}) {
		return common.Address{}, false
	}
	return common.BytesToAddress(out), true
}

// AsAddresses decodes the dynamic address array at head position index
func AsAddresses(out []byte, index int) ([]common.Address, bool) {
	body, n, ok := dynamicAt(out, index)
	if !ok || n > uint64(len(body)/32) {
		return nil, false
	}
	list := make([]common.Address, n)
	for i := range list {
		if list[i], ok = AsAddress(body[32*i : 32*i+32]); !ok {
			return nil, false
		}
	}
	return list, true
}

// AsString decodes a string, or the bytes32 text of old tokens
func AsString(out []byte) (string, bool) {
	if len(out) == 32 {
		return strings.ToValidUTF8(strings.TrimRight(string(out), "\x00"), string(utf8.RuneError)), true
	}
	body, n, ok := dynamicAt(out, 0)
	if !ok || n > uint64(len(body)) {
		return "", false
	}
	return strings.ToValidUTF8(string(body[:n]), string(utf8.RuneError)), true
}

func dynamicAt(out []byte, index int) (body []byte, length uint64, ok bool) {
	if len(out) < 32*index+32 {
		return nil, 0, false
	}
	offset, ok := AsUint64(out[32*index : 32*index+32])
	if !ok || offset > uint64(len(out)) || uint64(len(out))-offset < 32 {
		return nil, 0, false
	}
	length, ok = AsUint64(out[offset : offset+32])
	return out[offset+32:], length, ok
}
