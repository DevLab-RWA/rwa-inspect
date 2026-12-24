// Package detect recognizes contract patterns: functions, proxies, standards and access schemes
package detect

import (
	"github.com/devlab-rwa/rwa-inspect/pkg/collect"
)

const (
	opStop           = 0x00
	opAdd            = 0x01
	opSub            = 0x03
	opEq             = 0x14
	opIszero         = 0x15
	opXor            = 0x18
	opCalldatasize   = 0x36
	opCalldatacopy   = 0x37
	opReturndatasize = 0x3d
	opMload          = 0x51
	opJump           = 0x56
	opJumpi          = 0x57
	opJumpdest       = 0x5b
	opPush0          = 0x5f
	opPush1          = 0x60
	opPush32         = 0x7f
	opDup1           = 0x80
	opSwap1          = 0x90
	opSwap16         = 0x9f
	opCallcode       = 0xf2
	opReturn         = 0xf3
	opDelegatecall   = 0xf4
	opRevert         = 0xfd
	opInvalid        = 0xfe
	opSelfdestruct   = 0xff
)

type instruction struct {
	op   byte
	data []byte
}

// disassemble skips bytes that never run: after a stop, code goes on only at a JUMPDEST. This also
// drops the metadata and constants compilers append.
func disassemble(code []byte) []instruction {
	var list []instruction
	dead := false
	for i := 0; i < len(code); i++ {
		in := instruction{op: code[i]}
		if in.op >= opPush1 && in.op <= opPush32 {
			end := min(i+1+int(in.op-opPush1)+1, len(code))
			in.data = code[i+1 : end]
			i = end - 1
		}
		if in.op == opJumpdest {
			dead = false
		}
		if !dead {
			list = append(list, in)
		}
		switch in.op {
		case opStop, opJump, opReturn, opRevert, opInvalid, opSelfdestruct:
			dead = true
		}
	}
	return list
}

// Functions lists the selectors the code compares the call data with
func Functions(code []byte) map[collect.Selector]bool {
	found := map[collect.Selector]bool{}
	list := disassemble(code)
	at := func(i int) byte {
		if i < len(list) {
			return list[i].op
		}
		return 0
	}
	for i, in := range list {
		// A selector with a leading zero byte is pushed as three bytes
		if len(in.data) != 4 && len(in.data) != 3 {
			continue
		}
		j := i + 1
		if op := at(j); op >= opDup1 && op <= opSwap16 {
			j++
		}
		if op := at(j); op != opEq && op != opXor && op != opSub {
			continue
		}
		j++
		if at(j) == opIszero {
			j++
		}
		if op := at(j); op < opPush0 || op > opPush32 || at(j+1) != opJumpi {
			continue
		}
		var s collect.Selector
		copy(s[4-len(in.data):], in.data)
		found[s] = true
	}
	return found
}

// Delegates tells whether the code can run code of another contract as its own
func Delegates(code []byte) bool {
	for _, in := range disassemble(code) {
		if in.op == opDelegatecall || in.op == opCallcode {
			return true
		}
	}
	return false
}

// Forwards tells whether the code passes whole calls on: it copies all call data and can run
// code of another contract
func Forwards(code []byte) bool {
	list := disassemble(code)
	for i := range list {
		if list[i].op == opCalldatasize && copiesAll(list[i+1:]) {
			return Delegates(code)
		}
	}
	return false
}

// copiesAll follows CALLDATASIZE to a CALLDATACOPY that takes it as the length. Compilers also use
// it as the offset, to fill memory with zeros.
func copiesAll(list []instruction) bool {
	const near = 16
	above := 0 // values on the stack above the size
	for _, in := range list[:min(near, len(list))] {
		switch op := in.op; {
		case op == opCalldatacopy:
			return above >= 2
		case op >= opPush0 && op < opSwap1, op == opCalldatasize, op == opReturndatasize:
			above++
		case op == opMload:
		case op == opAdd:
			above--
		case op >= opSwap1 && op <= opSwap16:
			above = 2 // the order is not followed further
		default:
			return false
		}
	}
	return false
}

// callsLibrary finds a call to a linked library: its address and the selector are constants
func callsLibrary(code []byte) bool {
	list := disassemble(code)
	for i := range list[:max(len(list)-1, 0)] {
		if in := list[i]; len(in.data) == 20 && in.data[0] != 0xff && len(list[i+1].data) == 4 {
			return true
		}
	}
	return false
}
