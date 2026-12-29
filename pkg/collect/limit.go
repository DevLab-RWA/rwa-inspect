package collect

import (
	"context"
	"errors"

	"github.com/ethereum/go-ethereum/common"
)

const (
	maxAnswer  = 128 << 10 // a list of 4000 addresses fits
	maxAnswers = 8 << 20
)

// ErrTooMuchData means contracts answer with far more than a report needs
var ErrTooMuchData = errors.New("a contract answers with too much data; the report was not built")

type limited struct {
	Backend
	left int
}

// Limit keeps contracts with endless answers from using up the memory. It serves one inspection.
func Limit(b Backend) Backend { return &limited{b, maxAnswers} }

func (l *limited) Call(ctx context.Context, from, to common.Address, data []byte, block uint64) (CallResult, error) {
	res, err := l.Backend.Call(ctx, from, to, data, block)
	if l.left -= len(res.Output); l.left < 0 || len(res.Output) > maxAnswer {
		return CallResult{}, errors.Join(ErrTooMuchData, err)
	}
	return res, err
}
