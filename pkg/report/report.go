// Package report holds the report model and its JSON and text forms
package report

import (
	"bytes"
	"encoding/json"
)

// Schema identifies the report format
const Schema = "rwa-inspect/report/v0"

// Status is the outcome of one check
type Status string

// Undetermined is never the same as NotFound: the check could not give an answer
const (
	Confirmed    Status = "confirmed"
	NotFound     Status = "not_found"
	Undetermined Status = "undetermined"
)

// Action is a power over the token
type Action string

const (
	Mint           Action = "mint"
	Burn           Action = "burn"
	Pause          Action = "pause"
	Freeze         Action = "freeze"
	ForcedTransfer Action = "forced_transfer"
	Allowlist      Action = "allowlist"
	Blocklist      Action = "blocklist"
	Upgrade        Action = "upgrade"
	RoleAdmin      Action = "role_admin"
	AuditorChange  Action = "auditor_change"
)

// Actions lists every action in report order
var Actions = []Action{Mint, Burn, Pause, Freeze, ForcedTransfer, Allowlist, Blocklist, Upgrade, RoleAdmin, AuditorChange}

// Mechanism says how a right is given
type Mechanism string

const (
	ByOwner   Mechanism = "owner"
	ByRole    Mechanism = "role"
	ByAgent   Mechanism = "agent"
	ByAddress Mechanism = "address" // a single address the contract names
	ByAuditor Mechanism = "auditor_signature"
	ByAdmin   Mechanism = "proxy_admin"
	BySelf    Mechanism = "token_holder" // holders act on their own balance only
	ByAnyone  Mechanism = "anyone"
)

// Kind says what a right holder is
type Kind string

const (
	EOA       Kind = "eoa"
	Safe      Kind = "safe"
	Multisig  Kind = "multisig" // a wallet of another design with owners and a threshold
	Timelock  Kind = "timelock"
	Contract  Kind = "contract"
	Renounced Kind = "renounced"
)

// Evidence is one read of the chain. For "code" the output is the Keccak-256 of the code;
// for "log" the input is the topics and the output is the data.
type Evidence struct {
	Kind     string `json:"kind"`
	From     string `json:"from,omitempty"`
	To       string `json:"to"`
	Input    string `json:"input"`
	Output   string `json:"output"`
	Reverted bool   `json:"reverted,omitempty"`
	Block    uint64 `json:"block"`
}

type Tool struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type Subject struct {
	ChainID     uint64 `json:"chainId"`
	Address     string `json:"address"`
	Block       uint64 `json:"block"`
	BlockHash   string `json:"blockHash"`
	BlockTime   uint64 `json:"blockTime"`
	Name        string `json:"name"`
	Symbol      string `json:"symbol"`
	Decimals    *uint8 `json:"decimals"`
	TotalSupply string `json:"totalSupply"`
	Paused      *bool  `json:"paused"`
}

type Standard struct {
	ID       string     `json:"id"`
	Status   Status     `json:"status"`
	Reason   string     `json:"reason,omitempty"`
	Evidence []Evidence `json:"evidence"`
}

// Holder is an address with a right, resolved as far as the chain shows
type Holder struct {
	Address      string   `json:"address"`
	Kind         Kind     `json:"kind"`
	Threshold    *uint64  `json:"threshold,omitempty"`
	Owners       *uint64  `json:"owners,omitempty"`
	Modules      []string `json:"modules,omitempty"`
	DelaySeconds *uint64  `json:"delaySeconds,omitempty"`
	DelegatedTo  string   `json:"delegatedTo,omitempty"`
	// Controllers own the contract or propose to the timelock
	Controllers []Holder `json:"controllers,omitempty"`
}

// Control is one way to perform an action
type Control struct {
	Action       Action     `json:"action"`
	Status       Status     `json:"status"`
	Contract     string     `json:"contract,omitempty"`
	Functions    []string   `json:"functions,omitempty"`
	Mechanism    Mechanism  `json:"mechanism,omitempty"`
	Via          string     `json:"via,omitempty"`
	Holders      []Holder   `json:"holders"`
	DelaySeconds *uint64    `json:"delaySeconds"`
	Pending      *Pending   `json:"pending,omitempty"`
	Reason       string     `json:"reason,omitempty"`
	Evidence     []Evidence `json:"evidence"`
}

// Pending is a scheduled change of a holder
type Pending struct {
	Address     string `json:"address"`
	EffectiveAt uint64 `json:"effectiveAt,omitempty"`
}

type Upgradeability struct {
	Status         Status     `json:"status"`
	Pattern        string     `json:"pattern,omitempty"`
	Implementation string     `json:"implementation,omitempty"`
	Beacon         string     `json:"beacon,omitempty"`
	Admin          *Holder    `json:"admin,omitempty"`
	Reason         string     `json:"reason,omitempty"`
	Evidence       []Evidence `json:"evidence"`
}

// Role is one AccessControl role
type Role struct {
	Contract  string     `json:"contract"`
	Hash      string     `json:"hash"`
	Name      string     `json:"name,omitempty"`
	AdminRole string     `json:"adminRole,omitempty"`
	Status    Status     `json:"status"`
	Members   []string   `json:"members"`
	Reason    string     `json:"reason,omitempty"`
	Pending   *Pending   `json:"pending,omitempty"`
	Delay     *uint64    `json:"transferDelaySeconds,omitempty"`
	Evidence  []Evidence `json:"evidence"`
}

type Dependency struct {
	Kind       string     `json:"kind"`
	Address    string     `json:"address"`
	Status     Status     `json:"status"`
	Via        string     `json:"via"`
	UpdatedAt  *uint64    `json:"updatedAt,omitempty"`
	AgeSeconds *uint64    `json:"ageSeconds,omitempty"`
	Reason     string     `json:"reason,omitempty"`
	Evidence   []Evidence `json:"evidence"`
}

type Disclosure struct {
	Status   Status     `json:"status"`
	URI      string     `json:"uri,omitempty"`
	Reason   string     `json:"reason,omitempty"`
	Evidence []Evidence `json:"evidence"`
}

type Report struct {
	Schema         string         `json:"schema"`
	Tool           Tool           `json:"tool"`
	Subject        Subject        `json:"subject"`
	Standards      []Standard     `json:"standards"`
	Controls       []Control      `json:"controls"`
	Roles          []Role         `json:"roles"`
	Upgradeability Upgradeability `json:"upgradeability"`
	Dependencies   []Dependency   `json:"dependencies"`
	Disclosure     Disclosure     `json:"disclosure"`
	// UnrecognizedFunctions are selectors in the token's code the tool has no name for
	UnrecognizedFunctions []string `json:"unrecognizedFunctions"`
	Limitations           []string `json:"limitations"`
}

// JSON returns the report as indented JSON. The same report always gives the same bytes.
func (r *Report) JSON() ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetIndent("", "  ")
	if err := enc.Encode(r); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}
