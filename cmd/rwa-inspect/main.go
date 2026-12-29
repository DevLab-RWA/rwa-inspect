// Command rwa-inspect shows who can mint, freeze, seize, pause and upgrade a token.
// It only reads the chain: it holds no keys and sends no transactions.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/devlab-rwa/rwa-inspect/pkg/collect"
	"github.com/devlab-rwa/rwa-inspect/pkg/engine"
	"github.com/ethereum/go-ethereum/common"
)

const usage = `Usage:
  rwa-inspect setup
  rwa-inspect token <address> --network <name> [options]
  rwa-inspect token <address> --rpc <url> [--chain-id N] [options]
  rwa-inspect version

setup asks for a free Infura key or the address of a node and remembers it.

--network   ethereum, base, arbitrum, optimism, polygon, avalanche, bsc, linea,
            sepolia, or the chain ID of a node saved by setup
--rpc       http or https endpoint of a node; use it instead of --network
--chain-id  fail if the node serves another chain
--block     block to read; the last finalized block by default
--format    text (default) or json
--full-history
            read all events when the node gives them in small pieces; can take
            hours, best with your own node or a paid plan
--out       write to a new file; never overwrites an existing one

Exit status: 0 report built, 1 failed, 2 bad arguments.
`

const (
	exitOK = iota
	exitFailed
	exitUsage
)

const (
	timeout     = 10 * time.Minute
	fullTimeout = 3 * time.Hour
)

type usageError struct{ error }

func badUsage(format string, args ...any) error { return usageError{fmt.Errorf(format, args...)} }

func main() { os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr)) }

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return exitUsage
	}
	var err error
	switch args[0] {
	case "token":
		err = token(args[1:], stdout, stderr)
	case "setup":
		err = setup(args[1:], stdin, stdout)
	case "version", "--version":
		fmt.Fprintln(stdout, version())
	case "help", "-h", "--help":
		fmt.Fprint(stdout, usage)
	default:
		err = badUsage("unknown command %q", args[0])
	}
	if err == nil {
		return exitOK
	}
	if errors.Is(err, flag.ErrHelp) {
		fmt.Fprint(stdout, usage)
		return exitOK
	}
	fmt.Fprintln(stderr, "rwa-inspect:", err)
	if errors.As(err, new(usageError)) || errors.Is(err, engine.ErrWrongChain) {
		return exitUsage
	}
	return exitFailed
}

// release is set by scripts/build-release.sh
var release string

func version() string {
	if release != "" {
		return release
	}
	if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" {
		return info.Main.Version
	}
	return "(devel)"
}

// parse accepts flags before and after the address
func parse(fs *flag.FlagSet, args []string) ([]string, error) {
	fs.SetOutput(io.Discard)
	var rest []string
	for {
		if err := fs.Parse(args); errors.Is(err, flag.ErrHelp) {
			return nil, err
		} else if err != nil {
			return nil, usageError{err}
		}
		if fs.NArg() == 0 {
			return rest, nil
		}
		rest = append(rest, fs.Arg(0))
		args = fs.Args()[1:]
	}
}

var addressForm = regexp.MustCompile("^0x[0-9a-fA-F]{40}$")

func parseAddress(s string) (common.Address, error) {
	if !addressForm.MatchString(s) {
		return common.Address{}, badUsage("%q is not an address", s)
	}
	mixed, err := common.NewMixedcaseAddressFromString(s)
	if err != nil {
		return common.Address{}, badUsage("%q is not an address", s)
	}
	lower, upper := regexp.MustCompile("[a-f]").MatchString(s[2:]), regexp.MustCompile("[A-F]").MatchString(s[2:])
	if lower && upper && !mixed.ValidChecksum() {
		return common.Address{}, badUsage("the checksum of %s is wrong", s)
	}
	return mixed.Address(), nil
}

func token(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("token", flag.ContinueOnError)
	rpc := fs.String("rpc", "", "")
	network := fs.String("network", "", "")
	chainID := fs.Uint64("chain-id", 0, "")
	block := fs.String("block", "", "")
	format := fs.String("format", "text", "")
	out := fs.String("out", "", "")
	full := fs.Bool("full-history", false, "")
	rest, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(rest) != 1 {
		return badUsage("token needs exactly one address")
	}
	opts := engine.Options{ChainID: *chainID, Version: version()}
	if opts.Token, err = parseAddress(rest[0]); err != nil {
		return err
	}
	if *format != "text" && *format != "json" {
		return badUsage("--format must be text or json")
	}
	if *block != "" {
		n, err := strconv.ParseUint(*block, 10, 64)
		if err != nil {
			return badUsage("--block must be a number")
		}
		opts.Block = &n
	}
	if (*rpc == "") == (*network == "") {
		return badUsage("give either --network or --rpc")
	}
	if *network != "" {
		id := uint64(0)
		if *rpc, id, err = endpoint(*network); err != nil {
			return err
		}
		if opts.ChainID != 0 && opts.ChainID != id {
			return badUsage("--chain-id is %d, but %s is %d", opts.ChainID, *network, id)
		}
		opts.ChainID = id
	}
	backend, err := collect.NewHTTPBackend(*rpc)
	if err != nil {
		return badUsage("--rpc: %w", err)
	}
	dest := stdout
	if *out != "" {
		if _, err := os.Lstat(*out); err == nil {
			return badUsage("--out: %s already exists", *out)
		}
		if dir, err := os.Stat(filepath.Dir(*out)); err != nil || !dir.IsDir() {
			return badUsage("--out: there is no folder %s", filepath.Dir(*out))
		}
	}

	limit := timeout
	if *full {
		limit, opts.FullHistory, opts.Progress = fullTimeout, true, progress(stderr)
	}
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	fmt.Fprintln(stderr, "Reading the token. This can take a few minutes on a free plan.")
	rep, err := engine.Inspect(ctx, collect.Limit(backend), opts)
	if err != nil {
		return err
	}
	var file *os.File
	if *out != "" {
		if file, err = os.OpenFile(*out, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644); err != nil {
			fmt.Fprintf(stderr, "The file could not be written, so the report is shown here: %v\n", err)
		} else {
			dest = file
		}
	}
	if *format == "json" {
		raw, err2 := rep.JSON()
		if err = err2; err == nil {
			_, err = dest.Write(raw)
		}
	} else {
		err = rep.Text(dest)
	}
	if file != nil {
		if err = errors.Join(err, file.Close()); err == nil {
			fmt.Fprintln(stderr, "Saved in", *out)
		}
	}
	if !*full && slices.ContainsFunc(rep.Limitations, func(s string) bool { return strings.Contains(s, "full event history") }) {
		fmt.Fprintln(stderr, "\nSome holders are missing because the node gives events in small pieces or not at all."+
			"\nWith your own archive node or a paid plan, --full-history can find them. See the README.")
	}
	return err
}

// progress prints every tenth part of a long event history
func progress(w io.Writer) func(common.Address, uint64, uint64) {
	var last string
	return func(account common.Address, read, total uint64) {
		line := fmt.Sprintf("reading events of %s: %d%%", account.Hex(), read*10/total*10)
		if line != last {
			fmt.Fprintln(w, line)
			last = line
		}
	}
}
