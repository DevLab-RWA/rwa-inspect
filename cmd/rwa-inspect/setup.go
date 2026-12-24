package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/devlab-rwa/rwa-inspect/pkg/collect"
)

type settings struct {
	InfuraKey string            `json:"infuraKey,omitempty"`
	Nodes     map[uint64]string `json:"nodes,omitempty"` // by chain ID
}

var (
	keyForm   = regexp.MustCompile("^[0-9a-zA-Z_-]+$")
	infuraURL = regexp.MustCompile("^https://([a-z0-9-]+)\\.infura\\.io/v3/([0-9a-zA-Z_-]+)/?$")
)

func settingsPath() (string, error) {
	dir, err := os.UserConfigDir()
	return filepath.Join(dir, "rwa-inspect", "settings.json"), err
}

func loadSettings() (settings, error) {
	var s settings
	path, err := settingsPath()
	if err != nil {
		return s, err
	}
	raw, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return s, nil
	} else if err != nil {
		return s, err
	}
	if json.Unmarshal(raw, &s) != nil {
		return s, fmt.Errorf("%s is damaged; delete it and run the setup command again", path)
	}
	return s, nil
}

func (s settings) save() (string, error) {
	path, err := settingsPath()
	if err != nil {
		return "", err
	}
	raw, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return "", err
	}
	return path, os.WriteFile(path, append(raw, '\n'), 0o600)
}

const question = `Paste one of these and press Enter:
  - an Infura API key
  - the full address of a node from any other service, starting with https://
> `

// setup asks for access to a node, tries it and saves it
func setup(args []string, stdin io.Reader, stdout io.Writer) error {
	if len(args) != 0 {
		return badUsage("setup takes no arguments; it asks for the key")
	}
	saved, err := loadSettings()
	if err != nil {
		return err
	}
	fmt.Fprint(stdout, question)
	answer, err := bufio.NewReader(io.LimitReader(stdin, 4096)).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	answer = strings.TrimSpace(answer)
	url, isKey := answer, keyForm.MatchString(answer)
	keyOnly := isKey
	var replaced []string
	if isKey {
		url = infura(networks["ethereum"].host, answer)
	} else if m := infuraURL.FindStringSubmatch(answer); m != nil && knownHost(m[1]) {
		isKey, answer = true, m[2]
	}
	backend, err := collect.NewHTTPBackend(url)
	if err != nil {
		return badUsage("this is neither an Infura API key nor an address starting with https://")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	chainID, err := backend.ChainID(ctx)
	if err != nil {
		return fmt.Errorf("nothing was saved, the node did not accept it: %w", err)
	}
	if isKey {
		saved.InfuraKey = answer
		// The last answer wins
		for name, n := range networks {
			if _, ok := saved.Nodes[n.chainID]; ok && (keyOnly || n.chainID == chainID) {
				delete(saved.Nodes, n.chainID)
				replaced = append(replaced, name)
			}
		}
		slices.Sort(replaced)
	} else {
		if saved.Nodes == nil {
			saved.Nodes = map[uint64]string{}
		}
		saved.Nodes[chainID] = url
	}
	path, err := saved.save()
	if err != nil {
		return err
	}
	if len(replaced) > 0 {
		fmt.Fprintf(stdout, "\nInfura is now used instead of the saved node for: %s", strings.Join(replaced, ", "))
	}
	fmt.Fprintf(stdout, "\nIt works. Saved in %s\nNow inspect a token:\n  %s token <address> --network %s\n", path, program(), networkName(chainID))
	return nil
}

func knownHost(host string) bool {
	for _, n := range networks {
		if n.host == host {
			return true
		}
	}
	return false
}

// program is how the user started the tool, ready to be typed again
func program() string {
	name := os.Args[0]
	if !strings.Contains(name, " ") {
		return name
	}
	if runtime.GOOS == "windows" {
		return "& \"" + name + "\""
	}
	return "\"" + name + "\""
}
