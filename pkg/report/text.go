package report

import (
	"fmt"
	"io"
	"strings"
	"text/tabwriter"
	"time"
	"unicode"
)

const maxTextField = 200

// Clean makes a string from the chain safe for a terminal
func Clean(s string) string {
	var b strings.Builder
	n := 0
	for _, r := range s {
		if n++; n > maxTextField {
			b.WriteString("...")
			break
		}
		if !unicode.IsPrint(r) || r == unicode.ReplacementChar {
			r = '?'
		}
		b.WriteRune(r)
	}
	return b.String()
}

// Text writes a plain summary without colour
func (r *Report) Text(out io.Writer) error {
	w := &errWriter{w: out}
	s := r.Subject
	fmt.Fprintf(w, "%s (%s)\n", Clean(s.Name), Clean(s.Symbol))
	fmt.Fprintf(w, "token     %s, chain %d\n", s.Address, s.ChainID)
	fmt.Fprintf(w, "block     %d, %s\n", s.Block, time.Unix(int64(s.BlockTime), 0).UTC().Format(time.RFC3339))
	if s.TotalSupply != "" {
		fmt.Fprintf(w, "supply    %s", s.TotalSupply)
		if s.Decimals != nil {
			fmt.Fprintf(w, " (smallest units, %d decimals)", *s.Decimals)
		}
		fmt.Fprintln(w)
	}
	if s.Paused != nil {
		fmt.Fprintf(w, "paused    %t\n", *s.Paused)
	}
	var ids []string
	for _, std := range r.Standards {
		if std.Status == Confirmed {
			ids = append(ids, std.ID)
		}
	}
	fmt.Fprintf(w, "patterns  %s\n\n", orNone(strings.Join(ids, ", ")))

	t := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintln(t, "ACTION\tSTATUS\tDELAY\tWHO")
	for _, c := range r.Controls {
		delay := "-"
		if c.DelaySeconds != nil {
			delay = seconds(*c.DelaySeconds)
		}
		who := who(c)
		fmt.Fprintf(t, "%s\t%s\t%s\t%s\n", c.Action, c.Status, delay, who[0])
		for _, line := range who[1:] {
			fmt.Fprintf(t, "\t\t\t%s\n", line)
		}
	}
	t.Flush()

	u := r.Upgradeability
	fmt.Fprintf(w, "\nupgradeable: %s", u.Status)
	for _, part := range []string{u.Pattern, prefixed("implementation ", u.Implementation), prefixed("beacon ", u.Beacon), u.Reason} {
		if part != "" {
			fmt.Fprintf(w, ", %s", part)
		}
	}
	fmt.Fprintf(w, "\ndisclosure:  %s", r.Disclosure.Status)
	if r.Disclosure.URI != "" {
		fmt.Fprintf(w, ", %s", Clean(r.Disclosure.URI))
	}
	fmt.Fprintln(w)
	if len(r.Dependencies) > 0 {
		fmt.Fprintln(w, "\nDepends on:")
		for _, d := range r.Dependencies {
			fmt.Fprintf(w, "  %s %s", d.Kind, d.Address)
			if d.AgeSeconds != nil {
				fmt.Fprintf(w, ", value updated %s before the block", seconds(*d.AgeSeconds))
			}
			fmt.Fprintln(w)
		}
	}
	if len(r.Limitations) > 0 {
		fmt.Fprintln(w, "\nLimitations:")
		for _, l := range r.Limitations {
			fmt.Fprintf(w, "  - %s\n", Clean(l))
		}
	}
	return w.err
}

// who returns at least one line
func who(c Control) []string {
	if c.Status == NotFound {
		return []string{"-"}
	}
	var lines []string
	switch c.Mechanism {
	case ByAnyone:
		lines = append(lines, "anyone")
	case BySelf:
		lines = append(lines, "holders, own balance only")
	case "":
	default:
		label := string(c.Mechanism)
		if c.Via != "" {
			label = Clean(c.Via)
		}
		if len(c.Holders) == 0 {
			label += ": no holder"
			if c.Status == Undetermined {
				label += " found"
			}
		}
		lines = append(lines, label)
	}
	for _, h := range c.Holders {
		lines = append(lines, holderLines(h, "  ")...)
	}
	if c.Pending != nil {
		lines = append(lines, "  pending: "+c.Pending.Address)
	}
	if c.Status == Undetermined && c.Reason != "" {
		reason := c.Reason
		if c.Mechanism == "" && len(c.Functions) > 0 {
			reason += ": " + strings.Join(c.Functions, ", ")
		}
		lines = append(lines, reason)
	}
	if len(lines) == 0 {
		lines = []string{"-"}
	}
	return lines
}

func holderLines(h Holder, indent string) []string {
	s := indent + h.Address + " " + string(h.Kind)
	if h.Threshold != nil && h.Owners != nil {
		s += fmt.Sprintf(" %d of %d", *h.Threshold, *h.Owners)
	}
	if len(h.Modules) > 0 {
		s += fmt.Sprintf(", %d modules can act without the threshold", len(h.Modules))
	}
	if h.DelaySeconds != nil {
		s += ", delay " + seconds(*h.DelaySeconds)
	}
	if h.DelegatedTo != "" {
		s += ", runs code of " + h.DelegatedTo
	}
	lines := []string{s}
	if len(h.Controllers) > 0 {
		lines = append(lines, indent+"  controlled by:")
	}
	for _, c := range h.Controllers {
		lines = append(lines, holderLines(c, indent+"    ")...)
	}
	return lines
}

func seconds(n uint64) string {
	switch {
	case n != 0 && n%86400 == 0:
		return fmt.Sprintf("%dd", n/86400)
	case n != 0 && n%3600 == 0:
		return fmt.Sprintf("%dh", n/3600)
	}
	return fmt.Sprintf("%ds", n)
}

func prefixed(prefix, s string) string {
	if s == "" {
		return ""
	}
	return prefix + s
}

func orNone(s string) string {
	if s == "" {
		return "none recognized"
	}
	return s
}

type errWriter struct {
	w   io.Writer
	err error
}

func (e *errWriter) Write(p []byte) (int, error) {
	if e.err != nil {
		return 0, e.err
	}
	n, err := e.w.Write(p)
	e.err = err
	return n, err
}
