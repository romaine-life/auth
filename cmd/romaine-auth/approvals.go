package main

// The pieces strip-owner and at-claude use to present a grant request to Nelson in the
// session's window and act on his decision (AGT-74): `request --no-wait` files it and prints
// one JSON line, `wait ID` follows it to its decision, and `approve|deny --kind K ID` decides
// it with this PC's device key.

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/romaine-life/auth/internal/client"
)

// Pending is the line `request --no-wait` prints: what a window needs to present the request.
// RequestExpiresAt is Unix seconds.
type Pending struct {
	Kind             string `json:"kind"`
	ID               string `json:"id"`
	ApproveURL       string `json:"approveUrl"`
	RequestExpiresAt int64  `json:"requestExpiresAt"`
	Reason           string `json:"reason"`
	Minutes          int    `json:"minutes"`
	// Scope is a scoped break-glass request's scope (ATC-293), absent for any other.
	Scope string `json:"scope,omitempty"`
}

// Decided is the line `wait ID --json` prints once the request isn't pending: status is
// approved, denied, expired (lapsed undecided, or a grant already over) or revoked. Times are
// Unix seconds, 0 when there is none.
type Decided struct {
	Kind             string `json:"kind"`
	ID               string `json:"id"`
	Status           string `json:"status"`
	DecidedBy        string `json:"decidedBy"`
	GrantExpiresAt   int64  `json:"grantExpiresAt"`
	RequestExpiresAt int64  `json:"requestExpiresAt"`
}

// out is where the JSON lines go; tests replace it.
var out io.Writer = os.Stdout

func printJSON(v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(out, string(b))
	return err
}

// requestReason is the reason as auth stored it, or as sent when auth didn't echo it.
func requestReason(echoed, sent string) string {
	if echoed != "" {
		return echoed
	}
	return strings.Join(strings.Fields(sent), " ")
}

// runWait is `<kind> wait ID [--json]`: it returns once the request is decided or has lapsed,
// and exits 0 whatever the decision; only failing to learn it is an error.
func runWait(ctx context.Context, kind string, args []string, wait func(context.Context, string) (Decided, error)) error {
	flags := flag.NewFlagSet(kind+" wait", flag.ContinueOnError)
	asJSON := flags.Bool("json", false, "print one line: {kind, id, status, decidedBy, grantExpiresAt, requestExpiresAt}")
	id, rest := splitID(args)
	if err := flags.Parse(rest); err != nil {
		return err
	}
	if id == "" && flags.NArg() == 1 {
		id = flags.Arg(0)
	} else if flags.NArg() != 0 || id == "" {
		return fmt.Errorf("%s wait ID [--json]", kind)
	}
	d, err := wait(ctx, id)
	if err != nil {
		return err
	}
	if *asJSON {
		return printJSON(d)
	}
	what := map[string]string{client.KindBreakGlass: "Break-glass", client.KindAzureAccess: "Azure access",
		client.KindContinue: "Continue after landing", client.KindAgentDevice: "Agent device"}[kind]
	switch d.Status {
	case "approved":
		if d.GrantExpiresAt == 0 {
			fmt.Fprintf(out, "%s %s approved by %s.\n", what, d.ID, d.DecidedBy)
			break
		}
		fmt.Fprintf(out, "%s %s approved by %s until %s.\n", what, d.ID, d.DecidedBy, client.FormatUnix(d.GrantExpiresAt))
	case "denied", "revoked":
		fmt.Fprintf(out, "%s %s %s by %s.\n", what, d.ID, d.Status, d.DecidedBy)
	default:
		fmt.Fprintf(out, "%s %s %s.\n", what, d.ID, d.Status)
	}
	return nil
}

// splitID takes a leading ID off the arguments, so `wait ID --json` and `wait --json ID` both
// parse.
func splitID(args []string) (string, []string) {
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		return args[0], args[1:]
	}
	return "", args
}

func waitBreakGlass(ctx context.Context, id string) (Decided, error) {
	r, err := client.WaitBreakGlass(ctx, id)
	return Decided{Kind: client.KindBreakGlass, ID: r.ID, Status: r.Status, DecidedBy: r.DecidedBy,
		GrantExpiresAt: r.GrantExpiresAt, RequestExpiresAt: r.RequestExpiresAt}, err
}

func waitAzureAccess(ctx context.Context, id string) (Decided, error) {
	r, err := client.WaitAzureAccess(ctx, id)
	return Decided{Kind: client.KindAzureAccess, ID: r.ID, Status: r.Status, DecidedBy: r.DecidedBy,
		GrantExpiresAt: r.GrantExpiresAt, RequestExpiresAt: r.RequestExpiresAt}, err
}

// decide is how runDecide reaches auth; tests replace it.
var decide = client.Decide

// runDecide is `approve|deny --kind K ID`: the decision, signed with this PC's device key.
func runDecide(ctx context.Context, decision string, args []string) error {
	flags := flag.NewFlagSet(decision, flag.ContinueOnError)
	kind := flags.String("kind", "", "break-glass, azure-access, continue or agent-device (required)")
	id, rest := splitID(args)
	if err := flags.Parse(rest); err != nil {
		return err
	}
	if id == "" && flags.NArg() == 1 {
		id = flags.Arg(0)
	} else if flags.NArg() != 0 {
		id = ""
	}
	if id == "" || !client.IsApprovalKind(*kind) {
		return fmt.Errorf("%s --kind break-glass|azure-access|continue|agent-device ID", decision)
	}
	d, err := decide(ctx, *kind, id, decision)
	if err != nil {
		return err
	}
	switch d.Status {
	case "approved":
		if d.GrantExpiresAt == 0 {
			fmt.Fprintf(out, "Approved %s %s as %s.\n", d.Kind, d.ID, d.DecidedBy)
			break
		}
		fmt.Fprintf(out, "Approved %s %s as %s, until %s.\n", d.Kind, d.ID, d.DecidedBy, client.FormatUnix(d.GrantExpiresAt))
	case "denied":
		fmt.Fprintf(out, "Denied %s %s as %s.\n", d.Kind, d.ID, d.DecidedBy)
	default:
		return errors.New("auth answered an unexpected status: " + d.Status)
	}
	return nil
}
