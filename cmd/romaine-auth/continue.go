package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/romaine-life/auth/internal/client"
)

const continueUsage = "use continue request --reason TEXT --session ID [--no-wait] (ask to be woken once the session's PRs have all landed, and wait for the decision; --no-wait prints one JSON line {kind, id, approveUrl, requestExpiresAt, reason, minutes} and returns), or continue wait ID [--json] (follow a request to its decision)"

// requestContinue is how runContinue files a request; tests replace it.
var requestContinue = client.RequestContinue

// runContinue is `romaine-auth continue`: a Claude session asking to keep working after its
// PRs land (AGT-83). Approved, strip-owner wakes it once they all have. It grants nothing and
// takes no duration.
func runContinue(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New(continueUsage)
	}
	switch args[0] {
	case "request":
		flags := flag.NewFlagSet("continue request", flag.ContinueOnError)
		reason := flags.String("reason", "", "why the session goes on after its PRs land, shown to the approver (required)")
		session := flags.String("session", "", "the Claude session id that asks (required)")
		noWait := flags.Bool("no-wait", false, "file the request, print it as one JSON line and return (AGT-74)")
		if err := flags.Parse(args[1:]); err != nil {
			return err
		}
		if strings.TrimSpace(*reason) == "" || strings.TrimSpace(*session) == "" || flags.NArg() != 0 {
			return errors.New("continue request requires --reason TEXT and --session ID, and takes no --minutes")
		}
		req, err := requestContinue(ctx, *reason, *session)
		if err != nil {
			return err
		}
		if *noWait {
			// Minutes is 0: a continue request has no duration.
			return printJSON(Pending{Kind: client.KindContinue, ID: req.ID, ApproveURL: req.ApproveURL,
				RequestExpiresAt: req.RequestExpiresAt, Reason: requestReason(req.Reason, *reason)})
		}
		fmt.Fprintf(os.Stderr, "Asked to continue after landing. Approve it at %s (the request lapses at %s).\n",
			req.ApproveURL, client.FormatUnix(req.RequestExpiresAt))
		fmt.Fprintln(os.Stderr, "Waiting for the decision...")
		decided, err := client.WaitContinue(ctx, req.ID)
		if err != nil {
			return err
		}
		if decided.Status != "approved" {
			return fmt.Errorf("the request was %s", decided.Status)
		}
		fmt.Fprintf(os.Stderr, "Approved by %s: the session is woken once its PRs have all landed.\n", decided.DecidedBy)
		return nil
	case "wait":
		return runWait(ctx, client.KindContinue, args[1:], waitContinue)
	default:
		return errors.New(continueUsage)
	}
}

// waitContinue follows a continue request; its Decided has no grant end.
func waitContinue(ctx context.Context, id string) (Decided, error) {
	r, err := client.WaitContinue(ctx, id)
	return Decided{Kind: client.KindContinue, ID: r.ID, Status: r.Status, DecidedBy: r.DecidedBy,
		RequestExpiresAt: r.RequestExpiresAt}, err
}
