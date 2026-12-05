package romaineauth

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"

	"forgejo.romaine.life/ordos/auth/internal/client"
)

const azureUsage = "use azure request --reason TEXT [--session ID] [--minutes N] [--no-wait] (ask for Azure access, wait for approval, then sign in; --no-wait prints one JSON line {kind, id, approveUrl, requestExpiresAt, reason, minutes} and returns, and azure login signs in once it is approved), azure wait ID [--json] (follow a request to its decision), or azure login (sign in while a grant lasts)"

// runAzure is `romaine-auth azure`: Azure access on an administrator's approval (AUT-9).
func runAzure(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New(azureUsage)
	}
	switch args[0] {
	case "request":
		flags := flag.NewFlagSet("azure request", flag.ContinueOnError)
		reason := flags.String("reason", "", "what the access is for, shown to the approver (required)")
		session := flags.String("session", "", "the Claude session the access is for: owner-guard lets it run az and kubectl while the grant lasts (AHT-225)")
		minutes := flags.Int("minutes", 60, "how long the access lasts, 15 to 480")
		noWait := flags.Bool("no-wait", false, "file the request, print it as one JSON line and return, without signing in (AGT-74)")
		if err := flags.Parse(args[1:]); err != nil {
			return err
		}
		if strings.TrimSpace(*reason) == "" || flags.NArg() != 0 {
			return errors.New("azure request requires --reason TEXT")
		}
		req, err := client.RequestAzureAccess(ctx, *reason, strings.TrimSpace(*session), *minutes)
		if err != nil {
			return err
		}
		if *noWait {
			return printJSON(Pending{Kind: client.KindAzureAccess, ID: req.ID, ApproveURL: req.ApproveURL,
				RequestExpiresAt: req.RequestExpiresAt, Reason: requestReason(req.Reason, *reason), Minutes: req.Minutes})
		}
		fmt.Fprintf(os.Stderr, "Requested Azure access for %d minutes. Approve it at %s (the request lapses at %s).\n",
			req.Minutes, req.ApproveURL, client.FormatUnix(req.RequestExpiresAt))
		fmt.Fprintln(os.Stderr, "Waiting for the decision...")
		decided, err := client.WaitAzureAccess(ctx, req.ID)
		if err != nil {
			return err
		}
		if decided.Status != "approved" {
			return fmt.Errorf("the request was %s", decided.Status)
		}
		fmt.Fprintf(os.Stderr, "Approved by %s until %s.\n", decided.DecidedBy, client.FormatUnix(decided.GrantExpiresAt))
		return azureLogin(ctx)
	case "wait":
		return runWait(ctx, client.KindAzureAccess, args[1:], waitAzureAccess)
	case "login":
		if len(args) != 1 {
			return errors.New("azure login takes no arguments")
		}
		return azureLogin(ctx)
	default:
		return errors.New(azureUsage)
	}
}

func azureLogin(ctx context.Context) error {
	t, err := client.GetAzureToken(ctx)
	if err != nil {
		return err
	}
	if err := client.AzureLogin(ctx, t); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "Azure CLI signed in as the azure-access identity. Its access token lasts about an hour; run romaine-auth azure login again for more, until the grant ends at %s.\n",
		client.FormatUnix(t.GrantExpiresAt))
	return nil
}
