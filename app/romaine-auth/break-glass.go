package romaineauth

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"

	"forgejo.romaine.life/ordos/auth/internal/client"
)

const breakGlassUsage = "use break-glass request --reason TEXT --session ID --scope TEXT [--minutes N] [--no-wait] (ask for a scoped grant and wait for the decision; --scope is the scope asked for, \"<group>\" or \"<group> <target>\", since full break-glass is Nelson's to give; --no-wait prints one JSON line {kind, id, approveUrl, requestExpiresAt, reason, minutes, scope} and returns), break-glass wait ID [--json] (follow a request to its decision), or break-glass status --session ID [--json] [--azure] [--all] (exit 0 with the session's active grant, 1 with none; --azure counts an Azure grant naming the session; --all prints every grant it holds, scoped ones included, --json as one array)"

// runBreakGlass is `romaine-auth break-glass`: a Claude session's grant past owner-guard, as
// cluster-admin on the home cluster, on an administrator's approval (AHT-209).
func runBreakGlass(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New(breakGlassUsage)
	}
	switch args[0] {
	case "request":
		flags := flag.NewFlagSet("break-glass request", flag.ContinueOnError)
		reason := flags.String("reason", "", "what the grant is for, shown to the approver (required)")
		session := flags.String("session", "", "the Claude session id the grant is for (required)")
		minutes := flags.Int("minutes", 60, "how long the grant lasts, 15 to 480")
		scope := flags.String("scope", "", "the scope asked for, \"<group>\" or \"<group> <target>\" (\"ssh upstairspc\", \"cluster\"); required, since full break-glass is Nelson's to give (ATC-293)")
		noWait := flags.Bool("no-wait", false, "file the request, print it as one JSON line and return (AGT-74)")
		if err := flags.Parse(args[1:]); err != nil {
			return err
		}
		if strings.TrimSpace(*reason) == "" || strings.TrimSpace(*session) == "" || flags.NArg() != 0 {
			return errors.New("break-glass request requires --reason TEXT and --session ID")
		}
		req, err := client.RequestBreakGlass(ctx, *reason, *session, *minutes, strings.TrimSpace(*scope))
		if err != nil {
			return err
		}
		if *noWait {
			return printJSON(Pending{Kind: client.KindBreakGlass, ID: req.ID, ApproveURL: req.ApproveURL,
				RequestExpiresAt: req.RequestExpiresAt, Reason: requestReason(req.Reason, *reason), Minutes: req.Minutes,
				Scope: req.Scope})
		}
		what := "break-glass"
		if req.Scope != "" {
			what = req.Scope
		}
		fmt.Fprintf(os.Stderr, "Requested %s for %d minutes. Approve it at %s (the request lapses at %s).\n",
			what, req.Minutes, req.ApproveURL, client.FormatUnix(req.RequestExpiresAt))
		fmt.Fprintln(os.Stderr, "Waiting for the decision...")
		decided, err := client.WaitBreakGlass(ctx, req.ID)
		if err != nil {
			return err
		}
		if decided.Status != "approved" {
			return fmt.Errorf("the request was %s", decided.Status)
		}
		fmt.Fprintf(os.Stderr, "Approved by %s until %s.\n", decided.DecidedBy, client.FormatUnix(decided.GrantExpiresAt))
		return nil
	case "wait":
		return runWait(ctx, client.KindBreakGlass, args[1:], waitBreakGlass)
	case "status":
		flags := flag.NewFlagSet("break-glass status", flag.ContinueOnError)
		session := flags.String("session", "", "the Claude session id (required)")
		asJSON := flags.Bool("json", false, "print the grant as JSON: {id, kind, session, grantExpiresAt}, with --all an array of them")
		azure := flags.Bool("azure", false, "count an Azure grant naming the session, kind \"azure\" (AHT-225)")
		all := flags.Bool("all", false, "every grant the session holds, scoped ones (kind \"scoped\", with scope) included (ATC-293)")
		if err := flags.Parse(args[1:]); err != nil {
			return err
		}
		if strings.TrimSpace(*session) == "" || flags.NArg() != 0 {
			return errors.New("break-glass status requires --session ID")
		}
		if *all {
			grants, err := client.SessionGrants(ctx, strings.TrimSpace(*session), *azure)
			if err != nil {
				return err
			}
			return printGrants(*session, grants, *asJSON)
		}
		grant, err := client.SessionBreakGlass(ctx, strings.TrimSpace(*session), *azure)
		if err != nil {
			return err
		}
		if grant == nil {
			return fmt.Errorf("session %s has no active break-glass grant", *session)
		}
		if *asJSON {
			b, _ := json.Marshal(grant)
			fmt.Println(string(b))
		} else {
			what := "Break-glass grant"
			if grant.Kind == "azure" {
				what = "Azure grant"
			}
			fmt.Printf("%s %s for session %s until %s.\n", what, grant.ID, grant.Session, client.FormatUnix(grant.GrantExpiresAt))
		}
		return nil
	default:
		return errors.New(breakGlassUsage)
	}
}

// clusterSession is the session a cluster token is for: --session, else the Claude session
// this runs in.
func clusterSession(flagged string, getenv func(string) string) string {
	if s := strings.TrimSpace(flagged); s != "" {
		return s
	}
	return strings.TrimSpace(getenv("CLAUDE_CODE_SESSION_ID"))
}

// printGrants is `break-glass status --all`: every grant the session holds, as one JSON array
// or a line each, and an error (exit 1) when it holds none.
func printGrants(session string, grants []client.BreakGlassGrant, asJSON bool) error {
	if len(grants) == 0 {
		return fmt.Errorf("session %s has no active grant", session)
	}
	if asJSON {
		return printJSON(grants)
	}
	for _, g := range grants {
		what := map[string]string{"break-glass": "Break-glass grant", "azure": "Azure grant", "scoped": "Grant for " + g.Scope}[g.Kind]
		if what == "" {
			what = g.Kind + " grant"
		}
		fmt.Fprintf(out, "%s %s for session %s until %s.\n", what, g.ID, g.Session, client.FormatUnix(g.GrantExpiresAt))
	}
	return nil
}

// runGive is `romaine-auth give --kind break-glass --session ID --minutes N`: Nelson giving a
// session full break-glass from its window's menu (ATC-293), signed with this PC's device key.
// It prints auth's answer as one JSON line, {kind, id, status, session, grantExpiresAt}, and
// exits 0 on a grant.
func runGive(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet("give", flag.ContinueOnError)
	kind := flags.String("kind", "", "break-glass (required)")
	session := flags.String("session", "", "the Claude session id given it (required)")
	minutes := flags.Int("minutes", 0, "how long the grant lasts, 15 to 480 (required)")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *kind != client.KindBreakGlass || strings.TrimSpace(*session) == "" || *minutes == 0 || flags.NArg() != 0 {
		return errors.New("give --kind break-glass --session ID --minutes N")
	}
	g, err := give(ctx, *kind, strings.TrimSpace(*session), *minutes)
	if err != nil {
		return err
	}
	return printJSON(g)
}

// give is how runGive reaches auth; tests replace it.
var give = client.Give

// runCluster is `romaine-auth cluster token [--session ID]`: the home cluster's break-glass
// token as a kubeconfig exec plugin's ExecCredential, while the Claude session holds a full
// grant or one scoped to "cluster" (ATC-293). The session is --session, or the
// CLAUDE_CODE_SESSION_ID of the Claude session it runs in: kubectl hands an exec plugin its
// own environment (client-go's exec authenticator starts from os.Environ()).
func runCluster(ctx context.Context, args []string) error {
	usage := errors.New("cluster token [--session ID] (an ExecCredential for a kubeconfig exec plugin, while the Claude session, CLAUDE_CODE_SESSION_ID by default, holds a full or cluster grant)")
	if len(args) == 0 || args[0] != "token" {
		return usage
	}
	flags := flag.NewFlagSet("cluster token", flag.ContinueOnError)
	session := flags.String("session", "", "the Claude session the token is for (default: CLAUDE_CODE_SESSION_ID)")
	if err := flags.Parse(args[1:]); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return usage
	}
	t, err := client.GetClusterToken(ctx, clusterSession(*session, os.Getenv))
	if err != nil {
		return err
	}
	b, err := client.ExecCredential(t)
	if err != nil {
		return err
	}
	fmt.Println(string(b))
	return nil
}
