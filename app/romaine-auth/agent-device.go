package romaineauth

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"

	authclient "forgejo.romaine.life/ordos/auth-client"
	"forgejo.romaine.life/ordos/auth/internal/client"
)

const agentDeviceUsage = "use agent-device key [--out FILE] (as the agents' account: its own TPM key's public half, as JSON), agent-device request --public-key FILE [--out FILE] [--no-wait] (as the PC's own account: ask for the PC's agent device and wait for the decision, then write the registration; --no-wait prints one JSON line {kind, id, approveUrl, requestExpiresAt, reason, minutes} and returns, for the window to present), agent-device wait ID [--json] (follow a request to its decision), agent-device registration ID [--out FILE] (an approved request's registration), or agent-device adopt --registration FILE (as the agents' account: check the registration is its key's and save it)"

// runAgentDevice is `romaine-auth agent-device`: the Claude agents' own account on a PC enrolled
// as a device of its own, agent-<pc>, on an administrator's approval (SES-314). Nothing it
// writes is a secret: a public key and a registration naming a device id.
func runAgentDevice(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New(agentDeviceUsage)
	}
	switch args[0] {
	case "key":
		flags := flag.NewFlagSet("agent-device key", flag.ContinueOnError)
		out := flags.String("out", "", "write the public key here instead of standard output")
		if err := flags.Parse(args[1:]); err != nil {
			return err
		}
		if flags.NArg() != 0 {
			return errors.New(agentDeviceUsage)
		}
		jwk, err := client.AgentPublicKey()
		if err != nil {
			return err
		}
		return writeJSON(*out, jwk)
	case "request":
		flags := flag.NewFlagSet("agent-device request", flag.ContinueOnError)
		keyFile := flags.String("public-key", "", "the agents' account's public key, from agent-device key (required)")
		out := flags.String("out", "", "write the registration here instead of standard output")
		noWait := flags.Bool("no-wait", false, "file the request, print it as one JSON line and return (AGT-74)")
		if err := flags.Parse(args[1:]); err != nil {
			return err
		}
		if *keyFile == "" || flags.NArg() != 0 || (*noWait && *out != "") {
			return errors.New("agent-device request requires --public-key FILE, and takes --out or --no-wait")
		}
		var jwk map[string]string
		if err := readJSONFile(*keyFile, &jwk); err != nil {
			return err
		}
		req, err := client.RequestAgentDevice(ctx, jwk)
		if err != nil {
			return err
		}
		if *noWait {
			return printJSON(Pending{Kind: client.KindAgentDevice, ID: req.ID, ApproveURL: req.ApproveURL, RequestExpiresAt: req.RequestExpiresAt,
				Reason: fmt.Sprintf("enroll %s: the Claude agents' own account on %s, with its own key", req.Name, req.PC)})
		}
		fmt.Fprintf(os.Stderr, "Requested %s for %s. Approve it at %s (the request lapses at %s).\n",
			req.Name, req.PC, req.ApproveURL, client.FormatUnix(req.RequestExpiresAt))
		fmt.Fprintln(os.Stderr, "Waiting for the decision...")
		decided, err := client.WaitAgentDevice(ctx, req.ID)
		if err != nil {
			return err
		}
		if decided.Status != "approved" || decided.Registration == nil {
			return fmt.Errorf("the request was %s", decided.Status)
		}
		fmt.Fprintf(os.Stderr, "Approved by %s: %s is %s.\n", decided.DecidedBy, decided.Name, decided.Registration.DeviceID)
		return writeJSON(*out, decided.Registration)
	case "wait":
		return runWait(ctx, client.KindAgentDevice, args[1:], waitAgentDevice)
	case "registration":
		flags := flag.NewFlagSet("agent-device registration", flag.ContinueOnError)
		out := flags.String("out", "", "write the registration here instead of standard output")
		id, rest := splitID(args[1:])
		if err := flags.Parse(rest); err != nil {
			return err
		}
		if id == "" && flags.NArg() == 1 {
			id = flags.Arg(0)
		} else if flags.NArg() != 0 || id == "" {
			return errors.New("agent-device registration ID [--out FILE]")
		}
		decided, err := client.WaitAgentDevice(ctx, id)
		if err != nil {
			return err
		}
		if decided.Status != "approved" || decided.Registration == nil {
			return fmt.Errorf("the request was %s", decided.Status)
		}
		return writeJSON(*out, decided.Registration)
	case "adopt":
		flags := flag.NewFlagSet("agent-device adopt", flag.ContinueOnError)
		regFile := flags.String("registration", "", "the registration agent-device request wrote (required)")
		if err := flags.Parse(args[1:]); err != nil {
			return err
		}
		if *regFile == "" || flags.NArg() != 0 {
			return errors.New("agent-device adopt requires --registration FILE")
		}
		var reg authclient.Registration
		if err := readJSONFile(*regFile, &reg); err != nil {
			return err
		}
		if err := client.AdoptAgentDevice(ctx, reg); err != nil {
			return err
		}
		fmt.Printf("This account is %s (%s).\n", reg.Name, reg.Subject)
		return nil
	default:
		return errors.New(agentDeviceUsage)
	}
}

func waitAgentDevice(ctx context.Context, id string) (Decided, error) {
	r, err := client.WaitAgentDevice(ctx, id)
	return Decided{Kind: client.KindAgentDevice, ID: r.ID, Status: r.Status, DecidedBy: r.DecidedBy, RequestExpiresAt: r.RequestExpiresAt}, err
}

// writeJSON prints value as one JSON line, or writes it to path, readable by the other
// account that reads it next.
func writeJSON(path string, value any) error {
	b, err := json.Marshal(value)
	if err != nil {
		return err
	}
	if path == "" {
		fmt.Println(string(b))
		return nil
	}
	return os.WriteFile(path, append(b, '\n'), 0644)
}

func readJSONFile(path string, out any) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(b, out); err != nil {
		return fmt.Errorf("%s isn't JSON: %w", path, err)
	}
	return nil
}
