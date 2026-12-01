package client

// Continuing after landing (AGT-83): a Claude session whose PRs land cleanly isn't woken
// again, so one that needs to keep working after they land asks Nelson first. strip-owner
// files the request with this machine's token, Nelson approves or denies it, and strip-owner
// follows it to that decision. It is a recorded decision and nothing more: it grants no
// access, mints no token and has no duration, because what ends it is the landing.
// It shares Azure access's calls (azure.go): the same machine token, held status requests
// and refusals.

import (
	"context"
	"fmt"
	"net/url"

	authclient "forgejo.romaine.life/romaine-life/auth-client"
)

// ContinueRequest is a request to continue after landing and, once decided, its decision.
// Times are Unix seconds. It has no minutes and no grant end: there is neither.
type ContinueRequest struct {
	ID               string `json:"id"`
	Status           string `json:"status"` // pending, approved, denied or expired
	Device           string `json:"device"`
	Session          string `json:"session"`
	Reason           string `json:"reason"`
	ApproveURL       string `json:"approveUrl"`
	RequestExpiresAt int64  `json:"requestExpiresAt"`
	DecidedBy        string `json:"decidedBy"`
}

// RequestContinue files a request for the Claude session with this machine's token.
func RequestContinue(ctx context.Context, reason, session string) (ContinueRequest, error) {
	var out ContinueRequest
	token, err := authclient.ReadMachineToken(authclient.ConfigDir())
	if err != nil {
		return out, err
	}
	err = azureCall(ctx, "POST", authclient.BaseURL+"/api/continue/requests", token,
		map[string]any{"reason": reason, "session": session}, &out)
	return out, err
}

// WaitContinue returns once the request is no longer pending, or ctx ends.
func WaitContinue(ctx context.Context, id string) (ContinueRequest, error) {
	for {
		var out ContinueRequest
		token, err := authclient.ReadMachineToken(authclient.ConfigDir())
		if err != nil {
			return out, err
		}
		u := fmt.Sprintf("%s/api/continue/requests/%s?wait=%d", authclient.BaseURL, url.PathEscape(id), AzureWaitSeconds)
		if err := azureCall(ctx, "GET", u, token, nil, &out); err != nil {
			return out, err
		}
		if out.Status != "pending" {
			return out, nil
		}
		if err := ctx.Err(); err != nil {
			return out, err
		}
	}
}
