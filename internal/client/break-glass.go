package client

// Break-glass on approval (AHT-209): a Claude session asks auth.romaine.life for a grant, an
// administrator approves it on auth.romaine.life, and while it lasts owner-guard lets that
// session past, and the machine's device-token exchange with audience
// "home-cluster-break-glass" returns a token the home cluster takes as cluster-admin.
// It shares Azure access's calls (azure.go): the same machine token, held status requests and
// refusals.
//
// Scoped grants (ATC-293): a request may name a scope ("ssh upstairspc", "cluster"), and the
// grant lets its session run only that past owner-guard. Full break-glass is Nelson's to give
// from the session's window (Give), not a session's to ask.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"time"

	authclient "forgejo.romaine.life/romaine-life/auth-client"
)

// BreakGlassAudience is the device-token exchange's audience for the cluster token.
const BreakGlassAudience = "home-cluster-break-glass"

// BreakGlassRequest is a break-glass request and, once decided, its grant. Times are Unix
// seconds.
type BreakGlassRequest struct {
	ID      string `json:"id"`
	Status  string `json:"status"` // pending, approved, denied, expired or revoked
	Device  string `json:"device"`
	Session string `json:"session"`
	Reason  string `json:"reason"`
	Minutes int    `json:"minutes"`
	// Scope is the grant's scope, empty for full break-glass.
	Scope            string `json:"scope"`
	ApproveURL       string `json:"approveUrl"`
	RequestExpiresAt int64  `json:"requestExpiresAt"`
	GrantExpiresAt   int64  `json:"grantExpiresAt"`
	DecidedBy        string `json:"decidedBy"`
}

// BreakGlassGrant is one of this machine's active grants.
type BreakGlassGrant struct {
	ID string `json:"id"`
	// Kind is "break-glass", which waives every one of owner-guard's service rules for the
	// session, "scoped", which waives them for Scope alone (ATC-293), or "azure", an Azure grant
	// naming the session, which waives them for the Azure clients alone (AHT-225).
	Kind           string `json:"kind"`
	Session        string `json:"session"`
	GrantExpiresAt int64  `json:"grantExpiresAt"`
	Scope          string `json:"scope,omitempty"`
}

// ClusterToken is the home cluster's break-glass token and the grant it rides on.
type ClusterToken struct {
	Token          string `json:"token"`
	ExpiresAt      int64  `json:"expires_at"`
	Device         string `json:"device"`
	GrantID        string `json:"grant_id"`
	Session        string `json:"session"`
	GrantExpiresAt int64  `json:"grant_expires_at"`
}

// RequestBreakGlass files a request for the Claude session with this machine's token: for
// scope ("ssh upstairspc"), or for full break-glass when scope is empty.
func RequestBreakGlass(ctx context.Context, reason, session string, minutes int, scope string) (BreakGlassRequest, error) {
	var out BreakGlassRequest
	token, err := authclient.ReadMachineToken(authclient.ConfigDir())
	if err != nil {
		return out, err
	}
	body := map[string]any{"reason": reason, "minutes": minutes, "session": session}
	if scope != "" {
		body["scope"] = scope
	}
	err = azureCall(ctx, "POST", authclient.BaseURL+"/api/break-glass/requests", token, body, &out)
	return out, err
}

// WaitBreakGlass returns once the request is no longer pending, or ctx ends.
func WaitBreakGlass(ctx context.Context, id string) (BreakGlassRequest, error) {
	for {
		var out BreakGlassRequest
		token, err := authclient.ReadMachineToken(authclient.ConfigDir())
		if err != nil {
			return out, err
		}
		u := fmt.Sprintf("%s/api/break-glass/requests/%s?wait=%d", authclient.BaseURL, url.PathEscape(id), AzureWaitSeconds)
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

// ActiveBreakGlass lists this machine's approved, unexpired, unrevoked grants; with azure,
// its Azure grants that name a session too.
func ActiveBreakGlass(ctx context.Context, azure bool) ([]BreakGlassGrant, error) {
	var out []BreakGlassGrant
	token, err := authclient.ReadMachineToken(authclient.ConfigDir())
	if err != nil {
		return nil, err
	}
	u := authclient.BaseURL + "/api/break-glass/active"
	if azure {
		u += "?include=azure"
	}
	err = azureCall(ctx, "GET", u, token, nil, &out)
	for i := range out {
		if out[i].Kind == "" {
			out[i].Kind = "break-glass"
		}
	}
	return out, err
}

// SessionBreakGlass is the session's active break-glass or Azure grant, or nil when it has
// neither: the single grant an owner-guard that predates scoped grants reads, so it never
// returns a scoped one. A break-glass grant comes before an Azure one, since it waives more;
// among the same kind, the longest-lasting.
func SessionBreakGlass(ctx context.Context, session string, azure bool) (*BreakGlassGrant, error) {
	grants, err := SessionGrants(ctx, session, azure)
	if err != nil {
		return nil, err
	}
	var found *BreakGlassGrant
	better := func(g, than *BreakGlassGrant) bool {
		if (g.Kind == "break-glass") != (than.Kind == "break-glass") {
			return g.Kind == "break-glass"
		}
		return g.GrantExpiresAt > than.GrantExpiresAt
	}
	for i := range grants {
		if (grants[i].Kind == "break-glass" || grants[i].Kind == "azure") && (found == nil || better(&grants[i], found)) {
			found = &grants[i]
		}
	}
	return found, nil
}

// SessionGrants is every active grant the session holds, as auth lists them: full
// break-glass, scoped, and with azure its Azure grants. Empty when it holds none.
func SessionGrants(ctx context.Context, session string, azure bool) ([]BreakGlassGrant, error) {
	grants, err := ActiveBreakGlass(ctx, azure)
	if err != nil {
		return nil, err
	}
	mine := []BreakGlassGrant{}
	for _, g := range grants {
		if g.Session == session {
			mine = append(mine, g)
		}
	}
	return mine, nil
}

// GiveURL is where Nelson's give is posted; its assertion is addressed there.
const GiveURL = authclient.BaseURL + "/api/approvals/give"

// Given is auth's answer to a give: the approved full grant. GrantExpiresAt is Unix seconds.
type Given struct {
	Kind           string `json:"kind"`
	ID             string `json:"id"`
	Status         string `json:"status"`
	Session        string `json:"session"`
	GrantExpiresAt int64  `json:"grantExpiresAt"`
}

// Give gives the Claude session full break-glass for minutes (ATC-293), signed with this PC's
// device key as a decision is: break-glass is Nelson's to give, from the session's window.
// auth takes it only from an approver device whose sponsor is an administrator, and makes the
// grant at once. The assertion's request_hash covers {kind, minutes, session}, minutes as a
// decimal string.
func Give(ctx context.Context, kind, session string, minutes int) (Given, error) {
	var out Given
	if kind != KindBreakGlass {
		return out, fmt.Errorf("kind must be %s", KindBreakGlass)
	}
	if session == "" {
		return out, errors.New("a session id is required")
	}
	reg, err := machineRegistration()
	if err != nil {
		return out, err
	}
	s, err := machineKey(false)
	if err != nil {
		return out, &authclient.AuthError{Kind: "key", Detail: "the machine key is unavailable or locked: " + err.Error()}
	}
	defer s.Close()
	fields := map[string]string{"kind": kind, "minutes": strconv.Itoa(minutes), "session": session}
	assertion, err := authclient.SignAssertion(reg, s, GiveURL, fields)
	if err != nil {
		return out, err
	}
	body := map[string]any{"kind": kind, "session": session, "minutes": minutes, "assertion": assertion}
	err = azureCall(ctx, "POST", GiveURL, "", body, &out)
	if err == nil && (out.Status != "approved" || out.ID == "") {
		err = fmt.Errorf("auth answered the give with status %q", out.Status)
	}
	return out, err
}

// GetClusterToken asks auth for the home cluster's break-glass token for the Claude session;
// auth refuses unless that session holds an active grant that is full or scoped to "cluster"
// (ATC-293). It is never cached, so a revoke stops the next kubectl call.
func GetClusterToken(ctx context.Context, session string) (ClusterToken, error) {
	var out ClusterToken
	if session == "" {
		return out, errors.New("the cluster token is for a Claude session: run it from one (CLAUDE_CODE_SESSION_ID) or pass --session ID")
	}
	err := exchangeInto(ctx, map[string]string{"audience": BreakGlassAudience, "session": session}, &out)
	if err == nil && (out.Token == "" || out.ExpiresAt == 0) {
		err = errors.New("auth returned an incomplete cluster token")
	}
	return out, err
}

// ExecCredential is the token as a kubeconfig exec plugin answers kubectl
// (client.authentication.k8s.io/v1).
func ExecCredential(t ClusterToken) ([]byte, error) {
	return json.Marshal(map[string]any{
		"apiVersion": "client.authentication.k8s.io/v1",
		"kind":       "ExecCredential",
		"status": map[string]string{
			"token":               t.Token,
			"expirationTimestamp": time.Unix(t.ExpiresAt, 0).UTC().Format(time.RFC3339),
		},
	})
}
