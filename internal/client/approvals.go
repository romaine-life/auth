package client

// Deciding a break-glass, Azure access, continue or agent device request from this PC (AGT-74): the session's window
// runs `romaine-auth approve|deny --kind K ID`, which signs the decision with the machine's
// device key (the TPM on Windows) and posts it to auth. auth takes it only from a device on its
// approver list whose sponsor is an administrator, and records it as the sponsor's decision.

import (
	"context"
	"errors"
	"fmt"

	authclient "forgejo.romaine.life/romaine-life/auth-client"
)

// DecideURL is where a decision is posted; its assertion is addressed there.
const DecideURL = authclient.BaseURL + "/api/approvals/decide"

// Request kinds a decision names.
const (
	KindBreakGlass  = "break-glass"
	KindAzureAccess = "azure-access"
	// KindContinue is a session's request to continue after its PRs land (continue.go,
	// AGT-83): a decision, with no grant end.
	KindContinue = "continue"
	// KindAgentDevice is a PC's request to enroll its agent device (agent-device.go, SES-314).
	KindAgentDevice = "agent-device"
)

// IsApprovalKind says kind is one a decision may name.
func IsApprovalKind(kind string) bool {
	switch kind {
	case KindBreakGlass, KindAzureAccess, KindContinue, KindAgentDevice:
		return true
	}
	return false
}

// Decision is auth's answer to a decision. GrantExpiresAt is Unix seconds, 0 when denied
// or when the kind has no grant end (continue, agent-device).
type Decision struct {
	Kind           string `json:"kind"`
	ID             string `json:"id"`
	Status         string `json:"status"`
	DecidedBy      string `json:"decidedBy"`
	GrantExpiresAt int64  `json:"grantExpiresAt"`
}

// Decide approves or denies the pending request id of kind ("break-glass", "azure-access",
// "continue" or "agent-device"); decision is "approve" or "deny".
func Decide(ctx context.Context, kind, id, decision string) (Decision, error) {
	var out Decision
	if !IsApprovalKind(kind) {
		return out, fmt.Errorf("kind must be %s, %s, %s or %s", KindBreakGlass, KindAzureAccess, KindContinue, KindAgentDevice)
	}
	if decision != "approve" && decision != "deny" {
		return out, errors.New("decision must be approve or deny")
	}
	if id == "" {
		return out, errors.New("a request id is required")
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
	fields := map[string]string{"kind": kind, "id": id, "decision": decision}
	assertion, err := authclient.SignAssertion(reg, s, DecideURL, fields)
	if err != nil {
		return out, err
	}
	body := map[string]string{"kind": kind, "id": id, "decision": decision, "assertion": assertion}
	err = azureCall(ctx, "POST", DecideURL, "", body, &out)
	return out, err
}
