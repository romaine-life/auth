package client

// Agent devices (SES-314): the Claude agents' own Windows account on a home PC (ROMAINE\claude)
// is a device of its own, agent-<pc>, enrolled only on an administrator's approval. Three
// steps, across the two accounts:
//
//  1. As the agents' account, AgentPublicKey creates (or opens) that account's own TPM key and
//     gives its public half. The key never leaves the TPM.
//  2. As the PC's own account (Nelson's), RequestAgentDevice files that public half with the
//     PC's machine token, and WaitAgentDevice follows it to the decision, made on the
//     approval page in an administrator's browser session. Approved, it carries the
//     registration.
//  3. As the agents' account, AdoptAgentDevice proves the registration is for its own key, by
//     exchanging a machine token with it, and saves it where every other call reads one.

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	authclient "forgejo.romaine.life/romaine-life/auth-client"
)

// AgentDevicePrefix starts every agent device's name.
const AgentDevicePrefix = "agent-"

// AgentDeviceRequest is a PC's request for its agent device and, approved, the registration
// the agents' account saves. Times are Unix seconds.
type AgentDeviceRequest struct {
	ID               string                   `json:"id"`
	Status           string                   `json:"status"` // pending, approved, denied or expired
	PC               string                   `json:"pc"`
	Name             string                   `json:"name"`
	ApproveURL       string                   `json:"approve_url"`
	RequestExpiresAt int64                    `json:"request_expires_at"`
	DecidedBy        string                   `json:"decided_by"`
	Registration     *authclient.Registration `json:"registration,omitempty"`
}

// AgentPublicKey creates this Windows account's device key if it has none, and returns its
// public half. It refuses an account enrolled as anything but an agent device, so a PC's own
// key is never filed as its agent's.
func AgentPublicKey() (map[string]string, error) {
	if reg, err := machineRegistration(); err == nil && !strings.HasPrefix(reg.Name, AgentDevicePrefix) {
		return nil, fmt.Errorf("this account is enrolled as %s; run this as the agents' account", reg.Name)
	}
	s, err := machineKey(true)
	if err != nil {
		return nil, err
	}
	s.Close()
	return authclient.PublicJWK()
}

// RequestAgentDevice files a request for this PC's agent device with the PC's machine token.
func RequestAgentDevice(ctx context.Context, publicKey map[string]string) (AgentDeviceRequest, error) {
	var out AgentDeviceRequest
	if publicKey["kty"] != "EC" || publicKey["crv"] != "P-256" || publicKey["x"] == "" || publicKey["y"] == "" || publicKey["d"] != "" {
		return out, errors.New("the agent's key must be an EC P-256 public key")
	}
	token, err := authclient.ReadMachineToken(authclient.ConfigDir())
	if err != nil {
		return out, err
	}
	err = azureCall(ctx, "POST", authclient.BaseURL+"/api/agent-devices/requests", token, map[string]any{"public_key_jwk": publicKey}, &out)
	return out, err
}

// WaitAgentDevice returns once the request is no longer pending, or ctx ends.
func WaitAgentDevice(ctx context.Context, id string) (AgentDeviceRequest, error) {
	for {
		var out AgentDeviceRequest
		token, err := authclient.ReadMachineToken(authclient.ConfigDir())
		if err != nil {
			return out, err
		}
		u := fmt.Sprintf("%s/api/agent-devices/requests/%s?wait=%d", authclient.BaseURL, url.PathEscape(id), AzureWaitSeconds)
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

// checkAgentRegistration accepts only an agent device's registration for auth's token URL.
func checkAgentRegistration(reg authclient.Registration) error {
	if reg.DeviceID == "" || reg.TokenURL != authclient.TokenURL || !strings.HasPrefix(reg.Name, AgentDevicePrefix) ||
		!strings.HasPrefix(reg.Subject, "device:") || !strings.HasSuffix(reg.Subject, "/"+reg.Name) {
		return errors.New("not an agent device's registration")
	}
	return nil
}

// AdoptAgentDevice saves an approved agent device's registration as this account's, once a
// machine token exchanged with this account's own key proves the registration is for it. An
// account enrolled as another device keeps its registration.
func AdoptAgentDevice(ctx context.Context, reg authclient.Registration) error {
	if err := checkAgentRegistration(reg); err != nil {
		return err
	}
	if have, err := machineRegistration(); err == nil && have.Name != reg.Name {
		return fmt.Errorf("this account is enrolled as %s, not %s", have.Name, reg.Name)
	}
	var result authclient.Credentials
	if err := exchangeWith(ctx, reg, nil, &result); err != nil {
		return fmt.Errorf("the registration isn't this account's key: %w", err)
	}
	c, err := authclient.ParseClaims(result.Token)
	if err != nil || !authclient.IsMachine(c) || c.Device != reg.Name || c.Sub != reg.Subject {
		return errors.New("auth returned a token for another device")
	}
	if err := authclient.Save(authclient.RegistrationPath(), reg); err != nil {
		return err
	}
	// A cached machine token from an earlier registration is another key's.
	if err := os.Remove(filepath.Join(authclient.ConfigDir(), authclient.MachineTokenFile)); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}
