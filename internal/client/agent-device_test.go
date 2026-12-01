package client

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	authclient "forgejo.romaine.life/romaine-life/auth-client"
)

const agentSubject = "device:owner/agent-testpc"

func agentRegistration() authclient.Registration {
	return authclient.Registration{DeviceID: "dev_agent", Name: "agent-testpc", TokenURL: authclient.TokenURL, Subject: agentSubject}
}

// agentHome points the registration file and the token cache at a test folder.
func agentHome(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("USERPROFILE", home)
	t.Setenv("HOME", home)
	t.Setenv("FZT_CONFIG_DIR", filepath.Join(home, ".fzt-automate"))
	return home
}

func TestAgentDeviceRequestSendsOnlyThePublicKeyWithThePCsToken(t *testing.T) {
	seen := azureFixture(t, `{"id":"adr_1","status":"pending","pc":"testpc","name":"agent-testpc","approve_url":"https://auth.romaine.life/agent-device/adr_1","request_expires_at":1900000000}`)
	req, err := RequestAgentDevice(context.Background(), map[string]string{"kty": "EC", "crv": "P-256", "x": "a", "y": "b"})
	if err != nil || req.ID != "adr_1" || req.Name != "agent-testpc" || req.ApproveURL != "https://auth.romaine.life/agent-device/adr_1" {
		t.Fatalf("got %+v, %v", req, err)
	}
	r := (*seen)[0]
	if r.Method != "POST" || r.URL.String() != authclient.BaseURL+"/api/agent-devices/requests" || !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
		t.Fatalf("sent %s %s", r.Method, r.URL)
	}
	var body map[string]map[string]string
	json.NewDecoder(r.Body).Decode(&body)
	if len(body) != 1 || body["public_key_jwk"]["x"] != "a" || body["public_key_jwk"]["d"] != "" {
		t.Fatalf("body %v", body)
	}
	for _, bad := range []map[string]string{
		{"kty": "EC", "crv": "P-256", "x": "a", "y": "b", "d": "private"},
		{"kty": "RSA", "n": "a", "e": "AQAB"},
		{"kty": "EC", "crv": "P-256", "x": "a"},
	} {
		if _, err := RequestAgentDevice(context.Background(), bad); err == nil {
			t.Fatalf("filed %v", bad)
		}
	}
}

func TestAgentDeviceWaitReturnsTheRegistrationOnceApproved(t *testing.T) {
	seen := azureFixture(t,
		`{"id":"adr_1","status":"pending"}`,
		`{"id":"adr_1","status":"approved","name":"agent-testpc","decided_by":"nelson@romaine.life","registration":{"device_id":"dev_agent","name":"agent-testpc","token_url":"`+authclient.TokenURL+`","machine_subject":"`+agentSubject+`"}}`)
	got, err := WaitAgentDevice(context.Background(), "adr_1")
	if err != nil || got.Status != "approved" || got.Registration == nil || *got.Registration != agentRegistration() || len(*seen) != 2 {
		t.Fatalf("got %+v after %d calls, %v", got, len(*seen), err)
	}
	if u := (*seen)[0].URL; u.Path != "/api/agent-devices/requests/adr_1" || u.Query().Get("wait") != "10" {
		t.Fatalf("asked %s", u)
	}
}

// agentExchange answers the device-token exchange with token, recording each assertion's kid.
func agentExchange(t *testing.T, token string) *[]string {
	t.Helper()
	kids := []string{}
	oldKey, oldClient := machineKey, requestClient
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	machineKey = func(bool) (authclient.Key, error) { return softwareSigner{key}, nil }
	requestClient = &http.Client{Transport: transport(func(r *http.Request) (*http.Response, error) {
		if r.URL.String() != authclient.TokenURL {
			t.Fatalf("unexpected destination %s", r.URL)
		}
		var body map[string]string
		json.NewDecoder(r.Body).Decode(&body)
		var header struct{ Kid string }
		parts := strings.Split(body["assertion"], ".")
		b, _ := base64.RawURLEncoding.DecodeString(parts[0])
		json.Unmarshal(b, &header)
		kids = append(kids, header.Kid)
		answer, _ := json.Marshal(authclient.Credentials{Token: token, ExpiresAt: time.Now().Add(time.Hour).Unix(), Subject: agentSubject})
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(string(answer))), Request: r}, nil
	})}
	t.Cleanup(func() { machineKey, requestClient = oldKey, oldClient })
	return &kids
}

func agentJWT() string {
	return jwt(map[string]any{"sub": agentSubject, "role": "service", "purpose": "machine", "device": "agent-testpc", "exp": time.Now().Add(time.Hour).Unix()})
}

func TestAdoptSavesTheRegistrationOnlyOnceItsKeyIsProved(t *testing.T) {
	home := agentHome(t)
	kids := agentExchange(t, agentJWT())
	old := machineRegistration
	machineRegistration = authclient.ReadRegistration
	t.Cleanup(func() { machineRegistration = old })
	stale := filepath.Join(home, ".fzt-automate", authclient.MachineTokenFile)
	authclient.Save(stale, authclient.Credentials{Token: machineJWT(time.Now().Add(time.Hour).Unix())})
	if err := AdoptAgentDevice(context.Background(), agentRegistration()); err != nil {
		t.Fatal(err)
	}
	if len(*kids) != 1 || (*kids)[0] != "dev_agent" {
		t.Fatalf("the proof was signed for %v", *kids)
	}
	got, err := authclient.ReadRegistration()
	if err != nil || got != agentRegistration() {
		t.Fatalf("saved %+v, %v", got, err)
	}
	if _, err := os.Stat(stale); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("an earlier key's machine token was kept: %v", err)
	}
}

func TestAdoptRefusesAnotherDevicesRegistrationOrToken(t *testing.T) {
	agentHome(t)
	old := machineRegistration
	machineRegistration = authclient.ReadRegistration
	t.Cleanup(func() { machineRegistration = old })
	for name, reg := range map[string]authclient.Registration{
		"a PC's":               {DeviceID: "dev_pc", Name: "testpc", TokenURL: authclient.TokenURL, Subject: "device:owner/testpc"},
		"another token URL":    {DeviceID: "dev_agent", Name: "agent-testpc", TokenURL: "https://example.com/token", Subject: agentSubject},
		"a mismatched subject": {DeviceID: "dev_agent", Name: "agent-testpc", TokenURL: authclient.TokenURL, Subject: "device:owner/agent-otherpc"},
		"no device id":         {Name: "agent-testpc", TokenURL: authclient.TokenURL, Subject: agentSubject},
	} {
		agentExchange(t, agentJWT())
		if err := AdoptAgentDevice(context.Background(), reg); err == nil {
			t.Fatalf("adopted %s registration", name)
		}
	}
	// auth answering with a token for another device: nothing is saved.
	agentExchange(t, machineJWT(time.Now().Add(time.Hour).Unix()))
	if err := AdoptAgentDevice(context.Background(), agentRegistration()); err == nil {
		t.Fatal("adopted a registration whose exchange named another device")
	}
	if _, err := authclient.ReadRegistration(); err == nil {
		t.Fatal("a refused registration was saved")
	}
}

func TestAnAccountEnrolledAsAPCIsNeverAnAgent(t *testing.T) {
	home := agentHome(t)
	old, oldKey := machineRegistration, machineKey
	machineRegistration = authclient.ReadRegistration
	machineKey = func(bool) (authclient.Key, error) { t.Fatal("a PC's key was opened as an agent's"); return nil, nil }
	t.Cleanup(func() { machineRegistration, machineKey = old, oldKey })
	pc := authclient.Registration{DeviceID: "dev_pc", Name: "testpc", TokenURL: authclient.TokenURL, Subject: "device:owner/testpc"}
	if err := authclient.Save(filepath.Join(home, ".romaine-device.json"), pc); err != nil {
		t.Fatal(err)
	}
	if _, err := AgentPublicKey(); err == nil || !strings.Contains(err.Error(), "testpc") {
		t.Fatalf("a PC's account gave its key as an agent's: %v", err)
	}
	if err := AdoptAgentDevice(context.Background(), agentRegistration()); err == nil {
		t.Fatal("a PC's account adopted an agent registration")
	}
	if got, _ := authclient.ReadRegistration(); got != pc {
		t.Fatalf("the PC's registration became %+v", got)
	}
}
