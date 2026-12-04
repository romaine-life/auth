package client

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	authclient "forgejo.romaine.life/romaine-life/auth-client"
)

// decideFixture answers the decide endpoint with status and answer, and records the request.
func decideFixture(t *testing.T, status int, answer string) **http.Request {
	t.Helper()
	var seen *http.Request
	oldReg, oldKey, oldClient := machineRegistration, machineKey, requestClient
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	machineRegistration = func() (authclient.Registration, error) {
		return authclient.Registration{DeviceID: "dev_test", Name: "nelsonpc", TokenURL: authclient.TokenURL}, nil
	}
	machineKey = func(bool) (authclient.Key, error) { return softwareSigner{key}, nil }
	requestClient = &http.Client{Transport: transport(func(r *http.Request) (*http.Response, error) {
		if seen != nil {
			t.Fatalf("a second request %s", r.URL)
		}
		seen = r
		return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(answer)), Request: r}, nil
	})}
	t.Cleanup(func() { machineRegistration, machineKey, requestClient = oldReg, oldKey, oldClient })
	return &seen
}

func TestDecideSignsTheDecisionForTheDecideEndpoint(t *testing.T) {
	seen := decideFixture(t, 200, `{"kind":"break-glass","id":"bg_abc-_1","status":"approved","decidedBy":"nelson@romaine.life","grantExpiresAt":1900000000}`)
	got, err := Decide(context.Background(), KindBreakGlass, "bg_abc-_1", "approve")
	if err != nil || got.Status != "approved" || got.DecidedBy != "nelson@romaine.life" || got.GrantExpiresAt != 1900000000 {
		t.Fatalf("got %+v, %v", got, err)
	}
	r := *seen
	if r.Method != "POST" || r.URL.String() != DecideURL || r.Header.Get("Authorization") != "" {
		t.Fatalf("sent %s %s with Authorization %q", r.Method, r.URL, r.Header.Get("Authorization"))
	}
	var body map[string]string
	json.NewDecoder(r.Body).Decode(&body)
	if body["kind"] != "break-glass" || body["id"] != "bg_abc-_1" || body["decision"] != "approve" {
		t.Fatalf("body %v", body)
	}
	payload, _ := base64.RawURLEncoding.DecodeString(strings.Split(body["assertion"], ".")[1])
	var claims map[string]any
	json.Unmarshal(payload, &claims)
	// The same vector is in src/approvals.test.ts: both sides must hash the same bytes.
	if claims["aud"] != DecideURL || claims["iss"] != "dev_test" ||
		claims["request_hash"] != "6914edbc5e138bd8ac1442e68f279aeec0fec515b38aa1e567c1befbc5cf02a8" {
		t.Fatalf("claims %v", claims)
	}
}

// A continue request (AGT-83) is decided like a grant; approved, it has no grant end.
func TestDecideSignsAContinueDecision(t *testing.T) {
	seen := decideFixture(t, 200, `{"kind":"continue","id":"cont_x","status":"approved","decidedBy":"nelson@romaine.life","grantExpiresAt":null}`)
	got, err := Decide(context.Background(), KindContinue, "cont_x", "approve")
	if err != nil || got.Status != "approved" || got.GrantExpiresAt != 0 {
		t.Fatalf("got %+v, %v", got, err)
	}
	var body map[string]string
	json.NewDecoder((*seen).Body).Decode(&body)
	payload, _ := base64.RawURLEncoding.DecodeString(strings.Split(body["assertion"], ".")[1])
	var claims map[string]any
	json.Unmarshal(payload, &claims)
	// The same vector is in src/approvals.test.ts.
	if body["kind"] != "continue" || claims["request_hash"] != "035af616b94f80f4ac7214218c6fded30328834b6d71377e5539bc61adac321a" {
		t.Fatalf("body %v, claims %v", body, claims)
	}
}

func TestDecideRefusalCarriesAuthsMessage(t *testing.T) {
	decideFixture(t, 409, `{"error":"nothing changed: the request is expired","reason":"not_pending"}`)
	_, err := Decide(context.Background(), KindAzureAccess, "aza_1", "deny")
	if err == nil || !strings.Contains(err.Error(), "the request is expired") || !strings.Contains(err.Error(), "not_pending") {
		t.Fatalf("got %v", err)
	}
}

func TestDecideRefusesAnUnknownKindOrDecisionUnsent(t *testing.T) {
	seen := decideFixture(t, 200, `{}`)
	if _, err := Decide(context.Background(), "azure", "aza_1", "approve"); err == nil {
		t.Fatal("kind azure accepted")
	}
	if _, err := Decide(context.Background(), KindBreakGlass, "bg_1", "revoke"); err == nil {
		t.Fatal("decision revoke accepted")
	}
	if *seen != nil {
		t.Fatal("a refused decision was sent")
	}
}

// Nelson's give (ATC-293) is signed like a decision, for the give endpoint.
func TestGiveSignsTheGrantForTheGiveEndpoint(t *testing.T) {
	const session = "0f8e2c1a-5b7d-4e2f-9a31-6c4d8b2e7f10"
	seen := decideFixture(t, 200, `{"kind":"break-glass","id":"bg_g1","status":"approved","session":"`+session+`","grantExpiresAt":1900000000}`)
	got, err := Give(context.Background(), KindBreakGlass, session, 120)
	if err != nil || got.ID != "bg_g1" || got.Status != "approved" || got.GrantExpiresAt != 1900000000 {
		t.Fatalf("got %+v, %v", got, err)
	}
	r := *seen
	if r.Method != "POST" || r.URL.String() != GiveURL || r.Header.Get("Authorization") != "" {
		t.Fatalf("sent %s %s with Authorization %q", r.Method, r.URL, r.Header.Get("Authorization"))
	}
	var body map[string]any
	json.NewDecoder(r.Body).Decode(&body)
	if body["kind"] != "break-glass" || body["session"] != session || body["minutes"] != float64(120) {
		t.Fatalf("body %v", body)
	}
	payload, _ := base64.RawURLEncoding.DecodeString(strings.Split(body["assertion"].(string), ".")[1])
	var claims map[string]any
	json.Unmarshal(payload, &claims)
	// The same vector is in src/break-glass.test.ts: both sides must hash the same bytes.
	if claims["aud"] != "https://auth.romaine.life/api/approvals/give" ||
		claims["request_hash"] != "f38706166fa889af8fa567741e01776672fdab574ac1885ec68a52c2826b4c20" {
		t.Fatalf("claims %v", claims)
	}
}

func TestGiveRefusesAnotherKindUnsentAndAnUnapprovedAnswer(t *testing.T) {
	seen := decideFixture(t, 200, `{"kind":"break-glass","id":"","status":"pending"}`)
	if _, err := Give(context.Background(), KindAzureAccess, "s-1", 60); err == nil || *seen != nil {
		t.Fatalf("kind azure-access: %v, sent %v", err, *seen != nil)
	}
	if _, err := Give(context.Background(), KindBreakGlass, "s-1", 60); err == nil {
		t.Fatal("an answer that isn't an approved grant was taken as one")
	}
}
