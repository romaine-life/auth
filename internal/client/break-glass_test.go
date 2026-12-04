package client

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	authclient "forgejo.romaine.life/romaine-life/auth-client"
)

func TestBreakGlassRequestSendsSessionWithMachineToken(t *testing.T) {
	seen := azureFixture(t, `{"id":"bg_1","status":"pending","session":"s-1","minutes":60,"approveUrl":"https://auth.romaine.life/break-glass/bg_1","requestExpiresAt":1900000000}`)
	req, err := RequestBreakGlass(context.Background(), "move the runner keys", "s-1", 60, "")
	if err != nil || req.ID != "bg_1" || req.ApproveURL != "https://auth.romaine.life/break-glass/bg_1" || req.RequestExpiresAt != 1900000000 {
		t.Fatalf("got %+v, %v", req, err)
	}
	r := (*seen)[0]
	if r.Method != "POST" || r.URL.String() != authclient.BaseURL+"/api/break-glass/requests" || !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
		t.Fatalf("sent %s %s", r.Method, r.URL)
	}
	var body map[string]any
	json.NewDecoder(r.Body).Decode(&body)
	if body["reason"] != "move the runner keys" || body["session"] != "s-1" || body["minutes"] != float64(60) {
		t.Fatalf("body %v", body)
	}
	if _, sent := body["scope"]; sent {
		t.Fatalf("a full request sent a scope: %v", body)
	}
}

func TestBreakGlassRequestSendsItsScope(t *testing.T) {
	seen := azureFixture(t, `{"id":"bg_1","status":"pending","session":"s-1","minutes":60,"scope":"ssh upstairspc"}`)
	req, err := RequestBreakGlass(context.Background(), "x", "s-1", 60, "ssh upstairspc")
	if err != nil || req.Scope != "ssh upstairspc" {
		t.Fatalf("got %+v, %v", req, err)
	}
	var body map[string]any
	json.NewDecoder((*seen)[0].Body).Decode(&body)
	if body["scope"] != "ssh upstairspc" {
		t.Fatalf("body %v", body)
	}
}

// The single grant an owner-guard that predates scoped grants reads is never a scoped one;
// every grant, scoped ones included, is SessionGrants' (ATC-293).
func TestSessionBreakGlassNeverReturnsAScopedGrant(t *testing.T) {
	answer := `[{"id":"bg_1","kind":"scoped","scope":"ssh upstairspc","session":"s-1","grantExpiresAt":900},{"id":"aza_1","kind":"azure","session":"s-1","grantExpiresAt":100},{"id":"bg_2","kind":"scoped","scope":"cluster","session":"s-2","grantExpiresAt":900}]`
	scopedOnly := `[{"id":"bg_1","kind":"scoped","scope":"ssh upstairspc","session":"s-1","grantExpiresAt":900}]`
	azureFixture(t, answer, scopedOnly, answer)
	got, err := SessionBreakGlass(context.Background(), "s-1", true)
	if err != nil || got == nil || got.ID != "aza_1" {
		t.Fatalf("with a scoped and an Azure grant got %+v, %v", got, err)
	}
	got, err = SessionBreakGlass(context.Background(), "s-1", true)
	if err != nil || got != nil {
		t.Fatalf("with a scoped grant alone got %+v, %v", got, err)
	}
	all, err := SessionGrants(context.Background(), "s-1", true)
	if err != nil || len(all) != 2 || all[0].ID != "bg_1" || all[0].Kind != "scoped" || all[0].Scope != "ssh upstairspc" || all[1].ID != "aza_1" {
		t.Fatalf("every grant of s-1: %+v, %v", all, err)
	}
}

func TestBreakGlassWaitAsksAgainUntilDecided(t *testing.T) {
	seen := azureFixture(t,
		`{"id":"bg_1","status":"pending"}`,
		`{"id":"bg_1","status":"denied","decidedBy":"nelson@romaine.life"}`)
	got, err := WaitBreakGlass(context.Background(), "bg_1")
	if err != nil || got.Status != "denied" || got.DecidedBy != "nelson@romaine.life" || len(*seen) != 2 {
		t.Fatalf("got %+v after %d calls, %v", got, len(*seen), err)
	}
	if u := (*seen)[0].URL; u.Path != "/api/break-glass/requests/bg_1" || u.Query().Get("wait") != "10" {
		t.Fatalf("asked %s", u)
	}
}

func TestSessionBreakGlassFindsOnlyThatSession(t *testing.T) {
	answer := `[{"id":"bg_1","session":"s-1","grantExpiresAt":100},{"id":"bg_2","session":"s-2","grantExpiresAt":300},{"id":"bg_3","session":"s-1","grantExpiresAt":200}]`
	seen := azureFixture(t, answer, answer)
	got, err := SessionBreakGlass(context.Background(), "s-1", false)
	if err != nil || got == nil || got.ID != "bg_3" || got.Kind != "break-glass" {
		t.Fatalf("got %+v, %v", got, err)
	}
	if (*seen)[0].URL.String() != authclient.BaseURL+"/api/break-glass/active" {
		t.Fatalf("asked %s", (*seen)[0].URL)
	}
	none, err := SessionBreakGlass(context.Background(), "s-9", false)
	if err != nil || none != nil {
		t.Fatalf("a session with no grant got %+v, %v", none, err)
	}
}

func TestSessionBreakGlassAsksForAzureGrantsAndPrefersBreakGlass(t *testing.T) {
	both := `[{"id":"aza_1","kind":"azure","session":"s-1","grantExpiresAt":900},{"id":"bg_1","kind":"break-glass","session":"s-1","grantExpiresAt":100}]`
	azureOnly := `[{"id":"aza_1","kind":"azure","session":"s-1","grantExpiresAt":900}]`
	seen := azureFixture(t, both, azureOnly)
	got, err := SessionBreakGlass(context.Background(), "s-1", true)
	if err != nil || got == nil || got.ID != "bg_1" {
		t.Fatalf("with both kinds got %+v, %v", got, err)
	}
	if u := (*seen)[0].URL; u.Path != "/api/break-glass/active" || u.Query().Get("include") != "azure" {
		t.Fatalf("asked %s", u)
	}
	got, err = SessionBreakGlass(context.Background(), "s-1", true)
	if err != nil || got == nil || got.ID != "aza_1" || got.Kind != "azure" {
		t.Fatalf("with an Azure grant alone got %+v, %v", got, err)
	}
}

func TestAzureRequestSendsSessionOnlyWhenGiven(t *testing.T) {
	seen := azureFixture(t, `{"id":"aza_1","status":"pending","session":"s-1"}`, `{"id":"aza_2","status":"pending"}`)
	if _, err := RequestAzureAccess(context.Background(), "read the cluster", "s-1", 30); err != nil {
		t.Fatal(err)
	}
	if _, err := RequestAzureAccess(context.Background(), "read the cluster", "", 30); err != nil {
		t.Fatal(err)
	}
	var with, without map[string]any
	json.NewDecoder((*seen)[0].Body).Decode(&with)
	json.NewDecoder((*seen)[1].Body).Decode(&without)
	if with["session"] != "s-1" {
		t.Fatalf("with a session sent %v", with)
	}
	if _, ok := without["session"]; ok {
		t.Fatalf("without a session sent %v", without)
	}
}

func TestClusterTokenAsksForTheBreakGlassAudienceForItsSession(t *testing.T) {
	fixture(t, 200, "")
	var body map[string]string
	requestClient = &http.Client{Transport: transport(func(r *http.Request) (*http.Response, error) {
		json.NewDecoder(r.Body).Decode(&body)
		return &http.Response{StatusCode: 200, Header: make(http.Header), Request: r,
			Body: io.NopCloser(strings.NewReader(`{"token":"tok","expires_at":1900000000,"device":"testpc","grant_id":"bg_1","session":"s-1"}`))}, nil
	})}
	got, err := GetClusterToken(context.Background(), "s-1")
	if err != nil || got.Token != "tok" || got.GrantID != "bg_1" || body["audience"] != "home-cluster-break-glass" || body["session"] != "s-1" {
		t.Fatalf("got %+v having sent %v, %v", got, body, err)
	}
	// The session is bound to the assertion: its request_hash covers {audience, session}, the
	// same vector as src/machine-helpers.test.ts.
	payload, _ := base64.RawURLEncoding.DecodeString(strings.Split(body["assertion"], ".")[1])
	var claims map[string]any
	json.Unmarshal(payload, &claims)
	if claims["request_hash"] != "08be85681ab99f0e2521f2d393307d8d7cf95d8368aabe490e0fc319592818b9" {
		t.Fatalf("request_hash %v", claims["request_hash"])
	}
}

// A cluster token is for a Claude session (ATC-293): without one it is never asked for.
func TestClusterTokenWithoutASessionIsNeverAsked(t *testing.T) {
	fixture(t, 200, "")
	requestClient = &http.Client{Transport: transport(func(r *http.Request) (*http.Response, error) {
		t.Fatalf("asked %s without a session", r.URL)
		return nil, nil
	})}
	if _, err := GetClusterToken(context.Background(), ""); err == nil {
		t.Fatal("no session got a token")
	}
}

func TestExecCredentialIsWhatKubectlReads(t *testing.T) {
	b, err := ExecCredential(ClusterToken{Token: "tok", ExpiresAt: 1900000000})
	want := `{"apiVersion":"client.authentication.k8s.io/v1","kind":"ExecCredential","status":{"expirationTimestamp":"2030-03-17T17:46:40Z","token":"tok"}}`
	if err != nil || string(b) != want {
		t.Fatalf("got %s, %v", b, err)
	}
}

func TestContinueRequestSendsSessionAndNoMinutes(t *testing.T) {
	seen := azureFixture(t, `{"id":"cont_1","status":"pending","session":"s-1","reason":"land the server first","approveUrl":"https://auth.romaine.life/continue/cont_1","requestExpiresAt":1900000000}`)
	req, err := RequestContinue(context.Background(), "land the server first", "s-1")
	if err != nil || req.ID != "cont_1" || req.ApproveURL != "https://auth.romaine.life/continue/cont_1" || req.RequestExpiresAt != 1900000000 {
		t.Fatalf("got %+v, %v", req, err)
	}
	r := (*seen)[0]
	if r.Method != "POST" || r.URL.String() != authclient.BaseURL+"/api/continue/requests" || !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
		t.Fatalf("sent %s %s", r.Method, r.URL)
	}
	var body map[string]any
	json.NewDecoder(r.Body).Decode(&body)
	if _, ok := body["minutes"]; ok || body["reason"] != "land the server first" || body["session"] != "s-1" {
		t.Fatalf("body %v", body)
	}
}

func TestContinueWaitAsksAgainUntilDecided(t *testing.T) {
	seen := azureFixture(t,
		`{"id":"cont_1","status":"pending"}`,
		`{"id":"cont_1","status":"approved","decidedBy":"nelson@romaine.life"}`)
	got, err := WaitContinue(context.Background(), "cont_1")
	if err != nil || got.Status != "approved" || got.DecidedBy != "nelson@romaine.life" || len(*seen) != 2 {
		t.Fatalf("got %+v after %d calls, %v", got, len(*seen), err)
	}
	if u := (*seen)[0].URL; u.Path != "/api/continue/requests/cont_1" || u.Query().Get("wait") != "10" {
		t.Fatalf("asked %s", u)
	}
}
