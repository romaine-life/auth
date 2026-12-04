package main

import (
	"bytes"
	"context"
	"encoding/json"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/romaine-life/auth/internal/client"
)

func capture(t *testing.T) *bytes.Buffer {
	t.Helper()
	var b bytes.Buffer
	old := out
	out = &b
	t.Cleanup(func() { out = old })
	return &b
}

func keys(t *testing.T, line string) []string {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(line), &m); err != nil {
		t.Fatalf("%q isn't one JSON object: %v", line, err)
	}
	var k []string
	for key := range m {
		k = append(k, key)
	}
	sort.Strings(k)
	return k
}

func TestNoWaitPrintsOneLineOfTheContractsShape(t *testing.T) {
	b := capture(t)
	printJSON(Pending{Kind: "break-glass", ID: "bg_1", ApproveURL: "https://auth.romaine.life/break-glass/bg_1", RequestExpiresAt: 1900000000, Reason: "x", Minutes: 60})
	if strings.Count(b.String(), "\n") != 1 {
		t.Fatalf("printed %q", b.String())
	}
	want := []string{"approveUrl", "id", "kind", "minutes", "reason", "requestExpiresAt"}
	if got := keys(t, b.String()); !reflect.DeepEqual(got, want) {
		t.Fatalf("keys %v, want %v", got, want)
	}
	if requestReason("", "  two\n words ") != "two words" || requestReason("auth's", "sent") != "auth's" {
		t.Fatal("reason isn't auth's, or the sent one normalized as auth does")
	}
}

func TestWaitPrintsTheDecisionAndExitsZeroWhateverItIs(t *testing.T) {
	for _, args := range [][]string{{"bg_1", "--json"}, {"--json", "bg_1"}} {
		b := capture(t)
		err := runWait(context.Background(), client.KindBreakGlass, args, func(_ context.Context, id string) (Decided, error) {
			return Decided{Kind: client.KindBreakGlass, ID: id, Status: "expired", RequestExpiresAt: 1900000000}, nil
		})
		if err != nil {
			t.Fatalf("%v: %v", args, err)
		}
		var d Decided
		json.Unmarshal(b.Bytes(), &d)
		if d.ID != "bg_1" || d.Status != "expired" {
			t.Fatalf("%v printed %q", args, b.String())
		}
	}
	if err := runWait(context.Background(), client.KindAzureAccess, nil, nil); err == nil {
		t.Fatal("wait with no id accepted")
	}
}

func TestApproveAndDenyTakeAKindAndAnID(t *testing.T) {
	old := decide
	t.Cleanup(func() { decide = old })
	var asked []string
	decide = func(_ context.Context, kind, id, decision string) (client.Decision, error) {
		asked = append(asked, kind+" "+id+" "+decision)
		status := map[string]string{"approve": "approved", "deny": "denied"}[decision]
		return client.Decision{Kind: kind, ID: id, Status: status, DecidedBy: "nelson@romaine.life", GrantExpiresAt: 1900000000}, nil
	}
	b := capture(t)
	if err := runDecide(context.Background(), "approve", []string{"--kind", "break-glass", "bg_1"}); err != nil {
		t.Fatal(err)
	}
	if err := runDecide(context.Background(), "deny", []string{"aza_1", "--kind", "azure-access"}); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(asked, []string{"break-glass bg_1 approve", "azure-access aza_1 deny"}) {
		t.Fatalf("asked %v", asked)
	}
	if lines := strings.Split(strings.TrimSpace(b.String()), "\n"); len(lines) != 2 ||
		!strings.HasPrefix(lines[0], "Approved break-glass bg_1 as nelson@romaine.life") || lines[1] != "Denied azure-access aza_1 as nelson@romaine.life." {
		t.Fatalf("printed %q", b.String())
	}
	for _, bad := range [][]string{{"bg_1"}, {"--kind", "azure", "aza_1"}, {"--kind", "break-glass"}, {"--kind", "break-glass", "a", "b"}} {
		if err := runDecide(context.Background(), "approve", bad); err == nil {
			t.Fatalf("%v accepted", bad)
		}
	}
	if len(asked) != 2 {
		t.Fatalf("a refused command reached auth: %v", asked)
	}
}

// A PC's request for its agent device (SES-314) is decided like a grant, with no grant end.
func TestAnAgentDeviceRequestIsDecidedInTheWindow(t *testing.T) {
	old := decide
	t.Cleanup(func() { decide = old })
	var asked []string
	decide = func(_ context.Context, kind, id, decision string) (client.Decision, error) {
		asked = append(asked, kind+" "+id+" "+decision)
		return client.Decision{Kind: kind, ID: id, Status: "approved", DecidedBy: "nelson@romaine.life"}, nil
	}
	b := capture(t)
	if err := runDecide(context.Background(), "approve", []string{"--kind", "agent-device", "adr_1"}); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(asked, []string{"agent-device adr_1 approve"}) || strings.TrimSpace(b.String()) != "Approved agent-device adr_1 as nelson@romaine.life." {
		t.Fatalf("asked %v, printed %q", asked, b.String())
	}
	b.Reset()
	if err := runWait(context.Background(), client.KindAgentDevice, []string{"adr_1"}, func(context.Context, string) (Decided, error) {
		return Decided{Kind: client.KindAgentDevice, ID: "adr_1", Status: "approved", DecidedBy: "nelson@romaine.life"}, nil
	}); err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(b.String()) != "Agent device adr_1 approved by nelson@romaine.life." {
		t.Fatalf("printed %q", b.String())
	}
}

// A session's request to continue after its PRs land (AGT-83) is filed with no duration,
// decided in the window, and read back with no grant end.
func TestAContinueRequestIsFiledWithNoMinutesAndDecidedInTheWindow(t *testing.T) {
	oldRequest, oldDecide := requestContinue, decide
	t.Cleanup(func() { requestContinue, decide = oldRequest, oldDecide })
	var filed []string
	requestContinue = func(_ context.Context, reason, session string) (client.ContinueRequest, error) {
		filed = append(filed, session+" "+reason)
		return client.ContinueRequest{ID: "cont_1", Status: "pending", Session: session, Reason: reason,
			ApproveURL: "https://auth.romaine.life/continue/cont_1", RequestExpiresAt: 1900000000}, nil
	}
	b := capture(t)
	if err := runContinue(context.Background(), []string{"request", "--no-wait", "--reason=land the server first", "--session=s-1"}); err != nil {
		t.Fatal(err)
	}
	var p Pending
	if err := json.Unmarshal(b.Bytes(), &p); err != nil || p != (Pending{Kind: "continue", ID: "cont_1",
		ApproveURL: "https://auth.romaine.life/continue/cont_1", RequestExpiresAt: 1900000000, Reason: "land the server first"}) {
		t.Fatalf("printed %q (%v)", b.String(), err)
	}
	for _, bad := range [][]string{
		{"request", "--no-wait", "--reason=x", "--session=s-1", "--minutes=60"},
		{"request", "--no-wait", "--reason=x"},
		{"request", "--no-wait", "--session=s-1"},
		{"grant"},
		nil,
	} {
		if err := runContinue(context.Background(), bad); err == nil {
			t.Fatalf("%v accepted", bad)
		}
	}
	if len(filed) != 1 {
		t.Fatalf("a refused command filed a request: %v", filed)
	}

	decide = func(_ context.Context, kind, id, decision string) (client.Decision, error) {
		return client.Decision{Kind: kind, ID: id, Status: "approved", DecidedBy: "nelson@romaine.life"}, nil
	}
	b.Reset()
	if err := runDecide(context.Background(), "approve", []string{"--kind", "continue", "cont_1"}); err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(b.String()) != "Approved continue cont_1 as nelson@romaine.life." {
		t.Fatalf("printed %q", b.String())
	}
	b.Reset()
	if err := runWait(context.Background(), client.KindContinue, []string{"cont_1"}, func(context.Context, string) (Decided, error) {
		return Decided{Kind: client.KindContinue, ID: "cont_1", Status: "approved", DecidedBy: "nelson@romaine.life"}, nil
	}); err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(b.String()) != "Continue after landing cont_1 approved by nelson@romaine.life." {
		t.Fatalf("printed %q", b.String())
	}
}

func TestGivePrintsOneLineAndRefusesAnythingButBreakGlass(t *testing.T) {
	old := give
	t.Cleanup(func() { give = old })
	var asked []string
	give = func(_ context.Context, kind, session string, minutes int) (client.Given, error) {
		asked = append(asked, kind, session)
		return client.Given{Kind: kind, ID: "bg_g1", Status: "approved", Session: session, GrantExpiresAt: 1900000000}, nil
	}
	b := capture(t)
	if err := runGive(context.Background(), []string{"--kind", "break-glass", "--session", "s-1", "--minutes", "240"}); err != nil {
		t.Fatal(err)
	}
	if strings.Count(b.String(), "\n") != 1 || !reflect.DeepEqual(keys(t, b.String()), []string{"grantExpiresAt", "id", "kind", "session", "status"}) {
		t.Fatalf("printed %q", b.String())
	}
	for _, args := range [][]string{
		{"--kind", "azure-access", "--session", "s-1", "--minutes", "60"},
		{"--kind", "break-glass", "--minutes", "60"},
		{"--kind", "break-glass", "--session", "s-1"},
		{"--kind", "break-glass", "--session", "s-1", "--minutes", "60", "extra"},
	} {
		if err := runGive(context.Background(), args); err == nil {
			t.Fatalf("%v accepted", args)
		}
	}
	if len(asked) != 2 {
		t.Fatalf("a refused give was sent: %v", asked)
	}
}

func TestStatusAllPrintsEveryGrantAsOneArrayAndFailsWithNone(t *testing.T) {
	b := capture(t)
	grants := []client.BreakGlassGrant{
		{ID: "bg_1", Kind: "scoped", Session: "s-1", GrantExpiresAt: 900, Scope: "ssh upstairspc"},
		{ID: "aza_1", Kind: "azure", Session: "s-1", GrantExpiresAt: 100},
	}
	if err := printGrants("s-1", grants, true); err != nil {
		t.Fatal(err)
	}
	if strings.Count(b.String(), "\n") != 1 {
		t.Fatalf("printed %q", b.String())
	}
	var got []map[string]any
	if err := json.Unmarshal(b.Bytes(), &got); err != nil || len(got) != 2 || got[0]["scope"] != "ssh upstairspc" || got[0]["kind"] != "scoped" {
		t.Fatalf("printed %q: %v", b.String(), err)
	}
	if _, has := got[1]["scope"]; has {
		t.Fatalf("an Azure grant carries a scope: %v", got[1])
	}
	if err := printGrants("s-1", []client.BreakGlassGrant{}, true); err == nil {
		t.Fatal("a session with no grant exits 0")
	}
}

func TestNoWaitCarriesAScopedRequestsScope(t *testing.T) {
	b := capture(t)
	printJSON(Pending{Kind: "break-glass", ID: "bg_1", ApproveURL: "u", RequestExpiresAt: 1, Reason: "x", Minutes: 60, Scope: "gh romaine-life/*"})
	if got := keys(t, b.String()); !reflect.DeepEqual(got, []string{"approveUrl", "id", "kind", "minutes", "reason", "requestExpiresAt", "scope"}) {
		t.Fatalf("keys %v", got)
	}
}

// A cluster token is for the Claude session it runs in, which kubectl's exec plugin inherits
// as CLAUDE_CODE_SESSION_ID, unless --session names one (ATC-293).
func TestClusterTokenIsForTheClaudeSessionItRunsIn(t *testing.T) {
	env := func(v string) func(string) string {
		return func(k string) string {
			if k == "CLAUDE_CODE_SESSION_ID" {
				return v
			}
			return ""
		}
	}
	if got := clusterSession("", env(" s-env ")); got != "s-env" {
		t.Fatalf("from the environment got %q", got)
	}
	if got := clusterSession("s-flag", env("s-env")); got != "s-flag" {
		t.Fatalf("--session got %q", got)
	}
	if got := clusterSession("", env("")); got != "" {
		t.Fatalf("with neither got %q", got)
	}
	if err := runCluster(context.Background(), []string{"token", "extra"}); err == nil {
		t.Fatal("an extra argument was accepted")
	}
}
