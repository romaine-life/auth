// Package client is romaine-auth's own commands: enrolling a machine, personal sign-in,
// SSH, Azure and break-glass grants, approvals, the tailnet and the PC sign-in certificate.
// They sign as the machine through auth-client, the library home tools import, which holds
// the machine key, its assertions and the calls to auth's token endpoint.
package client

import (
	"context"
	"errors"
	"net/http"
	"net/url"

	authclient "forgejo.romaine.life/romaine-life/auth-client"
	"forgejo.romaine.life/romaine-life/netclient"
)

// The machine's registration and key, replaced by tests.
var machineRegistration = authclient.ReadRegistration
var machineKey = authclient.OpenKey

// requestClient calls auth.romaine.life. Like every client here it has no total timeout:
// netclient bounds connection setup, the wait for headers and body stalls, and retries
// transient failures. It never follows a redirect.
var requestClient = newClient()

// newClient is a netclient that never follows a redirect: a credential goes only to the
// URL it was meant for.
func newClient() *http.Client {
	c := netclient.New(netclient.Options{})
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return c
}

// netDetail is a failed call's own reason, without the method and URL http.Client adds.
func netDetail(err error) string {
	var u *url.Error
	if errors.As(err, &u) {
		return u.Err.Error()
	}
	return err.Error()
}

// post sends body to one of auth's endpoints as bearer, when it isn't empty.
func post(ctx context.Context, url string, body any, bearer string, out any) error {
	return authclient.Post(ctx, requestClient, url, body, bearer, out)
}

// exchangeInto signs an assertion for the fields with this machine's key and decodes
// auth's answer into result.
func exchangeInto(ctx context.Context, fields map[string]string, result any) error {
	reg, e := machineRegistration()
	if e != nil {
		return e
	}
	return exchangeWith(ctx, reg, fields, result)
}

// exchangeWith signs the assertion with this account's key for the given registration, saved
// or not yet (AdoptAgentDevice).
func exchangeWith(ctx context.Context, reg authclient.Registration, fields map[string]string, result any) error {
	s, e := machineKey(false)
	if e != nil {
		return &authclient.AuthError{Kind: "key", Detail: "the machine key is unavailable or locked"}
	}
	defer s.Close()
	return authclient.ExchangeWith(ctx, requestClient, reg, s, fields, result)
}

// Enroll makes the machine key, has the person signing in sponsor it, and saves the
// machine's registration.
func Enroll(ctx context.Context, name string) (authclient.Registration, error) {
	var reg authclient.Registration
	s, e := authclient.OpenKey(true)
	if e != nil {
		return reg, e
	}
	s.Close()
	jwk, e := authclient.PublicJWK()
	if e != nil {
		return reg, e
	}
	human, e := HumanLogin(ctx)
	if e != nil {
		return reg, e
	}
	e = post(ctx, authclient.BaseURL+"/api/auth/device/enroll", map[string]any{"name": name, "public_key_jwk": jwk}, human.Token, &reg)
	if e != nil {
		return reg, e
	}
	if reg.TokenURL != authclient.TokenURL || reg.DeviceID == "" {
		return reg, errors.New("invalid enrollment response")
	}
	return reg, authclient.Save(authclient.RegistrationPath(), reg)
}
