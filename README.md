# auth

Central auth service for `*.romaine.life`. Apps redirect users here to sign in
with Microsoft / Google, then verify the issued JWTs against this service's
JWKS endpoint. Replaces the per-app `microsoft-routes.js` + shared
`api-jwt-signing-secret` pattern that previously lived in kill-me, plant-agent,
investing, house-hunt, and fzt-frontend.

## Machine authentication

Machine authentication uses a distinct `role=service, purpose=machine` account per
registered machine, with a 15-minute first-party token. The human who enrolls its
public key is the sponsor, not the identity the machine later presents. A machine
account never becomes a human account itself; its grants live on its own account's
`apps` object. The one exception: a device on `APPROVER_DEVICES`
(`src/device-helpers.ts`) may approve or deny a pending break-glass or Azure access
request as its sponsor, who must be an administrator (Deciding from an approver device,
below). It decides that one request; it mints nothing and signs in as no one. `apps.fzt.owner_sub` grants writes to that owner's
menu and bookmark trees, and `apps.ssh` is an explicit array of `{target,user}`.

## PC sign-in

A home PC's browser is signed in as the PC's sponsor with no prompt, because being
signed in to the PC's Windows account is the proof (AUT-13). `romaine-auth pc-cert`
puts a self-signed certificate over the PC's TPM device key in the Windows user's
personal certificate store; its subject and issuer are `CN=romaine.life PC sign-in` on
every PC, and it lasts ten years, since nothing checks its dates. home-sync runs it,
and sets Chrome's `AutoSelectCertificateForUrls` and Firefox's client-certificate
preferences so neither browser asks which certificate to send.

When a sign-in finds no session, the page asks `https://pc.auth.romaine.life` first.
The gateway requests the certificate there, naming only that issuer, and forwards it
to the pod's own port 8081, which serves that one endpoint and which a NetworkPolicy
lets only the gateway's proxies reach, so no one inside the cluster can forge the
forwarded certificate (`k8s/templates/pc-sign-in.yaml`);
auth trusts it only when its public key is a device's enrolled key that isn't revoked,
and the TLS handshake has already proven the browser holds that key. auth answers
with a one-time code, which the page redeems on auth.romaine.life for an ordinary
session of the device's sponsor, the same user, role and apps as a Microsoft or
Google sign-in, then carries on where the sign-in was going. Without the certificate
the page shows the Microsoft and Google choices at once. Revoking the device ends PC
sign-in from it; sessions it already made last their normal time.

Any process running as that Windows user can use the key, so whatever runs as the
user (Claude sessions included) can be signed in as the sponsor, admin role included.
Nelson accepted that (AUT-13); a separate Windows account for agents is the fix if it
matters.

Home tools sign in as their machine with
[auth-client](https://forgejo.romaine.life/ix/auth-client), the library that was
this repository's `client` package (AUT-14). It holds the machine key, its assertions, auth's
token exchange, home tokens, OpenBao calls and OpenProject credentials. `romaine-auth`'s own
commands are the C program here (`src/*.c`), built on auth-client, so a release of this
repository reaches no other tool. The machine key is the Windows TPM key; there is no
plaintext key fallback, and on Linux and macOS a command that needs the key answers that
machine authentication is available on Windows only (auth-client keeps no Linux or
macOS key store: nothing at home calls one). The TPM takes one command at a time and turns the
rest away while busy, so a busy answer is retried for up to ten seconds (AUT-5). `user-login` stores personal credentials in `user-token.json`;
machine refresh uses `machine-token.json`. Neither reads the old mixed
`auth-token.json`, and machine renewal never updates a human credential.

```sh
romaine-auth enroll nelson-laptop
romaine-auth pc-cert
romaine-auth whoami
romaine-auth user-login
romaine-auth whoami --human
romaine-auth ssh --user nelson nelsonpc hostname
romaine-auth ssh -t --user nelson nelsonpc ordos -L at session attach
romaine-auth op get /api/v3/users/me
romaine-auth bao get secret/data/home/ntfy
romaine-auth home-token --role shows --out FILE
romaine-auth version
```

`bao` (auth-client's `BaoRequest`) makes one OpenBao API call as this machine's device login, at a path under `/v1/` (`get`, `list`, `post`, `patch`, `delete`; a body from a file or `--body-stdin`, never the command line). `patch` sends a JSON merge patch, so `{"data":{"key":null}}` removes one value. What it may do is the device role's policies in nelsong6/openbao; the home PCs Claude works on keep every secret there (BAO-12).

`ssh` (`client::ssh`) trades a fresh key for a short-lived certificate and runs the system OpenSSH client with it, so known-host checks and terminal handling stay OpenSSH's. Everything after `HOST` is the remote command. `-t`, before `HOST`, asks OpenSSH for a terminal (its own `-t`), which an interactive remote command such as `ordos -L at session attach` needs (AUT-12). Without `-t`, a remote command gets OpenSSH's `-T`. The remote command reads this program's stdin when it is a terminal or a file (`romaine-auth ssh --user nelson nelsonpc sort < list`). A piped stdin goes on only with `-stdin`; otherwise ssh gets `-n`, because a pipe its starter leaves open (a scheduled task's, an agent tool's) held Windows' OpenSSH open after the remote command ended (AUT-21, v0.1.30). `romaine-auth ssh` ends with ssh's exit code: the remote command's, or ssh's own 255. Each run's key folder is named for its certificate's expiry, and every run first removes the expired ones that killed runs left.

`romaine-auth` is C since ORD-369, ported from its Rust (AUT-18, itself carried over from the
Go): `src/cmd.c` is the command line (each command's flags read by decl and worded as Go's
`flag` package did), `src/client.c`, `azure.c`, `grants.c`, `ssh.c`, `ssh_host.c` (over ix/auth-client's ssh-host calls, AUT-21) and
`tailnet.c` and `tailscaled.c` its calls, `sshwire.c` the SSH formats, and `os.c`
what it asks of the system itself. anvil/builder builds it and runs `test/auth_test.c`; the C suite
also runs clang-tidy and the house checker. The differences from the Rust are listed on
ORD-369. One difference from the Go: a `grant` file's string escapes are sent as Go escapes
the characters, where Go's Marshal kept them as written.

Every call `romaine-auth` and auth-client make to auth, OpenBao, OpenProject or Tailscale
goes through [netclient](https://forgejo.romaine.life/ix/netclient), the home
tools' client for slow, lossy links (a hotel Wi-Fi at 250 ms and heavy loss, with the
tunnel home up). No call has a total-duration cap. Connecting and the TLS handshake are
bounded at 30 seconds each and the wait for response headers at 60; a response body fails
only after 60 seconds with no byte arriving. Dial errors, timeouts, connection resets and
HTTP 502/503/504 are retried with capped exponential backoff and jitter (one second
doubling to 30 seconds) for up to ten minutes, each retry printing
`slow link to <host>: <short error>, retrying (n) in <d>` to stderr, and a call that never
gets through fails naming the host and how long it was tried. A request is resent only
when that cannot repeat an action: a failure before any byte of it was written is resent
whatever the method, and a later one only for GET, HEAD, OPTIONS, PUT or DELETE, or a
request the code marks `netclient.Idempotent` (only the OpenProject client-credentials
grant, which just issues another token). So `op post`/`op patch` (`work-item-management set`, `work-item-management comment`), OpenBao
logins and writes, and auth's token exchanges are never resent once sent, nor on a 5xx.
Redirect policy is each client's own: auth, OpenBao and OpenProject calls never follow one.

`home-token` (auth-client's `HomeToken`) gets a five-minute token OpenBao signs for a home service, with no call to this service, and reuses it from `home-token-<role>.json` beside `machine-token.json` until a minute before it expires; `IsHomeDevice` recognizes one, and its `device` claim names the machine, because its `sub` is an OpenBao entity UUID.

Enrollment uses a recent browser sign-in only to authorize the public-key registration.
Re-enrollment changes the key registration while keeping the machine account stable.
`grant MACHINE-SUBJECT APPS-JSON-FILE` needs a recent personal administrator sign-in.
ix/auth-client's ssh-host calls do this work, for home-sync too (AUT-21). An administrator installs host trust with `ssh-host --user USER --principals FILE`;
the principals are target-qualified machine identities, one per line, as returned
by the SSH exchange. A home PC's file may also hold the one line that lets a release job's
certificate run at-update ([A release job's certificate](#a-release-jobs-certificate-aht-231)),
accepted only with its forced command and `restrict`. The command checks the SSH configuration before replacing it,
keeps the prior configuration, and reloads the host's SSH listener.
`ssh-host --user USER --principals FILE --check` changes nothing: it prints `current`
when the installed CA key, principals and SSH configuration match, otherwise one line
per part that differs.
`ssh-host --installed` changes nothing: it prints each OS login with installed
principals, or `none`. `ssh-host --user USER --remove` deletes that login's
principals; removing the last login's also removes the CA key and the SSH
configuration block, checked and reloaded the same way.
On macOS and Linux, `ssh-host --user USER --principals FILE --user-scope` instead
installs the CA and exact principal list in the current account's `authorized_keys`.
This needs no administrator access or listener restart and preserves existing keys.
OS logins containing `@`, such as a macOS directory account, are accepted literally.

`POST /api/auth/device/token` requires an explicit audience: `machine` for first-party credentials, or `audience=ssh` with `public_key`, `target` and
`user`, returning a certificate lasting at most ten minutes. It requires `request_hash`,
the hexadecimal SHA-256 of sorted-key JSON containing the request fields other than
`assertion`. `audience=tailscale` returns a five-minute federation token, subject `machine:<device name>`, for the romaine.life tailnet's trust credential (the one exact `api.tailscale.com/...` entry in `FEDERATION_AUDIENCE_ALLOWLIST`): the machine trades it at Tailscale for a tagged, pre-approved join, so a home PC rejoins the tailnet with no browser sign-in and no stored key (AUT-10).

auth has no OpenProject audience: OpenProject answers at home only, so
`romaine-auth token --audience openproject` and `romaine-auth op` read the machine's own
OpenProject client from OpenBao (`secret/devices/<device>/openproject`, nelsong6/openbao)
with its device login and sign in to OpenProject directly. homesvc's `machine-account`
provisions those clients, a distinct OpenProject administrator account per machine
(Nelson's current permission choice).

Revocation stops new exchanges. Already-issued credentials expire naturally: fifteen
minutes for first-party machine tokens and ten for SSH certificates. Old clients omitting the audience are refused so they cannot select machine subjects as personal trees. Legacy device-as-human tokens must be
discarded by clients; fzt rejects them. Other existing JWT verifiers may accept such
tokens until their original 24-hour expiry.

## Tokens: the library (ORD-1174)

`include/auth_token.h` is the C side's token library, moved here from ix/source (ORD-1173) so that
auth and source share one copy. It checks JWTs (RS256 and ES256) against the issuers a program
trusts (`auth_trust`: an issuer's JWKS read through the host's fetch, re-read only for a key it lacks, or given inline),
says what a checked token may do (`auth_rules`: grants by issuer, claim patterns and targets, plus
targets anyone may read), and signs RS256 tokens as an issuer of its own (`auth_signer`: its JWKS and
OpenID discovery document, its key kept as PEM). It is the first piece of one auth program in C, run
at home and in the cloud (ORD-1174), where each side trusts the other for named grants.

## The server: `romaine-auth serve` (ORD-1174)

`romaine-auth serve --config FILE` is that program's server (`src/server.c`), the same code at home in
the world and in the cloud. Its config is JSON:

```json
{"issuer": "https://auth.romaine.life", "bind": "0.0.0.0", "port": 8081,
 "signer_key": "/data/signer.pem", "store": "/data/store", "log": ""}
```

`issuer` is its tokens' `iss` and the base of its discovery document; `public_url`, when set, is
where browsers and clients reach it in the issuer's place, `scheme://host[:port]` with no path (it is
served at its listener's root), and every address it gives out starts there; `bind` is `""` for loopback or
`"0.0.0.0"` behind a gateway; `signer_key` is the RS256 key's PEM file. In the cloud that file is
Key Vault's `auth-jwt-signing-key`, mounted read-only, and a missing one stops the server rather
than make a new key, which would leave every app holding tokens it can no longer check;
`signer_key_generate: true` makes one when it isn't there, for tests and a home dev setup only.
`previous_keys` lists keys auth signed with before, as public JWKs (`kty`, `kid`, `n`, `e`),
published after its own until the tokens they signed have expired; `store` is the folder of its records (below); `log` is a logline file, or `""` for standard output (a pod's log).
`trusted_origins` lists the browser origins, each exactly `scheme://host[:port]`, that may sign in,
take a token and sign out from their pages, beside the issuer's own and the managed origins (below);
for romaine.life they are the TypeScript service's list: the homepage, workout, investing, diagrams,
tank, fzt-frontend and glimmung origins, and `http://localhost:3000`, `:5173` and `:5500`.
`cookie_domain` is the session cookie's Domain, `romaine.life` there, so every app under it shares
the sign-in; `""` keeps the cookie to the issuer's host.
`microsoft` and `google` each name a sign-in provider, `{"client_id": "...", "client_secret_file":
"..."}`, the secret being the file's content (Key Vault's, mounted), read once at start; a provider
named whose file is missing or blank stops the server, and one not named isn't offered (503). So
far it answers
`/health`, `/ready`, `/metrics` (Prometheus: answers by status class),
`/.well-known/openid-configuration` (also at `/api/auth/.well-known/openid-configuration`, where
the plugin served it), and its keys at `/.well-known/jwks.json` and `/api/auth/jwks` (the
TypeScript service's two paths).

### A browser's session (`src/session.c`)

A browser that has signed in holds Better Auth's cookie, `__Secure-better-auth.session_token`
(HttpOnly, Secure, SameSite=Lax, Path=/, on `cookie_domain`), whose value is 32 random bytes. The
server keeps an `auth.session` record keyed by the value's SHA-256, never the value. A session lasts
seven days, renewed to seven from then when it is used a day or more after its last renewal; an
expired one is deleted when it is presented and by an hourly sweep. The routes the apps call with
it are Better Auth's: `GET /api/auth/get-session` (`{session, user}`, or `null`), `GET
/api/auth/token` (`{token}`, the user's 15-minute token; 401 without a session), `POST
/api/auth/sign-out` (`{success: true}`) and `POST /sign-out` (a form's, redirected to its
`callbackURL`). A POST that carries cookies must come from a trusted origin, and every
`/api/auth/*` answer carries CORS headers that echo the request's Origin only when it is trusted.
A managed origin is a pattern `https://*.<labels>`, whose `*` is exactly one label of `[a-z0-9-]`. Each request is one logline `request` line with its method,
path (never the query, which can carry a code), status and time. It stops on SIGINT or SIGTERM.

### Signing in with Microsoft or Google (`src/signin.c`)

`GET /sign-in/microsoft` (or `google`), with `callbackURL`, a path here or a page of a trusted
origin, sends the browser to the provider; a `POST` there (the sign-in page's buttons) lands on `/`,
and `prompt` is passed on. The provider sends it back to `/api/auth/callback/<provider>`, where
the code is redeemed (with PKCE, never following a redirect) and the provider's id_token checked in
full: its signature by the provider's published keys, `iss` (Microsoft's per tenant, with the
token's own `tid`), `aud` (our client id), `exp` and the sign-in's `nonce`. An account of the
provider's `sub` is its user's; otherwise a user of the same email is linked only when both the
provider and the user say the email is verified, and otherwise a new user is made, `pending` until
an admin approves them. Then a session starts and the browser goes to its `callbackURL`; a sign-in
that fails goes to `/api/auth/error?error=<code>`, Better Auth's codes.

A sign-in in flight is an `auth.sign-in` record keyed by the SHA-256 of its `state`, used once and
for ten minutes at most, and a host-only cookie, `__Secure-better-auth.state`, holding its PKCE
verifier, which only that browser has; the record holds only the verifier's challenge. Expired
ones are swept with the sessions. The code, the state, the verifier and the provider's tokens are
never logged or kept.

### PC sign-in (`src/pc_sign_in.c`)

A home PC its owner is signed in to signs that owner's browser in, with no prompt. The browser
presents the PC's sign-in certificate (over its TPM device key, made and read by ix/auth-client's `authclient_pc_cert_*`) to the PC host, whose
gateway forwards it in `X-Forwarded-Client-Cert`. That header is read only on the config's
`pc_sign_in` port (`{"port": 8081}`), which only the gateway's PC listener reaches and which
answers `GET /api/auth/pc/code` and nothing else; the main port answers that path 404, whatever the
method. The certificate's key must be a live device's (not revoked, not an agent's), and that
device's user, approved (`user` or `admin`), is who signs in. Asked from auth's own origin alone, the
code endpoint answers a one-time code good for a minute (`{code, expires_in}`), kept as an
`auth.pc-code` record keyed by its SHA-256. Auth's sign-in page then POSTs it to
`/api/auth/pc/redeem` (`{code, callbackURL}`, from auth's own origin), which takes the code, checks
the device and the person again, starts a session and answers `{redirect: true, url}`. A refusal
says why (`origin_not_allowed`, `no_certificate`, `unsupported_certificate`, `device_not_registered`,
`account_not_approved`, `invalid_code`, `device_revoked`). Expired codes are swept with the
sessions.

### The CLI's personal sign-in (`src/user_login.c`)

`romaine-auth user-login` (and homepage-bookmarks) gets the person's own token as RFC 8252 has a
native app sign in. It listens on a loopback port and opens the browser at
`GET /api/auth/cli/user-login?redirect_uri=http://127.0.0.1:PORT/callback&state=…&code_challenge=…&code_challenge_method=S256`.
The redirect_uri must be http on localhost, 127.0.0.1 or [::1] with an explicit port, printable
ASCII, and have no userinfo, query or fragment. The challenge must be S256's (43 to 128
base64url characters). A browser not signed in goes to `/pc-sign-in` (which falls back to
Microsoft) and back. A signed-in person who isn't approved gets a 403. An approved one gets a
one-time code good for five minutes, kept as an `auth.user-login` record keyed by its SHA-256, and
is sent to `redirect_uri?code=…&state=…`. The app then POSTs
`{grant_type: "authorization_code", code, code_verifier, redirect_uri}` to
`/api/auth/cli/user-token`. That takes the code and checks that it hasn't expired, that it went to
the same redirect_uri and that its challenge is the verifier's. It reads the person again and
answers their token, the claims `/api/auth/token`'s have, good for a day:
`{token, expires_at, expires_in_hours: 24}`, with `Cache-Control: no-store`. Refusals are OAuth
errors (`invalid_request`, `unsupported_grant_type`, `invalid_grant`, `access_denied`). Expired
codes are swept with the sessions.

### The OIDC provider (`src/oidc.c`)

The romaine.life apps (Grafana, Argo CD, Forgejo, OpenBao, Chess Tactics, ambience, torrent's
oauth2-proxy and artifact-keeper) sign people in through auth with OAuth's authorization code, PKCE
and OpenID Connect, as the Better Auth plugin had them. Its clients are the `auth.oauth-client`
records the importer carried; a confidential one's secret is kept as the TypeScript service kept
it, its SHA-256 in hex. Discovery names the endpoints:

- `GET /api/auth/oauth2/authorize`, in the browser: `client_id`, `response_type=code`, a
  `redirect_uri` registered for the client exactly, the `scope` (openid, email, profile,
  offline_access, or those the client's record names; none asked is all of them), a `state`, a
  `nonce`, and an S256 `code_challenge`, which every client must send. Until the redirect_uri is
  known good, an error goes to auth's `/api/auth/error`; after, to the redirect_uri, with the state
  and `iss`. A browser not signed in goes to the sign-in page (`/?callbackURL=…`, or
  `/pc-sign-in?callbackURL=…` for Chess Tactics, whose people sign in with Microsoft) and comes
  back to the same request. `prompt=none` answers `login_required` instead; `prompt=login` (or
  `create`) signs in again, and the request it comes back to, which carries `login_after`, takes
  only a session begun since. No client asks consent: `prompt=consent`, or a client that doesn't
  skip it, is `consent_required`. A signed-in browser gets a one-time code good for ten minutes,
  kept as an `auth.oauth-code` record keyed by its SHA-256, at `redirect_uri?code=…&state=…&iss=…`.
- `POST /api/auth/oauth2/token`, from the app, a form: `grant_type=authorization_code`, the code,
  its `code_verifier` and the same `redirect_uri`, with the client's credentials by HTTP Basic or
  as `client_id` and `client_secret` (a public client sends its `client_id` alone). The code is
  taken whether or not the rest passes; it must not have expired, must be the client's and have
  gone to the same redirect_uri, and its challenge must be the verifier's. The person must still be
  there and the session the code was given under still live. The answer is an opaque access token
  good for an hour (an `auth.oauth-access` record keyed by its SHA-256) and, with openid, an
  id_token good for ten hours: `sub`, `aud` the client, the profile and email scopes' claims,
  `auth_time`, `acr`, the `nonce`, and the platform's `role`, `groups` (`[role]`) and `apps`.
  With offline_access it also answers a refresh token (an `auth.oauth-refresh` record keyed by its
  SHA-256). Refusals are RFC 6749's errors, with `Cache-Control: no-store`.
- The same endpoint with `grant_type=refresh_token`, the refresh token, the client's credentials and
  optionally a narrower `scope`: new tokens, the id_token's `auth_time` still the first sign-in's.
  Each use rotates the refresh token: the one presented is marked used and a new one given, ending
  when the family's first did, ninety days after the code. A used one presented again ends every
  refresh token of that client and person, with the access tokens given with them (RFC 9700
  4.14.2). It doesn't need the session still live, as the plugin's didn't.
- `GET /api/auth/oauth2/userinfo` with `Authorization: Bearer <access token>`: the id_token's
  claims about the person, for a live token of a client still enabled whose scope has openid; 401
  (RFC 6750's `invalid_token`) otherwise, 403 without openid.
- `POST /api/auth/oauth2/revoke` (RFC 7009), from the app at sign-out: the client's credentials and
  a `token`, with an optional `token_type_hint`. An access token of the client's is deleted; a
  refresh token is marked revoked and its family's access tokens deleted, and one already used ends
  the client's tokens for the person. It answers 200 for a token that isn't one or isn't the
  client's too.

Expired codes, access tokens and refresh tokens are swept with the sessions.

### Its signing key in the cloud: `romaine-auth make-key`

`romaine-auth make-key --vault URL --secret NAME --tenant ID --client ID --token-file PATH` makes the
cloud server's RS256 key inside a pod and writes it straight to Key Vault as a PEM secret, so no
session, person or file outside the pod ever holds it. A one-shot Job in the deploy runs it as a
workload identity: it signs in to Entra ID with the pod's projected token (`--token-file`) as a
client assertion, asks the vault whether the secret is there, and writes it only when it isn't.
A secret already there, or deleted but still recoverable, stops it, since a new key would leave
every app holding tokens it can no longer check. Its one line of output names the new key's kid,
never anything of the key. The identity may set secrets in the vault only until the key exists
(ORD-1174). The server then reads the key through the vault's ExternalSecret, mounted at its
`signer_key`.

### Its records

auth keeps its records in the house's records layer (ix/house), not in a database of its own: in
the cloud one member over the `store` folder on a volume (`house_host`), and at home, after birth,
the house's one log. `src/store.c` opens it and declares the record types, each a message in
`gen/auth/records.proto`, so the house's generic view shows any of them: `auth.user`,
`auth.account`, `auth.device`, `auth.oauth-client`, `auth.managed-origin`, `auth.cli-grant`,
`auth.azure-grant`, `auth.break-glass-grant`, `auth.agent-device-request`, `auth.session`, `auth.sign-in`, `auth.pc-code`, `auth.user-login`, `auth.oauth-code`, `auth.oauth-access` and `auth.oauth-refresh`, keyed by the
TypeScript service's ids. A change is one batch, done whole or not at all, naming the version each
record was read at; a stale one is refused, and the caller reads again.

The signing key isn't a record: it stays in `signer_key`, which no other app reads. Providers'
tokens on accounts, sessions and OAuth tokens aren't kept: everyone signs in once more at cutover.

### At home: the house program's `auth` role (AUT-21 10b)

**As a part of the world** (ix.md 7), auth is started with `auth_role_start_in` and keeps a save
(`src/part.c`, `gen/auth_save/`): its listening sockets, which a move hands to the next build.
`auth_role_pause` finishes the requests in hand with the ports still open and closes the store, which
the next build opens. `auth_role_resume` opens it again when the move is refused.

**In ix it answers only callers that prove who they are** (kb ix-takes-no-anonymous-calls; `server_in_ix`
in `src/server.c`). Nobody signs in there with a browser: its callers are the PCs. What a sign-in begins
with stays open, each call checking its own proof: the device routes (`enroll`, `token`, `adopt`,
`user/adopt`, `grants`, the admin's grants) and the approvals. Everything the cloud's
auth shows a stranger is a 404, `/health` too (kb ix-takes-no-anonymous-calls): the pages, the browser sign-ins, the CLI's bot tokens, `/metrics`,
`/ready`, discovery, `/api/ssh/ca` and the public keys, which source and the PCs have in their own builds.

At home auth is a role of the house program (SES-1014's ruling, ORD-1195), not a release of its
own: the program routes the name `auth` to `auth_run`, and the release tool deploys it to both PCs
with the rest. It serves on upstairspc at the root of its own listener, port 9420, with the issuer
`https://ix.romaine.life/auth` and the public URL `http://upstairspc.taileb0dfc.ts.net:9420`,
upstairspc's name on the tailnet (AUT-21). The issuer is
the tokens' `iss` alone: an identifier, never fetched or resolved. Every address auth gives a
browser or client (discovery's endpoints, sign-in's redirect_uri, `/cli`, the approval pages'
links, the assertions' URLs, the session cookie's Secure) comes from `public_url`. Started by
Windows' Service Control Manager, `serve` runs as the service `auth` until its stop (ix/platform's
`platform_service_run`); otherwise it runs until SIGINT or SIGTERM.

What the house program's home-sync steps set up on upstairspc (house-program-shell, ORD-1198),
declared for upstairspc only:

- the role `auth` in the house program's one process, as the PC's user, from
  `D:\Programs\anvil\auth\config.json` (the root's src/main.c). Its folder is `D:\Programs\anvil\auth`,
  in the house program's home. It was `D:\auth` until v0.1.19, but D:'s top level is Nelson's (kb
  pc-drive-layout). converge's roles carried its signer key and store over;
- `D:\Programs\anvil\auth\config.json`: `{"issuer": "https://ix.romaine.life/auth", "public_url":
  "http://upstairspc.taileb0dfc.ts.net:9420", "bind": "0.0.0.0", "port": 9420, "signer_key":
  "D:\Programs\anvil\auth\signer.pem", "store": "D:\Programs\anvil\auth\store",
  "trust": "D:\Programs\anvil\auth\trust.json"}`. It names no `log`: in the house program auth's
  lines go to the program's log (kb world-owns-every-log), and a role's config that names one is
  refused, since the file would be opened and never written. The store is the
  house's records layer over that folder (`house_host` of one member) until the house's one log is
  born;
- the trust file, written whole each release by `romaine-auth trust --write FILE` from the one built
  into the program (`release/trust.json`), as `source access --write` writes source's: nobody edits
  it by hand. It names auth.romaine.life's issuer, its public keys inline (its JWKS as it stands),
  and what its tokens may vouch for here. Its grants: `home-pcs` (10c) lets a cloud
  machine token (`purpose: machine`) vouch for `device-adopt`; `home-users` and `home-admins` (10d)
  let a person's token (`role` user, admin) vouch for `user-adopt`; 10e and 10f add theirs. When
  the cloud's key changes, a new release carries its new key set;
- the signer key `D:\Programs\anvil\auth\signer.pem`, made once and never again: a new key would leave every
  holder of a token from the old one unable to check it;
- the firewall rule `ix auth`: TCP 9420 from the house's PCs alone: the LAN, 192.168.50.0/24, and
  the PCs' own tailnet addresses; never the AKS front door's connector.

Nothing outside the house calls it: its clients are the PCs, sessions, SSH certificates and
source's tokens, and it works with no internet (kb auth-one-c-program-two-deployments). So it is
not behind ix.romaine.life's front door. Clients reach it at upstairspc's tailnet name, never the bare
LAN name: the adopts below carry cloud bearer tokens, good at auth.romaine.life too, which the LAN
would carry in clear and the tailnet's WireGuard encrypts (hub ruling 2026-12-14, kb
auth-home-tokens-tailnet-only); ix/auth-client refuses a home URL that is neither https nor on the
tailnet. Port 9420, never through public DNS. Its issuer, `https://ix.romaine.life/auth`, is an
identifier only.

A PC gets its home device with no person, by `POST /api/auth/device/adopt` (AUT-21 10c): `token`,
its current machine token from auth.romaine.life, which the trust file must let vouch for
`device-adopt`; `public_key_jwk`, its device key's public half; and `assertion`, an ES256 JWT that
key signs, whose `kid`, `iss` and `sub` are the token's `sub` (`device:<owner>/<name>`) and whose
`aud` is this instance's `<public_url>/api/auth/device/adopt`, at most five minutes long, its `jti`
used once. The device's name and owner are the token's, so a token for nelsonpc adopts only
nelsonpc; an agent device isn't adopted. It answers as enroll does (`device_id`, `name`,
`token_url`, `machine_subject`), revoking a live device of that owner with that name. It writes one
device record and the machine's account and gives no access: a token for it still needs its owner
to be an approved user here. The route is interim: the PCs hold a registration at each instance
until the cloud's C cutover (AUT-21 #22447), which removes it.

The owner of a device adopted here takes their user record the same way, by `POST
/api/auth/user/adopt` (AUT-21 10d): `token`, their own token from auth.romaine.life, which the
trust file's `home-users` and `home-admins` grants let vouch for `user-adopt`. Only a person
approved there (role `user` or `admin`, no `device` claim, not a bot's or a service's token) who
owns a live device here; anyone else is refused (`no_device`). The role here is never looser than
the cloud's: a new record takes the cloud's role, a record already here is lowered to it when the
cloud's is lower and is never raised, and a role here that is neither (a disabled account) stays.
It answers `subject` and `role`. Interim, as adopt: the cloud's C cutover removes it.

An adopted machine's SSH grants (`apps.ssh`) are the cloud's, never its own (AUT-21 Ruling 5):
adopt copies them from the machine token it vouches for, and `POST /api/auth/device/grants` with
`{token}`, the machine's current token from auth.romaine.life vouched for `device-adopt`, writes
them over the machine's here, removals included. converge's device step sends it every run. It
needs no assertion, since replayed it only writes what the cloud says, and it reads the grants from
the token's own payload. Each grant is checked as an administrator's would be. Grants are edited in
one place, the cloud, and no administrator sets them here. It answers `subject` and `apps`.
Interim, as adopt.

An adopted machine's owner needs no record here for the machine exchange (AUT-21 Ruling 7). The
cloud mints a machine token only for an approved owner, so adopt and each grants re-sync record its
vouch for that owner (`auth.owner-vouch`, as of the token's `iat`). The exchange then passes on an
approved person here (admin or user) or, with no record of them, a vouch under an hour old. A
record here with any other role (disabled) refuses whatever the cloud vouched. With no record and no
fresh vouch, home doesn't know and says so: 409 `owner_unvouched`, which auth-client takes as home
out of reach and asks the cloud, which refuses a disabled owner itself. The vouch makes no one a
person here: enroll, sign-in, personal tokens and sponsorship still need a record. Interim, as adopt.

Neither instance needs the other up. Each one's trust file holds the other's public keys inline,
never a URL to fetch them from, so the cloud never reaches into the house. Rotating a signer key is
then a change to the trust file on both sides.

## Where it runs

This repository is the C program, a world component, and nothing more. It holds no image,
chart or tofu stack: a world member ships no deployed service (kb world-members-no-cluster-images).
The cloud deployment is [romaine-life/auth-service](https://forgejo.romaine.life/romaine-life/auth-service),
auth's split (AUT-19). That repository builds this program's Linux image from ix/auth at the
version the world's list names, and holds the chart, the tofu and the TypeScript service the
program replaces (AUT-21, ORD-1174). At home the program is the house program's `auth` role
(AUT-21 10b). Sections here that name a `.ts` file, a `k8s/` path or a Postgres table describe that
TypeScript service, whose code and chart are in auth-service.

## Endpoints

- `POST /api/auth/sign-in/social/microsoft` — kicks off the Entra ID flow
- `POST /api/auth/sign-in/social/google` — kicks off the Google flow
- `GET  /api/auth/get-session` — returns the current session for the cookie
- `GET  /api/auth/jwks` — JSON Web Key Set; **apps verify issued JWTs against this URL**
- `GET  /api/admin/origins[/{project}]` — list glimmung-managed slot wildcards (k8s-SA-auth)
- `PUT  /api/admin/origins/{project}` — replace a project's slot wildcards (k8s-SA-auth, idempotent)
- `DELETE /api/admin/origins/{project}` — drop a project's slot wildcards (k8s-SA-auth)
- `POST /api/auth/exchange/k8s` — exchange a session-pod's projected SA token for an auth.romaine.life `role=service` JWT
- `POST /api/auth/exchange/federation` — exchange a workload's projected SA token for an external-audience JWT (RFC 7523 client_assertion; today: Tailscale). Distinct allowlist + output shape from the `/k8s` path
- `POST /api/auth/exchange/ssh-cert` — exchange an issuance gateway's projected SA token for a short-lived OpenSSH **user certificate** (auth owns the SSH CA key). Distinct signing key class (ed25519 SSH CA, not the JWKS key), distinct allowlist (`K8S_SSH_CERT_SA_ALLOWLIST`). See "SSH certificate issuance" below
- `GET  /api/ssh/ca` — the SSH CA **public** key as a `TrustedUserCAKeys` line (unauthenticated; a CA public key is published-by-design). 404 when the CA is unconfigured
- `POST /admin/bot-tokens` — admin-only: mint a 24h bot token (`role=admin`, `purpose=bot`) for break-glass CLI / curl use
- `POST /admin/service-tokens` — admin-only: mint a 24h service token (`role=service`, `purpose=bot`, `actor_email=<admin>`) for calling service-only MCPs (e.g. `mcp-github`) from a workstation
- `POST /admin/test-slot-model-approvals/grants` — admin-only: approve a Tank test-slot session to use a model or reasoning effort above the low-cost baseline from an `intent=test-slot-model` approval URL. Production sessions are not eligible for this approval path
- `POST /api/cli/device` + `POST /api/cli/token` — browser-approved CLI/device flow for minting the same 24h bot token without copying an auth cookie
- `GET /api/auth/cli/user-login` + `POST /api/auth/cli/user-token` — native-desktop sign-in flow (RFC 8252, PKCE + loopback). The user signs in normally with Microsoft/Google in the browser; a native app on the same machine receives the user's own JWT (`role=user|admin`, no `purpose=bot`) via a one-time code redeemed at the token endpoint. No admin approval — the user IS the requester. First consumer: `romaine-life/shows`'s `desktop/`.
- `GET  /metrics` — Prometheus scrape (PodMonitor in `k8s/templates/podmonitor.yaml`); exports `auth_romaine_exchange_total{result}`, `auth_admin_origins_requests_total{method, result}`, `auth_admin_bot_tokens_minted_total`, `auth_admin_service_tokens_minted_total`, `auth_admin_test_slot_model_approvals_total`, `auth_federation_exchange_total{result}`, `auth_ssh_cert_exchange_total{result}`, plus prom-client Node/process/GC defaults (prefixed `auth_`). See `src/metrics.ts`.
- `GET  /health` — liveness probe
- `GET  /ready` — readiness probe

## Managed slot origins

Per-project slot wildcards (e.g. `https://*.tank.dev.romaine.life`) live in
the `managed_origin` table, **owned by glimmung's reconciler**. Each row
contributes to both Better Auth's `trustedOrigins` (callbackURL validation)
and Hono's CORS allowlist on `/api/auth/*`. Static peers (the apps in
`PROD_TRUSTED_ORIGINS` / `CROSS_APP_ORIGINS`) stay in source; slot wildcards
do not.

Writes to `/api/admin/origins/*` authenticate via the inbound caller's k8s
ServiceAccount token — an RS256 JWT signed by the cluster's OIDC issuer.
Validation pins issuer, audience (`https://auth.romaine.life`), and the
`(namespace, serviceAccount)` claim against `K8S_ADMIN_SA_ALLOWLIST`.
Glimmung's deployment mounts a projected token with the right audience so
a stolen token cannot be replayed against another JWT verifier.

See [romaine-life/glimmung#142](https://glimmung.romaine.life/i/glimmung/142) for
the cross-repo architecture.

## Service-principal exchange

Kubernetes session pods (today: tank-operator) authenticate to this service
via `POST /api/auth/exchange/k8s` and receive a normal auth.romaine.life JWT
with `role=service`. Apps that opt in accept service callers by extending
their role gate to include `service`; the JWT is otherwise identical in shape
to a human JWT (same `iss`, same JWKS, same verifier) so an app that ignores
service callers needs no code changes.

Inbound bearer is the pod's projected SA token (RS256, audience pinned to
`https://auth.romaine.life` per `K8S_SERVICE_AUDIENCE`, namespace+SA pinned
per `K8S_SERVICE_SA_ALLOWLIST`). Per-session consumers read the bound pod's
`tank-operator/owner-email` and `tank-operator/session-id` annotations at
exchange time; pod-stable consumers use a configured stable service identity.
Cross-namespace `pods/get` RBAC for annotation-reading consumer namespaces is
scaffolded from `k8sOidc.serviceConsumerNamespaces` in `k8s/values.yaml`.

Tank-operator native test-slot orchestrators are allowlisted as
`tank-operator-slot-N/tank-operator-slot-N` and route through the same elevated
`tank-operator` consumer as prod, with slot-specific synthetic service users.
Tank-operator native test-slot session pods are allowlisted as
`tank-operator-slot-N-sessions/tank-operator-slot-N-session` and route through
the per-session `tank` consumer with slot-prefixed synthetic ids. That keeps
`/api/auth/exchange/k8s` testable for both repo discovery and repo cloning
without collapsing slot audit rows into prod identities.

Service-principal users are stored in Better Auth's user table under a
reserved synthetic email (`pod-<session-id>@service.<consumer>.romaine.life`)
that no human IdP can squat — the `databaseHooks.user.create.before` guard
in `src/auth.ts` refuses any IdP-sourced user-create whose email is in a
reserved domain. The issued JWT carries an extra `actor_email` claim with
the human owner so downstream services can audit and scope per-owner.

See [romaine-life/tank-operator#486](https://github.com/romaine-life/tank-operator/issues/486)
for the cross-repo architecture and rollout plan.

## SSH certificate issuance

auth owns the SSH certificate authority for romaine.life-managed remote-host
execution. It holds the **only** SSH CA private key and is the **only** issuer
of OpenSSH user certificates. This replaces glimmung's retired local signer
(`glimmung/internal/server/ssh_ca.go` + the `glimmung-ssh-ca-private-key` KV
secret + `GLIMMUNG_SSH_CA_PRIVATE_KEY` env, all deleted in the glimmung-side
PR of this migration). The trust root for SSH on a managed host is now the
identity provider, not the workflow orchestrator.

Flow: a per-run issuance gateway (today: glimmung's native-runner ssh-cert
callback, which validates the run token and derives the run-scoped `key_id`
`glimmung-run:<project>/<run_id>` and principal `<project>-agent`) presents
its projected k8s SA token plus a freshly minted ed25519 public key to
`POST /api/auth/exchange/ssh-cert`. auth validates and **clamps every
security-relevant field server-side** before the CA key signs anything:

- principals must match `SSH_CERT_PRINCIPAL_PATTERN` (default
  `^[a-z0-9][a-z0-9-]{0,62}-agent$` — a caller cannot request `root` or an
  arbitrary login), capped at 4;
- extensions are restricted to `permit-pty` (no port/agent/X11 forwarding, no
  user-rc); critical options are never honored from the caller;
- TTL is bounded `[60s, 1h]` (default 10m) and **rejected, never silently
  clamped**, when out of range;
- the public key must be `ssh-ed25519` and must not itself be a certificate.

Inbound bearer is the gateway's projected SA token (RS256, audience pinned to
`https://auth.romaine.life` per `K8S_SSH_CERT_AUDIENCE`, namespace+SA pinned
per `K8S_SSH_CERT_SA_ALLOWLIST`). That allowlist is deliberately **narrower**
than the service/federation allowlists — minting a host login credential is a
higher-trust action than minting a service or federation JWT — so only the
issuance gateway (`glimmung/infra-shared`) lands there.

The signing primitive (`src/ssh-cert.ts`) is a hand-rolled OpenSSH
`PROTOCOL.certkeys` encoder over Node's stdlib ed25519 `crypto.sign` — no
third-party SSH crypto dependency enters the identity provider's trust
boundary. The contract test (`src/ssh-cert.test.ts`) proves the cert decodes
to the requested structure, the signature verifies under the CA public key,
and (in CI, with openssh-client installed) that real `ssh-keygen -L` parses it
and reports the same principal / key id / validity / extension.

The CA **private** key is the `auth-ssh-ca-private-key` KV secret (PKCS#8 PEM
ed25519), synced into env `SSH_CA_PRIVATE_KEY` via the ExternalSecret. An unset
key fails issuance closed (503) and returns 404 from `GET /api/ssh/ca` rather
than serving an empty trust anchor. The CA **public** key is served at
`GET /api/ssh/ca` for hosts to populate `TrustedUserCAKeys`. See
`k8s/values.yaml` (`k8sOidc.sshCert*`) for the one-time key-provisioning steps.

`auth_ssh_cert_exchange_total{result}` counts issuances by outcome; per-mint
identity (subject, key id, principals, expiry) is in a structured
`ssh certificate issued` log line, not a metric label (cardinality
discipline). A sustained `error_ca_unconfigured` means issuance is down even
while sign-in and the JWT exchanges are healthy.

### A release job's certificate (AHT-231)

A release reaches the home PCs with no stored key. The delivery job makes an ed25519 key
for one connection, asks Forgejo for its own job token (OIDC, audience
`https://auth.romaine.life/ssh-cert`) and sends both to
`POST /api/auth/exchange/ssh-cert/forgejo` with the token as the bearer and the body
`{"public_key": "ssh-ed25519 ...", "purpose": "..."}`. The answer is
`{certificate, valid_before, key_id, principals, force_command}`. The caller chooses
nothing else; `src/forgejo-actions-auth.ts` fixes the rest:

| `purpose` | Principal | The only command the certificate runs (its `force-command`) |
| --- | --- | --- |
| `at-update-release` | `forgejo-release:at-update` | `"C:\Program Files\at-home\at-update\current\at-update.exe" --task-run` |
| `treadmill-wake` | `forgejo-release:nas-wake` | `sudo /usr/syno/sbin/synonet --wake E8:FF:1E:D8:9B:FB eth0` |

Every certificate lasts 600 seconds, has the key id `forgejo:<repository>:<run_id>` (what
a host's sshd log shows for the login) and carries no extensions: no terminal, no
forwarding. A host lists the principal on a line that forces the same command; sshd
refuses a login whose certificate and line name different commands, so the two change
together. `romaine-auth ssh-host` installs `forgejo-release:at-update` only as that line
(`client.ReleasePrincipalLine`), with `command="..."` and `restrict`, and refuses it bare.

The token is verified like the k8s exchanges' (RS256, the issuer's published keys, issuer
`https://forgejo.romaine.life/api/actions`, the audience above, unexpired), and then one
row of the claim rules must accept it. The rules are `forgejoActions.sshCertRules` in
`k8s/values.yaml`: a row names a `repository` pattern and the exact `ref`, `event_name`
and `workflow` values it accepts, and optionally `workflow_ref` patterns. As shipped: the
release workflow (`release/ci.yml`) of any `nelsong6/*`, `romaine-life/*` or `ix/*` repository on
`refs/heads/main` or `refs/heads/master`, started by `push` or `workflow_dispatch`, and
pipeline-templates' `deliver.yml` when dispatched on its `main`. A job no row accepts is
refused, an empty or unreadable table refuses every job, and a pull request event is
refused whatever the table says.

Not yet confirmed from a real token: which workflow a called workflow's token names in
`workflow` and `workflow_ref` (the release suite reaches the PCs through
pipeline-templates' `deliver.yml` as a called workflow). Every refusal writes one
`forgejo ssh certificate refused` log line with `reason`, and for a verified token its
`repository`, `ref`, `workflow`, `workflow_ref`, `event_name` and `run_id`, never the
token, so the first delivery either gets its certificate or shows the values the rule
needs. `auth_ssh_cert_forgejo_exchange_total{result}` counts the outcomes
(`denied_claims` is a job the rules refused; `error_issuer_unreachable` is auth failing
to read Forgejo's keys); an issued certificate's run is in the
`forgejo ssh certificate issued` line.

## Admin bot tokens (break-glass CLI auth)

`POST /admin/bot-tokens` is the break-glass path for an admin who needs a
JWT they can paste into `Authorization: Bearer …` from outside a browser —
typically to salvage state when one of the apps (tank-operator's chat UI,
glimmung's pane, etc.) is broken and the normal browser flow is unusable.

Flow:

1. Sign in to `https://auth.romaine.life/admin` (admin only — the page itself
   rejects non-admin callers).
2. Click **Mint bot token**. The page POSTs to `/admin/bot-tokens`, displays
   the resulting JWT once with a copy-to-clipboard button, and forgets it
   client-side after navigation.
3. Paste into an environment variable and curl: `curl -H "Authorization:
   Bearer $TANK_JWT" https://tank.romaine.life/api/sessions/8/events`.

JWT shape: standard auth.romaine.life claims (`sub`, `email`, `name`,
`role=admin`, `apps`) plus a `purpose: "bot"` custom claim so downstream
audit logs can distinguish bot mints from browser sign-ins. TTL is **24
hours** — long enough for an unhurried debugging session, short enough that
a token leaked into a shell history file is recovered automatically.

**Revocation before natural expiry.** No per-token revocation table —
`az keyvault key rotate auth-jwt-signing` invalidates every outstanding
auth.romaine.life JWT (cookie tokens, exchanged tokens, bot tokens) by
rolling the signing key. This is the right tool for "I think a bot token
leaked" since the bot-token surface is rare-event by design; rolling has no
steady-state cost.

Observability: `auth_admin_bot_tokens_minted_total` (Prometheus, label-free —
the per-mint identity is captured by a `bot token minted` log line that includes the
admin's email, so log search is the audit path).

## Admin service tokens (CLI auth for service-only MCPs)

`POST /admin/service-tokens` is the sibling of `/admin/bot-tokens` for the
case where the downstream consumer's verifier pins on `role=service` rather
than `role=admin`. The motivating consumer is
[`romaine-life/mcp-github`](https://github.com/romaine-life/mcp-github), whose
JWT validator requires:

```text
role == "service"  AND  actor_email is non-empty
```

The bot-token mint produces `role=admin` and never carries `actor_email`
(the helper in `src/mint-jwt-helpers.ts` forbids it for non-service
tokens), so an admin-minted bot token can't satisfy that contract. The
service-token mint produces `role=service` and sets
`actor_email=<admin's email>` — the admin is acting as a service
principal on their own behalf, and the audit field carries the human
responsible.

Flow is the same as bot tokens: sign in to `/admin`, click **Mint service
token**, paste the resulting JWT into `Authorization: Bearer …`. TTL is
24 hours and revocation is the same key-rotation path.

Design note: this surface intentionally does NOT route through the k8s
service-account exchange (`/api/auth/exchange/k8s`). That flow exists for
pods whose identity comes from a projected SA token and whose actor is
encoded in pod annotations — an admin at a workstation has neither, and
threading the SA-exchange's synthetic-email / pod-lineage machinery
through it would be machinery for machinery's sake. If a future use case
wants a long-lived service identity for a named admin (separate user
row, reusable `sub`, etc.), the right move is to add a
`mode: "admin-bot"` consumer to `src/service-exchange.ts` rather than
evolve this surface.

Observability: `auth_admin_service_tokens_minted_total` (Prometheus,
label-free, same posture as the bot-token counter). A separate
`service token minted` log line per mint carries the admin's email and the issued
`actor_email` (equal today, kept explicit so a future decoupling
surfaces in the log diff).

## Tank app approvals

Tank-owned operational break-glass grants, including Git and Azure session
grants, live in `romaine-life/tank-operator`. auth only keeps the narrow admin
approval surface for test-slot model/effort elevation: auth authenticates the
admin, mints a short-lived service JWT server-side, calls Tank's slot grant
endpoint, and returns only the grant status to the browser.

## Azure access on approval

A home machine gets Azure access by asking for it and having an administrator approve it,
as tank-operator sessions did with `request_azure_break_glass` (AUT-9). No one's personal
Azure sign-in is involved.

```sh
romaine-auth azure request --reason "read infra-aks's Argo CD and pods" --session <claude-session-id> --minutes 60
```

1. The machine files the request with its own machine token
   (`POST /api/azure-access/requests`, `{reason, minutes, session?}`; 15 to 480 minutes, 60 by
   default; `session` is the Claude session the access is for, optional) and prints the
   approval link, `https://auth.romaine.life/azure-access/<id>`.
2. An administrator opens the link, signed in, sees the machine, the session if one is named,
   the reason and the duration, and approves or denies. An undecided request lapses after 30
   minutes.
3. The machine waits on `GET /api/azure-access/requests/<id>?wait=10`, which auth holds open
   until the decision lands (at most 10 seconds a call, under the gateway's 15-second limit).
4. Approved, the machine asks its device-token exchange for audience `azure`. While the grant
   lasts, auth signs a federation token (iss `https://auth.romaine.life`, aud
   `api://AzureADTokenExchange`, sub `azure-access:approved-grant`, at most 10 minutes and never
   past the grant), with the identity's client and tenant ids.
5. `az login --service-principal --federated-token` turns it into Azure access as the
   `azure-access` user-assigned managed identity, whose federated credential trusts exactly
   that issuer and subject (romaine-life/infra-bootstrap `tofu/azure-access.tf`). Azure's access
   token lasts about an hour; `romaine-auth azure login` signs in again while the grant lasts.

The identity holds what mcp-azure-personal held: Contributor, Cost Management Reader and Key
Vault Secrets Officer on the workload subscription, Key Vault Secrets Officer on the cluster
subscription, data access to `infra-cosmos-serverless`, and the AKS Contributor and Cluster
User roles on `infra-aks`.

**The session's Azure clients.** owner-guard refuses `az` and `kubectl` run by hand unless the
session holds a grant (AHT-209). An Azure grant that names a session is one for those two
clients, so the one approval covers both the sign-in and the guard (AHT-225):
`GET /api/break-glass/active?include=azure` lists it after the break-glass grants as
`{id, kind: "azure", session, grantExpiresAt}`, and `break-glass status --session ID --azure`
reports it when the session holds no break-glass grant. Without `include=azure` the list holds
break-glass grants alone, so an owner-guard that reads every grant as break-glass never sees one.

**Revoking.** The approval page of an active grant has **Revoke now**: auth signs no more
tokens for it, and owner-guard stops letting its session run the Azure clients. An Azure
sign-in already made keeps its access token until that ends, within the hour.

**Record.** Every request and decision is a row in `azure_access_grant` (created at startup),
logged as `azure access ...` lines, and counted in `auth_azure_access_total{action,result}`.

`azure request --no-wait` files the request, prints it as one JSON line and returns without
signing in; `azure wait ID [--json]` follows it, and `azure login` signs in once it is approved
(Deciding from an approver device, below).

**Configuration.** `azureAccess.clientId` and `azureAccess.tenantId` in `k8s/values.yaml` are
infra-bootstrap's tofu outputs `azure_access_client_id` and `azure_access_tenant_id`. Empty,
the `azure` exchange refuses with `not_configured`.

## Break-glass on approval

One Claude session on a home machine gets past owner-guard, and cluster-admin on the home
k3s cluster, for a while, by asking for it and having an administrator approve it (AHT-209).
It runs on Azure access's grant machinery: the same request rules, statuses, held status
requests and refusals.

```sh
romaine-auth break-glass request --reason "move the sync runners' keys off their volumes" --session <claude-session-id> --scope cluster --minutes 60
romaine-auth break-glass request --reason "..." --session <claude-session-id> --scope "ssh upstairspc" --no-wait
romaine-auth break-glass wait <id> --json
romaine-auth break-glass status --session <claude-session-id> --json
romaine-auth break-glass status --session <claude-session-id> --json --azure --all
romaine-auth give --kind break-glass --session <claude-session-id> --minutes 120
romaine-auth cluster token
```

1. The machine files the request with its own machine token (`POST /api/break-glass/requests`,
   `{reason, minutes, session, scope}`; 15 to 480 minutes, 60 by default; `session` is the
   Claude session id and `scope` the scope asked for, both required), answered `{id, status,
   session, minutes, reason, scope, approveUrl, requestExpiresAt}`. `break-glass request` prints the approval link,
   `https://auth.romaine.life/break-glass/<id>`, to stderr.
2. An administrator opens the link, signed in, sees the machine, session, reason and
   duration, and approves or denies. An undecided request lapses after 30 minutes.
3. The machine waits on `GET /api/break-glass/requests/<id>?wait=10`, held open as Azure
   access's is, answered `{id, status, device, session, reason, minutes, requestExpiresAt,
   grantExpiresAt, decidedBy}`. `break-glass request` exits 0 only when approved.
4. owner-guard asks `GET /api/break-glass/active?include=azure` with the machine token: the
   machine's approved, unexpired, unrevoked grants, `[{id, kind, session, grantExpiresAt}]`,
   kind `break-glass`, then its Azure grants that name a session, kind `azure` (Azure access,
   above). `break-glass status --session ID [--azure]` exits 0 and prints the session's grant,
   a break-glass one before an Azure one (`--json`: one such object), or exits 1 when it has
   none.
5. While a grant lasts, the machine's device-token exchange with audience
   `home-cluster-break-glass` and `session` the Claude session signs a JWT (iss
   `https://auth.romaine.life`, aud `home-cluster-break-glass`, sub the machine's subject,
   `device` the machine's name as its machine token and OpenBao's home-cluster token name it,
   `grant` the grant id, `session` the session), at most 10 minutes and never past the grant,
   with the keys the issuer's discovery already publishes. It signs only off that session's own
   grant, full or scoped to `cluster`: a grant covers only the session that asked (ATC-293), so
   another session's grant on the same machine signs nothing, and an exchange naming no session
   is refused 400. The session is part of the assertion's `request_hash`, the sorted-key JSON
   `{audience, session}`. The home cluster's API server takes the token as cluster-admin
   (nelsong6/home-cluster). `cluster token [--session ID]` prints it as a
   `client.authentication.k8s.io/v1` ExecCredential for a kubeconfig exec plugin, asking auth
   each time, never cached; without `--session` it is for the Claude session it runs in,
   `CLAUDE_CODE_SESSION_ID`, which kubectl hands its exec plugin with the rest of its
   environment.

Times in the answers are Unix seconds.

**Scoped grants (ATC-293).** A request may name a scope, and the grant then lets its session
past owner-guard for that alone: `scope` in the request body, `--scope TEXT` on the command
line. Nelson's rule is that agents ask for tightly scoped grants, starting from the command
owner-guard refused, and that full break-glass is his to give, not theirs to ask. A scope is
`<group>` or `<group> <target>`, its groups mirroring owner-guard's service clients:

| group | clients | target |
| --- | --- | --- |
| `ssh` | ssh, scp, sftp | host, required (`upstairspc`, `*`) |
| `web` | curl, wget, PowerShell's web cmdlets, HTTP in a script, .NET web clients | URL host, required (`www.ups.com`, `*.ups.com`) |
| `gh` | gh | owner/repo, required (`romaine-life/x`, `romaine-life/*`) |
| `tea` | tea | owner/repo, required |
| `cluster` | kubectl, helm on the home cluster | none |
| `openproject` | raw `romaine-auth op` | none |
| `argocd`, `tofu`, `adb` | that client (tofu covers terraform) | none |

A target is 1 to 200 characters of `[A-Za-z0-9._*:/@-]`, `*` matching any run of characters;
owner-guard does the matching. Any other scope is refused 400 `invalid_request`. A request
without one is refused 400 `scope_required`, saying break-glass is Nelson's to give and to ask
for the scope owner-guard's refusal names (`strip-owner approval --kind scoped --scope ...`):
a full grant comes only from Nelson's give, below. Grants approved before scopes were required
stay full until they end. The scope is the `scope` column of
`break_glass_grant` (added at startup to a table made before it), and the request, status
and wait answers carry it, null for full. `active` lists a scoped grant as `{id, kind:
"scoped", session, grantExpiresAt, scope}`; an owner-guard that doesn't know `scoped` waives
nothing for it. The cluster token is signed only off the session's own full grant or one scoped to `cluster`.
The approval page shows the scope first, and what it lets the session do.

`break-glass status --session ID --json --azure --all` prints every grant the session holds,
full, scoped and Azure, as one JSON array, and exits 1 when it holds none. Without `--all`,
the single object stays as before for an owner-guard that reads it, and never names a scoped
grant.

**Giving break-glass.** Nelson gives a session full break-glass from that session's window
menu, with no request from it: the window runs `romaine-auth give --kind break-glass --session
ID --minutes N` (15 to 480), which signs a device assertion as `approve` does (Deciding from an
approver device, below), addressed to `https://auth.romaine.life/api/approvals/give` with
`request_hash` the hexadecimal SHA-256 of the sorted-key JSON `{kind, minutes, session}`,
minutes as a decimal string. `POST /api/approvals/give`, `{kind: "break-glass", session,
minutes, assertion}`, takes it only from a device on `APPROVER_DEVICES` whose sponsor is an
administrator now, makes an approved full grant for that session on the giving PC's machine at
once (reason "given by Nelson", decided by the sponsor), logs `[break-glass] given`, and
answers `{kind, id, status: "approved", session, grantExpiresAt}`, which `give` prints as one
line. Only kind `break-glass` is given.

**Revoking.** The approval page of an active grant has **Revoke now**: the grant leaves
`active` at once, so owner-guard stops letting the session past, and auth signs no more
cluster tokens for it. One already signed lasts until it ends, within 10 minutes.

**Record.** Every request, decision and revoke is a row in `break_glass_grant` (created at
startup), logged as `[break-glass] ...` lines, and counted in
`auth_break_glass_total{action,result}`.

## Deciding from an approver device (AGT-74)

A Claude session's break-glass or Azure access request is presented to Nelson in the session's
own window, and he decides it there instead of on the approval page. strip-owner files it and
follows it; claude-harness shows it and runs the decision.

```sh
romaine-auth break-glass request --reason TEXT --session ID [--minutes N] --no-wait
romaine-auth azure request --reason TEXT [--session ID] [--minutes N] --no-wait
romaine-auth break-glass wait ID [--json]
romaine-auth azure wait ID [--json]
romaine-auth approve --kind break-glass|azure-access ID
romaine-auth deny --kind break-glass|azure-access ID
```

- `request ... --no-wait` files the request and prints one line to stdout,
  `{"kind","id","approveUrl","requestExpiresAt","reason","minutes"}` (kind `break-glass`
  or `azure-access`; `requestExpiresAt` Unix seconds), and exits 0. Without it, `request` prints the
  link to stderr and waits, as before.
- `wait ID` returns once the request is no longer pending and exits 0 whatever the decision;
  only failing to learn it is an error. `--json` prints one line,
  `{"kind","id","status","decidedBy","grantExpiresAt","requestExpiresAt"}`: status `approved`,
  `denied`, `revoked`, or `expired` for a request that lapsed undecided (30 minutes) or a grant
  already over. A lapsed request is never filed again.
- `approve|deny --kind K ID` signs a device assertion with this PC's device key and posts it to
  `POST /api/approvals/decide`, `{kind, id, decision, assertion}`. The assertion is the token
  exchange's (header kid the device id, iss = sub = the device id, at most five minutes, a fresh
  jti) addressed to `https://auth.romaine.life/api/approvals/decide`, with `request_hash` the
  hexadecimal SHA-256 of the sorted-key JSON `{decision, id, kind}`. auth takes it only from a
  device on `APPROVER_DEVICES` under its own name, unrevoked, whose sponsor is an administrator
  now, and records the decision as the sponsor's (`decided_by_email`), with the same effect as
  the approval page's form: the request is approved for its minutes or denied, and a status request held open on it wakes. It answers `{kind, id, status, decidedBy, grantExpiresAt}`; a
  request no longer pending answers 409, reason `not_pending`, with its `status`. The command
  prints one line and exits 0 on a decision made.

`APPROVER_DEVICES` names Nelson's home Windows PCs (nelsonpc, upstairspc, treadmill,
nelsonlaptop) by device id, each checked to hold its key in the TPM (the Microsoft Platform
Crypto Provider, not exportable) under the PC's Windows user. A PC re-enrolled gets a new id and
is no approver until it is added. Until agents leave his Windows account (SES-291), anything
running in his session can sign with that key, so this is no security boundary: the decision is
his in the window, and owner-guard refuses `approve` and `deny` from a session.

A PC's request for its agent device (below) is decided the same way, kind `agent-device`.

## Agent devices on approval (SES-314)

The Claude agents get a Windows account of their own on each home PC, `ROMAINE\claude` in the
home domain, and that account is a device of its own, `agent-<pc>`, with a TPM key under that
account (ROMAINE-51's one device per PC). It is enrolled only when Nelson approves the PC's
request, never with a bearer token: the personal enroll (`romaine-auth enroll`) refuses a name
starting `agent-`.

```sh
romaine-auth agent-device key --out FILE                 # as ROMAINE\claude
romaine-auth agent-device request --public-key FILE [--out FILE] [--no-wait]   # as the PC's own account
romaine-auth agent-device wait ID [--json]
romaine-auth agent-device registration ID [--out FILE]
romaine-auth approve|deny --kind agent-device ID         # Nelson, in the window
romaine-auth agent-device adopt --registration FILE      # as ROMAINE\claude
```

1. As the agents' account, `agent-device key` creates that account's own TPM key if it has none
   and writes its public JWK. It refuses an account enrolled as anything but an agent device.
2. As the PC's own account, `agent-device request` files it with the PC's machine token
   (`POST /api/agent-devices/requests`, `{public_key_jwk}`), answered `{id, status, pc, name,
   approve_url, request_expires_at}`. The device asked for is always `agent-<the PC's device>`;
   an agent device can't file one, and a key already a live device's is refused. `--no-wait`
   prints the AGT-74 line, kind `agent-device`, for the window to present.
3. Nelson decides it from an approver device (`approve|deny --kind agent-device`, above) or on
   `https://auth.romaine.life/agent-device/<id>`, which takes only a browser session, never an
   admin bearer token, and shows the PC, the device name and the key's JWK thumbprint. An
   undecided request lapses after an hour. Approving makes the device row from the request's
   key under the PC's sponsor, revokes any earlier live `agent-<pc>`, and creates its machine
   account with no SSH grants.
4. The PC follows it on `GET /api/agent-devices/requests/<id>?wait=10`, answered `{id, status,
   pc, name, request_expires_at, decided_by}` and, approved, `registration`: `{device_id, name,
   token_url, machine_subject}`, which `request` and `registration` write.
5. As the agents' account, `agent-device adopt` exchanges a machine token signed with its own
   key for that registration and saves it (`~/.romaine-device.json`) only if auth answers for
   that device.

An agent device gets machine and `ssh` tokens only: no `azure`, `home-cluster-break-glass` or
`tailscale` token, no PC sign-in (its key never signs a browser in as its sponsor), no Azure
access or break-glass request, and it is never an approver. Its SSH grants, set as any
machine's with `romaine-auth grant`, may name only the login `romaine\claude` (Win32-OpenSSH's
name for the domain account), and no other device may be granted that login; its certificates
carry `permit-pty` only, as every machine's do. A host trusts it with `ssh-host --user
'romaine\claude'`, whose principals are kept at `romaine-principals\romaine\claude` because
sshd reads `%u` as `romaine\claude`.

Until agents leave Nelson's Windows session, neither decision route is a boundary against
them, as for break-glass: anything there can sign the approver's assertion or sign the browser
in as him. Every request and decision is a row in `agent_device_request` (created at startup),
logged as `agent device ...` lines and counted in `auth_device_total{action="agent_*"}`.

## Rejoining the tailnet (AUT-10)

`romaine-auth tailnet join` puts a home machine back on the tailnet with no browser sign-in
and no stored key. The machine asks its device-token exchange for audience `tailscale`, a
five-minute federation token with subject `machine:<device name>` for the tailnet's trust
credential; Tailscale trades it for a short-lived API token, which mints a one-use,
pre-approved key carrying the node's own advertised tags; tailscaled's LocalAPI joins with it
as `tailscale up` would, restating the node's prefs (`src/tailscaled.c`: the node's status and
prefs, the prefs checked, Start with the key, the IPN bus read until Running within 60 seconds;
ORD-510), on the daemon's Unix socket or, on Windows, its named pipe (through platform's
local-socket door). The key travels in that request alone, never a process list or a file. A tagged node joined by key has no key expiry. A running node is
left alone unless `--force`. Tailscale's trust credential decides which subjects and tags it
accepts.

The tag a machine joins with is the world's setting, not whatever tailscaled's prefs were left
with (ORD-1179): the world runs romaine-auth through `auth_run_with` with `tailnet_tag` (`tag:pc`
for the home PCs). The key carries that tag and the restated prefs advertise it alone. A fresh
node, which advertises none, takes it; a node already advertising other tags is refused with both
named and left as it is; and with no tag in its settings (`auth_run`, this repo's own program),
join refuses.

## Signing git in to source (ORD-1173)

`romaine-auth git-credential get|store|erase` is git's credential helper for source, the
world's git service at `https://ix.romaine.life` (`src/git_credential.c`). On `get` for that
host over https it asks the device-token exchange for audience `source`, a ten-minute token
whose `aud` is `source` alone, and answers git `username=x-access-token` with the token as the
password; source's access file grants on its `purpose`, `device` and `owner_sub` claims. Any
other host, `store` and `erase` get no answer, and it refuses to write a token to a terminal.
The token lasts minutes and is fetched on every fetch or push, so git's config lists this
helper alone for that host (an empty entry first, clearing helpers read before it), and nothing
saves it. That config is part of registering: `enroll` and `agent-device adopt` write the
`[credential "https://ix.romaine.life"]` section into the account's `.gitconfig` (replacing any
section of that name, leaving the rest), and `git-credential register` writes it for an account
registered before them.

## CLI-approved bot-token flow

`/api/cli/device` is the safer CLI path for agents like Codex. The local client
creates a pending request, opens the browser approval page, and receives the
same `role=admin`, `purpose=bot` JWT that `/admin/bot-tokens` mints after the
signed-in admin approves.

Fetch requester guidance before choosing approval-page fields:

```sh
curl -sS https://auth.romaine.life/api/cli/requester-guidance
```

Response:

```json
{
  "instructions": "Choose requester fields before calling POST /api/cli/device...",
  "fields": {
    "where_happening": "Describe where this request is happening...",
    "intended_use": "Describe what the bot token will be used for...",
    "misc_identifier": "Choose one common concrete singular noun..."
  },
  "constraints": {
    "where_happening_max_length": 500,
    "intended_use_max_length": 500,
    "misc_identifier_max_length": 80,
    "previous_misc_identifiers_limit": 50
  },
  "supported_approval_inputs": {
    "environment_name": {
      "label": "Environment name",
      "description": "Choose the non-secret DNS-safe name...",
      "placeholder": "loading-feature",
      "max_length": 63
    }
  },
  "previous_misc_identifiers": ["lantern", "teapot"]
}
```

Start a request:

```sh
curl -sS -X POST https://auth.romaine.life/api/cli/device \
  -H 'Content-Type: application/json' \
  -d '{
    "where_happening": "Codex desktop session in D:\\repos\\auth",
    "intended_use": "Use auth.romaine.life bot-token auth for follow-on romaine API calls requested in this session",
    "misc_identifier": "anvil",
    "approval_inputs": ["environment_name"],
    "redirect_uri": "http://127.0.0.1:49152/callback",
    "state": "opaque-client-state",
    "code_challenge": "<base64url-sha256-code-verifier>",
    "code_challenge_method": "S256"
  }'
```

Response:

```json
{
  "device_code": "...",
  "user_code": "VK-ABCD-1234",
  "verification_uri": "https://auth.romaine.life/cli",
  "verification_uri_complete": "https://auth.romaine.life/cli?user_code=VK-ABCD-1234",
  "expires_in": 600,
  "interval": 5
}
```

`where_happening`, `intended_use`, and `misc_identifier` are required and
intentionally loose. Agent callers should describe where the request is coming
from, what the token is intended for, and provide a noun-style misc identifier
that is not listed in `previous_misc_identifiers`. The approval page shows all
three fields before the admin approves.

`approval_inputs` is optional. Each requested name must appear in
`supported_approval_inputs`; unknown and duplicate names are rejected. Auth
owns the label, help text, normalization, and validation so an untrusted
requester cannot turn the approval page into an arbitrary data-entry form.
Requested values are explicitly non-secret and the approval page warns that
they are returned to the requesting CLI.

The client should try to open `verification_uri_complete`. If that fails, show
`verification_uri` and `user_code` so the admin can enter the code manually.
After approval, the page displays a one-time code for paste fallback. If a
loopback `redirect_uri` was supplied, the page also shows a visible
user-clicked return link with `?code=...&state=...`. It does not automatically
contact localhost from the browser.

Poll with the device code:

```sh
curl -sS -X POST https://auth.romaine.life/api/cli/token \
  -H 'Content-Type: application/json' \
  -d '{
    "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
    "device_code": "<device_code>"
  }'
```

Or exchange the callback/pasted one-time code with PKCE:

```sh
curl -sS -X POST https://auth.romaine.life/api/cli/token \
  -H 'Content-Type: application/json' \
  -d '{
    "grant_type": "authorization_code",
    "code": "<one-time-code>",
    "code_verifier": "<original-code-verifier>"
  }'
```

The token response extends `/admin/bot-tokens` with the approved values:
`{ token, expires_at, expires_in_hours, purpose, approval_values }`. A request
for `environment_name` returns, for example,
`"approval_values": { "environment_name": "loading-feature" }`. These values
are grant metadata, not JWT claims. Request secrets and one-time codes are
stored only as SHA-256 hashes in Postgres. Loopback redirects are limited to
explicit-port `http://localhost`, `http://127.0.0.1`, or `http://[::1]`, and
loopback use requires `code_challenge_method=S256`.

## How apps consume this

Replace the per-app `microsoft-routes.js` + shared-secret `jwt.verify()` with JWKS-based verification:

```js
import { createRemoteJWKSet, jwtVerify } from "jose";
const JWKS = createRemoteJWKSet(new URL("https://auth.romaine.life/api/auth/jwks"));

export async function requireAuth(req, res, next) {
  const token = req.cookies.auth_token ?? req.headers.authorization?.slice(7);
  if (!token) return res.status(401).end();
  try {
    const { payload } = await jwtVerify(token, JWKS, {
      issuer: "https://auth.romaine.life",
    });
    req.user = payload; // { sub, email, name, role, apps }
    next();
  } catch {
    res.status(401).end();
  }
}
```

Frontends start sign-in via redirect:

```js
window.location.href =
  `https://auth.romaine.life/api/auth/sign-in/social/microsoft?callbackURL=${encodeURIComponent(location.origin)}`;
```

The session cookie is scoped to `.romaine.life` — SSO across every subdomain.
Apps on another registrable domain use this service's OIDC authorization-code
flow instead. `chess-tactics.com` is a public PKCE client whose backend performs
the exchange and maintains host-only application cookies.

## Custom user attributes

`user.role` and `user.apps` (JSON string) are defined under
`additionalFields` in [src/auth.ts](src/auth.ts) and surface as columns in
[src/db/schema.ts](src/db/schema.ts). To add more, declare them in both files
and run `npx @better-auth/cli generate` to regenerate the schema, then
`npm run db:push` to apply.

Per-app data heavier than a few KV-style preferences belongs in the app's own
database keyed by `user.id`, not in `apps`.
