# auth

`romaine-auth`, the PC client and machine CLI for auth.romaine.life: ordos's romaine-auth role
(`ordos.toml`), the Rust crate in `rust/`, built on
[auth-client](https://forgejo.romaine.life/ordos/auth-client). The service itself, its AKS
chart and its Azure stack are [romaine-life/auth-service](https://forgejo.romaine.life/romaine-life/auth-service),
which left this repository with its history (AUT-19, ORD-72): a repository ordos builds from
may ship no deployed service image, since a service deploys from its repository's main and
this repository's main is anvil's pool of code no batch has proven yet. Every endpoint this
client calls is documented there.

The service's side of what follows (accounts, PC sign-in, enrollment, SSH certificates) is
summarized here as the client sees it.

## Machine authentication

Machine authentication uses a distinct `role=service, purpose=machine` account per
registered machine, with a 15-minute first-party token. The human who enrolls its
public key is the sponsor, not the identity the machine later presents. A machine
account never becomes a human account itself; its grants live on its own account's
`apps` object. The one exception: a device on `APPROVER_DEVICES`
(auth-service's `src/device-helpers.ts`) may approve or deny a pending break-glass or Azure access
request as its sponsor, who must be an administrator (auth-service README, Deciding from an approver device). It decides that one request; it mints nothing and signs in as no one. `apps.fzt.owner_sub` grants writes to that owner's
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
[auth-client](https://forgejo.romaine.life/ordos/auth-client), the library that was
this repository's `client` package (AUT-14). It holds the machine key, its assertions, auth's
token exchange, home tokens, OpenBao calls and OpenProject credentials. `romaine-auth`'s own
commands are the Rust crate in `rust/`, built on auth-client's crate, so a release of this
repository reaches no other tool. The machine key is the Windows TPM key; there is no
plaintext key fallback, and on Linux and macOS a command that needs the key answers that
machine authentication in Rust is available on Windows only (auth-client keeps no Linux or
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

`ssh` (`client::ssh`) trades a fresh key for a short-lived certificate and runs the system OpenSSH client with it, so known-host checks and terminal handling stay OpenSSH's. Everything after `HOST` is the remote command. `-t`, before `HOST`, asks OpenSSH for a terminal (its own `-t`), which an interactive remote command such as `ordos -L at session attach` needs (AUT-12).

`romaine-auth` is Rust since AUT-18 (ATT-52), carried over from its Go one function at a time:
`rust/src/cmd` is the command line (each command's flags read and worded by goflag, as Go's
`flag` package did) and `rust/src/client` its calls. In the world it is ordos's romaine-auth
role, `romaine_auth::run` (`ordos.toml`); `rust/src/main.rs` is the program on its own, for
this repository's tests. `cargo test` runs its unit tests and `rust/tests/compare.rs`, which
runs every case in `rust/tests/compare/cases.rs` (257 on Windows, 239 on Linux) against
stand-in auth, OpenBao, OpenProject and Tailscale services and stand-in ssh, sshd, az,
tailscale, browser, id and systemctl programs, and checks the exit code, output, every request
and program run and every file left with the Go's answers in `rust/compare/go-<os>.jsonl`. How
to record those again is at the top of `compare.rs`. Every case is the Go's but one, stated
there: a `grant` file's string escapes are sent as Go escapes the characters, where Go's
Marshal kept them as written.

Every call `romaine-auth` and auth-client make to auth, OpenBao, OpenProject or Tailscale
goes through [netclient](https://forgejo.romaine.life/ordos/netclient), the home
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
An administrator installs host trust with `ssh-host --user USER --principals FILE`;
the principals are target-qualified machine identities, one per line, as returned
by the SSH exchange. A home PC's file may also hold the one line that lets a release job's
certificate run at-update ([A release job's certificate](https://forgejo.romaine.life/romaine-life/auth-service#a-release-jobs-certificate-aht-231)),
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
