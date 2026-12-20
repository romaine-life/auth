// Tokens (ORD-1174, from ix/source's ORD-1173): JWTs checked against the issuers a program trusts
// (RFC 7515, 7517, 7519; RS256 and ES256 of RFC 7518), the grants that say what a checked token may
// do, and a signer that issues RS256 tokens and publishes the keys that check them. auth uses it on
// both sides of its trust boundary, and source uses it for who may read and write its repos. No
// token is kept: each request brings its own.
#ifndef AUTH_TOKEN_H
#define AUTH_TOKEN_H

#include <base.h>
#include <stdint.h>

enum auth_access : uint8_t {
    auth_access_none,
    auth_access_read,
    auth_access_write,
};

// A name and a text: a claim a token carries, a claim it must match, or one a signed token gets.
struct auth_pair {
    str name;
    str value;
};

// A token that passed: its issuer and its claims, flattened. A claim's value is its text: a
// string as it is, a number or true, false and null as JSON writes them. An array gives one claim
// per element of these kinds, so "aud": ["a", "b"] is two claims named aud. An object's members
// are named with a dot ("apps.fzt.owner_sub").
struct auth_claim {
    struct buf name;
    struct buf value;
};

struct auth_token {
    struct allocator *a;
    struct buf iss;
    struct auth_claim *claims;
    size_t len;
    size_t cap;
};

void auth_token_init(struct auth_token *t, struct allocator *a);
void auth_token_drop(struct auth_token *t);
// The value of the token's first claim named name. False when it has none.
bool auth_token_claim(const struct auth_token *t, str name, str *value);

struct auth_signer;

// The issuers a program trusts and their keys. Any thread may check a token with it.
struct auth_trust;

// Reads url (an issuer's JWKS) into out: the host's HTTP GET. The library makes no calls itself.
typedef enum status auth_fetch_fn(void *ctx, str url, struct buf *out, struct error *err);

// The time now, in Unix seconds.
typedef int64_t auth_clock_fn(void *ctx);

// A burst of tokens naming keys an issuer doesn't have costs one read of its keys per this many
// seconds (by the trust's clock).
constexpr int64_t auth_keys_refresh_s = 30;
// How far a token's exp, nbf and iat may be off from the clock here, in seconds.
constexpr int64_t auth_token_leeway_s = 60;

// Keys are read with fetch, which nullptr leaves to issuers with a signer of the program's own.
struct auth_trust *auth_trust_new(auth_fetch_fn *fetch, void *fetch_ctx);
void auth_trust_free(struct auth_trust *t);
// Its own clock in place of the system's, for a test.
void auth_trust_set_clock(struct auth_trust *t, auth_clock_fn *now, void *ctx);
// Checks a token's time as jose's jwtVerify does with clockTolerance tolerance_s and no
// maxTokenAge, in place of auth_token_leeway_s on each of exp, nbf and iat: for a port that must take
// exactly what a TypeScript service took. exp is still required, and is refused at or before now -
// tolerance_s; nbf is refused after now + tolerance_s; iat must be a number but isn't compared with
// the clock.
void auth_trust_set_jose_time(struct auth_trust *t, int64_t tolerance_s);
// Trusts the tokens iss signs whose aud holds audience. Its keys are the JWKS at keys_url (RS256
// and ES256), read on first need and again when a token names a key it doesn't have.
void auth_trust_issuer(struct auth_trust *t, str iss, str audience, str keys_url);
// auth_trust_issuer with its keys given here, a JWKS's JSON, and never fetched: an issuer that
// needn't be reachable (auth's other instance, its keys in the trust file). Refused when jwks isn't
// a key set, or holds no key it can use.
STATUS enum status auth_trust_issuer_jwks(struct auth_trust *t, str iss, str audience, str jwks, struct error *err);
// auth_trust_issuer for an issuer that is one per tenant, as Microsoft's multi-tenant endpoint is
// ("https://login.microsoftonline.com/{tid}/v2.0", every tenant's keys at keys_url): a token's iss
// must be iss with the token's own tid claim, a lowercase GUID, in place of "{tid}". The token's
// issuer (auth_token's iss) is then its tenant's.
void auth_trust_tenant_issuer(struct auth_trust *t, str iss, str audience, str keys_url);
// Trusts the tokens signer signs whose aud holds audience; its key is read from it. signer
// outlives t.
void auth_trust_signer(struct auth_trust *t, const struct auth_signer *signer, str audience);
// Checks a JWT: an issuer here signed it with RS256 or ES256, it names that issuer's audience, and
// it is in its time (exp required, nbf and iat if present, each with auth_token_leeway_s). Its
// issuer and claims go into out (initialized by the caller, cleared here). A refusal says why, in
// words for the server's log; the caller is told only that it was refused.
STATUS enum status auth_trust_check(struct auth_trust *t, str jwt, struct auth_token *out, struct error *err);
// Why auth_trust_check_why refused a token: the token itself, or its issuer's keys couldn't be read
// (a fetch or a key set that failed now, or the last read's failure within auth_keys_refresh_s): the
// issuer's outage, which a server answers as one (503), not as the caller's bad credential.
enum auth_trust_refusal : uint8_t {
    auth_trust_refused_token,
    auth_trust_keys_unread,
};
// auth_trust_check, saying in *why which refusal it was.
STATUS enum status auth_trust_check_why(struct auth_trust *t, str jwt, struct auth_token *out,
                                        enum auth_trust_refusal *why, struct error *err);

// A grant: what tokens of an issuer may do to some targets (for source, repos named
// "<owner>/<repo>").
struct auth_rule {
    str name; // for the log
    str iss;  // tokens this issuer signed
    // Claims they all must have: a token has a claim with the name whose value the pattern
    // matches ('*' matches any run of bytes, everything else itself).
    const struct auth_pair *claims;
    size_t claim_count;
    // The targets it covers, each matched as a pattern ("ix/source", "ix/*", "*"), or "{claim}":
    // the target the token's claim names, as a job's token names its own repo.
    const str *targets;
    size_t target_count;
    enum auth_access access; // read, or write (which reads too)
};

struct auth_rules {
    const struct auth_rule *rules;
    size_t rule_count;
    // Patterns of the targets anyone may read, signed in or not.
    const str *public_targets;
    size_t public_count;
};

// What token may do to target: the most any of the rules gives it, and at least read when the
// target is public. token is nullptr for no one signed in. *rule names the rule that gave it
// (empty for a public read or none).
enum auth_access auth_rules_access(const struct auth_rules *r, const struct auth_token *token, str target, str *rule);

// ---- An access file: the issuers a program trusts and what their tokens may do
//
// Source's access file (ORD-1173) and auth's trust file (ORD-1174) are this one shape, JSON:
//
//   {
//     "issuers": [{"iss": "https://auth.romaine.life", "audience": "source",
//                  "keys": "https://auth.romaine.life/api/auth/jwks"}],
//     "grants": [{"name": "nelson", "iss": "https://auth.romaine.life", "claims": {"role": "admin"},
//                 "<targets>": ["*"], "access": "write"}],
//     "public": ["ix/*"]
//   }
//
// Each issuer is added to the trust the reader is given, its keys read through that trust's fetch.
// A grant is an auth_rule; its targets are under the key the shape names ("repos" for source). Every
// part may be left out, and a member the shape doesn't know is refused, not ignored.
struct auth_access_shape {
    const char *what;    // the file, for errors: "the access file", "the trust file"
    const char *targets; // the key of a grant's targets
    // Other members of the file's object, which its program reads itself (auth_access_file_root).
    const char *const *extra;
    size_t extra_count;
};

struct auth_access_file;
struct yyjson_val;

// json read in shape into a file whose issuers are added to trust, which must outlive it.
// can_fetch says trust was made with a fetch: without one, an issuer (whose keys it reads) is refused.
STATUS enum status auth_access_file_load(str json, const struct auth_access_shape *shape, struct auth_trust *trust,
                                         bool can_fetch, struct auth_access_file **out, struct error *err);
void auth_access_file_free(struct auth_access_file *f);
// Its grants and public targets.
const struct auth_rules *auth_access_file_rules(const struct auth_access_file *f);
// Its object, for the shape's extra members.
struct yyjson_val *auth_access_file_root(const struct auth_access_file *f);

// ---- Signed tokens: the program as an issuer
//
// A signer signs tokens (RS256) as issuer, an https URL whose /.well-known/openid-configuration
// and /.well-known/jwks.json the program serves, so whoever trusts an issuer by its published keys
// trusts it: Azure's federated credentials, OpenBao's JWT sign-in, Tailscale's federation, and the
// program itself (auth_trust_signer).

// A signer with the RSA key in pem (PKCS#1 "RSA PRIVATE KEY" or PKCS#8 "PRIVATE KEY"), 2048 bits
// or more.
STATUS enum status auth_signer_load(str issuer, str pem, struct auth_signer **out, struct error *err);
// A signer with a new RSA key of bits (2048 or more).
STATUS enum status auth_signer_generate(str issuer, size_t bits, struct auth_signer **out, struct error *err);
void auth_signer_free(struct auth_signer *s);
// Its own clock in place of the system's, for a test.
void auth_signer_set_clock(struct auth_signer *s, auth_clock_fn *now, void *ctx);
// Its private key in PEM (PKCS#1), appended to out, to keep where only the program reads it.
STATUS enum status auth_signer_pem(const struct auth_signer *s, struct buf *out, struct error *err);
str auth_signer_issuer(const struct auth_signer *s);
// Its key's id: the key's JWK thumbprint (RFC 7638).
str auth_signer_kid(const struct auth_signer *s);
// Its public key as a JWKS, appended to out.
void auth_signer_jwks(const struct auth_signer *s, struct buf *out);
// Its public key as one JWK (an object of the JWKS's keys), appended to out.
void auth_signer_jwk(const struct auth_signer *s, struct buf *out);
// Its OpenID discovery document, appended to out: the issuer, where its keys are, and RS256.
void auth_signer_discovery(const struct auth_signer *s, struct buf *out);
// A token for sub, addressed to aud, good for ttl_s seconds from now, appended to out. It carries
// iss, sub, aud, iat, nbf (iat), exp and a random jti, then claims (strings) in order; a claim of
// those names is refused.
STATUS enum status auth_signer_sign(const struct auth_signer *s, str sub, str aud, int64_t ttl_s,
                                    const struct auth_pair *claims, size_t count, struct buf *out, struct error *err);
// auth_signer_sign, with json_claims after claims: each a name and a JSON value (an object, an
// array, a number...) written as it is, refused when it isn't JSON. *exp is the exp it stamped.
STATUS enum status auth_signer_sign_json(const struct auth_signer *s, str sub, str aud, int64_t ttl_s,
                                         const struct auth_pair *claims, size_t count,
                                         const struct auth_pair *json_claims, size_t json_count, struct buf *out,
                                         int64_t *exp, struct error *err);

#endif
