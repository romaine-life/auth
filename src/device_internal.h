// What device.c and approvals.c share (ORD-1174 pieces 4 and 7): the routes' state, one call's
// state, and the helpers both use. Private to those two files.
#ifndef AUTH_DEVICE_INTERNAL_H
#define AUTH_DEVICE_INTERNAL_H

#include <yyjson.h>

#include "auth/records.h"
#include "auth_internal.h"

enum : size_t { AUTH_DEVICE_TRIES = 3 };

// The one login an agent device's SSH certificates carry (agent-device.ts, AGENT_SSH_LOGIN).
#define AUTH_AGENT_SSH_LOGIN "romaine\\claude"

struct auth_device_jti {
    struct buf jti;
    int64_t exp;
};

struct auth_devices {
    struct auth_store *store;
    const struct auth_signer *signer;
    const struct auth_sshca *ssh_ca;
    const struct auth_hometoken *home; // nullptr: no home services' tokens
    struct auth_trust *users; // the server's own tokens: enroll's bearer, and a machine's token
    struct auth_peers *peers; // the trust file, for adopt's vouch (nullptr: none)
    struct auth_sessions *sessions; // a browser's, for the approval pages' administrator
    struct buf public_url; // where devices and browsers reach it (its public_url, or its issuer)
    struct buf token_url;
    struct buf adopt_url;
    struct buf tailscale_audience;
    auth_clock_fn *now;
    void *now_ctx;
    auth_devices_log_fn *log;
    void *log_ctx;
    struct platform_mutex lock; // over jtis
    struct auth_device_jti *jtis;
    size_t len;
    size_t cap;
    // The approval routes (approvals.c): where decide's and give's assertions are addressed, the
    // devices that may sign them (id, then name, each ending in a NUL), and a decision's signal to
    // the status requests held open: decisions counts them, under decided_lock.
    struct buf decide_url;
    struct buf give_url;
    struct buf approvers;
    struct platform_mutex decided_lock;
    struct platform_cond decided;
    uint64_t decisions;
};

struct auth_device_call {
    struct auth_devices *d;
    const struct auth_server_request *req;
    struct auth_server_answer *out;
    int64_t now;
    // A refusal: its status and reason, the words in err; 500 is a failure of the server's own. A
    // refusal without a reason is the grants route's own, answered { error } alone, with what lay
    // behind it in detail, for the log.
    uint16_t status;
    const char *reason;
    struct error err;
    struct error detail;
    // What the log says of the attempt: its action, and its refusal's and failure's message when not
    // the device routes' own ("device request refused", "device request failed").
    const char *action;
    const char *refused;
    const char *failed;
    struct buf audience;
    struct buf device;
    struct buf subject;
};

struct auth_device_identity {
    struct buf id;
    struct buf email;
    struct buf name;
};

STATUS enum status auth_device_refuse(struct auth_device_call *c, uint16_t status, const char *reason);
// A failure of the server's own (the store, the signer): its words go to the log, not the caller.
STATUS enum status auth_device_internal(struct auth_device_call *c);
void auth_device_log(struct auth_device_call *c, enum logline_level level, const char *msg, const char *extra_name,
                str extra);
// The refusal c holds, as the answer: { error, reason }, logged.
void auth_device_answer_refusal(struct auth_device_call *c);
str auth_device_json_str(yyjson_val *v);
// The request's body as a JSON object, in *doc (freed by the caller).
STATUS enum status auth_device_body(struct auth_device_call *c, yyjson_doc **doc);
// A person's account that may have machines: there, and approved (admin or user).
STATUS enum status auth_device_approved_user(struct auth_device_call *c, str id, struct auth_rec_user *u);
// A machine's account: device:<owner>/<name>, its name and its email.
STATUS enum status auth_device_identity_of(struct auth_device_call *c, str owner, str name,
                                         struct auth_device_identity *m);
void auth_device_identity_drop(struct auth_device_identity *m);
// The machine account a new one is: role service, owned by owner, with no SSH grants.
void auth_device_machine_record(const struct auth_device_identity *m, str owner, int64_t now, struct buf *apps,
                           struct auth_rec_user *u);
// A change, with *stale when a record changed since it was read (the caller reads again).
STATUS enum status auth_device_change(struct auth_device_call *c, const struct auth_store_put *puts, uint32_t count,
                                 bool *stale);
// An enroll's key: an EC P-256 public key, written as the device record keeps it.
STATUS enum status auth_device_enroll_key(struct auth_device_call *c, yyjson_val *jwk, struct buf *out);
// The device an assertion is from, checked, its aud audience (device.c says what is checked).
STATUS enum status auth_device_check_assertion(struct auth_device_call *c, yyjson_val *assertion, str audience,
                                          str request_hash, struct auth_rec_device *dev, struct buf *dev_id);
// Records jti until exp; false when it is recorded already.
bool auth_device_claim_jti(struct auth_devices *d, str jti, int64_t exp, int64_t now);

// The approval routes (approvals.c), each on one call.
STATUS enum status auth_device_approval(struct auth_device_call *c, enum auth_device_route route);
// A device's records written in one change: each live device of owner's named name revoked, the
// new one (id, its key jwk), m's machine account when there is none yet, and extra when not
// nullptr. *stale when a record changed since it was read: the caller reads again and retries.
STATUS enum status auth_device_enroll_try(struct auth_device_call *c, str owner, str name, str id, str jwk,
                                     const struct auth_device_identity *m, const struct auth_store_put *extra,
                                     bool *stale);

#endif
