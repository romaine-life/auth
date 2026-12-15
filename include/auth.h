// romaine-auth: a home machine's own commands with auth.romaine.life (ix/auth, ORD-369). It enrolls
// the machine, signs a person in, makes tokens for other tools, calls OpenBao and OpenProject as the
// machine, opens SSH with a short-lived certificate, installs SSH trust on a host, asks for Azure and
// break-glass grants and decides them, enrolls the agents' own account, joins the tailnet and keeps
// the PC sign-in certificate. Each part is the Go program's (app/romaine-auth and internal/client
// before AUT-18), carried over through the Rust; its commands, output, files and exit codes are
// still the Go's.
#ifndef AUTH_H
#define AUTH_H

#include <base.h>
#include <decl.h>
#include <stdint.h>

// What the world says of romaine-auth: its settings live in the world's code, as every setting
// of the world's does, never in a file or in what a machine was left with by hand (ORD-1179).
struct auth_settings {
    // The one tag a machine joins the tailnet with ("tag:pc" for the home PCs): `tailnet join`'s
    // key carries it and the node's prefs advertise it. Without one, join refuses.
    str tailnet_tag;
};

// The romaine-auth role: args are its arguments, after the role's name. It answers 0, or 1 once it
// has printed why it failed ("romaine-auth: <why>" on stderr). auth_run has no settings.
int auth_run(const str *args, size_t count);
int auth_run_with(const struct auth_settings *settings, const str *args, size_t count);

// ---- auth's server in this process, as `romaine-auth serve <args>` runs it: the house program's
// auth role. No exit, no signal handler and no Windows service on this path (those stay with
// `serve`); its log lines go to platform_log_fields. It may be started again after it ends.
struct auth_role;
// Reads args as `serve` takes them, without the word "serve" (--config FILE), reads the config and
// starts serving. On failure nothing is left running and err says why.
STATUS enum status auth_role_start(const str *args, size_t count, struct auth_role **out, struct error *err);
// Waits until it has stopped: auth_role_stop, or its own end. Its exit code: 0 for a clean stop.
int auth_role_wait(struct auth_role *r);
// From any thread, at most once, before or during wait: makes auth_role_wait return soon.
void auth_role_stop(struct auth_role *r);
// After wait has returned: frees it, finishing the open requests. nullptr is ignored.
void auth_role_free(struct auth_role *r);

// ---- auth as a part of the world (ix.md 7): its save, and its pause for a move

// What the role says to whoever runs it, each called from any of its threads (ix/entry's entry_app_up
// and entry_app_wake).
struct auth_role_host {
    void *ctx;
    void (*up)(void *ctx);    // it serves
    void (*ended)(void *ctx); // it stopped by itself: auth_role_wait returns soon
    str save;                 // its save's path; empty: auth's in the world's saves folder
};
// auth_role_start for host (copied), with a save: on the ports a move handed across when there are
// any. auth_role_start keeps no save and can't be moved.
STATUS enum status auth_role_start_in(const str *args, size_t count, const struct auth_role_host *host,
                                      struct auth_role **out, struct error *err);
// For a move: takes no more requests, with the ports still open, finishes the ones in hand and closes
// the store, which the next build opens. False, with why, when requests don't end in time.
// auth_role_resume follows, unless the move went through.
bool auth_role_pause(struct auth_role *r, struct buf *why);
// The move is off: the store opened again, with what the next build may have written, and requests
// taken again, the ones who waited first. Neither is called once auth_role_stop has been.
void auth_role_resume(struct auth_role *r);

// ---- Calls for an app in the one process (ORD-442's Q1): what approve, deny and give do, as
// records, printing nothing. An app reads these, never romaine-auth's text (ORD-684).

// The kinds of request auth decides.
#define AUTH_KIND_BREAK_GLASS "break-glass"
#define AUTH_KIND_AZURE_ACCESS "azure-access"
#define AUTH_KIND_AGENT_DEVICE "agent-device"

// A request decided, as auth answered: its kind and id, "approved" or "denied", who decided it,
// and when an approved grant lapses (Unix seconds, 0 for none).
#define AUTH_DECISION(X)                                                                                               \
    X(string, kind, "kind")                                                                                            \
    X(string, id, "id")                                                                                                \
    X(string, status, "status")                                                                                        \
    X(string, decided_by, "decidedBy")                                                                                 \
    X(i64, grant_expires_at, "grantExpiresAt")
DECL_RECORD(auth_decision, AUTH_DECISION);

// A grant given, as auth answered: its kind and id, "approved", the session it is for, and when it
// lapses (Unix seconds).
#define AUTH_GIVEN(X)                                                                                                  \
    X(string, kind, "kind")                                                                                            \
    X(string, id, "id")                                                                                                \
    X(string, status, "status")                                                                                        \
    X(string, session, "session")                                                                                      \
    X(i64, grant_expires_at, "grantExpiresAt")
DECL_RECORD(auth_given, AUTH_GIVEN);

// approve|deny --kind KIND ID: decision ("approve" or "deny") on the pending request id of kind,
// signed with this PC's device key. out is filled (decl_drop it with auth_decision_decl) when it
// says ok; err has why not, in romaine-auth's words.
STATUS enum status auth_decide(str kind, str id, str decision, struct auth_decision *out, struct error *err);
// give --kind break-glass --session ID --minutes N: the session given kind (break-glass) for
// minutes, signed the same way. Anything but an approved grant with an id is a failure. out is
// filled (decl_drop it with auth_given_decl) either way.
STATUS enum status auth_give(str kind, str session, int64_t minutes, struct auth_given *out, struct error *err);

#endif
