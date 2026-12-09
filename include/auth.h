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

// The romaine-auth role: args are its arguments, after the role's name. It answers 0, or 1 once it
// has printed why it failed ("romaine-auth: <why>" on stderr).
int auth_run(const str *args, size_t count);

#endif
