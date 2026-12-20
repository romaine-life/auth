# auth

ix's own key (ix.md 7.3, kb `ix-trust-chain-of-life`): each ix's P-256 key pair, made in its own process, the
statement the ix before it signs for it, the lineage's birth sign, the ixes it knows, and the proof each end gives on
the ixes' link. `include/auth_ix_key.h` says it all; `src/ix_key.c` is the code and `test/ix_key_test.c` its test, with
the key's kept saves in `test/ix_key/`. ix/roles holds the running ix's key, and ix/wad founds a birth's. This is all
of ix/auth (ix.md 2: "ix/auth is in ix for ix's own key alone").

auth.romaine.life's program, `romaine-auth` (its sign-in, tokens, SSH CA, devices, grants and store, and the import of
the TypeScript service's database), left with SES-1020: auth.romaine.life stays the TypeScript service outside ix (kb
`auth-romaine-life-is-a-founding-elder`), and auth-next, the C build of it beside that service, is retired. Its code is
in this repository's history, last as `server/` at d4df259.
