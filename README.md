# auth

ix's own key (ix.md 7.3, kb `ix-trust-chain-of-life`): each ix's P-256 key pair, made in its own process, the
statement the ix before it signs for it, the lineage's birth sign, the ixes it knows, and the proof each end gives on
the ixes' link. `include/auth_ix_key.h` says it all; `src/ix_key.c` is the code and `test/ix_key_test.c` its test, with
the key's kept saves in `test/ix_key/`. ix/roles holds the running ix's key, and ix/wad founds a birth's. This is all
ix builds of ix/auth (ix.md 2: "ix/auth is in ix for ix's own key alone").

`server/` is auth.romaine.life's program, `romaine-auth`: its sign-in, tokens, SSH CA, devices, grants and store, and
the commands that were an app in ix until SES-1020 (design/reaches-out.md piece 5). It is the outside's, not ix's: ix
signs nothing for outside tools (kb `absorbed-systems-during-genesis`), and ix builds none of it, so its doors
(`server/doors.h`) are not ix's doors. It stays here because romaine-life/auth-service builds auth.romaine.life's image
from it: a build of it takes `server/` as ix/auth's folder. Its own README is `server/README.md`.
