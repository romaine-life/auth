// ix/auth's doors (kb ix-doors-declared-in-c-generated-at-build; ix/decl's decl_doors.h): what reaches it from
// outside ix. The build makes the only code that opens them (<auth_doors.h>), and ix.exe says them in its record.
#define AUTH_DOORS(IN, OUT, KEEPS)                                                                                 \
    IN(home, network, 9420, DECL_DOOR_BY_DEVICE_KEY | DECL_DOOR_BY_TOKEN | DECL_DOOR_BOOTSTRAP,                    \
       "the house's PCs over the tailnet, whose addresses alone the firewall lets in: a device's signed "          \
       "assertion, or a token sign-in signed",                                                                     \
       "the home sign-in on the services PC: a device adopted, its grants, its tokens, until the cloud's cutover") \
    IN(gateway, network, 9444, DECL_DOOR_BY_GATEWAY,                                                               \
       "the home cluster's gateway alone, by its client certificate, over TLS (shut while the config names no CA " \
       "for it); the firewall lets in the cluster's VM alone",                                                     \
       "ix.home.romaine.life: the home tokens' keys and their discovery document, the one thing it answers")       \
    IN(pc_sign_in, loopback, 0, DECL_DOOR_BY_GATEWAY,                                                              \
       "the gateway's PC sign-in listener; on loopback alone until the house's config names it",                   \
       "a PC's sign-in code, the one thing it answers")                                                            \
    IN(callback, loopback, DECL_DOOR_PORTS(8723, 8782), DECL_DOOR_BY_STATE,                                        \
       "a browser back from auth.romaine.life, with the sign-in's state, for the moment of one sign-in",            \
       "a person's sign-in returns here: the first free of the ports auth.romaine.life knows")                     \
    OUT(auth, "https://auth.romaine.life", DECL_DOOR_BY_DEVICE_KEY | DECL_DOOR_BOOTSTRAP,                          \
        "auth.romaine.life: Azure access, break-glass and agent-device requests, and their approvals; until ix's " \
        "birth gives it its key and the PCs theirs")                                                               \
    OUT(microsoft, "https://login.microsoftonline.com", DECL_DOOR_BY_STATE | DECL_DOOR_BY_TOKEN,                   \
        "Microsoft's sign-in: the home sign-in's code redeemed and its keys read, and make-key's Entra token")     \
    OUT(google_token, "https://oauth2.googleapis.com", DECL_DOOR_BY_STATE | DECL_DOOR_BOOTSTRAP,                   \
        "Google's token endpoint: the home sign-in's code redeemed")                                               \
    OUT(google_keys, "https://www.googleapis.com", DECL_DOOR_ANONYMOUS | DECL_DOOR_BOOTSTRAP,                      \
        "Google's published keys, which check a Google sign-in's token")                                           \
    OUT(forgejo, "https://forgejo.romaine.life", DECL_DOOR_ANONYMOUS | DECL_DOOR_BOOTSTRAP,                        \
        "Forgejo Actions' issuer documents and keys, which check a workflow's token; until CI goes")               \
    OUT(tank, "http://tank-operator.*.svc.cluster.local", DECL_DOOR_BY_TOKEN | DECL_DOOR_BOOTSTRAP,                \
        "a test slot's Tank, asked for its model grant with the admin's service token")                            \
    OUT(keyvault, "https://*.vault.azure.net", DECL_DOOR_BY_TOKEN,                                                 \
        "Azure Key Vault: make-key writes ix's key there once, never replacing one")                               \
    OUT(tailscale, "https://api.tailscale.com", DECL_DOOR_BY_TOKEN,                                                \
        "Tailscale's API: the tailnet's devices and keys")                                                         \
    OUT(tailscaled,                                                                                                \
        "http://local-tailscaled.sock unix:/var/run/tailscale/tailscaled.sock "                                    \
        "unix:\\\\.\\pipe\\ProtectedPrefix\\Administrators\\Tailscale\\tailscaled",                                \
        DECL_DOOR_BY_SAME_USER, "this PC's tailscaled, its LocalAPI over its socket or named pipe")                \
    KEEPS(store, disk, "the home sign-in's store, signer key and SSH CA, in ix's home")
