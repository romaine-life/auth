// ix/auth's doors (kb ix-doors-declared-in-c-generated-at-build; ix/decl's decl_doors.h): what reaches it from
// outside ix. The build makes the only code that opens them (<auth_doors.h>), and ix.exe says them in its record.
// Its calls out (auth.romaine.life, Azure, Key Vault, the tailnet, tailscaled) aren't declared yet.
#define AUTH_DOORS(IN, OUT, KEEPS)                                                                                 \
    IN(home, network, 9420, DECL_DOOR_BY_DEVICE_KEY | DECL_DOOR_BY_TOKEN | DECL_DOOR_BOOTSTRAP,                    \
       "the house's PCs over the tailnet, whose addresses alone the firewall lets in: a device's signed "          \
       "assertion, or a token sign-in signed",                                                                     \
       "the home sign-in on the services PC: a device adopted, its grants, its tokens, until the cloud's cutover") \
    IN(pc_sign_in, loopback, 0, DECL_DOOR_BY_GATEWAY,                                                              \
       "the gateway's PC sign-in listener; on loopback alone until the house's config names it",                   \
       "a PC's sign-in code, the one thing it answers")                                                            \
    IN(callback, loopback, DECL_DOOR_PORTS(8723, 8782), DECL_DOOR_BY_STATE,                                        \
       "a browser back from auth.romaine.life, with the sign-in's state, for the moment of one sign-in",            \
       "a person's sign-in returns here: the first free of the ports auth.romaine.life knows")                     \
    KEEPS(store, disk, "the home sign-in's store, signer key and SSH CA, in ix's home")
