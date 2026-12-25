// ix's own key (kb ix-trust-chain-of-life): each ix has a P-256 key pair, made in its own process, and a
// statement that vouches for it, signed by the key of the ix before it. Trust passes from one ix to the
// next that way, and the key ends with its ix.
//
// The statement is one line of words:
//
//     ix-key <PC> <generation> <ix's version, or -> <public key> <when, Unix seconds> <signature>
//
// The public key is the point uncompressed (65 bytes) and the signature ECDSA's r and s (64) over SHA-256 of
// what comes before its space, each as base64url. The first ix of a PC founds itself: generation 1, signed
// by its own key.
//
// Its save (ix.md 7.1) holds the statement, those of the PC's ixes before it, and the private half locked by the PC's security chip. The private
// half is nowhere else but in this process: no log line, error or other process gets it.
//
// A lineage (ix.md 7, design ix-birth.md 4): a birth build founds generation 1 of its lineage on each PC, and its key
// is vouched for by the PC's device key in the security chip as well, the birth's sign, the same for every generation
// on that PC (kb ix-trust-chain-of-life). That is one line, kept in the save beside the statement:
//
//     ix-family <lineage> <PC> <generation 1's public key> <when, Unix milliseconds> <signature>
//
// the signature the device key's (ECDSA P-256, r and s as base64url) over SHA-256 of what comes before its space; those
// signed before 12-25 have no time, and are older than any that has. An ix
// that knows no ix of a PC knows one that shows such a line of its own lineage, signed by that PC's device key, and
// statements that lead from that key to its own. So the PCs' first ixes of a lineage know each other with nothing
// sent in, and an ix of another lineage is known by none of them.
//
// In a hand-over (ix.md 7) the new ix calls auth_ix_key_born and the old one auth_ix_key_sign, whose signature
// is the moment the PC's ix changes; the new one then calls auth_ix_key_take. The save stays the old ix's until
// then, so whichever of them is left comes back from it as the one generation there is.
#ifndef AUTH_IX_KEY_H
#define AUTH_IX_KEY_H

#include <authclient_link.h>
#include <base.h>
#include <stdint.h>

// The chip's lock (authclient_chip.h's calls, its busy answers waited out), which a test stands in for: sign nullptr,
// the PC's.
struct auth_ix_key_chip {
    enum status (*lock)(str name, str secret, struct buf *out, struct error *err);
    enum status (*unlock)(str name, str locked, uint8_t *secret, size_t *len, struct error *err);
    enum status (*sign)(str name, bool make, const uint8_t digest[32], uint8_t signature[64], struct error *err);
};

// Whose key it is. Everything here lasts as long as the key.
struct auth_ix_key_of {
    str save;      // its save's path
    str known;     // the path of the save of the ixes it knows; empty for one that knows none (a test's)
    str chip_key;  // the name of the chip's key that locks it, made for this alone
    str pc;        // one word
    str version;   // this ix's; empty for a build with none
    const struct auth_ix_key_chip *chip; // nullptr: the PC's
    // The build's LINEAGE: a key founded here is of it. Empty: a build of no lineage, which signs no birth's sign and
    // knows no ix by one.
    str lineage;
    // The PC's device key in the chip, by which a key founded here is vouched for (romaine-device), and whether it is
    // made when there is none (on Linux the first ix may come before the PC's sign-in, which takes the key that is there).
    str device_key;
    bool device_make;
    // pc's device key's public half, appended: X then Y as base64url (house_pcs.h's device_key), or the point
    // uncompressed (65 bytes). False for a PC that has none. nullptr: no other ix is known by its birth's sign.
    bool (*device_public)(void *ctx, str pc, struct buf *out);
    void *device_ctx;
};

// This process's key: none yet. The rest may be called from any thread.
struct auth_ix_key;
struct auth_ix_key *auth_ix_key_new(const struct auth_ix_key_of *of);
void auth_ix_key_free(struct auth_ix_key *k);

// An ix that nothing handed over to: the key in the save and its generation, or, with no save, a first one that
// founds itself (*founded). Nothing to do for one that has its key. Fails when the save or its key can't be
// opened: this ix then has no key, and the save is left as it is.
STATUS enum status auth_ix_key_start(struct auth_ix_key *k, bool *founded, struct error *err);

// The new ix, ready: a key made for it, not yet vouched for, its public half appended.
STATUS enum status auth_ix_key_born(struct auth_ix_key *k, struct buf *public_key, struct error *err);
// The old ix: the statement for the next generation, ix version with that key, appended. This ix's own key
// ends with it, so it signs for one ix and never again.
STATUS enum status auth_ix_key_sign(struct auth_ix_key *k, str public_key, str version, struct buf *statement,
                                    struct error *err);
// The new ix: it is that generation once this returns, in its save too. Fails when the statement isn't for this
// ix's key, or the key before it didn't sign it. *saved is false, with why in err, when only the save failed.
STATUS enum status auth_ix_key_take(struct auth_ix_key *k, str statement, bool *saved, struct error *err);

// The lineage of the key in the save at path, appended: nothing when there is no save, or its key is of none. The
// chip isn't asked, and the save is let go of again.
STATUS enum status auth_ix_key_lineage_of(str path, struct buf *out, struct error *err);
// This ix's lineage, appended: its key's, once it has one.
void auth_ix_key_lineage(struct auth_ix_key *k, struct buf *out);

// This ix's generation, its public key appended; 0 and nothing while it has no key that is vouched for.
// It waits for none of the others.
uint64_t auth_ix_key_generation(struct auth_ix_key *k, struct buf *public_key);

// ---- The other PCs' ixes
//
// An ix keeps, in a save of its own, the ixes it knows: each one's PC, generation and public key. One that has
// moved on since shows the statements that lead from the generation known to its own, each signed by the key
// before, and is then known by the new one. An older generation is refused.
//
// Each is known together with its PC's device key. A PC that lost its disk comes back with a first ix of its own, and
// - with the same device key, whose file was laid back (ix/roles has it in the nightly copies): it is older than the one known,
//   or doesn't come from it, so it is refused once, and asked at its next connection for all it came from. Its birth's sign is by
//   the PC's device key and later than the one known by: it is that PC's from then on, and the one before is none, for good: an old
//   disk that goes back in needs its ix-key.save taken away, so that it is born anew, and no release helps;
// - with a new one, which a release lists (house_pcs.h): from then on none of that PC is known, and the new one becomes so as below.
// None is known either of a PC with no device key in the list, as one that left the house.
//
// An ix of another PC becomes known by its lineage's birth's sign on that PC (above), or by the hub's word: the hub
// says which ixes it knows, over a connection on which it has proven itself, and each keeps the others. A word of an
// older generation than is known changes nothing, nor does any where there is a list of device keys: a PC in it shows its
// line itself. No ix makes another on a PC over the link: a birth is genesis's
// (kb bootstrap-is-a-fresh-birth-generations-from-inside). An ix that founded itself, of no lineage, is known to nobody.

// The ixes this one knows, a line each: "<PC> <generation> <public key>", appended.
STATUS enum status auth_ix_known_say(struct auth_ix_key *k, struct buf *out, struct error *err);
// What the ix that made this one said so, kept, but for this ix itself and any generation that isn't past the one
// known; nothing of it where there is a list of device keys.
// told is called for each that is new here. Fails on a word that doesn't read, with nothing of it kept.
STATUS enum status auth_ix_known_hear(struct auth_ix_key *k, str said, void (*told)(void *ctx, str pc, uint64_t generation),
                                      void *ctx, struct error *err);

// What the PCs' link asks of k, which must outlast the link: the key signs here, and never goes to it.
void auth_ix_key_who(struct auth_ix_key *k, struct authclient_link_who *out);

#endif
