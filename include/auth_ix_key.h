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
// In a hand-over (ix.md 7) the new ix calls auth_ix_key_born and the old one auth_ix_key_sign, whose signature
// is the moment the PC's ix changes; the new one then calls auth_ix_key_take. The save stays the old ix's until
// then, so whichever of them is left comes back from it as the one generation there is.
#ifndef AUTH_IX_KEY_H
#define AUTH_IX_KEY_H

#include <authclient_link.h>
#include <base.h>
#include <stdint.h>

// The chip's lock (platform/chip.h's two calls), which a test stands in for.
struct auth_ix_key_chip {
    enum status (*lock)(str name, str secret, struct buf *out, struct error *err);
    enum status (*unlock)(str name, str locked, uint8_t *secret, size_t *len, struct error *err);
};

// Whose key it is. Everything here lasts as long as the key.
struct auth_ix_key_of {
    str save;      // its save's path
    str known;     // the path of the save of the ixes it knows; empty for one that knows none (a test's)
    str chip_key;  // the name of the chip's key that locks it, made for this alone
    str pc;        // one word
    str version;   // this ix's; empty for a build with none
    const struct auth_ix_key_chip *chip; // nullptr: the PC's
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

// This ix's generation, its public key appended; 0 and nothing while it has no key that is vouched for.
// It waits for none of the others.
uint64_t auth_ix_key_generation(struct auth_ix_key *k, struct buf *public_key);

// ---- The other PCs' ixes
//
// An ix keeps, in a save of its own, the ixes it knows: each one's PC, generation and public key. One that has
// moved on since shows the statements that lead from the generation known to its own, each signed by the key
// before, and is then known by the new one. An older generation is refused.
//
// An ix becomes known in one way: another ix made it. That one, its deployer, starts a birth, which gives a
// secret good once and for auth_ix_birth_ms. The new ix reaches the deployer with it, over the link
// (authclient_link_be_born); the deployer signs the statement for its key, and each knows the other from then
// on. A PC that had an ix the deployer knows is given the generation after it. An ix that founded itself is
// known to nobody.
//
// Two ixes that the same one made come to know each other by its word: it says which ixes it knows, over a connection
// on which it has proven itself, and each keeps the others. A word of an older generation than is known changes nothing.

constexpr uint64_t auth_ix_birth_ms = 10 * 60 * 1000;

// The deployer: an ix is to be born on pc, its secret appended. One birth a PC: another takes its place. It is
// kept in this process alone, so a hand-over or a crash before the new ix came ends it.
STATUS enum status auth_ix_birth_start(struct auth_ix_key *k, str pc, struct buf *secret, struct error *err);
// Whether the new ix of the birth started for pc came, and this one signed for it.
bool auth_ix_birth_came(struct auth_ix_key *k, str pc);
// The birth on pc is over, and its secret good no more. The ix born there stays the one known, or, when it
// doesn't stand (the deployer put the one before back), the one known before it is known again, or none.
STATUS enum status auth_ix_birth_end(struct auth_ix_key *k, str pc, bool stands, struct error *err);

// The ixes this one knows, a line each: "<PC> <generation> <public key>", appended.
STATUS enum status auth_ix_known_say(struct auth_ix_key *k, struct buf *out, struct error *err);
// What the ix that made this one said so, kept, but for this ix itself and any generation that isn't past the one known.
// told is called for each that is new here. Fails on a word that doesn't read, with nothing of it kept.
STATUS enum status auth_ix_known_hear(struct auth_ix_key *k, str said, void (*told)(void *ctx, str pc, uint64_t generation),
                                      void *ctx, struct error *err);

// What the PCs' link asks of k, which must outlast the link: the key signs here, and never goes to it.
void auth_ix_key_who(struct auth_ix_key *k, struct authclient_link_who *out);

#endif
