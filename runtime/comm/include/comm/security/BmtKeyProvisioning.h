#ifndef PILOT_BMT_KEY_PROVISIONING_H
#define PILOT_BMT_KEY_PROVISIONING_H

#include "comm/security/BmtCrypto.h"

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

// Per-run session keys, server -> switch.
//
// Long-term keys, installed once over the trusted management plane:
//   PK_sw / sk_sw   switch X25519 key pair (servers hold PK_sw)
//   ID_i            32-byte identity key of server i, shared by server i and
//                   the switch only (HMAC-SHA256 key)
//
// At every start server i draws a fresh 32-byte session master secret M_i and
// sends it to the switch, encrypted to PK_sw with a fresh ephemeral X25519
// pair (e, E) and authenticated with ID_i:
//
//     ss = X25519(e, PK_sw)
//     W  = HKDF-SHA256(salt = "pilot-keywrap-v2", ikm = ss,
//                      info = u32 rank || E || PK_sw)                  16 bytes
//     C || T = AES-128-GCM(W, IV = 0^12,
//                          AAD = "PILTKEY2" || u32 rank || E, M_i)
//     H  = HMAC-SHA256(ID_i, words 0..11 as bytes)
//
// Message (int64 words, bytes big-endian within a word), 16 words:
//     KEY_MAGIC, rank, E (4), C (4), T (2), H (4)
//
// Both ends derive the session keys from M_i:
//     K_bmt || K_req || K_rsp = HKDF-SHA256(salt = "pilot-session-v1",
//                                           ikm = M_i,
//                                           info = "PILOTSK1" || u32 rank)  48 bytes
// K_bmt encrypts server i's BMT shares; K_req / K_rsp are the v2 header MAC
// keys (MAC_KEY_Si = K_req || K_rsp).
//
// The switch checks H first: a message that fails is not from server i and is
// dropped (FORGED); the run goes on. It takes only the first valid key of
// each server per run (later ones are DUPLICATE and dropped), so nobody can
// swap a server's key mid-run. A message with a valid H that does not decrypt
// came from server i but was made for another switch key (UNUSABLE): a
// configuration error, or an old run's message replayed against a switch that
// has since changed its key pair. W is used for exactly one encryption, so the
// zero IV is safe. Python reference: rtl_sim/keyprov_ref.py.
class BmtKeyProvisioning {
public:
    using Key = std::array<uint8_t, 16>;
    using Secret = std::array<uint8_t, 32>;
    using X25519Key = std::array<uint8_t, 32>;
    using IdentityKey = std::array<uint8_t, 32>;

    using SessionKeys = BmtCrypto::SessionKeys;

    enum class Accept { INSTALLED, FORGED, DUPLICATE, UNUSABLE };

    static constexpr int64_t KEY_MAGIC = 0x50494C544B455932LL;  // "PILTKEY2"
    static constexpr int KEY_TAG = -2;            // PilotMessage tag (TCP, L2)
    static constexpr int MPI_KEY_TAG = 0x3ffffffd;  // MPI tag (non-negative)
    static constexpr size_t MESSAGE_WORDS = 16;
    static constexpr size_t MAC_OFFSET = 12;     // first word of H

    // ---- primitives ----
    static Secret freshSecret();
    static SessionKeys deriveSessionKeys(int rank, const Secret &master);
    static X25519Key loadPublicKey(const std::string &pemPath);
    static X25519Key loadPrivateKey(const std::string &pemPath);
    static X25519Key publicFromPrivate(const X25519Key &privateKey);
    // Identity key file: 64 hex digits (openssl rand -hex 32).
    static IdentityKey loadIdentityKey(const std::string &path);
    static std::string identityKeyPath(const std::string &dir, int rank);
    static std::vector<int64_t> wrap(int rank, const Secret &master, const X25519Key &switchPublic,
                                     const IdentityKey &identity);
    // Deterministic variant for test vectors.
    static std::vector<int64_t> wrapWithEphemeral(int rank, const Secret &master, const X25519Key &switchPublic,
                                                  const IdentityKey &identity, const X25519Key &ephemeralPrivate);
    static bool isKeyMessage(const std::vector<int64_t> &words);
    // Throws unless the message is well formed, names senderRank and carries
    // a valid HMAC under identity.
    static void authenticate(const std::vector<int64_t> &words, int senderRank, const IdentityKey &identity);
    // authenticate + decrypt. Throws on any failure.
    static Secret unwrap(const std::vector<int64_t> &words, int senderRank, const X25519Key &switchPrivate,
                         const IdentityKey &identity);

    // ---- roles (read Conf) ----
    // Server: install the session keys and return the message for the switch.
    static std::vector<int64_t> provisionServer(int rank);
    // Switch: load the private key and both identity keys. Forgets keys of
    // any earlier run.
    static void initSwitch();
    // Switch: handle a key message that arrived from senderRank.
    static Accept acceptAtSwitch(int senderRank, const std::vector<int64_t> &words);
};

#endif
