#ifndef PILOT_BMT_CRYPTO_H
#define PILOT_BMT_CRYPTO_H

#include "intermediate/item/BitwiseBmt.h"

#include <array>
#include <cstddef>
#include <cstdint>
#include <vector>

// One BMT share as the switch sends it: AES-128-GCM under the destination's
// K_bmt, no AAD (the response MAC covers the whole envelope).
struct EncryptedBitwiseBmt {
    static constexpr size_t IV_SIZE = 12;
    static constexpr size_t CIPHERTEXT_SIZE = 24;
    static constexpr size_t TAG_SIZE = 16;
    static constexpr size_t SERIALIZED_SIZE = IV_SIZE + CIPHERTEXT_SIZE + TAG_SIZE;

    std::array<uint8_t, IV_SIZE> iv{};
    std::array<uint8_t, CIPHERTEXT_SIZE> ciphertext{};
    std::array<uint8_t, TAG_SIZE> authenticationTag{};

    bool isPadding() const;   // all zero: a slot the switch left empty
};

class BmtCrypto {
public:
    using Key = std::array<uint8_t, 16>;
    using Mac = std::array<uint8_t, 16>;

    // Session keys of one server (BmtKeyProvisioning derives them):
    //   bmt  encrypts that server's BMT shares (switch -> server)
    //   req  MAC of the server's requests     (server -> switch)
    //   rsp  MAC of the envelopes it receives (switch -> server)
    struct SessionKeys {
        Key bmt{};
        Key req{};
        Key rsp{};
    };

    // Key store. A server installs its own keys; the switch installs the keys
    // of both servers. Lookups wait up to KEY_WAIT_MS for them to arrive.
    static constexpr int KEY_WAIT_MS = 60000;
    static void setKeys(int rank, const SessionKeys &keys);
    static bool hasKeys(int rank);
    static void clearKeys();
    static SessionKeys keysFor(int rank);

    static EncryptedBitwiseBmt sealShare(const Key &key, const std::array<uint8_t, 12> &iv,
                                         const RawBitwiseBmt &share);
    static RawBitwiseBmt openShare(const Key &key, const EncryptedBitwiseBmt &entry);

    // The message MAC: AES-128-GCM-SIV (RFC 8452) with an empty plaintext
    // and the all-zero nonce, i.e. a deterministic MAC over `data`. The
    // switch hardware computes the same (rtl/pilot_siv_tag.v).
    static Mac mac(const Key &key, const uint8_t *data, size_t size);
    static bool macEquals(const Mac &a, const Mac &b);   // constant time

    static std::vector<uint8_t> serialize(const std::vector<EncryptedBitwiseBmt> &entries);
    static std::vector<EncryptedBitwiseBmt> deserialize(const std::vector<uint8_t> &bytes);
};

#endif
