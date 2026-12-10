#include "comm/security/BmtCrypto.h"

#include "comm/Comm.h"

#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <stdexcept>

namespace {
using Key = BmtCrypto::Key;
using CipherContext = std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)>;

std::mutex g_keyMutex;
std::condition_variable g_keyArrived;
std::array<std::optional<BmtCrypto::SessionKeys>, 2> g_keys;

size_t keyIndex(int rank) {
    if (rank == Comm::SERVER0_RANK) return 0;
    if (rank == Comm::SERVER1_RANK) return 1;
    throw std::runtime_error("BMT key rank is not a server rank.");
}

void requireSuccess(int result, const char *message) {
    if (result != 1) throw std::runtime_error(message);
}

void writeU64(uint8_t *out, uint64_t value) {
    for (int shift = 56; shift >= 0; shift -= 8) *out++ = static_cast<uint8_t>(value >> shift);
}

uint64_t readU64(const uint8_t *data) {
    uint64_t value = 0;
    for (int i = 0; i < 8; ++i) value = (value << 8) | data[i];
    return value;
}

// ---- AES-128-GCM-SIV MAC (RFC 8452), empty plaintext, zero nonce ----------
// Built on AES-ECB and POLYVAL so it does not need OpenSSL >= 3.2.
struct U128 {
    uint64_t hi = 0, lo = 0;   // big-endian bit order of GHASH
};

U128 loadBe(const uint8_t *b) {
    U128 x;
    for (int i = 0; i < 8; ++i) x.hi = (x.hi << 8) | b[i];
    for (int i = 8; i < 16; ++i) x.lo = (x.lo << 8) | b[i];
    return x;
}

U128 loadReversed(const uint8_t *b) {   // ByteReverse, then big-endian
    uint8_t r[16];
    for (int i = 0; i < 16; ++i) r[i] = b[15 - i];
    return loadBe(r);
}

void storeReversed(const U128 &x, uint8_t *out) {
    for (int i = 0; i < 8; ++i) out[15 - i] = static_cast<uint8_t>(x.hi >> (56 - 8 * i));
    for (int i = 0; i < 8; ++i) out[7 - i] = static_cast<uint8_t>(x.lo >> (56 - 8 * i));
}

U128 shiftRightReduce(U128 v) {
    const bool carry = v.lo & 1;
    v.lo = (v.lo >> 1) | (v.hi << 63);
    v.hi >>= 1;
    if (carry) v.hi ^= 0xE100000000000000ULL;
    return v;
}

U128 ghashMul(const U128 &x, const U128 &y) {
    U128 z, v = y;
    for (int i = 0; i < 128; ++i) {
        const uint64_t bit = i < 64 ? (x.hi >> (63 - i)) & 1 : (x.lo >> (127 - i)) & 1;
        if (bit) {
            z.hi ^= v.hi;
            z.lo ^= v.lo;
        }
        v = shiftRightReduce(v);
    }
    return z;
}

void aesBlock(const Key &key, const uint8_t in[16], uint8_t out[16]) {
    CipherContext ctx(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
    int n = 0;
    requireSuccess(ctx && EVP_EncryptInit_ex(ctx.get(), EVP_aes_128_ecb(), nullptr, key.data(), nullptr) &&
                   EVP_CIPHER_CTX_set_padding(ctx.get(), 0) &&
                   EVP_EncryptUpdate(ctx.get(), out, &n, in, 16) && n == 16, "AES block failed.");
}

BmtCrypto::Mac sivMac(const Key &key, const uint8_t *data, size_t size) {
    // per-nonce keys (nonce = 0^12): H = AES(K, le32(0)||N)[:8] || AES(K, le32(1)||N)[:8], same for the
    // encryption key with counters 2 and 3
    uint8_t block[16]{}, out[16]{};
    std::array<uint8_t, 16> h{};
    Key enc{};
    for (uint8_t c = 0; c < 4; ++c) {
        block[0] = c;
        aesBlock(key, block, out);
        uint8_t *dst = c < 2 ? h.data() + 8 * c : enc.data() + 8 * (c - 2);
        std::copy(out, out + 8, dst);
    }
    // POLYVAL(H, X) = ByteReverse(GHASH(mulX_GHASH(ByteReverse(H)), ByteReverse(X_i)))
    const U128 hg = shiftRightReduce(loadReversed(h.data()));
    U128 acc;
    auto absorb = [&](const uint8_t *blk) {
        const U128 x = loadReversed(blk);
        acc.hi ^= x.hi;
        acc.lo ^= x.lo;
        acc = ghashMul(acc, hg);
    };
    size_t i = 0;
    for (; i + 16 <= size; i += 16) absorb(data + i);
    if (i < size) {
        uint8_t last[16]{};
        std::copy(data + i, data + size, last);
        absorb(last);
    }
    uint8_t lengths[16]{};
    const uint64_t bits = static_cast<uint64_t>(size) * 8;
    for (int k = 0; k < 8; ++k) lengths[k] = static_cast<uint8_t>(bits >> (8 * k));   // le64(AAD bits), le64(0)
    absorb(lengths);
    uint8_t sBlock[16];
    storeReversed(acc, sBlock);
    sBlock[15] &= 0x7f;   // XOR with the zero nonce is a no-op
    BmtCrypto::Mac tag{};
    aesBlock(enc, sBlock, tag.data());
    OPENSSL_cleanse(enc.data(), enc.size());
    return tag;
}
}

bool EncryptedBitwiseBmt::isPadding() const {
    auto zero = [](const auto &a) { return std::all_of(a.begin(), a.end(), [](uint8_t b) { return b == 0; }); };
    return zero(iv) && zero(ciphertext) && zero(authenticationTag);
}

void BmtCrypto::setKeys(int rank, const SessionKeys &keys) {
    {
        std::lock_guard<std::mutex> lock(g_keyMutex);
        g_keys[keyIndex(rank)] = keys;
    }
    g_keyArrived.notify_all();
}

bool BmtCrypto::hasKeys(int rank) {
    std::lock_guard<std::mutex> lock(g_keyMutex);
    return g_keys[keyIndex(rank)].has_value();
}

void BmtCrypto::clearKeys() {
    std::lock_guard<std::mutex> lock(g_keyMutex);
    for (auto &k: g_keys) {
        if (k) OPENSSL_cleanse(&*k, sizeof(*k));
        k.reset();
    }
}

BmtCrypto::SessionKeys BmtCrypto::keysFor(int rank) {
    const size_t i = keyIndex(rank);
    std::unique_lock<std::mutex> lock(g_keyMutex);
    if (!g_keyArrived.wait_for(lock, std::chrono::milliseconds(KEY_WAIT_MS),
                               [i] { return g_keys[i].has_value(); })) {
        throw std::runtime_error("No session keys for server " + std::to_string(rank) +
                                 " (key message not received).");
    }
    return *g_keys[i];
}

EncryptedBitwiseBmt BmtCrypto::sealShare(const Key &key, const std::array<uint8_t, 12> &iv,
                                         const RawBitwiseBmt &share) {
    std::array<uint8_t, EncryptedBitwiseBmt::CIPHERTEXT_SIZE> plaintext{};
    writeU64(plaintext.data(), static_cast<uint64_t>(share.a));
    writeU64(plaintext.data() + 8, static_cast<uint64_t>(share.b));
    writeU64(plaintext.data() + 16, static_cast<uint64_t>(share.c));

    EncryptedBitwiseBmt out;
    out.iv = iv;
    CipherContext ctx(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
    int n = 0, fin = 0;
    requireSuccess(ctx && EVP_EncryptInit_ex(ctx.get(), EVP_aes_128_gcm(), nullptr, key.data(), iv.data()),
                   "AES-GCM init failed for a BMT share.");
    requireSuccess(EVP_EncryptUpdate(ctx.get(), out.ciphertext.data(), &n, plaintext.data(),
                                     static_cast<int>(plaintext.size())), "AES-GCM failed for a BMT share.");
    requireSuccess(EVP_EncryptFinal_ex(ctx.get(), out.ciphertext.data() + n, &fin) &&
                   n + fin == static_cast<int>(plaintext.size()), "AES-GCM final failed for a BMT share.");
    requireSuccess(EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_GET_TAG, static_cast<int>(out.authenticationTag.size()),
                                       out.authenticationTag.data()), "AES-GCM tag failed for a BMT share.");
    OPENSSL_cleanse(plaintext.data(), plaintext.size());
    return out;
}

RawBitwiseBmt BmtCrypto::openShare(const Key &key, const EncryptedBitwiseBmt &entry) {
    std::array<uint8_t, EncryptedBitwiseBmt::CIPHERTEXT_SIZE> plaintext{};
    CipherContext ctx(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
    int n = 0, fin = 0;
    requireSuccess(ctx && EVP_DecryptInit_ex(ctx.get(), EVP_aes_128_gcm(), nullptr, key.data(), entry.iv.data()),
                   "AES-GCM init failed for a BMT share.");
    requireSuccess(EVP_DecryptUpdate(ctx.get(), plaintext.data(), &n, entry.ciphertext.data(),
                                     static_cast<int>(entry.ciphertext.size())), "AES-GCM failed for a BMT share.");
    requireSuccess(EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_TAG, static_cast<int>(entry.authenticationTag.size()),
                                       const_cast<uint8_t *>(entry.authenticationTag.data())),
                   "AES-GCM tag setup failed for a BMT share.");
    if (EVP_DecryptFinal_ex(ctx.get(), plaintext.data() + n, &fin) != 1) {
        throw std::runtime_error("BMT share fails AES-GCM authentication.");
    }
    RawBitwiseBmt share{static_cast<int64_t>(readU64(plaintext.data())),
                        static_cast<int64_t>(readU64(plaintext.data() + 8)),
                        static_cast<int64_t>(readU64(plaintext.data() + 16))};
    OPENSSL_cleanse(plaintext.data(), plaintext.size());
    return share;
}

BmtCrypto::Mac BmtCrypto::mac(const Key &key, const uint8_t *data, size_t size) {
    return sivMac(key, data, size);
}

bool BmtCrypto::macEquals(const Mac &a, const Mac &b) {
    return CRYPTO_memcmp(a.data(), b.data(), a.size()) == 0;
}

std::vector<uint8_t> BmtCrypto::serialize(const std::vector<EncryptedBitwiseBmt> &entries) {
    std::vector<uint8_t> bytes;
    bytes.reserve(entries.size() * EncryptedBitwiseBmt::SERIALIZED_SIZE);
    for (const auto &entry: entries) {
        bytes.insert(bytes.end(), entry.iv.begin(), entry.iv.end());
        bytes.insert(bytes.end(), entry.ciphertext.begin(), entry.ciphertext.end());
        bytes.insert(bytes.end(), entry.authenticationTag.begin(), entry.authenticationTag.end());
    }
    return bytes;
}

std::vector<EncryptedBitwiseBmt> BmtCrypto::deserialize(const std::vector<uint8_t> &bytes) {
    if (bytes.size() % EncryptedBitwiseBmt::SERIALIZED_SIZE != 0) {
        throw std::runtime_error("Encrypted BMT trailer has an invalid byte length.");
    }
    std::vector<EncryptedBitwiseBmt> entries(bytes.size() / EncryptedBitwiseBmt::SERIALIZED_SIZE);
    auto input = bytes.begin();
    for (auto &entry: entries) {
        std::copy_n(input, entry.iv.size(), entry.iv.begin());
        input += static_cast<std::ptrdiff_t>(entry.iv.size());
        std::copy_n(input, entry.ciphertext.size(), entry.ciphertext.begin());
        input += static_cast<std::ptrdiff_t>(entry.ciphertext.size());
        std::copy_n(input, entry.authenticationTag.size(), entry.authenticationTag.begin());
        input += static_cast<std::ptrdiff_t>(entry.authenticationTag.size());
    }
    return entries;
}
