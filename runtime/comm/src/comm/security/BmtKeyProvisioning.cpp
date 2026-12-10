#include "comm/security/BmtKeyProvisioning.h"

#include "comm/Comm.h"
#include "comm/security/BmtCrypto.h"
#include "conf/Conf.h"
#include "utils/Log.h"

#include <algorithm>
#include <cstdio>
#include <memory>
#include <mutex>
#include <optional>
#include <fstream>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/kdf.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <stdexcept>

namespace {
using Key = BmtKeyProvisioning::Key;
using Secret = BmtKeyProvisioning::Secret;
using IdentityKey = BmtKeyProvisioning::IdentityKey;
using X25519Key = BmtKeyProvisioning::X25519Key;
using PKey = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
using PKeyCtx = std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)>;
using CipherCtx = std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)>;

constexpr char kSalt[] = "pilot-keywrap-v2";
constexpr char kSessionSalt[] = "pilot-session-v1";
constexpr char kSessionLabel[] = "PILOTSK1";

void require(bool ok, const char *message) {
    if (!ok) throw std::runtime_error(message);
}

void putU32(std::vector<uint8_t> &out, uint32_t v) {
    for (int s = 24; s >= 0; s -= 8) out.push_back(static_cast<uint8_t>(v >> s));
}

void putWordBytes(std::vector<int64_t> &words, const uint8_t *data, size_t n) {
    for (size_t i = 0; i < n; i += 8) {
        uint64_t w = 0;
        for (size_t k = 0; k < 8; ++k) w = (w << 8) | data[i + k];
        words.push_back(static_cast<int64_t>(w));
    }
}

void getWordBytes(const std::vector<int64_t> &words, size_t first, uint8_t *data, size_t n) {
    for (size_t i = 0; i < n; i += 8) {
        const auto w = static_cast<uint64_t>(words[first + i / 8]);
        for (size_t k = 0; k < 8; ++k) data[i + k] = static_cast<uint8_t>(w >> (56 - 8 * k));
    }
}

PKey rawPrivate(const X25519Key &k) {
    PKey key(EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, nullptr, k.data(), k.size()), EVP_PKEY_free);
    require(key != nullptr, "Invalid X25519 private key.");
    return key;
}

PKey rawPublic(const X25519Key &k) {
    PKey key(EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, nullptr, k.data(), k.size()), EVP_PKEY_free);
    require(key != nullptr, "Invalid X25519 public key.");
    return key;
}

X25519Key x25519(const X25519Key &privateKey, const X25519Key &peerPublic) {
    auto priv = rawPrivate(privateKey);
    auto peer = rawPublic(peerPublic);
    PKeyCtx ctx(EVP_PKEY_CTX_new(priv.get(), nullptr), EVP_PKEY_CTX_free);
    require(ctx && EVP_PKEY_derive_init(ctx.get()) == 1 &&
            EVP_PKEY_derive_set_peer(ctx.get(), peer.get()) == 1, "X25519 setup failed.");
    X25519Key out{};
    size_t len = out.size();
    // OpenSSL rejects an all-zero result (a low-order peer point).
    require(EVP_PKEY_derive(ctx.get(), out.data(), &len) == 1 && len == out.size(),
            "X25519 key agreement failed.");
    return out;
}

void hkdf(const uint8_t *salt, size_t saltLen, const uint8_t *ikm, size_t ikmLen,
          const std::vector<uint8_t> &info, uint8_t *out, size_t outLen) {
    PKeyCtx ctx(EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, nullptr), EVP_PKEY_CTX_free);
    size_t len = outLen;
    require(ctx && EVP_PKEY_derive_init(ctx.get()) == 1 &&
            EVP_PKEY_CTX_set_hkdf_md(ctx.get(), EVP_sha256()) == 1 &&
            EVP_PKEY_CTX_set1_hkdf_salt(ctx.get(), salt, static_cast<int>(saltLen)) == 1 &&
            EVP_PKEY_CTX_set1_hkdf_key(ctx.get(), ikm, static_cast<int>(ikmLen)) == 1 &&
            EVP_PKEY_CTX_add1_hkdf_info(ctx.get(), info.data(), static_cast<int>(info.size())) == 1 &&
            EVP_PKEY_derive(ctx.get(), out, &len) == 1 && len == outLen,
            "HKDF key derivation failed.");
}

Key wrapKey(int rank, const X25519Key &sharedSecret, const X25519Key &ephemeralPublic,
            const X25519Key &switchPublic) {
    std::vector<uint8_t> info;
    putU32(info, static_cast<uint32_t>(rank));
    info.insert(info.end(), ephemeralPublic.begin(), ephemeralPublic.end());
    info.insert(info.end(), switchPublic.begin(), switchPublic.end());
    Key out{};
    hkdf(reinterpret_cast<const uint8_t *>(kSalt), sizeof(kSalt) - 1, sharedSecret.data(), sharedSecret.size(),
         info, out.data(), out.size());
    return out;
}

std::array<uint8_t, 32> messageMac(const std::vector<int64_t> &words, const IdentityKey &identity) {
    std::array<uint8_t, BmtKeyProvisioning::MAC_OFFSET * 8> body{};
    getWordBytes(words, 0, body.data(), body.size());
    std::array<uint8_t, 32> mac{};
    unsigned int len = 0;
    require(HMAC(EVP_sha256(), identity.data(), static_cast<int>(identity.size()), body.data(), body.size(),
                 mac.data(), &len) != nullptr && len == mac.size(), "HMAC-SHA256 failed.");
    return mac;
}

std::vector<uint8_t> aad(int rank, const X25519Key &ephemeralPublic) {
    std::vector<uint8_t> a;
    const auto magic = static_cast<uint64_t>(BmtKeyProvisioning::KEY_MAGIC);
    for (int s = 56; s >= 0; s -= 8) a.push_back(static_cast<uint8_t>(magic >> s));
    putU32(a, static_cast<uint32_t>(rank));
    a.insert(a.end(), ephemeralPublic.begin(), ephemeralPublic.end());
    return a;
}

X25519Key readPem(const std::string &path, bool privateKey) {
    std::unique_ptr<FILE, decltype(&fclose)> f(fopen(path.c_str(), "r"), fclose);
    if (!f) {
        throw std::runtime_error("Cannot open " + std::string(privateKey ? "switch private" : "switch public") +
                                 " key " + path + ". Generate a pair with: openssl genpkey -algorithm X25519 "
                                 "-out switch_x25519.pem && openssl pkey -in switch_x25519.pem -pubout "
                                 "-out switch_x25519_pub.pem");
    }
    PKey key(privateKey ? PEM_read_PrivateKey(f.get(), nullptr, nullptr, nullptr)
                        : PEM_read_PUBKEY(f.get(), nullptr, nullptr, nullptr), EVP_PKEY_free);
    if (!key || EVP_PKEY_get_id(key.get()) != EVP_PKEY_X25519) {
        throw std::runtime_error("Key file " + path + " is not an X25519 " +
                                 (privateKey ? "private" : "public") + " key in PEM format.");
    }
    X25519Key out{};
    size_t len = out.size();
    const int ok = privateKey ? EVP_PKEY_get_raw_private_key(key.get(), out.data(), &len)
                              : EVP_PKEY_get_raw_public_key(key.get(), out.data(), &len);
    require(ok == 1 && len == out.size(), "Unable to read the X25519 key bytes.");
    return out;
}

std::mutex g_switchMutex;
std::optional<X25519Key> g_switchPrivate;
std::optional<std::array<IdentityKey, 2>> g_identity;
}

Secret BmtKeyProvisioning::freshSecret() {
    Secret s{};
    require(RAND_bytes(s.data(), static_cast<int>(s.size())) == 1, "RAND_bytes failed for a session secret.");
    return s;
}

BmtKeyProvisioning::SessionKeys BmtKeyProvisioning::deriveSessionKeys(int rank, const Secret &master) {
    std::vector<uint8_t> info(kSessionLabel, kSessionLabel + sizeof(kSessionLabel) - 1);
    putU32(info, static_cast<uint32_t>(rank));
    std::array<uint8_t, 48> okm{};
    hkdf(reinterpret_cast<const uint8_t *>(kSessionSalt), sizeof(kSessionSalt) - 1, master.data(), master.size(),
         info, okm.data(), okm.size());
    SessionKeys keys;
    std::copy(okm.begin(), okm.begin() + 16, keys.bmt.begin());
    std::copy(okm.begin() + 16, okm.begin() + 32, keys.req.begin());
    std::copy(okm.begin() + 32, okm.end(), keys.rsp.begin());
    OPENSSL_cleanse(okm.data(), okm.size());
    return keys;
}

X25519Key BmtKeyProvisioning::loadPublicKey(const std::string &pemPath) { return readPem(pemPath, false); }
X25519Key BmtKeyProvisioning::loadPrivateKey(const std::string &pemPath) { return readPem(pemPath, true); }

std::string BmtKeyProvisioning::identityKeyPath(const std::string &dir, int rank) {
    return dir + "/server" + std::to_string(rank) + "_identity.key";
}

IdentityKey BmtKeyProvisioning::loadIdentityKey(const std::string &path) {
    std::ifstream in(path);
    if (!in) {
        throw std::runtime_error("Cannot open identity key " + path +
                                 ". Generate one with: openssl rand -hex 32 > " + path);
    }
    std::string hex;
    in >> hex;
    IdentityKey key{};
    if (hex.size() != 2 * key.size()) {
        throw std::runtime_error("Identity key " + path + " must hold 64 hex digits.");
    }
    for (size_t i = 0; i < key.size(); ++i) {
        const auto byte = hex.substr(2 * i, 2);
        if (byte.find_first_not_of("0123456789abcdefABCDEF") != std::string::npos) {
            throw std::runtime_error("Identity key " + path + " is not hex.");
        }
        key[i] = static_cast<uint8_t>(std::stoul(byte, nullptr, 16));
    }
    return key;
}

X25519Key BmtKeyProvisioning::publicFromPrivate(const X25519Key &privateKey) {
    auto key = rawPrivate(privateKey);
    X25519Key out{};
    size_t len = out.size();
    require(EVP_PKEY_get_raw_public_key(key.get(), out.data(), &len) == 1 && len == out.size(),
            "Unable to derive the X25519 public key.");
    return out;
}

std::vector<int64_t> BmtKeyProvisioning::wrap(int rank, const Secret &master, const X25519Key &switchPublic,
                                              const IdentityKey &identity) {
    X25519Key ephemeral{};
    require(RAND_bytes(ephemeral.data(), static_cast<int>(ephemeral.size())) == 1,
            "RAND_bytes failed for an ephemeral X25519 key.");
    auto words = wrapWithEphemeral(rank, master, switchPublic, identity, ephemeral);
    OPENSSL_cleanse(ephemeral.data(), ephemeral.size());
    return words;
}

std::vector<int64_t> BmtKeyProvisioning::wrapWithEphemeral(int rank, const Secret &master,
                                                           const X25519Key &switchPublic,
                                                           const IdentityKey &identity,
                                                           const X25519Key &ephemeralPrivate) {
    const auto ephemeralPublic = publicFromPrivate(ephemeralPrivate);
    const auto w = wrapKey(rank, x25519(ephemeralPrivate, switchPublic), ephemeralPublic, switchPublic);
    const auto a = aad(rank, ephemeralPublic);
    const std::array<uint8_t, 12> iv{};

    CipherCtx ctx(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
    std::array<uint8_t, 32> ct{};
    std::array<uint8_t, 16> tag{};
    int n = 0;
    require(ctx && EVP_EncryptInit_ex(ctx.get(), EVP_aes_128_gcm(), nullptr, w.data(), iv.data()) == 1 &&
            EVP_EncryptUpdate(ctx.get(), nullptr, &n, a.data(), static_cast<int>(a.size())) == 1 &&
            EVP_EncryptUpdate(ctx.get(), ct.data(), &n, master.data(), static_cast<int>(master.size())) == 1 &&
            n == static_cast<int>(ct.size()) &&
            EVP_EncryptFinal_ex(ctx.get(), ct.data() + n, &n) == 1 &&
            EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_GET_TAG, static_cast<int>(tag.size()), tag.data()) == 1,
            "AES-GCM key wrap failed.");

    std::vector<int64_t> words{KEY_MAGIC, rank};
    putWordBytes(words, ephemeralPublic.data(), ephemeralPublic.size());
    putWordBytes(words, ct.data(), ct.size());
    putWordBytes(words, tag.data(), tag.size());
    const auto mac = messageMac(words, identity);
    putWordBytes(words, mac.data(), mac.size());
    return words;
}

bool BmtKeyProvisioning::isKeyMessage(const std::vector<int64_t> &words) {
    return words.size() == MESSAGE_WORDS && words[0] == KEY_MAGIC;
}

void BmtKeyProvisioning::authenticate(const std::vector<int64_t> &words, int senderRank,
                                      const IdentityKey &identity) {
    require(isKeyMessage(words), "Not a BMT key message.");
    require(words[1] == senderRank, "BMT key message names another server than its sender.");
    std::array<uint8_t, 32> mac{};
    getWordBytes(words, MAC_OFFSET, mac.data(), mac.size());
    const auto expected = messageMac(words, identity);
    if (CRYPTO_memcmp(mac.data(), expected.data(), mac.size()) != 0) {
        throw std::runtime_error("BMT key message fails HMAC (not from server " +
                                 std::to_string(senderRank) + ").");
    }
}

Secret BmtKeyProvisioning::unwrap(const std::vector<int64_t> &words, int senderRank,
                                  const X25519Key &switchPrivate, const IdentityKey &identity) {
    authenticate(words, senderRank, identity);
    X25519Key ephemeralPublic{};
    std::array<uint8_t, 32> ct{};
    std::array<uint8_t, 16> tag{};
    getWordBytes(words, 2, ephemeralPublic.data(), ephemeralPublic.size());
    getWordBytes(words, 6, ct.data(), ct.size());
    getWordBytes(words, 10, tag.data(), tag.size());

    const auto switchPublic = publicFromPrivate(switchPrivate);
    const auto w = wrapKey(senderRank, x25519(switchPrivate, ephemeralPublic), ephemeralPublic, switchPublic);
    const auto a = aad(senderRank, ephemeralPublic);
    const std::array<uint8_t, 12> iv{};

    CipherCtx ctx(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
    Secret master{};
    int n = 0;
    require(ctx && EVP_DecryptInit_ex(ctx.get(), EVP_aes_128_gcm(), nullptr, w.data(), iv.data()) == 1 &&
            EVP_DecryptUpdate(ctx.get(), nullptr, &n, a.data(), static_cast<int>(a.size())) == 1 &&
            EVP_DecryptUpdate(ctx.get(), master.data(), &n, ct.data(), static_cast<int>(ct.size())) == 1 &&
            EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_TAG, static_cast<int>(tag.size()), tag.data()) == 1,
            "AES-GCM key unwrap setup failed.");
    if (EVP_DecryptFinal_ex(ctx.get(), master.data() + n, &n) != 1) {
        OPENSSL_cleanse(master.data(), master.size());
        throw std::runtime_error("BMT key message does not decrypt under this switch's key pair.");
    }
    return master;
}

std::vector<int64_t> BmtKeyProvisioning::provisionServer(int rank) {
    const auto switchPublic = loadPublicKey(Conf::SWITCH_PUBLIC_KEY_PATH);
    const auto identity = loadIdentityKey(identityKeyPath(Conf::IDENTITY_KEY_DIR, rank));
    auto master = freshSecret();
    BmtCrypto::setKeys(rank, deriveSessionKeys(rank, master));
    auto words = wrap(rank, master, switchPublic, identity);
    OPENSSL_cleanse(master.data(), master.size());
    Log::i("BMT keys: fresh session secret for server " + std::to_string(rank) + ", sent to the switch.");
    return words;
}

void BmtKeyProvisioning::initSwitch() {
    BmtCrypto::clearKeys();
    const auto key = loadPrivateKey(Conf::SWITCH_PRIVATE_KEY_PATH);
    const auto id0 = loadIdentityKey(identityKeyPath(Conf::IDENTITY_KEY_DIR, Comm::SERVER0_RANK));
    const auto id1 = loadIdentityKey(identityKeyPath(Conf::IDENTITY_KEY_DIR, Comm::SERVER1_RANK));
    std::lock_guard<std::mutex> lock(g_switchMutex);
    g_switchPrivate = key;
    g_identity = {id0, id1};
}

BmtKeyProvisioning::Accept BmtKeyProvisioning::acceptAtSwitch(int senderRank, const std::vector<int64_t> &words) {
    const auto who = "server " + std::to_string(senderRank);
    if (!Comm::isServerRank(senderRank)) {
        Log::e("BMT keys: dropped a key message from rank " + std::to_string(senderRank) + " (not a server).");
        return Accept::FORGED;
    }
    std::lock_guard<std::mutex> lock(g_switchMutex);
    if (!g_switchPrivate || !g_identity) throw std::runtime_error("Switch keys not loaded.");
    const auto &identity = (*g_identity)[senderRank == Comm::SERVER0_RANK ? 0 : 1];
    try {
        authenticate(words, senderRank, identity);
    } catch (const std::exception &e) {
        Log::e("BMT keys: dropped a forged key message for " + who + ": " + e.what());
        return Accept::FORGED;
    }
    // First valid key per server per run only.
    if (BmtCrypto::hasKeys(senderRank)) {
        Log::e("BMT keys: dropped a second key message for " + who + " (keys are fixed for the run).");
        return Accept::DUPLICATE;
    }
    try {
        auto master = unwrap(words, senderRank, *g_switchPrivate, identity);
        BmtCrypto::setKeys(senderRank, deriveSessionKeys(senderRank, master));
        OPENSSL_cleanse(master.data(), master.size());
    } catch (const std::exception &e) {
        Log::e("BMT keys: key message of " + who + " is unusable: " + e.what());
        return Accept::UNUSABLE;
    }
    Log::i("BMT keys: installed the session keys of " + who + ".");
    return Accept::INSTALLED;
}
