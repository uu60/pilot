// Per-run session keys: byte-exact against rtl_sim/keyprov_ref.py, HMAC
// authentication, first-key-only at the switch, and the property it exists
// for: a BMT entry recorded in one run does not decrypt in the next.
#include "comm/security/BmtCrypto.h"
#include "comm/security/BmtKeyProvisioning.h"
#include "conf/Conf.h"

#include <cstdint>
#include <cstdio>
#include <exception>
#include <iostream>
#include <memory>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <stdexcept>
#include <string>
#include <unistd.h>
#include <vector>

namespace {
using KP = BmtKeyProvisioning;

void require(bool condition, const char *message) {
    if (!condition) throw std::runtime_error(message);
}

template<typename Callable>
void requireFailure(Callable callable, const char *message) {
    try {
        callable();
    } catch (const std::exception &) {
        return;
    }
    throw std::runtime_error(message);
}

template<typename T>
T counting(uint8_t first) {
    T out{};
    for (size_t i = 0; i < out.size(); ++i) out[i] = static_cast<uint8_t>(first + i);
    return out;
}

// python3 rtl_sim/keyprov_ref.py: switch priv 40..5f, ephemeral priv 80..9f,
// master c0..df, identity e0..ff, rank 1
const std::vector<int64_t> kVector{
    static_cast<int64_t>(0x50494c544b455932ULL),
    static_cast<int64_t>(0x0000000000000001ULL),
    static_cast<int64_t>(0x493e82fc74464a59ULL),
    static_cast<int64_t>(0x268817623d2053c5ULL),
    static_cast<int64_t>(0xeb8e2cc4a988b4feULL),
    static_cast<int64_t>(0xe179ec6b010d531dULL),
    static_cast<int64_t>(0x71784fc7e535a086ULL),
    static_cast<int64_t>(0xde0aaee7b0d93f8cULL),
    static_cast<int64_t>(0x1a02a02da6846387ULL),
    static_cast<int64_t>(0x8b6bb4be545a7de3ULL),
    static_cast<int64_t>(0x7c7978a7fb76372bULL),
    static_cast<int64_t>(0xf606f2678139a8b5ULL),
    static_cast<int64_t>(0x68b65c7c75107a17ULL),
    static_cast<int64_t>(0x7a7064df18c1c57eULL),
    static_cast<int64_t>(0xf248d4d136f5ab0eULL),
    static_cast<int64_t>(0xd91a0356c66f6bedULL)
};
const KP::Key kBmt{0x73, 0x12, 0xa8, 0x8f, 0x52, 0xd0, 0x89, 0x0d, 0x99, 0x60, 0x87, 0x88, 0xaf, 0x03, 0xbc, 0xf2};
const KP::Key kReq{0xcf, 0xfa, 0xc0, 0x64, 0xbd, 0x80, 0xd1, 0x0e, 0xb7, 0x9a, 0xa4, 0x22, 0x66, 0x7c, 0x95, 0x19};
const KP::Key kRsp{0xc7, 0xa7, 0xbd, 0xb9, 0x9b, 0xe1, 0x2e, 0x0f, 0xbc, 0xdd, 0x41, 0xd5, 0x2e, 0xeb, 0x9c, 0x87};

void writePrivatePem(const std::string &path, const KP::X25519Key &raw) {
    std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> key(
        EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, nullptr, raw.data(), raw.size()), EVP_PKEY_free);
    std::unique_ptr<FILE, decltype(&fclose)> f(fopen(path.c_str(), "w"), fclose);
    require(key && f && PEM_write_PrivateKey(f.get(), key.get(), nullptr, nullptr, 0, nullptr, nullptr) == 1,
            "Cannot write the test switch key.");
}

void writeIdentity(const std::string &path, const KP::IdentityKey &id) {
    std::unique_ptr<FILE, decltype(&fclose)> f(fopen(path.c_str(), "w"), fclose);
    require(f != nullptr, "Cannot write a test identity key.");
    for (auto b: id) fprintf(f.get(), "%02x", b);
    fprintf(f.get(), "\n");
}
}

int main() {
    std::string dir;
    try {
        // ---- byte-exact against the Python reference ----
        const auto vecSwitch = counting<KP::X25519Key>(0x40);
        const auto vecMaster = counting<KP::Secret>(0xc0);
        const auto vecId = counting<KP::IdentityKey>(0xe0);
        const auto vecMsg = KP::wrapWithEphemeral(1, vecMaster, KP::publicFromPrivate(vecSwitch), vecId,
                                                  counting<KP::X25519Key>(0x80));
        require(vecMsg == kVector, "Key message differs from rtl_sim/keyprov_ref.py.");
        require(KP::unwrap(kVector, 1, vecSwitch, vecId) == vecMaster, "Reference key message does not unwrap.");
        const auto vecKeys = KP::deriveSessionKeys(1, vecMaster);
        require(vecKeys.bmt == kBmt && vecKeys.req == kReq && vecKeys.rsp == kRsp,
                "Session keys differ from rtl_sim/keyprov_ref.py.");

        // ---- round trip and rejections ----
        const auto switchPriv = counting<KP::X25519Key>(0x11);
        const auto switchPub = KP::publicFromPrivate(switchPriv);
        const KP::IdentityKey ids[2] = {counting<KP::IdentityKey>(0x31), counting<KP::IdentityKey>(0x51)};
        for (int rank: {0, 1}) {
            const auto master = KP::freshSecret();
            const auto msg = KP::wrap(rank, master, switchPub, ids[rank]);
            require(KP::isKeyMessage(msg), "Wrapped key is not recognised as a key message.");
            require(KP::unwrap(msg, rank, switchPriv, ids[rank]) == master, "Key transport round trip failed.");
            requireFailure([&] { KP::unwrap(msg, 1 - rank, switchPriv, ids[1 - rank]); },
                           "A key message was accepted from the other server.");
            requireFailure([&] { KP::authenticate(msg, rank, ids[1 - rank]); },
                           "A key message passed HMAC under another identity key.");
            requireFailure([&] { KP::unwrap(msg, rank, counting<KP::X25519Key>(0x22), ids[rank]); },
                           "A key message was unwrapped with another switch key.");
            for (size_t w = 1; w < msg.size(); ++w) {
                auto bad = msg;
                bad[w] ^= 1;
                requireFailure([&] { KP::authenticate(bad, rank, ids[rank]); },
                               "A modified key message passed HMAC.");
            }
        }
        const auto sameMaster = KP::freshSecret();
        require(KP::wrap(0, sameMaster, switchPub, ids[0]) != KP::wrap(0, sameMaster, switchPub, ids[0]),
                "Two wraps of one secret are identical (ephemeral key not fresh).");
        require(KP::freshSecret() != KP::freshSecret(), "Two fresh secrets are identical.");

        // ---- switch: forged, first-key-only, unusable ----
        char dirTemplate[] = "/tmp/pilot-keyprov-test-XXXXXX";
        require(mkdtemp(dirTemplate) != nullptr, "mkdtemp failed.");
        dir = dirTemplate;
        writePrivatePem(dir + "/switch.pem", switchPriv);
        writeIdentity(KP::identityKeyPath(dir, 0), ids[0]);
        writeIdentity(KP::identityKeyPath(dir, 1), ids[1]);
        Conf::SWITCH_PRIVATE_KEY_PATH = dir + "/switch.pem";
        Conf::IDENTITY_KEY_DIR = dir;
        require(KP::loadIdentityKey(KP::identityKeyPath(dir, 1)) == ids[1], "Identity key file misread.");

        KP::initSwitch();
        // attacker knows PK_sw but not ID_0
        const auto forged = KP::wrap(0, KP::freshSecret(), switchPub, counting<KP::IdentityKey>(0x99));
        require(KP::acceptAtSwitch(0, forged) == KP::Accept::FORGED, "A forged key message was not dropped.");
        require(!BmtCrypto::hasKeys(0), "A forged key message installed a key.");
        // server 0's genuine message, delivered on server 1's link
        const auto run1Master = KP::freshSecret();
        const auto run1Msg = KP::wrap(0, run1Master, switchPub, ids[0]);
        require(KP::acceptAtSwitch(1, run1Msg) == KP::Accept::FORGED, "A key message was taken on another link.");
        require(KP::acceptAtSwitch(0, run1Msg) == KP::Accept::INSTALLED, "A genuine key message was refused.");
        require(KP::acceptAtSwitch(0, KP::wrap(0, KP::freshSecret(), switchPub, ids[0])) ==
                KP::Accept::DUPLICATE, "A second key replaced the first mid-run.");
        require(KP::acceptAtSwitch(0, run1Msg) == KP::Accept::DUPLICATE, "A replayed key message was not dropped.");

        // the switch encrypts under the installed key; server 0 opens it with its own
        const RawBitwiseBmt share{0x1111, 0x2222, 0x0202};
        const std::array<uint8_t, 12> iv{1};
        const auto recorded = BmtCrypto::sealShare(BmtCrypto::keysFor(0).bmt, iv, share);
        BmtCrypto::clearKeys();
        BmtCrypto::setKeys(0, KP::deriveSessionKeys(0, run1Master));
        require(BmtCrypto::openShare(BmtCrypto::keysFor(0).bmt, recorded).a == share.a,
                "Run 1 share does not decrypt at server 0.");

        // ---- cross-run replay ----
        // run 2: server 0 restarts with a fresh secret; the recorded entry is replayed
        BmtCrypto::clearKeys();
        BmtCrypto::setKeys(0, KP::deriveSessionKeys(0, KP::freshSecret()));
        requireFailure([&] { BmtCrypto::openShare(BmtCrypto::keysFor(0).bmt, recorded); },
                       "A share recorded in run 1 was accepted in run 2 (cross-run replay).");
        // run 1's key message against a switch with a new key pair
        writePrivatePem(dir + "/switch.pem", counting<KP::X25519Key>(0x77));
        KP::initSwitch();
        require(!BmtCrypto::hasKeys(0), "initSwitch kept an earlier run's key.");
        require(KP::acceptAtSwitch(0, run1Msg) == KP::Accept::UNUSABLE,
                "An old run's key message was accepted by a re-keyed switch.");

        for (const auto &f: {dir + "/switch.pem", KP::identityKeyPath(dir, 0), KP::identityKeyPath(dir, 1)}) {
            unlink(f.c_str());
        }
        rmdir(dir.c_str());
        std::cout << "PASS: BMT key provisioning (reference vector, HMAC, first-key-only, cross-run replay)\n";
        return 0;
    } catch (const std::exception &e) {
        std::cerr << "FAIL: " << e.what() << '\n';
        return 1;
    }
}
