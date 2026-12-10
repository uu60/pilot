// In-path BMT protocol v2 end to end without a network: server requests ->
// SoftwareBmtEngine -> envelopes, and every check that stops replay,
// forgery and misdelivery.
#include "comm/Comm.h"
#include "comm/protocol/InPathBmtProtocol.h"
#include "comm/protocol/PilotPacket.h"
#include "comm/security/BmtCrypto.h"
#include "comm/security/BmtKeyProvisioning.h"
#include "comm/switch/SoftwareBmtEngine.h"

#include <cstdint>
#include <exception>
#include <iostream>
#include <stdexcept>
#include <vector>

namespace {
using P = InPathBmtProtocol;
using Engine = SoftwareBmtEngine;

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

template<typename Callable>
void requireRejected(Callable callable, const char *message) {
    try {
        callable();
    } catch (const Engine::Rejected &) {
        return;
    }
    throw std::runtime_error(message);
}

// python3 rtl_sim/inpath_ref.py
// request: server 0, K_req 00..0f, lane 3, round 7, count 2, payload {1, -2, 3}
const std::vector<int64_t> kRequest{
    static_cast<int64_t>(0x5041525352455154ULL),
    static_cast<int64_t>(0x0000000000000007ULL),
    static_cast<int64_t>(0x0000000000000003ULL),
    static_cast<int64_t>(0x0000000000000002ULL),
    static_cast<int64_t>(0x0000000000000003ULL),
    static_cast<int64_t>(0x0000000000000001ULL),
    static_cast<int64_t>(0xfffffffffffffffeULL),
    static_cast<int64_t>(0x0000000000000003ULL),
    static_cast<int64_t>(0xe6e2a8bdaf494cadULL),
    static_cast<int64_t>(0xb020837a9dd23da9ULL)
};
// envelope 0 -> 1: K_rsp 20..2f, lane 3, round 7, payload {5, -6}, entries: share
// (0x1111111111111111, -2, 0x0123456789abcdef) under K_bmt 10..1f, IV a0..a5 || 0^5 01; padding
const std::vector<int64_t> kEnvelope{
    static_cast<int64_t>(0x5041525345434550ULL),
    static_cast<int64_t>(0x0000000000000002ULL),
    static_cast<int64_t>(0x0000000000000002ULL),
    static_cast<int64_t>(0x0000000000000000ULL),
    static_cast<int64_t>(0x0000000000000001ULL),
    static_cast<int64_t>(0x0000000000000007ULL),
    static_cast<int64_t>(0x0000000000000003ULL),
    static_cast<int64_t>(0x0000000000000005ULL),
    static_cast<int64_t>(0xfffffffffffffffaULL),
    static_cast<int64_t>(0xa0a1a2a3a4a50000ULL),
    static_cast<int64_t>(0x000000015580cd3fULL),
    static_cast<int64_t>(0x6e677e503fb52027ULL),
    static_cast<int64_t>(0x2dab5a75d66775a7ULL),
    static_cast<int64_t>(0x62914e2e23929c6bULL),
    static_cast<int64_t>(0xe0e3077eb7b561b4ULL),
    static_cast<int64_t>(0xd70a83f300000000ULL),
    static_cast<int64_t>(0x0000000000000000ULL),
    static_cast<int64_t>(0x0000000000000000ULL),
    static_cast<int64_t>(0x0000000000000000ULL),
    static_cast<int64_t>(0x0000000000000000ULL),
    static_cast<int64_t>(0x0000000000000000ULL),
    static_cast<int64_t>(0x0000000000000000ULL),
    static_cast<int64_t>(0xbdd4a41a34658b9aULL),
    static_cast<int64_t>(0xf9d3524ff9aa981bULL)
};

BmtCrypto::Key counting(uint8_t first) {
    BmtCrypto::Key k{};
    for (size_t i = 0; i < k.size(); ++i) k[i] = static_cast<uint8_t>(first + i);
    return k;
}

std::vector<int64_t> viaSwitch(int src, const P::OutgoingRequest &r) {
    return Engine::processRequest(src, r.transportTag, r.words);
}
}

int main() {
    try {
        // ---- byte-exact against the Python reference ----
        BmtCrypto::clearKeys();
        BmtCrypto::setKeys(0, BmtCrypto::SessionKeys{counting(0x30), counting(0x00), counting(0x40)});
        BmtCrypto::setKeys(1, BmtCrypto::SessionKeys{counting(0x10), counting(0x50), counting(0x20)});
        require(P::buildRequest(0, 3, 7, 2, {1, -2, 3}).words == kRequest,
                "Request differs from rtl_sim/inpath_ref.py.");
        {
            std::array<uint8_t, 12> iv{0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0, 0, 0, 0, 0, 1};
            const RawBitwiseBmt share{0x1111111111111111LL, -2, 0x0123456789abcdefLL};
            PilotPacketEnvelope envelope;
            envelope.srcRank = 0;
            envelope.dstRank = 1;
            envelope.round = 7;
            envelope.laneId = 3;
            envelope.payload = {5, -6};
            envelope.encryptedTrailer = {BmtCrypto::sealShare(counting(0x10), iv, share), EncryptedBitwiseBmt{}};
            auto words = PilotPacket::encodeEnvelope(envelope);
            PilotPacket::setMac(words, PilotPacket::computeMac(counting(0x20), PilotPacket::DIR_ENVELOPE, 1, 0, 1,
                                                               Comm::inPathTag(3, 7), words));
            require(words == kEnvelope, "Envelope differs from rtl_sim/inpath_ref.py.");
            const auto opened = P::checkEnvelope(1, kEnvelope, P::expected(3, 7));
            require(opened.payload == std::vector<int64_t>{5, -6} && opened.shares.size() == 1 &&
                    opened.shares[0].a == share.a && opened.shares[0].b == share.b &&
                    opened.shares[0].c == share.c, "Reference envelope does not open.");
        }

        BmtCrypto::clearKeys();
        BmtCrypto::setKeys(0, BmtKeyProvisioning::deriveSessionKeys(0, BmtKeyProvisioning::freshSecret()));
        BmtCrypto::setKeys(1, BmtKeyProvisioning::deriveSessionKeys(1, BmtKeyProvisioning::freshSecret()));
        Engine::reset();

        // ---- one exchange on lane 1, round 1: both directions, 3 BMTs ----
        const std::vector<int64_t> a{1, 2, 3}, b{-4, 5};
        const auto req0 = P::buildRequest(0, 1, 1, 3, a);
        const auto req1 = P::buildRequest(1, 1, 1, 3, b);
        const auto env1 = viaSwitch(0, req0);   // for server 1
        const auto env0 = viaSwitch(1, req1);   // for server 0
        const auto at1 = P::checkEnvelope(1, env1, P::expected(1, 1));
        const auto at0 = P::checkEnvelope(0, env0, P::expected(1, 1));
        require(at1.payload == a && at0.payload == b, "Payload damaged on the way.");
        require(at0.shares.size() == 3 && at1.shares.size() == 3, "Wrong number of BMT shares.");
        for (size_t i = 0; i < 3; ++i) {
            const auto x = at0.shares[i].a ^ at1.shares[i].a;
            const auto y = at0.shares[i].b ^ at1.shares[i].b;
            const auto z = at0.shares[i].c ^ at1.shares[i].c;
            require(z == (x & y), "The two shares do not form a valid BMT.");
        }

        // ---- replay ----
        requireRejected([&] { viaSwitch(0, req0); }, "A replayed request was served.");
        requireFailure([&] { P::checkEnvelope(1, env1, P::expected(1, 2)); },
                       "An envelope of round 1 was accepted for round 2.");
        requireFailure([&] { P::checkEnvelope(1, env1, P::expected(1, 1 + Comm::IN_PATH_ROUND_WINDOW)); },
                       "An envelope was accepted for a round with the same transport tag.");
        requireFailure([&] { P::checkEnvelope(1, env1, P::expected(2, 1)); },
                       "An envelope of lane 1 was accepted on lane 2.");
        requireFailure([&] { P::checkEnvelope(0, env1, P::expected(1, 1)); },
                       "An envelope for server 1 was accepted by server 0.");

        // ---- forgery and tampering ----
        auto bad = P::buildRequest(0, 1, 2, 1, a);
        bad.words[5] ^= 1;   // payload
        requireRejected([&] { viaSwitch(0, bad); }, "A modified request was served.");
        auto badTag = P::buildRequest(0, 1, 3, 1, a);
        badTag.transportTag += 1;
        requireRejected([&] { viaSwitch(0, badTag); }, "A request with another transport tag was served.");
        requireRejected([&] { viaSwitch(1, P::buildRequest(0, 1, 4, 1, a)); },
                        "Server 0's request was served as server 1's.");
        auto badEnv = env1;
        badEnv[7] ^= 1;      // first payload word
        requireFailure([&] { P::checkEnvelope(1, badEnv, P::expected(1, 1)); }, "A modified envelope was accepted.");
        auto badEntry = env1;
        badEntry[badEntry.size() - 4] ^= 1;   // inside the share entries
        requireFailure([&] { P::checkEnvelope(1, badEntry, P::expected(1, 1)); },
                       "An envelope with a modified share was accepted.");

        // ---- reordering inside the window, stale rounds outside it ----
        viaSwitch(0, P::buildRequest(0, 0, 3, 0, a));
        viaSwitch(0, P::buildRequest(0, 0, 2, 0, a));            // late, accepted once
        requireRejected([&] { viaSwitch(0, P::buildRequest(0, 0, 2, 0, a)); }, "Round 2 served twice.");
        viaSwitch(0, P::buildRequest(0, 0, 100, 0, a));
        requireRejected([&] { viaSwitch(0, P::buildRequest(0, 0, 30, 0, a)); }, "A stale round was served.");
        requireRejected([&] { viaSwitch(0, P::buildRequest(0, 0, 0, 0, a)); }, "Round 0 was served.");

        // ---- no BMTs: an authenticated envelope without entries ----
        const auto plain = viaSwitch(1, P::buildRequest(1, 5, 1, 0, b));
        const auto opened = P::checkEnvelope(0, plain, P::expected(5, 1));
        require(opened.payload == b && opened.shares.empty(), "Plain message damaged.");

        std::cout << "PASS: in-path protocol (pairing, replay, forgery, tampering, reordering)\n";
        return 0;
    } catch (const std::exception &e) {
        std::cerr << "FAIL: " << e.what() << '\n';
        return 1;
    }
}
