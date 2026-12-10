#include "comm/switch/SoftwareBmtEngine.h"

#include "comm/Comm.h"
#include "comm/protocol/PilotPacket.h"
#include "comm/security/BmtCrypto.h"
#include "comm/timing/InPathTimingModel.h"
#include "intermediate/item/BitwiseBmt.h"

#include <algorithm>
#include <array>
#include <map>
#include <mutex>
#include <openssl/rand.h>
#include <string>
#include <utility>

namespace {
constexpr int kReplayWindow = 64;
constexpr uint64_t kCounterLimit = uint64_t{1} << 48;

struct PendingTrailerShares {
    std::vector<RawBitwiseBmt> shares[2];
    std::vector<std::array<uint8_t, 12>> ivs;
    bool delivered[2]{false, false};
};

// Rounds seen from one server on one lane: the highest, and a bitmap of the
// kReplayWindow rounds below it (bit d = highest - d seen). Async sends on a
// lane can arrive slightly out of order; anything older or seen is a replay.
struct RoundWindow {
    uint64_t highest = 0;
    uint64_t seen = ~uint64_t{0};

    bool accept(uint64_t round) {
        if (round == 0) return false;
        if (round > highest) {
            const uint64_t shift = round - highest;
            seen = shift >= kReplayWindow ? 1 : (seen << shift) | 1;
            highest = round;
            return true;
        }
        const uint64_t d = highest - round;
        if (d >= kReplayWindow || ((seen >> d) & 1)) return false;
        seen |= uint64_t{1} << d;
        return true;
    }
};

std::mutex g_switchMutex;
std::map<std::pair<int, uint64_t>, PendingTrailerShares> g_pending;   // (lane, round)
std::map<std::pair<int, int>, RoundWindow> g_windows;                 // (server, lane)
std::array<uint8_t, 6> g_ivPrefix{};                                  // P_sw
uint64_t g_ivCounter = 0;
bool g_ivReady = false;

// Triples, share masks and P_sw come from OpenSSL's CSPRNG. Called with
// g_switchMutex held.
uint64_t g_randomBuffer[512];
size_t g_randomLeft = 0;

void randomBytes(uint8_t *out, size_t n) {
    if (RAND_bytes(out, static_cast<int>(n)) != 1) throw std::runtime_error("RAND_bytes failed in the switch.");
}

uint64_t randomWord() {
    if (g_randomLeft == 0) {
        randomBytes(reinterpret_cast<uint8_t *>(g_randomBuffer), sizeof(g_randomBuffer));
        g_randomLeft = sizeof(g_randomBuffer) / sizeof(g_randomBuffer[0]);
    }
    return g_randomBuffer[--g_randomLeft];
}

std::array<uint8_t, 12> nextIv() {
    if (!g_ivReady) {
        randomBytes(g_ivPrefix.data(), g_ivPrefix.size());
        g_ivReady = true;
    }
    if (g_ivCounter >= kCounterLimit) throw std::runtime_error("Switch IV counter exhausted; restart the switch.");
    std::array<uint8_t, 12> iv{};
    std::copy(g_ivPrefix.begin(), g_ivPrefix.end(), iv.begin());
    for (int k = 0; k < 6; ++k) iv[6 + k] = static_cast<uint8_t>(g_ivCounter >> (40 - 8 * k));
    ++g_ivCounter;
    return iv;
}

// The shares for dstRank of the pair (lane, round); the first request of the
// pair draws the triples and fixes their number.
std::pair<std::vector<RawBitwiseBmt>, std::vector<std::array<uint8_t, 12>>>
takeShares(int laneId, uint64_t round, int dstRank, int count) {
    const int shareIndex = dstRank == Comm::SERVER0_RANK ? 0 : 1;
    const auto key = std::make_pair(laneId, round);
    auto &pending = g_pending[key];
    if (pending.ivs.empty() && !pending.delivered[0] && !pending.delivered[1]) {
        count = std::max(0, count);
        pending.shares[0].reserve(count);
        pending.shares[1].reserve(count);
        for (int i = 0; i < count; ++i) {
            const auto a = static_cast<int64_t>(randomWord());
            const auto b = static_cast<int64_t>(randomWord());
            const int64_t c = a & b;
            RawBitwiseBmt s0{static_cast<int64_t>(randomWord()), static_cast<int64_t>(randomWord()),
                             static_cast<int64_t>(randomWord())};
            pending.shares[0].push_back(s0);
            pending.shares[1].push_back(RawBitwiseBmt{s0.a ^ a, s0.b ^ b, s0.c ^ c});
            pending.ivs.push_back(nextIv());
        }
    }
    if (pending.delivered[shareIndex]) {
        throw SoftwareBmtEngine::Rejected("second request for lane " + std::to_string(laneId) + " round " +
                                          std::to_string(round));
    }
    auto out = std::make_pair(std::move(pending.shares[shareIndex]), pending.ivs);
    pending.delivered[shareIndex] = true;
    if (pending.delivered[0] && pending.delivered[1]) g_pending.erase(key);
    return out;
}
}

std::vector<int64_t> SoftwareBmtEngine::processRequest(int srcRank, int transportTag,
                                                       const std::vector<int64_t> &request) {
    if (!Comm::isServerRank(srcRank)) throw Rejected("request from a non-server rank");
    const int dstRank = srcRank == Comm::SERVER0_RANK ? Comm::SERVER1_RANK : Comm::SERVER0_RANK;

    PilotPacketRequest packet;
    try {
        packet = PilotPacket::decodeRequest(request);
    } catch (const std::exception &e) {
        throw Rejected(e.what());
    }
    const auto srcKeys = BmtCrypto::keysFor(srcRank);
    const auto mac = PilotPacket::computeMac(srcKeys.req, PilotPacket::DIR_REQUEST, srcRank, srcRank, dstRank,
                                             transportTag, request);
    if (!BmtCrypto::macEquals(mac, packet.mac)) throw Rejected("request MAC mismatch");
    if (transportTag != Comm::inPathTag(packet.laneId, packet.round)) throw Rejected("transport tag mismatch");

    PilotPacketEnvelope envelope;
    envelope.srcRank = srcRank;
    envelope.dstRank = dstRank;
    envelope.round = packet.round;
    envelope.laneId = packet.laneId;
    {
        std::lock_guard<std::mutex> lock(g_switchMutex);
        if (!g_windows[{srcRank, packet.laneId}].accept(packet.round)) {
            throw Rejected("replayed or stale round " + std::to_string(packet.round) + " on lane " +
                           std::to_string(packet.laneId));
        }
        const auto dstKey = BmtCrypto::keysFor(dstRank).bmt;
        auto [shares, ivs] = takeShares(packet.laneId, packet.round, dstRank, packet.bmtRequestCount);
        envelope.encryptedTrailer.reserve(shares.size());
        for (size_t i = 0; i < shares.size(); ++i) {
            envelope.encryptedTrailer.push_back(BmtCrypto::sealShare(dstKey, ivs[i], shares[i]));
        }
    }
    InPathTimingModel::recordRequest(packet.laneId, transportTag, dstRank,
                                     static_cast<int>(envelope.encryptedTrailer.size()), packet.payload.size(),
                                     envelope.encryptedTrailer.size() * EncryptedBitwiseBmt::SERIALIZED_SIZE);
    envelope.payload = std::move(packet.payload);
    auto words = PilotPacket::encodeEnvelope(envelope);
    PilotPacket::setMac(words, PilotPacket::computeMac(BmtCrypto::keysFor(dstRank).rsp, PilotPacket::DIR_ENVELOPE,
                                                       dstRank, srcRank, dstRank, transportTag, words));
    return words;
}

void SoftwareBmtEngine::reset() {
    std::lock_guard<std::mutex> lock(g_switchMutex);
    g_pending.clear();
    g_windows.clear();
    g_ivReady = false;
    g_ivCounter = 0;
}
