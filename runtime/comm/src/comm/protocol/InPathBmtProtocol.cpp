#include "comm/protocol/InPathBmtProtocol.h"

#include "comm/Comm.h"
#include "comm/security/BmtCrypto.h"
#include "conf/Conf.h"
#include "intermediate/IntermediateDataSupport.h"

#include <map>
#include <mutex>
#include <stdexcept>
#include <string>

namespace {
std::mutex g_roundMutex;
std::map<int, uint64_t> g_sendRound;      // lane -> last round sent
std::map<int, uint64_t> g_receiveRound;   // lane -> last round received

uint64_t nextRound(std::map<int, uint64_t> &rounds, int lane) {
    std::lock_guard<std::mutex> lock(g_roundMutex);
    return ++rounds[lane];
}

int peerOf(int rank) {
    if (rank == Comm::SERVER0_RANK) return Comm::SERVER1_RANK;
    if (rank == Comm::SERVER1_RANK) return Comm::SERVER0_RANK;
    throw std::runtime_error("In-path BMT traffic needs a server rank.");
}
}

bool InPathBmtProtocol::enabled() {
    return Conf::ENABLE_IN_PATH_BMT_SWITCH;
}

bool InPathBmtProtocol::shouldRouteServerTraffic() {
    return enabled() && Comm::isServerRank(Comm::rank());
}

InPathBmtProtocol::ExpectedEnvelope InPathBmtProtocol::expected(int laneId, uint64_t round) {
    return ExpectedEnvelope{laneId, round, Comm::inPathTag(laneId, round)};
}

InPathBmtProtocol::OutgoingRequest InPathBmtProtocol::buildRequest(int selfRank, int laneId, uint64_t round,
                                                                   int bmtRequestCount,
                                                                   const std::vector<int64_t> &payload) {
    const int peer = peerOf(selfRank);
    PilotPacketRequest packet;
    packet.laneId = laneId;
    packet.round = round;
    packet.bmtRequestCount = bmtRequestCount;
    packet.payload = payload;

    OutgoingRequest out;
    out.transportTag = Comm::inPathTag(laneId, round);
    out.words = PilotPacket::encodeRequest(packet);
    PilotPacket::setMac(out.words, PilotPacket::computeMac(BmtCrypto::keysFor(selfRank).req,
                                                           PilotPacket::DIR_REQUEST, selfRank, selfRank, peer,
                                                           out.transportTag, out.words));
    return out;
}

InPathBmtProtocol::OpenedEnvelope InPathBmtProtocol::checkEnvelope(int selfRank, const std::vector<int64_t> &words,
                                                                   const ExpectedEnvelope &expected) {
    const int peer = peerOf(selfRank);
    const auto keys = BmtCrypto::keysFor(selfRank);
    auto packet = PilotPacket::decodeEnvelope(words);
    const auto mac = PilotPacket::computeMac(keys.rsp, PilotPacket::DIR_ENVELOPE, selfRank, peer, selfRank,
                                             expected.transportTag, words);
    if (!BmtCrypto::macEquals(mac, packet.mac)) {
        throw std::runtime_error("In-path envelope fails authentication (lane " + std::to_string(expected.laneId) +
                                 ", round " + std::to_string(expected.round) + ").");
    }
    if (packet.srcRank != peer || packet.dstRank != selfRank) {
        throw std::runtime_error("In-path envelope names the wrong servers.");
    }
    if (packet.laneId != expected.laneId || packet.round != expected.round) {
        // An authentic envelope of another lane or round: a replay or a
        // misdelivery. Its shares must not be used here.
        throw std::runtime_error("In-path envelope is for lane " + std::to_string(packet.laneId) + " round " +
                                 std::to_string(packet.round) + ", expected lane " +
                                 std::to_string(expected.laneId) + " round " + std::to_string(expected.round) +
                                 " (replayed or misdelivered).");
    }
    OpenedEnvelope out;
    out.shares.reserve(packet.encryptedTrailer.size());
    for (const auto &entry: packet.encryptedTrailer) {
        if (entry.isPadding()) continue;
        out.shares.push_back(BmtCrypto::openShare(keys.bmt, entry));
    }
    out.payload = std::move(packet.payload);
    return out;
}

InPathBmtProtocol::OutgoingRequest InPathBmtProtocol::makeRequest(const std::vector<int64_t> &payload) {
    const int lane = IntermediateDataSupport::currentLane();
    const uint64_t round = nextRound(g_sendRound, lane);
    return buildRequest(Comm::rank(), lane, round, IntermediateDataSupport::consumeBitwiseBmtRequestCount(), payload);
}

InPathBmtProtocol::ExpectedEnvelope InPathBmtProtocol::expectEnvelope() {
    const int lane = IntermediateDataSupport::currentLane();
    return expected(lane, nextRound(g_receiveRound, lane));
}

std::vector<int64_t> InPathBmtProtocol::openEnvelope(const std::vector<int64_t> &words,
                                                     const ExpectedEnvelope &expected) {
    auto opened = checkEnvelope(Comm::rank(), words, expected);
    if (!opened.shares.empty()) {
        IntermediateDataSupport::offerRawBitwiseBmts(expected.laneId, opened.shares);
    }
    return std::move(opened.payload);
}

void InPathBmtProtocol::resetRounds() {
    std::lock_guard<std::mutex> lock(g_roundMutex);
    g_sendRound.clear();
    g_receiveRound.clear();
}
