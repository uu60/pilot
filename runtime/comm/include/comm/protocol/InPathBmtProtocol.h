#ifndef PILOT_IN_PATH_BMT_PROTOCOL_H
#define PILOT_IN_PATH_BMT_PROTOCOL_H

#include "comm/protocol/PilotPacket.h"

#include <cstdint>
#include <vector>

// Server side of the in-path BMT protocol (format: PilotPacket.h). Every
// server -> server message goes through the switch as a request and comes
// out as an envelope; both are authenticated and carry the lane's round.
class InPathBmtProtocol {
public:
    struct OutgoingRequest {
        int transportTag{};
        std::vector<int64_t> words;
    };

    struct ExpectedEnvelope {
        int laneId{};
        uint64_t round{};
        int transportTag{};
    };

    static bool enabled();

    static bool shouldRouteServerTraffic();

    // On the calling lane: take the next send round and the lane's pending BMT
    // request count, and build the authenticated request for the peer.
    static OutgoingRequest makeRequest(const std::vector<int64_t> &payload);

    // On the calling lane: take the next receive round. Call it when the
    // receive is posted (also for an asynchronous receive).
    static ExpectedEnvelope expectEnvelope();

    // Check the envelope (MAC, ranks, lane, round), hand its BMT shares to the
    // lane and return the payload. Throws on any mismatch.
    static std::vector<int64_t> openEnvelope(const std::vector<int64_t> &words, const ExpectedEnvelope &expected);

    // Forget all rounds (tests).
    static void resetRounds();

    // ---- the same without Comm / lane state (tests, tools) ----
    struct OpenedEnvelope {
        std::vector<int64_t> payload;
        std::vector<RawBitwiseBmt> shares;
    };
    static ExpectedEnvelope expected(int laneId, uint64_t round);
    static OutgoingRequest buildRequest(int selfRank, int laneId, uint64_t round, int bmtRequestCount,
                                        const std::vector<int64_t> &payload);
    static OpenedEnvelope checkEnvelope(int selfRank, const std::vector<int64_t> &words,
                                        const ExpectedEnvelope &expected);
};

#endif
