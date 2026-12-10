#ifndef PILOT_SOFTWARE_BMT_ENGINE_H
#define PILOT_SOFTWARE_BMT_ENGINE_H

#include <cstdint>
#include <stdexcept>
#include <vector>

// The software switch's half of the in-path BMT protocol (PilotPacket.h).
class SoftwareBmtEngine {
public:
    // A request the switch drops (bad MAC, replay, malformed).
    struct Rejected : std::runtime_error {
        using std::runtime_error::runtime_error;
    };

    // Verify a request from srcRank that arrived with transportTag and return
    // the authenticated envelope for the peer server (same transport tag).
    // Throws Rejected for a request that must be dropped.
    static std::vector<int64_t> processRequest(int srcRank, int transportTag,
                                               const std::vector<int64_t> &request);

    // Forget pairing and replay state and draw a new IV prefix (tests).
    static void reset();
};

#endif
