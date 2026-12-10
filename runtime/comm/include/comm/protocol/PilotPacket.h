#ifndef PILOT_PACKET_H
#define PILOT_PACKET_H

#include <cstdint>
#include <vector>

#include "comm/security/BmtCrypto.h"

// Server <-> switch messages of the in-path BMT protocol (v2). All int64
// words; bytes are big-endian within a word.
//
// Request, server i -> switch (addressed to the peer server j):
//     REQUEST_MAGIC, round, lane, count, P, payload (P), MAC (2)
// Envelope, switch -> server j:
//     ENVELOPE_MAGIC, P, N, i, j, round, lane, payload (P),
//     N share entries (52 bytes each, packed, zero-padded to a word), MAC (2)
//
// round is the per-lane message counter of the sender: the k-th message that
// server i sends on lane L carries round k, and the k-th message server j
// receives on lane L must carry round k. Both servers send on a lane in the
// same order, so (lane, round) also pairs the two requests whose BMT shares
// belong together. The transport tag is Comm::inPathTag(lane, round).
//
// MAC = AES-128-GCM-SIV MAC (BmtCrypto::mac) under K_req_i (request) or
// K_rsp_j (envelope) over
//     pseudo-header (14 bytes: 0^8 || direction || rank || 0^4)
//     || PILT header (32 bytes, PilotWireMessageCodec, of the message as it
//        travels: sender i, receiver j, transport tag, all words)
//     || every word before the MAC
// i.e. the L2 frame with the Ethernet header replaced, as the switch
// hardware computes it. direction is 1 (request) or 2 (envelope); rank is i
// for a request and j for an envelope.
//
// Share entries: AES-128-GCM under K_bmt_j, no AAD, IV = P_sw (48 bits, per
// switch start) || counter (48 bits). An all-zero entry is padding.
struct PilotPacketRequest {
    uint64_t round{};
    int laneId{};
    int bmtRequestCount{};
    std::vector<int64_t> payload;
    BmtCrypto::Mac mac{};
};

struct PilotPacketEnvelope {
    int srcRank{};
    int dstRank{};
    uint64_t round{};
    int laneId{};
    std::vector<int64_t> payload;
    std::vector<EncryptedBitwiseBmt> encryptedTrailer;
    BmtCrypto::Mac mac{};
};

class PilotPacket {
public:
    static constexpr int64_t ENVELOPE_MAGIC = 0x5041525345434550LL; // "PARSECEP"
    static constexpr int64_t REQUEST_MAGIC = 0x5041525352455154LL;  // "PARSREQT"
    static constexpr uint8_t DIR_REQUEST = 0x01;
    static constexpr uint8_t DIR_ENVELOPE = 0x02;
    static constexpr size_t MAC_WORDS = 2;

    // Words with the MAC words set to zero; fill them with setMac.
    static std::vector<int64_t> encodeRequest(const PilotPacketRequest &packet);
    static PilotPacketRequest decodeRequest(const std::vector<int64_t> &words);
    static std::vector<int64_t> encodeEnvelope(const PilotPacketEnvelope &packet);
    static PilotPacketEnvelope decodeEnvelope(const std::vector<int64_t> &words);

    // MAC over a complete message (its MAC words are excluded).
    static BmtCrypto::Mac computeMac(const BmtCrypto::Key &key, uint8_t direction, int macRank,
                                     int senderRank, int receiverRank, int transportTag,
                                     const std::vector<int64_t> &words);
    static void setMac(std::vector<int64_t> &words, const BmtCrypto::Mac &mac);
};

#endif
