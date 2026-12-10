#include "comm/protocol/PilotPacket.h"

#include "comm/protocol/PilotWireMessageCodec.h"

#include <algorithm>
#include <stdexcept>

namespace {
constexpr size_t kRequestHeaderWords = 5;
constexpr size_t kEnvelopeHeaderWords = 7;
constexpr size_t kPseudoHeaderBytes = 14;

std::vector<int64_t> packBytes(const std::vector<uint8_t> &bytes) {
    std::vector<int64_t> words((bytes.size() + 7) / 8, 0);
    for (size_t i = 0; i < bytes.size(); ++i) {
        const auto shift = static_cast<unsigned>((7 - (i % 8)) * 8);
        words[i / 8] = static_cast<int64_t>(static_cast<uint64_t>(words[i / 8]) |
                                            (static_cast<uint64_t>(bytes[i]) << shift));
    }
    return words;
}

std::vector<uint8_t> unpackBytes(std::vector<int64_t>::const_iterator begin, size_t byteCount) {
    std::vector<uint8_t> bytes(byteCount);
    for (size_t i = 0; i < byteCount; ++i) {
        const auto word = static_cast<uint64_t>(*(begin + static_cast<std::ptrdiff_t>(i / 8)));
        bytes[i] = static_cast<uint8_t>(word >> ((7 - (i % 8)) * 8));
    }
    return bytes;
}

void putMac(std::vector<int64_t> &words) {
    words.insert(words.end(), PilotPacket::MAC_WORDS, 0);
}

BmtCrypto::Mac getMac(const std::vector<int64_t> &words) {
    BmtCrypto::Mac mac{};
    const auto bytes = unpackBytes(words.end() - PilotPacket::MAC_WORDS, mac.size());
    std::copy(bytes.begin(), bytes.end(), mac.begin());
    return mac;
}

size_t checkedCount(int64_t value, size_t limit, const char *what) {
    if (value < 0 || static_cast<uint64_t>(value) > limit) throw std::runtime_error(what);
    return static_cast<size_t>(value);
}
}

std::vector<int64_t> PilotPacket::encodeRequest(const PilotPacketRequest &packet) {
    std::vector<int64_t> words;
    words.reserve(kRequestHeaderWords + packet.payload.size() + MAC_WORDS);
    words.push_back(REQUEST_MAGIC);
    words.push_back(static_cast<int64_t>(packet.round));
    words.push_back(packet.laneId);
    words.push_back(std::max(0, packet.bmtRequestCount));
    words.push_back(static_cast<int64_t>(packet.payload.size()));
    words.insert(words.end(), packet.payload.begin(), packet.payload.end());
    putMac(words);
    return words;
}

PilotPacketRequest PilotPacket::decodeRequest(const std::vector<int64_t> &words) {
    if (words.size() < kRequestHeaderWords + MAC_WORDS || words[0] != REQUEST_MAGIC) {
        throw std::runtime_error("Not a pilot request packet.");
    }
    const auto payloadSize = checkedCount(words[4], words.size(), "Invalid pilot request payload size.");
    if (words.size() != kRequestHeaderWords + payloadSize + MAC_WORDS) {
        throw std::runtime_error("Invalid pilot request packet size.");
    }
    PilotPacketRequest packet;
    packet.round = static_cast<uint64_t>(words[1]);
    packet.laneId = static_cast<int>(checkedCount(words[2], INT32_MAX, "Invalid pilot request lane."));
    packet.bmtRequestCount = static_cast<int>(checkedCount(words[3], INT32_MAX, "Invalid BMT request count."));
    packet.payload.assign(words.begin() + kRequestHeaderWords,
                          words.begin() + static_cast<std::ptrdiff_t>(kRequestHeaderWords + payloadSize));
    packet.mac = getMac(words);
    return packet;
}

std::vector<int64_t> PilotPacket::encodeEnvelope(const PilotPacketEnvelope &packet) {
    const auto trailer = packBytes(BmtCrypto::serialize(packet.encryptedTrailer));
    std::vector<int64_t> words;
    words.reserve(kEnvelopeHeaderWords + packet.payload.size() + trailer.size() + MAC_WORDS);
    words.push_back(ENVELOPE_MAGIC);
    words.push_back(static_cast<int64_t>(packet.payload.size()));
    words.push_back(static_cast<int64_t>(packet.encryptedTrailer.size()));
    words.push_back(packet.srcRank);
    words.push_back(packet.dstRank);
    words.push_back(static_cast<int64_t>(packet.round));
    words.push_back(packet.laneId);
    words.insert(words.end(), packet.payload.begin(), packet.payload.end());
    words.insert(words.end(), trailer.begin(), trailer.end());
    putMac(words);
    return words;
}

PilotPacketEnvelope PilotPacket::decodeEnvelope(const std::vector<int64_t> &words) {
    if (words.size() < kEnvelopeHeaderWords + MAC_WORDS || words[0] != ENVELOPE_MAGIC) {
        throw std::runtime_error("Not a pilot envelope packet.");
    }
    const auto payloadSize = checkedCount(words[1], words.size(), "Invalid pilot envelope payload size.");
    const auto entries = checkedCount(words[2], words.size(), "Invalid pilot envelope entry count.");
    const auto trailerBytes = entries * EncryptedBitwiseBmt::SERIALIZED_SIZE;
    const auto trailerWords = (trailerBytes + 7) / 8;
    if (words.size() != kEnvelopeHeaderWords + payloadSize + trailerWords + MAC_WORDS) {
        throw std::runtime_error("Pilot envelope packet size mismatch.");
    }
    PilotPacketEnvelope packet;
    packet.srcRank = static_cast<int>(checkedCount(words[3], INT32_MAX, "Invalid envelope source."));
    packet.dstRank = static_cast<int>(checkedCount(words[4], INT32_MAX, "Invalid envelope destination."));
    packet.round = static_cast<uint64_t>(words[5]);
    packet.laneId = static_cast<int>(checkedCount(words[6], INT32_MAX, "Invalid envelope lane."));
    const auto payloadBegin = words.begin() + kEnvelopeHeaderWords;
    packet.payload.assign(payloadBegin, payloadBegin + static_cast<std::ptrdiff_t>(payloadSize));
    packet.encryptedTrailer = BmtCrypto::deserialize(
        unpackBytes(payloadBegin + static_cast<std::ptrdiff_t>(payloadSize), trailerBytes));
    packet.mac = getMac(words);
    return packet;
}

BmtCrypto::Mac PilotPacket::computeMac(const BmtCrypto::Key &key, uint8_t direction, int macRank,
                                       int senderRank, int receiverRank, int transportTag,
                                       const std::vector<int64_t> &words) {
    if (words.size() < MAC_WORDS) throw std::runtime_error("Message too short for a MAC.");
    PilotMessage header{senderRank, receiverRank, transportTag, 2, {}, {}};
    header.words.assign(words.begin(), words.begin() + 1);   // only to pick the flags
    std::vector<uint8_t> input(kPseudoHeaderBytes, 0);
    input[8] = direction;
    input[9] = static_cast<uint8_t>(macRank);
    const auto pilt = PilotWireMessageCodec::encodeHeader(header, words.size());
    input.insert(input.end(), pilt.begin(), pilt.end());
    const size_t covered = words.size() - MAC_WORDS;
    input.reserve(input.size() + covered * 8);
    for (size_t i = 0; i < covered; ++i) {
        const auto w = static_cast<uint64_t>(words[i]);
        for (int s = 56; s >= 0; s -= 8) input.push_back(static_cast<uint8_t>(w >> s));
    }
    return BmtCrypto::mac(key, input.data(), input.size());
}

void PilotPacket::setMac(std::vector<int64_t> &words, const BmtCrypto::Mac &mac) {
    if (words.size() < MAC_WORDS) throw std::runtime_error("Message too short for a MAC.");
    const auto packed = packBytes(std::vector<uint8_t>(mac.begin(), mac.end()));
    std::copy(packed.begin(), packed.end(), words.end() - MAC_WORDS);
}
