// BMT share entries, the message MAC (against rtl_sim/protocol_v2.py siv_mac,
// itself checked against RFC 8452), and the packet codec.
#include "comm/protocol/PilotPacket.h"
#include "comm/security/BmtCrypto.h"

#include <cstdint>
#include <cstdio>
#include <exception>
#include <iostream>
#include <stdexcept>
#include <vector>

namespace {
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

BmtCrypto::Key counting(uint8_t first) {
    BmtCrypto::Key k{};
    for (size_t i = 0; i < k.size(); ++i) k[i] = static_cast<uint8_t>(first + i);
    return k;
}

BmtCrypto::Mac hexMac(const char *hex) {
    BmtCrypto::Mac m{};
    for (size_t i = 0; i < m.size(); ++i) {
        unsigned v = 0;
        sscanf(hex + 2 * i, "%2x", &v);
        m[i] = static_cast<uint8_t>(v);
    }
    return m;
}
}

int main() {
    try {
        // ---- MAC: python3 -c "from protocol_v2 import siv_mac; ..." (key 00..0f, AAD 00 01 02 ...)
        const auto key = counting(0);
        std::vector<uint8_t> data(50);
        for (size_t i = 0; i < data.size(); ++i) data[i] = static_cast<uint8_t>(i);
        require(BmtCrypto::mac(key, data.data(), 0) == hexMac("804e256cc9dc4049736457228de5999e"),
                "GCM-SIV MAC (empty) differs from the reference.");
        require(BmtCrypto::mac(key, data.data(), 16) == hexMac("5cb5a4c7c1a76c7dc635fbcbf4cb97ed"),
                "GCM-SIV MAC (16 bytes) differs from the reference.");
        require(BmtCrypto::mac(key, data.data(), 50) == hexMac("da1a3766e0f3b60c6400dfef6ce239e1"),
                "GCM-SIV MAC (50 bytes) differs from the reference.");
        require(!BmtCrypto::macEquals(BmtCrypto::mac(counting(1), data.data(), 50),
                                      BmtCrypto::mac(key, data.data(), 50)), "MAC ignores the key.");

        // ---- share entries ----
        const RawBitwiseBmt original{static_cast<int64_t>(0xfedcba9876543210ULL), 0x0123456789abcdefLL,
                                     static_cast<int64_t>(0x8000000000000001ULL)};
        std::array<uint8_t, 12> iv{};
        iv[11] = 7;
        const auto entry = BmtCrypto::sealShare(key, iv, original);
        const auto opened = BmtCrypto::openShare(key, entry);
        require(opened.a == original.a && opened.b == original.b && opened.c == original.c,
                "Share entry round trip failed.");
        require(!entry.isPadding() && EncryptedBitwiseBmt{}.isPadding(), "Padding detection is wrong.");
        auto tampered = entry;
        tampered.ciphertext[3] ^= 1;
        requireFailure([&] { BmtCrypto::openShare(key, tampered); }, "A modified share entry was accepted.");
        requireFailure([&] { BmtCrypto::openShare(counting(0x10), entry); }, "A share opened under another key.");

        // ---- packet codec ----
        PilotPacketRequest request{42, 3, 2, {5, -6, 7}, {}};
        auto words = PilotPacket::encodeRequest(request);
        PilotPacket::setMac(words, hexMac("00112233445566778899aabbccddeeff"));
        const auto decoded = PilotPacket::decodeRequest(words);
        require(decoded.round == 42 && decoded.laneId == 3 && decoded.bmtRequestCount == 2 &&
                decoded.payload == request.payload && decoded.mac == hexMac("00112233445566778899aabbccddeeff"),
                "Request codec round trip failed.");
        auto shortWords = words;
        shortWords.pop_back();
        requireFailure([&] { PilotPacket::decodeRequest(shortWords); }, "A truncated request was decoded.");

        for (size_t n: {0, 1, 2, 3}) {
            PilotPacketEnvelope envelope;
            envelope.srcRank = 0;
            envelope.dstRank = 1;
            envelope.round = 9;
            envelope.laneId = 2;
            envelope.payload = {11, 12};
            for (size_t i = 0; i < n; ++i) envelope.encryptedTrailer.push_back(entry);
            const auto ew = PilotPacket::encodeEnvelope(envelope);
            const auto back = PilotPacket::decodeEnvelope(ew);
            require(back.srcRank == 0 && back.dstRank == 1 && back.round == 9 && back.laneId == 2 &&
                    back.payload == envelope.payload && back.encryptedTrailer.size() == n,
                    "Envelope codec round trip failed.");
            for (const auto &e: back.encryptedTrailer) {
                require(BmtCrypto::openShare(key, e).a == original.a, "Envelope entry damaged by the codec.");
            }
        }

        std::cout << "PASS: BMT crypto (GCM-SIV MAC reference, share entries, packet codec)\n";
        return 0;
    } catch (const std::exception &e) {
        std::cerr << "FAIL: " << e.what() << '\n';
        return 1;
    }
}
