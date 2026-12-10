#include "utils/Math.h"

#include <openssl/rand.h>
#include <stdexcept>

namespace {
// Protocol randomness (shares, masks) comes from OpenSSL's CSPRNG, drawn in
// 4 KiB blocks per thread. std::mt19937_64 is not cryptographically secure:
// its state follows from 624 outputs, after which every later share is
// predictable.
thread_local uint64_t t_buffer[512];
thread_local size_t t_left = 0;
}

int64_t Math::randBits() {
    if (t_left == 0) {
        if (RAND_bytes(reinterpret_cast<unsigned char *>(t_buffer), sizeof(t_buffer)) != 1) {
            throw std::runtime_error("RAND_bytes failed.");
        }
        t_left = sizeof(t_buffer) / sizeof(t_buffer[0]);
    }
    return static_cast<int64_t>(t_buffer[--t_left]);
}

int64_t Math::randInt() {
    return static_cast<int64_t>(static_cast<uint64_t>(randBits()) >> 1);
}

int64_t Math::randInt(int64_t lowest, int64_t highest) {
    if (lowest > highest) throw std::invalid_argument("Math::randInt: lowest > highest.");
    const uint64_t span = static_cast<uint64_t>(highest) - static_cast<uint64_t>(lowest);
    if (span == UINT64_MAX) return randBits();
    const uint64_t n = span + 1;
    const uint64_t limit = UINT64_MAX - UINT64_MAX % n;   // reject the biased tail
    uint64_t r;
    do {
        r = static_cast<uint64_t>(randBits());
    } while (r >= limit);
    return static_cast<int64_t>(static_cast<uint64_t>(lowest) + r % n);
}
