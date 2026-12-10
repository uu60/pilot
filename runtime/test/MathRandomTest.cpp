// Share randomness: every bit of randBits() is set about half the time (the
// old randInt() never set bit 63, leaking the top bit of 64-bit secrets), the
// bounded variant stays in range, and threads draw independent values.
#include "utils/Math.h"

#include <cstdint>
#include <iostream>
#include <set>
#include <stdexcept>
#include <thread>
#include <vector>

namespace {
void require(bool condition, const std::string &message) {
    if (!condition) throw std::runtime_error(message);
}
}

int main() {
    try {
        constexpr int N = 200000;
        std::vector<int> ones(64, 0);
        for (int i = 0; i < N; ++i) {
            const auto v = static_cast<uint64_t>(Math::randBits());
            for (int b = 0; b < 64; ++b) ones[b] += (v >> b) & 1;
        }
        for (int b = 0; b < 64; ++b) {   // mean N/2, sd ~224: 0.47..0.53 is > 25 sd
            require(ones[b] > N * 47 / 100 && ones[b] < N * 53 / 100,
                    "bit " + std::to_string(b) + " of randBits() is biased: " + std::to_string(ones[b]));
        }
        for (int i = 0; i < 10000; ++i) {
            const auto v = Math::randInt(-3, 5);
            require(v >= -3 && v <= 5, "randInt(lo, hi) out of range");
            require(Math::randInt() >= 0, "randInt() negative");
        }
        require(Math::randInt(7, 7) == 7, "randInt(7, 7) != 7");
        bool threw = false;
        try { Math::randInt(2, 1); } catch (const std::invalid_argument &) { threw = true; }
        require(threw, "randInt(2, 1) accepted");

        std::set<int64_t> seen;
        std::vector<int64_t> a(1000), b(1000);
        std::thread t1([&] { for (auto &x: a) x = Math::randBits(); });
        std::thread t2([&] { for (auto &x: b) x = Math::randBits(); });
        t1.join(); t2.join();
        seen.insert(a.begin(), a.end());
        seen.insert(b.begin(), b.end());
        require(seen.size() == 2000, "repeated values across threads");
        std::cout << "PASS: CSPRNG share randomness (all 64 bits uniform)\n";
        return 0;
    } catch (const std::exception &e) {
        std::cerr << "FAIL: " << e.what() << '\n';
        return 1;
    }
}
