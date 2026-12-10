// pilot_l2_server_sort -- pilot_db_sort without the client rank, for an
// in-path switch that has only the two server ports (the U55C FPGA switch:
// QSFP0 = server 0, QSFP1 = server 1, no client port).
//
// Both servers derive the same input and the same mask r from fixed seeds
// and take their shares locally (server 0: x ^ r, server 1: r). This stands
// in for the client's sharing step and is NOT secure; everything after it is
// the normal runtime path: View::sort and BitwiseAndOperator on the lane
// thread pool, every e/f exchange an in-path request answered by the switch
// with encrypted BMTs. The result is revealed between the two servers (one
// more in-path exchange) and checked on both.
//
//   pilot_l2_server_sort --comm=l2 --role=server0 --l2_server0=IFACE
//       --simulation_level=simulator --in_path_max_parallelism=N
//       --in_path_bmt_bundle_size=24 [--rows=8] [--and_rounds=4] [--and_items=8]
#include "basis/View.h"
#include "comm/Comm.h"
#include "compute/BitwiseAndOperator.h"
#include "conf/Conf.h"
#include "parallel/LaneThreadPool.h"
#include "system/PilotSystem.h"

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <future>
#include <iostream>
#include <random>
#include <stdexcept>
#include <string>
#include <vector>

namespace {
constexpr int kWidth = 16;
constexpr int64_t kMask = (int64_t{1} << kWidth) - 1;

int getIntArg(int argc, char **argv, const std::string &name, int fallback) {
    const std::string prefix = "--" + name + "=";
    for (int i = 1; i < argc; ++i) {
        const std::string arg(argv[i]);
        if (arg.rfind(prefix, 0) == 0) return std::stoi(arg.substr(prefix.size()));
    }
    return fallback;
}

// both servers compute the same values; server 0 keeps x ^ r, server 1 keeps r
std::vector<int64_t> localShares(const std::vector<int64_t> &x, uint64_t seed) {
    std::mt19937_64 g(seed);
    std::vector<int64_t> s(x.size());
    for (size_t i = 0; i < x.size(); ++i) {
        const int64_t r = static_cast<int64_t>(g()) & kMask;
        s[i] = Comm::rank() == Comm::SERVER0_RANK ? (x[i] ^ r) : r;
    }
    return s;
}

// reveal between the two servers on the calling lane (one in-path exchange)
std::vector<int64_t> reveal(const std::vector<int64_t> &mine) {
    std::vector<int64_t> peer;
    auto s = Comm::serverSendAsync(mine, kWidth);
    auto r = Comm::serverReceiveAsync(peer, static_cast<int>(mine.size()), kWidth);
    Comm::wait(s);
    Comm::wait(r);
    if (peer.size() != mine.size()) throw std::runtime_error("reveal: size mismatch");
    std::vector<int64_t> out(mine.size());
    for (size_t i = 0; i < mine.size(); ++i) out[i] = (mine[i] ^ peer[i]) & kMask;
    return out;
}
}

int main(int argc, char **argv) {
    PilotSystem::init(argc, argv);
    if (!Comm::isServer()) {          // a client (software-switch runs only) has nothing to do
        PilotSystem::finalize();
        return 0;
    }
    const int rows = getIntArg(argc, argv, "rows", 8);
    const int andRounds = getIntArg(argc, argv, "and_rounds", 4);
    const int andItems = getIntArg(argc, argv, "and_items", 8);
    const int lanes = Conf::IN_PATH_LANE_NUM;
    const auto t0 = std::chrono::steady_clock::now();
    bool ok = true;

    // 1. AND on every lane in parallel: andRounds rounds of andItems items
    std::vector<std::future<int>> fs;
    for (int lane = 0; lane < lanes; ++lane) {
        fs.push_back(LaneThreadPool::submit(lane, [lane, andRounds, andItems]() {
            int bad = 0;
            for (int round = 0; round < andRounds; ++round) {
                std::mt19937_64 g(0x414E44ULL * 1000003 + lane * 1009 + round);
                std::vector<int64_t> x(andItems), y(andItems);
                for (auto &v: x) v = static_cast<int64_t>(g()) & kMask;
                for (auto &v: y) v = static_cast<int64_t>(g()) & kMask;
                auto xs = localShares(x, 0x58ULL + lane * 7919 + round);
                auto ys = localShares(y, 0x59ULL + lane * 7919 + round);
                BitwiseAndOperator op(&xs, &ys, kWidth, SecureOperator::NO_CLIENT_COMPUTE);
                auto z = reveal(op.execute()->_zis);
                for (int i = 0; i < andItems; ++i) bad += z[i] != (x[i] & y[i]);
            }
            return bad;
        }));
    }
    int andBad = 0;
    for (auto &f: fs) andBad += f.get();
    std::cout << "rank " << Comm::rank() << ": AND " << lanes << " lanes x " << andRounds << " rounds x "
              << andItems << " items: " << (andBad ? "FAIL" : "ok") << " (" << andBad << " wrong)\n";
    ok &= andBad == 0;

    // 2. the db_sort workload: sort the same input as pilot_db_sort
    std::vector<int64_t> input(rows);
    for (int i = 0; i < rows; ++i) input[i] = (rows * 17 - i * 11 + (i % 3) * 7) & kMask;
    auto shares = localShares(input, 0x534F5254ULL);
    std::vector<std::string> names{"key"};
    std::vector<int> widths{kWidth};
    View view(names, widths);
    view._dataCols[0] = shares;
    view._dataCols[view.colNum() + View::VALID_COL_OFFSET].assign(shares.size(), Comm::rank());
    view._dataCols[view.colNum() + View::PADDING_COL_OFFSET].assign(shares.size(), 0);
    view.sort("key", true);
    auto sorted = LaneThreadPool::submit(0, [&view]() { return reveal(view._dataCols[0]); }).get();
    auto expected = input;
    std::sort(expected.begin(), expected.end());
    const bool sortOk = sorted == expected;
    ok &= sortOk;
    std::cout << "rank " << Comm::rank() << ": sort " << rows << " rows: " << (sortOk ? "ok" : "FAIL") << "\n  input:";
    for (auto v: input) std::cout << ' ' << v;
    std::cout << "\n  output:";
    for (auto v: sorted) std::cout << ' ' << v;
    const double ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
    std::cout << "\npilot_l2_server_sort rank " << Comm::rank() << ' ' << (ok ? "PASS" : "FAIL") << " (" << ms
              << " ms)\n";
    PilotSystem::finalize();
    return ok ? 0 : 1;
}
