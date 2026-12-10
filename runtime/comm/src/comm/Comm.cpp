
#include <utility>

#include "comm/Comm.h"

#include <vector>

#include "comm/L2Comm.h"
#include "comm/MpiComm.h"
#include "comm/TcpComm.h"
#include "comm/item/FutureRequestWrapper.h"
#include "comm/protocol/InPathBmtProtocol.h"
#include "comm/security/BmtKeyProvisioning.h"
#include "conf/Conf.h"
#include "intermediate/IntermediateDataSupport.h"
#include "parallel/LaneThreadPool.h"
#include "utils/Log.h"

#include <chrono>
#include <cstdlib>
#include <future>
#include <stdexcept>
#include <string>

namespace {
int64_t currentTimeMillis() {
    auto now = std::chrono::system_clock::now();
    auto duration = now.time_since_epoch();
    return std::chrono::duration_cast<std::chrono::milliseconds>(duration).count();
}

int inPathPhysicalTag() {
    return Comm::TAG_SWITCH_LANE_BASE + IntermediateDataSupport::currentLane();
}
}

#define MEASURE_EXECUTION_TIME(statement) \
int64_t start = 0; \
if (Conf::ENABLE_CLASS_WISE_TIMING) { \
start = currentTimeMillis(); \
} \
statement; \
if (Conf::ENABLE_CLASS_WISE_TIMING) { \
_totalTime += currentTimeMillis() - start; \
}

int Comm::inPathTag(int lane, uint64_t round) {
    if (lane < 0 || lane >= (0x3ff00000 - TAG_SWITCH_LANE_BASE) / IN_PATH_ROUND_WINDOW) {
        throw std::runtime_error("In-path lane id out of range.");
    }
    return TAG_SWITCH_LANE_BASE + lane * IN_PATH_ROUND_WINDOW + static_cast<int>(round % IN_PATH_ROUND_WINDOW);
}

int Comm::rank() {
    return impl->rank_();
}

void Comm::init(int argc, char **argv) {
    if (Conf::COMM_TYPE == Conf::MPI) {
        if (Conf::SIMULATION_LEVEL == Conf::SIMULATION_SIMULATOR) {
            Log::e(
                "OpenMPI communication is disabled for simulator-level switch mode. "
                "Use --comm=l2 and put the external switch simulator in the network path.");
            LaneThreadPool::finalize();
            std::exit(EXIT_FAILURE);
        }
        impl = new MpiComm();
    } else if (Conf::COMM_TYPE == Conf::TCP) {
        impl = new TcpComm();
    } else if (Conf::COMM_TYPE == Conf::L2) {
        impl = new L2Comm();
    } else {
        throw std::runtime_error("Pilot only supports MPI, TCP, or L2 communication.");
    }
    impl->init_(argc, argv);
}

void Comm::sendToSwitch(const std::vector<int64_t> &words) {
    const int tag = Conf::COMM_TYPE == Conf::MPI ? BmtKeyProvisioning::MPI_KEY_TAG
                                                 : BmtKeyProvisioning::KEY_TAG;
    impl->send_(words, 64, Conf::IN_PATH_SWITCH_RANK, tag);
}

void Comm::finalize() {
    impl->finalize_();
    LaneThreadPool::finalize();
}

bool Comm::isServer() {
    return impl->isServer_();
}

bool Comm::isClient() {
    return impl->isClient_();
}

bool Comm::isServerRank(int rank) {
    return rank == SERVER0_RANK || rank == SERVER1_RANK;
}

int Comm::serverPeerRank() {
    if (rank() == SERVER0_RANK) {
        return SERVER1_RANK;
    }
    if (rank() == SERVER1_RANK) {
        return SERVER0_RANK;
    }
    throw std::runtime_error("Current rank is not a 2PC server party.");
}

void Comm::serverSend(const int64_t &source, int width, int tag) {
    impl->serverSendImpl_(source, width, tag);
}

void Comm::serverSend(const std::vector<int64_t> &source, int width, int tag) {
    impl->serverSendImpl_(source, width, tag);
}

void Comm::serverSend(const std::string &source, int tag) {
    impl->serverSendImpl_(source, tag);
}

void Comm::serverSend(const int64_t &source, int width) {
    serverSend(source, width, inPathPhysicalTag());
}

void Comm::serverSend(const std::vector<int64_t> &source, int width) {
    serverSend(source, width, inPathPhysicalTag());
}

void Comm::serverReceive(int64_t &source, int width, int tag) {
    impl->serverReceiveImpl_(source, width, tag);
}

void Comm::serverReceive(std::vector<int64_t> &source, int width, int tag) {
    impl->serverReceiveImpl_(source, width, tag);
}

void Comm::serverReceive(std::string &target, int tag) {
    impl->serverReceiveImpl_(target, tag);
}

void Comm::serverReceive(int64_t &source, int width) {
    serverReceive(source, width, inPathPhysicalTag());
}

void Comm::serverReceive(std::vector<int64_t> &source, int width) {
    serverReceive(source, width, inPathPhysicalTag());
}

void Comm::serverSendImpl_(const int64_t &source, int width, int tag) {
    if (InPathBmtProtocol::shouldRouteServerTraffic()) {
        auto request = InPathBmtProtocol::makeRequest(std::vector<int64_t>{source});
        MEASURE_EXECUTION_TIME(send(request.words, 64, Conf::IN_PATH_SWITCH_RANK, request.transportTag));
        return;
    }
    try {
        MEASURE_EXECUTION_TIME(send(source, width, serverPeerRank(), tag));
    } catch (...) {}
}

void Comm::serverSendImpl_(const std::vector<int64_t> &source, int width, int tag) {
    if (InPathBmtProtocol::shouldRouteServerTraffic()) {
        auto request = InPathBmtProtocol::makeRequest(source);
        MEASURE_EXECUTION_TIME(send(request.words, 64, Conf::IN_PATH_SWITCH_RANK, request.transportTag));
        return;
    }
    try {
        MEASURE_EXECUTION_TIME(send(source, width, serverPeerRank(), tag));
    } catch (...) {}
}

void Comm::serverSendImpl_(const std::string &source, int tag) {
    try {
        MEASURE_EXECUTION_TIME(send(source, serverPeerRank(), tag));
    } catch (...) {}
}

void Comm::serverReceiveImpl_(int64_t &source, int width, int tag) {
    if (InPathBmtProtocol::shouldRouteServerTraffic()) {
        const auto expected = InPathBmtProtocol::expectEnvelope();
        std::vector<int64_t> envelope;
        MEASURE_EXECUTION_TIME(receive(envelope, 64, Conf::IN_PATH_SWITCH_RANK, expected.transportTag));
        auto payload = InPathBmtProtocol::openEnvelope(envelope, expected);
        if (payload.empty()) {
            throw std::runtime_error("Missing scalar payload in in-path switch envelope.");
        }
        source = payload[0];
        return;
    }
    try {
        MEASURE_EXECUTION_TIME(receive(source, width, serverPeerRank(), tag));
    } catch (...) {}
}

void Comm::serverReceiveImpl_(std::vector<int64_t> &source, int width, int tag) {
    if (InPathBmtProtocol::shouldRouteServerTraffic()) {
        const auto expected = InPathBmtProtocol::expectEnvelope();
        std::vector<int64_t> envelope;
        MEASURE_EXECUTION_TIME(receive(envelope, 64, Conf::IN_PATH_SWITCH_RANK, expected.transportTag));
        source = InPathBmtProtocol::openEnvelope(envelope, expected);
        return;
    }
    try {
        MEASURE_EXECUTION_TIME(receive(source, width, serverPeerRank(), tag));
    } catch (...) {}
}

void Comm::serverReceiveImpl_(std::string &target, int tag) {
    try {
        MEASURE_EXECUTION_TIME(receive(target, serverPeerRank(), tag));
    } catch (...) {}
}

void Comm::send(const int64_t &source, int width, int receiverRank, int tag) {
    try {
        MEASURE_EXECUTION_TIME(impl->send_(source, width, receiverRank, tag));
    } catch (...) {}
}

void Comm::send(const std::vector<int64_t> &source, int width, int receiverRank, int tag) {
    try {
        MEASURE_EXECUTION_TIME(impl->send_(source, width, receiverRank, tag));
    } catch (...) {}
}

void Comm::send(const std::string &source, int receiverRank, int tag) {
    try {
        MEASURE_EXECUTION_TIME(impl->send_(source, receiverRank, tag));
    } catch (...) {}
}

void Comm::receive(int64_t &source, int width, int senderRank, int tag) {
    try {
        MEASURE_EXECUTION_TIME(impl->receive_(source, width, senderRank, tag));
    } catch (...) {}
}

void Comm::receive(std::vector<int64_t> &source, int width, int senderRank, int tag) {
    try {
        MEASURE_EXECUTION_TIME(impl->receive_(source, width, senderRank, tag));
    } catch (...) {}
}

void Comm::receive(std::string &target, int senderRank, int tag) {
    try {
        MEASURE_EXECUTION_TIME(impl->receive_(target, senderRank, tag));
    } catch (...) {}
}

AbstractRequest *Comm::receiveAsync(int64_t &source, int width, int senderRank, int tag) {
    try {
        return impl->receiveAsync_(source, width, senderRank, tag);
    } catch (...) {
        return nullptr;
    }
}

AbstractRequest *Comm::receiveAsync(std::vector<int64_t> &source, int count, int width, int senderRank, int tag) {
    try {
        return impl->receiveAsync_(source, count, width, senderRank, tag);
    } catch (...) {
        return nullptr;
    }
}

AbstractRequest *Comm::receiveAsync(std::string &target, int length, int senderRank, int tag) {
    try {
        return impl->receiveAsync_(target, length, senderRank, tag);
    } catch (...) {
        return nullptr;
    }
}

AbstractRequest *Comm::sendAsync(const std::vector<int64_t> &source, int width, int receiverRank, int tag) {
    try {
        return impl->sendAsync_(source, width, receiverRank, tag);
    } catch (...) {
        return nullptr;
    }
}

AbstractRequest *Comm::sendAsync(const int64_t &source, int width, int receiverRank, int tag) {
    try {
        return impl->sendAsync_(source, width, receiverRank, tag);
    } catch (...) {
        return nullptr;
    }
}

AbstractRequest *Comm::sendAsync(const std::string &source, int receiverRank, int tag) {
    try {
        return impl->sendAsync_(source, receiverRank, tag);
    } catch (...) {
        return nullptr;
    }
}

AbstractRequest *Comm::serverSendAsync(const int64_t &source, int width, int tag) {
    return impl->serverSendAsyncImpl_(source, width, tag);
}

AbstractRequest *Comm::serverSendAsync(const std::vector<int64_t> &source, int width, int tag) {
    return impl->serverSendAsyncImpl_(source, width, tag);
}

AbstractRequest *Comm::serverSendAsync(const std::string &source, int tag) {
    return impl->serverSendAsyncImpl_(source, tag);
}

AbstractRequest *Comm::serverSendAsync(const int64_t &source, int width) {
    return serverSendAsync(source, width, inPathPhysicalTag());
}

AbstractRequest *Comm::serverSendAsync(const std::vector<int64_t> &source, int width) {
    return serverSendAsync(source, width, inPathPhysicalTag());
}

AbstractRequest *Comm::serverReceiveAsync(int64_t &target, int width, int tag) {
    return impl->serverReceiveAsyncImpl_(target, width, tag);
}

AbstractRequest *Comm::serverReceiveAsync(std::vector<int64_t> &target, int count, int width, int tag) {
    return impl->serverReceiveAsyncImpl_(target, count, width, tag);
}

AbstractRequest *Comm::serverReceiveAsync(std::string &target, int length, int tag) {
    return impl->serverReceiveAsyncImpl_(target, length, tag);
}

AbstractRequest *Comm::serverReceiveAsync(int64_t &target, int width) {
    return serverReceiveAsync(target, width, inPathPhysicalTag());
}

AbstractRequest *Comm::serverReceiveAsync(std::vector<int64_t> &target, int count, int width) {
    return serverReceiveAsync(target, count, width, inPathPhysicalTag());
}

AbstractRequest *Comm::serverSendAsyncImpl_(const int64_t &source, int width, int tag) {
    if (InPathBmtProtocol::shouldRouteServerTraffic()) {
        auto request = InPathBmtProtocol::makeRequest(std::vector<int64_t>{source});
        return sendAsync(request.words, 64, Conf::IN_PATH_SWITCH_RANK, request.transportTag);
    }
    try {
        return sendAsync(source, width, serverPeerRank(), tag);
    } catch (...) {
        return nullptr;
    }
}

AbstractRequest *Comm::serverSendAsyncImpl_(const std::vector<int64_t> &source, int width, int tag) {
    if (InPathBmtProtocol::shouldRouteServerTraffic()) {
        auto request = InPathBmtProtocol::makeRequest(source);
        return sendAsync(request.words, 64, Conf::IN_PATH_SWITCH_RANK, request.transportTag);
    }
    try {
        return sendAsync(source, width, serverPeerRank(), tag);
    } catch (...) {
        return nullptr;
    }
}

AbstractRequest *Comm::serverSendAsyncImpl_(const std::string &source, int tag) {
    try {
        return sendAsync(source, serverPeerRank(), tag);
    } catch (...) {
        return nullptr;
    }
}

AbstractRequest *Comm::serverReceiveAsyncImpl_(int64_t &target, int width, int tag) {
    if (InPathBmtProtocol::shouldRouteServerTraffic()) {
        const auto expected = InPathBmtProtocol::expectEnvelope();
        return new FutureRequestWrapper(std::async(std::launch::async, [&target, expected]() {
            std::vector<int64_t> envelope;
            receive(envelope, 64, Conf::IN_PATH_SWITCH_RANK, expected.transportTag);
            auto payload = InPathBmtProtocol::openEnvelope(envelope, expected);
            if (payload.empty()) {
                throw std::runtime_error("Missing scalar payload in in-path switch envelope.");
            }
            target = payload[0];
        }));
    }
    try {
        return receiveAsync(target, width, serverPeerRank(), tag);
    } catch (...) {
        return nullptr;
    }
}

AbstractRequest *Comm::serverReceiveAsyncImpl_(std::vector<int64_t> &target, int count, int width, int tag) {
    if (InPathBmtProtocol::shouldRouteServerTraffic()) {
        const auto expected = InPathBmtProtocol::expectEnvelope();
        return new FutureRequestWrapper(std::async(std::launch::async, [&target, count, expected]() {
            std::vector<int64_t> envelope;
            receive(envelope, 64, Conf::IN_PATH_SWITCH_RANK, expected.transportTag);
            auto payload = InPathBmtProtocol::openEnvelope(envelope, expected);
            if (count >= 0 && static_cast<int>(payload.size()) > count) {
                payload.resize(count);
            }
            target = std::move(payload);
        }));
    }
    try {
        return receiveAsync(target, count, width, serverPeerRank(), tag);
    } catch (...) {
        return nullptr;
    }
}

AbstractRequest *Comm::serverReceiveAsyncImpl_(std::string &target, int length, int tag) {
    try {
        return receiveAsync(target, length, serverPeerRank(), tag);
    } catch (...) {
        return nullptr;
    }
}

void Comm::wait(AbstractRequest *request) {
    try {
        request->wait();
        delete request;
    } catch (const std::exception &e) {
        Log::e(e.what());
    } catch (...) {
        Log::e("Unknown async communication error.");
    }
}
