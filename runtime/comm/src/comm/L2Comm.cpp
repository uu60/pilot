#include "comm/L2Comm.h"

#include "comm/item/FutureRequestWrapper.h"
#include "comm/protocol/EthernetFrameCodec.h"
#include "comm/protocol/InPathBmtProtocol.h"
#include "comm/protocol/PilotWireMessageCodec.h"
#include "conf/Conf.h"
#include "intermediate/IntermediateDataSupport.h"
#include "utils/Log.h"

#include <array>
#include <cerrno>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <future>
#include <stdexcept>
#include <utility>

#ifdef __linux__
#include <arpa/inet.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <net/if.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

namespace {
int inPathPhysicalTag() {
    return Comm::TAG_SWITCH_LANE_BASE + IntermediateDataSupport::currentLane();
}

int peerRankFor(int rank) {
    if (rank == Comm::SERVER0_RANK) return Comm::SERVER1_RANK;
    if (rank == Comm::SERVER1_RANK) return Comm::SERVER0_RANK;
    throw std::runtime_error("Current rank is not a L2 server party.");
}

std::string interfaceForRank(int rank) {
    if (rank == Comm::SERVER0_RANK) return Conf::L2_INTERFACE_SERVER0;
    if (rank == Comm::SERVER1_RANK) return Conf::L2_INTERFACE_SERVER1;
    if (rank == Comm::CLIENT_RANK) return Conf::L2_INTERFACE_CLIENT;
    throw std::runtime_error("No L2 interface configured for rank " + std::to_string(rank) + ".");
}

bool l2DebugEnabled() {
    const char *value = std::getenv("PILOT_TAP_DEBUG");
    return value != nullptr && std::string(value) != "0";
}

#ifdef __linux__
void closeFd(int &fd) {
    if (fd >= 0) {
        close(fd);
        fd = -1;
    }
}

void throwSystemError(const std::string &message) {
    throw std::runtime_error(message + ": " + std::strerror(errno));
}

int openRawInterface(const std::string &name) {
    const int fd = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
    if (fd < 0) throwSystemError("L2 raw socket creation failed");
    constexpr int bufferBytes = 4 * 1024 * 1024;
    setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &bufferBytes, sizeof(bufferBytes));
    setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &bufferBytes, sizeof(bufferBytes));

    const unsigned int ifindex = if_nametoindex(name.c_str());
    if (ifindex == 0) {
        close(fd);
        throwSystemError("L2 interface lookup failed for " + name);
    }
    sockaddr_ll bindAddress{};
    bindAddress.sll_family = AF_PACKET;
    bindAddress.sll_protocol = htons(ETH_P_ALL);
    bindAddress.sll_ifindex = static_cast<int>(ifindex);
    if (bind(fd, reinterpret_cast<sockaddr *>(&bindAddress), sizeof(bindAddress)) != 0) {
        close(fd);
        throwSystemError("L2 interface bind failed for " + name);
    }
    return fd;
}

constexpr int64_t kClientHelloTag = -1;
constexpr auto kClientLinkTimeout = std::chrono::seconds(120);

void writeAll(int fd, const void *data, size_t bytes) {
    const auto *ptr = static_cast<const char *>(data);
    while (bytes > 0) {
        const ssize_t written = ::send(fd, ptr, bytes, MSG_NOSIGNAL);
        if (written < 0) {
            if (errno == EINTR) continue;
            throwSystemError("L2 client link send failed");
        }
        ptr += written;
        bytes -= static_cast<size_t>(written);
    }
}

bool readAll(int fd, void *data, size_t bytes) {
    auto *ptr = static_cast<char *>(data);
    while (bytes > 0) {
        const ssize_t readBytes = recv(fd, ptr, bytes, 0);
        if (readBytes == 0) return false;
        if (readBytes < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        ptr += readBytes;
        bytes -= static_cast<size_t>(readBytes);
    }
    return true;
}

bool readWireMessage(int fd, PilotMessage &message) {
    std::array<uint8_t, PilotWireMessageCodec::HEADER_SIZE> header{};
    if (!readAll(fd, header.data(), header.size())) return false;
    size_t payloadBytes = 0;
    if (!PilotWireMessageCodec::payloadBytesFromHeader(header.data(), header.size(), payloadBytes)) {
        throw std::runtime_error("Invalid L2 client link wire header.");
    }
    std::vector<uint8_t> bytes(PilotWireMessageCodec::HEADER_SIZE + payloadBytes);
    std::copy(header.begin(), header.end(), bytes.begin());
    if (payloadBytes > 0 &&
        !readAll(fd, bytes.data() + PilotWireMessageCodec::HEADER_SIZE, payloadBytes)) return false;
    return PilotWireMessageCodec::decode(bytes.data(), bytes.size(), message);
}

void setNoDelay(int fd) {
    int one = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
}
#endif
}

int L2Comm::rank_() { return _rank; }

void L2Comm::init_(int argc, char **argv) {
    (void) argc;
    (void) argv;
    if (Conf::COMM_TYPE != Conf::L2 || Conf::SIMULATION_LEVEL != Conf::SIMULATION_SIMULATOR) {
        throw std::runtime_error("L2Comm requires comm=l2 and simulation_level=simulator.");
    }
    _rank = Conf::ENDPOINT_RANK;
    _clientTcp = Conf::L2_CLIENT_TCP_PORT != 0;
#ifdef __linux__
    if (!(_clientTcp && _rank == CLIENT_RANK)) {      // a TCP-linked client needs no L2 interface
        _interfaceName = interfaceForRank(_rank);
        _fd = openRawInterface(_interfaceName);
        _receiveThread = std::thread(&L2Comm::receiveLoop, this);
    }
    if (_clientTcp) openClientLinks();
#else
    throw std::runtime_error("L2Comm currently requires Linux AF_PACKET raw sockets.");
#endif
}

void L2Comm::finalize_() {
    if (_finalized) return;
    _finalized = true;
    _inbox.close();
#ifdef __linux__
    closeFd(_fd);
    if (_receiveThread.joinable()) _receiveThread.join();
    for (int &fd: _linkFd) {
        if (fd >= 0) shutdown(fd, SHUT_RDWR);
    }
    for (auto &t: _linkThreads) {
        if (t.joinable()) t.join();
    }
    for (int &fd: _linkFd) closeFd(fd);
#endif
}

bool L2Comm::clientOverTcp(const PilotMessage &message) const {
    return _clientTcp && (_rank == CLIENT_RANK || message.receiverRank == CLIENT_RANK);
}

void L2Comm::openClientLinks() {
#ifdef __linux__
    const auto deadline = std::chrono::steady_clock::now() + kClientLinkTimeout;
    const auto port = static_cast<uint16_t>(Conf::L2_CLIENT_TCP_PORT);
    if (_rank == CLIENT_RANK) {
        // listen, accept both servers; each says hello with its rank
        const int lfd = socket(AF_INET, SOCK_STREAM, 0);
        if (lfd < 0) throwSystemError("L2 client link socket failed");
        int one = 1;
        setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        sockaddr_in address{};
        address.sin_family = AF_INET;
        address.sin_port = htons(port);
        if (inet_pton(AF_INET, Conf::L2_CLIENT_TCP_HOST.c_str(), &address.sin_addr) != 1) {
            close(lfd);
            throw std::runtime_error("Invalid l2_client_tcp_host " + Conf::L2_CLIENT_TCP_HOST);
        }
        if (bind(lfd, reinterpret_cast<sockaddr *>(&address), sizeof(address)) != 0 || listen(lfd, 4) != 0) {
            const int e = errno;
            close(lfd);
            errno = e;
            throwSystemError("L2 client link listen failed");
        }
        int linked = 0;
        while (linked < 2) {
            const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(
                deadline - std::chrono::steady_clock::now()).count();
            pollfd p{lfd, POLLIN, 0};
            if (left <= 0 || poll(&p, 1, static_cast<int>(left)) <= 0) {
                close(lfd);
                throw std::runtime_error("Timed out waiting for the servers on the L2 client link.");
            }
            const int fd = accept(lfd, nullptr, nullptr);
            if (fd < 0) continue;
            setNoDelay(fd);
            PilotMessage hello;
            if (!readWireMessage(fd, hello) || hello.tag != kClientHelloTag ||
                !Comm::isServerRank(hello.senderRank) || _linkFd[hello.senderRank] >= 0) {
                close(fd);
                continue;
            }
            _linkFd[hello.senderRank] = fd;
            ++linked;
        }
        close(lfd);
        for (int r: {SERVER0_RANK, SERVER1_RANK}) {
            _linkThreads.emplace_back(&L2Comm::clientLinkLoop, this, _linkFd[r]);
        }
    } else {
        // a server: connect to the client (retry until it listens)
        sockaddr_in address{};
        address.sin_family = AF_INET;
        address.sin_port = htons(port);
        if (inet_pton(AF_INET, Conf::L2_CLIENT_TCP_HOST.c_str(), &address.sin_addr) != 1) {
            throw std::runtime_error("Invalid l2_client_tcp_host " + Conf::L2_CLIENT_TCP_HOST);
        }
        int fd = -1;
        while (true) {
            fd = socket(AF_INET, SOCK_STREAM, 0);
            if (fd < 0) throwSystemError("L2 client link socket failed");
            if (connect(fd, reinterpret_cast<sockaddr *>(&address), sizeof(address)) == 0) break;
            close(fd);
            if (std::chrono::steady_clock::now() > deadline) {
                throw std::runtime_error("Timed out connecting to the client on the L2 client link.");
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
        }
        setNoDelay(fd);
        _linkFd[CLIENT_RANK] = fd;
        const auto bytes = PilotWireMessageCodec::encode(
            PilotMessage{_rank, CLIENT_RANK, static_cast<int>(kClientHelloTag), CONTROL_MESSAGE, {}, {}});
        writeAll(fd, bytes.data(), bytes.size());
        _linkThreads.emplace_back(&L2Comm::clientLinkLoop, this, fd);
    }
#endif
}

void L2Comm::clientLinkLoop(int fd) {
#ifdef __linux__
    while (!_finalized) {
        PilotMessage message;
        if (!readWireMessage(fd, message)) return;
        if (message.receiverRank != _rank) continue;
        _inbox.push(std::move(message));
    }
#else
    (void) fd;
#endif
}

bool L2Comm::isServer_() { return Comm::isServerRank(_rank); }
bool L2Comm::isClient_() { return _rank == CLIENT_RANK; }

void L2Comm::sendMessage(const PilotMessage &message) {
#ifdef __linux__
    if (clientOverTcp(message)) {
        const int fd = _linkFd[_rank == CLIENT_RANK ? message.receiverRank : CLIENT_RANK];
        if (fd < 0) throw std::runtime_error("L2 client link to rank " +
                                             std::to_string(message.receiverRank) + " is not open.");
        const auto bytes = PilotWireMessageCodec::encode(message);
        std::lock_guard<std::mutex> lock(_linkMutex);
        writeAll(fd, bytes.data(), bytes.size());
        return;
    }
    if (_fd < 0) throw std::runtime_error("L2Comm is not initialized.");
    const auto frame = EthernetFrameCodec::encode(message);
    const auto dst = EthernetFrameCodec::macForRank(message.receiverRank);
    sockaddr_ll address{};
    address.sll_family = AF_PACKET;
    address.sll_protocol = htons(EthernetFrameCodec::ETHERTYPE);
    address.sll_ifindex = static_cast<int>(if_nametoindex(_interfaceName.c_str()));
    address.sll_halen = static_cast<unsigned char>(dst.size());
    std::memcpy(address.sll_addr, dst.data(), dst.size());
    std::lock_guard<std::mutex> lock(_sendMutex);
    const ssize_t written = sendto(_fd, frame.data(), frame.size(), 0,
                                   reinterpret_cast<sockaddr *>(&address), sizeof(address));
    if (written < 0 || static_cast<size_t>(written) != frame.size()) {
        throwSystemError("L2 frame send failed on " + _interfaceName);
    }
    if (l2DebugEnabled()) Log::i("l2 send rank=" + std::to_string(_rank) +
                                  " iface=" + _interfaceName +
                                  " dst_rank=" + std::to_string(message.receiverRank));
#else
    (void) message;
    throw std::runtime_error("L2Comm currently requires Linux.");
#endif
}

void L2Comm::receiveLoop() {
#ifdef __linux__
    std::array<uint8_t, 65536> buffer{};
    while (!_finalized) {
        sockaddr_ll source{};
        socklen_t sourceLen = sizeof(source);
        const ssize_t readBytes = recvfrom(_fd, buffer.data(), buffer.size(), 0,
                                           reinterpret_cast<sockaddr *>(&source), &sourceLen);
        if (readBytes < 0) {
            if (_finalized || errno == EBADF) return;
            if (errno == EINTR) continue;
            _inbox.close();
            return;
        }
        if (source.sll_pkttype == PACKET_OUTGOING) continue;
        PilotMessage message;
        if (!EthernetFrameCodec::decode(buffer.data(), static_cast<size_t>(readBytes), message)) continue;
        if (message.receiverRank != _rank) continue;
        _inbox.push(std::move(message));
    }
#endif
}

void L2Comm::send_(const std::vector<int64_t> &source, int width, int receiverRank, int tag) {
    (void) width;
    sendMessage(PilotMessage{_rank, receiverRank, tag, VECTOR_MESSAGE, source, {}});
}
void L2Comm::send_(int64_t source, int width, int receiverRank, int tag) {
    (void) width;
    sendMessage(PilotMessage{_rank, receiverRank, tag, INT64_MESSAGE, {source}, {}});
}
void L2Comm::send_(const std::string &source, int receiverRank, int tag) {
    sendMessage(PilotMessage{_rank, receiverRank, tag, STRING_MESSAGE, {}, source});
}
void L2Comm::receive_(int64_t &source, int width, int senderRank, int tag) {
    (void) width;
    auto message = _inbox.wait(senderRank, tag, INT64_MESSAGE);
    if (message.words.empty()) throw std::runtime_error("Missing L2 scalar payload.");
    source = message.words[0];
}
void L2Comm::receive_(std::vector<int64_t> &source, int width, int senderRank, int tag) {
    (void) width;
    source = std::move(_inbox.wait(senderRank, tag, VECTOR_MESSAGE).words);
}
void L2Comm::receive_(std::string &target, int senderRank, int tag) {
    target = std::move(_inbox.wait(senderRank, tag, STRING_MESSAGE).text);
}

AbstractRequest *L2Comm::sendAsync_(const std::vector<int64_t> &source, int width, int receiverRank, int tag) {
    return new FutureRequestWrapper(std::async(std::launch::async, [=, this] { send_(source, width, receiverRank, tag); }));
}
AbstractRequest *L2Comm::sendAsync_(const int64_t &source, int width, int receiverRank, int tag) {
    return new FutureRequestWrapper(std::async(std::launch::async, [=, this] { send_(source, width, receiverRank, tag); }));
}
AbstractRequest *L2Comm::sendAsync_(const std::string &source, int receiverRank, int tag) {
    return new FutureRequestWrapper(std::async(std::launch::async, [=, this] { send_(source, receiverRank, tag); }));
}
AbstractRequest *L2Comm::receiveAsync_(int64_t &target, int width, int senderRank, int tag) {
    return new FutureRequestWrapper(std::async(std::launch::async, [&target, width, senderRank, tag, this] { receive_(target, width, senderRank, tag); }));
}
AbstractRequest *L2Comm::receiveAsync_(std::vector<int64_t> &target, int count, int width, int senderRank, int tag) {
    return new FutureRequestWrapper(std::async(std::launch::async, [&target, count, width, senderRank, tag, this] {
        receive_(target, width, senderRank, tag);
        if (count >= 0 && static_cast<int>(target.size()) > count) target.resize(count);
    }));
}
AbstractRequest *L2Comm::receiveAsync_(std::string &target, int length, int senderRank, int tag) {
    return new FutureRequestWrapper(std::async(std::launch::async, [&target, length, senderRank, tag, this] {
        receive_(target, senderRank, tag);
        if (length >= 0 && static_cast<int>(target.size()) > length) target.resize(length);
    }));
}

void L2Comm::serverSendImpl_(const int64_t &source, int width, int tag) {
    if (!isServer_()) return Comm::serverSendImpl_(source, width, tag);
    serverSendImpl_(std::vector<int64_t>{source}, width, tag);
}
void L2Comm::serverSendImpl_(const std::vector<int64_t> &source, int width, int tag) {
    (void) width;
    if (!isServer_()) return Comm::serverSendImpl_(source, width, tag);
    auto request = InPathBmtProtocol::makeRequest(
        tag, IntermediateDataSupport::consumeBitwiseBmtRequestCount(), source);
    sendMessage(PilotMessage{_rank, peerRankFor(_rank), inPathPhysicalTag(), VECTOR_MESSAGE,
                             std::move(request), {}});
}
void L2Comm::serverReceiveImpl_(int64_t &source, int width, int tag) {
    if (!isServer_()) return Comm::serverReceiveImpl_(source, width, tag);
    std::vector<int64_t> payload;
    serverReceiveImpl_(payload, width, tag);
    if (payload.empty()) throw std::runtime_error("Missing scalar payload in L2 switch envelope.");
    source = payload[0];
}
void L2Comm::serverReceiveImpl_(std::vector<int64_t> &source, int width, int tag) {
    (void) width;
    if (!isServer_()) return Comm::serverReceiveImpl_(source, width, tag);
    auto envelope = _inbox.wait(peerRankFor(_rank), inPathPhysicalTag(), VECTOR_MESSAGE).words;
    source = InPathBmtProtocol::unpackPayload(envelope);
}

AbstractRequest *L2Comm::serverSendAsyncImpl_(const int64_t &source, int width, int tag) {
    return serverSendAsyncImpl_(std::vector<int64_t>{source}, width, tag);
}
AbstractRequest *L2Comm::serverSendAsyncImpl_(const std::vector<int64_t> &source, int width, int tag) {
    if (!isServer_()) return Comm::serverSendAsyncImpl_(source, width, tag);
    auto request = InPathBmtProtocol::makeRequest(
        tag, IntermediateDataSupport::consumeBitwiseBmtRequestCount(), source);
    const int peer = peerRankFor(_rank);
    const int physicalTag = inPathPhysicalTag();
    return new FutureRequestWrapper(std::async(std::launch::async,
        [this, peer, physicalTag, request = std::move(request)] {
            sendMessage(PilotMessage{_rank, peer, physicalTag, VECTOR_MESSAGE, request, {}});
        }));
}
AbstractRequest *L2Comm::serverReceiveAsyncImpl_(int64_t &target, int width, int tag) {
    if (!isServer_()) return Comm::serverReceiveAsyncImpl_(target, width, tag);
    const int peer = peerRankFor(_rank);
    const int physicalTag = inPathPhysicalTag();
    return new FutureRequestWrapper(std::async(std::launch::async, [&target, peer, physicalTag, this] {
        auto payload = InPathBmtProtocol::unpackPayload(
            _inbox.wait(peer, physicalTag, VECTOR_MESSAGE).words);
        if (payload.empty()) throw std::runtime_error("Missing scalar payload in L2 switch envelope.");
        target = payload[0];
    }));
}
AbstractRequest *L2Comm::serverReceiveAsyncImpl_(std::vector<int64_t> &target, int count, int width, int tag) {
    if (!isServer_()) return Comm::serverReceiveAsyncImpl_(target, count, width, tag);
    const int peer = peerRankFor(_rank);
    const int physicalTag = inPathPhysicalTag();
    return new FutureRequestWrapper(std::async(std::launch::async, [&target, count, peer, physicalTag, this] {
        target = InPathBmtProtocol::unpackPayload(_inbox.wait(peer, physicalTag, VECTOR_MESSAGE).words);
        if (count >= 0 && static_cast<int>(target.size()) > count) target.resize(count);
    }));
}
