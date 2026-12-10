#include "comm/Comm.h"
#include "comm/protocol/PilotPacket.h"
#include "comm/protocol/EthernetFrameCodec.h"
#include "comm/protocol/PilotMessage.h"
#include "comm/switch/SoftwareBmtEngine.h"
#include "comm/security/BmtCrypto.h"
#include "comm/security/BmtKeyProvisioning.h"
#include "conf/Conf.h"
#include "utils/Log.h"

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <stdexcept>
#include <string>
#include <vector>

#ifdef __linux__
#include <arpa/inet.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <net/if.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

namespace {
std::string getStringArg(int argc, char **argv, const std::string &name, const std::string &fallback) {
    const std::string prefix = "--" + name + "=";
    for (int i = 1; i < argc; ++i) {
        const std::string arg(argv[i]);
        if (arg.rfind(prefix, 0) == 0) {
            return arg.substr(prefix.size());
        }
    }
    return fallback;
}

bool isServerRank(int rank) {
    return rank == Comm::SERVER0_RANK || rank == Comm::SERVER1_RANK;
}

bool tapDebugEnabled() {
    const char *value = std::getenv("PILOT_TAP_DEBUG");
    return value != nullptr && std::string(value) != "0";
}

int peerServerRank(int rank) {
    return rank == Comm::SERVER0_RANK ? Comm::SERVER1_RANK : Comm::SERVER0_RANK;
}

bool isServerToServer(const PilotMessage &message) {
    return isServerRank(message.senderRank) && isServerRank(message.receiverRank);
}

bool isServerSwitchRequest(const PilotMessage &message) {
    return isServerRank(message.senderRank) &&
           isServerRank(message.receiverRank) &&
           message.type == 2 &&
           !message.words.empty() &&
           message.words[0] == PilotPacket::REQUEST_MAGIC;
}

PilotMessage transformServerRequest(const PilotMessage &message) {
    PilotMessage out = message;
    out.receiverRank = peerServerRank(message.senderRank);
    out.words = SoftwareBmtEngine::processRequest(message.senderRank, message.tag, message.words);
    return out;
}

#ifdef __linux__
void throwSystemError(const std::string &message) {
    throw std::runtime_error(message + ": " + std::strerror(errno));
}

void configureSocketBuffers(int fd) {
    constexpr int BUFFER_BYTES = 4 * 1024 * 1024;
    setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &BUFFER_BYTES, sizeof(BUFFER_BYTES));
    setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &BUFFER_BYTES, sizeof(BUFFER_BYTES));
}

int openRawInterface(const std::string &name) {
    const int fd = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
    if (fd < 0) {
        throwSystemError("tap switch raw socket creation failed");
    }
    configureSocketBuffers(fd);

    const unsigned int ifindex = if_nametoindex(name.c_str());
    if (ifindex == 0) {
        close(fd);
        throwSystemError("tap switch interface lookup failed for " + name);
    }

    sockaddr_ll bindAddress{};
    bindAddress.sll_family = AF_PACKET;
    bindAddress.sll_protocol = htons(ETH_P_ALL);
    bindAddress.sll_ifindex = static_cast<int>(ifindex);
    if (bind(fd, reinterpret_cast<sockaddr *>(&bindAddress), sizeof(bindAddress)) != 0) {
        close(fd);
        throwSystemError("tap switch raw socket bind failed for " + name);
    }
    return fd;
}

void closeFd(int &fd) {
    if (fd >= 0) {
        close(fd);
        fd = -1;
    }
}

void sendFrame(int fd, const PilotMessage &message, const std::string &interfaceName) {
    auto frame = EthernetFrameCodec::encode(message);
    const auto dst = EthernetFrameCodec::macForRank(message.receiverRank);

    sockaddr_ll address{};
    address.sll_family = AF_PACKET;
    address.sll_protocol = htons(EthernetFrameCodec::ETHERTYPE);
    address.sll_ifindex = static_cast<int>(if_nametoindex(interfaceName.c_str()));
    address.sll_halen = static_cast<unsigned char>(dst.size());
    std::memcpy(address.sll_addr, dst.data(), dst.size());
    const ssize_t written = sendto(fd, frame.data(), frame.size(), 0,
                                   reinterpret_cast<sockaddr *>(&address), sizeof(address));
    if (written < 0 || static_cast<size_t>(written) != frame.size()) {
        throwSystemError("tap switch frame send failed on " + interfaceName);
    }
    if (tapDebugEnabled()) {
        Log::i("tap switch send iface=" + interfaceName +
               " src_rank=" + std::to_string(message.senderRank) +
               " dst_rank=" + std::to_string(message.receiverRank) +
               " tag=" + std::to_string(message.tag) +
               " type=" + std::to_string(message.type));
    }
}

struct Port {
    int rank{};
    std::string interfaceName;
    int fd{-1};
};

void runSwitch(std::array<Port, 3> &ports) {
    std::array<int, 3> fdByRank{-1, -1, -1};
    std::array<std::string, 3> interfaceByRank{};
    for (auto &port: ports) {
        port.fd = openRawInterface(port.interfaceName);
        fdByRank[static_cast<size_t>(port.rank)] = port.fd;
        interfaceByRank[static_cast<size_t>(port.rank)] = port.interfaceName;
    }

    Log::i("pilot TAP switch started.");
    // Single-threaded: a request whose destination server has not sent its
    // key yet waits here instead of blocking the loop.
    std::vector<PilotMessage> deferred;
    auto forward = [&](const PilotMessage &message) {
        if (isServerToServer(message) && !isServerSwitchRequest(message)) {
            // Server <-> server traffic must be an authenticated request.
            Log::e("tap switch: dropped a server-to-server message that is not a request.");
            return;
        }
        if (isServerSwitchRequest(message) &&
            (!BmtCrypto::hasKeys(message.senderRank) || !BmtCrypto::hasKeys(peerServerRank(message.senderRank)))) {
            deferred.push_back(message);
            return;
        }
        PilotMessage out = message;
        if (isServerSwitchRequest(message)) {
            try {
                out = transformServerRequest(message);
            } catch (const SoftwareBmtEngine::Rejected &e) {
                Log::e(std::string("tap switch: dropped a request: ") + e.what());
                return;
            }
        }
        sendFrame(fdByRank[static_cast<size_t>(out.receiverRank)], out,
                  interfaceByRank[static_cast<size_t>(out.receiverRank)]);
    };
    std::array<uint8_t, 65536> buffer{};
    while (true) {
        fd_set readSet;
        FD_ZERO(&readSet);
        int maxFd = -1;
        for (const auto &port: ports) {
            FD_SET(port.fd, &readSet);
            maxFd = std::max(maxFd, port.fd);
        }

        const int ready = select(maxFd + 1, &readSet, nullptr, nullptr, nullptr);
        if (ready < 0) {
            if (errno == EINTR) {
                continue;
            }
            throwSystemError("tap switch select failed");
        }

        for (const auto &port: ports) {
            if (!FD_ISSET(port.fd, &readSet)) {
                continue;
            }
            sockaddr_ll source{};
            socklen_t sourceLen = sizeof(source);
            const ssize_t readBytes = recvfrom(port.fd, buffer.data(), buffer.size(), 0,
                                               reinterpret_cast<sockaddr *>(&source), &sourceLen);
            if (readBytes < 0) {
                if (errno == EINTR) {
                    continue;
                }
                throwSystemError("tap switch frame receive failed on " + port.interfaceName);
            }
            if (source.sll_pkttype == PACKET_OUTGOING) {
                continue;
            }

            PilotMessage message;
            if (!EthernetFrameCodec::decode(buffer.data(), static_cast<size_t>(readBytes), message)) {
                continue;
            }
            if (tapDebugEnabled()) {
                Log::i("tap switch recv iface=" + port.interfaceName +
                       " src_rank=" + std::to_string(message.senderRank) +
                       " dst_rank=" + std::to_string(message.receiverRank) +
                       " tag=" + std::to_string(message.tag) +
                       " type=" + std::to_string(message.type));
            }
            if (message.receiverRank == Conf::IN_PATH_SWITCH_RANK) {
                // A server's BMT key. Its sender is the port it came in on.
                if (isServerRank(port.rank) && message.senderRank == port.rank &&
                    message.tag == BmtKeyProvisioning::KEY_TAG &&
                    BmtKeyProvisioning::acceptAtSwitch(port.rank, message.words) ==
                    BmtKeyProvisioning::Accept::INSTALLED) {
                    std::vector<PilotMessage> waiting;
                    waiting.swap(deferred);
                    for (auto &m: waiting) forward(m);
                }
                continue;
            }
            if (message.receiverRank < 0 || message.receiverRank >= static_cast<int>(fdByRank.size()) ||
                message.senderRank != port.rank) {
                continue;   // the sender is the port a frame came in on
            }
            forward(message);
        }
    }
}
#endif
}

int main(int argc, char **argv) {
#ifndef __linux__
    (void) argc;
    (void) argv;
    Log::e("pilot_tap_switch currently requires Linux AF_PACKET raw sockets.");
    return 1;
#else
    std::array<Port, 3> ports{
        Port{Comm::SERVER0_RANK, getStringArg(argc, argv, "tap_server0", "tap-sw0")},
        Port{Comm::SERVER1_RANK, getStringArg(argc, argv, "tap_server1", "tap-sw1")},
        Port{Comm::CLIENT_RANK, getStringArg(argc, argv, "tap_client", "tap-sw2")}
    };

    try {
        if (getStringArg(argc, argv, "bmt_key_mode", "") != "") {
            throw std::runtime_error("--bmt_key_mode was removed: session keys are the only mode.");
        }
        Conf::SWITCH_PRIVATE_KEY_PATH = getStringArg(argc, argv, "switch_private_key",
                                                     Conf::SWITCH_PRIVATE_KEY_PATH);
        Conf::IDENTITY_KEY_DIR = getStringArg(argc, argv, "identity_key_dir", Conf::IDENTITY_KEY_DIR);
        BmtKeyProvisioning::initSwitch();
        runSwitch(ports);
    } catch (const std::exception &e) {
        Log::e(e.what());
        for (auto &port: ports) {
            closeFd(port.fd);
        }
        return 1;
    }
    return 0;
#endif
}
