#include "comm/switch/TcpSoftwareSwitch.h"

#include "comm/Comm.h"
#include "comm/protocol/PilotMessage.h"
#include "comm/protocol/PilotPacket.h"
#include "comm/protocol/PilotWireMessageCodec.h"
#include "comm/switch/SoftwareBmtEngine.h"
#include "comm/security/BmtKeyProvisioning.h"
#include "conf/Conf.h"
#include "utils/Log.h"

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstring>
#include <mutex>
#include <netinet/in.h>
#include <stdexcept>
#include <string>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>
#include <vector>

namespace {
constexpr int kListenBacklog = 16;
constexpr int kControlMessage = 0;
constexpr int kVectorMessage = 2;
constexpr int64_t kHelloTag = -1;

void closeFd(int &fd) {
    if (fd >= 0) {
        close(fd);
        fd = -1;
    }
}

void throwSystemError(const char *message) {
    throw std::runtime_error(std::string(message) + ": " + std::strerror(errno));
}

void writeAll(int fd, const void *data, size_t bytes) {
    const auto *ptr = static_cast<const char *>(data);
    while (bytes > 0) {
        const ssize_t written = ::send(fd, ptr, bytes, 0);
        if (written < 0) {
            if (errno == EINTR) {
                continue;
            }
            throwSystemError("TCP software switch send failed");
        }
        ptr += written;
        bytes -= static_cast<size_t>(written);
    }
}

bool readAll(int fd, void *data, size_t bytes) {
    auto *ptr = static_cast<char *>(data);
    while (bytes > 0) {
        const ssize_t readBytes = recv(fd, ptr, bytes, 0);
        if (readBytes == 0) {
            return false;
        }
        if (readBytes < 0) {
            if (errno == EINTR) {
                continue;
            }
            throwSystemError("TCP software switch receive failed");
        }
        ptr += readBytes;
        bytes -= static_cast<size_t>(readBytes);
    }
    return true;
}

int createServerSocket() {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        throwSystemError("TCP software switch server socket creation failed");
    }
    int opt = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    address.sin_port = htons(static_cast<uint16_t>(Conf::TCP_SWITCH_PORT));
    if (bind(fd, reinterpret_cast<sockaddr *>(&address), sizeof(address)) != 0) {
        close(fd);
        throwSystemError("TCP software switch bind failed");
    }
    if (listen(fd, kListenBacklog) != 0) {
        close(fd);
        throwSystemError("TCP software switch listen failed");
    }
    return fd;
}

void sendMessage(int fd, const PilotMessage &message) {
    const auto bytes = PilotWireMessageCodec::encode(message);
    writeAll(fd, bytes.data(), bytes.size());
}

bool receiveMessage(int fd, PilotMessage &message) {
    std::array<uint8_t, PilotWireMessageCodec::HEADER_SIZE> header{};
    if (!readAll(fd, header.data(), header.size())) {
        return false;
    }
    size_t payloadBytes = 0;
    if (!PilotWireMessageCodec::payloadBytesFromHeader(header.data(), header.size(), payloadBytes)) {
        throw std::runtime_error("Invalid TCP software switch wire header.");
    }
    std::vector<uint8_t> bytes(PilotWireMessageCodec::HEADER_SIZE + payloadBytes);
    std::copy(header.begin(), header.end(), bytes.begin());
    if (payloadBytes > 0 &&
        !readAll(fd, bytes.data() + PilotWireMessageCodec::HEADER_SIZE, payloadBytes)) {
        return false;
    }
    return PilotWireMessageCodec::decode(bytes.data(), bytes.size(), message);
}

bool isValidPilotRank(int rank) {
    return rank == Comm::SERVER0_RANK || rank == Comm::SERVER1_RANK || rank == Comm::CLIENT_RANK;
}

bool isServerSwitchRequest(const PilotMessage &message) {
    return Comm::isServerRank(message.senderRank) &&
           Comm::isServerRank(message.receiverRank) &&
           message.type == kVectorMessage &&
           !message.words.empty() &&
           message.words[0] == PilotPacket::REQUEST_MAGIC;
}

PilotMessage transformServerRequest(const PilotMessage &message) {
    PilotMessage out = message;
    out.receiverRank = message.senderRank == Comm::SERVER0_RANK
                           ? Comm::SERVER1_RANK : Comm::SERVER0_RANK;
    out.words = SoftwareBmtEngine::processRequest(message.senderRank, message.tag, message.words);
    return out;
}
}

void TcpSoftwareSwitch::run() {
    Log::i("TCP in-path BMT software switch started.");
    int listenFd = createServerSocket();
    std::array<int, 3> fdByRank{-1, -1, -1};

    while (fdByRank[Comm::SERVER0_RANK] < 0 || fdByRank[Comm::SERVER1_RANK] < 0 ||
           fdByRank[Comm::CLIENT_RANK] < 0) {
        int fd = accept(listenFd, nullptr, nullptr);
        if (fd < 0) {
            if (errno == EINTR) {
                continue;
            }
            closeFd(listenFd);
            throwSystemError("TCP software switch accept failed");
        }
        PilotMessage hello;
        if (!receiveMessage(fd, hello) || hello.type != kControlMessage || hello.tag != kHelloTag ||
            !isValidPilotRank(hello.senderRank)) {
            close(fd);
            continue;
        }
        fdByRank[static_cast<size_t>(hello.senderRank)] = fd;
    }

    std::mutex forwardMutex;
    auto worker = [&](int srcRank) {
        try {
            while (true) {
                PilotMessage message;
                if (!receiveMessage(fdByRank[static_cast<size_t>(srcRank)], message)) {
                    break;
                }
                if (message.receiverRank == Conf::IN_PATH_SWITCH_RANK) {
                    // The only message addressed to the switch: a server's
                    // BMT key. Its sender is the connection, not a header field.
                    if (message.tag == BmtKeyProvisioning::KEY_TAG &&
                        BmtKeyProvisioning::acceptAtSwitch(srcRank, message.words) ==
                        BmtKeyProvisioning::Accept::UNUSABLE) {
                        // Authentic but made for another switch key pair.
                        // This switch lives for one run: stop it instead of
                        // letting the run hang. Forged and duplicate key
                        // messages are only dropped.
                        Log::e("TCP software switch: stopping, server " + std::to_string(srcRank) +
                               " has no usable BMT key (check --switch_public_key / --switch_private_key).");
                        for (int fd: fdByRank) {
                            if (fd >= 0) shutdown(fd, SHUT_RDWR);
                        }
                        break;
                    }
                    continue;
                }
                // The sender is the connection, not a header field.
                if (message.senderRank != srcRank) {
                    continue;
                }
                PilotMessage out = message;
                if (Comm::isServerRank(message.senderRank) && Comm::isServerRank(message.receiverRank)) {
                    // Server <-> server traffic must be an authenticated request.
                    if (!isServerSwitchRequest(message)) {
                        Log::e("TCP software switch: dropped a server-to-server message that is not a request.");
                        continue;
                    }
                    try {
                        out = transformServerRequest(message);
                    } catch (const SoftwareBmtEngine::Rejected &e) {
                        Log::e(std::string("TCP software switch: dropped a request: ") + e.what());
                        continue;
                    }
                }
                if (!isValidPilotRank(out.receiverRank)) {
                    continue;
                }
                std::lock_guard<std::mutex> lock(forwardMutex);
                sendMessage(fdByRank[static_cast<size_t>(out.receiverRank)], out);
            }
        } catch (...) {
            // Peers may close while another worker is forwarding during shutdown.
        }
    };

    std::thread server0(worker, Comm::SERVER0_RANK);
    std::thread server1(worker, Comm::SERVER1_RANK);
    std::thread client(worker, Comm::CLIENT_RANK);
    server0.join();
    server1.join();
    client.join();

    for (int &fd: fdByRank) {
        closeFd(fd);
    }
    closeFd(listenFd);
    Log::i("TCP in-path BMT software switch stopped.");
}
