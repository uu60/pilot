
#ifndef ICOMM_H
#define ICOMM_H
#include <cstdint>
#include <atomic>
#include <string>
#include <vector>

#include "item/AbstractRequest.h"

class Comm {
public:
    static constexpr int SERVER0_RANK = 0;
    static constexpr int SERVER1_RANK = 1;
    static constexpr int CLIENT_RANK = 2;
    static constexpr int DEFAULT_SWITCH_RANK = 3;
    // Transport tag of in-path server traffic: one per (lane, round), so each
    // receive picks exactly its own message. The round is taken modulo
    // IN_PATH_ROUND_WINDOW here (the full round is in the authenticated
    // message); a lane never has that many messages in flight.
    static constexpr int TAG_SWITCH_LANE_BASE = 1 << 20;
    static constexpr int IN_PATH_ROUND_WINDOW = 4096;
    static int inPathTag(int lane, uint64_t round);

    inline static std::atomic_int64_t _totalTime = 0;

public:
    inline static Comm *impl = nullptr;

    virtual ~Comm() = default;

    static int rank();

    static void init(int argc, char **argv);

    static void finalize();

    // Server -> switch control message (the BMT key message). The switch is
    // rank Conf::IN_PATH_SWITCH_RANK; MPI needs a non-negative tag.
    static void sendToSwitch(const std::vector<int64_t> &words);

    static bool isServer();

    static bool isClient();

    static bool isServerRank(int rank);

    static int serverPeerRank();


    static void serverSend(const int64_t &source, int width, int tag);

    static void serverSend(const std::vector<int64_t> &source, int width, int tag);

    static void serverSend(const std::string &source, int tag);

    static void serverSend(const int64_t &source, int width);

    static void serverSend(const std::vector<int64_t> &source, int width);

    static void serverReceive(int64_t &source, int width, int tag);

    static void serverReceive(std::vector<int64_t> &source, int width, int tag);

    static void serverReceive(std::string &target, int tag);

    static void serverReceive(int64_t &source, int width);

    static void serverReceive(std::vector<int64_t> &source, int width);

    static void send(const int64_t &source, int width, int receiverRank, int tag);

    static void send(const std::vector<int64_t> &source, int width, int receiverRank, int tag);

    static void send(const std::string &source, int receiverRank, int tag);

    static void receive(int64_t &source, int width, int senderRank, int tag);

    static void receive(std::vector<int64_t> &source, int width, int senderRank, int tag);

    static void receive(std::string &target, int senderRank, int tag);

    static AbstractRequest *receiveAsync(int64_t &source, int width, int senderRank, int tag);

    static AbstractRequest *receiveAsync(std::vector<int64_t> &source, int count, int width, int senderRank, int tag);

    static AbstractRequest *receiveAsync(std::string &target, int length, int senderRank, int tag);

    static AbstractRequest *sendAsync(const std::vector<int64_t> &source, int width, int receiverRank, int tag);

    static AbstractRequest *sendAsync(const int64_t &source, int width, int receiverRank, int tag);

    static AbstractRequest *sendAsync(const std::string &source, int receiverRank, int tag);

    static AbstractRequest *serverSendAsync(const int64_t &source, int width, int tag);

    static AbstractRequest *serverSendAsync(const std::vector<int64_t> &source, int width, int tag);

    static AbstractRequest *serverSendAsync(const std::string &source, int tag);

    static AbstractRequest *serverSendAsync(const int64_t &source, int width);

    static AbstractRequest *serverSendAsync(const std::vector<int64_t> &source, int width);

    static AbstractRequest *serverReceiveAsync(int64_t &target, int width, int tag);

    static AbstractRequest *serverReceiveAsync(std::vector<int64_t> &target, int count, int width, int tag);

    static AbstractRequest *serverReceiveAsync(std::string &target, int length, int tag);

    static AbstractRequest *serverReceiveAsync(int64_t &target, int width);

    static AbstractRequest *serverReceiveAsync(std::vector<int64_t> &target, int count, int width);

    static void wait(AbstractRequest *request);

protected:
    virtual void serverSendImpl_(const int64_t &source, int width, int tag);

    virtual void serverSendImpl_(const std::vector<int64_t> &source, int width, int tag);

    virtual void serverSendImpl_(const std::string &source, int tag);

    virtual void serverReceiveImpl_(int64_t &source, int width, int tag);

    virtual void serverReceiveImpl_(std::vector<int64_t> &source, int width, int tag);

    virtual void serverReceiveImpl_(std::string &target, int tag);

    virtual AbstractRequest *serverSendAsyncImpl_(const int64_t &source, int width, int tag);

    virtual AbstractRequest *serverSendAsyncImpl_(const std::vector<int64_t> &source, int width, int tag);

    virtual AbstractRequest *serverSendAsyncImpl_(const std::string &source, int tag);

    virtual AbstractRequest *serverReceiveAsyncImpl_(int64_t &target, int width, int tag);

    virtual AbstractRequest *serverReceiveAsyncImpl_(std::vector<int64_t> &target, int count, int width, int tag);

    virtual AbstractRequest *serverReceiveAsyncImpl_(std::string &target, int length, int tag);

    virtual int rank_() = 0;

    virtual void init_(int argc, char **argv) = 0;

    virtual void finalize_() = 0;

    virtual bool isServer_() = 0;

    virtual bool isClient_() = 0;

    virtual void send_(const std::vector<int64_t> &source, int width, int receiverRank, int tag) = 0;

    virtual void send_(int64_t source, int width, int receiverRank, int tag) = 0;

    virtual void send_(const std::string &source, int receiverRank, int tag) = 0;

    virtual void receive_(int64_t &source, int width, int senderRank, int tag) = 0;

    virtual void receive_(std::vector<int64_t> &source, int width, int senderRank, int tag) = 0;

    virtual void receive_(std::string &target, int senderRank, int tag) = 0;

    virtual AbstractRequest *sendAsync_(const std::vector<int64_t> &source, int width, int receiverRank, int tag) = 0;

    virtual AbstractRequest *sendAsync_(const int64_t &source, int width, int receiverRank, int tag) = 0;

    virtual AbstractRequest *sendAsync_(const std::string &source, int receiverRank, int tag) = 0;

    virtual AbstractRequest *receiveAsync_(int64_t &source, int width, int senderRank, int tag) = 0;

    virtual AbstractRequest *receiveAsync_(std::vector<int64_t> &source, int count, int width, int senderRank, int tag)
    = 0;

    virtual AbstractRequest *receiveAsync_(std::string &target, int length, int senderRank, int tag) = 0;
};


#endif
