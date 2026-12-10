#include "comm/switch/MpiSoftwareSwitch.h"

#include "comm/Comm.h"
#include "comm/protocol/InPathBmtProtocol.h"
#include "comm/switch/SoftwareBmtEngine.h"
#include "comm/security/BmtKeyProvisioning.h"
#include "conf/Conf.h"
#include "utils/Log.h"

#include <cstdint>
#include <mpi.h>
#include <stdexcept>
#include <vector>

bool MpiSoftwareSwitch::isSwitchRank() {
    return InPathBmtProtocol::enabled() && Comm::rank() == Conf::IN_PATH_SWITCH_RANK;
}

void MpiSoftwareSwitch::sendShutdown() {
    if (!InPathBmtProtocol::shouldRouteServerTraffic()) {
        return;
    }
    std::vector<int64_t> stop{SHUTDOWN_MAGIC};
    MPI_Send(stop.data(), static_cast<int>(stop.size()), MPI_INT64_T,
             Conf::IN_PATH_SWITCH_RANK, CONTROL_TAG, MPI_COMM_WORLD);
}

void MpiSoftwareSwitch::run() {
    if (!isSwitchRank()) {
        return;
    }
    if (Conf::COMM_TYPE != Conf::MPI) {
        throw std::runtime_error("MPI software switch requires MPI communication.");
    }

    Log::i("MPI in-path BMT software switch started.");
    // This loop is single-threaded and encrypting for a server waits for that
    // server's key, so take both key messages before serving any request.
    {
        for (int server: {Comm::SERVER0_RANK, Comm::SERVER1_RANK}) {
            // MPI names the true source, so a key message that is not
            // accepted here is a configuration error (wrong identity or
            // switch key): stop instead of waiting forever.
            std::vector<int64_t> words(BmtKeyProvisioning::MESSAGE_WORDS);
            MPI_Status keyStatus{};
            MPI_Recv(words.data(), static_cast<int>(words.size()), MPI_INT64_T, server,
                     BmtKeyProvisioning::MPI_KEY_TAG, MPI_COMM_WORLD, &keyStatus);
            int count = 0;
            MPI_Get_count(&keyStatus, MPI_INT64_T, &count);
            words.resize(static_cast<size_t>(count));
            if (BmtKeyProvisioning::acceptAtSwitch(server, words) != BmtKeyProvisioning::Accept::INSTALLED) {
                throw std::runtime_error("MPI software switch: server " + std::to_string(server) +
                                         " sent no usable BMT key (check --identity_key_dir and the switch keys).");
            }
        }
    }
    int shutdowns = 0;
    while (shutdowns < 2) {
        MPI_Status status{};
        MPI_Probe(MPI_ANY_SOURCE, MPI_ANY_TAG, MPI_COMM_WORLD, &status);
        int count = 0;
        MPI_Get_count(&status, MPI_INT64_T, &count);
        std::vector<int64_t> request(count);
        MPI_Recv(request.data(), count, MPI_INT64_T, status.MPI_SOURCE, status.MPI_TAG,
                 MPI_COMM_WORLD, MPI_STATUS_IGNORE);

        if (status.MPI_TAG == CONTROL_TAG && request.size() == 1 && request[0] == SHUTDOWN_MAGIC) {
            ++shutdowns;
            continue;
        }
        if (status.MPI_TAG == BmtKeyProvisioning::MPI_KEY_TAG) {
            BmtKeyProvisioning::acceptAtSwitch(status.MPI_SOURCE, request);
            continue;
        }

        const int dstRank = status.MPI_SOURCE == Comm::SERVER0_RANK
                                ? Comm::SERVER1_RANK : Comm::SERVER0_RANK;
        if (!Comm::isServerRank(status.MPI_SOURCE)) {
            continue;
        }
        std::vector<int64_t> envelope;
        try {
            envelope = SoftwareBmtEngine::processRequest(status.MPI_SOURCE, status.MPI_TAG, request);
        } catch (const SoftwareBmtEngine::Rejected &e) {
            Log::e(std::string("MPI software switch: dropped a request: ") + e.what());
            continue;
        }
        MPI_Send(envelope.data(), static_cast<int>(envelope.size()), MPI_INT64_T,
                 dstRank, status.MPI_TAG, MPI_COMM_WORLD);
    }
    Log::i("MPI in-path BMT software switch stopped.");
}
