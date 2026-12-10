#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <stdexcept>
#include <memory>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/crypto.h>
#include <string>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>

namespace {
std::string getValueArg(int argc, char **argv, const std::string &name, const std::string &fallback) {
    const std::string prefix = "--" + name + "=";
    for (int i = 1; i < argc; ++i) {
        const std::string arg(argv[i]);
        if (arg.rfind(prefix, 0) == 0) {
            return arg.substr(prefix.size());
        }
    }
    return fallback;
}

bool hasPrefix(const std::string &arg, const std::string &name) {
    return arg.rfind("--" + name + "=", 0) == 0;
}

bool hasArg(int argc, char **argv, const std::string &name) {
    for (int i = 1; i < argc; ++i) {
        if (hasPrefix(argv[i], name)) {
            return true;
        }
    }
    return false;
}

bool isSimulatorMode(int argc, char **argv) {
    return getValueArg(argc, argv, "simulation_level", "software") == "simulator";
}

int getIntArg(int argc, char **argv, const std::string &name, int fallback) {
    const auto value = getValueArg(argc, argv, name, "");
    if (value.empty()) {
        return fallback;
    }
    return std::stoi(value);
}

std::vector<std::string> makeArgs(int argc, char **argv, const std::string &program, const std::string &role) {
    std::vector<std::string> args;
    args.push_back(program);
    args.push_back(isSimulatorMode(argc, argv) ? "--comm=l2" : "--comm=tcp");
    args.push_back("--role=" + role);
    if (!hasArg(argc, argv, "simulation_level")) {
        args.push_back("--simulation_level=software");
    }

    for (int i = 1; i < argc; ++i) {
        const std::string arg(argv[i]);
        if (hasPrefix(arg, "program") || hasPrefix(arg, "comm") || hasPrefix(arg, "role") || hasPrefix(arg, "rank")) {
            continue;
        }
        args.push_back(arg);
    }
    return args;
}

// Software mode runs its own switch: give it a fresh X25519 key pair and
// fresh server identity keys for this launch, in a private temporary
// directory, unless key files were given. Returns the directory ("" if none
// was made).
const char *const kKeyFiles[] = {"switch_x25519.pem", "switch_x25519_pub.pem",
                                 "server0_identity.key", "server1_identity.key"};

std::string makeLaunchKeys(bool switchPair, bool identities, std::vector<std::string> &extraArgs) {
    if (!switchPair && !identities) return "";
    char dirTemplate[] = "/tmp/pilot-keys-XXXXXX";
    if (mkdtemp(dirTemplate) == nullptr) throw std::runtime_error("mkdtemp failed");
    const std::string dir(dirTemplate);
    if (switchPair) {
        std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> key(EVP_PKEY_Q_keygen(nullptr, nullptr, "X25519"),
                                                                EVP_PKEY_free);
        if (!key) throw std::runtime_error("X25519 key generation failed");
        const std::string priv = dir + "/" + kKeyFiles[0], pub = dir + "/" + kKeyFiles[1];
        std::unique_ptr<FILE, decltype(&fclose)> fp(fopen(priv.c_str(), "w"), fclose);
        std::unique_ptr<FILE, decltype(&fclose)> fq(fopen(pub.c_str(), "w"), fclose);
        if (!fp || !fq || PEM_write_PrivateKey(fp.get(), key.get(), nullptr, nullptr, 0, nullptr, nullptr) != 1 ||
            PEM_write_PUBKEY(fq.get(), key.get()) != 1) {
            throw std::runtime_error("writing the switch key pair failed");
        }
        extraArgs.push_back("--switch_private_key=" + priv);
        extraArgs.push_back("--switch_public_key=" + pub);
    }
    if (identities) {
        for (int rank: {0, 1}) {
            unsigned char raw[32];
            if (RAND_bytes(raw, sizeof(raw)) != 1) throw std::runtime_error("RAND_bytes failed");
            const std::string path = dir + "/" + kKeyFiles[2 + rank];
            std::unique_ptr<FILE, decltype(&fclose)> f(fopen(path.c_str(), "w"), fclose);
            if (!f) throw std::runtime_error("writing an identity key failed");
            for (unsigned char b: raw) fprintf(f.get(), "%02x", b);
            fprintf(f.get(), "\n");
            OPENSSL_cleanse(raw, sizeof(raw));
        }
        extraArgs.push_back("--identity_key_dir=" + dir);
    }
    return dir;
}

void removeLaunchKeys(const std::string &dir) {
    if (dir.empty()) return;
    for (const char *name: kKeyFiles) unlink((dir + "/" + name).c_str());
    rmdir(dir.c_str());
}

pid_t spawnRole(const std::vector<std::string> &args) {
    pid_t pid = fork();
    if (pid < 0) {
        std::cerr << "fork failed: " << std::strerror(errno) << '\n';
        return -1;
    }
    if (pid == 0) {
        std::vector<char *> execArgs;
        execArgs.reserve(args.size() + 1);
        for (const auto &arg: args) {
            execArgs.push_back(const_cast<char *>(arg.c_str()));
        }
        execArgs.push_back(nullptr);
        execv(execArgs[0], execArgs.data());
        std::cerr << "exec failed for " << execArgs[0] << ": " << std::strerror(errno) << '\n';
        _exit(127);
    }
    return pid;
}
}

int main(int argc, char **argv) {
    const auto program = getValueArg(argc, argv, "program", "build/db/benchmark/pilot_db_sort");
    const bool simulatorMode = isSimulatorMode(argc, argv);
    const int simulatorStartupDelayMs = getIntArg(argc, argv, "simulator_startup_delay_ms", 500);
    const std::vector<std::string> roles = isSimulatorMode(argc, argv)
                                               ? std::vector<std::string>{"server0", "server1", "client"}
                                               : std::vector<std::string>{"switch", "server0", "server1", "client"};
    std::vector<pid_t> pids;
    pids.reserve(roles.size());

    std::vector<std::string> keyArgs;
    std::string keyDir;
    if (!simulatorMode) {
        try {
            keyDir = makeLaunchKeys(!hasArg(argc, argv, "switch_private_key") &&
                                    !hasArg(argc, argv, "switch_public_key"),
                                    !hasArg(argc, argv, "identity_key_dir"), keyArgs);
        } catch (const std::exception &e) {
            std::cerr << "launch keys: " << e.what() << '\n';
            return EXIT_FAILURE;
        }
    }

    for (const auto &role: roles) {
        auto args = makeArgs(argc, argv, program, role);
        args.insert(args.end(), keyArgs.begin(), keyArgs.end());
        pid_t pid = spawnRole(args);
        if (pid < 0) {
            removeLaunchKeys(keyDir);
            return EXIT_FAILURE;
        }
        pids.push_back(pid);
        if (role == "switch") {
            usleep(200000);
        }
        if (simulatorMode && role == "server1" && simulatorStartupDelayMs > 0) {
            usleep(static_cast<useconds_t>(simulatorStartupDelayMs) * 1000);
        }
    }

    int exitCode = 0;
    for (pid_t pid: pids) {
        int status = 0;
        if (waitpid(pid, &status, 0) < 0) {
            std::cerr << "waitpid failed: " << std::strerror(errno) << '\n';
            exitCode = 1;
            continue;
        }
        if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
            exitCode = 1;
        }
    }
    removeLaunchKeys(keyDir);
    return exitCode;
}
