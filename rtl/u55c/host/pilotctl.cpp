// pilotctl -- control the pilot_sw kernel on the U55C.
//   pilotctl init  <xclbin>   load, RS-FEC on both CMACs, reset the core, write a
//                             fresh random seed, wait for the generator and links
//   pilotctl stats <xclbin>   print the switch and CMAC counters (no reprogram)
//   pilotctl reseed <xclbin>  reset the core and write a new seed
#include <xrt/xrt_device.h>
#include <experimental/xrt_ip.h>
#include <chrono>
#include <cstdio>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <string>
#include <thread>
using namespace std::chrono_literals;

static uint64_t r64(xrt::ip& ip, uint32_t a) { return ip.read_register(a) | ((uint64_t)ip.read_register(a + 4) << 32); }

static void reseed(xrt::ip& sw) {
    sw.write_register(0x30, 2);  // hold the core in reset
    std::this_thread::sleep_for(1ms);
    sw.write_register(0x30, 0);
    std::this_thread::sleep_for(1ms);
    uint32_t s[8];
    std::ifstream("/dev/urandom", std::ios::binary).read((char*)s, sizeof s);
    for (int i = 0; i < 8; i++) sw.write_register(0x10 + 4 * i, s[i]);
    sw.write_register(0x30, 1);
    for (int i = 0; i < 100; i++) {
        uint32_t f = sw.read_register(0x70);
        if ((f & 1) && (f & 4)) { printf("seeded: flags=0x%08x after %d ms\n", f, i * 10); return; }
        std::this_thread::sleep_for(10ms);
    }
    printf("WARNING: generator not ready, flags=0x%08x\n", sw.read_register(0x70));
}

static void stats(xrt::ip& sw, xrt::ip* c) {
    static const char* nm[15] = {"auth", "replay", "unprov", "oversize", "malformed", "runt", "pend_full", "dup",
                                 "last_seq_s0", "last_seq_s1", "resp_seq_s0", "resp_seq_s1", "flags", "fifo_cnt",
                                 "evictions"};
    for (int i = 0; i < 15; i++) printf("  %-12s %u%s", nm[i], sw.read_register(0x40 + 4 * i), i % 4 == 3 ? "\n" : "");
    uint32_t f = sw.read_register(0x70), q = sw.read_register(0x74);
    printf("\n  seeded=%u keys=%u tag_ready=%u pending=%u fifo_s0=%u fifo_s1=%u\n", f & 1, (f >> 1) & 1, (f >> 2) & 1,
           (f >> 8) & 0xFF, q & 0xFFF, (q >> 12) & 0xFFF);
    printf("  mode=%s (last request: %s) pend_timeout=%u ticks\n", sw.read_register(0x34) & 1 ? "compat" : "v2",
           (f >> 3) & 1 ? "compat" : "v2", sw.read_register(0x38) & 0xFFFF);
    printf("  rx0=%u rx1=%u tx0=%u tx1=%u wait0=%u wait1=%u client=%u\n", sw.read_register(0x80), sw.read_register(0x84),
           sw.read_register(0x88), sw.read_register(0x8C), sw.read_register(0x90), sw.read_register(0x94),
           sw.read_register(0x98));
    for (int i = 0; i < 2; i++) c[i].write_register(0x2B0, 1);
    for (int i = 0; i < 2; i++)
        printf("  cmac_%d: link=%u tx_pkts=%lu rx_pkts=%lu rx_bad_fcs=%lu\n", i, c[i].read_register(0x204) & 1,
               r64(c[i], 0x500), r64(c[i], 0x608), r64(c[i], 0x6C8));
}

int main(int argc, char** argv) {
    if (argc < 3) { fprintf(stderr, "usage: %s init|stats|reseed <xclbin> | mode <xclbin> compat|v2 |"
                                  " timeout <xclbin> <ticks of 2^14 cycles, 0 = off> | flush <xclbin>\n", argv[0]); return 2; }
    std::string cmd = argv[1];
    xrt::device dev(0);
    auto uuid = dev.load_xclbin(argv[2]);
    xrt::ip c[2] = {xrt::ip(dev, uuid, "cmac_0:{cmac_0}"), xrt::ip(dev, uuid, "cmac_1:{cmac_1}")};
    xrt::ip sw(dev, uuid, "pilot_sw:{pilot_sw}");
    uint32_t magic = sw.read_register(0xFC);
    if (magic != 0x50494C33) { fprintf(stderr, "bad magic 0x%08x\n", magic); return 1; }
    if (cmd == "init") {
        for (auto& ip : c) { ip.write_register(0x107C, 3); ip.write_register(0x1000, 7);
                             ip.write_register(0x4, 0xC0000000); ip.write_register(0x4, 0);
                             ip.write_register(0x90, 0); ip.write_register(0x0, 1); ip.write_register(0x0, 0); }
        reseed(sw);
        std::this_thread::sleep_for(10s);
        for (int i = 0; i < 2; i++) { c[i].read_register(0x204); }
    } else if (cmd == "reseed") reseed(sw);
    else if (cmd == "mode" && argc > 3) {
        std::string m = argv[3];
        if (m != "compat" && m != "v2") { fprintf(stderr, "mode: compat or v2\n"); return 2; }
        sw.write_register(0x34, m == "compat");
    } else if (cmd == "timeout" && argc > 3) sw.write_register(0x38, strtoul(argv[3], nullptr, 0) & 0xFFFF);
    else if (cmd == "flush") sw.write_register(0x3C, 1);
    else if (cmd != "stats") { fprintf(stderr, "unknown command %s\n", cmd.c_str()); return 2; }
    stats(sw, c);
}
