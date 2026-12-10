// rawio IFACE -- raw L2 pipe for the PILOT hardware test (needs cap_net_raw).
// stdin : one frame per line, hex (dst MAC first, no FCS) -> sent on IFACE
// stdout: every received frame with EtherType 0x88B5, or whose bytes 12..13
//         are 0x88B6 (plain forwarding test), one per line, hex
// The interface is put in promiscuous mode for this socket only (the PILOT
// destination MACs 02:50:49:4C:4F:xx are not the NIC's own).
#include <arpa/inet.h>
#include <errno.h>
#include <linux/if_packet.h>
#include <net/ethernet.h>
#include <net/if.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static int hexval(int c) { return c <= '9' ? c - '0' : (c | 32) - 'a' + 10; }

int main(int argc, char** argv) {
    if (argc != 2) { fprintf(stderr, "usage: rawio IFACE\n"); return 2; }
    int s = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
    if (s < 0) { perror("socket (needs cap_net_raw)"); return 1; }
    int ifi = if_nametoindex(argv[1]);
    if (!ifi) { perror("if_nametoindex"); return 1; }
    struct sockaddr_ll a = {0};
    a.sll_family = AF_PACKET; a.sll_protocol = htons(ETH_P_ALL); a.sll_ifindex = ifi; a.sll_halen = 6;
    if (bind(s, (struct sockaddr*)&a, sizeof a) < 0) { perror("bind"); return 1; }
    struct packet_mreq m = {0};
    m.mr_ifindex = ifi; m.mr_type = PACKET_MR_PROMISC;
    if (setsockopt(s, SOL_PACKET, PACKET_ADD_MEMBERSHIP, &m, sizeof m) < 0) perror("promisc");
    int big = 8 << 20;
    setsockopt(s, SOL_SOCKET, SO_RCVBUF, &big, sizeof big);
    setvbuf(stdout, NULL, _IOLBF, 0);
    fprintf(stderr, "rawio ready on %s\n", argv[1]);
    static char line[2 * 16384 + 4];
    static unsigned char buf[16384];
    struct pollfd p[2] = {{0, POLLIN, 0}, {s, POLLIN, 0}};
    int in_open = 1;
    for (;;) {
        if (poll(p, 2, -1) < 0) { if (errno == EINTR) continue; break; }
        if (p[1].revents & POLLIN) {
            struct sockaddr_ll from; socklen_t fl = sizeof from;
            ssize_t n = recvfrom(s, buf, sizeof buf, 0, (struct sockaddr*)&from, &fl);
            if (n >= 14 && from.sll_pkttype != PACKET_OUTGOING &&
                ((buf[12] == 0x88 && buf[13] == 0xB5) || (buf[12] == 0x88 && buf[13] == 0xB6))) {
                for (ssize_t i = 0; i < n; i++) printf("%02x", buf[i]);
                putchar('\n');
            }
        }
        if (in_open && (p[0].revents & (POLLIN | POLLHUP))) {
            if (!fgets(line, sizeof line, stdin)) { in_open = 0; p[0].fd = -1; continue; }
            size_t L = strcspn(line, "\r\n"), n = L / 2;
            if (n == 0) continue;
            for (size_t i = 0; i < n; i++) buf[i] = hexval(line[2 * i]) << 4 | hexval(line[2 * i + 1]);
            if (sendto(s, buf, n, 0, (struct sockaddr*)&a, sizeof a) != (ssize_t)n) perror("sendto");
        }
    }
    return 0;
}
