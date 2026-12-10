#!/usr/bin/env python3
"""hwtest.py -- PILOT switch on the U55C, end to end with the two real servers.

Runs on gputee (server 0, QSFP0, ens3f0np0); drives sev-cxl (server 1, QSFP1,
enp129s0f0np0) over ssh. Both ends use rawio (cap_net_raw). Keys are the RTL
placeholder parameters (pilot_switch_top AES_KEY_S0/1, MAC_KEY_S0/1).

  python3 hwtest.py fwd        plain frames (EtherType 0x88B6, receiver rank in
                               bytes 24..25) both ways, 60..MAXLEN bytes, byte-exact
  python3 hwtest.py bmt [N]    N lanes (default 32): each server sends one
                               request per lane (tag 10000+lane) to the other;
                               verify RTAG/RSEQ, decrypt, pair by (lane, tag),
                               check c = a & b; also replay and wrong-key frames
  python3 hwtest.py rate [N]   N request pairs as fast as possible (throughput)
  python3 hwtest.py compat [N] software-compatible mode ("pilotctl mode compat"
                               first): N lanes of v1 PilotPacket requests as the
                               C++ runtime sends them; every response must equal
                               PilotPacket::encodeEnvelope byte for byte, every
                               entry must pass BmtCrypto::decrypt (AES-GCM, AAD),
                               triples c = a & b; a duplicate is dropped
Run "pilotctl reseed" before bmt after any earlier run: SEQ restarts at 1 here.
"""
import os, queue, random, struct, subprocess, sys, threading, time
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../../../rtl_sim"))
import protocol_v2 as P
os.environ.setdefault("BUNDLE", "24")
import compat_ref as C
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

RAWIO = os.path.expanduser("~/pilot_hw/rawio")
IF0, IF1 = "ens3f0np0", "enp129s0f0np0"
AES = [bytes(range(0, 16)), bytes(range(16, 32))]
MAC = [bytes(range(32, 64)), bytes(range(64, 96))]
MAXLEN = int(os.environ.get("MAXLEN", "1514"))   # standard MTU: the DPUs drop longer frames
BUNDLE = int(os.environ.get("BUNDLE", "24"))      # pilot_sw_krnl: BMT_BUNDLE_SIZE 24, MAX_RESP_BYTES 1514
MAXP = (1514 - 118 - 52 * BUNDLE) // 8            # = 18 payload words

class End:
    def __init__(self, cmd, name):
        self.name, self.q = name, queue.Queue()
        self.p = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                  text=True, bufsize=1)
        threading.Thread(target=self._rd, daemon=True).start()
        line = self.p.stderr.readline()
        if "ready" not in line:
            raise SystemExit(f"{name}: rawio failed: {line.strip()} {self.p.stderr.read()}")
    def _rd(self):
        for line in self.p.stdout:
            self.q.put(bytes.fromhex(line.strip())); self.t_last = time.time()
    def send(self, fr):
        self.p.stdin.write(fr.hex() + "\n"); self.p.stdin.flush()
    def recv(self, n, timeout=5.0):
        out, end = [], time.time() + timeout
        while len(out) < n:
            try: out.append(self.q.get(timeout=max(0.01, end - time.time())))
            except queue.Empty: break
        return out
    def drain(self, t=0.5):
        return self.recv(1 << 30, t)
    def close(self):
        self.p.stdin.close(); self.p.terminate()

def ends():
    e0 = End(["taskset", "-c", "3", RAWIO, IF0], "server0/gputee")   # one CPU: one TX queue, no reordering
    e1 = End(["ssh", "-T", "sev-cxl", "taskset", "-c", "3", RAWIO, IF1], "server1/sev-cxl")
    time.sleep(0.3); e0.drain(0.2); e1.drain(0.2)
    return e0, e1

def plain(rank_to, n):
    """n-byte frame (no FCS): EtherType 0x88B6, receiver rank at bytes 24..25."""
    body = bytes(random.getrandbits(8) for _ in range(n - 16))
    f = (P.mac_for_rank(rank_to) + bytes.fromhex("02fefefefe00") + b"\x88\xb6"
         + body[:10] + struct.pack(">H", rank_to) + body[10:])
    assert len(f) == n
    return f

def fwd():
    e = ends(); bad = 0
    sizes = [60, 61, 64, 65, 127, 128, 129, 1000, 1500, MAXLEN] + [random.randint(60, MAXLEN) for _ in range(40)]
    for src in (0, 1):
        sent = [plain(1 - src, n) for n in sizes]
        t0 = time.time()
        for f in sent: e[src].send(f)
        got = e[1 - src].recv(len(sent), 10)
        dt = time.time() - t0
        miss = [i for i, f in enumerate(sent) if f not in got]
        print(f"{src}->{1 - src}: sent {len(sent)} received {len(got)} missing/corrupt {len(miss)} ({dt:.2f}s)")
        print("   missing sizes", sorted(len(sent[i]) for i in miss)); print("   got sizes", sorted(map(len, got)))
        bad += len(miss) + abs(len(got) - len(sent))
    for x in e: x.close()
    print("PASS" if bad == 0 else "FAIL"); return bad == 0

def mk_servers():
    s = [P.Server(i, AES[i], MAC[i]) for i in (0, 1)]
    return s

def bmt(nlanes=32):
    e = ends(); s = mk_servers(); bad = []
    def chk(c, m):
        if not c: bad.append(m); print("FAIL:", m)
    lanes = list(range(nlanes))
    want, got = {}, {0: [], 1: []}
    t0 = time.time()
    for ln in lanes:                      # interleave: s0 of lane k, s1 of lane k-1 ...
        cnt = random.randint(1, BUNDLE) if ln % 5 else 0
        pl = [random.getrandbits(64) for _ in range(MAXP if ln % 7 == 3 else random.randint(0, MAXP))]
        for i in (0, 1):
            fr = s[i].request(1 - i, 10000 + ln, ln, cnt, pl if i == 0 else pl[::-1])
            want[(ln, 1 - i)] = (cnt, pl if i == 0 else pl[::-1])
            e[i].send(fr)
            if i == 1 and ln % 8 == 7:     # at most 8 lanes in flight (PEND_SLOTS 16)
                for d in (0, 1): got[d] += e[d].recv(ln + 1 - len(got[d]), 5)
    got[0] += e[0].recv(nlanes - len(got[0]), 10)
    got[1] += e[1].recv(nlanes - len(got[1]), 10)
    dt = time.time() - t0
    shares = {}
    for dst in (0, 1):
        chk(len(got[dst]) == nlanes, f"server {dst}: {len(got[dst])} responses, expected {nlanes}")
        for fr in got[dst]:
            tag = struct.unpack(">I", fr[26:30])[0]; ln = struct.unpack(">Q", fr[94:102])[0]
            out = s[dst].on_response(fr)
            chk(out is not None, f"server {dst} lane {ln}: rejected {s[dst].rejects}")
            cnt, pl = want.get((ln, dst), (None, None))
            chk(tag == 10000 + ln, f"lane {ln}: tag {tag}")
            psz = struct.unpack(">Q", fr[54:62])[0]
            chk(pl is not None and fr[102:102 + 8 * psz] == b"".join(struct.pack(">Q", w) for w in pl), f"lane {ln}: payload")
            if out is not None: shares[(ln, dst)] = out; chk(len(out) == cnt, f"lane {ln} dst {dst}: {len(out)} triples, asked {cnt}")
    npair = 0
    for ln in lanes:
        a_, b_ = shares.get((ln, 0), []), shares.get((ln, 1), [])
        chk(len(a_) == len(b_), f"lane {ln}: {len(a_)} vs {len(b_)} shares")
        for (a0, b0, c0), (a1, b1, c1) in zip(a_, b_):
            chk((c0 ^ c1) == (a0 ^ a1) & (b0 ^ b1), f"lane {ln}: c != a & b"); npair += 1
    # negative cases: replay of the last s0 request; wrong MAC key; both must vanish
    s0b = P.Server(0, AES[0], MAC[1]); s0b.seq = s[0].seq
    e[0].send(s0b.request(1, 9, 99, 4, []))
    fake = s[0].request(1, 10000 + 99, 99, 4, [1])   # sent twice: the second is a replay
    e[0].send(fake); e[0].send(fake)
    big = s[0].request(1, 10000 + 98, 98, 4, list(range(MAXP + 1)))   # response would exceed 1514 B
    e[0].send(big)
    r1 = e[1].recv(3, 2)
    chk(len(r1) == 1, f"negatives: {len(r1)} frames reached server 1, expected 1 (the first copy only)")
    chk(all(len(f) <= 1514 for d in (0, 1) for f in got[d]), "a response longer than 1514 bytes")
    print(f"{2 * nlanes} requests, {len(got[0]) + len(got[1])} responses in {dt:.3f}s; {npair} triples with c = a & b")
    for x in e: x.close()
    print("PASS" if not bad else f"FAIL ({len(bad)})"); return not bad

def rate(n=2000):
    """n lanes; both halves of each lane sent from gputee back to back (the switch
    authenticates the sender rank by its MAC key, not by the port), so at most one
    pairing slot is busy. Responses go to both servers. Host-bound (Python + pipe)."""
    e = ends(); s = mk_servers()
    frs = []
    for k in range(n):
        ln = k % 1000
        for i in (0, 1):
            f = s[i].request(1 - i, 10000 + ln, ln, BUNDLE, [])
            # source MAC of gputee for both halves: the Ethernet header is not
            # MAC'd, and a source MAC of :01 sent from gputee would teach the
            # DPU's L2 bridge that :01 lives on gputee's host side (frames to
            # :01 would then never reach the uplink until the entry ages out)
            frs.append(P.mac_for_rank(3) + P.mac_for_rank(0) + f[12:])   # to the switch (:03), from gputee (:00)
    got = [[], []]
    rd = [threading.Thread(target=lambda i=i: got.__setitem__(i, e[i].recv(n, 30))) for i in (0, 1)]
    for t in rd: t.start()
    t0 = time.time()
    for f in frs: e[0].send(f)
    print(f"sent {len(frs)} requests in {time.time() - t0:.2f}s")
    for t in rd: t.join()
    t_send = time.time() - t0 if False else None
    dt = max(1e-9, max(getattr(x, "t_last", t0) for x in e) - t0)   # to the last response
    tot = len(got[0]) + len(got[1])
    print(f"{2 * n} requests -> {tot} responses in {dt:.2f}s ({tot / dt:.0f} resp/s, {tot * BUNDLE / dt:.0f} triples/s)")
    bad = 0
    for d in (0, 1):
        for f in got[d]:
            if s[d].on_response(f) is None: bad += 1
    print(f"rejected by the servers: {bad} {s[0].rejects} {s[1].rejects}")
    for x in e: x.close()
    return tot == 2 * n and bad == 0

def compat(nlanes=32):
    """v1 requests (runtime/comm L2Comm + InPathBmtProtocol); both servers
    send one request per lane, same count, their own payload."""
    e = ends(); bad = []
    def chk(c, m):
        if not c: bad.append(m); print("FAIL:", m)
    want, got = {}, {0: [], 1: []}
    t0 = time.time()
    for ln in range(nlanes):
        cnt = random.randint(1, BUNDLE) if ln % 5 else 0
        for i in (0, 1):
            pl = [random.getrandbits(64) for _ in range(MAXP if ln % 7 == 3 else random.randint(0, MAXP))]
            want[(ln, 1 - i)] = (i, cnt, pl)          # the response to i's request goes to 1 - i
            e[i].send(C.request(i, ln, cnt, pl))
        if ln % 8 == 7:                                # at most 8 lanes in flight (PEND_SLOTS 16)
            for d in (0, 1): got[d] += e[d].recv(ln + 1 - len(got[d]), 5)
    for d in (0, 1): got[d] += e[d].recv(nlanes - len(got[d]), 10)
    dt = time.time() - t0
    shares = {}
    for dst in (0, 1):
        chk(len(got[dst]) == nlanes, f"server {dst}: {len(got[dst])} responses, expected {nlanes}")
        for fr in got[dst]:
            if len(fr) < 102:
                chk(False, f"server {dst}: short frame {len(fr)}"); continue
            ln = struct.unpack(">Q", fr[94:102])[0]
            if (ln, dst) not in want:
                chk(False, f"server {dst}: unexpected lane {ln}"); continue
            src, cnt, pl = want.pop((ln, dst))
            tag = C.LANE_TAG_BASE + ln
            off = 14 + 32 + 8 * (7 + len(pl))
            ents = [fr[off + 52 * k: off + 52 * (k + 1)] for k in range(min(cnt, BUNDLE))]
            exp = C.envelope(src, dst, tag, ln, pl, ents)
            chk(fr == exp, f"lane {ln} -> {dst}: not PilotPacket::encodeEnvelope "
                           f"({len(fr)} vs {len(exp)} bytes, first difference at "
                           f"{next((i for i in range(min(len(fr), len(exp))) if fr[i] != exp[i]), -1)})")
            out = []
            for k, en in enumerate(ents):
                try:
                    pt = AESGCM(C.KEYS[dst]).decrypt(en[:12], en[12:], C.aad(dst, ln, tag, k, pl))
                    out.append(struct.unpack(">QQQ", pt))
                except Exception:
                    chk(False, f"lane {ln} -> {dst}: entry {k} fails BmtCrypto::decrypt")
            shares[(ln, dst)] = out
    npair = 0
    for ln in range(nlanes):
        a_, b_ = shares.get((ln, 0), []), shares.get((ln, 1), [])
        chk(len(a_) == len(b_), f"lane {ln}: {len(a_)} vs {len(b_)} shares")
        for (a0, b0, c0), (a1, b1, c1) in zip(a_, b_):
            chk((c0 ^ c1) == (a0 ^ a1) & (b0 ^ b1), f"lane {ln}: c != a & b"); npair += 1
    # a request repeated while its first copy is pending: the switch drops the
    # copy (the software engine would serve it again; deliberate difference).
    # The lane stays pending: "pilotctl flush" clears it.
    dupl = C.request(0, 999, 4, [7])
    e[0].send(dupl); e[0].send(dupl)
    r1 = e[1].recv(3, 2)
    chk(len(r1) == 1, f"duplicate: {len(r1)} frames reached server 1, expected 1")
    chk(all(len(f) <= 1514 for d in (0, 1) for f in got[d]), "a response longer than 1514 bytes")
    print(f"{2 * nlanes} requests, {len(got[0]) + len(got[1])} responses in {dt:.3f}s; "
          f"{sum(map(len, shares.values()))} entries decrypt; {npair} triples with c = a & b")
    for x in e: x.close()
    print("PASS" if not bad else f"FAIL ({len(bad)})"); return not bad

if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else "bmt"
    arg = int(sys.argv[2]) if len(sys.argv) > 2 else None
    ok = {"fwd": fwd, "bmt": lambda: bmt(arg or 32), "rate": lambda: rate(arg or 2000),
          "compat": lambda: compat(arg or 32)}[cmd]()
    sys.exit(0 if ok in (True, None) else 1)
