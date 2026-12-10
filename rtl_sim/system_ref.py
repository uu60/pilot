#!/usr/bin/env python3
"""system_ref.py -- the two servers, modelled in Python, for tb_system.sv.

Each server knows only its own X25519 private key d_i, the switch's PUBLIC key
Q_sw and the boot nonce. It never sees d_sw or the keys the switch derived.

  python3 system_ref.py gen     writes system_frames.vh for tb_system.sv:
                                Q_0, Q_1, nonce (written to the switch's key
                                port), the server-derived keys (the testbench
                                compares them with what the switch derived),
                                and the request frames.
  python3 system_ref.py check   verifies responses.txt as the servers would:
      - RTAG = GCM-SIV tag (K_rsp_dst, PH || bytes 14..L-1) (PROTOCOL_v2 3.1); RSEQ = 1, 2, ...
      - header: ranks, echoed request tag and lane, payload copied, length
      - every real triple entry decrypts and authenticates (AES-128-GCM, the
        destination's enc key) and does NOT decrypt with the other server's
        key; padding entries are all zero; no IV repeats under a key
      - pairing as the software switch (SoftwareBmtEngine): the two responses
        of one (lane, tag) carry the two halves of the same triples, entry k
        with entry k: (a0 ^ a1) & (b0 ^ b1) == c0 ^ c1
Key derivation (server side, independent of the switch):
      S_i = X25519(d_i, Q_sw)
      enc_i, mac_i = HKDF(salt=nonce, ikm=S_i, "pilot-bmt-enc/req-mac-s<i>"||Q_sw||Q_i)
x25519_ref, hkdf_ref, auth_ref, gcm_ref: PYTHONPATH=../x25519:../hkdf:../auth_sim
"""
import hmac, hashlib, random, struct, sys
import x25519_ref as X
import hkdf_ref as H
from auth_ref import build_request
from gcm_ref import gcm_decrypt
import protocol_v2 as PV2               # v2 tags (PROTOCOL_v2.md 3.1)

NINE = (9).to_bytes(32, "little")
# The switch's PUBLIC key: pilot_keyprov's default Q_SW parameter (placeholder
# pair, RFC 7748 6.1 "Alice"). The servers are given this value, nothing else.
Q_SW = bytes.fromhex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
import os
BUNDLE = int(os.environ.get("BUNDLE", "64"))  # BMT_BUNDLE_SIZE (run_system.sh BUNDLE=24 ...)
ENTRY, REAL = 52, min(8, BUNDLE)          # bytes per entry, bmt_count asked

class Server:
    def __init__(self, i, d):
        self.i, self.d = i, d
        self.Q = X.x25519(d, NINE)
    def derive(self, nonce):
        S = X.x25519(self.d, Q_SW)
        self.enc, self.mac = H.derive(self.i, S, nonce, Q_SW, self.Q)

rng = random.Random(0x5359)              # "SY"
srv = [Server(0, rng.randbytes(32)), Server(1, rng.randbytes(32))]
nonce = rng.randbytes(32)
for s in srv:
    s.derive(nonce)
assert srv[0].enc != srv[1].enc

PL = [0x0123456789abcdef, 0xfedcba9876543210, 0x5555aaaa5555aaaa]
WRONG_KEY = hashlib.sha256(b"not a provisioned key").digest()

# (port, frame, expect, note, lane, payload words)
#   expect: out / replay / auth / unprov / dup / full
# Pairing is by (lane, tag), as in the software switch. Lanes 3 and 4 are
# served in OPPOSITE orders by the two servers (server 0: lane 3 then 4,
# server 1: lane 4 then 3) -- the case v2's FIFO-order pairing got wrong.
def frames():
    s0, s1 = srv
    return [
        (0, build_request(0, 1, 0xE0, 3, REAL, PL[:2], 1, s0.mac), "unprov",
             "server0 request before provisioning", 3, PL[:2]),
        # ---- after provisioning ----
        (0, build_request(0, 1, 0xA1, 3, REAL, PL[:2], 1, s0.mac), "out",
             "server0 seq1 lane3/A1: first of the pair -> server1, s0 half parked", 3, PL[:2]),
        (1, build_request(1, 0, 0xB1, 4, REAL, PL[:3], 1, s1.mac), "out",
             "server1 seq1 lane4/B1: first of the pair -> server0, s1 half parked", 4, PL[:3]),
        (0, build_request(0, 1, 0xA2, 3, REAL, PL[:1], 2, WRONG_KEY), "auth",
             "server0 seq2 with a wrong MAC key", 3, PL[:1]),
        (1, build_request(1, 0, 0xA1, 3, REAL, [], 2, s1.mac), "out",
             "server1 seq2 lane3/A1: second -> server0 gets the parked s0 half", 3, []),
        (0, build_request(0, 1, 0xB1, 4, REAL, PL[:1], 2, s0.mac), "out",
             "server0 seq2 lane4/B1: second -> server1 gets the parked s1 half", 4, PL[:1]),
        (0, build_request(0, 1, 0xA1, 3, REAL, PL[:2], 1, s0.mac), "replay",
             "replay of server0 seq1", 3, PL[:2]),
        (0, build_request(0, 1, 0xC1, 5, REAL, PL[:1], 3, s0.mac), "out",
             "server0 seq3 lane5/C1: first of a pair whose second never comes", 5, PL[:1]),
        (0, build_request(0, 1, 0xC1, 5, REAL, PL[:1], 4, s0.mac), "dup",
             "server0 seq4 lane5/C1 again while its first is pending", 5, PL[:1]),
        (0, build_request(0, 1, 0xD1, 6, 0, PL[:2], 4, s0.mac), "out",
             "server0 seq4 bmt_count 0: plain e/f, no triples, no slot", 6, PL[:2]),
        # ---- the SEQ window: frames reordered on the link are served once ----
        (1, build_request(1, 0, 0xD2, 6, 0, PL[:1], 4, s1.mac), "out",
             "server1 seq4 (seq3 delayed on the link)", 6, PL[:1]),
        (1, build_request(1, 0, 0xD3, 6, 0, PL[:2], 3, s1.mac), "out",
             "server1 seq3 after seq4: inside the window, served", 6, PL[:2]),
        (1, build_request(1, 0, 0xD3, 6, 0, PL[:2], 3, s1.mac), "replay",
             "server1 seq3 again: replay", 6, PL[:2]),
    ]

def gen():
    fr = frames()
    hx = lambda b: b.hex()
    with open("system_frames.vh", "w") as f:
        f.write("// generated by system_ref.py gen\n")
        f.write(f"localparam [255:0] V_Q0 = 256'h{hx(srv[0].Q)};\n")
        f.write(f"localparam [255:0] V_Q1 = 256'h{hx(srv[1].Q)};\n")
        f.write(f"localparam [255:0] V_NONCE = 256'h{hx(nonce)};\n")
        f.write(f"localparam [127:0] V_ENC0 = 128'h{hx(srv[0].enc)};\n")
        f.write(f"localparam [127:0] V_ENC1 = 128'h{hx(srv[1].enc)};\n")
        f.write(f"localparam [255:0] V_MAC0 = 256'h{hx(srv[0].mac)};\n")
        f.write(f"localparam [255:0] V_MAC1 = 256'h{hx(srv[1].mac)};\n")
        f.write(f"localparam integer NF = {len(fr)};\n")
        f.write("task load_frames;\n  begin\n")
        code = {"out": 0, "replay": 1, "auth": 2, "unprov": 4, "dup": 5, "full": 6}
        for i, (port, b, exp, note, _, _) in enumerate(fr):
            f.write(f"    // {i}: {note}\n")
            f.write(f"    f_port[{i}] = {port}; f_len[{i}] = {len(b)}; f_exp[{i}] = {code[exp]};\n")
            for j, x in enumerate(b):
                f.write(f"    f_byte[{i}][{j}] = 8'h{x:02x};\n")
        f.write("  end\nendtask\n")
    print(f"system_frames.vh: {len(fr)} frames; server keys derived from d_i and Q_sw only")

def check():
    bad = []
    def chk(c, msg):
        if not c:
            bad.append(msg); print("FAIL:", msg)
    want = [f for f in frames() if f[2] == "out"]
    resp = [line.split() for line in open("responses.txt") if line.strip()]
    chk(len(resp) == len(want), f"{len(resp)} responses, expected {len(want)}")
    shares = {}                           # (lane, tag, dst) -> decrypted (a, b, c) in entry order
    ivs, last = set(), {0: 0, 1: 0}
    for n, ((port, hxs), (rport, req, _, note, lane, pl)) in enumerate(zip(resp, want)):
        port, fr = int(port), bytes.fromhex(hxs)
        dst = 1 - rport
        me, other = srv[dst], srv[1 - dst]
        tagname = f"response {n} ({note})"
        chk(port == dst, f"{tagname}: left on port {port}, expected {dst}")
        P = len(pl)
        L = len(fr) - 16
        # 1. response MAC and sequence, as the destination checks them
        rt = lambda srv_: PV2.siv_mac(PV2.split_mac_key(srv_.mac)[1], PV2.mac_input(fr[:L], PV2.DIR_RSP, dst))
        chk(hmac.compare_digest(rt(me), fr[L:]),
            f"{tagname}: RTAG does not verify with server {dst}'s MAC key")
        chk(rt(other) != fr[L:],
            f"{tagname}: RTAG verifies with the OTHER server's key")
        rseq = struct.unpack(">I", fr[42:46])[0]
        chk(rseq == last[dst] + 1, f"{tagname}: RSEQ {rseq}, expected {last[dst] + 1}")
        last[dst] = rseq
        # 2. header fields
        chk(struct.unpack(">HH", fr[22:26]) == (rport, dst), f"{tagname}: ranks")
        chk(fr[26:30] == req[26:30] and fr[90:94] == req[26:30], f"{tagname}: request tag echo")
        chk(struct.unpack(">Q", fr[94:102])[0] == lane, f"{tagname}: lane")
        chk(struct.unpack(">Q", fr[54:62])[0] == P, f"{tagname}: payload_size")
        nreal = REAL if struct.unpack(">Q", req[70:78])[0] else 0
        nb = BUNDLE if nreal else 0
        chk(len(fr) == 102 + 8 * P + nb * ENTRY + 16, f"{tagname}: length")
        chk(struct.unpack(">Q", fr[62:70])[0] == 3 * nb, f"{tagname}: trailer_words")
        key = (lane, fr[26:30], dst)
        shares.setdefault(key, [])
        chk(fr[102:102 + 8 * P] == b"".join(struct.pack(">Q", w) for w in pl), f"{tagname}: payload copy")
        # 3. trailer: REAL entries encrypted to the destination, the rest zero
        tr = fr[102 + 8 * P:L]
        for k in range(nb):
            e = tr[ENTRY * k:ENTRY * (k + 1)]
            if k >= nreal:
                chk(e == bytes(ENTRY), f"{tagname}: padding entry {k} not zero")
                continue
            iv, ct, tg = e[:12], e[12:36], e[36:52]
            # no IV repeats under the same key (PROTOCOL_v2 5.2: the two
            # servers' entries of one triple share an IV, under different keys)
            chk((dst, iv) not in ivs, f"{tagname}: entry {k} reuses an IV under server {dst}'s key")
            ivs.add((dst, iv))
            pt = gcm_decrypt(me.enc, iv, ct, tg)
            chk(pt is not None, f"{tagname}: entry {k} fails GCM authentication with server {dst}'s key")
            chk(gcm_decrypt(other.enc, iv, ct, tg) is None,
                f"{tagname}: entry {k} decrypts with the OTHER server's key")
            if pt is not None:
                shares[key].append(struct.unpack(">QQQ", pt))
    # 4. Beaver triples: the two halves of one (lane, tag), entry k with entry k
    M = (1 << 64) - 1
    full, npair = [], 0
    for (ln, tg, d), sh0 in shares.items():
        if d != 0 or not sh0:
            continue
        sh1 = shares.get((ln, tg, 1), [])
        chk(len(sh1) == len(sh0), f"lane {ln}: {len(sh0)} vs {len(sh1)} entries")
        for k in range(min(len(sh0), len(sh1))):
            (a0, b0, c0), (a1, b1, c1) = sh0[k], sh1[k]
            a, b, c = a0 ^ a1, b0 ^ b1, c0 ^ c1
            chk(c == a & b, f"lane {ln} triple {k}: c != a & b")
            chk(a0 != a and b0 != b, f"lane {ln} triple {k}: a share equals the secret")
            full.append((a, b)); npair += 1
    chk(npair == 2 * REAL, f"{npair} paired triples, expected {2 * REAL}")
    chk(len(set(full)) == len(full) and all(a not in (0, M) and b not in (0, M) for a, b in full),
        "triples repeat or are trivial")
    for k in range(min(3, npair)):
        a, b = full[k]
        print(f"  triple {k}: a={a:016x} b={b:016x} c=a&b={a & b:016x}")
    ok = not bad and len(resp) > 0
    print(("PASS" if ok else "FAIL") +
          f": {len(resp)} responses; {sum(map(len, shares.values()))} triple shares decrypted;"
          f" {npair} triples with c = a & b across the two servers (paired by lane, tag)")
    return ok

if __name__ == "__main__":
    mode = sys.argv[1] if len(sys.argv) > 1 else ""
    if mode == "gen":
        gen()
    elif mode == "check":
        sys.exit(0 if check() else 1)
    else:
        sys.exit("usage: system_ref.py gen|check")
