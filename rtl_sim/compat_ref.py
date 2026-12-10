#!/usr/bin/env python3
"""compat_ref.py -- the C++ runtime's software switch protocol, for tb_compat.sv
(pilot_switch_top with compat_mode = 1).

Byte-exact model of what the runtime sends and expects (runtime/comm):
  EthernetFrameCodec    dst MAC 02:50:49:4C:4F:<receiver>, src MAC <sender>, 0x88B5
  PilotWireMessageCodec 32-byte header: "PILT", 1, type 2, 32, sender, receiver,
                        tag, items, bytes, flags (1 request / 2 envelope), 0
  PilotPacket           request  = REQUEST_MAGIC, tag, lane, count, P, payload
                        envelope = ENVELOPE_MAGIC, P, FLAG|trailer bytes, src,
                                   dst, tag, lane, payload, trailer packed in
                                   big-endian words (zero-padded to 8 bytes)
  BmtCrypto             entry = IV 12 | CT 24 | TAG 16, AES-128-GCM under the
                        destination's key, AAD = u32 {1, dst, lane, tag, idx, P}
                        || payload words; plaintext = a | b | c (big-endian)
  SoftwareBmtEngine     pairing by (lane, header tag); the first request of a
                        pair fixes the count; dst = the other server
The AES-GCM side uses the `cryptography` package (OpenSSL), the same library
BmtCrypto calls, so a decryption here is the C++ runtime's decryption.

  python3 compat_ref.py gen     writes compat_frames.vh
  python3 compat_ref.py check   verifies compat_responses.txt
BUNDLE=24 selects the U55C kernel configuration (default 64).
"""
import os, random, struct, sys
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

BUNDLE = int(os.environ.get("BUNDLE", "64"))
KEYS = {0: bytes(range(0, 16)), 1: bytes(range(16, 32))}      # BmtCrypto kServer0Key / kServer1Key
MAC_PREFIX = bytes.fromhex("0250494C4F")
ETHERTYPE = 0x88B5
REQUEST_MAGIC, ENVELOPE_MAGIC = 0x5041525352455154, 0x5041525345434550
FLAG = 1 << 63
LANE_TAG_BASE = 10000                                          # Comm::TAG_SWITCH_LANE_BASE
M64 = (1 << 64) - 1

def mac(r): return MAC_PREFIX + bytes([r & 0xFF])
def u64(x): return struct.pack(">Q", x & M64)

def wire(sender, receiver, tag, words, flags):
    """EthernetFrameCodec::encode(PilotMessage{type 2, words})."""
    hdr = (b"PILT" + bytes([1, 2]) + struct.pack(">HHHIIIII", 32, sender, receiver, tag,
                                                   len(words), 8 * len(words), flags, 0))
    return mac(receiver) + mac(sender) + struct.pack(">H", ETHERTYPE) + hdr + b"".join(u64(w) for w in words)

def request(sender, lane, count, payload, ltag=None):
    """L2Comm: InPathBmtProtocol::makeRequest, sent to the peer server with
    the physical tag TAG_SWITCH_LANE_BASE + lane."""
    words = [REQUEST_MAGIC, ltag if ltag is not None else 0x55 + lane, lane, max(0, count), len(payload)] + payload
    return wire(sender, 1 - sender, LANE_TAG_BASE + lane, words, 1)

def aad(dst, lane, tag, idx, payload):
    return struct.pack(">IIIIII", 1, dst, lane & 0xFFFFFFFF, tag & 0xFFFFFFFF, idx, len(payload)) + \
           b"".join(u64(w) for w in payload)

def envelope(src, dst, tag, lane, payload, trailer):
    """PilotPacket::encodeEnvelope + the switch's PilotMessage (sender = the
    requester, receiver = the peer)."""
    tb = b"".join(trailer)
    packed = tb + bytes((-len(tb)) % 8)
    tw = [int.from_bytes(packed[i:i + 8], "big") for i in range(0, len(packed), 8)]
    words = [ENVELOPE_MAGIC, len(payload), FLAG | len(tb), src, dst, tag, lane] + payload + tw
    return wire(src, dst, tag, words, 2)

# ---- the scenario ---------------------------------------------------------
rng = random.Random(20261210)
def pl(n): return [rng.getrandbits(64) for _ in range(n)]
MAXP = 18 if BUNDLE == 24 else 40

def frames():
    """(port, frame bytes, expect, note, lane) -- expect: out | unprov | dup"""
    F = []
    F.append((0, request(0, 2, 4, pl(1)), "unprov", "before the seed", 2))
    F.append((0, request(0, 3, 8, pl(2)), "out", "s0 lane 3 (first)", 3))
    F.append((1, request(1, 4, 5, pl(3)), "out", "s1 lane 4 (first)", 4))
    F.append((1, request(1, 3, 8, []), "out", "s1 lane 3 (pairs)", 3))
    F.append((0, request(0, 4, 9, pl(1)), "out", "s0 lane 4 (pairs; count stays 5)", 4))
    F.append((0, request(0, 5, 0, pl(4)), "out", "s0 lane 5, no triples", 5))
    F.append((0, request(0, 6, 7, pl(5)), "out", "s0 lane 6, 7 entries (odd: 4 pad bytes)", 6))
    F.append((1, request(1, 6, 7, pl(6)), "out", "s1 lane 6 (pairs)", 6))
    F.append((0, request(0, 7, BUNDLE + 9, pl(2)), "out", f"s0 lane 7, count above the bundle ({BUNDLE})", 7))
    F.append((1, request(1, 7, 1, pl(1)), "out", "s1 lane 7 (pairs; count stays the bundle)", 7))
    F.append((0, request(0, 9, 4, pl(MAXP)), "out", f"s0 lane 9, payload {MAXP} (AAD blocks)", 9))
    F.append((1, request(1, 9, 2, pl(MAXP - 1)), "out", f"s1 lane 9, payload {MAXP - 1} (pairs)", 9))
    F.append((0, request(0, 8, 3, pl(1)), "out", "s0 lane 8 (first; left pending)", 8))
    F.append((0, request(0, 8, 3, pl(1)), "dup", "s0 lane 8 again: duplicate", 8))
    F.append((1, request(1, 0x7FFFFFF0, 2, pl(3)), "out", "s1 large lane id", 0x7FFFFFF0))
    F.append((0, request(0, 0x7FFFFFF0, 2, pl(2)), "out", "s0 large lane id (pairs)", 0x7FFFFFF0))
    return F

def gen():
    fr = frames()
    with open("compat_frames.vh", "w") as f:
        f.write(f"localparam integer NF = {len(fr)};\n")
        f.write("task load_frames;\n  begin\n")
        code = {"out": 0, "unprov": 4, "dup": 5}
        for i, (port, b, exp, note, _) in enumerate(fr):
            assert len(b) <= 512
            f.write(f"    // {i}: {note}\n")
            f.write(f"    f_port[{i}] = {port}; f_len[{i}] = {len(b)}; f_exp[{i}] = {code[exp]};\n")
            for j, x in enumerate(b):
                f.write(f"    f_byte[{i}][{j}] = 8'h{x:02x};\n")
        f.write("  end\nendtask\n")
    print(f"compat_frames.vh: {len(fr)} frames (BUNDLE {BUNDLE})")

def parse_request(b):
    w = [int.from_bytes(b[46 + 8 * i:54 + 8 * i], "big") for i in range((len(b) - 46) // 8)]
    return struct.unpack(">H", b[22:24])[0], struct.unpack(">I", b[26:30])[0], w[2], w[3], w[5:5 + w[4]]

def check():
    bad = []
    def chk(c, m):
        if not c: bad.append(m); print("FAIL:", m)
    want = [f for f in frames() if f[2] == "out"]
    resp = [l.split() for l in open("compat_responses.txt") if l.strip()]
    chk(len(resp) == len(want), f"{len(resp)} responses, expected {len(want)}")
    shares, first_cnt, ivs = {}, {}, set()
    for n, ((port, hx), (rport, req, _, note, lane)) in enumerate(zip(resp, want)):
        fr = bytes.fromhex(hx); port = int(port)
        src, tag, rlane, cnt, payload = parse_request(req)
        dst = 1 - src
        name = f"response {n} ({note})"
        chk(port == dst, f"{name}: on port {port}, expected {dst}")
        key = (rlane, tag)
        if key not in first_cnt:                      # SoftwareBmtEngine: the first request fixes the count
            first_cnt[key] = min(cnt, BUNDLE)
            nent = first_cnt[key]
        else:
            nent = first_cnt.pop(key)
        # entries as received, then the whole frame must equal the runtime's encoding of them
        off = 14 + 32 + 8 * (7 + len(payload))
        entries = [fr[off + 52 * k: off + 52 * (k + 1)] for k in range(nent)]
        exp = envelope(src, dst, tag, rlane, payload, entries)
        chk(len(fr) == len(exp), f"{name}: {len(fr)} bytes, the runtime's encoding is {len(exp)}")
        chk(fr == exp, f"{name}: differs from PilotPacket::encodeEnvelope "
                       f"(first byte {next((i for i in range(min(len(fr), len(exp))) if fr[i] != exp[i]), -1)})")
        out = []
        for k, e in enumerate(entries):
            iv, ct, tg = e[:12], e[12:36], e[36:52]
            chk((dst, iv) not in ivs, f"{name}: IV reused under server {dst}'s key"); ivs.add((dst, iv))
            try:
                pt = AESGCM(KEYS[dst]).decrypt(iv, ct + tg, aad(dst, rlane, tag, k, payload))
                out.append(struct.unpack(">QQQ", pt))
            except Exception:
                chk(False, f"{name}: entry {k} fails BmtCrypto::decrypt (AAD lane {rlane} tag {tag} idx {k} P {len(payload)})")
            try:
                AESGCM(KEYS[1 - dst]).decrypt(iv, ct + tg, aad(1 - dst, rlane, tag, k, payload))
                chk(False, f"{name}: entry {k} decrypts with the OTHER server's key")
            except Exception:
                pass
        shares[(rlane, tag, dst)] = out
    npair = 0
    for (ln, tg, d), s0 in shares.items():
        if d != 0: continue
        s1 = shares.get((ln, tg, 1))
        if s1 is None: continue
        chk(len(s0) == len(s1), f"lane {ln}: {len(s0)} vs {len(s1)} entries")
        for (a0, b0, c0), (a1, b1, c1) in zip(s0, s1):
            chk((c0 ^ c1) == (a0 ^ a1) & (b0 ^ b1), f"lane {ln}: c != a & b"); npair += 1
    ok = not bad
    print(("PASS" if ok else "FAIL") + f": {len(resp)} responses identical to the runtime's envelopes; "
          f"{sum(map(len, shares.values()))} entries pass BmtCrypto::decrypt; {npair} triples c = a & b (paired by lane, tag)")
    return ok

if __name__ == "__main__":
    sys.exit(0 if {"gen": gen, "check": check}[sys.argv[1]]() in (None, True) else 1)
