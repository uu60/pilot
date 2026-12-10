#!/usr/bin/env python3
"""auth_ref.py -- server-side reference for authenticated PILOT requests.

build_request() is what a server must send to pilot_switch_top:
  bytes  0..13  Ethernet (dst, src, ethertype 0x88B5)       not MAC'd
  bytes 14..45  PILOT header; bytes 42..45 = SEQ (big-endian, strictly
                increasing per server, first SEQ >= 1)
  bytes 46..85  request sub-header (magic, tag, lane, bmt_count, payload_size)
  bytes 86..    payload_size 8-byte words
  then 16 bytes TAG = GCM-SIV tag (K_req_<sender>, PH || bytes 14..end-of-payload)
                (PROTOCOL_v2.md 3.1; K_req = first half of the 32-byte MAC key)
mac_key_s<i> is the 32-byte key the switch's pilot_keyprov derives (HKDF,
label "pilot-req-mac-s<i>"; see keyprov2/keyprov_ref.py).

Run as a script: writes auth_frames.vh for tb_switch_auth.sv, using the fixed
MAC keys of keyprov_stub.sv (KEYPROV_FIXED).
"""
import hmac, hashlib, struct, os, sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "system_sim"))
import protocol_v2 as PV2               # v2 tags (PROTOCOL_v2.md 3.1)

ETHERTYPE = 0x88B5
MAC_PREFIX = bytes.fromhex("025049 4C4F".replace(" ", ""))
PILOT_MAGIC, PILOT_VERSION, MSG_TYPE_VECTOR, HDR_LEN = b"PILT", 1, 2, 0x20
FLAG_SWITCH_REQ = 1
REQUEST_MAGIC = b"PARSREQT"

def mac_for_rank(r):
    return MAC_PREFIX + bytes([r & 0xFF])

def build_request(sender, receiver, tag, lane, bmt_count, payload, seq, mac_key):
    items = 5 + len(payload)
    hdr = (mac_for_rank(receiver) + mac_for_rank(sender) + struct.pack(">H", ETHERTYPE)
           + PILOT_MAGIC + bytes([PILOT_VERSION, MSG_TYPE_VECTOR]) + struct.pack(">H", HDR_LEN)
           + struct.pack(">HHIIII", sender, receiver, tag, items, items * 8, FLAG_SWITCH_REQ)
           + struct.pack(">I", seq))
    assert len(hdr) == 46
    body = (REQUEST_MAGIC + struct.pack(">QQQQ", tag, lane, bmt_count, len(payload))
            + b"".join(struct.pack(">Q", w) for w in payload))
    frame = hdr + body
    assert len(frame) == 86 + 8 * len(payload)
    # PROTOCOL v2: GCM-SIV tag with K_req (first half of the 32-byte MAC key)
    t = PV2.siv_mac(PV2.split_mac_key(mac_key)[0], PV2.mac_input(frame, PV2.DIR_REQ, sender))
    return frame + t

# MAC keys of keyprov_stub.sv in KEYPROV_FIXED mode (f_m0 / f_m1)
K0 = bytes.fromhex("6d61632d6b65792d7330001122334455667788 99aabbccddeeff0123456789ab".replace(" ", ""))
K1 = bytes.fromhex("6d61632d6b65792d7331ffeeddccbbaa99887766554433221100fedcba987654")
assert len(K0) == 32 and len(K1) == 32

if __name__ == "__main__":
    P = [0x1111111111111111, 0x2222222222222222, 0x3333333333333333]
    frames = []      # (port, bytes, expect: 'out'/'replay'/'auth'/'oversize', note)
    f1 = build_request(0, 1, 0xA1, 7, 0, P[:2], 1, K0)
    frames.append((0, f1, "out", "server0 seq1 valid"))
    frames.append((0, f1, "replay", "same frame again (replay)"))
    bad = bytearray(build_request(0, 1, 0xA2, 7, 0, P[:2], 2, K0)); bad[90] ^= 0x01
    frames.append((0, bytes(bad), "auth", "payload byte flipped after MAC"))
    frames.append((0, build_request(0, 1, 0xA3, 7, 0, P[:2], 2, K1), "auth", "server0 frame MAC'd with server1's key"))
    frames.append((1, build_request(1, 0, 0xB1, 9, 0, P, 1, K1), "out", "server1 seq1 valid (own counter)"))
    frames.append((0, build_request(0, 1, 0xA4, 7, 0, P[:1], 5, K0), "out", "server0 seq5 (gap ok)"))
    frames.append((0, build_request(0, 1, 0xA5, 7, 0, P[:1], 4, K0), "replay", "server0 seq4 < 5 (stale)"))
    frames.append((0, build_request(0, 1, 0xA6, 7, 0, P[:2], 6, K0)[:-1], "oversize", "TAG truncated by 1 byte"))
    forged_seq = bytearray(build_request(0, 1, 0xA7, 7, 0, [], 6, K0)); forged_seq[45] = 0xFF
    frames.append((0, bytes(forged_seq), "auth", "SEQ raised after MAC (forged)"))
    frames.append((0, build_request(0, 1, 0xA8, 7, 0, [], 6, K0), "out", "server0 seq6 still accepted after forgery"))
    frames.append((0, build_request(0, 1, 0xA9, 7, 1, P[:1], 7, K0), "out", "server0 seq7 with a BMT triple"))
    with open("auth_frames.vh", "w") as f:
        f.write(f"localparam integer NF = {len(frames)};\n")
        f.write("task load_frames;\n  begin\n")
        for i, (port, fr, exp, note) in enumerate(frames):
            f.write(f"    // {i}: {note}\n")
            f.write(f"    f_port[{i}] = {port}; f_len[{i}] = {len(fr)}; f_exp[{i}] = "
                    f"{ {'out':0,'replay':1,'auth':2,'oversize':3}[exp] };\n")
            for j, b in enumerate(fr):
                f.write(f"    f_byte[{i}][{j}] = 8'h{b:02x};\n")
        f.write("  end\nendtask\n")
    print(f"auth_frames.vh: {len(frames)} frames")
