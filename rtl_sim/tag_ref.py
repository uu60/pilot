#!/usr/bin/env python3
"""tag_ref.py -- known-answer vectors for pilot_siv_tag (tb_siv_tag.sv).
  gen   writes tag_vectors.vh: the 4 key-generating keys (K_req_0, K_req_1,
        K_rsp_0, K_rsp_1 from system_ref.py's MAC keys, PROTOCOL_v2 2) and
        NV frames: random bytes, a key id, a tag offset X, and the expected
        tag = protocol_v2.siv_mac(K, PH || frame[14..X-1]) -- the reference
        model checked against RFC 8452 and cryptography's AESGCMSIV.
        X covers 14..300 exhaustively (every partial block / beat case),
        110 and 3,454-16 (request / response), the maximum 8,176, and
        random values up to 5,000.
"""
import random, sys
sys.path[:0] = ["../system_sim", "../x25519", "../hkdf", "../auth_sim"]
from system_ref import srv
import protocol_v2 as P

KG = [P.split_mac_key(srv[0].mac)[0], P.split_mac_key(srv[1].mac)[0],
      P.split_mac_key(srv[0].mac)[1], P.split_mac_key(srv[1].mac)[1]]
r = random.Random(0x7a67)
xs = list(range(14, 301)) + [94, 110, 3438, 3454, 8176] + [r.randrange(14, 5001) for _ in range(40)]
vecs = []
for n, x in enumerate(xs):
    kid = n % 4
    fr = r.randbytes(((x + 63) // 64) * 64)          # whole beats; bytes >= X are junk
    direction = P.DIR_RSP if kid >= 2 else P.DIR_REQ
    tag = P.siv_mac(KG[kid], P.mac_input(fr[:x], direction, kid & 1))
    vecs.append((kid, x, fr, tag))
with open("tag_vectors.vh", "w") as f:
    for k in range(4):
        f.write(f"localparam [127:0] KG{k} = 128'h{KG[k].hex()};\n")
    f.write(f"localparam integer NV = {len(vecs)};\n")
    f.write("task load_vectors;\n  begin\n")
    for n, (kid, x, fr, tag) in enumerate(vecs):
        f.write(f"    v_kid[{n}] = {kid}; v_len[{n}] = {x}; v_tag[{n}] = 128'h{tag.hex()};\n")
        for b in range(len(fr) // 64):
            f.write(f"    v_beat[{n}][{b}] = 512'h{fr[64*b:64*b+64].hex()};\n")
    f.write("  end\nendtask\n")
print(f"tag_vectors.vh: {len(vecs)} frames, X {min(xs)}..{max(xs)}")
