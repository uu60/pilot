#!/usr/bin/env python3
"""inpath_ref.py -- reference for the in-path BMT protocol v2 of the C++ runtime
(runtime/comm/include/comm/protocol/PilotPacket.h, InPathBmtProtocol,
SoftwareBmtEngine).

Request, server i -> switch (addressed to server j):
    REQUEST_MAGIC, round, lane, count, P, payload (P), MAC (2)
Envelope, switch -> server j:
    ENVELOPE_MAGIC, P, N, i, j, round, lane, payload (P),
    N entries of 52 bytes (IV 12 | CT 24 | TAG 16), packed, zero-padded, MAC (2)
MAC = siv_mac(K, pseudo(14) || PILT header(32) || words before the MAC)
    pseudo = 0^8 || dir (1 request, 2 envelope) || rank (i / j) || 0^4
    PILT   = "PILT", 1, 2, 32, sender i, receiver j, transport tag, items,
             8*items, flags (1 request / 2 envelope), 0
    transport tag = 2^20 + lane*4096 + round mod 4096
Entries: AES-128-GCM(K_bmt_j, IV = P_sw (6) || counter (6), no AAD, a||b||c).
Session keys K_bmt, K_req, K_rsp: keyprov_ref.session_keys.

The receiver accepts an envelope only for the (lane, round) it expects; the
switch accepts a request round once per (server, lane), within a 64-round
window. Run as a script: self-checks and prints the vectors that
runtime/test/InPathProtocolTest.cpp checks byte for byte.
"""
import struct
import sys

from protocol_v2 import siv_mac, gcm_encrypt
from gcm_ref import gcm_decrypt

REQUEST_MAGIC, ENVELOPE_MAGIC = 0x5041525352455154, 0x5041525345434550
DIR_REQ, DIR_ENV = 1, 2
TAG_BASE, ROUND_WINDOW = 1 << 20, 4096
ENTRY = 52
M64 = (1 << 64) - 1


def tag_for(lane, rnd):
    return TAG_BASE + lane * ROUND_WINDOW + rnd % ROUND_WINDOW


def _b(words):
    return b"".join(struct.pack(">Q", w & M64) for w in words)


def _w(b):
    b = b + bytes((-len(b)) % 8)
    return [struct.unpack(">q", b[k:k + 8])[0] for k in range(0, len(b), 8)]


def mac(key, direction, mac_rank, sender, receiver, ttag, words):
    flags = 1 if words[0] == REQUEST_MAGIC else 2 if words[0] == ENVELOPE_MAGIC else 0
    items = len(words)
    pilt = b"PILT" + bytes([1, 2]) + struct.pack(">HHHIIIII", 32, sender, receiver, ttag, items, 8 * items, flags, 0)
    pseudo = bytes(8) + bytes([direction, mac_rank]) + bytes(4)
    return siv_mac(key, pseudo + pilt + _b(words[:-2]))


def request(i, k_req, lane, rnd, count, payload):
    j = 1 - i
    w = [REQUEST_MAGIC, rnd, lane, count, len(payload)] + list(payload) + [0, 0]
    w[-2:] = _w(mac(k_req, DIR_REQ, i, i, j, tag_for(lane, rnd), w))
    return w


def seal(k_bmt, iv, share):
    ct, t = gcm_encrypt(k_bmt, iv, struct.pack(">QQQ", *(x & M64 for x in share)))
    return iv + ct + t


def envelope(i, k_rsp_j, lane, rnd, payload, entries):
    j = 1 - i
    w = [ENVELOPE_MAGIC, len(payload), len(entries), i, j, rnd, lane] + list(payload) \
        + _w(b"".join(entries)) + [0, 0]
    w[-2:] = _w(mac(k_rsp_j, DIR_ENV, j, i, j, tag_for(lane, rnd), w))
    return w


def check_envelope(j, keys_j, words, lane, rnd):
    """keys_j = (K_bmt, K_req, K_rsp) of server j. Returns (payload, shares)."""
    i = 1 - j
    k_bmt, _, k_rsp = keys_j
    if mac(k_rsp, DIR_ENV, j, i, j, tag_for(lane, rnd), words) != _b(words[-2:]):
        raise ValueError("bad MAC")
    p, n, src, dst, r, ln = words[1:7]
    if (src, dst) != (i, j) or (ln, r) != (lane, rnd):
        raise ValueError("wrong servers / lane / round")
    payload = words[7:7 + p]
    tr = _b(words[7 + p:-2])
    shares = []
    for k in range(n):
        e = tr[ENTRY * k:ENTRY * (k + 1)]
        if e == bytes(ENTRY):
            continue
        pt = gcm_decrypt(k_bmt, e[:12], e[12:36], e[36:52])
        if pt is None:
            raise ValueError("share fails GCM")
        shares.append(tuple(struct.unpack(">qqq", pt)))
    return payload, shares


# fixed inputs of the vectors
VEC_K_REQ = bytes(range(0x00, 0x10))
VEC_K_BMT = bytes(range(0x10, 0x20))
VEC_K_RSP = bytes(range(0x20, 0x30))
VEC_IV = bytes(range(0xA0, 0xA6)) + bytes(5) + b"\x01"
VEC_SHARE = (0x1111111111111111, -2, 0x0123456789ABCDEF)


def _fails(fn):
    try:
        fn()
    except ValueError:
        return True
    return False


def main():
    keys1 = (VEC_K_BMT, bytes(16), VEC_K_RSP)
    entry = seal(VEC_K_BMT, VEC_IV, VEC_SHARE)
    env = envelope(0, VEC_K_RSP, 3, 7, [5, -6], [entry, bytes(ENTRY)])
    payload, shares = check_envelope(1, keys1, env, 3, 7)
    assert payload == [5, -6] and shares == [VEC_SHARE]
    assert _fails(lambda: check_envelope(1, keys1, env, 3, 8))
    assert _fails(lambda: check_envelope(1, keys1, env, 3, 7 + ROUND_WINDOW))
    assert _fails(lambda: check_envelope(1, keys1, env, 4, 7))
    for k in range(1, len(env)):
        t = list(env)
        t[k] ^= 1
        assert _fails(lambda: check_envelope(1, keys1, t, 3, 7)), f"accepted with word {k} modified"
    req = request(0, VEC_K_REQ, 3, 7, 2, [1, -2, 3])

    print("PASS: in-path protocol reference (envelope checks, tamper, replay)", file=sys.stderr)
    print("// request: server 0, K_req 00..0f, lane 3, round 7, count 2, payload {1, -2, 3}")
    print("const std::vector<int64_t> kRequest{")
    print(",\n".join(f"    static_cast<int64_t>(0x{w & M64:016x}ULL)" for w in req))
    print("};")
    print("// envelope 0 -> 1: K_rsp 20..2f, lane 3, round 7, payload {5, -6}, entries: share")
    print("// (0x1111111111111111, -2, 0x0123456789abcdef) under K_bmt 10..1f, IV a0..a5 || 0^5 01; padding")
    print("const std::vector<int64_t> kEnvelope{")
    print(",\n".join(f"    static_cast<int64_t>(0x{w & M64:016x}ULL)" for w in env))
    print("};")


if __name__ == "__main__":
    main()
