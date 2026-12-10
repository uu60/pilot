#!/usr/bin/env python3
"""test_protocol_v2.py -- executable checks of PROTOCOL_v2.md on the
reference model (protocol_v2.py). Run from system_sim/:

    PYTHONPATH=../x25519:../hkdf:../auth_sim python3 test_protocol_v2.py

With `cryptography` >= 42 importable (e.g. a venv), the AES-GCM-SIV code is
also cross-checked against cryptography's AESGCMSIV; the RFC 8452 vectors
are checked either way. Same server keys as system_ref.py. Numbered sections
match PROTOCOL_v2.md section 6. Exits non-zero on any failure.
"""
import random, struct, sys
import protocol_v2 as P
from protocol_v2 import Switch, Server, LEDGER
from gcm_ref import gcm_decrypt
from system_ref import srv as REF_SRV       # the v1 test servers' keys

fails = []
def check(cond, what):
    print(("  ok    " if cond else "  FAIL  ") + what)
    if not cond:
        fails.append(what)

AES = [REF_SRV[0].enc, REF_SRV[1].enc]
MAC = [REF_SRV[0].mac, REF_SRV[1].mac]

def new_switch(boot):
    return Switch(AES, MAC, random.Random(0x5357 + boot).randbytes(32))

# ---------------------------------------------------------------------------
print("1. crypto implementations")
r = random.Random(1)
try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    ok = True
    for _ in range(100):
        key, iv = r.randbytes(16), r.randbytes(12)
        pt, aad = r.randbytes(r.randrange(0, 70)), r.randbytes(r.randrange(0, 300))
        ct, tag = P.gcm_encrypt(key, iv, pt, aad)
        ok &= (ct + tag == AESGCM(key).encrypt(iv, pt, aad))
    check(ok, "GCM (triple entries) == cryptography AESGCM, 100 random cases")
except ImportError:
    print("  (cryptography not installed: AESGCM cross-check skipped)")
ct, tag = P.gcm_encrypt(bytes(16), bytes(12), bytes(16))
check(ct.hex() == "0388dace60b6a392f328c2b971b2fe78" and tag.hex() == "ab6e47d42cec13bdf53a67b21257bddf",
      "GCM spec test case 2")
# RFC 8452: POLYVAL worked example (section 3 / appendix A) and two
# AEAD_AES_128_GCM_SIV vectors of appendix C.1
check(P.polyval(bytes.fromhex("25629347589242761d31f826ba4b757b"),
                bytes.fromhex("4f4f95668c83dfb6401762bb2d01a262d1a24ddd2721d006bbe45f20d3c9f362")).hex()
      == "f7a3b47b846119fae5b7866cf5e5b77e", "POLYVAL, RFC 8452 worked example")
k1, n3 = bytes.fromhex("01" + "00" * 15), bytes.fromhex("03" + "00" * 11)
check(P.gcm_siv_encrypt(k1, n3, b"").hex() == "dc20e2d83f25705bb49e439eca56de25",
      "AES-128-GCM-SIV, RFC 8452 C.1, empty plaintext and AAD")
check(P.gcm_siv_encrypt(k1, n3, bytes.fromhex("0100000000000000")).hex()
      == "b5d839330ac7b786578782fff6013b815b287c22493a364c",
      "AES-128-GCM-SIV, RFC 8452 C.1, 8-byte plaintext")
try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCMSIV
    ok = True
    for _ in range(150):
        key, nonce = r.randbytes(16), r.randbytes(12)
        pt, aad = r.randbytes(r.randrange(0, 70)), r.randbytes(r.randrange(0, 600))
        ok &= (P.gcm_siv_encrypt(key, nonce, pt, aad) == AESGCMSIV(key).encrypt(nonce, pt, aad))
    tags_ok = all(P.siv_mac(k, a) == AESGCMSIV(k).encrypt(bytes(12), b"", a)
                  for k, a in ((r.randbytes(16), r.randbytes(n)) for n in (0, 1, 15, 16, 17, 110, 3454)))
    check(ok and tags_ok, "GCM-SIV == cryptography AESGCMSIV: 150 random cases (AAD 0..599 B) "
                          "+ the v2 tag at frame lengths 0..3454")
except ImportError:
    print("  (cryptography >= 42 not importable: AESGCMSIV cross-check skipped; RFC vectors above still apply)")

# ---------------------------------------------------------------------------
print("2. normal operation")
sw = new_switch(0)
sv = [Server(0, AES[0], MAC[0]), Server(1, AES[1], MAC[1])]
sw.generate(128)
sizes = set()
for k in range(8):
    req = sv[k % 2].request(1 - k % 2, 0x200 + k, 7, 64, [0x1111])
    res = sw.on_request(req)
    sizes.add((len(req), len(res[1]) if res else None))
    check(res is not None and res[0] == 1 - k % 2, f"request {k} served")
    got = sv[res[0]].on_response(res[1]) if res else None
    check(got is not None and len(got) == 64, f"response {k}: RTAG, RSEQ and 64 entries verify")
check(sizes == {(110, 3454)}, f"frame sizes unchanged from v1 (request 110 B, response 3,454 B): {sizes}")
pairs = list(zip(sv[0].shares, sv[1].shares))
check(len(pairs) == 256 and all((c0 ^ c1) == (a0 ^ a1) & (b0 ^ b1)
                                for (a0, b0, c0), (a1, b1, c1) in pairs),
      "256 triples, c = a & b across the two servers")
s0_ivs = [iv for _, iv, w in LEDGER if w.endswith("s0")]
check(all(iv[:6] == sw.p_sw for iv in s0_ivs)
      and [int.from_bytes(iv[6:], "big") for iv in s0_ivs] == list(range(len(s0_ivs))),
      "triple IVs are P_sw || 0, 1, 2, ... (same counter for both servers' entries)")

# ---------------------------------------------------------------------------
print("3. tampering")
req = sv[0].request(1, 0x300, 7, 64, [5])
for pos in (14, 22, 42, 70, 86, len(req) - 1):
    bad = bytearray(req); bad[pos] ^= 0x01
    check(sw.on_request(bytes(bad)) is None, f"request with byte {pos} flipped is dropped")
res = sw.on_request(req)
for pos in (26, 42, 102, 200, len(res[1]) - 1):
    bad = bytearray(res[1]); bad[pos] ^= 0x01
    check(sv[1].on_response(bytes(bad)) is None, f"response with byte {pos} flipped is rejected")
check(sv[1].on_response(res[1]) is not None, "the untampered response is accepted")
bad = bytearray(sv[0].request(1, 0x301, 7, 64, [6])); bad[0] ^= 0xFF; bad[6] ^= 0xFF
check(sw.on_request(bytes(bad)) is not None,
      "Ethernet bytes 0..13 changed: still accepted (not covered; rewritten by the network)")

# ---------------------------------------------------------------------------
print("4. replay without a reboot (as v1)")
req = sv[1].request(0, 0x310, 7, 64, [7])
res = sw.on_request(req)
check(res is not None and sw.on_request(req) is None, "a replayed request is dropped")
check(sv[0].on_response(res[1]) is not None and sv[0].on_response(res[1]) is None,
      "a replayed response is rejected")
r_o = sv[0].request(1, 0x311, 7, 64, [8])
check(sw.on_request(r_o[:22] + b"\x00\x01\x00\x00" + r_o[26:]) is None,
      "a request re-labelled as the other server's is dropped")

# ---------------------------------------------------------------------------
print("5. keys and directions")
k_req, k_rsp = P.split_mac_key(MAC[0])
check(k_req + k_rsp == MAC[0] and k_req != k_rsp, "K_req_i || K_rsp_i = MAC_KEY_Si")
check(all(k not in AES for k in (k_req, k_rsp)), "tag keys differ from the triple keys")
req = sv[0].request(1, 0x320, 7, 64, [9])
t = len(req) - 16
check(P.siv_mac(k_rsp, P.mac_input(req[:t], P.DIR_REQ, 0)) != req[t:]
      and P.siv_mac(k_req, P.mac_input(req[:t], P.DIR_RSP, 0)) != req[t:],
      "a request tag does not verify under the response key or the response direction")
sw.on_request(req)

# ---------------------------------------------------------------------------
print("6. no IV on the tag side: repetition cannot break a key")
f = sv[0].request(1, 0x330, 7, 64, [10])
t = len(f) - 16
check(P.siv_mac(k_req, P.mac_input(f[:t], P.DIR_REQ, 0)) == f[t:],
      "the tag is a fixed function of (key, frame): recomputing it gives the same value")
sw.on_request(f)
s2 = Server(0, AES[0], MAC[0]); s2.boot(seq=sv[0].seq - 1)      # a re-sent SEQ after a server crash
check(s2.request(1, 0x330, 7, 64, [10]) == f,
      "a server that re-sends the same SEQ and content produces the identical frame (no key exposure)")

# ---------------------------------------------------------------------------
print("7. ACCEPTED GAP: replay across a reboot (PROTOCOL_v2.md 6.4) -- these")
print("   checks assert the gap EXISTS, so the documentation stays honest")
old_req = sv[0].request(1, 0x340, 7, 64, [11])
old_res = sw.on_request(old_req)
sw = new_switch(1)                                           # switch reboot
check(sw.on_request(old_req) is not None,
      "after a switch reboot, a recorded request is accepted again")
sv[1].boot()                                                 # server reboot, no storage
check(sv[1].on_response(old_res[1]) is not None,
      "after a server reboot (no storage), a recorded response is accepted again")
print("   liveness side of the same cause:")
sw = new_switch(2); sv = [Server(0, AES[0], MAC[0]), Server(1, AES[1], MAC[1])]
for k in range(3):
    sw.on_request(sv[0].request(1, 0x350 + k, 7, 0, []))
sv[0].boot()
check(sw.on_request(sv[0].request(1, 0x360, 7, 0, [])) is None,
      "a server rebooted WITHOUT its SEQ is refused until SEQ passes the switch's mark")
sv[0].boot(seq=3)
check(sw.on_request(sv[0].request(1, 0x361, 7, 0, [])) is not None,
      "a server that resumes above its last SEQ (persisted) is served")

# ---------------------------------------------------------------------------
print("7b. SEQ anti-replay window (64): reordered requests are served once")
sw = new_switch(3); sv = [Server(0, AES[0], MAC[0]), Server(1, AES[1], MAC[1])]
rq = [sv[0].request(1, 0x370 + k, 7, 0, []) for k in range(70)]   # SEQ 1..70
check(sw.on_request(rq[1]) is not None and sw.on_request(rq[0]) is not None,
      "SEQ 2 then SEQ 1 (swapped on the link): both served")
check(sw.on_request(rq[0]) is None and sw.on_request(rq[1]) is None,
      "SEQ 1 / SEQ 2 again: dropped as replays")
check(sw.on_request(rq[69]) is not None, "SEQ 70 (a jump of 68): served")
check(sw.on_request(rq[5]) is None, "SEQ 6, 64 below the highest: dropped (outside the window)")
check(sw.on_request(rq[6]) is not None, "SEQ 7, 63 below the highest: served once")
check(sw.on_request(rq[6]) is None, "SEQ 7 again: dropped")
check(sw.on_request(rq[68]) is not None and sw.on_request(rq[68]) is None,
      "SEQ 69, just below the highest: served once")

# ---------------------------------------------------------------------------
print("8. triple IVs never repeat under a triple key (two switch boots)")
pairs_ = [(k, iv) for k, iv, _ in LEDGER]
check(len(pairs_) == len(set(pairs_)), f"{len(pairs_)} triple-entry encryptions, all (key, IV) distinct")

print("PASS" if not fails else f"FAIL: {len(fails)} checks")
sys.exit(1 if fails else 0)
