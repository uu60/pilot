#!/usr/bin/env python3
"""protocol_v2.py -- reference model of PILOT protocol v2 (PROTOCOL_v2.md).

Plain Python (AES and GHASH from gcm_ref.py); no packages needed.
test_protocol_v2.py exercises it, checks the AES-GCM-SIV code against the
RFC 8452 test vectors, and against the `cryptography` package (>= 42) when
one is available.

What changes from v1 (decisions of 2026-11-20, see PROTOCOL_v2.md):
  * TAG / RTAG: the AES-128-GCM-SIV tag (RFC 8452) with an EMPTY plaintext
    and a FIXED all-zero nonce, i.e. a deterministic MAC:
        tag = AES(K_enc, POLYVAL(H, A, lengths) with the top bit cleared)
    Same position, same covered bytes 14..end, plus a 14-byte pseudo-header
    in place of the Ethernet header so the MAC input is 16-byte aligned with
    the frame. No IV: nothing on the tag side can repeat and break a key.
  * Keys: MAC_KEY_Si (256 bits, unchanged parameter) splits into
    K_req_i = bytes 0..15 (server i -> switch) and K_rsp_i = bytes 16..31
    (switch -> server i).
  * No session handshake. RSEQ works exactly as in v1. SEQ is checked
    against a 64-entry anti-replay window per server (as IPsec): a SEQ
    above the highest seen is accepted and slides the window; one up to 63
    below it is accepted once; anything older is dropped. The links reorder
    a few frames (the servers' DPUs), which a strict "SEQ > last" check
    would drop. Replay across a reboot stays possible (accepted,
    PROTOCOL_v2.md 6.4).
  * Triple IVs: P_sw (48 bits, per boot) || counter (48 bits), instead of
    96 random PRNG bits. 5 PRNG draws per triple instead of 9.
"""
import struct
SEQ_WIN = 64
SEQ_WIN_ALL = (1 << SEQ_WIN) - 1   # all ones at boot: nothing below SEQ 1
from gcm_ref import aes128, _ghash, gcm_decrypt

# ---- constants (v1 values) -----------------------------------------------------
ETHERTYPE = 0x88B5
MAC_PREFIX = bytes.fromhex("0250494C4F")
PILOT_MAGIC, PILOT_VERSION, MSG_TYPE_VECTOR, HDR_LEN = b"PILT", 1, 2, 0x20
FLAG_SWITCH_REQ, FLAG_SWITCH_ENV = 0x1, 0x2
REQUEST_MAGIC, ENVELOPE_MAGIC = b"PARSREQT", b"PARSECEP"
RANK_SERVER = (0, 1)
BUNDLE, ENTRY, TAG_BYTES = 64, 52, 16
REQ_HDR_BYTES = 86
SEQ_LIMIT = (1 << 32) - 1
CTR_LIMIT = 1 << 48              # triple counter: never reaches this
DIR_REQ, DIR_RSP = 0x01, 0x02    # NEW: pseudo-header direction byte
TAG_NONCE = bytes(12)            # NEW: the fixed GCM-SIV nonce
M64 = (1 << 64) - 1

# ---- AES-GCM (SP 800-38D), for the triple entries --------------------------
def gcm_encrypt(key, iv, pt, aad=b""):
    assert len(key) == 16 and len(iv) == 12
    h = int.from_bytes(aes128(key, bytes(16)), "big")
    ct = b""
    for i in range(0, len(pt), 16):
        ks = aes128(key, iv + (2 + i // 16).to_bytes(4, "big"))
        ct += bytes(a ^ b for a, b in zip(pt[i:i + 16], ks))
    pad = lambda b: b + bytes((-len(b)) % 16)
    s = _ghash(h, pad(aad) + pad(ct) + (8 * len(aad)).to_bytes(8, "big")
               + (8 * len(ct)).to_bytes(8, "big"))
    tag = (s ^ int.from_bytes(aes128(key, iv + b"\0\0\0\1"), "big")).to_bytes(16, "big")
    return ct, tag

# ---- AES-128-GCM-SIV (RFC 8452) ---------------------------------------------
def polyval(h, data):
    """POLYVAL(H, X_1..X_n), via GHASH as in RFC 8452 Appendix A:
    ByteReverse(GHASH(mulX_GHASH(ByteReverse(H)), ByteReverse(X_i)...))."""
    assert len(h) == 16 and len(data) % 16 == 0
    hg = int.from_bytes(h[::-1], "big")
    hg = (hg >> 1) ^ (0xE1 << 120) if hg & 1 else hg >> 1          # mulX_GHASH
    rev = b"".join(data[i:i + 16][::-1] for i in range(0, len(data), 16))
    return _ghash(hg, rev).to_bytes(16, "big")[::-1]

def siv_derive(kgk, nonce):
    """RFC 8452 4: per-nonce message-authentication key (H) and AES-128
    message-encryption key. With the fixed nonce these are CONSTANTS per key."""
    blk = lambda c: aes128(kgk, c.to_bytes(4, "little") + nonce)[:8]
    return blk(0) + blk(1), blk(2) + blk(3)

def gcm_siv_encrypt(kgk, nonce, pt, aad=b""):
    """AEAD_AES_128_GCM_SIV: returns ciphertext || tag."""
    h, kenc = siv_derive(kgk, nonce)
    pad = lambda b: b + bytes((-len(b)) % 16)
    lens = (8 * len(aad)).to_bytes(8, "little") + (8 * len(pt)).to_bytes(8, "little")
    s = bytearray(polyval(h, pad(aad) + pad(pt) + lens))
    for i in range(12):
        s[i] ^= nonce[i]
    s[15] &= 0x7F
    tag = aes128(kenc, bytes(s))
    ctr = bytearray(tag); ctr[15] |= 0x80
    ct = b""
    for i in range(0, len(pt), 16):
        ks = aes128(kenc, bytes(ctr))
        ct += bytes(a ^ b for a, b in zip(pt[i:i + 16], ks))
        c = (int.from_bytes(ctr[:4], "little") + 1) & 0xFFFFFFFF
        ctr[:4] = c.to_bytes(4, "little")
    return ct + tag

def siv_mac(kgk, aad):
    """The v2 tag: GCM-SIV, empty plaintext, fixed zero nonce."""
    return gcm_siv_encrypt(kgk, TAG_NONCE, b"", aad)

# Every honest GCM invocation on a TRIPLE key is recorded (key, IV) so the
# tests can check that no IV repeats under a triple key. (Tags have no IV.)
LEDGER = []

def split_mac_key(mac_key):
    """MAC_KEY_Si (32 bytes = the 256-bit parameter, big-endian) ->
    (K_req_i, K_rsp_i) = (bits 255..128, bits 127..0)."""
    assert len(mac_key) == 32
    return mac_key[:16], mac_key[16:]

def pseudo_header(direction, rank):
    """14 bytes in place of the Ethernet header in the MAC input:
    0^8 || direction || rank || 0^4."""
    return bytes(8) + bytes([direction, rank & 0xFF]) + bytes(4)

def mac_input(frame_upto_tag, direction, rank):
    """MAC AAD: frame bytes 0..X-1 (X = tag offset) with bytes 0..13 replaced
    by the pseudo-header. len = X; block k = frame bytes 16k..16k+15."""
    return pseudo_header(direction, rank) + frame_upto_tag[14:]

# ---- frame pieces (v1 layout) ------------------------------------------------
def mac_for_rank(r):
    return MAC_PREFIX + bytes([r & 0xFF])

def pilot_header(sender, receiver, tag, items, flags, seq):
    h = (mac_for_rank(receiver) + mac_for_rank(sender) + struct.pack(">H", ETHERTYPE)
         + PILOT_MAGIC + bytes([PILOT_VERSION, MSG_TYPE_VECTOR]) + struct.pack(">H", HDR_LEN)
         + struct.pack(">HHIIII", sender, receiver, tag, items, items * 8, flags)
         + struct.pack(">I", seq))
    assert len(h) == 46
    return h

# ---- PRNG stand-in (xoshiro256++) -------------------------------------------
class Xoshiro:
    def __init__(self, seed32):
        self.s = [int.from_bytes(seed32[8 * k:8 * k + 8], "big") for k in range(4)]
        assert any(self.s)
    def next(self):
        s = self.s
        rotl = lambda x, k: ((x << k) | (x >> (64 - k))) & M64
        r = (rotl((s[0] + s[3]) & M64, 23) + s[0]) & M64
        t = (s[1] << 17) & M64
        s[2] ^= s[0]; s[3] ^= s[1]; s[1] ^= s[2]; s[0] ^= s[3]; s[2] ^= t
        s[3] = rotl(s[3], 45)
        return r

# ---- the switch ----------------------------------------------------------------
class Switch:
    """Behavioural model of the v2 switch: generator + tags + SEQ/RSEQ.
    `seed` is the per-boot seed (seed_valid/seed_data), fresh every boot.
    Constructing a new Switch = a reboot: SEQ marks and RSEQ restart."""
    def __init__(self, aes_keys, mac_keys, seed):
        self.aes = list(aes_keys)
        self.k_req = [split_mac_key(m)[0] for m in mac_keys]
        self.k_rsp = [split_mac_key(m)[1] for m in mac_keys]
        self.prng = Xoshiro(seed)
        # K_boot: two PRNG draws, never sent anywhere, only derives P_sw
        self.k_boot = self.prng.next().to_bytes(8, "big") + self.prng.next().to_bytes(8, "big")
        self.p_sw = aes128(self.k_boot, bytes(16))[:6]     # 48 bits, per boot
        self.triple_ctr = 0
        self.last_seq = [0, 0]
        self.seq_win = [SEQ_WIN_ALL, SEQ_WIN_ALL]   # bit d: last_seq - d seen
        self.rseq = [0, 0]
        self.fifo = [[], []]
        self.drops = {}

    def _drop(self, why):
        self.drops[why] = self.drops.get(why, 0) + 1
        return None

    def generate(self, n=1):
        """n triples -> one 52-byte entry per server each (IV || CT 24 || tag)."""
        for _ in range(n):
            assert self.triple_ctr < CTR_LIMIT - 1, "triple counter exhausted: stop until reboot"
            a, b = self.prng.next(), self.prng.next()
            c = a & b
            s0 = [self.prng.next(), self.prng.next(), self.prng.next()]
            s1 = [s0[0] ^ a, s0[1] ^ b, s0[2] ^ c]
            iv = self.p_sw + self.triple_ctr.to_bytes(6, "big")
            self.triple_ctr += 1
            for i, sh in ((0, s0), (1, s1)):
                ct, tag = gcm_encrypt(self.aes[i], iv, struct.pack(">QQQ", *sh))
                LEDGER.append((bytes(self.aes[i]), iv, f"triple entry s{i}"))
                self.fifo[i].append(iv + ct + tag)

    def on_request(self, f):
        if len(f) < REQ_HDR_BYTES or struct.unpack(">I", f[38:42])[0] & 1 == 0 \
           or f[46:54] != REQUEST_MAGIC:
            return self._drop("not a request")
        i, r = struct.unpack(">HH", f[22:26])
        if i not in RANK_SERVER or r not in RANK_SERVER:
            return self._drop("bad ranks")
        p = struct.unpack(">Q", f[78:86])[0]
        t = REQ_HDR_BYTES + 8 * p
        if len(f) < t + TAG_BYTES:
            return self._drop("truncated")
        if siv_mac(self.k_req[i], mac_input(f[:t], DIR_REQ, i)) != f[t:t + TAG_BYTES]:
            return self._drop("bad tag")
        seq = struct.unpack(">I", f[42:46])[0]
        ls, w = self.last_seq[i], self.seq_win[i]
        if seq > ls:
            sh = seq - ls
            self.seq_win[i] = 1 if sh >= SEQ_WIN else ((w << sh) | 1) & SEQ_WIN_ALL
            self.last_seq[i] = seq
        elif ls - seq < SEQ_WIN and not (w >> (ls - seq)) & 1:
            self.seq_win[i] = w | (1 << (ls - seq))
        else:
            return self._drop("replay / stale SEQ")
        j = 1 - i
        if self.rseq[j] >= SEQ_LIMIT:
            return self._drop("destination RSEQ exhausted")
        bmt = struct.unpack(">Q", f[70:78])[0]
        nb = BUNDLE if bmt else 0
        need = min(bmt, nb)
        if len(self.fifo[j]) < need:
            self.generate(need - len(self.fifo[j]))
        tag32, lane = f[26:30], bytes(4) + f[66:70]        # RTL: low 32 bits of lane
        self.rseq[j] += 1
        items = 7 + p + 3 * nb
        hdr = (mac_for_rank(j) + MAC_PREFIX + b"\x03" + struct.pack(">H", ETHERTYPE)
               + PILOT_MAGIC + bytes([PILOT_VERSION, MSG_TYPE_VECTOR]) + struct.pack(">H", HDR_LEN)
               + struct.pack(">HH", i, j) + tag32 + struct.pack(">II", items, items * 8)
               + struct.pack(">I", FLAG_SWITCH_ENV) + struct.pack(">I", self.rseq[j])
               + ENVELOPE_MAGIC + struct.pack(">QQQQ", p, 3 * nb, i, j)
               + bytes(4) + tag32 + lane)
        assert len(hdr) == 102
        trailer = b"".join(self.fifo[j].pop(0) if k < bmt else bytes(ENTRY) for k in range(nb))
        body = hdr + f[REQ_HDR_BYTES:t] + trailer
        return j, body + siv_mac(self.k_rsp[j], mac_input(body, DIR_RSP, j))

# ---- a server ----------------------------------------------------------------
class Server:
    """SEQ and the RSEQ mark are what the server keeps; boot() models a
    reboot WITHOUT persistent storage (both restart)."""
    def __init__(self, i, aes_key, mac_key):
        self.i, self.aes = i, aes_key
        self.k_req, self.k_rsp = split_mac_key(mac_key)
        self.boot()

    def boot(self, seq=0, rseq_mark=0):
        self.seq, self.rseq_mark = seq, rseq_mark
        self.shares, self.rejects = [], {}

    def _rej(self, why):
        self.rejects[why] = self.rejects.get(why, 0) + 1
        return None

    def request(self, receiver, tag, lane, bmt_count, payload):
        assert self.seq < SEQ_LIMIT, "SEQ exhausted"
        self.seq += 1
        items = 5 + len(payload)
        f = (pilot_header(self.i, receiver, tag, items, FLAG_SWITCH_REQ, self.seq)
             + REQUEST_MAGIC + struct.pack(">QQQQ", tag, lane, bmt_count, len(payload))
             + b"".join(struct.pack(">Q", w) for w in payload))
        return f + siv_mac(self.k_req, mac_input(f, DIR_REQ, self.i))

    def on_response(self, f):
        """Verify as the destination does; returns the decrypted shares."""
        if len(f) < 102 + TAG_BYTES or f[46:54] != ENVELOPE_MAGIC:
            return self._rej("not a response")
        p, tw = struct.unpack(">QQ", f[54:70])
        L = 102 + 8 * p + (tw // 3) * ENTRY
        if len(f) != L + TAG_BYTES or struct.unpack(">H", f[24:26])[0] != self.i:
            return self._rej("length / destination")
        if siv_mac(self.k_rsp, mac_input(f[:L], DIR_RSP, self.i)) != f[L:]:
            return self._rej("bad RTAG")
        rseq = struct.unpack(">I", f[42:46])[0]
        if not rseq > self.rseq_mark:
            return self._rej("replay / stale RSEQ")
        self.rseq_mark = rseq
        out = []
        tr = f[102 + 8 * p:L]
        for k in range(tw // 3):
            e = tr[ENTRY * k:ENTRY * (k + 1)]
            if e == bytes(ENTRY):
                continue
            pt = gcm_decrypt(self.aes, e[:12], e[12:36], e[36:52])
            if pt is None:
                return self._rej("triple entry fails GCM")
            out.append(struct.unpack(">QQQ", pt))
        self.shares += out
        return out
