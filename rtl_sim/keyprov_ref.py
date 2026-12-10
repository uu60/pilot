#!/usr/bin/env python3
"""keyprov_ref.py -- reference for the per-run session keys (server -> switch).

Mirrors runtime/comm/src/comm/security/BmtKeyProvisioning.cpp:

    long-term:   PK_sw / sk_sw  switch X25519 pair
                 ID_i           32-byte identity key, server i and switch only
    server i, every start:
                 M_i = 32 fresh random bytes (session master secret)
                 (e, E) = fresh ephemeral X25519 pair
    ss = X25519(e, PK_sw)
    W  = HKDF-SHA256(salt="pilot-keywrap-v2", ikm=ss, info=u32 rank || E || PK_sw)[:16]
    C || T = AES-128-GCM(W, IV=0^12, AAD="PILTKEY2" || u32 rank || E, M_i)
    H  = HMAC-SHA256(ID_i, words 0..11)
    message words: KEY_MAGIC, rank, E (4), C (4), T (2), H (4)

    K_bmt || K_req || K_rsp = HKDF-SHA256(salt="pilot-session-v1", ikm=M_i,
                                          info="PILOTSK1" || u32 rank)[:48]

Switch: HMAC first (fails -> forged, dropped), first valid key per server per
run only (later -> duplicate, dropped), then decrypt (fails -> unusable).

Run as a script: self-checks and prints the fixed test vector that
runtime/test/BmtKeyProvisioningTest.cpp checks byte for byte. Needs the
`cryptography` package.
"""
import hmac
import hashlib
import os
import struct
import sys

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from cryptography.exceptions import InvalidTag

KEY_MAGIC = 0x50494C544B455932          # "PILTKEY2"
SALT = b"pilot-keywrap-v2"
SESSION_SALT = b"pilot-session-v1"
SESSION_LABEL = b"PILOTSK1"
MESSAGE_WORDS = 16
MAC_OFFSET = 12


class Forged(ValueError):
    pass


def _raw_pub(priv):
    return priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


def _wrap_key(rank, ss, e_pub, sw_pub):
    info = struct.pack(">I", rank) + e_pub + sw_pub
    return HKDF(algorithm=hashes.SHA256(), length=16, salt=SALT, info=info).derive(ss)


def _aad(rank, e_pub):
    return struct.pack(">QI", KEY_MAGIC, rank) + e_pub


def _words(b):
    return [struct.unpack(">q", b[i:i + 8])[0] for i in range(0, len(b), 8)]


def _bytes(words):
    return b"".join(struct.pack(">q", w) for w in words)


def _mac(words, identity):
    return hmac.new(identity, _bytes(words[:MAC_OFFSET]), hashlib.sha256).digest()


def session_keys(rank, master):
    okm = HKDF(algorithm=hashes.SHA256(), length=48, salt=SESSION_SALT,
               info=SESSION_LABEL + struct.pack(">I", rank)).derive(master)
    return okm[:16], okm[16:32], okm[32:48]          # K_bmt, K_req, K_rsp


def wrap(rank, master, sw_pub, identity, eph_priv_bytes=None):
    eph = X25519PrivateKey.from_private_bytes(eph_priv_bytes or os.urandom(32))
    e_pub = _raw_pub(eph)
    ss = eph.exchange(X25519PublicKey.from_public_bytes(sw_pub))
    w = _wrap_key(rank, ss, e_pub, sw_pub)
    ct_tag = AESGCM(w).encrypt(bytes(12), master, _aad(rank, e_pub))
    words = [KEY_MAGIC, rank] + _words(e_pub) + _words(ct_tag)
    return words + _words(_mac(words, identity))


def authenticate(words, sender_rank, identity):
    if len(words) != MESSAGE_WORDS or words[0] != KEY_MAGIC:
        raise Forged("not a key message")
    if words[1] != sender_rank:
        raise Forged("rank does not match the sender")
    if not hmac.compare_digest(_bytes(words[MAC_OFFSET:]), _mac(words, identity)):
        raise Forged("HMAC")


def unwrap(words, sender_rank, sw_priv_bytes, identity):
    authenticate(words, sender_rank, identity)
    e_pub, ct_tag = _bytes(words[2:6]), _bytes(words[6:MAC_OFFSET])
    sw = X25519PrivateKey.from_private_bytes(sw_priv_bytes)
    ss = sw.exchange(X25519PublicKey.from_public_bytes(e_pub))
    w = _wrap_key(sender_rank, ss, e_pub, _raw_pub(sw))
    return AESGCM(w).decrypt(bytes(12), ct_tag, _aad(sender_rank, e_pub))   # raises InvalidTag


class Switch:
    """Accept logic of BmtKeyProvisioning::acceptAtSwitch."""

    def __init__(self, sw_priv, identities):
        self.sw_priv, self.ids, self.keys = sw_priv, identities, {}

    def accept(self, sender, words):
        try:
            authenticate(words, sender, self.ids[sender])
        except Forged:
            return "FORGED"
        if sender in self.keys:
            return "DUPLICATE"
        try:
            self.keys[sender] = session_keys(sender, unwrap(words, sender, self.sw_priv, self.ids[sender]))
        except InvalidTag:
            return "UNUSABLE"
        return "INSTALLED"


# fixed inputs of the test vector
VEC_SWITCH_PRIV = bytes(range(0x40, 0x60))
VEC_EPH_PRIV = bytes(range(0x80, 0xA0))
VEC_MASTER = bytes(range(0xC0, 0xE0))
VEC_IDENTITY = bytes(range(0xE0, 0x100))
VEC_RANK = 1


def _fails(fn):
    try:
        fn()
    except (InvalidTag, ValueError):
        return True
    return False


def main():
    sw_priv = os.urandom(32)
    sw_pub = _raw_pub(X25519PrivateKey.from_private_bytes(sw_priv))
    ids = {0: os.urandom(32), 1: os.urandom(32)}
    for rank in (0, 1):
        m = os.urandom(32)
        msg = wrap(rank, m, sw_pub, ids[rank])
        assert unwrap(msg, rank, sw_priv, ids[rank]) == m
        assert _fails(lambda: unwrap(msg, 1 - rank, sw_priv, ids[1 - rank])), "accepted under the other rank"
        assert _fails(lambda: unwrap(msg, rank, sw_priv, ids[1 - rank])), "accepted with another identity key"
        assert _fails(lambda: unwrap(msg, rank, os.urandom(32), ids[rank])), "accepted by another switch key"
        for i in range(1, MESSAGE_WORDS):
            t = list(msg)
            t[i] ^= 1
            assert _fails(lambda: unwrap(t, rank, sw_priv, ids[rank])), f"accepted with word {i} modified"
    m = os.urandom(32)
    assert wrap(0, m, sw_pub, ids[0]) != wrap(0, m, sw_pub, ids[0])      # fresh ephemeral
    kb, kq, kr = session_keys(0, m)
    assert len({kb, kq, kr}) == 3 and session_keys(1, m)[0] != kb

    # switch accept logic
    sw = Switch(sw_priv, ids)
    attacker = wrap(0, os.urandom(32), sw_pub, os.urandom(32))           # knows PK_sw, not ID_0
    assert sw.accept(0, attacker) == "FORGED"
    good = wrap(0, os.urandom(32), sw_pub, ids[0])
    assert sw.accept(0, good) == "INSTALLED"
    assert sw.accept(0, wrap(0, os.urandom(32), sw_pub, ids[0])) == "DUPLICATE"   # no swap mid-run
    assert sw.accept(0, good) == "DUPLICATE"                                       # replay mid-run
    # an old run's message against a switch with a new key pair
    sw2_priv = os.urandom(32)
    assert Switch(sw2_priv, ids).accept(0, good) == "UNUSABLE"

    # cross-run replay: a BMT entry made under run 1's key fails under run 2's
    k1, k2 = session_keys(0, os.urandom(32))[0], session_keys(0, os.urandom(32))[0]
    iv = os.urandom(12)
    entry = AESGCM(k1).encrypt(iv, os.urandom(24), b"aad")
    assert AESGCM(k1).decrypt(iv, entry, b"aad")
    assert _fails(lambda: AESGCM(k2).decrypt(iv, entry, b"aad"))

    vec_pub = _raw_pub(X25519PrivateKey.from_private_bytes(VEC_SWITCH_PRIV))
    v = wrap(VEC_RANK, VEC_MASTER, vec_pub, VEC_IDENTITY, VEC_EPH_PRIV)
    assert unwrap(v, VEC_RANK, VEC_SWITCH_PRIV, VEC_IDENTITY) == VEC_MASTER
    kb, kq, kr = session_keys(VEC_RANK, VEC_MASTER)
    print("PASS: key transport round trip, HMAC, first-key-only, rejections", file=sys.stderr)
    print("// test vector: switch priv 40..5f, ephemeral priv 80..9f, master c0..df,")
    print("// identity e0..ff, rank 1")
    print("const std::vector<int64_t> kVector{")
    print(",\n".join(f"    static_cast<int64_t>(0x{w & (2**64 - 1):016x}ULL)" for w in v))
    print("};")
    for name, k in (("kBmt", kb), ("kReq", kq), ("kRsp", kr)):
        print(f"const KP::Key {name}{{" + ", ".join(f"0x{b:02x}" for b in k) + "};")


if __name__ == "__main__":
    main()
