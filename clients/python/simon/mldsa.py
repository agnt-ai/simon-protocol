"""ML-DSA-65 and ML-DSA-87 verification (FIPS 204, ML-DSA.Verify with an empty context string), in pure Python.

Verification handles no secret, so nothing here needs to be constant time. Section numbers below are
FIPS 204's algorithms.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass

Q = 8_380_417
N = 256
D = 13
# The same in both parameter sets used here (FIPS 204 Table 1), so z packs in 20 bits and w1 in 4.
GAMMA1 = 1 << 19
GAMMA2 = (Q - 1) // 32


@dataclass(frozen=True)
class ParameterSet:
    """One row of FIPS 204 Table 1."""

    k: int
    l: int  # noqa: E741, FIPS 204's name
    eta: int
    tau: int
    lambda_: int
    omega: int

    @property
    def beta(self) -> int:
        return self.tau * self.eta

    @property
    def public_key_bytes(self) -> int:
        return 32 + self.k * 320

    @property
    def signature_bytes(self) -> int:
        return self.lambda_ // 4 + self.l * 640 + self.omega + self.k


ML_DSA_65 = ParameterSet(k=6, l=5, eta=4, tau=49, lambda_=192, omega=55)
ML_DSA_87 = ParameterSet(k=8, l=7, eta=2, tau=60, lambda_=256, omega=75)

_ZETAS = [pow(1753, int(f"{i:08b}"[::-1], 2), Q) for i in range(N)]
_N_INVERSE = pow(N, -1, Q)


def _ntt(f: list[int]) -> list[int]:
    """Algorithm 41."""
    w = [c % Q for c in f]
    m, length = 0, 128
    while length >= 1:
        for start in range(0, N, 2 * length):
            m += 1
            z = _ZETAS[m]
            for j in range(start, start + length):
                t = z * w[j + length] % Q
                w[j + length] = (w[j] - t) % Q
                w[j] = (w[j] + t) % Q
        length //= 2
    return w


def _inverse_ntt(w: list[int]) -> list[int]:
    """Algorithm 42."""
    f = list(w)
    m, length = N, 1
    while length < N:
        for start in range(0, N, 2 * length):
            m -= 1
            z = Q - _ZETAS[m]
            for j in range(start, start + length):
                t = f[j]
                f[j] = (t + f[j + length]) % Q
                f[j + length] = z * (t - f[j + length]) % Q
        length *= 2
    return [c * _N_INVERSE % Q for c in f]


def _unpack(data: bytes, bits: int) -> list[int]:
    """N coefficients of `bits` bits each, little-endian (SimpleBitUnpack, Algorithm 18)."""
    n, mask = int.from_bytes(data, "little"), (1 << bits) - 1
    return [(n >> (bits * i)) & mask for i in range(N)]


def _pack(coefficients: list[int], bits: int) -> bytes:
    """SimpleBitPack, Algorithm 16."""
    n = 0
    for i, c in enumerate(coefficients):
        n |= c << (bits * i)
    return n.to_bytes(bits * N // 8, "little")


def _rej_ntt_poly(seed: bytes) -> list[int]:
    """Algorithm 30: coefficients below q, three bytes at a time, from SHAKE128."""
    out: list[int] = []
    length = 840
    while True:
        stream = hashlib.shake_128(seed).digest(length)
        out.clear()
        for i in range(0, length - 2, 3):
            c = stream[i] | stream[i + 1] << 8 | (stream[i + 2] & 0x7F) << 16
            if c < Q:
                out.append(c)
                if len(out) == N:
                    return out
        length *= 2


def _sample_in_ball(seed: bytes, tau: int) -> list[int]:
    """Algorithm 29: tau coefficients of +1 or -1, the rest 0."""
    length = 8 + 4 * tau
    while True:
        stream = hashlib.shake_256(seed).digest(length)
        signs, pos = int.from_bytes(stream[:8], "little"), 8
        c = [0] * N
        try:
            for i in range(N - tau, N):
                while stream[pos] > i:
                    pos += 1
                j = stream[pos]
                pos += 1
                c[i], c[j] = c[j], 1 - 2 * (signs & 1)
                signs >>= 1
            return c
        except IndexError:
            length *= 2


def _hints(data: bytes, k: int, omega: int) -> list[list[int]] | None:
    """HintBitUnpack, Algorithm 21: None when the hint is malformed."""
    h = [[0] * N for _ in range(k)]
    index = 0
    for i in range(k):
        end = data[omega + i]
        if end < index or end > omega:
            return None
        first = index
        while index < end:
            if index > first and data[index - 1] >= data[index]:
                return None
            h[i][data[index]] = 1
            index += 1
    return h if not any(data[index:omega]) else None


def _use_hint(hint: int, r: int) -> int:
    """UseHint, Algorithm 40, with Decompose, Algorithm 36."""
    r0 = r % (2 * GAMMA2)
    if r0 > GAMMA2:
        r0 -= 2 * GAMMA2
    if r - r0 == Q - 1:
        r1, r0 = 0, r0 - 1
    else:
        r1 = (r - r0) // (2 * GAMMA2)
    if not hint:
        return r1
    return (r1 + 1) % 16 if r0 > 0 else (r1 - 1) % 16


def verify(params: ParameterSet, public: bytes, message: bytes, signature: bytes) -> bool:
    """ML-DSA.Verify (Algorithm 3) with an empty context, then ML-DSA.Verify_internal (Algorithm 8)."""
    k, l_, c_bytes = params.k, params.l, params.lambda_ // 4
    if len(public) != params.public_key_bytes or len(signature) != params.signature_bytes:
        return False
    rho = public[:32]
    t1 = [_unpack(public[32 + 320 * i : 32 + 320 * (i + 1)], 10) for i in range(k)]

    c_tilde = signature[:c_bytes]
    z_bytes = signature[c_bytes : c_bytes + l_ * 640]
    z = [[GAMMA1 - c for c in _unpack(z_bytes[640 * i : 640 * (i + 1)], 20)] for i in range(l_)]
    h = _hints(signature[c_bytes + l_ * 640 :], k, params.omega)
    if h is None or any(abs(c) >= GAMMA1 - params.beta for poly in z for c in poly):
        return False

    tr = hashlib.shake_256(public).digest(64)
    mu = hashlib.shake_256(tr + b"\x00\x00" + message).digest(64)
    c_hat = _ntt(_sample_in_ball(c_tilde, params.tau))
    z_hat = [_ntt(poly) for poly in z]
    w1 = bytearray()
    for i in range(k):
        t1_hat = _ntt([c << D for c in t1[i]])
        acc = [-(a * b) for a, b in zip(c_hat, t1_hat, strict=True)]
        for j in range(l_):
            a_hat = _rej_ntt_poly(rho + bytes([j, i]))
            acc = [x + a * b for x, a, b in zip(acc, a_hat, z_hat[j], strict=True)]
        w_approx = _inverse_ntt([x % Q for x in acc])
        w1 += _pack([_use_hint(hint, r) for hint, r in zip(h[i], w_approx, strict=True)], 4)
    return hashlib.shake_256(mu + bytes(w1)).digest(c_bytes) == c_tilde
