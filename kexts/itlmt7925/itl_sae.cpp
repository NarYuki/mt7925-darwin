// SPDX-License-Identifier: BSD-3-Clause-Clear
// Copyright (c) 2026 thanhnndev and contributors
// itl_sae.cpp - see itl_sae.h. P-256 arithmetic: 8 x 32-bit little-endian limbs, Montgomery multiplication for the field,
// Jacobian coordinates for points. Plain C++, no OS calls (also built by test/sae_test.cpp).
#include "itl_sae.h"
#include "itl_wpa.h"
#include <string.h>

namespace {

typedef uint32_t bn[8];

// p, n, b of P-256 (little-endian limbs)
const bn P = {0xffffffff, 0xffffffff, 0xffffffff, 0x00000000, 0x00000000, 0x00000000, 0x00000001, 0xffffffff};
const bn N = {0xfc632551, 0xf3b9cac2, 0xa7179e84, 0xbce6faad, 0xffffffff, 0xffffffff, 0x00000000, 0xffffffff};
const bn B = {0x27d2604b, 0x3bce3c3e, 0xcc53b0f6, 0x651d06b0, 0x769886bc, 0xb3ebbd55, 0xaa3a93e7, 0x5ac635d8};
const bn GX = {0xd898c296, 0xf4a13945, 0x2deb33a0, 0x77037d81, 0x63a440f2, 0xf8bce6e5, 0xe12c4247, 0x6b17d1f2};
const bn GY = {0x37bf51f5, 0xcbb64068, 0x6b315ece, 0x2bce3357, 0x7c0f9e16, 0x8ee7eb4a, 0xfe1a7f9b, 0x4fe342e2};

inline void bset(bn r, const bn a) { memcpy(r, a, sizeof(bn)); }
inline void bzero8(bn r) { memset(r, 0, sizeof(bn)); }
inline bool biszero(const bn a) { uint32_t o = 0; for (int i = 0; i < 8; i++) o |= a[i]; return o == 0; }

int bcmp8(const bn a, const bn b)
{
    for (int i = 7; i >= 0; i--) if (a[i] != b[i]) return a[i] < b[i] ? -1 : 1;
    return 0;
}

uint32_t badd(bn r, const bn a, const bn b)
{
    uint64_t c = 0;
    for (int i = 0; i < 8; i++) { c += (uint64_t)a[i] + b[i]; r[i] = (uint32_t)c; c >>= 32; }
    return (uint32_t)c;
}

uint32_t bsub(bn r, const bn a, const bn b)
{
    int64_t c = 0;
    for (int i = 0; i < 8; i++) { c += (int64_t)a[i] - b[i]; r[i] = (uint32_t)c; c >>= 32; }
    return (uint32_t)(c & 1);
}

void madd(bn r, const bn a, const bn b, const bn m)
{
    uint32_t c = badd(r, a, b);
    if (c || bcmp8(r, m) >= 0) bsub(r, r, m);
}

void msub(bn r, const bn a, const bn b, const bn m)
{
    if (bsub(r, a, b)) badd(r, r, m);
}

void from_be(bn r, const uint8_t *s)
{
    for (int i = 0; i < 8; i++)
        r[i] = (uint32_t)s[31 - 4 * i] | (uint32_t)s[30 - 4 * i] << 8 | (uint32_t)s[29 - 4 * i] << 16 | (uint32_t)s[28 - 4 * i] << 24;
}

void to_be(uint8_t *s, const bn a)
{
    for (int i = 0; i < 8; i++) {
        s[31 - 4 * i] = (uint8_t)a[i]; s[30 - 4 * i] = (uint8_t)(a[i] >> 8);
        s[29 - 4 * i] = (uint8_t)(a[i] >> 16); s[28 - 4 * i] = (uint8_t)(a[i] >> 24);
    }
}

// ---- field arithmetic mod p, Montgomery form (R = 2^256) ----------------------------------------------------------------
struct Field {
    uint32_t inv;          // -p^-1 mod 2^32
    bn r2;                 // R^2 mod p
    bn one;                // R mod p
};

const Field &field()
{
    static Field f;
    static bool ready;
    if (!ready) {
        uint32_t x = 1;
        for (int i = 0; i < 5; i++) x *= 2 - P[0] * x;  // Newton: x = p^-1 mod 2^32
        f.inv = (uint32_t)(0u - x);
        bn t = {1};
        for (int i = 0; i < 512; i++) {
            madd(t, t, t, P);
            if (i == 255) bset(f.one, t);
        }
        bset(f.r2, t);
        ready = true;
    }
    return f;
}

void fmul(bn r, const bn a, const bn b)
{
    const Field &F = field();
    uint32_t t[10] = {0};
    for (int i = 0; i < 8; i++) {
        uint64_t c = 0;
        for (int j = 0; j < 8; j++) { c += (uint64_t)t[j] + (uint64_t)a[j] * b[i]; t[j] = (uint32_t)c; c >>= 32; }
        c += t[8]; t[8] = (uint32_t)c; t[9] = (uint32_t)(c >> 32);
        uint32_t m = t[0] * F.inv;
        c = ((uint64_t)t[0] + (uint64_t)m * P[0]) >> 32;
        for (int j = 1; j < 8; j++) { c += (uint64_t)t[j] + (uint64_t)m * P[j]; t[j - 1] = (uint32_t)c; c >>= 32; }
        c += t[8]; t[7] = (uint32_t)c; c >>= 32;
        t[8] = t[9] + (uint32_t)c;
        t[9] = 0;
    }
    bn res;
    memcpy(res, t, sizeof(bn));
    if (t[8] || bcmp8(res, P) >= 0) bsub(res, res, P);
    bset(r, res);
}

inline void fsqr(bn r, const bn a) { fmul(r, a, a); }
inline void fadd(bn r, const bn a, const bn b) { madd(r, a, b, P); }
inline void fsub(bn r, const bn a, const bn b) { msub(r, a, b, P); }
void tomont(bn r, const bn a) { fmul(r, a, field().r2); }
void frommont(bn r, const bn a) { bn one = {1}; fmul(r, a, one); }

// r = a^e (a in Montgomery form, e a plain integer)
void fpow(bn r, const bn a, const bn e)
{
    bn acc;
    bset(acc, field().one);
    for (int i = 255; i >= 0; i--) {
        fsqr(acc, acc);
        if ((e[i / 32] >> (i % 32)) & 1) fmul(acc, acc, a);
    }
    bset(r, acc);
}

void finv(bn r, const bn a)
{
    bn e;
    bn two = {2};
    bsub(e, P, two);
    fpow(r, a, e);
}

// sqrt for p = 3 mod 4: a^((p+1)/4)
void fsqrt(bn r, const bn a)
{
    bn e, one = {1};
    badd(e, P, one);                                     // p + 1 does not overflow 256 bits (p < 2^256 - 1)
    for (int i = 0; i < 8; i++) e[i] = (e[i] >> 2) | (i < 7 ? e[i + 1] << 30 : 0);
    fpow(r, a, e);
}

// 1 when a (Montgomery) is a non-zero quadratic residue
bool fis_qr(const bn a)
{
    if (biszero(a)) return false;
    bn e, one = {1}, t;
    bsub(e, P, one);
    for (int i = 0; i < 8; i++) e[i] = (e[i] >> 1) | (i < 7 ? e[i + 1] << 31 : 0);
    fpow(t, a, e);
    return bcmp8(t, field().one) == 0;
}

// y^2 = x^3 - 3x + b (all Montgomery)
void curve_rhs(bn r, const bn x)
{
    bn t, bm, x3;
    fsqr(t, x);
    fmul(x3, t, x);
    fadd(t, x, x);
    fadd(t, t, x);                                       // 3x
    fsub(x3, x3, t);
    tomont(bm, B);
    fadd(r, x3, bm);
}

// ---- points (Jacobian, Montgomery coordinates; Z = 0 is the point at infinity) -------------------------------------------
struct Pt { bn x, y, z; };

void pt_set_affine(Pt &p, const bn xm, const bn ym)
{
    bset(p.x, xm); bset(p.y, ym); bset(p.z, field().one);
}

void pt_dbl(Pt &r, const Pt &p)
{
    if (biszero(p.z) || biszero(p.y)) { bzero8(r.x); bzero8(r.y); bzero8(r.z); return; }
    bn delta, gamma, beta, alpha, t1, t2, x3, y3, z3;
    fsqr(delta, p.z);
    fsqr(gamma, p.y);
    fmul(beta, p.x, gamma);
    fsub(t1, p.x, delta);
    fadd(t2, p.x, delta);
    fmul(alpha, t1, t2);
    fadd(t1, alpha, alpha);
    fadd(alpha, t1, alpha);                              // alpha = 3 (X - delta)(X + delta)
    fsqr(x3, alpha);
    fadd(t1, beta, beta); fadd(t1, t1, t1); fadd(t2, t1, t1);  // t1 = 4 beta, t2 = 8 beta
    fsub(x3, x3, t2);
    fadd(z3, p.y, p.z);
    fsqr(z3, z3);
    fsub(z3, z3, gamma);
    fsub(z3, z3, delta);
    fsub(t1, t1, x3);
    fmul(y3, alpha, t1);
    fsqr(t2, gamma);
    fadd(t2, t2, t2); fadd(t2, t2, t2); fadd(t2, t2, t2);   // 8 gamma^2
    fsub(y3, y3, t2);
    bset(r.x, x3); bset(r.y, y3); bset(r.z, z3);
}

void pt_add(Pt &r, const Pt &a, const Pt &b)
{
    if (biszero(a.z)) { r = b; return; }
    if (biszero(b.z)) { r = a; return; }
    bn z1z1, z2z2, u1, u2, s1, s2, h, rr, t, h2, h3, x3, y3, z3;
    fsqr(z1z1, a.z);
    fsqr(z2z2, b.z);
    fmul(u1, a.x, z2z2);
    fmul(u2, b.x, z1z1);
    fmul(t, b.z, z2z2); fmul(s1, a.y, t);
    fmul(t, a.z, z1z1); fmul(s2, b.y, t);
    fsub(h, u2, u1);
    fsub(rr, s2, s1);
    if (biszero(h)) {
        if (biszero(rr)) { pt_dbl(r, a); return; }
        bzero8(r.x); bzero8(r.y); bzero8(r.z);
        return;
    }
    fsqr(h2, h);
    fmul(h3, h2, h);
    fmul(u1, u1, h2);                                    // U1 H^2
    fsqr(x3, rr);
    fsub(x3, x3, h3);
    fsub(x3, x3, u1);
    fsub(x3, x3, u1);
    fsub(t, u1, x3);
    fmul(y3, rr, t);
    fmul(t, s1, h3);
    fsub(y3, y3, t);
    fmul(z3, a.z, b.z);
    fmul(z3, z3, h);
    bset(r.x, x3); bset(r.y, y3); bset(r.z, z3);
}

void pt_mul(Pt &r, const bn k, const Pt &p)
{
    Pt acc;
    bzero8(acc.x); bzero8(acc.y); bzero8(acc.z);
    for (int i = 255; i >= 0; i--) {
        pt_dbl(acc, acc);
        if ((k[i / 32] >> (i % 32)) & 1) pt_add(acc, acc, p);
    }
    r = acc;
}

// affine, normal (non-Montgomery) coordinates; false for infinity
bool pt_affine(const Pt &p, bn x, bn y)
{
    if (biszero(p.z)) return false;
    bn zi, zi2, t;
    finv(zi, p.z);
    fsqr(zi2, zi);
    fmul(t, p.x, zi2);
    frommont(x, t);
    fmul(zi2, zi2, zi);
    fmul(t, p.y, zi2);
    frommont(y, t);
    return true;
}

bool pt_from_affine(Pt &p, const bn x, const bn y)
{
    if (bcmp8(x, P) >= 0 || bcmp8(y, P) >= 0) return false;
    bn xm, ym, l, r;
    tomont(xm, x);
    tomont(ym, y);
    fsqr(l, ym);
    curve_rhs(r, xm);
    if (bcmp8(l, r) != 0) return false;
    pt_set_affine(p, xm, ym);
    return true;
}

void pt_base(Pt &g)
{
    bn x, y;
    tomont(x, GX);
    tomont(y, GY);
    pt_set_affine(g, x, y);
}

// value (big-endian, `len` bytes up to 64) mod p, normal form
void mod_p_wide(bn r, const uint8_t *v, size_t len)
{
    uint8_t buf[64] = {0};
    memcpy(buf + 64 - len, v, len);
    bn hi, lo, t;
    from_be(hi, buf);
    from_be(lo, buf + 32);
    if (bcmp8(hi, P) >= 0) bsub(hi, hi, P);
    if (bcmp8(lo, P) >= 0) bsub(lo, lo, P);
    // hi * 2^256 mod p = mont(hi, R^2) = hi * R
    fmul(t, hi, field().r2);
    madd(r, t, lo, P);
}

void addr_max_min(uint8_t out[12], const uint8_t a[6], const uint8_t b[6])
{
    bool aFirst = memcmp(a, b, 6) > 0;
    memcpy(out, aFirst ? a : b, 6);
    memcpy(out + 6, aFirst ? b : a, 6);
}

// Simplified SWU for P-256 (z = -10), IEEE 802.11-2020 12.4.4.2.3 / RFC 9380; u in normal form, result affine normal form
void sswu(const bn u, bn ox, bn oy)
{
    bn um, z, t1, t2, m, t, x1, x2, gx1, gx2, x, v, y, bm, tmp;
    bn ten = {10};
    tomont(um, u);
    tomont(t, ten);
    bzero8(z);
    fsub(z, z, t);                                       // z = -10
    tomont(bm, B);
    fsqr(t1, um);
    fmul(t1, z, t1);                                     // t1 = z u^2
    fsqr(t2, t1);                                        // z^2 u^4
    fadd(m, t2, t1);
    bool l = biszero(m);
    finv(t, m);                                          // 0 when m = 0
    if (l) {
        // x1 = b / (z a) = b / 30
        bn thirty = {30};
        tomont(tmp, thirty);
        finv(tmp, tmp);
        fmul(x1, bm, tmp);
    } else {
        // x1 = (-b / a)(1 + t) = (b / 3)(1 + t)
        bn three = {3};
        tomont(tmp, three);
        finv(tmp, tmp);
        fmul(tmp, bm, tmp);
        fadd(t, t, field().one);
        fmul(x1, tmp, t);
    }
    curve_rhs(gx1, x1);
    fmul(x2, t1, x1);
    curve_rhs(gx2, x2);
    bool qr = fis_qr(gx1);
    bset(v, qr ? gx1 : gx2);
    bset(x, qr ? x1 : x2);
    fsqrt(y, v);
    bn yn;
    frommont(yn, y);
    if ((u[0] & 1) != (yn[0] & 1)) {
        bn zero8 = {0};
        msub(yn, zero8, yn, P);
    }
    frommont(ox, x);
    bset(oy, yn);
}

} // namespace

int itl_p256_mul_base(const uint8_t k[32], uint8_t out[64])
{
    bn kk, x, y;
    from_be(kk, k);
    Pt g, r;
    pt_base(g);
    pt_mul(r, kk, g);
    if (!pt_affine(r, x, y)) return -1;
    to_be(out, x);
    to_be(out + 32, y);
    return 0;
}

int itl_sae_pwe(itl_sae *s, bool h2e, const uint8_t *password, size_t plen, const uint8_t *ssid, size_t slen,
                const uint8_t sta[6], const uint8_t ap[6])
{
    memset(s, 0, sizeof(*s));
    s->h2e = h2e;
    uint8_t addrs[12];
    addr_max_min(addrs, sta, ap);
    if (!h2e) {
        // hunting and pecking: at least 40 rounds (12.4.4.2.2), the first quadratic residue wins
        uint8_t pbytes[32], seed[32], val[32];
        to_be(pbytes, P);
        bool found = false;
        bn fx;
        int odd = 0;
        for (uint8_t counter = 1; counter <= 40 || !found; counter++) {
            if (counter == 0) return -1;                     // wrapped: no element for this password
            itl_hmac_sha256(addrs, 12, password, plen, &counter, 1, nullptr, 0, seed);
            itl_kdf_sha256(seed, 32, "SAE Hunting and Pecking", pbytes, 32, val, 32);
            bn x;
            from_be(x, val);
            if (bcmp8(x, P) >= 0) continue;
            bn xm, rhs;
            tomont(xm, x);
            curve_rhs(rhs, xm);
            if (!found && fis_qr(rhs)) {
                found = true;
                bset(fx, x);
                odd = seed[31] & 1;
            }
        }
        bn xm, rhs, y, yn;
        tomont(xm, fx);
        curve_rhs(rhs, xm);
        fsqrt(y, rhs);
        frommont(yn, y);
        if ((int)(yn[0] & 1) != odd) { bn z = {0}; msub(yn, z, yn, P); }
        bset(s->pwe[0], fx);
        bset(s->pwe[1], yn);
        memset(seed, 0, sizeof(seed));
        memset(val, 0, sizeof(val));
        return 0;
    }
    // hash to element: PT = SSWU(u1) + SSWU(u2), PWE = val * PT
    uint8_t prk[32], v[48];
    itl_hkdf_extract(ssid, slen, password, plen, prk);
    Pt p1, p2, pt;
    bn u, x, y;
    itl_hkdf_expand(prk, "SAE Hash to Element u1 P1", v, sizeof(v));
    mod_p_wide(u, v, sizeof(v));
    sswu(u, x, y);
    if (!pt_from_affine(p1, x, y)) return -2;
    itl_hkdf_expand(prk, "SAE Hash to Element u2 P2", v, sizeof(v));
    mod_p_wide(u, v, sizeof(v));
    sswu(u, x, y);
    if (!pt_from_affine(p2, x, y)) return -2;
    pt_add(pt, p1, p2);
    uint8_t zero[32] = {0}, h[32];
    itl_hmac_sha256(zero, 32, addrs, 12, nullptr, 0, nullptr, 0, h);
    bn val, nm1, one = {1};
    from_be(val, h);
    bsub(nm1, N, one);
    while (bcmp8(val, nm1) >= 0) bsub(val, val, nm1);
    badd(val, val, one);
    Pt pwe;
    pt_mul(pwe, val, pt);
    memset(prk, 0, sizeof(prk));
    memset(v, 0, sizeof(v));
    if (!pt_affine(pwe, s->pwe[0], s->pwe[1])) return -3;
    return 0;
}

int itl_sae_commit(itl_sae *s, const uint8_t rnd[64])
{
    bn two = {2}, r, m, sc;
    from_be(r, rnd);
    from_be(m, rnd + 32);
    if (bcmp8(r, two) < 0 || bcmp8(r, N) >= 0 || bcmp8(m, two) < 0 || bcmp8(m, N) >= 0) return -1;
    madd(sc, r, m, N);
    if (bcmp8(sc, two) < 0) return -1;
    Pt pwe, e;
    bn xm, ym, x, y;
    tomont(xm, s->pwe[0]);
    tomont(ym, s->pwe[1]);
    pt_set_affine(pwe, xm, ym);
    pt_mul(e, m, pwe);
    if (!pt_affine(e, x, y)) return -1;
    bn z = {0};
    msub(y, z, y, P);                                    // element = inverse(mask * PWE)
    bset(s->rand, r);
    bset(s->mask, m);
    to_be(s->scalar, sc);
    to_be(s->element, x);
    to_be(s->element + 32, y);
    return 0;
}

int itl_sae_process_commit(itl_sae *s, const uint8_t *scalar, const uint8_t *element)
{
    bn ps, one = {1}, ex, ey;
    from_be(ps, scalar);
    if (bcmp8(ps, one) <= 0 || bcmp8(ps, N) >= 0) return -1;
    from_be(ex, element);
    from_be(ey, element + 32);
    Pt pe, pwe, t, k;
    if (!pt_from_affine(pe, ex, ey)) return -2;
    if (!memcmp(scalar, s->scalar, 32) && !memcmp(element, s->element, 64)) return -3;   // reflection
    bn xm, ym;
    tomont(xm, s->pwe[0]);
    tomont(ym, s->pwe[1]);
    pt_set_affine(pwe, xm, ym);
    pt_mul(t, ps, pwe);
    pt_add(t, t, pe);
    pt_mul(k, s->rand, t);
    bn kx, ky;
    if (!pt_affine(k, kx, ky)) return -4;
    uint8_t kb[32], zero[32] = {0}, keyseed[32], ctx[32], kp[64];
    to_be(kb, kx);
    itl_hmac_sha256(zero, 32, kb, 32, nullptr, 0, nullptr, 0, keyseed);
    bn own, sum;
    from_be(own, s->scalar);
    madd(sum, own, ps, N);
    to_be(ctx, sum);
    itl_kdf_sha256(keyseed, 32, "SAE KCK and PMK", ctx, 32, kp, 64);
    memcpy(s->kck, kp, 32);
    memcpy(s->pmk, kp + 32, 32);
    memcpy(s->pmkid, ctx, 16);
    memcpy(s->peerScalar, scalar, 32);
    memcpy(s->peerElement, element, 64);
    memset(kb, 0, sizeof(kb)); memset(keyseed, 0, sizeof(keyseed)); memset(kp, 0, sizeof(kp));
    memset(kx, 0, sizeof(kx)); memset(ky, 0, sizeof(ky));
    return 0;
}

static void sae_cfm(const uint8_t kck[32], uint16_t sc, const uint8_t *s1, const uint8_t *e1, const uint8_t *s2,
                    const uint8_t *e2, uint8_t out[32])
{
    uint8_t buf[2 + 32 + 64 + 32 + 64];
    buf[0] = (uint8_t)sc; buf[1] = (uint8_t)(sc >> 8);
    memcpy(buf + 2, s1, 32);
    memcpy(buf + 34, e1, 64);
    memcpy(buf + 98, s2, 32);
    memcpy(buf + 130, e2, 64);
    itl_hmac_sha256(kck, 32, buf, sizeof(buf), nullptr, 0, nullptr, 0, out);
}

void itl_sae_confirm(const itl_sae *s, uint8_t out[32])
{
    sae_cfm(s->kck, s->sendConfirm, s->scalar, s->element, s->peerScalar, s->peerElement, out);
}

bool itl_sae_check_confirm(const itl_sae *s, uint16_t peerSendConfirm, const uint8_t confirm[32])
{
    uint8_t want[32], d = 0;
    sae_cfm(s->kck, peerSendConfirm, s->peerScalar, s->peerElement, s->scalar, s->element, want);
    for (int i = 0; i < 32; i++) d |= want[i] ^ confirm[i];
    return d == 0;
}

void itl_sae_clear(itl_sae *s)
{
    volatile uint8_t *p = (volatile uint8_t *)s;
    for (size_t i = 0; i < sizeof(*s); i++) p[i] = 0;
}
