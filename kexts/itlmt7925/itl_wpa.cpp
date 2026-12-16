// SPDX-License-Identifier: BSD-3-Clause-Clear
// Copyright (c) 2026 thanhnndev and contributors
// itl_wpa.cpp - see itl_wpa.h. Plain C++, no OS calls; also built by test/wpa_test.cpp on a normal host.
#include "itl_wpa.h"
#include <string.h>

// ------------------------------------------------------------------------------------------------
// SHA-1
// ------------------------------------------------------------------------------------------------
static inline uint32_t rol(uint32_t v, int s) { return (v << s) | (v >> (32 - s)); }

static void sha1_block(uint32_t h[5], const uint8_t *p)
{
    uint32_t w[80];
    for (int i = 0; i < 16; i++)
        w[i] = (uint32_t)p[4 * i] << 24 | (uint32_t)p[4 * i + 1] << 16 | (uint32_t)p[4 * i + 2] << 8 | p[4 * i + 3];
    for (int i = 16; i < 80; i++) w[i] = rol(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
    uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4];
    for (int i = 0; i < 80; i++) {
        uint32_t f, k;
        if (i < 20)      { f = (b & c) | (~b & d);           k = 0x5a827999; }
        else if (i < 40) { f = b ^ c ^ d;                    k = 0x6ed9eba1; }
        else if (i < 60) { f = (b & c) | (b & d) | (c & d);  k = 0x8f1bbcdc; }
        else             { f = b ^ c ^ d;                    k = 0xca62c1d6; }
        uint32_t t = rol(a, 5) + f + e + k + w[i];
        e = d; d = c; c = rol(b, 30); b = a; a = t;
    }
    h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e;
}

void itl_sha1_init(itl_sha1 *c)
{
    c->h[0] = 0x67452301; c->h[1] = 0xefcdab89; c->h[2] = 0x98badcfe; c->h[3] = 0x10325476; c->h[4] = 0xc3d2e1f0;
    c->len = 0; c->n = 0;
}

void itl_sha1_update(itl_sha1 *c, const void *d, size_t n)
{
    const uint8_t *p = (const uint8_t *)d;
    c->len += n;
    while (n) {
        size_t k = 64 - c->n;
        if (k > n) k = n;
        memcpy(c->buf + c->n, p, k);
        c->n += (uint32_t)k; p += k; n -= k;
        if (c->n == 64) { sha1_block(c->h, c->buf); c->n = 0; }
    }
}

void itl_sha1_final(itl_sha1 *c, uint8_t out[20])
{
    uint64_t bits = c->len * 8;
    uint8_t pad = 0x80;
    itl_sha1_update(c, &pad, 1);
    pad = 0;
    while (c->n != 56) itl_sha1_update(c, &pad, 1);
    uint8_t lb[8];
    for (int i = 0; i < 8; i++) lb[i] = (uint8_t)(bits >> (56 - 8 * i));
    itl_sha1_update(c, lb, 8);
    for (int i = 0; i < 5; i++) {
        out[4 * i] = (uint8_t)(c->h[i] >> 24); out[4 * i + 1] = (uint8_t)(c->h[i] >> 16);
        out[4 * i + 2] = (uint8_t)(c->h[i] >> 8); out[4 * i + 3] = (uint8_t)c->h[i];
    }
}

// ------------------------------------------------------------------------------------------------
// HMAC-SHA1, PBKDF2, PRF
// ------------------------------------------------------------------------------------------------
void itl_hmac_sha1(const uint8_t *key, size_t klen, const uint8_t *d1, size_t n1, const uint8_t *d2, size_t n2,
                   uint8_t out[20])
{
    uint8_t k[64], ip[64], op[64], inner[20];
    memset(k, 0, sizeof(k));
    if (klen > 64) { itl_sha1 c; itl_sha1_init(&c); itl_sha1_update(&c, key, klen); itl_sha1_final(&c, k); }
    else memcpy(k, key, klen);
    for (int i = 0; i < 64; i++) { ip[i] = k[i] ^ 0x36; op[i] = k[i] ^ 0x5c; }
    itl_sha1 c;
    itl_sha1_init(&c); itl_sha1_update(&c, ip, 64);
    if (n1) itl_sha1_update(&c, d1, n1);
    if (n2) itl_sha1_update(&c, d2, n2);
    itl_sha1_final(&c, inner);
    itl_sha1_init(&c); itl_sha1_update(&c, op, 64); itl_sha1_update(&c, inner, 20); itl_sha1_final(&c, out);
}

void itl_pbkdf2_sha1(const char *pass, size_t plen, const uint8_t *salt, size_t slen, uint32_t iter, uint8_t *out,
                     size_t olen)
{
    for (uint32_t blk = 1; olen; blk++) {
        uint8_t ctr[4] = { (uint8_t)(blk >> 24), (uint8_t)(blk >> 16), (uint8_t)(blk >> 8), (uint8_t)blk };
        uint8_t u[20], t[20];
        itl_hmac_sha1((const uint8_t *)pass, plen, salt, slen, ctr, 4, u);
        memcpy(t, u, 20);
        for (uint32_t i = 1; i < iter; i++) {
            itl_hmac_sha1((const uint8_t *)pass, plen, u, 20, nullptr, 0, u);
            for (int j = 0; j < 20; j++) t[j] ^= u[j];
        }
        size_t k = olen < 20 ? olen : 20;
        memcpy(out, t, k);
        out += k; olen -= k;
    }
}

void itl_prf_sha1(const uint8_t *key, size_t klen, const char *label, const uint8_t *data, size_t dlen, uint8_t *out,
                  size_t olen)
{
    uint8_t buf[192];
    size_t ll = strlen(label);
    if (ll + 1 + dlen + 1 > sizeof(buf)) return;
    memcpy(buf, label, ll);
    buf[ll] = 0;
    memcpy(buf + ll + 1, data, dlen);
    size_t m = ll + 1 + dlen;
    for (uint8_t i = 0; olen; i++) {
        uint8_t h[20];
        buf[m] = i;
        itl_hmac_sha1(key, klen, buf, m + 1, nullptr, 0, h);
        size_t k = olen < 20 ? olen : 20;
        memcpy(out, h, k);
        out += k; olen -= k;
    }
}

void itl_wpa_pmk(const char *pass, const uint8_t *ssid, size_t ssidlen, uint8_t pmk[32])
{
    itl_pbkdf2_sha1(pass, strlen(pass), ssid, ssidlen, 4096, pmk, 32);
}

void itl_wpa_ptk(const uint8_t pmk[32], const uint8_t aa[6], const uint8_t spa[6], const uint8_t anonce[32],
                 const uint8_t snonce[32], itl_ptk *ptk, bool tkip)
{
    uint8_t d[76], out[64];
    const uint8_t *lo = memcmp(aa, spa, 6) < 0 ? aa : spa, *hi = lo == aa ? spa : aa;
    memcpy(d, lo, 6); memcpy(d + 6, hi, 6);
    const uint8_t *nlo = memcmp(anonce, snonce, 32) < 0 ? anonce : snonce, *nhi = nlo == anonce ? snonce : anonce;
    memcpy(d + 12, nlo, 32); memcpy(d + 44, nhi, 32);
    itl_prf_sha1(pmk, 32, "Pairwise key expansion", d, sizeof(d), out, tkip ? 64 : 48);
    memcpy(ptk->kck, out, 16); memcpy(ptk->kek, out + 16, 16); memcpy(ptk->tk, out + 32, 16);
    bzero(ptk->mic, sizeof(ptk->mic));
    if (tkip) memcpy(ptk->mic, out + 48, 16);                // TX MIC key then RX MIC key, the order the PRF produces
}

// ------------------------------------------------------------------------------------------------
// AES-128 (decrypt) and RFC 3394 unwrap. The S-box is computed, not typed in.
// ------------------------------------------------------------------------------------------------
static uint8_t g_sbox[256], g_isbox[256];
static bool g_aes_ready;

static uint8_t xt(uint8_t x) { return (uint8_t)((x << 1) ^ ((x & 0x80) ? 0x1b : 0)); }
static uint8_t gmul(uint8_t a, uint8_t b)
{
    uint8_t r = 0;
    while (b) { if (b & 1) r ^= a; a = xt(a); b >>= 1; }
    return r;
}

static void aes_init()
{
    if (g_aes_ready) return;
    // multiplicative inverse by walking the generator 3: p *= 3, q /= 3 stay inverse of each other
    uint8_t p = 1, q = 1;
    do {
        p = (uint8_t)(p ^ xt(p));                       // p *= 3
        q ^= (uint8_t)(q << 1); q ^= (uint8_t)(q << 2); q ^= (uint8_t)(q << 4);
        if (q & 0x80) q ^= 0x09;                        // q /= 3
        uint8_t x = (uint8_t)(q ^ (q << 1 | q >> 7) ^ (q << 2 | q >> 6) ^ (q << 3 | q >> 5) ^ (q << 4 | q >> 4));
        g_sbox[p] = x ^ 0x63;
    } while (p != 1);
    g_sbox[0] = 0x63;
    for (int i = 0; i < 256; i++) g_isbox[g_sbox[i]] = (uint8_t)i;
    g_aes_ready = true;
}

struct aes128 { uint8_t rk[176]; };

static void aes_expand(aes128 *k, const uint8_t key[16])
{
    aes_init();
    memcpy(k->rk, key, 16);
    uint8_t rcon = 1;
    for (int i = 16; i < 176; i += 4) {
        uint8_t t[4]; memcpy(t, k->rk + i - 4, 4);
        if (i % 16 == 0) {
            uint8_t a = t[0];
            t[0] = g_sbox[t[1]] ^ rcon; t[1] = g_sbox[t[2]]; t[2] = g_sbox[t[3]]; t[3] = g_sbox[a];
            rcon = xt(rcon);
        }
        for (int j = 0; j < 4; j++) k->rk[i + j] = k->rk[i - 16 + j] ^ t[j];
    }
}

static void aes_dec_block(const aes128 *k, const uint8_t in[16], uint8_t out[16])
{
    uint8_t s[16];
    for (int i = 0; i < 16; i++) s[i] = in[i] ^ k->rk[160 + i];
    for (int r = 9; r >= 0; r--) {
        // inverse ShiftRows
        uint8_t t[16];
        for (int c = 0; c < 4; c++) for (int row = 0; row < 4; row++) t[((c + row) & 3) * 4 + row] = s[c * 4 + row];
        // inverse SubBytes + AddRoundKey
        for (int i = 0; i < 16; i++) s[i] = g_isbox[t[i]] ^ k->rk[r * 16 + i];
        if (r) {   // inverse MixColumns
            for (int c = 0; c < 4; c++) {
                uint8_t a0 = s[c * 4], a1 = s[c * 4 + 1], a2 = s[c * 4 + 2], a3 = s[c * 4 + 3];
                s[c * 4]     = gmul(a0, 14) ^ gmul(a1, 11) ^ gmul(a2, 13) ^ gmul(a3, 9);
                s[c * 4 + 1] = gmul(a0, 9)  ^ gmul(a1, 14) ^ gmul(a2, 11) ^ gmul(a3, 13);
                s[c * 4 + 2] = gmul(a0, 13) ^ gmul(a1, 9)  ^ gmul(a2, 14) ^ gmul(a3, 11);
                s[c * 4 + 3] = gmul(a0, 11) ^ gmul(a1, 13) ^ gmul(a2, 9)  ^ gmul(a3, 14);
            }
        }
    }
    memcpy(out, s, 16);
}

int itl_aes128_unwrap(const uint8_t kek[16], const uint8_t *in, size_t inlen, uint8_t *out)
{
    if (inlen < 24 || inlen % 8 || inlen > 8 + 8 * 64) return -1;
    size_t n = inlen / 8 - 1;
    aes128 k; aes_expand(&k, kek);
    uint8_t a[8]; memcpy(a, in, 8);
    memcpy(out, in + 8, 8 * n);
    for (int j = 5; j >= 0; j--) {
        for (size_t i = n; i >= 1; i--) {
            uint32_t t = (uint32_t)(n * (size_t)j + i);
            uint8_t b[16];
            memcpy(b, a, 8);
            b[7] ^= (uint8_t)t; b[6] ^= (uint8_t)(t >> 8); b[5] ^= (uint8_t)(t >> 16); b[4] ^= (uint8_t)(t >> 24);
            memcpy(b + 8, out + 8 * (i - 1), 8);
            aes_dec_block(&k, b, b);
            memcpy(a, b, 8);
            memcpy(out + 8 * (i - 1), b + 8, 8);
        }
    }
    for (int i = 0; i < 8; i++) if (a[i] != 0xa6) return -2;
    return 0;
}

// ------------------------------------------------------------------------------------------------
// EAPOL-Key
// ------------------------------------------------------------------------------------------------
static uint16_t be16(const uint8_t *p) { return (uint16_t)(p[0] << 8 | p[1]); }

int itl_eapol_parse(const uint8_t *p, size_t len, itl_eapol_key *k)
{
    if (len < 99 || p[1] != 3) return -1;
    size_t blen = be16(p + 2);
    if (blen + 4 > len || blen < 95) return -2;
    if (p[4] != 2 && p[4] != 254) return -3;
    k->info = be16(p + 5);
    k->keylen = be16(p + 7);
    memcpy(k->replay, p + 9, 8);
    memcpy(k->nonce, p + 17, 32);
    memcpy(k->iv, p + 49, 16);
    memcpy(k->rsc, p + 65, 8);
    memcpy(k->mic, p + 81, 16);
    k->datalen = be16(p + 97);
    if ((size_t)99 + k->datalen > blen + 4) return -4;
    k->data = p + 99;
    return 0;
}

size_t itl_eapol_build(uint8_t *out, uint16_t info, uint16_t keylen, const uint8_t replay[8], const uint8_t nonce[32],
                       const uint8_t *data, uint16_t datalen)
{
    memset(out, 0, 99);
    out[0] = 2; out[1] = 3;
    uint16_t body = (uint16_t)(95 + datalen);
    out[2] = (uint8_t)(body >> 8); out[3] = (uint8_t)body;
    out[4] = 2;
    out[5] = (uint8_t)(info >> 8); out[6] = (uint8_t)info;
    out[7] = (uint8_t)(keylen >> 8); out[8] = (uint8_t)keylen;
    memcpy(out + 9, replay, 8);
    memcpy(out + 17, nonce, 32);
    out[97] = (uint8_t)(datalen >> 8); out[98] = (uint8_t)datalen;
    if (datalen) memcpy(out + 99, data, datalen);
    return (size_t)99 + datalen;
}

void itl_eapol_mic(const uint8_t kck[16], uint8_t *frame, size_t len)
{
    uint8_t h[20];
    memset(frame + 81, 0, 16);
    itl_hmac_sha1(kck, 16, frame, len, nullptr, 0, h);
    memcpy(frame + 81, h, 16);
}

bool itl_eapol_mic_ok(const uint8_t kck[16], const uint8_t *frame, size_t len)
{
    uint8_t tmp[512], h[20];
    if (len > sizeof(tmp) || len < 99) return false;
    memcpy(tmp, frame, len);
    memset(tmp + 81, 0, 16);
    itl_hmac_sha1(kck, 16, tmp, len, nullptr, 0, h);
    uint8_t d = 0;
    for (int i = 0; i < 16; i++) d |= h[i] ^ frame[81 + i];
    return d == 0;
}

// ------------------------------------------------------------------------------------------------
// AES-128 encryption (same computed S-box) and AES-CMAC (RFC 4493)
// ------------------------------------------------------------------------------------------------
static void aes_enc_block(const aes128 *k, const uint8_t in[16], uint8_t out[16])
{
    uint8_t s[16];
    for (int i = 0; i < 16; i++) s[i] = in[i] ^ k->rk[i];
    for (int r = 1; r <= 10; r++) {
        uint8_t t[16];
        // SubBytes + ShiftRows (column-major state: byte c*4+row)
        for (int c = 0; c < 4; c++) for (int row = 0; row < 4; row++) t[c * 4 + row] = g_sbox[s[((c + row) & 3) * 4 + row]];
        if (r < 10) {
            for (int c = 0; c < 4; c++) {
                uint8_t a0 = t[c * 4], a1 = t[c * 4 + 1], a2 = t[c * 4 + 2], a3 = t[c * 4 + 3];
                uint8_t all = a0 ^ a1 ^ a2 ^ a3;
                t[c * 4]     = (uint8_t)(a0 ^ all ^ xt((uint8_t)(a0 ^ a1)));
                t[c * 4 + 1] = (uint8_t)(a1 ^ all ^ xt((uint8_t)(a1 ^ a2)));
                t[c * 4 + 2] = (uint8_t)(a2 ^ all ^ xt((uint8_t)(a2 ^ a3)));
                t[c * 4 + 3] = (uint8_t)(a3 ^ all ^ xt((uint8_t)(a3 ^ a0)));
            }
        }
        for (int i = 0; i < 16; i++) s[i] = t[i] ^ k->rk[r * 16 + i];
    }
    memcpy(out, s, 16);
}

void itl_aes128_encrypt(const uint8_t key[16], const uint8_t in[16], uint8_t out[16])
{
    aes128 k; aes_expand(&k, key);
    aes_enc_block(&k, in, out);
    memset(&k, 0, sizeof(k));
}

static void cmac_dbl(uint8_t b[16])
{
    uint8_t c = (uint8_t)(b[0] >> 7);
    for (int i = 0; i < 15; i++) b[i] = (uint8_t)(b[i] << 1 | b[i + 1] >> 7);
    b[15] = (uint8_t)(b[15] << 1);
    if (c) b[15] ^= 0x87;
}

void itl_aes128_cmac(const uint8_t key[16], const uint8_t *d, size_t n, uint8_t out[16])
{
    aes128 k; aes_expand(&k, key);
    uint8_t l[16] = {0}, x[16] = {0}, blk[16];
    aes_enc_block(&k, l, l);
    cmac_dbl(l);                                         // K1
    size_t nb = n ? (n + 15) / 16 : 1;
    bool full = n && n % 16 == 0;
    if (!full) cmac_dbl(l);                              // K2
    for (size_t i = 0; i + 1 < nb; i++) {
        for (size_t j = 0; j < 16; j++) x[j] ^= d[16 * i + j];
        aes_enc_block(&k, x, x);
    }
    size_t rem = n - 16 * (nb - 1);
    memset(blk, 0, 16);
    if (rem) memcpy(blk, d + 16 * (nb - 1), rem);
    if (!full) blk[rem] = 0x80;
    for (int j = 0; j < 16; j++) x[j] ^= blk[j] ^ l[j];
    aes_enc_block(&k, x, out);
    memset(&k, 0, sizeof(k));
    memset(l, 0, sizeof(l));
}

// ------------------------------------------------------------------------------------------------
// SHA-256, HMAC-SHA256, 802.11 KDF, HKDF
// ------------------------------------------------------------------------------------------------
static const uint32_t K256[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01,
    0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
    0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
    0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116, 0x1e376c08,
    0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};

static inline uint32_t ror32(uint32_t x, int n) { return (x >> n) | (x << (32 - n)); }

static void sha256_block(uint32_t h[8], const uint8_t *p)
{
    uint32_t w[64];
    for (int i = 0; i < 16; i++) w[i] = (uint32_t)p[4 * i] << 24 | (uint32_t)p[4 * i + 1] << 16 | (uint32_t)p[4 * i + 2] << 8 | p[4 * i + 3];
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = ror32(w[i - 15], 7) ^ ror32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = ror32(w[i - 2], 17) ^ ror32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
    for (int i = 0; i < 64; i++) {
        uint32_t t1 = hh + (ror32(e, 6) ^ ror32(e, 11) ^ ror32(e, 25)) + ((e & f) ^ (~e & g)) + K256[i] + w[i];
        uint32_t t2 = (ror32(a, 2) ^ ror32(a, 13) ^ ror32(a, 22)) + ((a & b) ^ (a & c) ^ (b & c));
        hh = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
    }
    h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
}

void itl_sha256_init(itl_sha256 *c)
{
    static const uint32_t iv[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
    memcpy(c->h, iv, sizeof(iv));
    c->len = 0;
    c->n = 0;
}

void itl_sha256_update(itl_sha256 *c, const void *d, size_t n)
{
    const uint8_t *p = (const uint8_t *)d;
    c->len += n;
    while (n) {
        size_t k = 64 - c->n;
        if (k > n) k = n;
        memcpy(c->buf + c->n, p, k);
        c->n += (uint32_t)k; p += k; n -= k;
        if (c->n == 64) { sha256_block(c->h, c->buf); c->n = 0; }
    }
}

void itl_sha256_final(itl_sha256 *c, uint8_t out[32])
{
    uint64_t bits = c->len * 8;
    uint8_t pad = 0x80, z = 0;
    itl_sha256_update(c, &pad, 1);
    while (c->n != 56) itl_sha256_update(c, &z, 1);
    uint8_t l[8];
    for (int i = 0; i < 8; i++) l[i] = (uint8_t)(bits >> (56 - 8 * i));
    itl_sha256_update(c, l, 8);
    for (int i = 0; i < 8; i++) { out[4 * i] = (uint8_t)(c->h[i] >> 24); out[4 * i + 1] = (uint8_t)(c->h[i] >> 16);
                                  out[4 * i + 2] = (uint8_t)(c->h[i] >> 8); out[4 * i + 3] = (uint8_t)c->h[i]; }
    memset(c, 0, sizeof(*c));
}

void itl_hmac_sha256(const uint8_t *key, size_t klen, const uint8_t *d1, size_t n1, const uint8_t *d2, size_t n2,
                     const uint8_t *d3, size_t n3, uint8_t out[32])
{
    uint8_t k[64] = {0}, pad[64], ih[32];
    itl_sha256 c;
    if (klen > 64) { itl_sha256_init(&c); itl_sha256_update(&c, key, klen); itl_sha256_final(&c, k); }
    else if (klen) memcpy(k, key, klen);
    for (int i = 0; i < 64; i++) pad[i] = k[i] ^ 0x36;
    itl_sha256_init(&c);
    itl_sha256_update(&c, pad, 64);
    if (n1) itl_sha256_update(&c, d1, n1);
    if (n2) itl_sha256_update(&c, d2, n2);
    if (n3) itl_sha256_update(&c, d3, n3);
    itl_sha256_final(&c, ih);
    for (int i = 0; i < 64; i++) pad[i] = k[i] ^ 0x5c;
    itl_sha256_init(&c);
    itl_sha256_update(&c, pad, 64);
    itl_sha256_update(&c, ih, 32);
    itl_sha256_final(&c, out);
    memset(k, 0, sizeof(k)); memset(pad, 0, sizeof(pad)); memset(ih, 0, sizeof(ih));
}

void itl_kdf_sha256(const uint8_t *key, size_t klen, const char *label, const uint8_t *ctx, size_t clen, uint8_t *out,
                    size_t olen)
{
    uint16_t bits = (uint16_t)(olen * 8);
    size_t ll = strlen(label);
    uint8_t h[32];
    for (uint16_t i = 1; olen; i++) {
        uint8_t pre[2] = {(uint8_t)i, (uint8_t)(i >> 8)}, post[2] = {(uint8_t)bits, (uint8_t)(bits >> 8)};
        // HMAC(K, i || label || context || L): the label goes in the second part, context + L in the third
        uint8_t tail[2 + 256 + 2];
        if (clen > 256) clen = 256;
        memcpy(tail, ctx, clen);
        memcpy(tail + clen, post, 2);
        uint8_t first[2 + 64];
        memcpy(first, pre, 2);
        size_t fl = ll > 64 ? 64 : ll;
        memcpy(first + 2, label, fl);
        itl_hmac_sha256(key, klen, first, 2 + fl, tail, clen + 2, nullptr, 0, h);
        size_t k = olen < 32 ? olen : 32;
        memcpy(out, h, k);
        out += k; olen -= k;
    }
    memset(h, 0, sizeof(h));
}

void itl_hkdf_extract(const uint8_t *salt, size_t slen, const uint8_t *ikm, size_t ilen, uint8_t prk[32])
{
    uint8_t zero[32] = {0};
    if (!salt || !slen) { salt = zero; slen = 32; }
    itl_hmac_sha256(salt, slen, ikm, ilen, nullptr, 0, nullptr, 0, prk);
}

void itl_hkdf_expand(const uint8_t prk[32], const char *info, uint8_t *out, size_t olen)
{
    uint8_t t[32];
    size_t tl = 0, il = strlen(info);
    for (uint8_t i = 1; olen; i++) {
        itl_hmac_sha256(prk, 32, t, tl, (const uint8_t *)info, il, &i, 1, t);
        tl = 32;
        size_t k = olen < 32 ? olen : 32;
        memcpy(out, t, k);
        out += k; olen -= k;
    }
    memset(t, 0, sizeof(t));
}

void itl_wpa_ptk_sha256(const uint8_t pmk[32], const uint8_t aa[6], const uint8_t spa[6], const uint8_t anonce[32],
                        const uint8_t snonce[32], itl_ptk *ptk)
{
    uint8_t ctx[76];
    bool aFirst = memcmp(aa, spa, 6) < 0;
    memcpy(ctx, aFirst ? aa : spa, 6);
    memcpy(ctx + 6, aFirst ? spa : aa, 6);
    bool nFirst = memcmp(anonce, snonce, 32) < 0;
    memcpy(ctx + 12, nFirst ? anonce : snonce, 32);
    memcpy(ctx + 44, nFirst ? snonce : anonce, 32);
    uint8_t k[48];
    itl_kdf_sha256(pmk, 32, "Pairwise key expansion", ctx, sizeof(ctx), k, sizeof(k));
    memset(ptk, 0, sizeof(*ptk));
    memcpy(ptk->kck, k, 16);
    memcpy(ptk->kek, k + 16, 16);
    memcpy(ptk->tk, k + 32, 16);
    memset(k, 0, sizeof(k));
}

void itl_eapol_mic_cmac(const uint8_t kck[16], uint8_t *frame, size_t len)
{
    memset(frame + 81, 0, 16);
    uint8_t m[16];
    itl_aes128_cmac(kck, frame, len, m);
    memcpy(frame + 81, m, 16);
}

bool itl_eapol_mic_cmac_ok(const uint8_t kck[16], const uint8_t *frame, size_t len)
{
    uint8_t tmp[512], m[16];
    if (len > sizeof(tmp) || len < 99) return false;
    memcpy(tmp, frame, len);
    memset(tmp + 81, 0, 16);
    itl_aes128_cmac(kck, tmp, len, m);
    uint8_t d = 0;
    for (int i = 0; i < 16; i++) d |= m[i] ^ frame[81 + i];
    return d == 0;
}
