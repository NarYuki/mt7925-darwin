// SPDX-License-Identifier: BSD-3-Clause-Clear
// Copyright (c) 2026 thanhnndev and contributors
// Host test for kexts/itlmt7925/itl_sae.cpp and the SHA-256 / CMAC / KDF parts of itl_wpa.cpp.
// Build: c++ -std=c++17 -I../kexts/itlmt7925 sae_test.cpp ../kexts/itlmt7925/itl_sae.cpp ../kexts/itlmt7925/itl_wpa.cpp -o sae_test
#include "itl_sae.h"
#include "itl_wpa.h"
#include "sae_vectors.h"
#include <stdio.h>
#include <string.h>

static int fails;
#define CHECK(c, what) do { if (!(c)) { printf("FAIL %s\n", what); fails++; } else printf("ok   %s\n", what); } while (0)

static void hex(uint8_t *o, const char *h) { for (size_t i = 0; h[2 * i]; i++) sscanf(h + 2 * i, "%2hhx", &o[i]); }

int main()
{
    uint8_t h[32], w[64];
    // SHA-256("abc")
    itl_sha256 c; itl_sha256_init(&c); itl_sha256_update(&c, "abc", 3); itl_sha256_final(&c, h);
    hex(w, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    CHECK(!memcmp(h, w, 32), "sha256 abc");
    // RFC 4231 test case 2
    itl_hmac_sha256((const uint8_t *)"Jefe", 4, (const uint8_t *)"what do ya want ", 16, (const uint8_t *)"for nothing?", 12,
                    nullptr, 0, h);
    hex(w, "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
    CHECK(!memcmp(h, w, 32), "hmac-sha256 rfc4231 #2");
    // RFC 4493 AES-CMAC examples 1 and 2
    uint8_t key[16], m[16], t[16];
    hex(key, "2b7e151628aed2a6abf7158809cf4f3c");
    itl_aes128_cmac(key, nullptr, 0, t);
    hex(w, "bb1d6929e95937287fa37d129b756746");
    CHECK(!memcmp(t, w, 16), "aes-cmac empty");
    hex(m, "6bc1bee22e409f96e93d7e117393172a");
    itl_aes128_cmac(key, m, 16, t);
    hex(w, "070a16b46b4d4144f79bdd9dd04a287c");
    CHECK(!memcmp(t, w, 16), "aes-cmac 16");
    // RFC 5869 HKDF test case 1
    uint8_t ikm[22], salt[13], prk[32], okm[42];
    memset(ikm, 0x0b, sizeof(ikm));
    hex(salt, "000102030405060708090a0b0c");
    itl_hkdf_extract(salt, 13, ikm, 22, prk);
    hex(w, "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5");
    CHECK(!memcmp(prk, w, 32), "hkdf extract");
    // info f0..f9 is binary; itl_hkdf_expand takes C strings (the SAE labels), so check a 1-block expand with "SAE" instead
    // against T(1) = HMAC(PRK, info || 0x01)
    itl_hkdf_expand(prk, "SAE", okm, 32);
    uint8_t one = 1;
    itl_hmac_sha256(prk, 32, (const uint8_t *)"SAE", 3, &one, 1, nullptr, 0, h);
    CHECK(!memcmp(okm, h, 32), "hkdf expand T(1)");

    // P-256: 2G
    uint8_t k[32] = {0}, pt[64];
    k[31] = 2;
    itl_p256_mul_base(k, pt);
    hex(w, "7cf27b188d034f7e8a52380304b51ac3c08969e277f21b35a60b48fc4766997807775510db8ed040293d9ac69f7430dbba7dade63ce982299e04b79d227873d1");
    CHECK(!memcmp(pt, w, 64), "p256 2G");

    // SAE, Annex J.10 (hunting and pecking)
    const uint8_t a1[6] = {0x4d, 0x3f, 0x2f, 0xff, 0xe3, 0x87}, a2[6] = {0xa5, 0xd8, 0xaa, 0x95, 0x8e, 0x3c};
    itl_sae s;
    CHECK(itl_sae_pwe(&s, false, (const uint8_t *)"mekmitasdigoat", 14, nullptr, 0, a1, a2) == 0, "sae h&p pwe");
    uint8_t rnd[64];
    memcpy(rnd, v_local_rand, 32);
    memcpy(rnd + 32, v_local_mask, 32);
    CHECK(itl_sae_commit(&s, rnd) == 0, "sae commit");
    CHECK(!memcmp(s.scalar, v_local_commit + 2, 32), "sae commit scalar");
    CHECK(!memcmp(s.element, v_local_commit + 34, 64), "sae commit element");
    CHECK(itl_sae_process_commit(&s, v_peer_commit + 2, v_peer_commit + 34) == 0, "sae process peer commit");
    CHECK(!memcmp(s.kck, v_kck, 32), "sae kck");
    CHECK(!memcmp(s.pmk, v_pmk, 32), "sae pmk");
    CHECK(!memcmp(s.pmkid, v_pmkid, 16), "sae pmkid");

    // SAE H2E: PT from ssid "byteme", password || identifier, then PWE for the second address pair
    const uint8_t b1[6] = {0x00, 0x09, 0x5b, 0x66, 0xec, 0x1e}, b2[6] = {0x00, 0x0b, 0x6b, 0xd9, 0x02, 0x46};
    itl_sae s2;
    CHECK(itl_sae_pwe(&s2, true, (const uint8_t *)"mekmitasdigoatpsk4internet", 26, (const uint8_t *)"byteme", 6, b1, b2) == 0,
          "sae h2e pwe");
    uint8_t px[32], py[32];
    for (int i = 0; i < 8; i++) for (int j = 0; j < 4; j++) {
        px[31 - 4 * i - j] = (uint8_t)(s2.pwe[0][i] >> (8 * j));
        py[31 - 4 * i - j] = (uint8_t)(s2.pwe[1][i] >> (8 * j));
    }
    CHECK(!memcmp(px, v_pwe_19_x, 32) && !memcmp(py, v_pwe_19_y, 32), "sae h2e pwe vector");

    // Two parties derive the same keys and accept each other's confirm
    itl_sae x, y;
    itl_sae_pwe(&x, true, (const uint8_t *)"secret", 6, (const uint8_t *)"net", 3, a1, a2);
    itl_sae_pwe(&y, true, (const uint8_t *)"secret", 6, (const uint8_t *)"net", 3, a2, a1);
    uint8_t r1[64], r2[64];
    for (int i = 0; i < 64; i++) { r1[i] = (uint8_t)(i * 7 + 3); r2[i] = (uint8_t)(i * 13 + 5); }
    r1[0] = r2[0] = 0x11; r1[32] = r2[32] = 0x22;
    itl_sae_commit(&x, r1);
    itl_sae_commit(&y, r2);
    CHECK(itl_sae_process_commit(&x, y.scalar, y.element) == 0 && itl_sae_process_commit(&y, x.scalar, x.element) == 0,
          "sae pair commits");
    CHECK(!memcmp(x.pmk, y.pmk, 32), "sae pair pmk");
    uint8_t cf[32];
    x.sendConfirm = 1;
    itl_sae_confirm(&x, cf);
    CHECK(itl_sae_check_confirm(&y, 1, cf), "sae pair confirm");
    cf[0] ^= 1;
    CHECK(!itl_sae_check_confirm(&y, 1, cf), "sae bad confirm rejected");

    // PTK via the SHA-256 KDF: sanity (deterministic, nonzero, symmetric in the address order)
    itl_ptk p1, p2;
    uint8_t an[32], sn[32];
    memset(an, 1, 32); memset(sn, 2, 32);
    itl_wpa_ptk_sha256(v_pmk, a1, a2, an, sn, &p1);
    itl_wpa_ptk_sha256(v_pmk, a2, a1, sn, an, &p2);
    CHECK(!memcmp(&p1, &p2, 48), "ptk sha256 symmetric");

    printf("%s (%d failures)\n", fails ? "FAILED" : "all passed", fails);
    return fails ? 1 : 0;
}
