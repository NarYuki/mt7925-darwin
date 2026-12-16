// SPDX-License-Identifier: BSD-3-Clause-Clear
// Copyright (c) 2026 thanhnndev and contributors
// itl_sae.h - WPA3-Personal (SAE, IEEE 802.11-2020 12.4) for ECC group 19 (NIST P-256), no OS dependencies: compiles in the
// kext and in the host test (test/sae_test.cpp).
//
// Both password element derivations are implemented:
//   * hunting-and-pecking (12.4.4.2.2), the original method, what WPA3 transition networks on 2.4 / 5 GHz mostly use
//   * hash-to-element (12.4.4.2.3, SSWU), mandatory on 6 GHz and announced with the RSNXE "SAE H2E" bit
// The station is always the initiator here. The arithmetic is plain (not constant time): the exchange runs once per join on a
// kernel thread, and the AP never sees intermediate timings that would depend on more than the password hunt count.
#ifndef ITL_SAE_H
#define ITL_SAE_H

#include <stdint.h>
#include <stddef.h>

#define ITL_SAE_GROUP 19
#define ITL_SAE_STATUS_H2E 126          // WLAN_STATUS_SAE_HASH_TO_ELEMENT
#define ITL_SAE_STATUS_TOKEN 76         // WLAN_STATUS_ANTI_CLOGGING_TOKEN_REQ
#define ITL_SAE_STATUS_PK 127

struct itl_sae {
    bool h2e;
    uint32_t pwe[2][8];                 // password element (affine, normal representation, little-endian 32-bit limbs)
    uint32_t rand[8], mask[8];
    uint8_t scalar[32];                 // own commit-scalar (big-endian)
    uint8_t element[64];                // own commit-element x || y
    uint8_t peerScalar[32];
    uint8_t peerElement[64];
    uint8_t kck[32];
    uint8_t pmk[32];
    uint8_t pmkid[16];
    uint16_t sendConfirm;
};

// Derive the PWE for `password` between own address `sta` and the AP `ap`. h2e selects hash-to-element (ssid is used only there).
// Returns 0 on success.
int itl_sae_pwe(itl_sae *s, bool h2e, const uint8_t *password, size_t plen, const uint8_t *ssid, size_t slen,
                const uint8_t sta[6], const uint8_t ap[6]);
// Picks rand / mask (random bytes supplied by the caller: 2 x 32) and computes the own commit scalar and element.
int itl_sae_commit(itl_sae *s, const uint8_t rnd[64]);
// Processes the peer's commit (scalar 32 bytes, element 64 bytes): validates it and derives KCK, PMK and PMKID.
int itl_sae_process_commit(itl_sae *s, const uint8_t *scalar, const uint8_t *element);
// Own confirm (32 bytes) for the current sendConfirm counter.
void itl_sae_confirm(const itl_sae *s, uint8_t out[32]);
// Checks the peer's confirm: its send-confirm counter and 32-byte value.
bool itl_sae_check_confirm(const itl_sae *s, uint16_t peerSendConfirm, const uint8_t confirm[32]);
// Wipes every secret.
void itl_sae_clear(itl_sae *s);

// Exposed for the host test: scalar multiplication of the P-256 base point, result as x || y big-endian.
int itl_p256_mul_base(const uint8_t k[32], uint8_t out[64]);

#endif
