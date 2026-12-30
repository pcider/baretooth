/* SPDX-License-Identifier: AGPL-3.0-or-later AND MIT */
/* Additional permission under AGPL section 7: see ADDITIONAL-PERMISSION.md */
/*
 * Bluetooth Classic Link Manager Protocol (LMP) & Security Engine.
 */
#include "btc_lmp.h"
#include "btc_p256.h"

#include <string.h>

#include "br_crypto.h"
#include "softbr_features.h"

/* =========================================================================
 * Self-contained NIST P-192 (secp192r1) ECDH in 6x32-bit limbs (little-endian).
 * Prime: p = 2^192 - 2^64 - 1 = {0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFE, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF}
 * Order: n = {0xB4D22831, 0x146BC9B1, 0x99DEF836, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF}
 * Curve: y^2 = x^3 - 3x + b (mod p)
 * ========================================================================= */
namespace {

struct u192 {
    uint32_t w[6];
};

static const u192 kP192_P = {{
    0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFEu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu
}};
static const u192 kP192_B = {{
    0xC146B9B1u, 0xFEB8DEECu, 0x72243049u, 0x0FA7E9ABu, 0xE59C80E7u, 0x64210519u
}};
static const u192 kP192_GX = {{
    0x82FF1012u, 0xF4FF0AFDu, 0x43A18800u, 0x7CBF20EBu, 0xB03090F6u, 0x188DA80Eu
}};
static const u192 kP192_GY = {{
    0x1E794811u, 0x73F977A1u, 0x6B24CDD5u, 0x631011EDu, 0xFFC8DA78u, 0x07192B95u
}};
static const u192 kP192_N_MINUS_2 = {{
    0xB4D2282Fu, 0x146BC9B1u, 0x99DEF836u, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu
}};

static void u192_from_le24(u192 *dst, const uint8_t b[24])
{
    for (int i = 0; i < 6; i++) {
        dst->w[i] = (uint32_t)b[i * 4 + 0] |
                    ((uint32_t)b[i * 4 + 1] << 8) |
                    ((uint32_t)b[i * 4 + 2] << 16) |
                    ((uint32_t)b[i * 4 + 3] << 24);
    }
}

static void u192_to_le24(const u192 *src, uint8_t b[24])
{
    for (int i = 0; i < 6; i++) {
        b[i * 4 + 0] = (uint8_t)(src->w[i] & 0xFFu);
        b[i * 4 + 1] = (uint8_t)((src->w[i] >> 8) & 0xFFu);
        b[i * 4 + 2] = (uint8_t)((src->w[i] >> 16) & 0xFFu);
        b[i * 4 + 3] = (uint8_t)((src->w[i] >> 24) & 0xFFu);
    }
}

static bool u192_is_zero(const u192 *a)
{
    return (a->w[0] | a->w[1] | a->w[2] | a->w[3] | a->w[4] | a->w[5]) == 0u;
}

static int u192_cmp(const u192 *a, const u192 *b)
{
    for (int i = 5; i >= 0; i--) {
        if (a->w[i] != b->w[i]) {
            return (a->w[i] > b->w[i]) ? 1 : -1;
        }
    }
    return 0;
}

static uint32_t u192_add_raw(u192 *out, const u192 *a, const u192 *b)
{
    uint64_t c = 0;
    for (int i = 0; i < 6; i++) {
        c += (uint64_t)a->w[i] + (uint64_t)b->w[i];
        out->w[i] = (uint32_t)c;
        c >>= 32;
    }
    return (uint32_t)c;
}

static uint32_t u192_sub_raw(u192 *out, const u192 *a, const u192 *b)
{
    uint64_t borrow = 0;
    for (int i = 0; i < 6; i++) {
        uint64_t av = a->w[i];
        uint64_t bv = (uint64_t)b->w[i] + borrow;
        if (av >= bv) {
            out->w[i] = (uint32_t)(av - bv);
            borrow = 0;
        } else {
            out->w[i] = (uint32_t)((1ULL << 32) + av - bv);
            borrow = 1;
        }
    }
    return (uint32_t)borrow;
}

static void fp_add(u192 *out, const u192 *a, const u192 *b)
{
    u192 sum;
    uint32_t c = u192_add_raw(&sum, a, b);
    if (c || u192_cmp(&sum, &kP192_P) >= 0) {
        u192_sub_raw(out, &sum, &kP192_P);
    } else {
        *out = sum;
    }
}

static void fp_sub(u192 *out, const u192 *a, const u192 *b)
{
    u192 diff;
    if (u192_sub_raw(&diff, a, b)) {
        u192_add_raw(out, &diff, &kP192_P);
    } else {
        *out = diff;
    }
}

/* Fast NIST P-192 Solinas reduction from 384-bit product `t[0..11]` (FIPS 186-4 D.1.2.1):
 * Using 64-bit chunks B0..B5 (64 bits each):
 *   S1 = (B2, B1, B0)
 *   S2 = ( 0, B3, B3)
 *   S3 = (B4, B4,  0)
 *   S4 = (B5, B5, B5)
 *   result = S1 + S2 + S3 + S4 mod p! */
static void fp_mul(u192 *out, const u192 *a, const u192 *b)
{
    uint64_t prod[12] = {0};
    for (int i = 0; i < 6; i++) {
        uint64_t carry = 0;
        for (int j = 0; j < 6; j++) {
            uint64_t cur = prod[i + j] + (uint64_t)a->w[i] * (uint64_t)b->w[j] + carry;
            prod[i + j] = cur & 0xFFFFFFFFULL;
            carry = cur >> 32;
        }
        prod[i + 6] += carry;
    }

    /* Accumulate S1 + S2 + S3 + S4 in 32-bit limbs with carry:
     * B0 = (prod[1], prod[0]), B1 = (prod[3], prod[2]), B2 = (prod[5], prod[4])
     * B3 = (prod[7], prod[6]), B4 = (prod[9], prod[8]), B5 = (prod[11], prod[10]) */
    uint64_t acc[7] = {0};
    acc[0] = prod[0] + prod[6] + prod[10];
    acc[1] = prod[1] + prod[7] + prod[11];
    acc[2] = prod[2] + prod[6] + prod[8] + prod[10];
    acc[3] = prod[3] + prod[7] + prod[9] + prod[11];
    acc[4] = prod[4] + prod[8] + prod[10];
    acc[5] = prod[5] + prod[9] + prod[11];

    uint64_t c = 0;
    u192 r;
    for (int i = 0; i < 6; i++) {
        c += acc[i];
        r.w[i] = (uint32_t)c;
        c >>= 32;
    }
    /* Fold top carry c: 2^192 == 2^64 + 1 (mod p)! */
    while (c > 0) {
        uint64_t c0 = (uint64_t)r.w[0] + c;
        r.w[0] = (uint32_t)c0;
        uint64_t c1 = (uint64_t)r.w[1] + (c0 >> 32);
        r.w[1] = (uint32_t)c1;
        uint64_t c2 = (uint64_t)r.w[2] + (c1 >> 32) + c;
        r.w[2] = (uint32_t)c2;
        uint64_t c3 = (uint64_t)r.w[3] + (c2 >> 32);
        r.w[3] = (uint32_t)c3;
        uint64_t c4 = (uint64_t)r.w[4] + (c3 >> 32);
        r.w[4] = (uint32_t)c4;
        uint64_t c5 = (uint64_t)r.w[5] + (c4 >> 32);
        r.w[5] = (uint32_t)c5;
        c = c5 >> 32;
    }
    while (u192_cmp(&r, &kP192_P) >= 0) {
        u192_sub_raw(&r, &r, &kP192_P);
    }
    *out = r;
}

static void fp_sqr(u192 *out, const u192 *a)
{
    fp_mul(out, a, a);
}

/* Modular inverse via Fermat's Little Theorem: a^(p - 2) mod p */
static void fp_inv(u192 *out, const u192 *a)
{
    u192 p_minus_2 = kP192_P;
    p_minus_2.w[0] -= 2u; /* 0xFFFFFFFD */

    u192 res = {{1u, 0u, 0u, 0u, 0u, 0u}};
    u192 base = *a;
    for (int i = 0; i < 192; i++) {
        if ((p_minus_2.w[i >> 5] >> (i & 31)) & 1u) {
            fp_mul(&res, &res, &base);
        }
        fp_sqr(&base, &base);
    }
    *out = res;
}

struct jac_pt {
    u192 x;
    u192 y;
    u192 z;
    bool inf;
};

static void pt_double(jac_pt *r, const jac_pt *p)
{
    if (p->inf || u192_is_zero(&p->y)) {
        memset(r, 0, sizeof(*r));
        r->inf = true;
        return;
    }
    /* Jacobian doubling for a = -3:
     * delta = Z^2, gamma = Y^2, beta = X * gamma
     * alpha = 3 * (X - delta) * (X + delta)
     * X3 = alpha^2 - 8*beta
     * Z3 = (Y + Z)^2 - gamma - delta
     * Y3 = alpha * (4*beta - X3) - 8*gamma^2 */
    u192 delta, gamma, beta, t1, t2, alpha, x3, y3, z3;
    fp_sqr(&delta, &p->z);
    fp_sqr(&gamma, &p->y);
    fp_mul(&beta, &p->x, &gamma);

    fp_sub(&t1, &p->x, &delta);
    fp_add(&t2, &p->x, &delta);
    fp_mul(&alpha, &t1, &t2);
    fp_add(&t1, &alpha, &alpha);
    fp_add(&alpha, &t1, &alpha); /* 3 * (X - Z^2)(X + Z^2) */

    u192 beta4, beta8;
    fp_add(&beta4, &beta, &beta);
    fp_add(&beta4, &beta4, &beta4);
    fp_add(&beta8, &beta4, &beta4);

    fp_sqr(&x3, &alpha);
    fp_sub(&x3, &x3, &beta8);

    fp_add(&t1, &p->y, &p->z);
    fp_sqr(&z3, &t1);
    fp_sub(&z3, &z3, &gamma);
    fp_sub(&z3, &z3, &delta);

    fp_sub(&t1, &beta4, &x3);
    fp_mul(&y3, &alpha, &t1);
    fp_sqr(&t2, &gamma);
    fp_add(&t2, &t2, &t2);
    fp_add(&t2, &t2, &t2);
    fp_add(&t2, &t2, &t2); /* 8 * gamma^2 */
    fp_sub(&y3, &y3, &t2);

    r->x = x3;
    r->y = y3;
    r->z = z3;
    r->inf = false;
}

static void pt_add_affine(jac_pt *r, const jac_pt *p, const u192 *qx, const u192 *qy)
{
    if (p->inf) {
        r->x = *qx;
        r->y = *qy;
        memset(&r->z, 0, sizeof(r->z));
        r->z.w[0] = 1u;
        r->inf = false;
        return;
    }
    u192 z1z1, u2, z1z1z1, s2, h, r_slope;
    fp_sqr(&z1z1, &p->z);
    fp_mul(&u2, qx, &z1z1);
    fp_mul(&z1z1z1, &z1z1, &p->z);
    fp_mul(&s2, qy, &z1z1z1);

    fp_sub(&h, &u2, &p->x);
    fp_sub(&r_slope, &s2, &p->y);

    if (u192_is_zero(&h)) {
        if (u192_is_zero(&r_slope)) {
            pt_double(r, p);
        } else {
            memset(r, 0, sizeof(*r));
            r->inf = true;
        }
        return;
    }

    u192 hh, hhh, v, x3, y3, z3, t1;
    fp_sqr(&hh, &h);
    fp_mul(&hhh, &hh, &h);
    fp_mul(&v, &p->x, &hh);

    fp_sqr(&x3, &r_slope);
    fp_sub(&x3, &x3, &hhh);
    fp_sub(&x3, &x3, &v);
    fp_sub(&x3, &x3, &v);

    fp_sub(&t1, &v, &x3);
    fp_mul(&y3, &r_slope, &t1);
    fp_mul(&t1, &p->y, &hhh);
    fp_sub(&y3, &y3, &t1);

    fp_mul(&z3, &p->z, &h);

    r->x = x3;
    r->y = y3;
    r->z = z3;
    r->inf = false;
}

static bool pt_scalar_mul(const u192 *k, const u192 *px, const u192 *py, u192 *out_x, u192 *out_y)
{
    jac_pt acc;
    memset(&acc, 0, sizeof(acc));
    acc.inf = true;

    for (int i = 191; i >= 0; i--) {
        pt_double(&acc, &acc);
        if ((k->w[i >> 5] >> (i & 31)) & 1u) {
            pt_add_affine(&acc, &acc, px, py);
        }
    }
    if (acc.inf || u192_is_zero(&acc.z)) {
        return false;
    }
    u192 z_inv, z_inv2, z_inv3;
    fp_inv(&z_inv, &acc.z);
    fp_sqr(&z_inv2, &z_inv);
    fp_mul(&z_inv3, &z_inv2, &z_inv);
    if (out_x) fp_mul(out_x, &acc.x, &z_inv2);
    if (out_y) fp_mul(out_y, &acc.y, &z_inv3);
    return true;
}

static bool pt_is_on_curve(const u192 *x, const u192 *y)
{
    if (u192_cmp(x, &kP192_P) >= 0 || u192_cmp(y, &kP192_P) >= 0) {
        return false;
    }
    if (u192_is_zero(x) && u192_is_zero(y)) {
        return false;
    }
    /* Check y^2 == x^3 - 3x + b (mod p) */
    u192 lhs, x2, x3, x_times_3, rhs;
    fp_sqr(&lhs, y);
    fp_sqr(&x2, x);
    fp_mul(&x3, &x2, x);
    fp_add(&x_times_3, x, x);
    fp_add(&x_times_3, &x_times_3, x);
    fp_sub(&rhs, &x3, &x_times_3);
    fp_add(&rhs, &rhs, &kP192_B);
    return u192_cmp(&lhs, &rhs) == 0;
}

} /* namespace */

extern "C" void btc_p192_gen_keypair(const uint8_t rand24_le[24], uint8_t out_priv_d_le[24], uint8_t out_pub_xy_le[48])
{
    u192 d;
    u192_from_le24(&d, rand24_le);
    /* Clamp scalar d into [1, n - 2] */
    while (u192_cmp(&d, &kP192_N_MINUS_2) > 0) {
        d.w[5] >>= 1;
    }
    if (u192_is_zero(&d)) {
        d.w[0] = 1u;
    }
    u192_to_le24(&d, out_priv_d_le);

    u192 qx, qy;
    pt_scalar_mul(&d, &kP192_GX, &kP192_GY, &qx, &qy);
    u192_to_le24(&qx, &out_pub_xy_le[0]);
    u192_to_le24(&qy, &out_pub_xy_le[24]);
}

extern "C" bool btc_p192_compute_dhkey(const uint8_t priv_d_le[24], const uint8_t peer_pub_xy_le[48],
                                       uint8_t out_dhkey_x_le[24])
{
    u192 d, px, py;
    u192_from_le24(&d, priv_d_le);
    u192_from_le24(&px, &peer_pub_xy_le[0]);
    u192_from_le24(&py, &peer_pub_xy_le[24]);

    if (u192_is_zero(&d) || !pt_is_on_curve(&px, &py)) {
        return false;
    }
    u192 zx, zy;
    if (!pt_scalar_mul(&d, &px, &py, &zx, &zy)) {
        return false;
    }
    u192_to_le24(&zx, out_dhkey_x_le);
    return true;
}

/* =========================================================================
 * LMP Protocol Engine
 * ========================================================================= */
static void sniff_check(btc_lmp_t *lmp);

namespace {

enum {
    LMP_NAME_REQ                = 1,
    LMP_NAME_RES                = 2,
    LMP_ACCEPTED                = 3,
    LMP_NOT_ACCEPTED            = 4,
    LMP_CLKOFFSET_REQ           = 5,
    LMP_CLKOFFSET_RES           = 6,
    LMP_DETACH                  = 7,
    LMP_IN_RAND                 = 8,
    LMP_COMB_KEY                = 9,
    LMP_UNIT_KEY                = 10,
    LMP_AU_RAND                 = 11,
    LMP_SRES                    = 12,
    LMP_ENCRYPTION_MODE_REQ     = 15,
    LMP_ENCRYPTION_KEY_SIZE_REQ = 16,
    LMP_START_ENCRYPTION_REQ    = 17,
    LMP_STOP_ENCRYPTION_REQ     = 18,
    LMP_SWITCH_REQ              = 19,
    LMP_SNIFF_REQ               = 23,
    LMP_UNSNIFF_REQ             = 24, /* local change */
    LMP_INCR_POWER_REQ          = 31,
    LMP_DECR_POWER_REQ          = 32,
    LMP_MAX_POWER               = 33,
    LMP_MIN_POWER               = 34,
    LMP_AUTO_RATE               = 35,
    LMP_PREFERRED_RATE          = 36,
    LMP_VERSION_REQ             = 37,
    LMP_VERSION_RES             = 38,
    LMP_FEATURES_REQ            = 39,
    LMP_FEATURES_RES            = 40,
    LMP_QUALITY_OF_SERVICE      = 41, /* local change */
    LMP_QUALITY_OF_SERVICE_REQ  = 42, /* local change */
    LMP_SCO_LINK_REQ            = 43, /* local change, voice */
    LMP_REMOVE_SCO_LINK_REQ     = 44, /* local change, voice */
    LMP_MAX_SLOT                = 45,
    LMP_MAX_SLOT_REQ            = 46,
    LMP_TIMING_ACCURACY_REQ     = 47,
    LMP_TIMING_ACCURACY_RES     = 48,
    LMP_SETUP_COMPLETE          = 49,
    LMP_HOST_CONNECTION_REQ     = 51,
    LMP_SLOT_OFFSET             = 52,
    LMP_PAGE_MODE_REQ           = 53,
    LMP_PAGE_SCAN_MODE_REQ      = 54,
    LMP_SUPERVISION_TIMEOUT     = 55,
    LMP_TEST_ACTIVATE           = 56, /* local change */
    LMP_TEST_CONTROL            = 57, /* local change */
    LMP_SET_AFH                 = 60,
    LMP_ENCAPSULATED_HEADER     = 61,
    LMP_ENCAPSULATED_PAYLOAD    = 62,
    LMP_SIMPLE_PAIRING_CONFIRM  = 63,
    LMP_SIMPLE_PAIRING_NUMBER   = 64,
    LMP_DHKEY_CHECK             = 65,
    LMP_PAUSE_ENCRYPTION_AES_REQ = 66, /* local change */
    LMP_ESCAPE_4                = 127,
};

enum {
    LMP_EXT_ACCEPTED                = 1,
    LMP_EXT_NOT_ACCEPTED            = 2,
    LMP_EXT_FEATURES_REQ            = 3,
    LMP_EXT_FEATURES_RES            = 4,
    LMP_EXT_PACKET_TYPE_TABLE_REQ   = 11,
    LMP_EXT_ESCO_LINK_REQ           = 12, /* local change, voice */
    LMP_EXT_REMOVE_ESCO_LINK_REQ    = 13, /* local change, voice */
    LMP_EXT_CHANNEL_CLASS_REQ       = 16,
    LMP_EXT_CHANNEL_CLASS           = 17,
    LMP_EXT_PAUSE_ENCRYPTION_REQ    = 23, /* local change */
    LMP_EXT_RESUME_ENCRYPTION_REQ   = 24, /* local change */
    LMP_EXT_IO_CAPABILITY_REQ       = 25,
    LMP_EXT_IO_CAPABILITY_RES       = 26,
    LMP_EXT_NUMERIC_COMP_FAILED     = 27,
    LMP_EXT_PASSKEY_FAILED          = 28, /* local change */
    LMP_EXT_OOB_FAILED              = 29, /* local change */
    LMP_EXT_KEYPRESS                = 30, /* local change */
    LMP_EXT_POWER_CONTROL_REQ       = 31,
    LMP_EXT_POWER_CONTROL_RES       = 32,
    LMP_EXT_PING_REQ                = 33, /* local change */
    LMP_EXT_PING_RES                = 34, /* local change */
};

/* Our Baseband LMP Features Page 0:
 *  - Byte 0 = 0x05: 3-slot packets (0x01) + Encryption (0x04). Slot offset (0x08) and role switch (0x20) only when the
 *    controller can switch (local change, local_features0).
 *  - Byte 3 = 0x40: RSSI (0x40). Bits 1..2 (EDR 2M/3M) = 0!
 *  - Byte 4 = 0x08: AFH capable slave (0x08). EDR eSCO = 0!
 *  - Byte 5 = 0x1C: pause encryption (0x04, local change) + AFH capable master (0x08) + AFH classification master
 *    (0x10). EDR 3/5-slot = 0!
 *  - Byte 6 = 0x18: SSP Controller Support (0x08) + Encapsulated PDU (0x10).
 *  - Byte 7 = 0x80: Extended features (0x80). */
static const uint8_t kLocalFeaturesPage0[8] = {
    0x05u, 0x00u, 0x00u, 0x40u, 0x08u, 0x1Cu, 0x18u, 0x80u
};
static const uint8_t kLocalFeaturesPage1[8] = {
    0x01u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u /* SSP Host Support = 1 */
};

/* Local change: what a feature that is not built in (softbr_features.h) always is, so that the compiler leaves its code
 * out */
static inline bool is_periph(const btc_lmp_t *lmp) { return SOFTBR_WITH_INCOMING != 0 && lmp->is_slave_sim; }
static inline bool voice_on(const btc_lmp_t *lmp) { return SOFTBR_WITH_VOICE != 0 && lmp->voice_ok; }
static inline bool pin_active(const btc_lmp_t *lmp) { return SOFTBR_WITH_PIN != 0 && lmp->legacy_active; }
static inline bool switch_ok(const btc_lmp_t *lmp) { return SOFTBR_WITH_ROLE_SWITCH != 0 && lmp->role_switch_ok; }
static uint8_t my_init_tid(const btc_lmp_t *lmp);
static void tx_pdu(btc_lmp_t *lmp, const uint8_t *pdu, uint8_t len);
/* Secure Connections: whether we have it, and whether both have, which decides how all of the below is done */
#if SOFTBR_WITH_SECURE_CONNECTIONS
static inline bool sc_ours(const btc_lmp_t *lmp) { return lmp->sc_can; }
static inline bool sc_link(const btc_lmp_t *lmp) { return lmp->sc_can && lmp->peer_sc_host && lmp->peer_sc_ctrl; }
static inline bool ssp_p256(const btc_lmp_t *lmp) { return lmp->ssp_p256; }
#else
static inline bool sc_ours(const btc_lmp_t *) { return false; }
static inline bool sc_link(const btc_lmp_t *) { return false; }
static inline bool ssp_p256(const btc_lmp_t *) { return false; }
#endif
/* octets of a coordinate, and parts of a public key as it is sent */
static inline uint8_t pk_w(const btc_lmp_t *lmp) { return ssp_p256(lmp) ? 32u : 24u; }
static inline uint8_t pk_parts(const btc_lmp_t *lmp) { return ssp_p256(lmp) ? 4u : 3u; }
/* The longest packet the peer may send: with a MIC they are longer on the air */
static inline uint8_t rx_slots(const btc_lmp_t *lmp, bool periph)
{
#if SOFTBR_WITH_SECURE_CONNECTIONS
    if (sc_link(lmp)) {
        return periph ? lmp->sc_periph_slots : lmp->sc_central_slots;
    }
#endif
    return periph ? lmp->peripheral_rx_slots : lmp->central_rx_slots;
}
static inline uint8_t sync_st(const btc_lmp_t *lmp)
{
    return SOFTBR_WITH_VOICE != 0 ? (uint8_t)lmp->sync_state : (uint8_t)BTC_SYNC_IDLE;
}
static inline bool sniff_on(const btc_lmp_t *lmp)
{
    return SOFTBR_WITH_SNIFF != 0 && lmp->sniff_ok && lmp->ops.sniff != nullptr;
}
static inline uint8_t sn_st(const btc_lmp_t *lmp)
{
    return SOFTBR_WITH_SNIFF != 0 ? (uint8_t)lmp->sn_state : (uint8_t)BTC_SN_OFF;
}
static inline uint8_t sw_st(const btc_lmp_t *lmp)
{
    return SOFTBR_WITH_ROLE_SWITCH != 0 ? (uint8_t)lmp->sw_state : (uint8_t)BTC_SW_IDLE;
}

/* Local change: page 0 as sent, with slot offset (byte 0 bit 3) and role switch (bit 5) when the controller can do a
 * switch (btc_lmp_set_role_switch). */
static void local_features0(const btc_lmp_t *lmp, uint8_t out[8])
{
    memcpy(out, kLocalFeaturesPage0, 8u);
    if (switch_ok(lmp)) {
        out[0] = (uint8_t)(out[0] | 0x28u);
    }
    if (sniff_on(lmp)) {
        out[0] = (uint8_t)(out[0] | 0x80u); /* local change: Sniff mode */
    }
    if (voice_on(lmp)) {
        /* local change, voice: SCO link (byte 1 bit 3), HV3 (bit 5); CVSD (byte 2 bit 0), transparent synchronous
         * data (bit 3); EV3 (byte 3 bit 7). Not HV2, u-law, A-law, EV4, EV5 or any EDR eSCO. */
        out[1] = (uint8_t)(out[1] | 0x28u);
        out[2] = (uint8_t)(out[2] | (SOFTBR_WITH_MSBC != 0 ? 0x09u : 0x01u));
        out[3] = (uint8_t)(out[3] | 0x80u);
    }
}

/* Local change: pages 0 to 2 as sent; the last page that says something */
static uint8_t local_features_ext(const btc_lmp_t *lmp, uint8_t page, uint8_t out[8])
{
    memset(out, 0, 8u);
    if (page == 0u) {
        local_features0(lmp, out);
    } else if (page == 1u) {
        memcpy(out, kLocalFeaturesPage1, 8u);
        out[0] = (uint8_t)(out[0] | (sc_ours(lmp) ? 0x08u : 0u)); /* Secure Connections (Host Support) */
    } else if (page == 2u && sc_ours(lmp)) {
        out[1] = 0x03u; /* Secure Connections (Controller Support), Ping */
    }
    return sc_ours(lmp) ? 2u : 1u;
}

/* Local change: the peer's page 1 or 2. What was acted on stays. */
static void peer_features_ext(btc_lmp_t *lmp, uint8_t page, const uint8_t f[8])
{
#if SOFTBR_WITH_SECURE_CONNECTIONS
    lmp->sc_page_1 = lmp->sc_page_1 || page == 1u;
    if (page == 1u && !lmp->sc_settled) {
        lmp->peer_sc_host = (f[0] & 0x08u) != 0u;
    } else if (page == 2u && !lmp->sc_settled) {
        lmp->peer_sc_ctrl = (f[1] & 0x01u) != 0u;
        lmp->peer_ping    = (f[1] & 0x02u) != 0u;
    }
#else
    (void)lmp; (void)page; (void)f;
#endif
}

static void tx_features_ext(btc_lmp_t *lmp, uint8_t op, uint8_t page, uint8_t tid)
{
    uint8_t p[12];
    p[0] = (uint8_t)((LMP_ESCAPE_4 << 1) | tid);
    p[1] = op;
    p[2] = page;
    p[3] = local_features_ext(lmp, page, &p[4]);
    tx_pdu(lmp, p, 12u);
}

/* Local change: asks for page 2 when page 1 (its last page: `last`) says that the peer's host has Secure Connections. */
static bool ask_page_2(btc_lmp_t *lmp, uint8_t last)
{
#if SOFTBR_WITH_SECURE_CONNECTIONS
    if (lmp->sc_can && lmp->peer_sc_host && !lmp->peer_sc_ctrl && last >= 2u && !lmp->sc_asked && !lmp->sc_settled) {
        lmp->sc_asked = true;
        lmp->sc_pages |= 2u;
        tx_features_ext(lmp, LMP_EXT_FEATURES_REQ, 2u, my_init_tid(lmp));
        return true;
    }
#else
    (void)lmp; (void)last;
#endif
    return false;
}

/* local change, voice: the peer's feature page 0 (its bytes 0..7) */
static void peer_voice_features(btc_lmp_t *lmp, const uint8_t f[8])
{
    lmp->peer_feat_sco  = (f[1] & 0x28u) == 0x28u;
    lmp->peer_feat_esco = (f[3] & 0x80u) != 0u;
    lmp->peer_sniff     = (f[0] & 0x80u) != 0u;
    lmp->peer_pause     = (f[5] & 0x04u) != 0u;
}

static uint8_t my_init_tid(const btc_lmp_t *lmp)
{
    return is_periph(lmp) ? 1u : 0u;
}

/* A pairing request the peer refused as "not allowed" is sent again after this many ticks (about a second), this
 * many times. */
#define BTC_LMP_IOCAP_RETRY_TICKS 2u
#define BTC_LMP_IOCAP_RETRIES     3u
/* Local change: a refused encryption request is sent again after this many ticks (about a second), this many times. */
#define BTC_LMP_ENC_RETRY_TICKS 2u
/* local change: the shortest encryption key taken, in bytes: 7, the floor the Core Specification has since erratum
 * 11838 (CVE-2019-9506) */
#define BTC_LMP_ENC_KEY_MIN     7u
#define BTC_LMP_ENC_RETRIES     3u
/* Local change: how long the central waits for a peer that leaves out its part of the setup: half a second to a second */
#define BTC_LMP_PART_TICKS      2u

static void trace_put(btc_lmp_t *lmp, uint8_t dir, const uint8_t *pdu, uint8_t len)
{
#if SOFTBR_WITH_DIAG
    btc_lmp_rec_t *r = &lmp->trace[lmp->trace_n % BTC_LMP_TRACE];
    memset(r, 0, sizeof(*r));
    r->dir  = dir;
    r->len  = len;
    r->tick = lmp->trace_tick;
    memcpy(r->d, pdu, len < sizeof(r->d) ? len : sizeof(r->d));
    if (lmp->trace_n < 0xFFFFu - BTC_LMP_TRACE) {
        lmp->trace_n++;
    } else {
        lmp->trace_n = (uint16_t)(lmp->trace_n - BTC_LMP_TRACE + 1u); /* same ring position, no wrap of the count */
    }
#else
    (void)lmp; (void)dir; (void)pdu; (void)len;
#endif
}

static void tx_pdu(btc_lmp_t *lmp, const uint8_t *pdu, uint8_t len)
{
    trace_put(lmp, 0u, pdu, len);
    if (lmp->ops.send_lmp) {
        lmp->ops.send_lmp(lmp->ops.ctx, pdu, len);
    }
}

static void tx_simple(btc_lmp_t *lmp, uint8_t opcode, uint8_t tid)
{
    uint8_t p[1] = { (uint8_t)((opcode << 1) | (tid & 1u)) };
    tx_pdu(lmp, p, 1u);
}

static void tx_accepted(btc_lmp_t *lmp, uint8_t accepted_op, uint8_t tid)
{
    uint8_t p[2] = { (uint8_t)((LMP_ACCEPTED << 1) | (tid & 1u)), accepted_op };
    tx_pdu(lmp, p, 2u);
}

static void tx_not_accepted(btc_lmp_t *lmp, uint8_t rejected_op, uint8_t err, uint8_t tid)
{
    uint8_t p[3] = { (uint8_t)((LMP_NOT_ACCEPTED << 1) | (tid & 1u)), rejected_op, err };
    tx_pdu(lmp, p, 3u);
}

static void tx_accepted_ext(btc_lmp_t *lmp, uint8_t esc_op, uint8_t ext_op, uint8_t tid)
{
    uint8_t p[4] = { (uint8_t)((LMP_ESCAPE_4 << 1) | (tid & 1u)), LMP_EXT_ACCEPTED, esc_op, ext_op };
    tx_pdu(lmp, p, 4u);
}

static void tx_not_accepted_ext(btc_lmp_t *lmp, uint8_t esc_op, uint8_t ext_op, uint8_t err, uint8_t tid)
{
    uint8_t p[5] = { (uint8_t)((LMP_ESCAPE_4 << 1) | (tid & 1u)), LMP_EXT_NOT_ACCEPTED, esc_op, ext_op, err };
    tx_pdu(lmp, p, 5u);
}

static void fill_rand(btc_lmp_t *lmp, uint8_t *buf, size_t len)
{
    if (lmp->ops.random_bytes) {
        lmp->ops.random_bytes(lmp->ops.ctx, buf, len);
    } else {
        for (size_t i = 0; i < len; i++) {
            buf[i] = (uint8_t)(0x5Au ^ (uint8_t)(i * 37u));
        }
    }
}

/* Local change, voice: a radio that cannot start anything in the slot after a reception (the ESP32-C3 and S3:
 * port/rwbt/port.cmake, br_radio_caps_t rx_holds_next_slot). As the central it gives the ACL a voice instance now
 * and then, with room for a 1-slot pair only, and queues no eSCO retransmission window (its first slot follows the
 * voice reception): it offers and keeps eSCO without one and holds the peer to 1-slot packets while the link is
 * up. */
#ifndef BTC_RX_HOLDS_NEXT_SLOT
#define BTC_RX_HOLDS_NEXT_SLOT 0
#endif

/* The peer's own packets stay at one slot: the C6 takes 1-slot packets only (46-byte capture). Local change: as the
 * central, up to central_rx_slots, the controller told first; one slot while a synchronous link is up on a radio
 * that holds the slot after a reception. */
static bool central_takes_3(const btc_lmp_t *lmp)
{
    if (lmp->voice_hold && (sync_st(lmp) == BTC_SYNC_ON || sync_st(lmp) == BTC_SYNC_REMOVING)) {
        return false;
    }
    return !is_periph(lmp) && rx_slots(lmp, false) >= 3u;
}

static void tx_max_slot_1(btc_lmp_t *lmp)
{
    const uint8_t slots = central_takes_3(lmp) ? 3u : 1u;
    if (slots >= 3u && lmp->ops.on_rx_slots) {
        lmp->ops.on_rx_slots(lmp->ops.ctx, slots);
    }
    uint8_t ms1[2] = { (uint8_t)((LMP_MAX_SLOT << 1) | my_init_tid(lmp)), slots };
    tx_pdu(lmp, ms1, 2u);
}

static void peer_max_slots(btc_lmp_t *lmp, uint8_t slots, uint8_t why, uint8_t err)
{
    lmp->peer_max_slots_allowed = (slots >= 3u) ? 3u : 1u;
    if (lmp->ops.on_peer_max_slots) {
        lmp->ops.on_peer_max_slots(lmp->ops.ctx, lmp->peer_max_slots_allowed, why, err);
    }
}

/* Local change: "the LMP_setup_complete PDU shall be sent" by each side once its own setup procedures are done
 * (Core Spec Vol 2 Part C 4.3); once only, so that two of these modules do not answer each other for ever. */
static void send_setup_complete(btc_lmp_t *lmp)
{
    if (!lmp->setup_complete_sent) {
        lmp->setup_complete_sent = true;
        tx_simple(lmp, LMP_SETUP_COMPLETE, my_init_tid(lmp));
    }
}

/* Local change: the answer is taken only for what was asked (LMP_NAME_RES). */
static void ask_name(btc_lmp_t *lmp, uint8_t offset)
{
    lmp->name_asked = true;
    lmp->name_off   = offset;
    const uint8_t p[2] = { (uint8_t)((LMP_NAME_REQ << 1) | my_init_tid(lmp)), offset };
    tx_pdu(lmp, p, 2u);
}

/* The central's setup goes on once it knows what the peer can do. */
static void on_au_rand(btc_lmp_t *lmp, const uint8_t rand[16], uint8_t tid);
static void on_iocap_req(btc_lmp_t *lmp, const uint8_t cap[3], uint8_t tid);

static void features_known(btc_lmp_t *lmp)
{
#if SOFTBR_WITH_SECURE_CONNECTIONS
    lmp->sc_known = true;
    if (lmp->au_held) {
        lmp->au_held = false;
        on_au_rand(lmp, lmp->au_rand, lmp->au_tid);
    }
    if (lmp->iocap_held) {
        lmp->iocap_held = false;
        on_iocap_req(lmp, lmp->iocap_req, lmp->iocap_tid);
    }
#endif
    if (!is_periph(lmp) && lmp->goal == BTC_LMP_GOAL_CONNECT && !lmp->host_conn_sent) {
        lmp->host_conn_sent = true;
        ask_name(lmp, 0u);
        tx_simple(lmp, LMP_HOST_CONNECTION_REQ, my_init_tid(lmp));
    }
}

/* Local change: the answer to our question for a page (0: none of ours), or that there is none. On when no other is out. */
static void pages_answered(btc_lmp_t *lmp, uint8_t page)
{
#if SOFTBR_WITH_SECURE_CONNECTIONS
    lmp->sc_pages &= (uint8_t)~page;
    if (lmp->sc_pages != 0u || lmp->sc_known) {
        return;
    }
#else
    (void)page;
#endif
    features_known(lmp);
}

/* Local change: how long either side waits for the other before the link counts as lost. A peripheral that is told nothing
 * waits 20 s (Core Spec Vol 2 Part B, supervisionTO), and a headset that still holds the link of a board that was reset
 * takes no page until then: so the central says 5 s, which is what the engine uses. */
#define BTC_LMP_SUPERVISION_SLOTS         8000u
#define BTC_LMP_SUPERVISION_DEFAULT_SLOTS 0x7D00u
/* Local change: how often the engine polls an idle peripheral (br_engine.h, poll_interval_slots) */
#define BTC_LMP_POLL_SLOTS 24u

static void supervision(btc_lmp_t *lmp, uint16_t slots)
{
    lmp->lsto_slots = slots;
    if (lmp->ops.on_supervision_timeout) {
        lmp->ops.on_supervision_timeout(lmp->ops.ctx, slots);
    }
}

static void tx_supervision(btc_lmp_t *lmp)
{
    const uint8_t p[3] = { (uint8_t)((LMP_SUPERVISION_TIMEOUT << 1) | my_init_tid(lmp)),
                           (uint8_t)(BTC_LMP_SUPERVISION_SLOTS & 0xFFu), (uint8_t)(BTC_LMP_SUPERVISION_SLOTS >> 8) };
    tx_pdu(lmp, p, 3u);
}

static void finish_setup(btc_lmp_t *lmp, bool ok, uint8_t err_reason)
{
    if (lmp->setup_finished) {
        return;
    }
    lmp->setup_finished = true;
    lmp->setup_ok       = ok; /* local change */
    if (ok && lmp->goal == BTC_LMP_GOAL_CONNECT) {
        send_setup_complete(lmp); /* local change: until now only sent as the answer to the peer's */
    }
    if (ok && !is_periph(lmp) && lmp->goal == BTC_LMP_GOAL_CONNECT && lmp->peer_max_slots_allowed < 3u) {
        /* LMP_max_slot_req "can be sent at any time after connection setup is completed" (Core Spec Vol 2 Part C
         * 4.1.10): asking with the first PDUs of the setup, as this did until the third sound trial, is too early.
         * A peer that has already sent LMP_max_slot 3 or 5 needs no asking. */
        uint8_t msr3[2] = { (uint8_t)((LMP_MAX_SLOT_REQ << 1) | my_init_tid(lmp)), 3u };
        tx_pdu(lmp, msr3, 2u);
    }
    if (ok && lmp->goal == BTC_LMP_GOAL_CONNECT && central_takes_3(lmp)) {
        tx_max_slot_1(lmp); /* local change: the peripheral may send 3-slot packets from now on */
    }
    if (ok && lmp->goal == BTC_LMP_GOAL_CONNECT) { /* local change */
        if (!is_periph(lmp)) {
            tx_supervision(lmp);
        } else if (!lmp->lsto_told) {
            supervision(lmp, BTC_LMP_SUPERVISION_DEFAULT_SLOTS);
        }
    }
    if (lmp->ops.on_setup_done) {
        lmp->ops.on_setup_done(lmp->ops.ctx, ok, err_reason);
    }
}

static void start_ssp_pairing(btc_lmp_t *lmp);
static void start_legacy_pin_pairing(btc_lmp_t *lmp);
static void begin_encryption_flow(btc_lmp_t *lmp);

/* Local change: LMP_au_rand of ours was refused, and the reason says nothing about the key: not now (asked again a little later,
 * as LMP_IO_capability_req is), or something else is under way. Else the peer has not the key we have. */
static void key_is_stale(btc_lmp_t *lmp);
static void au_refused(btc_lmp_t *lmp, uint8_t err)
{
    if (err == 0x24u && lmp->au_retries < BTC_LMP_IOCAP_RETRIES && !lmp->setup_finished) {
        lmp->au_retries++;
        lmp->au_retry_in = BTC_LMP_IOCAP_RETRY_TICKS;
    } else if (err == 0x23u || err == 0x24u || err == 0x2Au) {
        finish_setup(lmp, false, err);
    } else {
        key_is_stale(lmp);
    }
}

/* Local change: the peer has not the key we have: a new pairing. */
static void key_is_stale(btc_lmp_t *lmp)
{
    btc_lmp_clear_link_key(lmp);
    if (lmp->peer_ssp_ctrl && lmp->peer_ssp_host) {
        start_ssp_pairing(lmp);
    } else {
        start_legacy_pin_pairing(lmp);
    }
}

#if SOFTBR_WITH_SECURE_CONNECTIONS
/* ---- Local change: secure authentication (4.2.1.4) ----
 * Both sides send a random number, the initiator first, and each proves with both that it has the link key: the peripheral
 * first, so that a central never answers a device that has not. */
static void sa_send_rand(btc_lmp_t *lmp, uint8_t tid)
{
    fill_rand(lmp, lmp->pending_au_rand, 16u);
    lmp->sa_tid = tid;
    uint8_t p[17];
    p[0] = (uint8_t)((LMP_AU_RAND << 1) | tid);
    memcpy(&p[1], lmp->pending_au_rand, 16u);
    tx_pdu(lmp, p, 17u);
}

static void sa_send_sres(btc_lmp_t *lmp)
{
    uint8_t p[5];
    p[0] = (uint8_t)((LMP_SRES << 1) | lmp->sa_tid);
    memcpy(&p[1], lmp->sa_ours, 4u);
    tx_pdu(lmp, p, 5u);
}

static void sa_on_rand(btc_lmp_t *lmp, const uint8_t rand[16], uint8_t tid)
{
    if (lmp->sa_state == BTC_SA_ASKED && tid != lmp->sa_tid) {
        /* both have asked: "the Central shall reject the Peripheral's", which then answers the central's */
        if (!is_periph(lmp)) {
            tx_not_accepted(lmp, LMP_AU_RAND, 0x23u /* LMP Error Transaction Collision */, tid);
            return;
        }
        lmp->sa_state = BTC_SA_IDLE;
    }
    /* not while encryption is on its way, or paused: the two sides could use different ACOs for its key (4.2.5.1) */
    if (lmp->sa_state != BTC_SA_ASKED &&
        (lmp->sc_enc_agreed || lmp->enc_settled || lmp->ep_state != BTC_EP_OFF || (lmp->enc_started && !lmp->encrypted))) {
        tx_not_accepted(lmp, LMP_AU_RAND, 0x24u, tid);
        return;
    }
    if (lmp->sa_state != BTC_SA_ASKED) {
        sa_send_rand(lmp, tid);
    }
    const bool central = !is_periph(lmp);
    br_sc_h4_h5(lmp->link_key, central ? lmp->local_bdaddr : lmp->peer_bdaddr,
                central ? lmp->peer_bdaddr : lmp->local_bdaddr, central ? lmp->pending_au_rand : rand,
                central ? rand : lmp->pending_au_rand, central ? lmp->sa_ours : lmp->sa_expected,
                central ? lmp->sa_expected : lmp->sa_ours, lmp->sa_aco);
    lmp->sa_state = BTC_SA_ANSWERED;
    if (!central) {
        sa_send_sres(lmp);
    }
}

static void sa_wrong(btc_lmp_t *lmp)
{
    lmp->sa_state = BTC_SA_IDLE;
    finish_setup(lmp, false, 0x05u /* Authentication Failure */);
    lmp->setup_ok = false; /* also after the setup: see btc_lmp_link_useless */
}

static void sa_on_sres(btc_lmp_t *lmp, const uint8_t sres[4], uint8_t tid)
{
    if (lmp->sa_state != BTC_SA_ANSWERED || tid != lmp->sa_tid) {
        return;
    }
    lmp->sa_state = BTC_SA_IDLE;
    const bool central = !is_periph(lmp);
    if (memcmp(sres, lmp->sa_expected, 4u) != 0) {
        if (central && !lmp->encrypted) {
            key_is_stale(lmp);
        } else {
            sa_wrong(lmp);
        }
        return;
    }
    if (central) {
        sa_send_sres(lmp);
    }
    memcpy(lmp->sc_aco, lmp->sa_aco, 8u);
    lmp->sc_aco_ok      = true;
    lmp->sc_aco_central = central;
    lmp->authenticated  = true;
    if (!lmp->setup_finished) {
        begin_encryption_flow(lmp);
    }
}

/* The key (h3, Vol 2 Part H 7.7.6) and the IV: at a start of the ACO, after a pause of the EN_RAND in its request (9.1). The
 * EN_RAND of LMP_start_encryption_req goes into neither. */
static void sc_key(const btc_lmp_t *lmp, uint8_t key[16], uint8_t iv[8])
{
    const bool c = lmp->sc_aco_central;
    br_sc_h3(lmp->link_key, c ? lmp->local_bdaddr : lmp->peer_bdaddr, c ? lmp->peer_bdaddr : lmp->local_bdaddr,
             lmp->sc_aco, lmp->enc_key_size, key);
    memcpy(iv, lmp->ep_paused && lmp->ep_state != BTC_EP_OFF ? lmp->sc_pause_rand : lmp->sc_aco, 8u);
}
#endif

/* Local change: the peer has shown that it has the key; encryption is next. After a new pairing "an authentication in the
 * reverse direction is performed" (4.2.1.1, 4.2.7.4): a request for encryption in the middle of it leaves the two sides with
 * the ACOs of different authentications, and so with different keys. Its challenge is waited for, for a moment. */
static void encrypt_next(btc_lmp_t *lmp)
{
    if (lmp->key_is_new && !lmp->peer_asked && !lmp->setup_finished && !is_periph(lmp)) {
        lmp->enc_wait = BTC_LMP_PART_TICKS;
    } else {
        begin_encryption_flow(lmp);
    }
}

static void start_au_rand_challenge(btc_lmp_t *lmp)
{
#if SOFTBR_WITH_SECURE_CONNECTIONS
    lmp->sc_settled = true;
    if (sc_link(lmp)) {
        sa_send_rand(lmp, my_init_tid(lmp));
        lmp->sa_state = BTC_SA_ASKED;
        return;
    }
#endif
    fill_rand(lmp, lmp->pending_au_rand, 16u);
    br_crypto_e1(lmp->link_key, lmp->pending_au_rand, lmp->peer_bdaddr,
                 lmp->expected_sres, lmp->pending_aco);
    lmp->waiting_sres = true;

    uint8_t p[17];
    p[0] = (uint8_t)((LMP_AU_RAND << 1) | my_init_tid(lmp));
    memcpy(&p[1], lmp->pending_au_rand, 16u);
    tx_pdu(lmp, p, 17u);
}

static void begin_encryption_flow(btc_lmp_t *lmp)
{
    if (lmp->enc_started || is_periph(lmp)) {
        return;
    }
    lmp->enc_started = true;
    lmp->enc_tid     = my_init_tid(lmp); /* local change */
    lmp->enc_wait    = 0u;
    uint8_t p[2] = { (uint8_t)((LMP_ENCRYPTION_MODE_REQ << 1) | my_init_tid(lmp)), 1u };
    tx_pdu(lmp, p, 2u);
}

/* Local change: the key size, which the central proposes once both want encryption, in the transaction of the request */
static void tx_key_size(btc_lmp_t *lmp)
{
    const uint8_t p[2] = { (uint8_t)((LMP_ENCRYPTION_KEY_SIZE_REQ << 1) | lmp->enc_tid), lmp->enc_key_size };
    tx_pdu(lmp, p, 2u);
}

static void send_start_enc_to_controller(btc_lmp_t *lmp)
{
    if (lmp->link_over) {
        return; /* local change: a late answer; what is left of the keys is none */
    }
    lmp->enc_settled = true; /* local change */
    uint8_t en_rand[16];
    fill_rand(lmp, en_rand, 16u);
#if SOFTBR_WITH_SECURE_CONNECTIONS
    if (sc_link(lmp)) {
        sc_key(lmp, lmp->last_kc_prime, lmp->sc_iv);
        if (lmp->ops.start_encryption_aes) {
            lmp->ops.start_encryption_aes(lmp->ops.ctx, en_rand, lmp->last_kc_prime, lmp->sc_iv);
        }
        return;
    }
#endif

    uint8_t cof[12];
    if (lmp->has_aco) {
        memcpy(cof, lmp->latest_aco, 12u);
    } else {
        memcpy(&cof[0], lmp->peer_bdaddr, 6u);
        memcpy(&cof[6], lmp->peer_bdaddr, 6u);
    }

    uint8_t kc[16];
    br_crypto_e3(lmp->link_key, en_rand, cof, kc);
    br_crypto_kc_prime(kc, lmp->enc_key_size, lmp->last_kc_prime);

    if (lmp->ops.start_encryption) {
        lmp->ops.start_encryption(lmp->ops.ctx, en_rand, lmp->last_kc_prime);
    }
}

/* Local change: see btc_lmp_set_pairable */
static bool pairing_allowed(const btc_lmp_t *lmp)
{
    return lmp->goal == BTC_LMP_GOAL_CONNECT && (!lmp->peer_opened || !lmp->no_pairing);
}

static void pair_done(btc_lmp_t *lmp, bool ok);

/* Local change: btc_lmp_set_level */
static inline uint8_t level(const btc_lmp_t *lmp)
{
#if BTC_LMP_LEVELS
    return lmp->level == BTC_LEVEL_ANY && lmp->checked_here ? (uint8_t)BTC_LEVEL_CHECKED : lmp->level;
#else
    (void)lmp;
    return BTC_LEVEL_ANY;
#endif
}
/* A key that was made on this link. Until it encrypts the link anybody can speak up in the name of the other device, to say
 * that it has lost the key or to ask for a pairing: after one with a check the next has to have one too. */
static inline void key_was_checked(btc_lmp_t *lmp, bool checked)
{
#if BTC_LMP_LEVELS
    lmp->key_checked  = checked;
    lmp->checked_here = lmp->checked_here || checked;
#else
    (void)lmp; (void)checked;
#endif
}

/* ---- Local change: data passed another way (btc_lmp_set_oob; Core Spec Vol 2 Part C 4.2.7.3.5, Part H 7.2.2) ---- */
#if SOFTBR_WITH_OOB
static inline uint8_t oob_curve(const btc_lmp_t *lmp) { return sc_link(lmp) ? BTC_OOB_P256 : BTC_OOB_P192; }

/* We have data of this device, for whichever curve, or had some that did not fit. */
static inline bool oob_of_peer(const btc_lmp_t *lmp)
{
    return lmp->oob && lmp->oob->peer != 0u && memcmp(lmp->oob->peer_addr, lmp->peer_bdaddr, 6u) == 0;
}
static inline bool oob_got(const btc_lmp_t *lmp) { return oob_of_peer(lmp) && (lmp->oob->peer & oob_curve(lmp)) != 0u; }
static inline bool oob_entry(const btc_lmp_t *lmp) { return lmp->oob_on; }

static const btc_oob_key_t *oob_from(const btc_lmp_t *lmp)
{
#if SOFTBR_WITH_SECURE_CONNECTIONS
    if (ssp_p256(lmp)) {
        return &lmp->oob->from256;
    }
#endif
    return &lmp->oob->from192;
}

/* Both IO capabilities are known, and no key is out: whether one of the two has data of the other ("OOB_Auth_Data"). Then
 * our key is the one whose hash we gave out, and the secrets are r of what was used and 0 of what was not. A device that
 * says it has our data when we gave none out meets a secret that nobody knows. */
static void oob_begin(btc_lmp_t *lmp)
{
    const bool theirs = lmp->local_iocap[1] != 0u, ours = lmp->peer_iocap[1] == 1u;
    lmp->oob_on = lmp->oob != NULL && (theirs || ours);
    memset(lmp->oob_r_own, 0, 16u);
    memset(lmp->oob_r_peer, 0, 16u);
    if (!lmp->oob_on) {
        return;
    }
    if (theirs) {
        memcpy(lmp->oob_r_peer, oob_from(lmp)->r, 16u);
    }
    if (!ours) {
        return;
    }
    const btc_oob_t *o = lmp->oob;
    if ((o->own & oob_curve(lmp)) == 0u) {
        fill_rand(lmp, lmp->oob_r_own, 16u);
        return;
    }
#if SOFTBR_WITH_SECURE_CONNECTIONS
    if (ssp_p256(lmp)) {
        memcpy(lmp->oob_r_own, o->r256, 16u);
        (void)btc_p256_gen_keypair(o->seed256, lmp->priv_d_le, lmp->local_pk_le);
        return;
    }
#endif
    memcpy(lmp->oob_r_own, o->r192, 16u);
    btc_p192_gen_keypair(o->seed192, lmp->priv_d_le, lmp->local_pk_le);
}

/* The pairing is over, one way or the other: what it used is good for no other (Vol 3 Part C 5.2.2.7). That it failed is
 * kept: a device whose data did not fit must not be let in without the check at its next try. */
static void oob_end(btc_lmp_t *lmp, bool ok)
{
    btc_oob_t *o = lmp->oob;
    if (lmp->oob_on && lmp->local_iocap[1] != 0u) {
        o->peer = ok ? 0u : (uint8_t)BTC_OOB_FAILED;
        memset(&o->from192, 0, sizeof(o->from192));
#if SOFTBR_WITH_SECURE_CONNECTIONS
        memset(&o->from256, 0, sizeof(o->from256));
#endif
    }
    if (lmp->oob_on && lmp->peer_iocap[1] == 1u) {
        o->own = 0u;
        memset(o->seed192, 0, sizeof(o->seed192));
        memset(o->r192, 0, sizeof(o->r192));
#if SOFTBR_WITH_SECURE_CONNECTIONS
        memset(o->seed256, 0, sizeof(o->seed256));
        memset(o->r256, 0, sizeof(o->r256));
#endif
    }
    lmp->oob_on = false;
    memset(lmp->oob_r_own, 0, 16u);
    memset(lmp->oob_r_peer, 0, 16u);
}

/* We have its data, or it says it has ours and we have given some out. */
static bool oob_known(const btc_lmp_t *lmp, uint8_t has_data)
{
    return lmp->oob && (oob_got(lmp) || (has_data == 1u && (lmp->oob->own & oob_curve(lmp)) != 0u));
}

/* Such a device may pair where others may not. */
static bool oob_invited(const btc_lmp_t *lmp, uint8_t has_data)
{
    return lmp->goal == BTC_LMP_GOAL_CONNECT && oob_known(lmp, has_data);
}

/* The peer's key is the one of which we have the hash: C = f1(PKx, PKx, r, 0). True as well when we have none. */
static bool oob_hash_fits(const btc_lmp_t *lmp)
{
    uint8_t c[16];
    br_ssp_f1(lmp->peer_pk_le, lmp->peer_pk_le, pk_w(lmp), lmp->oob_r_peer, 0u, c);
    return lmp->local_iocap[1] == 0u || memcmp(c, oob_from(lmp)->c, 16u) == 0;
}

/* Also before the peer has answered: our request has said what we have of it, and it may have some of ours. */
extern "C" bool btc_lmp_oob_busy(const btc_lmp_t *lmp)
{
    return lmp && lmp->ssp_active && (lmp->oob_on || (lmp->ssp_we_initiated && !lmp->tx_encap_hdr_sent));
}

extern "C" bool btc_lmp_pairs_with(const btc_lmp_t *lmp, const uint8_t addr[6])
{
    return lmp && addr && (lmp->ssp_active || pin_active(lmp) || lmp->pin_held) && memcmp(lmp->peer_bdaddr, addr, 6u) == 0;
}

extern "C" void btc_lmp_set_oob(btc_lmp_t *lmp, btc_oob_t *oob)
{
    if (lmp) {
        lmp->oob = oob;
    }
}
#else
static inline bool oob_of_peer(const btc_lmp_t *) { return false; }
static inline bool oob_got(const btc_lmp_t *) { return false; }
static inline bool oob_entry(const btc_lmp_t *) { return false; }
static inline bool oob_hash_fits(const btc_lmp_t *) { return true; }
static inline bool oob_known(const btc_lmp_t *, uint8_t) { return false; }
static inline bool oob_invited(const btc_lmp_t *, uint8_t) { return false; }
static inline void oob_begin(btc_lmp_t *) {}
static inline void oob_end(btc_lmp_t *, bool) {}
#endif

static void start_legacy_pin_pairing(btc_lmp_t *lmp)
{
    if (oob_of_peer(lmp)) {
        finish_setup(lmp, false, 0x05u); /* local change: with its data or not at all */
        return;
    }
    if (level(lmp) != BTC_LEVEL_ANY) {
        finish_setup(lmp, false, 0x05u); /* local change: the same PIN for everybody checks nothing */
        return;
    }
    if (SOFTBR_WITH_PIN == 0 || !pairing_allowed(lmp)) {
        finish_setup(lmp, false, 0x18u); /* local change */
        return;
    }
    lmp->ssp_active = false; /* local change */
    pair_done(lmp, false);
    lmp->legacy_active = true;
    lmp->legacy_we_initiated = true;
    lmp->comb_sent = false;

    uint8_t in_rand[16];
    fill_rand(lmp, in_rand, 16u);
    /* Initiator sends LMP_in_rand -> E22 uses Responder's (peer's) BD_ADDR */
    br_crypto_e22((const uint8_t *)lmp->pin_code, lmp->pin_len, in_rand, lmp->peer_bdaddr, lmp->k_init);

    uint8_t p[17];
    p[0] = (uint8_t)((LMP_IN_RAND << 1) | my_init_tid(lmp));
    memcpy(&p[1], in_rand, 16u);
    tx_pdu(lmp, p, 17u);
}

/* ---- Local change: pairing with the user (btc_lmp_set_confirm; Core Spec Vol 2 Part C 4.2.7.3) ----
 * The PDUs of a numeric comparison are those of Just Works: what is new is that the initiator sends its LMP_DHKEY_check,
 * and the responder answers it, only once the user has said yes. When one of the two has keys and no display the number is
 * the other's and typed there: 20 rounds of commitments, a bit of it in each. */
static inline uint8_t confirm_mode(const btc_lmp_t *lmp)
{
    return SOFTBR_WITH_PAIRING_CONFIRM != 0 ? lmp->confirm : (uint8_t)BTC_CONFIRM_NONE;
}

/* IO capability (1 display and yes/no, 2 keys only, 3 neither), OOB data (1: we have the peer's), authentication requirements (general bonding, "as a
 * precursor to accessing a service", Core Spec Vol 3 Part C 6.5.3.1; bit 0: against a man in the middle) */
static void set_iocap(btc_lmp_t *lmp)
{
    const uint8_t mode = confirm_mode(lmp);
    lmp->local_iocap[0] = mode == BTC_CONFIRM_DISPLAY ? 0x01u : mode == BTC_CONFIRM_KEYBOARD ? 0x02u : 0x03u;
    lmp->local_iocap[1] = oob_got(lmp) ? 0x01u : 0x00u;
    lmp->local_iocap[2] = mode >= BTC_CONFIRM_DISPLAY || oob_got(lmp) ? 0x05u : 0x04u;
}

/* The number is typed on the peer, which has keys only, and we have a display; or here, where we have keys only (Table 5.7) */
static inline bool passkey_entry(const btc_lmp_t *lmp)
{
    return SOFTBR_WITH_PAIRING_CONFIRM != 0 && !oob_entry(lmp) && ((lmp->local_iocap[0] == 0x01u && lmp->peer_iocap[0] == 0x02u) ||
                                                (lmp->local_iocap[0] == 0x02u && lmp->peer_iocap[0] <= 0x02u));
}

/* It is to be typed here, and Enter has not come yet. */
static inline bool passkey_awaited(const btc_lmp_t *lmp)
{
    return lmp->pair_prompt == BTC_PAIR_TYPE + 1u && lmp->pair_answer == BTC_ANSWER_WAIT;
}

/* Local change: the pairing with a peer that says this of itself (its IO capability, whether it has data of ours) shows
 * that nobody sits between ("authenticated", Vol 3 Part C Table 5.7). A peer that can show a number and has no buttons
 * (0) takes any number for right, so that a comparison with it counts as none. */
static bool number_checks(const btc_lmp_t *lmp, const uint8_t peer_iocap[3])
{
    const uint8_t mode = confirm_mode(lmp);
    return (mode == BTC_CONFIRM_DISPLAY && (peer_iocap[0] == 0x01u || peer_iocap[0] == 0x02u)) ||
           (mode == BTC_CONFIRM_KEYBOARD && peer_iocap[0] <= 0x02u);
}
static bool will_be_checked(const btc_lmp_t *lmp, const uint8_t peer_iocap[3])
{
    return oob_known(lmp, peer_iocap[1]) || number_checks(lmp, peer_iocap);
}

/* That is enough for the level that is asked for (btc_lmp_set_level). */
static bool enough(const btc_lmp_t *lmp, const uint8_t peer_iocap[3])
{
    return level(lmp) == BTC_LEVEL_ANY ||
           (will_be_checked(lmp, peer_iocap) && (level(lmp) != BTC_LEVEL_SECURE || sc_link(lmp)));
}

static void pair_ask(btc_lmp_t *lmp, uint8_t what, uint32_t number)
{
    lmp->pair_prompt = (uint8_t)(what + 1u);
    lmp->pair_answer = BTC_ANSWER_WAIT;
    lmp->pair_ticks  = 0u;
    if (!lmp->pair_asked) {
        lmp->pair_asked  = true; /* once a link: a peer cannot keep it to itself with one pairing after the other */
        lmp->clear_ticks = 0u;
    }
    if (lmp->ops.on_pairing) {
        lmp->ops.on_pairing(lmp->ops.ctx, what, number, false);
    }
}

/* What the user was asked is settled: off the display with it. */
static void pair_done(btc_lmp_t *lmp, bool ok)
{
    if (SOFTBR_WITH_PAIRING_CONFIRM == 0 || lmp->pair_prompt == 0u) {
        return;
    }
    lmp->pair_prompt = 0u;
    if (lmp->ops.on_pairing) {
        lmp->ops.on_pairing(lmp->ops.ctx, BTC_PAIR_DONE, 0u, ok);
    }
}

/* What the link key was made of: nobody needs it again. */
static void pair_wipe(btc_lmp_t *lmp)
{
    memset(lmp->priv_d_le, 0, sizeof(lmp->priv_d_le));
    memset(lmp->dhkey_le, 0, sizeof(lmp->dhkey_le));
    memset(lmp->k_init, 0, sizeof(lmp->k_init));
    memset(lmp->lk_rand_local, 0, sizeof(lmp->lk_rand_local));
    memset(lmp->comb_ka_local, 0, sizeof(lmp->comb_ka_local));
#if SOFTBR_WITH_OOB
    memset(lmp->oob_r_own, 0, sizeof(lmp->oob_r_own));
    memset(lmp->oob_r_peer, 0, sizeof(lmp->oob_r_peer));
#endif
    lmp->passkey = 0u;
}

static void pair_failed(btc_lmp_t *lmp, uint8_t err)
{
    lmp->ssp_active = false;
    lmp->legacy_active = false;
    lmp->dhkey_held = false;
    lmp->pin_held   = false;
#if SOFTBR_WITH_SECURE_CONNECTIONS
    lmp->iocap_held = false;
#endif
    oob_end(lmp, false);
    pair_wipe(lmp);
    pair_done(lmp, false);
    finish_setup(lmp, false, err);
}

/* A new pair of keys: of P-256 when both sides have Secure Connections (4.2.7.2). */
static void ssp_keys(btc_lmp_t *lmp)
{
#if SOFTBR_WITH_SECURE_CONNECTIONS
    lmp->sa_state   = BTC_SA_IDLE;
    lmp->sc_settled = true;
    lmp->ssp_p256   = sc_link(lmp);
    if (lmp->ssp_p256) {
        uint8_t seed32[32];
        do {
            fill_rand(lmp, seed32, 32u);
        } while (!btc_p256_gen_keypair(seed32, lmp->priv_d_le, lmp->local_pk_le));
        return;
    }
#endif
    uint8_t seed[24];
    fill_rand(lmp, seed, 24u);
    btc_p192_gen_keypair(seed, lmp->priv_d_le, lmp->local_pk_le);
}

/* The peer's is there: the secret. False: it is no key, or our own sent back to us (Core Spec Vol 2 Part H 7.6). */
static bool ssp_secret(btc_lmp_t *lmp)
{
    if (memcmp(lmp->peer_pk_le, lmp->local_pk_le, pk_w(lmp)) == 0) {
        return false;
    }
#if SOFTBR_WITH_SECURE_CONNECTIONS
    if (lmp->ssp_p256) {
        return btc_p256_compute_dhkey(lmp->priv_d_le, lmp->peer_pk_le, lmp->dhkey_le);
    }
#endif
    return btc_p192_compute_dhkey(lmp->priv_d_le, lmp->peer_pk_le, lmp->dhkey_le);
}

/* A new pairing, whatever became of the last one. */
static void ssp_begin(btc_lmp_t *lmp, bool we_initiate)
{
    pair_done(lmp, false);
    lmp->legacy_active = false; /* one kind of pairing at a time: a PIN is no way around the number on the display */
    lmp->ssp_active = true;
    lmp->ssp_we_initiated = we_initiate;
    lmp->dhkey_ready = false;
    lmp->tx_encap_idx = 0u;
    lmp->tx_encap_hdr_sent = false;
    lmp->local_pk_sent = false;
    lmp->rx_encap_hdr = false;
    lmp->rx_encap_bytes = 0u;
    lmp->iocap_retry_in = 0u;
    lmp->peer_pk_rcvd = false;
    lmp->peer_confirm_rcvd = false;
    lmp->local_nonce_sent = false;
    lmp->peer_nonce_rcvd = false;
    lmp->dhkey_check_sent = false;
    lmp->dhkey_held = false;
    lmp->pin_held = false;
    lmp->pair_answer = BTC_ANSWER_NONE;
    lmp->passkey = 0u;
    lmp->passkey_round = 0u;
    lmp->passkey_digits = 0u;
    lmp->confirm_held = false;
#if SOFTBR_WITH_OOB
    lmp->oob_on = false;
#endif
    set_iocap(lmp);

    ssp_keys(lmp);
    fill_rand(lmp, lmp->local_nonce_le, 16u);
}

/* The nonces are out: whether to go on, or wait for the user's answer. Asks when that is still to be done. */
static bool user_agrees(btc_lmp_t *lmp)
{
    if (confirm_mode(lmp) == BTC_CONFIRM_NONE || passkey_entry(lmp) || oob_entry(lmp)) {
        return true;
    }
    if (lmp->pair_answer == BTC_ANSWER_NONE) {
        if (lmp->local_iocap[0] == 0x01u && lmp->peer_iocap[0] <= 0x01u) {
            const bool     we = lmp->ssp_we_initiated;
            const uint32_t g  = br_ssp_g(we ? lmp->local_pk_le : lmp->peer_pk_le, we ? lmp->peer_pk_le : lmp->local_pk_le,
                                           pk_w(lmp), we ? lmp->local_nonce_le : lmp->peer_nonce_le,
                                           we ? lmp->peer_nonce_le : lmp->local_nonce_le);
            pair_ask(lmp, BTC_PAIR_COMPARE, g % 1000000u);
        } else if (lmp->peer_opened) {
            pair_ask(lmp, BTC_PAIR_ASK, 0u);
        } else {
            lmp->pair_answer = BTC_ANSWER_YES; /* we connect to it: the user picked it, and there is nothing to compare */
        }
    }
    return lmp->pair_answer == BTC_ANSWER_YES;
}

/* f3's R: zeros, or the number that was typed; with data passed another way the secret of the side the check goes to */
static void ssp_r(const btc_lmp_t *lmp, bool to_peer, uint8_t r[16])
{
#if SOFTBR_WITH_OOB
    if (oob_entry(lmp)) {
        memcpy(r, to_peer ? lmp->oob_r_peer : lmp->oob_r_own, 16u);
        return;
    }
#endif
    (void)to_peer;
    memset(r, 0, 16u);
    for (int i = 0; i < 4; i++) {
        r[i] = (uint8_t)(lmp->passkey >> (8 * i));
    }
}

/* Authentication stage 2: E = f3(DHKey, our nonce, the peer's, R, our IO capability, our address, the peer's) */
static void send_dhkey_check(btc_lmp_t *lmp)
{
    uint8_t r[16], p[17];
    ssp_r(lmp, true, r);
    br_ssp_f3(lmp->dhkey_le, pk_w(lmp), lmp->local_nonce_le, lmp->peer_nonce_le, r, lmp->local_iocap, lmp->local_bdaddr,
              lmp->peer_bdaddr, &p[1]);
    lmp->dhkey_check_sent = true;
    p[0] = (uint8_t)((LMP_DHKEY_CHECK << 1) | my_init_tid(lmp));
    tx_pdu(lmp, p, 17u);
}

static void send_pairing_number(btc_lmp_t *lmp)
{
    lmp->local_nonce_sent = true;
    uint8_t p[17];
    p[0] = (uint8_t)((LMP_SIMPLE_PAIRING_NUMBER << 1) | my_init_tid(lmp));
    memcpy(&p[1], lmp->local_nonce_le, 16u);
    tx_pdu(lmp, p, 17u);
}

/* f1's Z: 0, or with a passkey 0x80 and the bit of it that this round is about (the lowest first) */
static uint8_t ssp_z(const btc_lmp_t *lmp)
{
    return passkey_entry(lmp) ? (uint8_t)(0x80u | ((lmp->passkey >> lmp->passkey_round) & 1u)) : 0u;
}

/* Our commitment: f1(our key, the peer's, our nonce, Z) */
static void send_pairing_confirm(btc_lmp_t *lmp, uint8_t tid)
{
    uint8_t p[17];
    p[0] = (uint8_t)((LMP_SIMPLE_PAIRING_CONFIRM << 1) | tid);
    br_ssp_f1(&lmp->local_pk_le[0], &lmp->peer_pk_le[0], pk_w(lmp), lmp->local_nonce_le, ssp_z(lmp), &p[1]);
    tx_pdu(lmp, p, 17u);
}

/* Whether the peer's nonce is the one it committed to; its key, when the hash came another way. */
static bool commitment_holds(const btc_lmp_t *lmp)
{
    if (oob_entry(lmp)) {
        return oob_hash_fits(lmp);
    }
    if (!lmp->ssp_we_initiated && !passkey_entry(lmp)) {
        return true; /* the initiator of a numeric comparison makes none */
    }
    uint8_t c[16];
    br_ssp_f1(&lmp->peer_pk_le[0], &lmp->local_pk_le[0], pk_w(lmp), lmp->peer_nonce_le, ssp_z(lmp), c);
    return lmp->peer_confirm_rcvd && memcmp(c, lmp->peer_confirm_le, 16u) == 0;
}

/* LMP_keypress_notification: 0 started, 1 a digit, 2 one taken back, 4 completed */
static void tx_keypress(btc_lmp_t *lmp, uint8_t what)
{
    const uint8_t p[3] = { (uint8_t)((LMP_ESCAPE_4 << 1) | my_init_tid(lmp)), LMP_EXT_KEYPRESS, what };
    tx_pdu(lmp, p, 3u);
}

/* Both have the other's key: the number for the peer's keys. The initiator commits to its first bit at once, the
 * responder when it has the initiator's commitment. When it is typed here, not before Enter (btc_lmp_pair_key). */
static void passkey_begin(btc_lmp_t *lmp)
{
    if (lmp->local_iocap[0] == 0x02u) {
        tx_keypress(lmp, 0u);
        pair_ask(lmp, BTC_PAIR_TYPE, 0u);
        return;
    }
    uint64_t r = 0u; /* 64 bits: each number as likely as any other, near enough */
    fill_rand(lmp, (uint8_t *)&r, sizeof(r));
    lmp->passkey       = (uint32_t)(r % 1000000u);
    lmp->passkey_round = 0u;
    pair_ask(lmp, BTC_PAIR_SHOW, lmp->passkey);
    if (lmp->ssp_active && lmp->ssp_we_initiated) {
        send_pairing_confirm(lmp, my_init_tid(lmp));
    }
}

/* A round is over, both nonces were right: new ones for the next. */
static void passkey_next(btc_lmp_t *lmp)
{
    lmp->pair_ticks = 0u;
    if (++lmp->passkey_round >= 20u) {
        if (lmp->ssp_we_initiated) {
            send_dhkey_check(lmp);
        }
        return;
    }
    lmp->peer_confirm_rcvd = false;
    lmp->peer_nonce_rcvd   = false;
    lmp->local_nonce_sent  = false;
    fill_rand(lmp, lmp->local_nonce_le, 16u);
    if (lmp->ssp_we_initiated) {
        send_pairing_confirm(lmp, my_init_tid(lmp));
    }
}

extern "C" bool btc_lmp_pair_key(btc_lmp_t *lmp, char key)
{
    if (SOFTBR_WITH_PAIRING_CONFIRM == 0 || !lmp || !passkey_awaited(lmp)) {
        return false;
    }
    const bool enter = key == '\r' || key == '\n';
    if (key >= '0' && key <= '9' && lmp->passkey_digits < 6u) {
        lmp->passkey = lmp->passkey * 10u + (uint32_t)(key - '0');
        lmp->passkey_digits++;
        tx_keypress(lmp, 1u);
    } else if (key == '\b' && lmp->passkey_digits > 0u) {
        lmp->passkey /= 10u;
        lmp->passkey_digits--;
        tx_keypress(lmp, 2u);
    } else if (enter && lmp->passkey_digits > 0u) {
        tx_keypress(lmp, 4u);
    } else {
        return false;
    }
    lmp->pair_ticks = 0u;
    if (enter) {
        lmp->pair_answer = BTC_ANSWER_YES;
        if (lmp->ssp_we_initiated) {
            send_pairing_confirm(lmp, my_init_tid(lmp));
        } else if (lmp->confirm_held) {
            lmp->confirm_held = false;
            send_pairing_confirm(lmp, lmp->confirm_tid);
        }
    }
    return true;
}

static void start_ssp_pairing(btc_lmp_t *lmp)
{
    if (!pairing_allowed(lmp)) {
        finish_setup(lmp, false, 0x18u); /* local change */
        return;
    }
    if (oob_of_peer(lmp) && !oob_got(lmp)) {
        /* local change: its data is for the other curve, or did not fit: no pairing without it instead */
        finish_setup(lmp, false, 0x05u);
        return;
    }
    if (level(lmp) == BTC_LEVEL_SECURE && !sc_link(lmp)) {
        finish_setup(lmp, false, 0x05u); /* local change */
        return;
    }
    ssp_begin(lmp, true);
    uint8_t p[5] = {
        (uint8_t)((LMP_ESCAPE_4 << 1) | my_init_tid(lmp)),
        LMP_EXT_IO_CAPABILITY_REQ,
        lmp->local_iocap[0],
        lmp->local_iocap[1],
        lmp->local_iocap[2],
    };
    tx_pdu(lmp, p, 5u);
}

static void send_encap_pubkey_header(btc_lmp_t *lmp)
{
    lmp->tx_encap_hdr_sent = true;
    lmp->tx_encap_idx = 0u;
    uint8_t p[4] = {
        (uint8_t)((LMP_ENCAPSULATED_HEADER << 1) | my_init_tid(lmp)),
        1u, /* Major type 1: a public key */
        (uint8_t)(ssp_p256(lmp) ? 2u : 1u), /* Minor type 1: of P-192, 2 (local change): of P-256 */
        (uint8_t)(2u * pk_w(lmp)),
    };
    tx_pdu(lmp, p, 4u);
}

static void send_next_encap_pubkey_chunk(btc_lmp_t *lmp)
{
    if (lmp->tx_encap_idx >= pk_parts(lmp)) {
        return;
    }
    uint8_t p[17];
    p[0] = (uint8_t)((LMP_ENCAPSULATED_PAYLOAD << 1) | my_init_tid(lmp));
    memcpy(&p[1], &lmp->local_pk_le[lmp->tx_encap_idx * 16u], 16u);
    lmp->tx_encap_idx++;
    tx_pdu(lmp, p, 17u);
}

/* Local change: a key made on this link; the peer has not asked for it yet (encrypt_next) */
static void key_is_new(btc_lmp_t *lmp)
{
    lmp->key_is_new = true;
    lmp->peer_asked = false;
}

static void derive_ssp_link_key(btc_lmp_t *lmp)
{
    const uint8_t *n1 = lmp->ssp_we_initiated ? lmp->local_nonce_le : lmp->peer_nonce_le;
    const uint8_t *n2 = lmp->ssp_we_initiated ? lmp->peer_nonce_le  : lmp->local_nonce_le;
    const uint8_t *a1 = lmp->ssp_we_initiated ? lmp->local_bdaddr   : lmp->peer_bdaddr;
    const uint8_t *a2 = lmp->ssp_we_initiated ? lmp->peer_bdaddr    : lmp->local_bdaddr;

    br_ssp_f2(lmp->dhkey_le, pk_w(lmp), n1, n2, a1, a2, lmp->link_key);
    lmp->has_link_key = true;
    btc_lmp_set_key_secure(lmp, ssp_p256(lmp)); /* local change */
    key_is_new(lmp);
    key_was_checked(lmp, oob_entry(lmp) || number_checks(lmp, lmp->peer_iocap)); /* by what was done, not by data that came since */
    lmp->ssp_active   = false;
    oob_end(lmp, true);
    pair_wipe(lmp); /* local change */
    if (lmp->ops.on_link_key) {
        lmp->ops.on_link_key(lmp->ops.ctx, lmp->peer_bdaddr, lmp->link_key);
    }
    pair_done(lmp, true);
}

/* Local change: the peer's LMP_DHKEY_check was right and our user agrees: LMP_accepted and our own, as the responder. */
static void answer_dhkey_check(btc_lmp_t *lmp, uint8_t tid)
{
    lmp->dhkey_held = false;
    tx_accepted(lmp, LMP_DHKEY_CHECK, tid);
    send_dhkey_check(lmp);
}

static void pin_accept(btc_lmp_t *lmp, uint8_t tid)
{
    lmp->pin_held = false;
    lmp->legacy_active = true;
    lmp->legacy_we_initiated = false;
    lmp->comb_sent = false;
    tx_accepted(lmp, LMP_IN_RAND, tid);
}

extern "C" bool btc_lmp_confirm(btc_lmp_t *lmp, bool yes)
{
    if (SOFTBR_WITH_PAIRING_CONFIRM == 0 || !lmp || lmp->pair_prompt == 0u) {
        return false;
    }
    /* Enter was the answer; the other device may still be waiting for its own user, and as long as it does a no counts */
    if (lmp->pair_answer != BTC_ANSWER_WAIT && (yes || lmp->pair_prompt != BTC_PAIR_TYPE + 1u)) {
        return false;
    }
    if (yes && (lmp->pair_prompt == BTC_PAIR_SHOW + 1u || lmp->pair_prompt == BTC_PAIR_TYPE + 1u)) {
        return true; /* the keys pressed, there or here, are the answer */
    }
    lmp->pair_answer = yes ? BTC_ANSWER_YES : BTC_ANSWER_NO;
    lmp->pair_ticks  = 0u;
    if (lmp->pin_held) {
        if (yes) {
            pin_accept(lmp, lmp->pin_tid);
        } else {
            tx_not_accepted(lmp, LMP_IN_RAND, 0x06u /* PIN or Key Missing */, lmp->pin_tid);
            pair_failed(lmp, 0x06u);
        }
    } else if (yes) {
        if (lmp->ssp_we_initiated) {
            send_dhkey_check(lmp);
        } else if (lmp->dhkey_held) {
            answer_dhkey_check(lmp, lmp->dhkey_tid);
        }
    } else if (lmp->ssp_we_initiated) {
        const uint8_t p[2] = { (uint8_t)((LMP_ESCAPE_4 << 1) | my_init_tid(lmp)),
                               (uint8_t)(passkey_entry(lmp) ? LMP_EXT_PASSKEY_FAILED : LMP_EXT_NUMERIC_COMP_FAILED) };
        tx_pdu(lmp, p, 2u);
        pair_failed(lmp, 0x05u);
    } else if (lmp->dhkey_held) {
        tx_not_accepted(lmp, LMP_DHKEY_CHECK, 0x05u, lmp->dhkey_tid);
        pair_failed(lmp, 0x05u);
    } else if (lmp->confirm_held) {
        tx_not_accepted(lmp, LMP_SIMPLE_PAIRING_CONFIRM, 0x05u, lmp->confirm_tid); /* 4.2.7.3.3 */
        pair_failed(lmp, 0x05u);
    } else {
        pair_done(lmp, false); /* the peer hears of it with the answer to its next PDU (4.2.7.3.1.3, 4.2.7.3.3) */
    }
    return true;
}

extern "C" void btc_lmp_set_level(btc_lmp_t *lmp, uint8_t lvl)
{
#if BTC_LMP_LEVELS
    if (lmp) {
        lmp->level = lvl;
    }
#else
    (void)lmp; (void)lvl;
#endif
}

extern "C" bool btc_lmp_key_checked(const btc_lmp_t *lmp)
{
#if BTC_LMP_LEVELS
    return lmp && lmp->has_link_key && lmp->key_checked;
#else
    (void)lmp;
    return false;
#endif
}

extern "C" void btc_lmp_set_confirm(btc_lmp_t *lmp, uint8_t confirm)
{
    if (lmp && !lmp->ssp_active && !lmp->pin_held) { /* a pairing goes on as it has begun */
        lmp->confirm = confirm;
    }
}

extern "C" bool btc_lmp_pairing_waits(const btc_lmp_t *lmp)
{
    return lmp && !lmp->setup_finished &&
           (lmp->pin_held || (lmp->ssp_active && lmp->pair_answer != BTC_ANSWER_NO &&
                              (lmp->local_nonce_sent || lmp->pair_prompt != 0u)));
}

/* Local change: once a tick while a pairing is under way. */
static void pair_tick(btc_lmp_t *lmp)
{
    const bool said_no = lmp->ssp_active && lmp->pair_answer == BTC_ANSWER_NO; /* the peer has yet to ask for the answer */
    if (SOFTBR_WITH_PAIRING_CONFIRM == 0 || (lmp->pair_prompt == 0u && !said_no) ||
        ++lmp->pair_ticks < BTC_LMP_PAIR_TICKS) {
        return;
    }
    if (lmp->pair_answer == BTC_ANSWER_WAIT) {
        (void)btc_lmp_confirm(lmp, false);
    } else {
        pair_failed(lmp, 0x05u); /* answered, and the peer said nothing more */
    }
}

/* Local change: a key made with P-256 is one of a device with Secure Connections. A peer that says it has not would only
 * have to pass the older authentication, which asks one side alone and whose encryption proves nothing. */
static bool key_usable(const btc_lmp_t *lmp)
{
    return !sc_ours(lmp) || sc_link(lmp) || !btc_lmp_key_secure(lmp);
}

/* On a link we opened, a peer that asks for a pairing itself, with a key of P-256 here that cannot be used with what it has
 * said so far: that key does not give way to one with less (see key_usable). */
static bool key_kept(const btc_lmp_t *lmp)
{
    return !lmp->peer_opened && lmp->has_link_key && !key_usable(lmp);
}

#if SOFTBR_WITH_SECURE_CONNECTIONS
/* A central may remember our features from an earlier link and authenticate or pair without asking for them, and so without
 * showing its own; or it does so while our question is on its way. Which authentication it is, and which curve, goes by what
 * both have: it has its answer when that is known (LMP_FEATURES_RES asks on). */
static bool pages_wait(const btc_lmp_t *lmp)
{
    return sc_ours(lmp) && lmp->goal == BTC_LMP_GOAL_CONNECT && !lmp->sc_known && !lmp->sc_settled;
}

static bool au_wait(btc_lmp_t *lmp, const uint8_t rand[16], uint8_t tid)
{
    if (!pages_wait(lmp)) {
        return false;
    }
    lmp->au_held = true;
    memcpy(lmp->au_rand, rand, 16u);
    lmp->au_tid = tid;
    return true;
}
#endif

/* Local change: as the central, from a request for encryption (or for a pause) until it is on */
static bool enc_on_its_way(const btc_lmp_t *lmp)
{
    return lmp->enc_settled || lmp->ep_state != BTC_EP_OFF || (lmp->enc_started && !lmp->encrypted);
}

/* Local change: our own challenge has no answer yet */
static bool auth_under_way(const btc_lmp_t *lmp)
{
#if SOFTBR_WITH_SECURE_CONNECTIONS
    if (lmp->sa_state != BTC_SA_IDLE) {
        return true;
    }
#endif
    return lmp->waiting_sres;
}

/* The peer wants to know whether we have the link key. */
static void on_au_rand(btc_lmp_t *lmp, const uint8_t rand[16], uint8_t tid)
{
    if (!lmp->has_link_key) {
        tx_not_accepted(lmp, LMP_AU_RAND, 0x06u /* PIN or Key Missing */, tid);
        return;
    }
#if SOFTBR_WITH_SECURE_CONNECTIONS
    if (au_wait(lmp, rand, tid)) {
        return;
    }
#endif
    if (!key_usable(lmp)) { /* local change */
        tx_not_accepted(lmp, LMP_AU_RAND, 0x05u /* Authentication Failure */, tid);
        return;
    }
#if SOFTBR_WITH_SECURE_CONNECTIONS
    lmp->sc_settled = true;
    if (sc_link(lmp)) {
        sa_on_rand(lmp, rand, tid);
        return;
    }
#endif
    /* Local change: two that cross would leave the sides with different ACOs. The central's goes on (2.5.1), and there is none
     * between a request for encryption and its start (4.2.5.1). */
    if (!is_periph(lmp) && (lmp->waiting_sres || enc_on_its_way(lmp))) {
        tx_not_accepted(lmp, LMP_AU_RAND, lmp->waiting_sres ? 0x23u : 0x24u, tid);
        return;
    }
    uint8_t sres[4];
    br_crypto_e1(lmp->link_key, rand, lmp->local_bdaddr, sres, lmp->latest_aco);
    lmp->has_aco = true;
    uint8_t res[5];
    res[0] = (uint8_t)((LMP_SRES << 1) | tid);
    memcpy(&res[1], sres, 4u);
    tx_pdu(lmp, res, 5u);
    lmp->peer_asked = true; /* local change */
    if (lmp->enc_wait != 0u) {
        begin_encryption_flow(lmp);
    }
}

static void start_auth_or_pairing_if_ready(btc_lmp_t *lmp)
{
    if (is_periph(lmp) || lmp->goal == BTC_LMP_GOAL_NAME_ONLY || lmp->auth_started || lmp->enc_started || lmp->encrypted) {
        return; /* local change, the last two: the peer has asked for encryption, and has it */
    }
    lmp->setup_wait   = 0u; /* local change */
    lmp->auth_started = true;
#if SOFTBR_WITH_SECURE_CONNECTIONS
    if (lmp->sa_state != BTC_SA_IDLE || lmp->authenticated) {
        return; /* local change: the peripheral has begun with it, for both of us; it goes on from there */
    }
#endif
    if (lmp->has_link_key && !key_usable(lmp)) {
        finish_setup(lmp, false, 0x05u /* Authentication Failure */); /* local change: the key stays */
    } else if (lmp->has_link_key) {
        start_au_rand_challenge(lmp);
    } else if (lmp->peer_ssp_ctrl && lmp->peer_ssp_host) {
        start_ssp_pairing(lmp);
    } else {
        start_legacy_pin_pairing(lmp);
    }
}

/* Local change: the peer's host has taken the connection. As a device in security mode 4 (Vol 3 Part C 5.2.2) we complete the
 * setup first and pair, authenticate and encrypt after it. Done before it, as in mode 3, the peer's host may hear of a new
 * connection and not that it is encrypted, and starts over when we ask for a channel. A peer in mode 3 does its own security
 * procedures before its LMP_setup_complete, so that is waited for; one that never sends it, only for a moment. */
static void host_connected(btc_lmp_t *lmp)
{
    if (is_periph(lmp) || lmp->goal == BTC_LMP_GOAL_NAME_ONLY) {
        return;
    }
    send_setup_complete(lmp);
    if (lmp->peer_setup_complete) {
        start_auth_or_pairing_if_ready(lmp);
    } else {
        lmp->setup_wait = BTC_LMP_PART_TICKS;
    }
}

/* ---- Local change, voice: SCO and eSCO links (Core Spec Vol 2 Part C 4.6.1, 4.6.2) ----
 * One link at a time, at 64 kbit/s each way (CVSD or mSBC, the rate of HFP). The engine sends HV3 and EV3 only, and
 * an EV3 carries 30 bytes at most, so eSCO is EV3 both ways with 30 bytes at Tesco 6 (64 kbit/s), a window of 0 or 2
 * slots (none as a central whose radio holds the slot after a reception: voice_hold), and SCO is HV3 at Tsco 6.
 *
 * The transaction's TID is the initiator's, in every PDU of it. eSCO: a proposal we can take is accepted (the engine
 * first, then LMP_accepted_ext); one we cannot take is answered with our set, the peer's values kept where we can take
 * them, with negotiation state 4 (the latest set received had values we do not support); BTC_SYNC_COUNTERS of ours in a
 * transaction, then LMP_not_accepted_ext with the reason of the last value we could not take (0x20 packet type,
 * length or window, 0x1C interval, 0x1B offset). The air mode is not negotiated: 0x1D at once. A central answers a
 * peripheral's request with a request of its own (it gives the handle and the LT_ADDR), negotiation state 1 when it
 * changed a value the peripheral could have had, else 0; the same for SCO, which has no counter proposals otherwise.
 *
 * Our host's request (btc_lmp_sync_open2) may allow SCO after eSCO (HFP: CVSD on SCO HV3 where eSCO cannot be set up):
 * eSCO first when the peer's features have EV3, SCO when that transaction fails, the host told only of the last.
 * Collision (both ask at once): the central's transaction goes on, the peripheral's is refused with 0x23 and the
 * peripheral's host hears the outcome of the central's. While a role switch is under way a request is refused with
 * 0x2A (Different Transaction Collision), and no switch is taken while a link is asked for or up. */
#define BTC_SCO_HV3        2u    /* LMP_SCO_link_req SCO packet: 0 HV1, 1 HV2, 2 HV3 */
#define BTC_ESCO_EV3       0x07u /* LMP_eSCO_link_req packet type */
#define BTC_SYNC_HANDLE    1u    /* ours, as the central */
#define BTC_SYNC_LT_ADDR   2u    /* ours, as the central (the ACL's is 1) */
#define BTC_SYNC_D         2u    /* ours, as the central */
#define BTC_SYNC_T         6u    /* Tsco, Tesco: 30 bytes every 6 slots is 64 kbit/s */
#define BTC_SYNC_LEN       30u
#define BTC_SYNC_COUNTERS  3u
#define BTC_NEG_INIT       0u    /* negotiation state: initiate */
#define BTC_NEG_PREFERRED  1u    /* negotiation state: the latest received were possible, these are preferred */
#define BTC_NEG_UNSUPPORTED 4u   /* negotiation state: the latest received are not supported */
#define BTC_SYNC_FAIL_REASON 0x0Du /* our controller cannot after all: Connection Rejected due to Limited Resources */
#define BTC_SYNC_RETRIES     2u  /* our request refused as a collision: asked again this many times ... */
#define BTC_SYNC_RETRY_TICKS 2u  /* ... after this many ticks (about a second) */

/* A window of 2 slots is ours to take: not as a central whose radio holds the slot after a reception. */
static bool sync_window_ok(const btc_lmp_t *lmp)
{
    return !(lmp->voice_hold && !is_periph(lmp));
}

/* What our controller takes: 0, or the reason for LMP_not_accepted(_ext). Never more than the engine takes
 * (br_sco_add): LMP agrees only on links that BR_VS_SCO_ADD will not refuse. d_free: a peripheral's request to us as
 * the central, whose Dsco or Desco (and timing control flags) are not its to give (Core Spec Vol 2 Part C 4.6.1,
 * 4.6.2): ignored, ours go in the answer. */
static uint8_t sync_check(const btc_lmp_t *lmp, const btc_lmp_sync_t *p, uint8_t pkt_cp, uint8_t pkt_pc,
                          uint16_t len_cp, uint16_t len_pc, bool d_free)
{
    if (p->air_mode != 2u && (p->air_mode != 3u || SOFTBR_WITH_MSBC == 0)) {
        return 0x1Du; /* SCO Air Mode Rejected */
    }
    if (!p->esco && p->air_mode == 3u) {
        return 0x1Du; /* transparent data (mSBC) only with a CRC: on eSCO, as our own requests (HFP 1.8) */
    }
    if (p->esco && is_periph(lmp) && (p->lt_addr == 0u || p->lt_addr > 7u)) {
        return 0x1Eu; /* Invalid LMP Parameters: a central's request without an LT_ADDR for the link */
    }
    if (!p->esco) {
        if (pkt_cp != BTC_SCO_HV3) {
            return 0x20u; /* Unsupported LMP Parameter Value */
        }
        if (p->t_slots != BTC_SYNC_T) {
            return 0x1Cu; /* SCO Interval Rejected */
        }
    } else {
        if (pkt_cp != BTC_ESCO_EV3 || pkt_pc != BTC_ESCO_EV3 || len_cp != BTC_SYNC_LEN || len_pc != BTC_SYNC_LEN ||
            (p->w_slots != 0u && !(p->w_slots == 2u && sync_window_ok(lmp)))) {
            return 0x20u;
        }
        if (p->t_slots != BTC_SYNC_T) {
            return 0x1Cu;
        }
    }
    if (!d_free && ((p->d_slots & 1u) || p->d_slots >= p->t_slots)) {
        return 0x1Bu; /* SCO Offset Rejected */
    }
    return 0u;
}

static void sync_send_sco(btc_lmp_t *lmp, const btc_lmp_sync_t *p, uint8_t tid)
{
    uint8_t q[7] = { (uint8_t)((LMP_SCO_LINK_REQ << 1) | (tid & 1u)), p->handle, (uint8_t)(p->init2 ? 0x02u : 0x00u),
                     p->d_slots, p->t_slots, BTC_SCO_HV3, p->air_mode };
    tx_pdu(lmp, q, 7u);
}

static void sync_send_esco(btc_lmp_t *lmp, const btc_lmp_sync_t *p, uint8_t tid, uint8_t neg)
{
    uint8_t q[16] = { (uint8_t)((LMP_ESCAPE_4 << 1) | (tid & 1u)), LMP_EXT_ESCO_LINK_REQ, p->handle, p->lt_addr,
                      (uint8_t)(p->init2 ? 0x02u : 0x00u), p->d_slots, p->t_slots, p->w_slots, BTC_ESCO_EV3,
                      BTC_ESCO_EV3, p->len, 0u, p->len, 0u, p->air_mode, neg };
    tx_pdu(lmp, q, 16u);
}

/* Our one set of eSCO parameters, keeping what the proposal `asked` may keep (NULL: our own request). */
static btc_lmp_sync_t sync_ours_esco(const btc_lmp_t *lmp, const btc_lmp_sync_t *asked, uint8_t air_mode)
{
    btc_lmp_sync_t o = {};
    o.esco     = true;
    o.t_slots  = BTC_SYNC_T;
    o.w_slots  = (sync_window_ok(lmp) && (!asked || asked->w_slots >= 2u)) ? 2u : 0u;
    o.len      = BTC_SYNC_LEN;
    o.air_mode = (asked && (asked->air_mode == 2u || asked->air_mode == 3u)) ? asked->air_mode : air_mode;
    if (!is_periph(lmp)) {
        o.handle  = BTC_SYNC_HANDLE;
        o.lt_addr = BTC_SYNC_LT_ADDR;
        o.d_slots = BTC_SYNC_D;
    } else if (asked) {
        o.handle  = asked->handle;
        o.lt_addr = asked->lt_addr;
        o.init2   = asked->init2;
        o.d_slots = (!(asked->d_slots & 1u) && asked->d_slots < o.t_slots) ? asked->d_slots : 0u;
    }
    return o;
}

static btc_lmp_sync_t sync_ours_sco(const btc_lmp_t *lmp, uint8_t air_mode)
{
    btc_lmp_sync_t o = {};
    o.handle   = is_periph(lmp) ? 0u : BTC_SYNC_HANDLE;
    o.t_slots  = BTC_SYNC_T;
    o.d_slots  = is_periph(lmp) ? 0u : BTC_SYNC_D;
    o.len      = BTC_SYNC_LEN;
    o.air_mode = air_mode;
    return o;
}

/* The negotiation state of our answer `o` to a peripheral's request `p`, checked with `err`. Its D is not its own to
 * give (the central fills it in with the handle and the LT_ADDR), so a D of ours alone leaves state 0. */
static uint8_t sync_neg(uint8_t err, const btc_lmp_sync_t *p, const btc_lmp_sync_t *o)
{
    if (err != 0u) {
        return BTC_NEG_UNSUPPORTED;
    }
    return (o->t_slots != p->t_slots || o->w_slots != p->w_slots) ? BTC_NEG_PREFERRED : BTC_NEG_INIT;
}

static void sync_refuse(btc_lmp_t *lmp, bool esco, uint8_t err, uint8_t tid)
{
    if (esco) {
        tx_not_accepted_ext(lmp, LMP_ESCAPE_4, LMP_EXT_ESCO_LINK_REQ, err, tid);
    } else {
        tx_not_accepted(lmp, LMP_SCO_LINK_REQ, err, tid);
    }
}

/* Our request: a new transaction with our TID. */
static void sync_start(btc_lmp_t *lmp, bool esco, uint8_t air_mode)
{
    btc_lmp_sync_t p = esco ? sync_ours_esco(lmp, NULL, air_mode) : sync_ours_sco(lmp, air_mode);
    if (esco && is_periph(lmp)) {
        p.handle = p.lt_addr = 0u; /* the central picks them */
        p.d_slots = 0u;
    }
    const uint8_t tid  = my_init_tid(lmp);
    lmp->sync          = p;
    lmp->sync_state    = BTC_SYNC_ASKED;
    lmp->sync_tid      = tid;
    lmp->sync_counters = 0u;
    if (esco) {
        sync_send_esco(lmp, &p, tid, BTC_NEG_INIT);
    } else {
        sync_send_sco(lmp, &p, tid);
    }
}

/* The outcome of a transaction: 0 the link is up, else it failed (SCO next when our host allowed it). A refusal of
 * our host's request as a collision (0x23 LMP Error Transaction Collision, 0x2A Different Transaction Collision) says
 * nothing of what the peer takes: the same request again a little later (a central's own request may come first and
 * end it), SCO only after a refusal of the eSCO request itself. */
static void sync_outcome(btc_lmp_t *lmp, uint8_t status)
{
    if (status != 0u) {
        lmp->sync_state = BTC_SYNC_IDLE;
        if (lmp->sync_host && (status == 0x23u || status == 0x2Au) && lmp->sync_tid == my_init_tid(lmp) &&
            lmp->sync_retries < BTC_SYNC_RETRIES) {
            lmp->sync_retries++;
            lmp->sync_retry_in   = BTC_SYNC_RETRY_TICKS;
            lmp->sync_retry_esco = lmp->sync.esco;
            lmp->sync_retry_air  = lmp->sync.air_mode;
            return;
        }
        if (lmp->sync_host && lmp->sync_then_sco && lmp->sync.esco && status != 0x1Du && status != 0x23u &&
            status != 0x2Au && (!lmp->peer_feat_rcvd || lmp->peer_feat_sco) && sw_st(lmp) == BTC_SW_IDLE) {
            lmp->sync_then_sco = false;
            lmp->sync_fallbacks++;
            sync_start(lmp, false, 2u); /* CVSD on SCO HV3 */
            return;
        }
    }
    lmp->sync_host     = false;
    lmp->sync_then_sco = false;
    lmp->sync_retry_in = 0u;
    if (lmp->ops.on_sync) {
        lmp->ops.on_sync(lmp->ops.ctx, status, &lmp->sync);
    }
    sniff_check(lmp); /* taken in Sniff mode, as the peripheral: that is over now */
}

/* The link is agreed: the controller first. False (and the link refused or removed by the caller) when it cannot. */
static bool sync_go(btc_lmp_t *lmp, const btc_lmp_sync_t *p)
{
    if (lmp->ops.sync_add && !lmp->ops.sync_add(lmp->ops.ctx, p)) {
        return false;
    }
    lmp->sync       = *p;
    lmp->sync_state = BTC_SYNC_ON;
    if (lmp->voice_hold && !is_periph(lmp) && lmp->central_rx_slots >= 3u) {
        tx_max_slot_1(lmp); /* 1 slot while it is up */
    }
    return true;
}

/* Accept a proposal we can take, as the side that answers it. */
static void sync_accept(btc_lmp_t *lmp, const btc_lmp_sync_t *p, uint8_t tid)
{
    if (!sync_go(lmp, p)) {
        lmp->sync = *p;
        sync_refuse(lmp, p->esco, 0x0Du /* Connection Rejected due to Limited Resources */, tid);
        lmp->sync_then_sco = false; /* the controller's refusal: no SCO after it either (as in sync_accepted) */
        sync_outcome(lmp, 0x0Du);
        return;
    }
    if (p->esco) {
        tx_accepted_ext(lmp, LMP_ESCAPE_4, LMP_EXT_ESCO_LINK_REQ, tid);
    } else {
        tx_accepted(lmp, LMP_SCO_LINK_REQ, tid);
    }
    sync_outcome(lmp, 0u);
}

static void sync_send_remove(btc_lmp_t *lmp, const btc_lmp_sync_t *p, uint8_t reason)
{
    if (p->esco) {
        uint8_t q[4] = { (uint8_t)((LMP_ESCAPE_4 << 1) | my_init_tid(lmp)), LMP_EXT_REMOVE_ESCO_LINK_REQ, p->handle,
                         reason };
        tx_pdu(lmp, q, 4u);
    } else {
        uint8_t q[3] = { (uint8_t)((LMP_REMOVE_SCO_LINK_REQ << 1) | my_init_tid(lmp)), p->handle, reason };
        tx_pdu(lmp, q, 3u);
    }
}

/* Our proposal was accepted: LMP_accepted for an SCO request (esco false), LMP_accepted_ext for an eSCO one. */
static void sync_accepted(btc_lmp_t *lmp, uint8_t tid, bool esco)
{
    if (sync_st(lmp) != BTC_SYNC_ASKED || lmp->sync_tid != tid || lmp->sync.esco != esco) {
        return; /* not the transaction under way (an SCO request after eSCO has the same TID) */
    }
    const btc_lmp_sync_t p = lmp->sync;
    if (p.esco && p.lt_addr == 0u) {
        lmp->sync_then_sco = false;
        sync_outcome(lmp, 0x1Fu); /* a central that took a peripheral's eSCO request as it was: no LT_ADDR */
        return;
    }
    if (!sync_go(lmp, &p)) {
        /* agreed, but the controller cannot: removed again at once (its answer finds us idle) */
        sync_send_remove(lmp, &p, BTC_SYNC_FAIL_REASON);
        lmp->sync_then_sco = false;
        sync_outcome(lmp, BTC_SYNC_FAIL_REASON);
        return;
    }
    sync_outcome(lmp, 0u);
}

static void sync_gone(btc_lmp_t *lmp, uint8_t reason)
{
    const bool was_on = sync_st(lmp) == BTC_SYNC_ON || sync_st(lmp) == BTC_SYNC_REMOVING;
    lmp->sync_state = BTC_SYNC_IDLE;
    if (!was_on) {
        return;
    }
    if (lmp->ops.sync_remove) {
        lmp->ops.sync_remove(lmp->ops.ctx);
    }
    if (lmp->voice_hold && !is_periph(lmp) && lmp->central_rx_slots >= 3u && lmp->goal == BTC_LMP_GOAL_CONNECT) {
        tx_max_slot_1(lmp); /* 3 slots again */
    }
    if (lmp->ops.on_sync_removed) {
        lmp->ops.on_sync_removed(lmp->ops.ctx, reason);
    }
}

/* A request of the peer, or its answer to ours (SCO: LMP_SCO_link_req; eSCO: LMP_eSCO_link_req). */
static void sync_on_req(btc_lmp_t *lmp, const btc_lmp_sync_t *p, uint8_t tid, uint8_t pkt_cp, uint8_t pkt_pc,
                        uint16_t len_cp, uint16_t len_pc)
{
    if (!voice_on(lmp) || (!p->esco && sc_link(lmp))) {
        sync_refuse(lmp, p->esco, 0x1Au, tid); /* as before: unsupported; nor SCO on a link with AES-CCM (4.6.1) */
        return;
    }
    const bool central = !is_periph(lmp);
    const bool step = sync_st(lmp) == BTC_SYNC_ASKED && lmp->sync_tid == tid; /* in the transaction under way */
    if (sync_st(lmp) == BTC_SYNC_ASKED && !step) {
        if (central) {
            sync_refuse(lmp, p->esco, 0x23u /* LMP Error Transaction Collision */, tid);
            return;
        }
        /* the central's transaction goes on, ours gives way (the central refuses it with 0x23); our host hears the
         * outcome of the central's */
        lmp->sync_state    = BTC_SYNC_IDLE;
        lmp->sync_then_sco = false;
    }
    if (sync_st(lmp) == BTC_SYNC_ON || sync_st(lmp) == BTC_SYNC_REMOVING) {
        /* a second link, or new parameters for this one: neither is supported */
        sync_refuse(lmp, p->esco, p->handle == lmp->sync.handle ? 0x20u : 0x0Au, tid);
        return;
    }
    if (!step && sw_st(lmp) != BTC_SW_IDLE) {
        sync_refuse(lmp, p->esco, 0x2Au /* Different Transaction Collision */, tid);
        return;
    }
    if (step && p->esco != lmp->sync.esco) {
        sync_refuse(lmp, p->esco, 0x1Eu /* Invalid LMP Parameters */, tid);
        lmp->sync_then_sco = false;
        sync_outcome(lmp, 0x1Eu);
        return;
    }
    if (!lmp->encrypted) {
        /* no voice for a peer that has not shown the link key: the microphone would be open to anyone in range */
        sync_refuse(lmp, p->esco, 0x0Eu /* Rejected due to Security Reasons */, tid);
        return;
    }
    /* Without mSBC the answer to transparent data is the air mode's (sync_check), so that the peer goes on to CVSD. */
    const bool ask = SOFTBR_WITH_MSBC != 0 || p->air_mode != 3u;
    if (!step && ask && lmp->ops.sync_request && !lmp->ops.sync_request(lmp->ops.ctx, p)) {
        sync_refuse(lmp, p->esco, 0x0Du, tid);
        if (lmp->sync_host) {
            sync_outcome(lmp, 0x0Du);
        }
        return;
    }
    if (!step) {
        lmp->sync_counters = 0u; /* a new transaction of the peer's: three counter proposals of ours in it */
    }
    const uint8_t err = sync_check(lmp, p, pkt_cp, pkt_pc, len_cp, len_pc, central && !step);
    if (err == 0x1Du || err == 0x1Eu) {
        sync_refuse(lmp, p->esco, err, tid); /* the air mode is the host's, the LT_ADDR the central's: not negotiated */
        if (step || lmp->sync_host) {
            lmp->sync_then_sco = false;
            sync_outcome(lmp, err);
        }
        return;
    }

    if (central && !step) {
        /* a peripheral's request: we answer with our request (the handle and LT_ADDR are the central's), and it
         * accepts it, counters or refuses */
        const btc_lmp_sync_t o = p->esco ? sync_ours_esco(lmp, p, p->air_mode) : sync_ours_sco(lmp, p->air_mode);
        lmp->sync          = o;
        lmp->sync_state    = BTC_SYNC_ASKED;
        lmp->sync_tid      = tid;
        lmp->sync_counters = 0u;
        if (p->esco) {
            sync_send_esco(lmp, &o, tid, sync_neg(err, p, &o));
        } else {
            sync_send_sco(lmp, &o, tid);
        }
        return;
    }

    btc_lmp_sync_t take = *p;
    if (central) {
        /* the peripheral's counter proposal to ours: our handle, LT_ADDR and timing control stay (Part C 4.6.2.1:
         * the peripheral does not negotiate the handle or the LT_ADDR) */
        take.handle  = lmp->sync.handle;
        take.lt_addr = lmp->sync.lt_addr;
        take.init2   = lmp->sync.init2;
    }
    take.len = take.esco ? (uint8_t)(len_cp > 255u ? 255u : len_cp) : BTC_SYNC_LEN;
    if (err == 0u) {
        sync_accept(lmp, &take, tid);
        return;
    }
    /* SCO has no counter proposals; eSCO: ours, a few times */
    if (!p->esco || lmp->sync_counters >= BTC_SYNC_COUNTERS) {
        sync_refuse(lmp, p->esco, err, tid);
        lmp->sync = take;
        if (step || lmp->sync_host) {
            sync_outcome(lmp, err); /* our host asked for it (SCO may come next), or took the peer's request */
        } else {
            lmp->sync_state = BTC_SYNC_IDLE;
        }
        return;
    }
    btc_lmp_sync_t o = sync_ours_esco(lmp, p, p->air_mode);
    if (central) {
        o.handle  = lmp->sync.handle;
        o.lt_addr = lmp->sync.lt_addr;
        o.init2   = lmp->sync.init2;
    }
    lmp->sync       = o;
    lmp->sync_state = BTC_SYNC_ASKED;
    lmp->sync_tid   = tid;
    lmp->sync_counters++;
    sync_send_esco(lmp, &o, tid, BTC_NEG_UNSUPPORTED);
}

/* LMP_remove_SCO_link_req or LMP_remove_eSCO_link_req from the peer. */
static void sync_on_remove(btc_lmp_t *lmp, bool esco, uint8_t handle, uint8_t reason, uint8_t tid)
{
    const bool on = (sync_st(lmp) == BTC_SYNC_ON || sync_st(lmp) == BTC_SYNC_REMOVING) &&
                    lmp->sync.esco == esco && lmp->sync.handle == handle;
    if (!on) {
        if (esco) {
            tx_not_accepted_ext(lmp, LMP_ESCAPE_4, LMP_EXT_REMOVE_ESCO_LINK_REQ, voice_on(lmp) ? 0x1Eu : 0x1Au, tid);
        } else {
            tx_not_accepted(lmp, LMP_REMOVE_SCO_LINK_REQ, voice_on(lmp) ? 0x1Eu : 0x1Au, tid);
        }
        return;
    }
    if (esco) {
        tx_accepted_ext(lmp, LMP_ESCAPE_4, LMP_EXT_REMOVE_ESCO_LINK_REQ, tid);
    } else {
        tx_accepted(lmp, LMP_REMOVE_SCO_LINK_REQ, tid);
    }
    sync_gone(lmp, reason);
}

static void send_comb_key(btc_lmp_t *lmp)
{
    if (lmp->comb_sent) {
        return;
    }
    lmp->comb_sent = true;
    fill_rand(lmp, lmp->lk_rand_local, 16u);
    br_crypto_e21(lmp->lk_rand_local, lmp->local_bdaddr, lmp->comb_ka_local);

    uint8_t p[17];
    p[0] = (uint8_t)((LMP_COMB_KEY << 1) | my_init_tid(lmp));
    for (int i = 0; i < 16; i++) {
        p[1 + i] = (uint8_t)(lmp->lk_rand_local[i] ^ lmp->k_init[i]);
    }
    tx_pdu(lmp, p, 17u);
}

/* The peer has asked for a pairing and has no answer yet (pages_wait). */
static inline bool iocap_waits(const btc_lmp_t *lmp)
{
#if SOFTBR_WITH_SECURE_CONNECTIONS
    return lmp->iocap_held;
#else
    (void)lmp;
    return false;
#endif
}

/* A pairing or an authentication is under way: what is sent in it, and what is made of it, goes by who the central is. */
static bool keys_busy(const btc_lmp_t *lmp)
{
#if SOFTBR_WITH_SECURE_CONNECTIONS
    if (lmp->sa_state != BTC_SA_IDLE || lmp->au_held) {
        return true;
    }
#endif
    return iocap_waits(lmp) || lmp->ssp_active || pin_active(lmp) || lmp->pin_held || lmp->waiting_sres;
}

/* As the peripheral: our part of a secure authentication is through, and the central's is not here. */
static bool answered_central(const btc_lmp_t *lmp)
{
#if SOFTBR_WITH_SECURE_CONNECTIONS
    return is_periph(lmp) && lmp->sa_state == BTC_SA_ANSWERED;
#else
    (void)lmp;
    return false;
#endif
}

/* The peer asks for a pairing. */
static void on_iocap_req(btc_lmp_t *lmp, const uint8_t cap[3], uint8_t tid)
{
    /* Local change: no second pairing in the middle of one: the user would answer the question of the first and confirm the
     * second. Only a request of ours that meets the central's gives way to it (4.2.7.1.1). Nor while the key we have is
     * being shown or put to use: who wants another waits for that, or says that it has lost the key. A central that has
     * our answer to its authentication and finds it wrong says nothing more about that and asks for a new pairing. */
    const bool ours = lmp->ssp_active && lmp->ssp_we_initiated && !lmp->tx_encap_hdr_sent;
    const bool busy = keys_busy(lmp) && !lmp->ssp_active && !answered_central(lmp);
    uint8_t err = 0u;
    if (ours && !is_periph(lmp)) {
        /* Master wins simultaneous SSP initiation collision (Core Spec Vol 2 Part C §4.3.2) */
        err = 0x23u;
    } else if ((!pairing_allowed(lmp) && !oob_invited(lmp, cap[1])) || (lmp->setup_finished && !lmp->setup_ok)) {
        err = 0x18u; /* Pairing Not Allowed; the second: one has failed, and the link with it */
    } else if (lmp->pair_prompt != 0u || (lmp->ssp_active && !ours) || busy ||
               (!lmp->encrypted && (lmp->enc_settled || (lmp->enc_started && !lmp->setup_finished)))) {
        err = 0x24u; /* LMP PDU Not Allowed */
    } else if (cap[0] > 0x03u) {
        err = 0x1Eu; /* Invalid LMP Parameters */
    } else if (key_kept(lmp)) { /* also before the peer has said what it is: it gets our LMP_au_rand first */
        err = 0x24u;
    }
#if SOFTBR_WITH_SECURE_CONNECTIONS
    if (err == 0u && pages_wait(lmp)) { /* local change */
        lmp->iocap_held = true;
        memcpy(lmp->iocap_req, cap, 3u);
        lmp->iocap_tid = tid;
        return;
    }
#endif
    if (err != 0u) {
        /* as it is */
    } else if (oob_of_peer(lmp) && !oob_got(lmp)) {
        err = 0x05u; /* its data is for the other curve, or did not fit: no pairing without it instead */
    } else if (!enough(lmp, cap)) {
        err = 0x18u;
    }
    if (err != 0u) {
        tx_not_accepted_ext(lmp, LMP_ESCAPE_4, LMP_EXT_IO_CAPABILITY_REQ, err, tid);
        return;
    }
    /* Peer initiated SSP: we become SSP Responder. Local change: with nothing left of a pairing before it */
#if SOFTBR_WITH_SECURE_CONNECTIONS
    lmp->sa_state = BTC_SA_IDLE;
#endif
    ssp_begin(lmp, false);
    lmp->auth_started = true;
    memcpy(lmp->peer_iocap, cap, 3u);
    uint8_t res[5] = {
        (uint8_t)((LMP_ESCAPE_4 << 1) | tid),
        LMP_EXT_IO_CAPABILITY_RES,
        lmp->local_iocap[0],
        lmp->local_iocap[1],
        lmp->local_iocap[2],
    };
    tx_pdu(lmp, res, 5u);
    oob_begin(lmp);
}

} /* namespace */

/* ==== Encryption off for a moment (local change; Core Spec Vol 2 Part C 4.2.5.4 to 4.2.5.8) ====
 * For a role switch, or for a new key before the cipher's clock comes round. With a peer that has the feature it is paused:
 * LMP_pause_encryption_req of either side (the peripheral answers the central's with its own), the central's
 * LMP_stop_encryption_req; then resumed by the side that asked for it: LMP_start_encryption_req with a new EN_RAND by the
 * central, or LMP_resume_encryption_req by the peripheral, which the central answers with that. Neither the mode nor the
 * key's size is up for discussion again, which is why the peer knows that the link has not gone clear for good. With other
 * peers it is stopped (LMP_encryption_mode_req for no encryption, then the central's LMP_stop_encryption_req) and started
 * (LMP_encryption_mode_req, key size, LMP_start_encryption_req). The controller sends nothing of the user meanwhile
 * (br_engine.c, enc_hold). */

static void ep_enter(btc_lmp_t *lmp, uint8_t state)
{
    lmp->ep_state = state;
    lmp->ep_ticks = 0u;
}

static void tx_ext(btc_lmp_t *lmp, uint8_t ext_op, uint8_t tid)
{
    uint8_t p[2] = { (uint8_t)((LMP_ESCAPE_4 << 1) | (tid & 1u)), ext_op };
    tx_pdu(lmp, p, 2u);
}

static void tx_enc_mode(btc_lmp_t *lmp, uint8_t mode)
{
    uint8_t p[2] = { (uint8_t)((LMP_ENCRYPTION_MODE_REQ << 1) | my_init_tid(lmp)), mode };
    lmp->ep_off_asked = lmp->ep_off_asked || mode == 0u;
    tx_pdu(lmp, p, 2u);
}

static void ep_refused(btc_lmp_t *lmp, uint8_t err);

/* Asks for encryption to go off; ep_is_off when it has. */
static void ep_begin(btc_lmp_t *lmp)
{
    lmp->ep_ours   = true;
    lmp->ep_paused = lmp->peer_pause;
    ep_enter(lmp, BTC_EP_ASKED);
#if SOFTBR_WITH_SECURE_CONNECTIONS
    if (sc_link(lmp)) {
        if (!lmp->peer_pause) {
            ep_refused(lmp, 0x1Au); /* and stopped it cannot be */
            return;
        }
        uint8_t p[17];
        p[0] = (uint8_t)((LMP_PAUSE_ENCRYPTION_AES_REQ << 1) | my_init_tid(lmp));
        fill_rand(lmp, &p[1], 16u);
        memcpy(lmp->sc_pause_rand, &p[1], 8u);
        tx_pdu(lmp, p, 17u);
        return;
    }
#endif
    if (lmp->peer_pause) {
        tx_ext(lmp, LMP_EXT_PAUSE_ENCRYPTION_REQ, my_init_tid(lmp));
    } else {
        tx_enc_mode(lmp, 0u);
    }
}

/* And on again, with a new key. */
static void ep_end(btc_lmp_t *lmp)
{
    ep_enter(lmp, BTC_EP_RESUMING);
    if (is_periph(lmp)) {
        if (lmp->peer_pause) {
            tx_ext(lmp, LMP_EXT_RESUME_ENCRYPTION_REQ, 1u);
        } else {
            tx_enc_mode(lmp, 1u);
        }
    } else if (lmp->peer_pause && lmp->has_link_key) {
        lmp->enc_started = true;
        lmp->enc_tid     = my_init_tid(lmp);
        send_start_enc_to_controller(lmp);
    } else {
        begin_encryption_flow(lmp);
    }
}

static void sw_send_request(btc_lmp_t *lmp);

/* Encryption is off, on either side. */
static void ep_is_off(btc_lmp_t *lmp)
{
    lmp->encrypted   = false;
    lmp->enc_started = false; /* may be started again */
    if (lmp->ep_state == BTC_EP_ASKED || lmp->ep_state == BTC_EP_STOPPING) {
        ep_enter(lmp, BTC_EP_PAUSED);
    }
    if (sw_st(lmp) == BTC_SW_STOP_ENC) {
        sw_send_request(lmp); /* the switch can be asked for */
    } else if (lmp->ep_state == BTC_EP_PAUSED && lmp->ep_ours) {
        ep_end(lmp);
    }
}

/* Our request was refused: encryption stays on. No switch; a new key is asked for again later (key_next). */
static void ep_refused(btc_lmp_t *lmp, uint8_t err)
{
    ep_enter(lmp, BTC_EP_OFF);
    lmp->ep_ours = false;
    if (sw_st(lmp) == BTC_SW_STOP_ENC) {
        lmp->sw_state          = BTC_SW_IDLE;
        lmp->enc_before_switch = false;
        lmp->sw_last_status    = err;
    }
}

/* The same, when the central has asked too: "the Central shall reject the Peripheral-initiated procedure" (2.5.1), and its own
 * goes on. */
static void ep_gives_way(btc_lmp_t *lmp, uint8_t err)
{
    ep_refused(lmp, err);
    ep_enter(lmp, BTC_EP_STOPPING);
}

/* LMP_pause_encryption_req: the peer's own, or the peripheral's answer to ours. Both sides may have asked at once: the
 * central stops encryption after the first it gets, and a second one is the answer to its own, on the way by then. */
static void ep_on_pause(btc_lmp_t *lmp, uint8_t tid)
{
    if (!lmp->encrypted || (is_periph(lmp) ? !lmp->ops.peripheral_encryption : !lmp->ops.stop_encryption)) {
        tx_not_accepted_ext(lmp, LMP_ESCAPE_4, LMP_EXT_PAUSE_ENCRYPTION_REQ, 0x24u, tid);
        return;
    }
    if (lmp->ep_state == BTC_EP_STOPPING) {
        return;
    }
    const bool asked = lmp->ep_state == BTC_EP_ASKED;
    if (sc_link(lmp) && (!asked || is_periph(lmp))) {
        /* only the peripheral's answer to our request: the IV of the next start is in the request (ep_on_pause_aes) */
        tx_not_accepted_ext(lmp, LMP_ESCAPE_4, LMP_EXT_PAUSE_ENCRYPTION_REQ, 0x24u, tid);
        return;
    }
    lmp->ep_ours   = asked;
    lmp->ep_paused = true;
    ep_enter(lmp, BTC_EP_STOPPING);
    if (!is_periph(lmp)) {
        lmp->ops.stop_encryption(lmp->ops.ctx);
    } else if (!asked) {
        tx_ext(lmp, LMP_EXT_PAUSE_ENCRYPTION_REQ, 1u);
    }
}

#if SOFTBR_WITH_SECURE_CONNECTIONS
/* LMP_pause_encryption_aes_req, always the peer's own request. When both have asked, the central's goes on (2.5.1). Its
 * EN_RAND is the next IV, and the packets are counted from the start again: with an IV that the key has had, everything that
 * was sent with it would be good a second time. The two that a peer in a loop would send are the last one and the first. */
static void ep_on_pause_aes(btc_lmp_t *lmp, const uint8_t en_rand[16], uint8_t tid)
{
    const bool periph = is_periph(lmp);
    if (!sc_link(lmp) || !lmp->encrypted || (periph ? !lmp->ops.peripheral_encryption : !lmp->ops.stop_encryption)) {
        tx_not_accepted(lmp, LMP_PAUSE_ENCRYPTION_AES_REQ, sc_ours(lmp) ? 0x24u : 0x1Au, tid);
        return;
    }
    if (lmp->ep_state == BTC_EP_STOPPING || (lmp->ep_state == BTC_EP_ASKED && !periph)) {
        tx_not_accepted(lmp, LMP_PAUSE_ENCRYPTION_AES_REQ, 0x23u, tid);
        return;
    }
    if (lmp->ep_state == BTC_EP_ASKED) {
        ep_refused(lmp, 0x23u);
    }
    if (memcmp(en_rand, lmp->sc_iv, 8u) == 0 || memcmp(en_rand, lmp->sc_aco, 8u) == 0) {
        tx_not_accepted(lmp, LMP_PAUSE_ENCRYPTION_AES_REQ, 0x1Eu /* Invalid LMP Parameters */, tid);
        return;
    }
    memcpy(lmp->sc_pause_rand, en_rand, 8u);
    lmp->ep_ours   = false;
    lmp->ep_paused = true;
    ep_enter(lmp, BTC_EP_STOPPING);
    if (periph) {
        tx_ext(lmp, LMP_EXT_PAUSE_ENCRYPTION_REQ, 1u);
    } else {
        lmp->ops.stop_encryption(lmp->ops.ctx);
    }
}
#endif

static void ep_on_pause_refused(btc_lmp_t *lmp, uint8_t err)
{
    if (lmp->ep_state == BTC_EP_ASKED) {
        ep_refused(lmp, err);
    } else if (lmp->ep_state == BTC_EP_STOPPING && lmp->ep_ours && is_periph(lmp)) {
        ep_gives_way(lmp, err); /* and waits for our answer */
        tx_ext(lmp, LMP_EXT_PAUSE_ENCRYPTION_REQ, 1u);
    }
}

/* LMP_resume_encryption_req, from the peripheral. */
static void ep_on_resume(btc_lmp_t *lmp, uint8_t tid)
{
    if (is_periph(lmp) || !lmp->has_link_key ||
        (lmp->ep_state != BTC_EP_PAUSED && lmp->ep_state != BTC_EP_RESUMING)) {
        tx_not_accepted_ext(lmp, LMP_ESCAPE_4, LMP_EXT_RESUME_ENCRYPTION_REQ, 0x24u, tid);
    } else if (!lmp->enc_started) { /* else both asked for the pause, and ours to resume is on its way */
        lmp->enc_started = true;
        lmp->enc_tid     = my_init_tid(lmp);
        ep_enter(lmp, BTC_EP_RESUMING);
        send_start_enc_to_controller(lmp);
    }
}

/* The key's age; see BTC_LMP_KEY_TICKS. */
static void ep_tick(btc_lmp_t *lmp)
{
    if (lmp->ep_state != BTC_EP_OFF) {
        lmp->ep_ticks = (uint8_t)(lmp->ep_ticks + (lmp->ep_ticks < 0xFFu ? 1u : 0u));
    }
    if (lmp->encrypted || lmp->ep_state != BTC_EP_OFF) {
        lmp->key_ticks++; /* also while it stands still: the next key may be the same one */
    }
    if (!lmp->encrypted) {
        return;
    }
    const uint32_t due = lmp->key_next != 0u ? lmp->key_next : is_periph(lmp) ? BTC_LMP_KEY_PERIPH : BTC_LMP_KEY_TICKS;
    if (lmp->key_ticks < due || lmp->ep_state != BTC_EP_OFF || !lmp->setup_finished || !lmp->setup_ok ||
        lmp->ssp_active || pin_active(lmp) || sw_st(lmp) != BTC_SW_IDLE ||
        (sync_st(lmp) != BTC_SYNC_IDLE && (!lmp->peer_pause || lmp->key_ticks < BTC_LMP_KEY_LATE))) {
        return; /* a call goes on through a pause, not through a stop */
    }
    lmp->key_next = lmp->key_ticks + BTC_LMP_KEY_RETRY;
    ep_begin(lmp);
}

/* ==== Role switch (local change; Core Spec Vol 2 Part C 4.4.2) ====
 * Encryption has to be off for the switch (above). The PDUs that carry a clock (LMP_slot_offset, LMP_switch_req) are built
 * by the controller. */

static void sw_send_request(btc_lmp_t *lmp)
{
    lmp->sw_state = BTC_SW_REQ_SENT;
    lmp->sw_tries++;
    if (lmp->ops.request_switch) {
        lmp->ops.request_switch(lmp->ops.ctx, my_init_tid(lmp));
    }
}

static void sw_start(btc_lmp_t *lmp)
{
    if (lmp->encrypted) {
        lmp->enc_before_switch = true;
        lmp->sw_state = BTC_SW_STOP_ENC;
        ep_begin(lmp);
        return;
    }
    sw_send_request(lmp);
}

/* After a switch, or a failed one: encryption again if it was on, started by the central or asked for by the
 * peripheral. */
static void sw_encryption_again(btc_lmp_t *lmp)
{
    const bool was_on = lmp->enc_before_switch;
    lmp->enc_before_switch = false;
    if (!was_on || lmp->encrypted) {
        return;
    }
    ep_end(lmp);
}

/* ==== Sniff mode (local change; Core Spec Vol 2 Part C 4.5.3) ==== */
#define BTC_LMP_SNIFF_COUNTERS 2u
#define BTC_LMP_SNIFF_TICKS    60u /* the LMP response timeout, 30 s: an answer that has not come by then will not */
#define BTC_LMP_SNIFF_PAUSE    20u /* ticks until we ask again after a refusal, twice as many after each further one */

/* The longest interval for this link, even; 0 when its supervision timeout leaves room for none. */
static uint16_t sniff_limit(const btc_lmp_t *lmp)
{
    uint32_t m = BTC_SNIFF_T_MAX;
    if (lmp->lsto_slots != 0u && lmp->lsto_slots / BTC_SNIFF_MEETINGS < m) {
        m = lmp->lsto_slots / BTC_SNIFF_MEETINGS;
    }
    return m >= BTC_SNIFF_T_MIN ? (uint16_t)(m & ~1u) : 0u;
}

static void sniff_send_leave(btc_lmp_t *lmp)
{
    lmp->sn_state = BTC_SN_LEAVING;
    lmp->sn_ticks = 0u;
    if (!is_periph(lmp)) {
        lmp->ops.sniff(lmp->ops.ctx, BTC_SNIFF_TRANSITION, 0u, nullptr); /* "the Central shall enter Sniff Transition mode" */
    }
    tx_simple(lmp, LMP_UNSNIFF_REQ, my_init_tid(lmp));
}

/* Agreed: what waited for Active mode meanwhile, or began, ends it again at once. */
static void sniff_entered(btc_lmp_t *lmp)
{
    lmp->sn_state = BTC_SN_ON;
    lmp->sn_ticks = 0u;
    lmp->sn_sent  = 0u;
    if (lmp->ops.on_sniff) {
        lmp->ops.on_sniff(lmp->ops.ctx, lmp->sn.t);
    }
    if (lmp->sn_busy || lmp->sn_held_len != 0u || lmp->sn_sync_types != 0u) {
        sniff_send_leave(lmp);
    }
}

/* Active mode: what waited for it goes on. */
static void sniff_over(btc_lmp_t *lmp)
{
    const bool was = sn_st(lmp) == BTC_SN_ON || sn_st(lmp) == BTC_SN_LEAVING;
    lmp->sn_state = BTC_SN_OFF;
    lmp->sn_idle  = 0u;
    if (was && lmp->ops.on_sniff) {
        lmp->ops.on_sniff(lmp->ops.ctx, 0u);
    }
    if (lmp->sn_held_len != 0u) {
        uint8_t p[sizeof(lmp->sn_held)];
        const uint8_t n = lmp->sn_held_len;
        memcpy(p, lmp->sn_held, n);
        lmp->sn_held_len = 0u;
        btc_lmp_on_pdu(lmp, p, n);
    }
    if (lmp->sn_sync_types != 0u) {
        const uint8_t types = lmp->sn_sync_types;
        lmp->sn_sync_types = 0u;
        if (!btc_lmp_sync_open2(lmp, types, lmp->sn_sync_air) && sync_st(lmp) == BTC_SYNC_IDLE && lmp->ops.on_sync) {
            lmp->ops.on_sync(lmp->ops.ctx, 0x1Fu, &lmp->sync); /* else the outcome of what is under way counts */
        }
    }
}

/* The peripheral's request for a synchronous link, whose reserved slots could keep the anchor points from us, the
 * central: it waits until Sniff mode has been left. False when one waits already. */
static bool sniff_holds(btc_lmp_t *lmp, const uint8_t *pdu, uint8_t len)
{
    if (lmp->sn_held_len != 0u || len > sizeof(lmp->sn_held)) {
        return false;
    }
    memcpy(lmp->sn_held, pdu, len);
    lmp->sn_held_len = len;
    if (sn_st(lmp) == BTC_SN_ON) {
        sniff_send_leave(lmp);
    }
    return true;
}

/* Out of Sniff mode when it no longer goes with the rest: a synchronous link is up, or the supervision timeout was made
 * too short for it. */
static void sniff_check(btc_lmp_t *lmp)
{
    if (sn_st(lmp) == BTC_SN_ON &&
        (sync_st(lmp) != BTC_SYNC_IDLE || (lmp->lsto_slots != 0u && lmp->sn.t > lmp->lsto_slots / 2u))) {
        sniff_send_leave(lmp);
    }
}

static void sniff_ask(btc_lmp_t *lmp, const btc_lmp_sniff_t *p, uint8_t tid)
{
    lmp->sn       = *p;
    lmp->sn_state = BTC_SN_ASKED;
    lmp->sn_tid   = tid;
    lmp->sn_ticks = 0u;
    lmp->ops.sniff(lmp->ops.ctx, BTC_SNIFF_ASK, tid, p); /* the controller builds the PDU: it needs the clock */
}

/* Our request, or our counter proposal, came to nothing. */
static void sniff_failed(btc_lmp_t *lmp, uint8_t err)
{
    if (err == 0x1Au) {
        lmp->sn_refusals = 0xFFu; /* Unsupported Remote Feature */
    } else {
        lmp->sn_pause = (uint16_t)(BTC_LMP_SNIFF_PAUSE << (lmp->sn_refusals < 6u ? lmp->sn_refusals : 6u));
        lmp->sn_refusals = (uint8_t)(lmp->sn_refusals + (lmp->sn_refusals < 0xFEu ? 1u : 0u));
    }
    if (!is_periph(lmp)) {
        lmp->ops.sniff(lmp->ops.ctx, BTC_SNIFF_ACTIVE, 0u, nullptr);
    }
    sniff_over(lmp);
}

/* LMP_sniff_req: a request of the peer, or its counter proposal to ours. */
static void sniff_on_req(btc_lmp_t *lmp, const uint8_t *pdu, uint8_t len, uint8_t tid)
{
    const bool central = !is_periph(lmp);
    const bool step    = sn_st(lmp) == BTC_SN_ASKED && lmp->sn_tid == tid; /* in the transaction under way */
    btc_lmp_sniff_t p = {};
    if (len >= 10u) {
        p.flags   = (uint8_t)(pdu[1] & 0x02u);
        p.d       = (uint16_t)(pdu[2] | (pdu[3] << 8));
        p.t       = (uint16_t)(pdu[4] | (pdu[5] << 8));
        p.attempt = (uint16_t)(pdu[6] | (pdu[7] << 8));
        p.timeout = (uint16_t)(pdu[8] | (pdu[9] << 8));
    }
    uint8_t err = 0u;
    if (p.t < 2u || (p.t & 1u) != 0u || (p.d & 1u) != 0u || p.d >= p.t || p.attempt == 0u) {
        err = 0x1Eu; /* Invalid LMP Parameters */
    } else if (sn_st(lmp) == BTC_SN_ON || sn_st(lmp) == BTC_SN_LEAVING) {
        err = 0x24u; /* LMP PDU Not Allowed: "shall not be modified while the link is in Sniff mode" */
    } else if (sn_st(lmp) == BTC_SN_ASKED && !step && central) {
        err = 0x23u; /* LMP Error Transaction Collision: ours goes on */
    } else if (sync_st(lmp) == BTC_SYNC_ASKED || lmp->sync_host || sw_st(lmp) != BTC_SW_IDLE) {
        err = 0x2Au; /* Different Transaction Collision */
    } else if (lmp->sn_busy || sync_st(lmp) != BTC_SYNC_IDLE || !lmp->setup_ok || lmp->ssp_active || pin_active(lmp)) {
        err = 0x0Cu; /* Command Disallowed: not now */
    }
    const uint16_t limit = sniff_limit(lmp);
    if (err == 0u && (p.t < BTC_SNIFF_T_MIN || p.t > limit)) {
        if (limit != 0u && (step ? lmp->sn_counters : 0u) < BTC_LMP_SNIFF_COUNTERS) {
            lmp->sn_counters = (uint8_t)((step ? lmp->sn_counters : 0u) + 1u);
            p.t       = p.t > limit ? limit : (uint16_t)BTC_SNIFF_T_MIN;
            p.d       = (uint16_t)(p.d % p.t);
            p.attempt = p.attempt > p.t / 2u ? (uint16_t)(p.t / 2u) : p.attempt;
            sniff_ask(lmp, &p, tid);
            return;
        }
        err = 0x20u; /* Unsupported LMP Parameter Value */
    }
    if (err != 0u) {
        tx_not_accepted(lmp, LMP_SNIFF_REQ, err, tid);
        if (step) {
            sniff_failed(lmp, err);
        }
        return;
    }
    lmp->sn = p; /* as the peripheral, ours that is under way gives way: the central refuses it with 0x23 */
    if (central) {
        lmp->ops.sniff(lmp->ops.ctx, BTC_SNIFF_TRANSITION, 0u, &p);
    }
    tx_accepted(lmp, LMP_SNIFF_REQ, tid);
    lmp->ops.sniff(lmp->ops.ctx, BTC_SNIFF_ON_WHEN_SENT, 0u, &p);
    sniff_entered(lmp);
}

static void sniff_on_unsniff(btc_lmp_t *lmp, uint8_t tid)
{
    const bool central = !is_periph(lmp), was = sn_st(lmp) == BTC_SN_ON || sn_st(lmp) == BTC_SN_LEAVING;
    if (was) { /* "the Peripheral shall exit sniff mode ... and send LMP_accepted"; the central when that has arrived */
        lmp->ops.sniff(lmp->ops.ctx, central ? BTC_SNIFF_TRANSITION : BTC_SNIFF_ACTIVE, 0u, nullptr);
    }
    tx_accepted(lmp, LMP_UNSNIFF_REQ, tid);
    if (was) {
        if (central) {
            lmp->ops.sniff(lmp->ops.ctx, BTC_SNIFF_ACTIVE_WHEN_SENT, 0u, nullptr);
        }
        sniff_over(lmp);
    }
}

/* The answer to our LMP_sniff_req (err 0: LMP_accepted). */
static void sniff_answered(btc_lmp_t *lmp, uint8_t err, uint8_t tid)
{
    if (sn_st(lmp) != BTC_SN_ASKED || lmp->sn_tid != tid) {
        return;
    }
    if (err != 0u) {
        sniff_failed(lmp, err);
        return;
    }
    lmp->sn_refusals = 0u;
    lmp->ops.sniff(lmp->ops.ctx, BTC_SNIFF_ON_WHEN_SENT, 0u, nullptr);
    sniff_entered(lmp);
}

/* ... to our LMP_unsniff_req. It cannot be refused; a peer that does is treated as if it had not: we are there for it at
 * any time from now on, and at the anchor points as well. */
static void sniff_left(btc_lmp_t *lmp)
{
    if (sn_st(lmp) == BTC_SN_LEAVING) {
        lmp->ops.sniff(lmp->ops.ctx, BTC_SNIFF_ACTIVE, 0u, nullptr);
        sniff_over(lmp);
    }
}

static void sniff_tick(btc_lmp_t *lmp)
{
    lmp->sn_pause = (uint16_t)(lmp->sn_pause - (lmp->sn_pause != 0u ? 1u : 0u));
    lmp->sn_idle  = (uint16_t)(lmp->sn_idle + (lmp->sn_idle != 0xFFFFu ? 1u : 0u));
    lmp->sn_ticks = (uint8_t)(lmp->sn_ticks + (lmp->sn_ticks != 0xFFu ? 1u : 0u));
    switch (sn_st(lmp)) {
    case BTC_SN_ASKED:
        if (lmp->sn_ticks >= BTC_LMP_SNIFF_TICKS) {
            sniff_failed(lmp, 0x22u /* LMP Response Timeout */);
        }
        break;
    case BTC_SN_LEAVING:
        if (lmp->sn_ticks >= BTC_LMP_SNIFF_TICKS) {
            sniff_left(lmp);
        }
        break;
    case BTC_SN_ON:
        if ((lmp->sn_ticks & 1u) != 0u) {
            lmp->sn_sent = 0u;
        }
        sniff_check(lmp);
        break;
    default: {
        const uint16_t limit = sniff_limit(lmp);
        if (lmp->sniff_after != 0u && lmp->sn_idle >= lmp->sniff_after && lmp->sn_pause == 0u &&
            lmp->sn_refusals != 0xFFu && lmp->peer_sniff && lmp->setup_ok && lmp->goal == BTC_LMP_GOAL_CONNECT &&
            !lmp->sn_busy && limit != 0u && sync_st(lmp) == BTC_SYNC_IDLE && !lmp->sync_host &&
            sw_st(lmp) == BTC_SW_IDLE && !lmp->ssp_active && !pin_active(lmp)) {
            btc_lmp_sniff_t p = {};
            p.t       = lmp->sniff_t > limit ? limit : lmp->sniff_t;
            p.attempt = 4u; /* as phones have it: three more tries after a lost packet */
            p.timeout = BTC_SNIFF_TIMEOUT;
            lmp->sn_counters = 0u;
            sniff_ask(lmp, &p, my_init_tid(lmp));
        }
        break;
    }
    }
}

extern "C" void btc_lmp_set_sniff(btc_lmp_t *lmp, bool can, uint16_t after_ticks, uint16_t t_slots)
{
    if (lmp) {
        t_slots          = (uint16_t)(t_slots & ~1u);
        lmp->sniff_ok    = can;
        lmp->sniff_after = after_ticks;
        lmp->sniff_t     = t_slots < BTC_SNIFF_T_MIN ? (uint16_t)BTC_SNIFF_T_MIN
                         : t_slots > BTC_SNIFF_T_MAX ? (uint16_t)BTC_SNIFF_T_MAX : t_slots;
    }
}

extern "C" bool btc_lmp_sniff_leave(btc_lmp_t *lmp)
{
    if (!lmp || !sniff_on(lmp) || sn_st(lmp) == BTC_SN_OFF) {
        return false;
    }
    if (sn_st(lmp) == BTC_SN_ON) {
        sniff_send_leave(lmp);
    }
    return true;
}

extern "C" void btc_lmp_sniff_work(btc_lmp_t *lmp, bool busy, uint32_t sent, uint32_t received)
{
#if SOFTBR_WITH_SECURE_CONNECTIONS
    if (lmp && received != 0u) {
        lmp->sc_quiet = 0u; /* sc_tick */
    }
#endif
    if (!lmp || !sniff_on(lmp)) {
        return;
    }
    lmp->sn_busy = busy;
    if (sent != 0u || received != 0u) {
        lmp->sn_idle = 0u;
    }
    lmp->sn_sent = (uint8_t)(sent > 100u - (lmp->sn_sent > 100u ? 100u : lmp->sn_sent) ? 100u : lmp->sn_sent + sent);
    if (sn_st(lmp) == BTC_SN_ON && (busy || lmp->sn_sent > 2u)) {
        sniff_send_leave(lmp);
    }
}

extern "C" uint16_t btc_lmp_sniff_slots(const btc_lmp_t *lmp)
{
    return lmp && (sn_st(lmp) == BTC_SN_ON || sn_st(lmp) == BTC_SN_LEAVING) ? lmp->sn.t : 0u;
}

/* Local change: "the Link Manager shall send an LMP_PING_REQ PDU when the remote device has not sent a packet containing a
 * payload protected by a MIC within an authenticated payload timeout" (4.1.13): everything else a peer sends on an idle link
 * (POLL, NULL) can come from anyone. */
static bool sc_silent(const btc_lmp_t *lmp)
{
#if SOFTBR_WITH_SECURE_CONNECTIONS
    return lmp->sc_quiet >= BTC_LMP_QUIET_TICKS;
#else
    (void)lmp;
    return false;
#endif
}

static void sc_tick(btc_lmp_t *lmp)
{
#if SOFTBR_WITH_SECURE_CONNECTIONS
    if (!sc_link(lmp) || !lmp->encrypted || !lmp->peer_ping || lmp->sc_quiet == 0xFFu) {
        return;
    }
    if (++lmp->sc_quiet == BTC_LMP_PING_TICKS) {
        tx_ext(lmp, LMP_EXT_PING_REQ, my_init_tid(lmp));
    }
#else
    (void)lmp;
#endif
}

extern "C" bool btc_lmp_link_useless(const btc_lmp_t *lmp)
{
    return lmp && ((lmp->setup_finished && !lmp->setup_ok) || lmp->clear_ticks >= BTC_LMP_CLEAR_TICKS ||
                   lmp->ep_ticks >= BTC_LMP_EP_TICKS || lmp->key_ticks >= BTC_LMP_KEY_END || sc_silent(lmp));
}

extern "C" void btc_lmp_link_ended(btc_lmp_t *lmp)
{
    if (lmp) {
        lmp->link_over  = true;
        lmp->ssp_active = false;
        lmp->pin_held   = false;
        pair_done(lmp, false);
        lmp->encrypted         = false;
        lmp->enc_before_switch = false;
        lmp->ep_state          = BTC_EP_OFF;
        lmp->ep_ours           = false;
        lmp->ep_ticks          = 0u;
        lmp->key_ticks         = 0u;
        pair_wipe(lmp);
        lmp->has_aco = false; /* and the keys of the link's encryption; the link key is the host's */
        memset(lmp->latest_aco, 0, sizeof(lmp->latest_aco));
        memset(lmp->pending_aco, 0, sizeof(lmp->pending_aco));
        memset(lmp->last_kc_prime, 0, sizeof(lmp->last_kc_prime));
#if SOFTBR_WITH_SECURE_CONNECTIONS
        lmp->sa_state  = BTC_SA_IDLE;
        lmp->sc_aco_ok = false;
        lmp->sc_quiet  = 0u;
        memset(lmp->sa_aco, 0, sizeof(lmp->sa_aco));
        memset(lmp->sc_aco, 0, sizeof(lmp->sc_aco));
#endif
        lmp->sn_held_len       = 0u; /* local change */
        lmp->sn_sync_types     = 0u;
        if (sn_st(lmp) != BTC_SN_OFF) {
            sniff_over(lmp);
        }
    }
}

extern "C" void btc_lmp_set_pairable(btc_lmp_t *lmp, bool on)
{
    if (lmp) {
        lmp->no_pairing = !on;
    }
}

extern "C" void btc_lmp_set_role_switch(btc_lmp_t *lmp, bool can, bool ask)
{
    if (lmp) {
        lmp->role_switch_ok = can;
        lmp->switch_ask     = can && ask;
    }
}

extern "C" void btc_lmp_set_voice(btc_lmp_t *lmp, bool on)
{
    if (lmp) {
        lmp->voice_ok = on;
    }
}

extern "C" void btc_lmp_set_voice_radio(btc_lmp_t *lmp, bool rx_holds_next_slot)
{
    if (lmp) {
        lmp->voice_hold = rx_holds_next_slot;
    }
}

extern "C" bool btc_lmp_sync_wanted(const btc_lmp_t *lmp)
{
    return lmp && (sync_st(lmp) != BTC_SYNC_IDLE || (SOFTBR_WITH_VOICE != 0 && (lmp->sync_host || lmp->sn_sync_types != 0u)));
}

extern "C" bool btc_lmp_sync_open2(btc_lmp_t *lmp, uint8_t types, uint8_t air_mode)
{
    if (!lmp || !voice_on(lmp) || sync_st(lmp) != BTC_SYNC_IDLE || sw_st(lmp) != BTC_SW_IDLE ||
        (air_mode != 2u && air_mode != 3u)) {
        return false;
    }
    bool esco = (types & BTC_SYNC_EV3) != 0u;
    bool sco  = (types & BTC_SYNC_HV3) != 0u && air_mode == 2u; /* transparent data only with a CRC (HFP) */
    if (lmp->peer_feat_rcvd) {
        esco = esco && lmp->peer_feat_esco;
        sco  = sco && lmp->peer_feat_sco;
    }
    sco = sco && !sc_link(lmp); /* "shall not initiate a SCO connection ... while AES-CCM encryption is in use" (4.6.1) */
    if (!esco && !sco) {
        return false;
    }
    if (sn_st(lmp) != BTC_SN_OFF) { /* local change: Active mode first */
        lmp->sn_sync_types = types;
        lmp->sn_sync_air   = air_mode;
        if (sn_st(lmp) == BTC_SN_ON) {
            sniff_send_leave(lmp);
        }
        return true;
    }
    lmp->sync_host     = true;
    lmp->sync_then_sco = esco && sco;
    lmp->sync_retry_in = 0u;
    lmp->sync_retries  = 0u;
    sync_start(lmp, esco, air_mode);
    return true;
}

extern "C" bool btc_lmp_sync_open(btc_lmp_t *lmp, bool esco, uint8_t air_mode)
{
    return btc_lmp_sync_open2(lmp, esco ? BTC_SYNC_EV3 : BTC_SYNC_HV3, air_mode);
}

extern "C" bool btc_lmp_sync_close(btc_lmp_t *lmp, uint8_t reason)
{
    if (!lmp || sync_st(lmp) != BTC_SYNC_ON) {
        return false;
    }
    lmp->sync_state = BTC_SYNC_REMOVING;
    sync_send_remove(lmp, &lmp->sync, reason);
    return true;
}

extern "C" void btc_lmp_sync_add_failed(btc_lmp_t *lmp, uint8_t status)
{
    if (!lmp || sync_st(lmp) != BTC_SYNC_ON) {
        return;
    }
    (void)status;
    lmp->sync_add_fails++;
    /* removed at LMP level at once (the peer's answer finds us idle), and the host hears that it is gone */
    sync_send_remove(lmp, &lmp->sync, BTC_SYNC_FAIL_REASON);
    lmp->sync_state = BTC_SYNC_REMOVING;
    sync_gone(lmp, BTC_SYNC_FAIL_REASON);
}

extern "C" bool btc_lmp_request_switch(btc_lmp_t *lmp)
{
    if (!lmp || !switch_ok(lmp) || !lmp->peer_role_switch || sw_st(lmp) != BTC_SW_IDLE ||
        !lmp->ops.request_switch || !lmp->ops.role_switch || sync_st(lmp) != BTC_SYNC_IDLE ||
        sn_st(lmp) != BTC_SN_OFF || lmp->ep_state != BTC_EP_OFF || !lmp->setup_finished || keys_busy(lmp)) {
        return false;
    }
    sw_start(lmp);
    return true;
}

extern "C" void btc_lmp_on_role_change(btc_lmp_t *lmp, uint8_t status, bool central)
{
    if (!lmp) {
        return;
    }
    lmp->sw_state       = BTC_SW_IDLE;
    lmp->sw_last_status = status;
    if (status == 0x11u) {
        /* local change: our controller cannot take the new peripheral's part (br_engine.c, rs_refuse): from now on
         * LMP_switch_req is refused on this link with 0x21, as by a module without the feature */
        lmp->role_switch_ok = false;
        lmp->switch_ask     = false;
    }
    if (status == 0u) {
        lmp->is_slave_sim = !central;
        /* "after a role switch, the value shall be 1 slot" (4.1.10), both ways: asked again as after the setup */
        peer_max_slots(lmp, 1u, 0u, 0u);
        if (central && lmp->goal == BTC_LMP_GOAL_CONNECT) {
            uint8_t msr3[2] = { (uint8_t)((LMP_MAX_SLOT_REQ << 1) | my_init_tid(lmp)), 3u };
            tx_pdu(lmp, msr3, 2u);
            if (central_takes_3(lmp)) {
                tx_max_slot_1(lmp);
            }
            tx_supervision(lmp);
        }
        /* the timeout is the central's to say: ours, or the default until the new one has */
        lmp->lsto_told = false;
        supervision(lmp, central ? BTC_LMP_SUPERVISION_SLOTS : BTC_LMP_SUPERVISION_DEFAULT_SLOTS);
    }
    sw_encryption_again(lmp);
}

extern "C" void btc_lmp_init(btc_lmp_t *lmp, const btc_lmp_ops_t *ops,
                             const uint8_t local_bdaddr[6], const char *local_name, const char *pin_code)
{
    if (!lmp) {
        return;
    }
    memset(lmp, 0, sizeof(*lmp));
    lmp->peripheral_rx_slots = 3u; /* local change */
    lmp->voice_hold = BTC_RX_HOLDS_NEXT_SLOT != 0; /* local change, voice: btc_lmp_set_voice_radio */
    if (ops) {
        lmp->ops = *ops;
    }
    if (local_bdaddr) {
        memcpy(lmp->local_bdaddr, local_bdaddr, 6u);
    }
    const char *nm = (local_name && local_name[0]) ? local_name : "Tab5 Classic";
    strncpy(lmp->local_name, nm, sizeof(lmp->local_name) - 1u);

    const char *pin = (pin_code && pin_code[0]) ? pin_code : "0000";
    strncpy(lmp->pin_code, pin, sizeof(lmp->pin_code) - 1u);
    lmp->pin_len = (uint8_t)strlen(lmp->pin_code);

    lmp->enc_key_size = 16u;
    set_iocap(lmp);
}

extern "C" void btc_lmp_set_link_key(btc_lmp_t *lmp, const uint8_t link_key[16])
{
    if (!lmp || !link_key) {
        return;
    }
    memcpy(lmp->link_key, link_key, 16u);
    lmp->has_link_key = true;
    btc_lmp_set_key_secure(lmp, false); /* local change */
#if BTC_LMP_LEVELS
    lmp->key_checked = false; /* the caller's to know: it was not made here */
#endif
}

extern "C" void btc_lmp_set_secure(btc_lmp_t *lmp, bool can)
{
#if SOFTBR_WITH_SECURE_CONNECTIONS
    if (lmp) {
        lmp->sc_can = can;
    }
#else
    (void)lmp; (void)can;
#endif
}

extern "C" void btc_lmp_set_secure_rx_slots(btc_lmp_t *lmp, uint8_t central, uint8_t peripheral)
{
#if SOFTBR_WITH_SECURE_CONNECTIONS
    if (lmp) {
        lmp->sc_central_slots = central >= 3u ? 3u : 1u;
        lmp->sc_periph_slots  = peripheral >= 3u ? 3u : 1u;
    }
#else
    (void)lmp; (void)central; (void)peripheral;
#endif
}

extern "C" void btc_lmp_set_key_secure(btc_lmp_t *lmp, bool p256)
{
#if SOFTBR_WITH_SECURE_CONNECTIONS
    if (lmp) {
        lmp->sc_key_p256 = p256;
    }
#else
    (void)lmp; (void)p256;
#endif
}

extern "C" bool btc_lmp_key_secure(const btc_lmp_t *lmp)
{
#if SOFTBR_WITH_SECURE_CONNECTIONS
    return lmp && lmp->has_link_key && lmp->sc_key_p256;
#else
    (void)lmp;
    return false;
#endif
}

extern "C" bool btc_lmp_link_secure(const btc_lmp_t *lmp)
{
    return lmp && sc_link(lmp);
}

/* "The third authentication failure shall initiate an encryption key refresh" (Vol 2 Part H 9.5); the controller ends the
 * link at the next one if the key is still the same then. */
extern "C" void btc_lmp_on_mic_failed(btc_lmp_t *lmp, uint8_t n)
{
    if (lmp && sc_link(lmp) && n == 3u && lmp->encrypted && lmp->ep_state == BTC_EP_OFF && lmp->setup_finished &&
        lmp->setup_ok && sw_st(lmp) == BTC_SW_IDLE) {
        ep_begin(lmp);
    }
}

extern "C" void btc_lmp_clear_link_key(btc_lmp_t *lmp)
{
    if (!lmp) {
        return;
    }
    memset(lmp->link_key, 0, sizeof(lmp->link_key));
    lmp->has_link_key = false;
}

extern "C" void btc_lmp_start(btc_lmp_t *lmp, const uint8_t peer_bdaddr[6], btc_lmp_goal_t goal)
{
    if (!lmp || !peer_bdaddr) {
        return;
    }
    pair_done(lmp, false); /* local change: the link before this one is gone */
    /* Preserve configured identity, callbacks, and saved link_key across starts */
    btc_lmp_ops_t saved_ops = lmp->ops;
    uint8_t saved_local[6];
    memcpy(saved_local, lmp->local_bdaddr, 6u);
    char saved_name[64];
    memcpy(saved_name, lmp->local_name, sizeof(saved_name));
    char saved_pin[16];
    memcpy(saved_pin, lmp->pin_code, sizeof(saved_pin));
    uint8_t saved_pin_len = lmp->pin_len;
    if (lmp->tried_fallback_pin) {
        strcpy(saved_pin, "0000"); /* local change: the second PIN was for that link */
        saved_pin_len = 4u;
    }
    bool had_lk = lmp->has_link_key;
    uint8_t saved_lk[16];
    memcpy(saved_lk, lmp->link_key, 16u);
    bool slave_sim = is_periph(lmp);
    const uint8_t rx_slots = lmp->peripheral_rx_slots;
    const uint8_t central_rx = lmp->central_rx_slots;
    const bool sw_ok = switch_ok(lmp);
    const bool sw_ask = lmp->switch_ask;
    const bool voice = voice_on(lmp);
    const bool no_pairing = lmp->no_pairing;
    const uint8_t confirm = lmp->confirm;
#if BTC_LMP_LEVELS
    const uint8_t lvl = lmp->level;
#endif
#if SOFTBR_WITH_OOB
    btc_oob_t *const oob = lmp->oob;
#endif
    const bool voice_hold = lmp->voice_hold;
    const bool sniff_ok = lmp->sniff_ok;
    const uint16_t sniff_after = lmp->sniff_after, sniff_t = lmp->sniff_t;
#if SOFTBR_WITH_SECURE_CONNECTIONS
    const bool sc_can = lmp->sc_can, key_p256 = lmp->sc_key_p256;
    const uint8_t sc_central = lmp->sc_central_slots, sc_periph = lmp->sc_periph_slots;
#endif

    memset(lmp, 0, sizeof(*lmp));
    lmp->ops = saved_ops;
    memcpy(lmp->local_bdaddr, saved_local, 6u);
    memcpy(lmp->peer_bdaddr, peer_bdaddr, 6u);
    memcpy(lmp->local_name, saved_name, sizeof(saved_name));
    memcpy(lmp->pin_code, saved_pin, sizeof(saved_pin));
    lmp->pin_len = saved_pin_len;
    if (had_lk && goal != BTC_LMP_GOAL_NAME_ONLY) { /* local change: a page for the name needs no key, and shows none */
        lmp->has_link_key = true;
        memcpy(lmp->link_key, saved_lk, 16u);
    }
    lmp->is_slave_sim = slave_sim;
    lmp->peripheral_rx_slots = rx_slots;
    lmp->central_rx_slots = central_rx;
    lmp->role_switch_ok = sw_ok;
    lmp->switch_ask = sw_ask;
    lmp->voice_ok = voice;
    lmp->no_pairing = no_pairing;
    lmp->confirm = confirm;
#if BTC_LMP_LEVELS
    lmp->level = lvl;
#endif
#if SOFTBR_WITH_OOB
    lmp->oob = oob;
#endif
    lmp->voice_hold = voice_hold;
    lmp->sniff_ok = sniff_ok;
    lmp->sniff_after = sniff_after;
    lmp->sniff_t = sniff_t;
#if SOFTBR_WITH_SECURE_CONNECTIONS
    lmp->sc_can = sc_can;
    lmp->sc_key_p256 = key_p256 && lmp->has_link_key;
    lmp->sc_central_slots = sc_central;
    lmp->sc_periph_slots  = sc_periph;
#endif
    lmp->lsto_slots = BTC_LMP_SUPERVISION_SLOTS; /* what the controller has on a new link */
    lmp->sw_last_status = 0xFFu;
    lmp->goal = goal;
    lmp->enc_key_size = 16u;
    lmp->peer_max_slots_allowed = 1u;
    set_iocap(lmp);

    if (is_periph(lmp)) {
        lmp->peer_opened = true; /* local change: stays after a role switch */
        return;
    }

    uint8_t tid = my_init_tid(lmp);
    if (goal == BTC_LMP_GOAL_NAME_ONLY) {
        ask_name(lmp, 0u);
        return;
    }

    /* 1. Force Slave->Master 1-slot max immediately so C6 single-slot capture never overflows */
    uint8_t ms1[2] = { (uint8_t)((LMP_MAX_SLOT << 1) | tid), 1u };
    tx_pdu(lmp, ms1, 2u);

    /* 2. Exchange LMP Version & Baseband Features */
    uint8_t ver[6] = { (uint8_t)((LMP_VERSION_REQ << 1) | tid), 0x09u, 0xE5u, 0x02u, 0x50u, 0x01u };
    tx_pdu(lmp, ver, 6u);

    uint8_t feat[9];
    feat[0] = (uint8_t)((LMP_FEATURES_REQ << 1) | tid);
    local_features0(lmp, &feat[1]);
    tx_pdu(lmp, feat, 9u);
}

extern "C" void btc_lmp_set_peripheral_rx_slots(btc_lmp_t *lmp, uint8_t slots)
{
    if (lmp) {
        lmp->peripheral_rx_slots = slots >= 3u ? 3u : 1u;
    }
}

extern "C" void btc_lmp_set_central_rx_slots(btc_lmp_t *lmp, uint8_t slots)
{
    if (lmp) {
        lmp->central_rx_slots = slots >= 3u ? 3u : 1u;
    }
}

extern "C" void btc_lmp_set_peripheral(btc_lmp_t *lmp, bool peripheral)
{
    if (lmp) {
        lmp->is_slave_sim = peripheral;
    }
}

extern "C" void btc_lmp_start_peripheral(btc_lmp_t *lmp, const uint8_t peer_bdaddr[6])
{
    if (!lmp || !peer_bdaddr) {
        return;
    }
    lmp->is_slave_sim = true;
    btc_lmp_start(lmp, peer_bdaddr, BTC_LMP_GOAL_CONNECT);
    /* the central leads the setup; we only learn what it is (its features decide between SSP and legacy pairing
     * when it asks us to pair) */
    const uint8_t tid = my_init_tid(lmp);
    uint8_t ver[6] = { (uint8_t)((LMP_VERSION_REQ << 1) | tid), 0x09u, 0xE5u, 0x02u, 0x50u, 0x01u };
    tx_pdu(lmp, ver, 6u);
    uint8_t feat[9];
    feat[0] = (uint8_t)((LMP_FEATURES_REQ << 1) | tid);
    local_features0(lmp, &feat[1]);
    tx_pdu(lmp, feat, 9u);
}

extern "C" void btc_lmp_on_encryption_state(btc_lmp_t *lmp, uint8_t status, bool enc_on)
{
    if (!lmp) {
        return;
    }
    lmp->enc_settled = false; /* local change */
#if SOFTBR_WITH_SECURE_CONNECTIONS
    lmp->sc_enc_agreed = false;
    lmp->sc_quiet      = 0u;
#endif
    if (status == 0u && enc_on) {
        lmp->clear_ticks = 0u; /* local change: the next pause has its full time (btc_lmp_on_tick) */
        ep_enter(lmp, BTC_EP_OFF);
        lmp->ep_ours     = false;
        if (!lmp->kc_again) {
            lmp->key_ticks = 0u;
            lmp->key_next  = 0u;
        }
        lmp->kc_again = false;
    }
    if (is_periph(lmp)) {
        /* the peripheral's side follows the central's requests; the central sends LMP_host_connection_req */
        lmp->encrypted = (status == 0u && enc_on);
        if (lmp->encrypted && (lmp->host_conn_accepted || lmp->peer_setup_complete) &&
            lmp->ops.peripheral_encryption) {
            finish_setup(lmp, true, 0u); /* a central that never sends LMP_setup_complete, or sent it before */
        }
        return;
    }
    if (status == 0u && !enc_on && lmp->setup_finished) {
        ep_is_off(lmp); /* local change: our LMP_stop_encryption_req went through */
        return;
    }
    if (status == 0u && enc_on) {
        lmp->encrypted = true;
        if (!lmp->host_conn_accepted) {
            lmp->host_conn_sent = true;
            tx_simple(lmp, LMP_HOST_CONNECTION_REQ, my_init_tid(lmp));
        } else {
            finish_setup(lmp, true, 0u);
        }
    } else {
        finish_setup(lmp, false, status ? status : 0x1Fu);
        lmp->setup_ok = false; /* local change: also when it was finished before (a resume): btc_lmp_link_useless */
    }
}

/* The speaker of the sound trials asks for multi-slot packets whenever it is told that it has one slot, and the
 * C6 takes 1-slot packets only (46-byte capture). Answered at once with LMP_not_accepted and LMP_max_slot 1, the
 * exchange ran about 50 times a second and took half of the link (sound trial 8). Answered with LMP_not_accepted
 * alone ("Device requests a maximum number of slots. Remote Device rejects", Core Spec Vol 2 Part C 4.1.10,
 * sequence 20), the speaker went over to packets the C6 cannot take (sound trial 10). So the answer of trial 8,
 * under which the speaker kept to 1-slot packets, goes out at the pace of this tick. */
extern "C" void btc_lmp_on_tick(btc_lmp_t *lmp)
{
    if (!lmp) {
        return;
    }
    if (lmp->trace_tick < 0xFFu) {
        lmp->trace_tick++;
    }
    lmp->clear_ticks = lmp->encrypted ? 0u : (uint8_t)(lmp->clear_ticks + (lmp->clear_ticks < 0xFFu ? 1u : 0u));
    pair_tick(lmp);
    ep_tick(lmp); /* local change */
    sc_tick(lmp);
    if (sniff_on(lmp)) {
        sniff_tick(lmp); /* local change */
    }
    /* Local change: the peer's part of the setup did not come (host_connected, encrypt_next). A pairing or an encryption that
     * the peer has begun goes on first. */
    if (lmp->setup_wait != 0u && --lmp->setup_wait == 0u && !lmp->setup_finished) {
        if (keys_busy(lmp)) {
            lmp->setup_wait = 1u;
        } else {
            start_auth_or_pairing_if_ready(lmp);
        }
    }
    if (lmp->enc_wait != 0u && --lmp->enc_wait == 0u && !lmp->setup_finished) {
        if (keys_busy(lmp)) {
            lmp->enc_wait = 1u;
        } else {
            begin_encryption_flow(lmp);
        }
    }
    if (lmp->iocap_retry_in != 0u && --lmp->iocap_retry_in == 0u && !lmp->setup_finished) {
        start_ssp_pairing(lmp);
    }
    if (lmp->au_retry_in != 0u && --lmp->au_retry_in == 0u && !lmp->setup_finished && lmp->has_link_key && !keys_busy(lmp) &&
        !lmp->authenticated) {
        start_au_rand_challenge(lmp); /* Local change: see au_refused */
    }
    if (lmp->enc_retry_in != 0u && --lmp->enc_retry_in == 0u && !lmp->setup_finished) {
        begin_encryption_flow(lmp); /* Local change: encryption request again (see LMP_NOT_ACCEPTED) */
    }
    /* Local change, voice: our request refused as a collision, asked again (sync_outcome); a switch first */
    if (lmp->sync_retry_in != 0u && (lmp->sync_retry_in > 1u || sw_st(lmp) == BTC_SW_IDLE) &&
        --lmp->sync_retry_in == 0u && lmp->sync_host && sync_st(lmp) == BTC_SYNC_IDLE) {
        sync_start(lmp, lmp->sync_retry_esco, lmp->sync_retry_air);
    }
    /* Local change: as the peripheral, ask to become the central once the setup is through (btc_lmp_set_role_switch);
     * twice at most, a lost acknowledgement of the FHS fails a switch */
    if (lmp->switch_ask && is_periph(lmp) && lmp->setup_finished && lmp->setup_ok && lmp->peer_role_switch &&
        sw_st(lmp) == BTC_SW_IDLE && lmp->sw_tries < 2u && lmp->goal == BTC_LMP_GOAL_CONNECT &&
        (lmp->sw_last_status == 0xFFu || lmp->sw_last_status == 0x35u)) {
        (void)btc_lmp_request_switch(lmp);
    }
    if (!lmp->peer_slot_req_waiting) {
        return;
    }
    lmp->peer_slot_req_waiting = false;
    tx_not_accepted(lmp, LMP_MAX_SLOT_REQ, 0x20u, lmp->peer_slot_req_tid);
    tx_max_slot_1(lmp);
}

extern "C" uint8_t btc_lmp_trace_read(const btc_lmp_t *lmp, btc_lmp_rec_t *out, uint8_t max_out)
{
    if (!lmp || !out) {
        return 0u;
    }
    const uint16_t kept  = lmp->trace_n < BTC_LMP_TRACE ? lmp->trace_n : (uint16_t)BTC_LMP_TRACE;
    const uint16_t first = (uint16_t)(lmp->trace_n - kept);
    const uint8_t  n     = kept < max_out ? (uint8_t)kept : max_out;
    for (uint8_t i = 0; i < n; i++) {
        out[i] = lmp->trace[(first + i) % BTC_LMP_TRACE];
    }
    return n;
}

/* Local change. "If at least one authentication has been performed encryption may be used" (4.2.5). Agreed to before it,
 * encryption with AES could not begin, and neither side was allowed to authenticate any more (4.2.5.1). */
static bool enc_too_early(const btc_lmp_t *lmp)
{
#if SOFTBR_WITH_SECURE_CONNECTIONS
    if (sc_link(lmp)) {
        return !lmp->sc_aco_ok;
    }
#endif
    return !lmp->has_aco || !key_usable(lmp);
}

/* Local change: why the peer's request for encryption is refused; 0: it is not. The central's procedure goes on when two
 * cross (2.5.1). With encryption on, an LMP_accepted would have the peer hold its traffic back for a start that does not
 * come (4.2.5.1). */
static uint8_t enc_refusal(const btc_lmp_t *lmp)
{
    if (!is_periph(lmp)) {
        if (lmp->encrypted) {
            return 0x24u; /* LMP PDU Not Allowed */
        }
        if (lmp->enc_started) {
            return 0x23u; /* LMP Error Transaction Collision */
        }
        if (auth_under_way(lmp)) {
            return 0x2Au; /* Different Transaction Collision */
        }
        if (!lmp->authenticated && !lmp->setup_finished) {
            return 0x25u; /* it has asked for our key and not shown its own yet */
        }
    }
    return enc_too_early(lmp) ? 0x25u : 0u; /* Encryption Mode Not Acceptable */
}

/* Local change: the opcodes that the Core Specification assigns (Vol 2 Part C, 5.1) */
static bool op_known(uint8_t op)
{
    return op >= 1u && op <= 66u && op != 22u && op != 26u;
}
static bool ext_known(uint8_t op)
{
    return (op >= 1u && op <= 4u) || (op >= 11u && op <= 13u) || op == 16u || op == 17u || (op >= 21u && op <= 34u);
}

extern "C" void btc_lmp_on_pdu(btc_lmp_t *lmp, const uint8_t *pdu, uint8_t len)
{
    if (!lmp || !pdu || len == 0u) {
        return;
    }
    trace_put(lmp, 1u, pdu, len);
#if SOFTBR_WITH_SECURE_CONNECTIONS
    lmp->sc_quiet = 0u;
#endif

    uint8_t tid = pdu[0] & 1u;
    uint8_t opcode = (uint8_t)(pdu[0] >> 1);

    /* ---- Extended Opcodes (Escape 4 = 127) ---- */
    if (opcode == LMP_ESCAPE_4) {
        if (len < 2u) {
            return;
        }
        uint8_t ext_op = pdu[1];
        switch (ext_op) {
        case LMP_EXT_FEATURES_REQ: {
            if (len < 12u) break;
            uint8_t page = pdu[2];
            if (page == 1u && (pdu[4] & 0x01u) != 0u) {
                lmp->peer_ssp_host = true;
            }
            peer_features_ext(lmp, page, &pdu[4]);
            tx_features_ext(lmp, LMP_EXT_FEATURES_RES, page, tid);
            if (page == 1u && is_periph(lmp)) {
                (void)ask_page_2(lmp, pdu[3]); /* local change: a central may not ask for ours, and so not show its own */
                pages_answered(lmp, 0u);
            }
            break;
        }
        case LMP_EXT_FEATURES_RES: {
            if (len < 12u) break;
            uint8_t page = pdu[2];
            lmp->peer_ext_feat_rcvd = true;
            if (page == 1u) {
                lmp->peer_ssp_host = (pdu[4] & 0x01u) != 0u;
            }
            peer_features_ext(lmp, page, &pdu[4]);
            if (page == 1u && lmp->goal == BTC_LMP_GOAL_CONNECT) {
                (void)ask_page_2(lmp, pdu[3]); /* local change: on with the setup when that is known */
            }
            pages_answered(lmp, (uint8_t)(page == 1u || page == 2u ? page : 0u));
            break;
        }
        case LMP_EXT_PACKET_TYPE_TABLE_REQ: {
            /* NEVER allow switching packet table to 2M/3M EDR (table == 1)! */
            uint8_t table = (len >= 3u) ? pdu[2] : 1u;
            if (table == 0u) {
                tx_accepted_ext(lmp, LMP_ESCAPE_4, LMP_EXT_PACKET_TYPE_TABLE_REQ, tid);
            } else {
                tx_not_accepted_ext(lmp, LMP_ESCAPE_4, LMP_EXT_PACKET_TYPE_TABLE_REQ, 0x1Au, tid);
            }
            break;
        }
        case LMP_EXT_CHANNEL_CLASS_REQ:
            tx_accepted_ext(lmp, LMP_ESCAPE_4, LMP_EXT_CHANNEL_CLASS_REQ, tid);
            break;
        case LMP_EXT_CHANNEL_CLASS:
            break;
        case LMP_EXT_IO_CAPABILITY_REQ:
            if (len >= 5u) {
                on_iocap_req(lmp, &pdu[2], tid);
            }
            break;
        case LMP_EXT_IO_CAPABILITY_RES: {
            if (len < 5u || !lmp->ssp_active || !lmp->ssp_we_initiated || lmp->tx_encap_hdr_sent) {
                break; /* local change: once, as the answer to ours */
            }
            if (pdu[2] > 0x03u) {
                pair_failed(lmp, 0x1Eu); /* local change: no such capability */
                break;
            }
            if (!enough(lmp, &pdu[2])) {
                pair_failed(lmp, 0x05u); /* local change: there would be no check */
                break;
            }
            memcpy(lmp->peer_iocap, &pdu[2], 3u);
            oob_begin(lmp);
            send_encap_pubkey_header(lmp);
            break;
        }
        case LMP_EXT_NUMERIC_COMP_FAILED:
        case LMP_EXT_PASSKEY_FAILED:
        case LMP_EXT_OOB_FAILED:
            /* local change: the user of the other device said no */
            if (iocap_waits(lmp) || (lmp->ssp_active && !lmp->ssp_we_initiated)) {
                pair_failed(lmp, 0x05u);
            }
            break;
        case LMP_EXT_KEYPRESS:
            if (lmp->ssp_active && passkey_entry(lmp)) {
                lmp->pair_ticks = 0u; /* local change: the number is being typed */
            }
            break;
        case LMP_EXT_POWER_CONTROL_REQ: {
            uint8_t res[3] = { (uint8_t)((LMP_ESCAPE_4 << 1) | tid), LMP_EXT_POWER_CONTROL_RES, 0xAAu /* max reached */ };
            tx_pdu(lmp, res, 3u);
            break;
        }
        case LMP_EXT_ESCO_LINK_REQ: {
            /* local change, voice: [handle][LT_ADDR][flags][D][T][W][type C->P][type P->C][len C->P 2][len P->C 2]
             * [air mode][negotiation state] */
            if (len < 16u) {
                tx_not_accepted_ext(lmp, LMP_ESCAPE_4, ext_op, 0x1Eu, tid);
                break;
            }
            if (!is_periph(lmp) && sn_st(lmp) != BTC_SN_OFF) { /* local change: Active mode first */
                if (!sniff_holds(lmp, pdu, len)) {
                    sync_refuse(lmp, true, 0x2Au /* Different Transaction Collision */, tid);
                }
                break;
            }
            btc_lmp_sync_t p = {};
            p.esco     = true;
            p.handle   = pdu[2];
            p.lt_addr  = pdu[3];
            p.init2    = (pdu[4] & 0x02u) != 0u;
            p.d_slots  = pdu[5];
            p.t_slots  = pdu[6];
            p.w_slots  = pdu[7];
            p.air_mode = pdu[14];
            const uint16_t lcp = (uint16_t)(pdu[10] | (pdu[11] << 8));
            const uint16_t lpc = (uint16_t)(pdu[12] | (pdu[13] << 8));
            p.len      = (uint8_t)(lcp > 255u ? 255u : lcp);
            sync_on_req(lmp, &p, tid, pdu[8], pdu[9], lcp, lpc);
            break;
        }
        case LMP_EXT_PAUSE_ENCRYPTION_REQ:
            ep_on_pause(lmp, tid); /* local change */
            break;
        case LMP_EXT_RESUME_ENCRYPTION_REQ:
            ep_on_resume(lmp, tid); /* local change */
            break;
#if SOFTBR_WITH_SECURE_CONNECTIONS
        case LMP_EXT_PING_REQ:
        case LMP_EXT_PING_RES:
            if (!sc_ours(lmp)) {
                tx_not_accepted_ext(lmp, LMP_ESCAPE_4, ext_op, 0x1Au, tid);
            } else if (ext_op == LMP_EXT_PING_REQ) {
                tx_ext(lmp, LMP_EXT_PING_RES, tid);
            }
            break;
#endif
        case LMP_EXT_REMOVE_ESCO_LINK_REQ:
            if (len < 4u) {
                break;
            }
            sync_on_remove(lmp, true, pdu[2], pdu[3], tid); /* local change, voice */
            break;
        case LMP_EXT_ACCEPTED:
            /* local change, voice: [escape opcode][extended opcode] */
            if (len >= 4u && pdu[2] == LMP_ESCAPE_4 && pdu[3] == LMP_EXT_ESCO_LINK_REQ) {
                sync_accepted(lmp, tid, true);
            } else if (len >= 4u && pdu[2] == LMP_ESCAPE_4 && pdu[3] == LMP_EXT_REMOVE_ESCO_LINK_REQ &&
                       sync_st(lmp) == BTC_SYNC_REMOVING) {
                sync_gone(lmp, 0x16u /* Connection Terminated by Local Host */);
            }
            break;
        case LMP_EXT_NOT_ACCEPTED: {
            /* local change, voice: our eSCO request refused, or its removal (removed all the same) */
            if (len >= 5u && pdu[2] == LMP_ESCAPE_4 && pdu[3] == LMP_EXT_ESCO_LINK_REQ &&
                sync_st(lmp) == BTC_SYNC_ASKED && lmp->sync.esco && lmp->sync_tid == tid) {
                sync_outcome(lmp, pdu[4]);
                break;
            }
            if (len >= 5u && pdu[2] == LMP_ESCAPE_4 && pdu[3] == LMP_EXT_REMOVE_ESCO_LINK_REQ &&
                sync_st(lmp) == BTC_SYNC_REMOVING) {
                sync_gone(lmp, 0x16u);
                break;
            }
            if (len >= 5u && pdu[2] == LMP_ESCAPE_4 && pdu[3] == LMP_EXT_PAUSE_ENCRYPTION_REQ) {
                ep_on_pause_refused(lmp, pdu[4]); /* local change */
                break;
            }
#if SOFTBR_WITH_SECURE_CONNECTIONS
            if (len >= 5u && pdu[2] == LMP_ESCAPE_4 && pdu[3] == LMP_EXT_FEATURES_REQ && lmp->sc_pages != 0u) {
                pages_answered(lmp, (uint8_t)(lmp->sc_pages & 1u ? 1u : 2u)); /* no such page: no Secure Connections */
                break;
            }
#endif
            /* [escape | TID][not_accepted_ext][escape opcode][extended opcode][error]. Only a refusal of our pairing
             * request matters here; it used to be dropped, and the setup then waited for a peer that had nothing
             * more to say until the host gave up.
             * Sony WH-1000XM3 (2026-11-15): error 0x24, LMP PDU not allowed, to the request sent right after
             * LMP_host_connection_req was accepted - before the headphones had asked for our features, which they
             * do after LMP_setup_complete. So that one is sent again a little later; any other reason (0x18: the
             * peer does not allow pairing now) ends the setup with it. */
            if (len >= 5u && pdu[2] == LMP_ESCAPE_4 && pdu[3] == LMP_EXT_IO_CAPABILITY_REQ && lmp->ssp_active &&
                lmp->ssp_we_initiated && !lmp->tx_encap_hdr_sent && !lmp->setup_finished) {
                if (pdu[4] == 0x23u && is_periph(lmp)) {
                    break; /* local change: the central asks us at the same time, and goes first (4.2.7.1.1) */
                }
                if (pdu[4] == 0x24u && lmp->iocap_retries < BTC_LMP_IOCAP_RETRIES) {
                    lmp->iocap_retries++;
                    lmp->iocap_retry_in = BTC_LMP_IOCAP_RETRY_TICKS;
                } else {
                    pair_failed(lmp, pdu[4]);
                }
            }
            break;
        }
        default:
            tx_not_accepted_ext(lmp, LMP_ESCAPE_4, ext_op, ext_known(ext_op) ? 0x1Au : 0x19u, tid); /* local change */
            break;
        }
        return;
    }

    /* ---- Standard 7-bit LMP Opcodes ---- */
    switch (opcode) {
    case LMP_VERSION_REQ: {
        uint8_t res[6] = { (uint8_t)((LMP_VERSION_RES << 1) | tid), 0x09u, 0xE5u, 0x02u, 0x50u, 0x01u };
        tx_pdu(lmp, res, 6u);
        break;
    }
    case LMP_VERSION_RES:
        break;

    case LMP_FEATURES_REQ: {
        if (len >= 9u) {
            lmp->peer_role_switch = (pdu[1] & 0x20u) != 0u; /* local change */
            peer_voice_features(lmp, &pdu[1]);               /* local change, voice */
            lmp->peer_feat_rcvd = true;
            lmp->peer_afh_slave = (pdu[5] & 0x08u) != 0u;
            lmp->peer_ssp_ctrl  = (pdu[7] & 0x08u) != 0u;
        }
        uint8_t res[9];
        res[0] = (uint8_t)((LMP_FEATURES_RES << 1) | tid);
        local_features0(lmp, &res[1]);
        tx_pdu(lmp, res, 9u);
        break;
    }
    case LMP_FEATURES_RES: {
        if (len < 9u) break;
        lmp->peer_feat_rcvd = true;
        lmp->peer_role_switch = (pdu[1] & 0x20u) != 0u; /* local change */
        peer_voice_features(lmp, &pdu[1]);               /* local change, voice */
        lmp->peer_afh_slave = (pdu[5] & 0x08u) != 0u;
        lmp->peer_ssp_ctrl  = (pdu[7] & 0x08u) != 0u;
        bool has_ext        = (pdu[8] & 0x80u) != 0u;

        if (lmp->goal != BTC_LMP_GOAL_CONNECT) {
            break;
        }
#if SOFTBR_WITH_SECURE_CONNECTIONS
        if (is_periph(lmp) && has_ext && (!sc_ours(lmp) || lmp->sc_page_1)) {
            break; /* local change: nothing of it matters to us, or the central has shown it with a question of its own */
        }
        lmp->sc_pages |= (uint8_t)(has_ext ? 1u : 0u);
#else
        if (is_periph(lmp)) {
            break;
        }
#endif
        if (has_ext) {
            tx_features_ext(lmp, LMP_EXT_FEATURES_REQ, 1u, my_init_tid(lmp));
        } else {
            features_known(lmp);
        }
        break;
    }

    case LMP_NAME_REQ: {
        uint8_t offset = (len >= 2u) ? pdu[1] : 0u;
        size_t total = strlen(lmp->local_name);
        if (total > 62u) total = 62u;
        uint8_t res[17];
        memset(res, 0, sizeof(res));
        res[0] = (uint8_t)((LMP_NAME_RES << 1) | tid);
        res[1] = offset;
        res[2] = (uint8_t)total;
        if (offset < total) {
            size_t rem = total - offset;
            if (rem > 14u) rem = 14u;
            memcpy(&res[3], &lmp->local_name[offset], rem);
        }
        tx_pdu(lmp, res, 17u);
        break;
    }

    case LMP_NAME_RES: {
        if (len < 17u) break;
        uint8_t offset = pdu[1];
        if (!lmp->name_asked || offset != lmp->name_off) {
            break; /* local change: not asked for */
        }
        if (is_periph(lmp) && lmp->ops.peripheral_encryption && !lmp->encrypted) {
            break; /* local change: asked for once encryption was on (LMP_start_encryption_req), so not from the peer */
        }
        lmp->name_asked = false;
        uint8_t total  = pdu[2];
        if (total > sizeof(lmp->remote_name) - 1u) {
            total = (uint8_t)(sizeof(lmp->remote_name) - 1u);
        }
        lmp->remote_name_total = total;
        if (offset < sizeof(lmp->remote_name) - 1u) {
            size_t max_copy = (sizeof(lmp->remote_name) - 1u) - offset;
            if (max_copy > 14u) max_copy = 14u;
            memcpy(&lmp->remote_name[offset], &pdu[3], max_copy);
            lmp->remote_name[sizeof(lmp->remote_name) - 1u] = '\0';
        }
        uint8_t next_off = (uint8_t)(offset + 14u);
        if (next_off < total && next_off < 56u) {
            ask_name(lmp, next_off);
        } else {
            if (total < sizeof(lmp->remote_name)) {
                lmp->remote_name[total] = '\0';
            }
            lmp->remote_name_done = true;
            if (lmp->ops.on_remote_name && lmp->remote_name[0] != '\0') {
                lmp->ops.on_remote_name(lmp->ops.ctx, lmp->remote_name);
            }
            if (lmp->goal == BTC_LMP_GOAL_NAME_ONLY) {
                finish_setup(lmp, true, 0u);
            }
        }
        break;
    }

    case LMP_SWITCH_REQ: {
        /* Local change: accepted when the controller can switch and encryption is off (the peer stops it first, Part B
         * 8.6.5); else refused with 0x21 Role Change Not Allowed, as upstream always did. A request of the peripheral
         * that meets ours as the central loses (0x23, Transaction Collision); ours as the peripheral gives way. Not "if
         * the physical link is in Sniff ... mode" (Part B 8.6.5): the instant would pass before that is left. */
        if (len < 5u || !switch_ok(lmp) || !lmp->ops.role_switch || lmp->encrypted || sn_st(lmp) != BTC_SN_OFF ||
            sw_st(lmp) == BTC_SW_STOP_ENC || sw_st(lmp) == BTC_SW_AGREED) {
            tx_not_accepted(lmp, LMP_SWITCH_REQ, 0x21u, tid);
            break;
        }
        if (sw_st(lmp) == BTC_SW_REQ_SENT && !is_periph(lmp)) {
            tx_not_accepted(lmp, LMP_SWITCH_REQ, 0x23u, tid);
            break;
        }
        if (!lmp->setup_finished) {
            tx_not_accepted(lmp, LMP_SWITCH_REQ, 0x21u, tid); /* local change: the setup is the central's to lead */
            break;
        }
        if (lmp->ep_state == BTC_EP_RESUMING || keys_busy(lmp)) {
            tx_not_accepted(lmp, LMP_SWITCH_REQ, 0x2Au, tid); /* local change: encryption is on its way back, or a key */
            break;
        }
        if (sync_st(lmp) != BTC_SYNC_IDLE) {
            /* local change, voice: the engine keeps no reserved slots through a switch */
            tx_not_accepted(lmp, LMP_SWITCH_REQ, sync_st(lmp) == BTC_SYNC_ON ? 0x21u : 0x2Au, tid);
            break;
        }
        const uint32_t inst27 = (uint32_t)pdu[1] | ((uint32_t)pdu[2] << 8) | ((uint32_t)pdu[3] << 16) |
                                ((uint32_t)pdu[4] << 24);
        if (is_periph(lmp) && lmp->ops.send_slot_offset) {
            lmp->ops.send_slot_offset(lmp->ops.ctx, tid); /* "LMP_slot_offset ... before LMP_accepted" */
        }
        tx_accepted(lmp, LMP_SWITCH_REQ, tid);
        lmp->sw_state = BTC_SW_AGREED;
        lmp->ops.role_switch(lmp->ops.ctx, inst27, lmp->peer_slot_offset);
        break;
    }

    case LMP_SNIFF_REQ:
        if (!sniff_on(lmp)) { /* as upstream always did */
            tx_not_accepted(lmp, LMP_SNIFF_REQ, 0x1Au, tid);
        } else {
            sniff_on_req(lmp, pdu, len, tid); /* local change */
        }
        break;
    case LMP_UNSNIFF_REQ:
        if (!sniff_on(lmp)) {
            tx_not_accepted(lmp, LMP_UNSNIFF_REQ, 0x1Au, tid);
        } else {
            sniff_on_unsniff(lmp, tid); /* local change */
        }
        break;

    case LMP_MAX_SLOT:
        if (len >= 2u) {
            peer_max_slots(lmp, pdu[1], 0u, 0u);
        }
        break;

    case LMP_MAX_SLOT_REQ: {
        uint8_t req_slots = (len >= 2u) ? pdu[1] : 1u;
        /* local change: as the peripheral, up to what our radio can take of this central (the ESP32-C6 receives to the
         * end of a length that the central's sync word decides) */
        if (req_slots <= 1u || (is_periph(lmp) && req_slots <= rx_slots(lmp, true))) {
            tx_accepted(lmp, LMP_MAX_SLOT_REQ, tid);
        } else if (central_takes_3(lmp) && req_slots <= 3u) {
            /* local change: as the central, what central_rx_slots allows, the controller told first */
            if (lmp->ops.on_rx_slots) {
                lmp->ops.on_rx_slots(lmp->ops.ctx, 3u);
            }
            tx_accepted(lmp, LMP_MAX_SLOT_REQ, tid);
        } else {
            /* Refused, but not at once: see btc_lmp_on_tick. */
            lmp->peer_slot_req_waiting = true;
            lmp->peer_slot_req_tid     = tid;
        }
        break;
    }

    /* Power control (Core Spec Vol 2 Part C 4.1.3): the transmit power is fixed, and a device that cannot follow
     * a request says so with LMP_max_power or LMP_min_power. */
    case LMP_INCR_POWER_REQ:
        tx_simple(lmp, LMP_MAX_POWER, tid);
        break;

    case LMP_DECR_POWER_REQ:
        tx_simple(lmp, LMP_MIN_POWER, tid);
        break;

    /* The peer's word on its own power or on the packet types it would like: nothing to answer. */
    case LMP_MAX_POWER:
    case LMP_MIN_POWER:
    case LMP_AUTO_RATE:
    case LMP_PREFERRED_RATE:
        break;

    case LMP_HOST_CONNECTION_REQ:
        tx_accepted(lmp, LMP_HOST_CONNECTION_REQ, tid);
        lmp->host_conn_accepted = true; /* local change: on the peripheral, what we accepted */
        break;

    case LMP_SETUP_COMPLETE:
        send_setup_complete(lmp);
        lmp->peer_setup_complete = true;
        if (lmp->setup_wait != 0u && !keys_busy(lmp)) {
            start_auth_or_pairing_if_ready(lmp); /* local change: see host_connected */
        }
        if (is_periph(lmp) && lmp->ops.peripheral_encryption && lmp->encrypted) {
            finish_setup(lmp, true, 0u); /* local change: the central's setup is done, and with it ours */
        }
        break;

    case LMP_CLKOFFSET_REQ: {
        uint8_t res[3] = { (uint8_t)((LMP_CLKOFFSET_RES << 1) | tid), 0u, 0u };
        tx_pdu(lmp, res, 3u);
        break;
    }

    case LMP_TIMING_ACCURACY_REQ: {
        uint8_t res[3] = { (uint8_t)((LMP_TIMING_ACCURACY_RES << 1) | tid), 20u, 10u };
        tx_pdu(lmp, res, 3u);
        break;
    }

    case LMP_SLOT_OFFSET:
        /* local change: the peripheral's slot offset, for a switch it asks for or accepts next */
        if (len >= 3u) {
            lmp->peer_slot_offset = (uint16_t)(pdu[1] | (pdu[2] << 8));
        }
        break;

    case LMP_SUPERVISION_TIMEOUT:
        /* local change: only the central says it */
        if (len >= 3u && is_periph(lmp)) {
            lmp->lsto_told = true;
            supervision(lmp, (uint16_t)(pdu[1] | (pdu[2] << 8)));
            sniff_check(lmp);
        }
        break;
    case LMP_SET_AFH:
        break;

    case LMP_QUALITY_OF_SERVICE:
        break; /* local change: the central's poll interval; we listen in every slot of the central anyway */
    case LMP_QUALITY_OF_SERVICE_REQ:
        /* local change: [poll interval 2][broadcast repetitions]. As the peripheral any interval is right; as the central
         * one that the engine keeps (it polls an idle link every BTC_LMP_POLL_SLOTS). We send no broadcasts. */
        if (len < 4u) {
            tx_not_accepted(lmp, opcode, 0x1Eu /* Invalid LMP Parameters */, tid);
        } else if (is_periph(lmp) || (uint16_t)(pdu[1] | (pdu[2] << 8)) >= BTC_LMP_POLL_SLOTS) {
            tx_accepted(lmp, opcode, tid);
        } else {
            tx_not_accepted(lmp, opcode, 0x2Cu /* QoS Unacceptable Parameter */, tid);
        }
        break;

    case LMP_TEST_ACTIVATE: /* local change: test mode is never enabled here */
    case LMP_TEST_CONTROL:
        tx_not_accepted(lmp, opcode, 0x24u /* LMP PDU Not Allowed */, tid);
        break;

    case LMP_PAGE_MODE_REQ:
    case LMP_PAGE_SCAN_MODE_REQ:
        tx_accepted(lmp, opcode, tid);
        break;

    case LMP_SCO_LINK_REQ: {
        /* local change, voice: [handle][timing control flags][Dsco][Tsco][SCO packet][air mode] */
        if (len < 7u) {
            tx_not_accepted(lmp, opcode, 0x1Eu, tid);
            break;
        }
        if (!is_periph(lmp) && sn_st(lmp) != BTC_SN_OFF) { /* local change: Active mode first */
            if (!sniff_holds(lmp, pdu, len)) {
                sync_refuse(lmp, false, 0x2Au, tid);
            }
            break;
        }
        btc_lmp_sync_t p = {};
        p.handle   = pdu[1];
        p.init2    = (pdu[2] & 0x02u) != 0u;
        p.d_slots  = pdu[3];
        p.t_slots  = pdu[4];
        p.len      = 30u;
        p.air_mode = pdu[6];
        sync_on_req(lmp, &p, tid, pdu[5], pdu[5], 30u, 30u);
        break;
    }
    case LMP_REMOVE_SCO_LINK_REQ:
        if (len < 3u) {
            break;
        }
        sync_on_remove(lmp, false, pdu[1], pdu[2], tid); /* local change, voice */
        break;

    case LMP_DETACH: {
        uint8_t err = (len >= 2u) ? pdu[1] : 0x13u;
        finish_setup(lmp, false, err);
        break;
    }

    /* ---- Authentication & Legacy PIN ---- */
    case LMP_AU_RAND: {
        if (len < 17u) break;
        on_au_rand(lmp, &pdu[1], tid);
        break;
    }

    case LMP_SRES: {
#if SOFTBR_WITH_SECURE_CONNECTIONS
        if (len >= 5u && sc_link(lmp)) {
            sa_on_sres(lmp, &pdu[1], tid);
            break;
        }
#endif
        if (len < 5u || !lmp->waiting_sres) break;
        lmp->waiting_sres = false;
        if (memcmp(&pdu[1], lmp->expected_sres, 4u) == 0) {
            memcpy(lmp->latest_aco, lmp->pending_aco, 12u);
            lmp->has_aco = true;
            lmp->authenticated = true;
            encrypt_next(lmp); /* local change */
        } else {
            /* Stale Link Key: clear and fall back to fresh pairing! */
            key_is_stale(lmp);
        }
        break;
    }

    case LMP_IN_RAND: {
        if (len < 17u) break;
        if (SOFTBR_WITH_PIN == 0 || !pairing_allowed(lmp) || oob_of_peer(lmp) || level(lmp) != BTC_LEVEL_ANY ||
            (lmp->setup_finished && !lmp->setup_ok)) {
            tx_not_accepted(lmp, LMP_IN_RAND, 0x18u /* Pairing Not Allowed */, tid);
            break; /* local change; the last: a pairing has failed, and the link with it */
        }
        /* Local change: not in the middle of a simple pairing, whose number the user may be comparing, and not instead of
         * one: a PIN is for a device from before 2.1. On a link we opened nobody is asked about it, so there it also waits
         * until the peer has said what it is: before that anybody could have the easy way. */
        const bool told = lmp->peer_feat_rcvd && (!lmp->peer_ssp_ctrl || lmp->peer_ext_feat_rcvd);
        if (lmp->ssp_active || iocap_waits(lmp) || (lmp->peer_ssp_ctrl && lmp->peer_ssp_host) || (!lmp->peer_opened && !told) ||
            key_kept(lmp)) {
            tx_not_accepted(lmp, LMP_IN_RAND, 0x24u /* LMP PDU not allowed */, tid);
            break;
        }
        /* Peer sent LMP_in_rand -> we are Responder -> E22 uses our local BD_ADDR */
        br_crypto_e22((const uint8_t *)lmp->pin_code, lmp->pin_len, &pdu[1], lmp->local_bdaddr, lmp->k_init);
        if (confirm_mode(lmp) != BTC_CONFIRM_NONE && lmp->peer_opened) {
            /* local change: a PIN that is the same for everybody proves nothing: the user is asked here as well */
            if (lmp->pair_answer == BTC_ANSWER_NO) {
                tx_not_accepted(lmp, LMP_IN_RAND, 0x06u, tid);
                break;
            }
            const bool asked = lmp->pin_held;
            lmp->legacy_active = false;
            lmp->pin_held   = true;
            lmp->pin_tid    = tid;
            if (!asked) {
                pair_done(lmp, false);
                pair_ask(lmp, BTC_PAIR_ASK, 0u);
            }
            break;
        }
        pin_accept(lmp, tid);
        break;
    }

    case LMP_COMB_KEY: {
        if (len < 17u || !pin_active(lmp)) break;
        if (!lmp->comb_sent) {
            send_comb_key(lmp);
        }
        uint8_t peer_rand[16], comb_kb[16];
        for (int i = 0; i < 16; i++) {
            peer_rand[i] = (uint8_t)(pdu[1 + i] ^ lmp->k_init[i]);
        }
        br_crypto_e21(peer_rand, lmp->peer_bdaddr, comb_kb);
        for (int i = 0; i < 16; i++) {
            lmp->link_key[i] = (uint8_t)(lmp->comb_ka_local[i] ^ comb_kb[i]);
        }
        lmp->has_link_key = true;
        btc_lmp_set_key_secure(lmp, false); /* local change */
        key_is_new(lmp);
        key_was_checked(lmp, false);
        lmp->legacy_active = false;
        pair_wipe(lmp); /* local change */
        if (lmp->ops.on_link_key) {
            lmp->ops.on_link_key(lmp->ops.ctx, lmp->peer_bdaddr, lmp->link_key);
        }
        pair_done(lmp, true); /* local change */
        if (!is_periph(lmp)) {
            start_au_rand_challenge(lmp);
        }
        break;
    }

    /* ---- Encryption Negotiation ---- */
    case LMP_ENCRYPTION_MODE_REQ: {
        uint8_t mode = (len >= 2u) ? pdu[1] : 1u;
        if (mode == 0u && sync_st(lmp) != BTC_SYNC_IDLE) {
            /* local change: not during a call (Encryption Mode Not Acceptable) */
            tx_not_accepted(lmp, LMP_ENCRYPTION_MODE_REQ, 0x25u, tid);
        } else if (mode == 0u && sc_link(lmp)) {
            tx_not_accepted(lmp, LMP_ENCRYPTION_MODE_REQ, 0x25u, tid); /* local change: "shall not be allowed" */
        } else if (mode != 0u && mode <= 2u && enc_refusal(lmp) != 0u) {
            tx_not_accepted(lmp, LMP_ENCRYPTION_MODE_REQ, enc_refusal(lmp), tid); /* local change */
        } else if (mode <= 2u) {
            tx_accepted(lmp, LMP_ENCRYPTION_MODE_REQ, tid);
#if SOFTBR_WITH_SECURE_CONNECTIONS
            lmp->sc_enc_agreed = mode != 0u && !lmp->encrypted; /* local change */
#endif
            if (mode == 0u && lmp->ep_state == BTC_EP_STOPPING) {
                break; /* local change: asked for again, and on its way: its time is not */
            }
            if (mode == 0u && lmp->encrypted) { /* local change; both may have asked at once */
                lmp->ep_ours   = lmp->ep_ours && lmp->ep_state == BTC_EP_ASKED;
                lmp->ep_paused = false;
                ep_enter(lmp, BTC_EP_STOPPING);
            }
            /* local change: as the central the rest is ours (4.2.5.1, 4.2.5.4): stop it, or the key size and the start */
            if (!is_periph(lmp) && mode == 0u && lmp->encrypted && lmp->ops.stop_encryption) {
                lmp->ops.stop_encryption(lmp->ops.ctx);
            } else if (!is_periph(lmp) && mode != 0u && lmp->has_link_key) {
                lmp->enc_started  = true;
                lmp->enc_tid      = tid;
                lmp->enc_wait     = 0u; /* ours is not needed any more */
                lmp->enc_retry_in = 0u;
                if (lmp->ep_state == BTC_EP_PAUSED) {
                    ep_enter(lmp, BTC_EP_RESUMING); /* no role switch from here on */
                }
                tx_key_size(lmp);
            }
        } else {
            tx_not_accepted(lmp, LMP_ENCRYPTION_MODE_REQ, 0x20u, tid);
        }
        break;
    }

    case LMP_ENCRYPTION_KEY_SIZE_REQ: {
        /* local change: no key below BTC_LMP_ENC_KEY_MIN bytes (upstream took 1: a peer, or someone who changes the
         * negotiation on the air, then has a key that can be guessed); a link we set up ends there, unencrypted audio
         * is not an answer to it. As the central an accepted counter-proposal is followed by the start (4.2.5.2). */
        const uint8_t ksz = (len >= 2u) ? pdu[1] : 0u;
        if (lmp->encrypted || lmp->enc_settled || (lmp->ep_paused && lmp->ep_state != BTC_EP_OFF)) {
            /* local change: the size is settled; in clear, as this comes then, it could be anyone's */
            tx_not_accepted(lmp, LMP_ENCRYPTION_KEY_SIZE_REQ, 0x24u, tid);
            break;
        }
        if (ksz >= (sc_link(lmp) ? 16u : BTC_LMP_ENC_KEY_MIN) && ksz <= 16u) { /* local change: nobody with AES has less */
            lmp->enc_key_size = ksz;
            tx_accepted(lmp, LMP_ENCRYPTION_KEY_SIZE_REQ, tid);
            if (!is_periph(lmp) && lmp->enc_started && !lmp->encrypted && lmp->has_link_key) {
                send_start_enc_to_controller(lmp);
            }
        } else {
            tx_not_accepted(lmp, LMP_ENCRYPTION_KEY_SIZE_REQ, 0x20u, tid);
            finish_setup(lmp, false, 0x2Fu /* Insufficient Security */);
            lmp->setup_ok = false; /* after a role switch the setup was finished before: see btc_lmp_link_useless */
        }
        break;
    }

    case LMP_START_ENCRYPTION_REQ: {
        if (len < 17u) break;
        if (!is_periph(lmp) || !lmp->has_link_key) {
            /* local change: the central starts it, with a key both have; upstream took a key of zeros */
            tx_not_accepted(lmp, LMP_START_ENCRYPTION_REQ, is_periph(lmp) ? 0x06u : 0x24u, tid);
            break;
        }
        if (lmp->encrypted || lmp->enc_settled || lmp->link_over) {
            tx_not_accepted(lmp, LMP_START_ENCRYPTION_REQ, 0x24u, tid); /* local change: one at a time */
            break;
        }
        if (!key_usable(lmp)) {
            tx_not_accepted(lmp, LMP_START_ENCRYPTION_REQ, 0x05u, tid); /* local change: no key for E0 is made of this one */
            break;
        }
        if (!lmp->has_aco && !sc_link(lmp)) {
            tx_not_accepted(lmp, LMP_START_ENCRYPTION_REQ, 0x24u, tid); /* local change: see enc_too_early */
            break;
        }
#if SOFTBR_WITH_SECURE_CONNECTIONS
        lmp->sc_settled = true; /* pages that come later do not change the cipher any more */
        if (sc_link(lmp)) {
            /* nobody has shown that they have the key, or its size was settled before we knew that it is for AES */
            if (!lmp->sc_aco_ok || lmp->enc_key_size != 16u || !lmp->ops.peripheral_encryption_aes) {
                tx_not_accepted(lmp, LMP_START_ENCRYPTION_REQ, 0x24u, tid);
                break;
            }
            uint8_t key[16], iv[8];
            sc_key(lmp, key, iv);
            lmp->kc_again = memcmp(key, lmp->last_kc_prime, 16u) == 0 && memcmp(iv, lmp->sc_iv, 8u) == 0;
            memcpy(lmp->last_kc_prime, key, 16u);
            memcpy(lmp->sc_iv, iv, 8u);
            lmp->enc_settled = true;
            lmp->ops.peripheral_encryption_aes(lmp->ops.ctx, key, iv); /* before the accepted */
            tx_accepted(lmp, LMP_START_ENCRYPTION_REQ, tid);
            ask_name(lmp, 0u); /* as below */
            break;
        }
#endif
        uint8_t cof[12];
        if (lmp->has_aco) {
            memcpy(cof, lmp->latest_aco, 12u);
        } else {
            const uint8_t *resp_bd = is_periph(lmp) ? lmp->local_bdaddr : lmp->peer_bdaddr;
            memcpy(&cof[0], resp_bd, 6u);
            memcpy(&cof[6], resp_bd, 6u);
        }
        uint8_t kc[16];
        br_crypto_e3(lmp->link_key, &pdu[1], cof, kc);
        /* Local change: a central that sends the EN_RAND it sent before gets no refusal (4.2.5.6), but the cipher's clock
         * comes round for that key all the same (4.2.5.8) */
        uint8_t kc_prime[16];
        br_crypto_kc_prime(kc, lmp->enc_key_size, kc_prime);
        lmp->kc_again = memcmp(kc_prime, lmp->last_kc_prime, 16u) == 0;
        memcpy(lmp->last_kc_prime, kc_prime, 16u);
        if (is_periph(lmp) && lmp->ops.peripheral_encryption) {
            lmp->enc_settled = true;
            lmp->ops.peripheral_encryption(lmp->ops.ctx, true, lmp->last_kc_prime); /* before the accepted */
        }
        tx_accepted(lmp, LMP_START_ENCRYPTION_REQ, tid);
        /* Local change: that the central asks for encryption does not show that it has the key: a device with only the
         * address of a paired one can ask too, and go on in clear. The controller reports the link encrypted when
         * something of the central has come through the cipher (br_slave.c, enc_tentative); a question that every
         * device answers sees to it that something does. */
        if (!is_periph(lmp) || !lmp->ops.peripheral_encryption) {
            lmp->encrypted = true;
        } else {
            ask_name(lmp, 0u); /* also when it is known: this one may be asked again, LMP_version_req may not */
        }
        break;
    }

    case LMP_STOP_ENCRYPTION_REQ:
        if (!is_periph(lmp) || (lmp->ep_state != BTC_EP_STOPPING && lmp->ep_state != BTC_EP_ASKED)) {
            /* local change: the central's to send (4.2.5.4, 4.2.5.5), after one of us asked for it: only then are the
             * user's frames held back */
            tx_not_accepted(lmp, LMP_STOP_ENCRYPTION_REQ, 0x24u, tid);
            break;
        }
        lmp->encrypted = false;
        if (is_periph(lmp) && lmp->ops.peripheral_encryption) {
            lmp->ops.peripheral_encryption(lmp->ops.ctx, false, NULL);
        }
        tx_accepted(lmp, LMP_STOP_ENCRYPTION_REQ, tid);
        ep_is_off(lmp); /* local change */
        break;

    /* ---- Secure Simple Pairing (SSP P-192 ECDH) ---- */
    case LMP_ENCAPSULATED_HEADER: {
        if (len < 4u || !lmp->ssp_active) break;
        if (lmp->peer_pk_rcvd || (lmp->ssp_we_initiated && !lmp->local_pk_sent)) {
            /* local change: one key a pairing, the initiator's first (4.2.7.2). Upstream took another over the first, for
             * the commitments and the number of a numeric comparison but not for the shared secret, which was made with
             * the first. */
            tx_not_accepted(lmp, LMP_ENCAPSULATED_HEADER, 0x24u /* LMP PDU not allowed */, tid);
            break;
        }
        if (pdu[1] == 1u && pdu[2] == (ssp_p256(lmp) ? 2u : 1u) && pdu[3] == 2u * pk_w(lmp)) {
            lmp->rx_encap_hdr   = true;
            lmp->rx_encap_bytes = 0u;
            tx_accepted(lmp, LMP_ENCAPSULATED_HEADER, tid);
        } else {
            tx_not_accepted(lmp, LMP_ENCAPSULATED_HEADER, 0x20u, tid);
        }
        break;
    }

    case LMP_ENCAPSULATED_PAYLOAD: {
        if (len < 17u || !lmp->ssp_active) break;
        if (!lmp->rx_encap_hdr) {
            tx_not_accepted(lmp, LMP_ENCAPSULATED_PAYLOAD, 0x24u, tid); /* local change: nothing was announced */
            break;
        }
        memcpy(&lmp->peer_pk_le[lmp->rx_encap_bytes], &pdu[1], 16u);
        lmp->rx_encap_bytes = (uint8_t)(lmp->rx_encap_bytes + 16u);
        if (lmp->rx_encap_bytes < 2u * pk_w(lmp)) {
            tx_accepted(lmp, LMP_ENCAPSULATED_PAYLOAD, tid);
        } else {
            lmp->rx_encap_hdr = false;
            lmp->peer_pk_rcvd = true;
            if (!ssp_secret(lmp)) {
                /* local change: no point of the curve, or our own: said so (4.2.7.4.1) */
                tx_not_accepted(lmp, LMP_ENCAPSULATED_PAYLOAD, 0x05u /* Authentication Failure */, tid);
                pair_failed(lmp, 0x05u);
                break;
            }
            tx_accepted(lmp, LMP_ENCAPSULATED_PAYLOAD, tid);
            lmp->dhkey_ready = true;
            if (!lmp->ssp_we_initiated && !lmp->local_pk_sent) {
                /* SSP Responder now sends its public key */
                send_encap_pubkey_header(lmp);
            } else if (lmp->ssp_we_initiated && passkey_entry(lmp)) {
                passkey_begin(lmp); /* local change */
            } else if (lmp->ssp_we_initiated && oob_entry(lmp)) {
                send_pairing_number(lmp); /* local change: the commitments went the other way (4.2.7.3.5) */
            }
        }
        break;
    }

    /* Local change: each of the next three only at its place (upstream took them in any order: a nonce without the
     * commitment to it, or a second commitment made with our nonce known). A numeric comparison is worth no more than
     * that order. */
    case LMP_SIMPLE_PAIRING_CONFIRM: {
        if (len < 17u || !lmp->ssp_active) break;
        const bool passkey = passkey_entry(lmp);
        if (!lmp->dhkey_ready || !lmp->local_pk_sent || lmp->peer_confirm_rcvd || lmp->dhkey_check_sent || oob_entry(lmp) ||
            (passkey ? lmp->passkey_round >= 20u || lmp->pair_answer == BTC_ANSWER_NONE ||
                       (lmp->ssp_we_initiated && passkey_awaited(lmp)) /* ours is not out */
                     : !lmp->ssp_we_initiated)) {
            tx_not_accepted(lmp, LMP_SIMPLE_PAIRING_CONFIRM, 0x24u, tid);
            break;
        }
        if (passkey && lmp->pair_answer == BTC_ANSWER_NO) {
            tx_not_accepted(lmp, LMP_SIMPLE_PAIRING_CONFIRM, 0x05u, tid);
            pair_failed(lmp, 0x05u);
            break;
        }
        memcpy(lmp->peer_confirm_le, &pdu[1], 16u);
        lmp->peer_confirm_rcvd = true;
        lmp->pair_ticks = 0u;
        if (lmp->ssp_we_initiated) {
            /* the responder is bound to its nonce: ours can go out */
            send_pairing_number(lmp);
        } else if (passkey && passkey_awaited(lmp)) {
            lmp->confirm_held = true; /* ours goes with Enter */
            lmp->confirm_tid  = tid;
        } else {
            send_pairing_confirm(lmp, tid);
        }
        break;
    }

    case LMP_SIMPLE_PAIRING_NUMBER: {
        if (len < 17u || !lmp->ssp_active) break;
        const bool passkey = passkey_entry(lmp);
        /* The initiator has sent its nonce before; the responder its commitment, in a numeric comparison with its key */
        if (!lmp->dhkey_ready || !lmp->local_pk_sent || lmp->peer_nonce_rcvd ||
            (lmp->ssp_we_initiated ? !lmp->local_nonce_sent : passkey && (!lmp->peer_confirm_rcvd || lmp->confirm_held))) {
            tx_not_accepted(lmp, LMP_SIMPLE_PAIRING_NUMBER, 0x24u, tid);
            break;
        }
        memcpy(lmp->peer_nonce_le, &pdu[1], 16u);
        lmp->peer_nonce_rcvd = true;
        if (!commitment_holds(lmp)) {
            tx_not_accepted(lmp, LMP_SIMPLE_PAIRING_NUMBER, 0x05u /* Authentication Failure */, tid);
            pair_failed(lmp, 0x05u);
            break;
        }
        tx_accepted(lmp, LMP_SIMPLE_PAIRING_NUMBER, tid);
        if (!lmp->ssp_we_initiated) {
            send_pairing_number(lmp);
            if (passkey) {
                break; /* the round ends with the initiator's LMP_accepted */
            }
        } else if (passkey) {
            passkey_next(lmp);
            break;
        }
        if (user_agrees(lmp) && lmp->ssp_we_initiated && lmp->ssp_active && !lmp->dhkey_check_sent) {
            send_dhkey_check(lmp);
        }
        break;
    }

    case LMP_DHKEY_CHECK: {
        if (len < 17u || !lmp->ssp_active) break;
        const bool due = lmp->dhkey_ready && lmp->peer_nonce_rcvd && lmp->local_nonce_sent &&
                         (!passkey_entry(lmp) || lmp->passkey_round >= 20u) &&
                         (lmp->ssp_we_initiated ? lmp->dhkey_check_sent : !lmp->dhkey_check_sent && !lmp->dhkey_held);
        if (!due) {
            tx_not_accepted(lmp, LMP_DHKEY_CHECK, 0x24u, tid);
            break;
        }
        /* the peer's: f3(DHKey, its nonce, ours, R, its IO capability, its address, ours) */
        uint8_t r[16], e[16];
        ssp_r(lmp, false, r);
        br_ssp_f3(lmp->dhkey_le, pk_w(lmp), lmp->peer_nonce_le, lmp->local_nonce_le, r, lmp->peer_iocap, lmp->peer_bdaddr,
                  lmp->local_bdaddr, e);
        if (memcmp(e, &pdu[1], 16u) != 0 || lmp->pair_answer == BTC_ANSWER_NO) {
            tx_not_accepted(lmp, LMP_DHKEY_CHECK, 0x05u, tid);
            pair_failed(lmp, 0x05u);
            break;
        }
        if (lmp->ssp_we_initiated) {
            tx_accepted(lmp, LMP_DHKEY_CHECK, tid);
            derive_ssp_link_key(lmp);
            if (!is_periph(lmp)) {
                start_au_rand_challenge(lmp);
            }
        } else if (user_agrees(lmp)) {
            answer_dhkey_check(lmp, tid);
        } else {
            lmp->dhkey_held = true; /* until the user has answered */
            lmp->dhkey_tid  = tid;
        }
        break;
    }

    /* ---- LMP_accepted / LMP_not_accepted ---- */
    case LMP_ACCEPTED: {
        if (len < 2u) break;
        uint8_t acc_op = pdu[1];
        switch (acc_op) {
        case LMP_MAX_SLOT_REQ:
            peer_max_slots(lmp, 3u, 1u, 0u);
            /* Sound trial 10: right after this LMP_accepted the speaker's packets came in with a bad CRC, 50 a
             * second, for as long as the setup waited. What we may send says nothing about what it may send. */
            tx_max_slot_1(lmp);
            break;
        case LMP_HOST_CONNECTION_REQ:
            lmp->host_conn_accepted = true;
            if (lmp->encrypted) {
                finish_setup(lmp, true, 0u);
            } else {
                host_connected(lmp); /* local change */
            }
            break;
        case LMP_IN_RAND:
            if (pin_active(lmp) && lmp->legacy_we_initiated) {
                send_comb_key(lmp);
            }
            break;
        case LMP_ENCRYPTION_MODE_REQ: {
            if (lmp->ep_off_asked) {
                /* local change: our request for no encryption; the central stops it (ours, or the peer's
                 * LMP_stop_encryption_req). When both asked at once it is off already, and this must not count as the
                 * answer to our request to have it on again. */
                lmp->ep_off_asked = false;
                if (lmp->ep_state == BTC_EP_ASKED && !is_periph(lmp) && lmp->ops.stop_encryption) {
                    lmp->ops.stop_encryption(lmp->ops.ctx);
                }
                break;
            }
            if (is_periph(lmp) || !lmp->enc_started || lmp->encrypted) {
                break; /* local change: asked for as the peripheral, the central goes on; or not asked for at all */
            }
            tx_key_size(lmp);
            break;
        }
        case LMP_SWITCH_REQ:
            /* local change: the peer took our request: the controller switches at the instant it chose */
            if (sw_st(lmp) == BTC_SW_REQ_SENT && lmp->ops.role_switch) {
                lmp->sw_state = BTC_SW_AGREED;
                lmp->ops.role_switch(lmp->ops.ctx, 0xFFFFFFFFu, lmp->peer_slot_offset);
            }
            break;
        case LMP_ENCRYPTION_KEY_SIZE_REQ:
            /* local change: only as the answer to our own request, never with a key of zeros */
            if (!is_periph(lmp) && lmp->enc_started && !lmp->enc_settled && !lmp->encrypted && lmp->has_link_key) {
                send_start_enc_to_controller(lmp);
            }
            break;
        case LMP_ENCAPSULATED_HEADER:
            if (lmp->ssp_active && lmp->tx_encap_hdr_sent && lmp->tx_encap_idx == 0u) { /* local change: once */
                send_next_encap_pubkey_chunk(lmp);
            }
            break;
        case LMP_ENCAPSULATED_PAYLOAD:
            if (!lmp->ssp_active || lmp->tx_encap_idx == 0u || lmp->local_pk_sent) {
                break; /* local change: not the answer to a part of ours */
            }
            if (lmp->tx_encap_idx < pk_parts(lmp)) {
                send_next_encap_pubkey_chunk(lmp);
            } else {
                lmp->local_pk_sent = true;
                if (!lmp->ssp_we_initiated && lmp->peer_pk_rcvd) {
                    if (passkey_entry(lmp)) {
                        passkey_begin(lmp); /* local change: the initiator commits first */
                    } else if (!oob_entry(lmp)) {
                        /* SSP Responder finished sending PKb -> send Cb = f1(PKbx, PKax, Nb, 0) */
                        send_pairing_confirm(lmp, my_init_tid(lmp));
                    }
                }
            }
            break;
        case LMP_DHKEY_CHECK:
            if (lmp->ssp_active && !lmp->ssp_we_initiated && lmp->dhkey_check_sent) {
                derive_ssp_link_key(lmp);
            }
            break;
        case LMP_SIMPLE_PAIRING_NUMBER:
            /* local change: the initiator has checked our nonce: as the responder of a passkey entry on to the next bit */
            if (lmp->ssp_active && !lmp->ssp_we_initiated && passkey_entry(lmp) && lmp->peer_nonce_rcvd &&
                lmp->local_nonce_sent && lmp->passkey_round < 20u) {
                passkey_next(lmp);
            }
            break;
        case LMP_SCO_LINK_REQ:
            sync_accepted(lmp, tid, false); /* local change, voice */
            break;
        case LMP_REMOVE_SCO_LINK_REQ:
            if (sync_st(lmp) == BTC_SYNC_REMOVING) {
                sync_gone(lmp, 0x16u); /* local change, voice */
            }
            break;
        case LMP_SNIFF_REQ:
            sniff_answered(lmp, 0u, tid); /* local change */
            break;
        case LMP_UNSNIFF_REQ:
            sniff_left(lmp);
            break;
        default:
            break;
        }
        break;
    }

    case LMP_NOT_ACCEPTED: {
        if (len < 3u) break;
        uint8_t rej_op = pdu[1];
        uint8_t err    = pdu[2];
        switch (rej_op) {
        case LMP_MAX_SLOT_REQ:
            peer_max_slots(lmp, lmp->peer_max_slots_allowed, 2u, err); /* a refusal leaves what was allowed */
            tx_max_slot_1(lmp);
            break;
        case LMP_HOST_CONNECTION_REQ:
            if (err == 0x05u || err == 0x06u) {
                /* Speaker requires authentication before accepting host connection */
                lmp->host_conn_rejected_auth = true;
                start_auth_or_pairing_if_ready(lmp);
            } else {
                finish_setup(lmp, false, err);
            }
            break;
        case LMP_AU_RAND:
#if SOFTBR_WITH_SECURE_CONNECTIONS
            if (lmp->sa_state == BTC_SA_ASKED && tid == lmp->sa_tid) {
                lmp->sa_state = BTC_SA_IDLE;
                if (!is_periph(lmp) && !lmp->encrypted) {
                    au_refused(lmp, err);
                }
                break;
            }
#endif
            if (!lmp->waiting_sres) {
                break; /* local change: we asked nothing, the saved key stays */
            }
            /* Saved Link Key missing on speaker (0x06): automatically run fresh SSP or Legacy PIN pairing! */
            lmp->waiting_sres = false;
            au_refused(lmp, err);
            break;
        case LMP_SWITCH_REQ:
            /* local change: refused (or lost to the central's own request); encryption again if we stopped it */
            if (sw_st(lmp) == BTC_SW_REQ_SENT) {
                lmp->sw_state       = BTC_SW_IDLE;
                lmp->sw_last_status = err;
                sw_encryption_again(lmp);
            }
            break;
        case LMP_ENCRYPTION_MODE_REQ:
            if (lmp->ep_off_asked) { /* local change */
                lmp->ep_off_asked = false;
                if (lmp->ep_state == BTC_EP_ASKED) {
                    ep_refused(lmp, err);
                } else if (lmp->ep_state == BTC_EP_STOPPING && lmp->ep_ours && is_periph(lmp)) {
                    ep_gives_way(lmp, err);
                }
                break;
            }
            if (is_periph(lmp) || !lmp->enc_started) {
                break; /* local change: the central's to start (or btc_lmp_link_useless ends it); or not asked for */
            }
            /* Local change: upstream ignored this refusal and the setup waited for nothing until the host gave up.
             * A headset (2026-11-27) refused with 0x25 while its own authentication of us was still running;
             * ask again a little later, as for the refused pairing request above. */
            if (!lmp->setup_finished && lmp->enc_retries < BTC_LMP_ENC_RETRIES) {
                lmp->enc_retries++;
                lmp->enc_started  = false;
                lmp->enc_retry_in = BTC_LMP_ENC_RETRY_TICKS;
            } else {
                finish_setup(lmp, false, err);
                lmp->setup_ok = false; /* local change: also when it was to come back on after a pause */
            }
            break;
#if SOFTBR_WITH_SECURE_CONNECTIONS
        case LMP_PAUSE_ENCRYPTION_AES_REQ:
            if (lmp->ep_state == BTC_EP_ASKED && sc_link(lmp)) {
                ep_refused(lmp, err);
            }
            break;
#endif
        case LMP_SCO_LINK_REQ:
            /* local change, voice: our request (or our answer to the peripheral's) refused */
            if (sync_st(lmp) == BTC_SYNC_ASKED && !lmp->sync.esco && lmp->sync_tid == tid) {
                sync_outcome(lmp, err);
            }
            break;
        case LMP_REMOVE_SCO_LINK_REQ:
            if (sync_st(lmp) == BTC_SYNC_REMOVING) {
                sync_gone(lmp, 0x16u); /* local change, voice: removed all the same */
            }
            break;
        case LMP_SNIFF_REQ:
            sniff_answered(lmp, err != 0u ? err : 0x1Fu, tid); /* local change */
            break;
        case LMP_UNSNIFF_REQ:
            sniff_left(lmp);
            break;
        case LMP_ENCAPSULATED_HEADER:
        case LMP_ENCAPSULATED_PAYLOAD:
        case LMP_SIMPLE_PAIRING_CONFIRM:
        case LMP_SIMPLE_PAIRING_NUMBER:
        case LMP_DHKEY_CHECK:
            /* local change: the peer, or its user, will have no pairing; the setup waited on for one until now */
            if (lmp->ssp_active) {
                pair_failed(lmp, err);
            }
            break;
        case LMP_IN_RAND:
        case LMP_SRES:
#if SOFTBR_WITH_SECURE_CONNECTIONS
            if (pdu[1] == LMP_SRES && lmp->sa_state == BTC_SA_ANSWERED && is_periph(lmp) && tid == lmp->sa_tid) {
                sa_wrong(lmp); /* local change: our answer was not the right one, for the central */
                break;
            }
#endif
            if (!pin_active(lmp) || !lmp->legacy_we_initiated) {
                break; /* local change: we asked nothing */
            }
            if (!lmp->tried_fallback_pin && strcmp(lmp->pin_code, "0000") == 0) {
                lmp->tried_fallback_pin = true;
                strcpy(lmp->pin_code, "1234");
                lmp->pin_len = 4u;
                start_legacy_pin_pairing(lmp);
            } else {
                finish_setup(lmp, false, err);
            }
            break;
        default:
            break;
        }
        break;
    }

#if SOFTBR_WITH_SECURE_CONNECTIONS
    case LMP_PAUSE_ENCRYPTION_AES_REQ:
        if (len >= 17u) {
            ep_on_pause_aes(lmp, &pdu[1], tid);
        } else {
            tx_not_accepted(lmp, LMP_PAUSE_ENCRYPTION_AES_REQ, sc_ours(lmp) ? 0x1Eu : 0x1Au, tid);
        }
        break;
#endif

    default:
        /* local change: a feature we do not have, or an opcode that nobody has (Unknown LMP PDU) */
        tx_not_accepted(lmp, opcode, op_known(opcode) ? 0x1Au : 0x19u, tid);
        break;
    }
}
