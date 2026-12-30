/* SPDX-License-Identifier: AGPL-3.0-or-later AND MIT */
/* Additional permission under AGPL section 7: see ADDITIONAL-PERMISSION.md */
/*
 * Host Unit & Protocol Integration Tests for `p4_bt_classic`:
 *  1. SBC Encoder/Decoder (A2DP Appendix B frame length, CRC-8, Joint Stereo & Stereo SNR > 30 dB)
 *  2. NIST P-192 ECDH key agreement & invalid-curve point rejection
 *  3. Full LMP SSP P-192 "Just Works" pairing + E1 auth + E3 Kc' derivation + multi-chunk remote name + role-switch guard
 *  4. LMP Saved Link Key fast reconnect, stale-key 0x06 fallback, and Legacy PIN ("0000") pairing
 *  5. L2CAP + SDP + AVDTP 1.3 (DISCOVER..START + RTP SBC media framing) + AVRCP (PASSTHROUGH & Absolute Volume)
 */
#include <algorithm>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <array>
#include <string>
#include <deque>
#include <iterator>
#include <random>
#include <utility>
#include <vector>

#include "br_crypto.h"
#include "br_proto.h"
#include "btc_bonds.h"
#include "btc_eir.h"
#include "btc_l2cap_avdtp.h"
#include "btc_lmp.h"
#include "btc_media_queue.h"
#include "btc_rate.h"
#include "sbc_enc.h"

#define CHECK(cond, msg)                                                              \
    do {                                                                              \
        if (!(cond)) {                                                                \
            std::fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg));    \
            return 1;                                                                 \
        }                                                                             \
    } while (0)

#ifndef M_PI
#define M_PI 3.14159265358979323846
#endif

/* =========================================================================
 * 1. SBC Codec Test
 * ========================================================================= */
static int test_sbc_codec(void)
{
    sbc_params_t js = {
        .freq     = SBC_FREQ_44100,
        .blocks   = 16,
        .mode     = SBC_MODE_JOINT_STEREO,
        .alloc    = SBC_ALLOC_LOUDNESS,
        .subbands = 8,
        .bitpool  = 35,
    };
    CHECK(sbc_frame_length(&js) == 83u, "SBC 44.1k JS bitpool=35 frame length == 83");

    sbc_params_t js53 = js;
    js53.bitpool = 53;
    CHECK(sbc_frame_length(&js53) == 119u, "SBC 44.1k JS bitpool=53 frame length == 119");

    sbc_params_t st35 = js;
    st35.mode = SBC_MODE_STEREO;
    CHECK(sbc_frame_length(&st35) == 82u, "SBC 44.1k Stereo bitpool=35 frame length == 82");

    /* Encode & decode 32 frames (4096 stereo samples) of multi-tone audio at bitpool=50 */
    sbc_params_t p = js;
    p.bitpool = 50;
    sbc_enc_t enc;
    sbc_dec_t dec;
    sbc_enc_init(&enc, &p);
    sbc_dec_init(&dec);

    const size_t n_frames = 32;
    const size_t total_samples = n_frames * 128;
    std::vector<int16_t> in_pcm(total_samples * 2);
    std::vector<int16_t> out_pcm(total_samples * 2);

    for (size_t n = 0; n < total_samples; n++) {
        double t = (double)n / 44100.0;
        double l = 11000.0 * std::sin(2.0 * M_PI * 997.0 * t) + 4500.0 * std::cos(2.0 * M_PI * 3120.0 * t);
        double r = 10000.0 * std::sin(2.0 * M_PI * 1480.0 * t) - 4000.0 * std::sin(2.0 * M_PI * 997.0 * t);
        in_pcm[n * 2]     = (int16_t)std::lrint(l);
        in_pcm[n * 2 + 1] = (int16_t)std::lrint(r);
    }

    uint8_t sbc_buf[256];
    for (size_t f = 0; f < n_frames; f++) {
        size_t flen = sbc_encode_frame(&enc, &in_pcm[f * 128 * 2], 2, sbc_buf, sizeof(sbc_buf));
        CHECK(flen == sbc_frame_length(&p), "sbc_encode_frame exact length");
        CHECK(sbc_buf[0] == 0x9Cu, "SBC syncword 0x9C");

        sbc_params_t dec_p = {};
        size_t dlen = sbc_decode_frame(&dec, sbc_buf, flen, &out_pcm[f * 128 * 2], 128, &dec_p);
        CHECK(dlen == flen, "sbc_decode_frame accepted CRC-8 & length");
        CHECK(dec_p.bitpool == p.bitpool && dec_p.mode == p.mode, "decoded header matches");
    }

    /* Group delay of 80-tap 8-subband polyphase QMF is 73 samples */
    const size_t delay = 73;
    double sig_l = 0.0, err_l = 0.0, sig_r = 0.0, err_r = 0.0;
    for (size_t n = 256; n + delay < total_samples - 64; n++) {
        double dl = (double)out_pcm[(n + delay) * 2]     - (double)in_pcm[n * 2];
        double dr = (double)out_pcm[(n + delay) * 2 + 1] - (double)in_pcm[n * 2 + 1];
        sig_l += (double)in_pcm[n * 2] * (double)in_pcm[n * 2];
        sig_r += (double)in_pcm[n * 2 + 1] * (double)in_pcm[n * 2 + 1];
        err_l += dl * dl;
        err_r += dr * dr;
    }
    double snr_l = 10.0 * std::log10(sig_l / (err_l + 1e-9));
    double snr_r = 10.0 * std::log10(sig_r / (err_r + 1e-9));
    std::printf("  SBC Joint-Stereo SNR: L=%.2f dB, R=%.2f dB\n", snr_l, snr_r);
    CHECK(snr_l > 30.0 && snr_r > 30.0, "SBC stereo reconstruction SNR > 30 dB");
    return 0;
}

/* =========================================================================
 * 2. NIST P-192 ECDH Test
 * ========================================================================= */
static int test_p192_ecdh(void)
{
    uint8_t seed_a[24], seed_b[24];
    for (int i = 0; i < 24; i++) {
        seed_a[i] = (uint8_t)(0x11u + i * 7u);
        seed_b[i] = (uint8_t)(0xA3u ^ (i * 13u));
    }

    uint8_t priv_a[24], pub_a[48], priv_b[24], pub_b[48];
    btc_p192_gen_keypair(seed_a, priv_a, pub_a);
    btc_p192_gen_keypair(seed_b, priv_b, pub_b);

    uint8_t dh_ab[24], dh_ba[24];
    CHECK(btc_p192_compute_dhkey(priv_a, pub_b, dh_ab), "Alice computes P-192 DHKey");
    CHECK(btc_p192_compute_dhkey(priv_b, pub_a, dh_ba), "Bob computes P-192 DHKey");
    CHECK(std::memcmp(dh_ab, dh_ba, 24) == 0, "P-192 ECDH shared secret matches");

    /* Corrupt peer Y coordinate -> must reject off-curve point! */
    uint8_t bad_pub[48];
    std::memcpy(bad_pub, pub_b, 48);
    bad_pub[24] ^= 0x01u;
    uint8_t dummy[24];
    CHECK(!btc_p192_compute_dhkey(priv_a, bad_pub, dummy), "Off-curve P-192 public key rejected");
    return 0;
}

/* Bytes of a hex string that has the most significant byte on the left, stored least significant first. */
static void le_from_msb_hex(const char *hex, uint8_t *out, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        unsigned int v = 0;
        std::sscanf(&hex[2u * i], "%2x", &v);
        out[n - 1u - i] = (uint8_t)v;
    }
}

/* Official P-192 sample data of the Bluetooth Core Specification 5.4, Vol 2 Part G section 7.1.1 (sets 1 to 3):
 * the public key of a private key, and the DHKey of the other private key with that public key. */
static int test_p192_official_sample_data(void)
{
    static const struct {
        const char *priv_a, *priv_b, *pub_ax, *pub_ay, *dhkey;
    } sets[] = {
        { "07915f86918ddc27005df1d6cf0c142b625ed2eff4a518ff", "1e636ca790b50f68f15d8dbe86244e309211d635de00e16d",
          "15207009984421a6586f9fc3fe7e4329d2809ea51125f8ed", "b09d42b81bc5bd009f79e4b59dbbaa857fca856fb9f7ea25",
          "fb3ba2012c7e62466e486e229290175b4afebc13fdccee46" },
        { "52ec1ca6e0ec973c29065c3ca10be80057243002f09bb43e", "57231203533e9efe18cc622fd0e34c6a29c6e0fa3ab3bc53",
          "45571f027e0d690795d61560804da5de789a48f94ab4b07e", "0220016e8a6bce74b45ffec1e664aaa0273b7cbd907a8e2b",
          "a20a34b5497332aa7a76ab135cc0c168333be309d463c0c0" },
        { "00a0df08eaf51e6e7be519d67c6749ea3f4517cdd2e9e821", "2bf5e0d1699d50ca5025e8e2d9b13244b4d322a328be1821",
          "2ed35b430fa45f9d329186d754eeeb0495f0f653127f613d", "27e08db74e424395052ddae7e3d5a8fecb52a8039b735b73",
          "3b3986ba70790762f282a12a6d3bcae7a2ca01e25b87724e" },
    };
    for (size_t i = 0; i < sizeof(sets) / sizeof(sets[0]); i++) {
        uint8_t priv_a[24], priv_b[24], want_pub[48], want_dh[24];
        le_from_msb_hex(sets[i].priv_a, priv_a, 24u);
        le_from_msb_hex(sets[i].priv_b, priv_b, 24u);
        le_from_msb_hex(sets[i].pub_ax, &want_pub[0], 24u);
        le_from_msb_hex(sets[i].pub_ay, &want_pub[24], 24u);
        le_from_msb_hex(sets[i].dhkey, want_dh, 24u);

        uint8_t priv[24], pub[48], dh[24];
        btc_p192_gen_keypair(priv_a, priv, pub);
        CHECK(std::memcmp(priv, priv_a, 24) == 0, "a private key in range is used as it is");
        CHECK(std::memcmp(pub, want_pub, 48) == 0, "P-192 public key must match the specification's sample data");
        CHECK(btc_p192_compute_dhkey(priv_b, want_pub, dh), "DHKey of the sample data");
        CHECK(std::memcmp(dh, want_dh, 24) == 0, "P-192 DHKey must match the specification's sample data");
    }
    return 0;
}

/* =========================================================================
 * 3 & 4. LMP SSP, Saved Link Key, Stale Key Fallback & Legacy PIN Harness
 * ========================================================================= */
struct LmpPkt {
    bool                 from_master;
    std::vector<uint8_t> bytes;
};

struct LmpTestHarness {
    btc_lmp_t            master = {};
    btc_lmp_t            slave  = {};
    std::deque<LmpPkt>   wire;
    uint32_t             prng = 0xC0FFEE12u;
    char                 learned_name[64] = {};
    bool                 master_done = false;
    bool                 master_ok   = false;
    uint8_t              master_err  = 0;
    uint8_t              master_slots = 1;         /* what the peer allows, as the controller would be told */
    uint8_t              master_slots_why = 0xFF;
    uint8_t              master_slots_at_done = 0; /* the same at the moment the setup was reported done */
    bool                 lk_saved    = false;
    uint8_t              saved_lk[16] = {};
    std::vector<uint8_t> master_tx_log_ops;

    uint8_t next_byte()
    {
        prng ^= prng << 13;
        prng ^= prng >> 17;
        prng ^= prng << 5;
        return (uint8_t)(prng & 0xFFu);
    }
};

static void harness_send_master(void *ctx, const uint8_t *pdu, uint8_t len)
{
    auto *h = static_cast<LmpTestHarness *>(ctx);
    h->master_tx_log_ops.push_back((uint8_t)(pdu[0] >> 1));
    h->wire.push_back({true, std::vector<uint8_t>(pdu, pdu + len)});
}

static void harness_send_slave(void *ctx, const uint8_t *pdu, uint8_t len)
{
    auto *h = static_cast<LmpTestHarness *>(ctx);
    h->wire.push_back({false, std::vector<uint8_t>(pdu, pdu + len)});
}

static void harness_start_enc_master(void *ctx, const uint8_t en_rand[16], const uint8_t kc_prime[16])
{
    auto *h = static_cast<LmpTestHarness *>(ctx);
    (void)kc_prime;
    /* Mimic br_engine BR_VS_START_ENC: send LMP_start_encryption_req(17) to Slave */
    uint8_t p[17];
    p[0] = (uint8_t)((17u << 1) | 0u);
    std::memcpy(&p[1], en_rand, 16u);
    h->wire.push_back({true, std::vector<uint8_t>(p, p + 17)});
}

static void harness_rand(void *ctx, uint8_t *out, size_t len)
{
    auto *h = static_cast<LmpTestHarness *>(ctx);
    for (size_t i = 0; i < len; i++) out[i] = h->next_byte();
}

static void harness_on_name(void *ctx, const char *nm)
{
    auto *h = static_cast<LmpTestHarness *>(ctx);
    std::snprintf(h->learned_name, sizeof(h->learned_name), "%s", nm);
}

static void harness_on_lk(void *ctx, const uint8_t bd[6], const uint8_t lk[16])
{
    (void)bd;
    auto *h = static_cast<LmpTestHarness *>(ctx);
    h->lk_saved = true;
    std::memcpy(h->saved_lk, lk, 16u);
}

static void harness_on_done(void *ctx, bool ok, uint8_t err)
{
    auto *h = static_cast<LmpTestHarness *>(ctx);
    h->master_done = true;
    h->master_ok   = ok;
    h->master_err  = err;
    h->master_slots_at_done = h->master_slots;
}

static void harness_on_slots(void *ctx, uint8_t slots, uint8_t why, uint8_t err)
{
    (void)err;
    auto *h = static_cast<LmpTestHarness *>(ctx);
    h->master_slots     = slots;
    h->master_slots_why = why;
}

/* Local change: a central that waits for a part of the setup which the module leaves out as the peripheral (its half of the
 * authentication after a new pairing): time goes on, true. */
static bool time_goes_on(btc_lmp_t *central, btc_lmp_t *other = nullptr)
{
    btc_lmp_t *l = central->setup_wait != 0u || central->enc_wait != 0u ? central : other;
    if (!l || (l->setup_wait == 0u && l->enc_wait == 0u)) {
        return false;
    }
    btc_lmp_on_tick(l);
    return true;
}

static void pump_lmp_wire(LmpTestHarness &h)
{
    int guard = 0;
    while ((!h.wire.empty() || time_goes_on(&h.master)) && guard++ < 256) {
        if (h.wire.empty()) continue;
        LmpPkt pkt = std::move(h.wire.front());
        h.wire.pop_front();
        if (pkt.from_master) {
            btc_lmp_on_pdu(&h.slave, pkt.bytes.data(), (uint8_t)pkt.bytes.size());
        } else {
            /* Mimic br_engine intercepting Slave's LMP_accepted(17) to notify encryption state */
            if (pkt.bytes.size() >= 2 && (pkt.bytes[0] >> 1) == 3u && pkt.bytes[1] == 17u) {
                btc_lmp_on_encryption_state(&h.master, 0x00u, true);
            }
            btc_lmp_on_pdu(&h.master, pkt.bytes.data(), (uint8_t)pkt.bytes.size());
        }
    }
}

static int test_lmp_ssp_and_legacy(void)
{
    const uint8_t master_bd[6] = {0x36, 0x10, 0xAA, 0xBB, 0xCC, 0xDD};
    const uint8_t slave_bd[6]  = {0x99, 0x88, 0x77, 0x66, 0x55, 0x44};
    const char *spk_name       = "Marshall Stockwell II Vintage BT";

    LmpTestHarness h;
    btc_lmp_ops_t m_ops = { &h, harness_send_master, harness_start_enc_master, harness_rand,
                            harness_on_name, harness_on_lk, harness_on_done, harness_on_slots, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr };
    btc_lmp_ops_t s_ops = { &h, harness_send_slave, nullptr, harness_rand,
                            nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr };

    btc_lmp_init(&h.master, &m_ops, master_bd, "Tab5 Classic", "0000");
    btc_lmp_init(&h.slave, &s_ops, slave_bd, spk_name, "0000");
    h.slave.is_slave_sim = true;

    /* A. Full SSP P-192 ECDH "Just Works" Pairing + E1 + E3 */
    btc_lmp_start(&h.slave, master_bd, BTC_LMP_GOAL_CONNECT);
    btc_lmp_start(&h.master, slave_bd, BTC_LMP_GOAL_CONNECT);

    /* Also inject a speaker Role-Switch attempt (LMP_switch_req = 19) mid-handshake to verify 0x21 rejection! */
    uint8_t sw_req[5] = { (uint8_t)((19u << 1) | 1u), 0x10, 0x00, 0x00, 0x00 };
    h.wire.push_back({false, std::vector<uint8_t>(sw_req, sw_req + 5)});

    pump_lmp_wire(h);

    CHECK(h.master_done && h.master_ok, "SSP P-192 Just Works setup completed");
    /* Core Spec Vol 2 Part C 4.1.10: one slot after a new connection; LMP_max_slot_req only once the setup is
     * complete; three slots only when the peer has accepted (third sound trial, 2026-11-11: the request went out
     * with the first PDUs and the controller used 3-slot packets whatever the answer). */
    CHECK(h.master_slots_at_done == 1u, "1-slot packets only while the connection is being set up");
    CHECK(h.master_slots == 3u && h.master_slots_why == 1u, "3-slot packets once the peer accepted LMP_max_slot_req");
    CHECK(h.lk_saved && h.slave.has_link_key, "Both sides derived SSP Link Key");
    CHECK(std::memcmp(h.master.link_key, h.slave.link_key, 16) == 0, "Master & Slave SSP Link Keys match");
    CHECK(h.master.encrypted && h.slave.encrypted, "Both sides enabled E0 encryption");
    CHECK(std::memcmp(h.master.last_kc_prime, h.slave.last_kc_prime, 16) == 0, "Master & Slave E3 Kc' match");
    CHECK(std::strcmp(h.learned_name, spk_name) == 0, "Multi-chunk 32-byte LMP_name_res reassembled");

    /* B. Fast Reconnect with Saved Link Key */
    h.master_done = false;
    h.master_ok   = false;
    h.lk_saved    = false;
    btc_lmp_start(&h.slave, master_bd, BTC_LMP_GOAL_CONNECT);
    btc_lmp_start(&h.master, slave_bd, BTC_LMP_GOAL_CONNECT);
    pump_lmp_wire(h);

    CHECK(h.master_done && h.master_ok && !h.lk_saved, "Saved Link Key fast reconnect succeeded without re-pairing");
    CHECK(std::memcmp(h.master.last_kc_prime, h.slave.last_kc_prime, 16) == 0, "Fast reconnect Kc' matches");

    /* C. Speaker Factory Reset (Slave lost key -> 0x06 PIN or Key Missing -> automatic SSP re-pair!) */
    btc_lmp_clear_link_key(&h.slave);
    h.master_done = false;
    h.master_ok   = false;
    btc_lmp_start(&h.slave, master_bd, BTC_LMP_GOAL_CONNECT);
    btc_lmp_start(&h.master, slave_bd, BTC_LMP_GOAL_CONNECT);
    pump_lmp_wire(h);
    CHECK(h.master_done && h.master_ok && h.lk_saved, "Stale bond (0x06) automatically recovered via fresh SSP");

    /* D. Legacy PIN "0000" Pairing (simulate BT 2.0 speaker without SSP) */
    btc_lmp_clear_link_key(&h.master);
    btc_lmp_clear_link_key(&h.slave);
    h.master_done = false;
    h.master_ok   = false;
    h.lk_saved    = false;
    btc_lmp_start(&h.slave, master_bd, BTC_LMP_GOAL_CONNECT);
    btc_lmp_start(&h.master, slave_bd, BTC_LMP_GOAL_CONNECT);
    /* Intercept Slave's LMP_features_res in wire to clear SSP & Extended Features bits (BT 2.0 speaker) */
    while (!h.wire.empty() || time_goes_on(&h.master)) {
        if (h.wire.empty()) continue;
        LmpPkt pkt = std::move(h.wire.front());
        h.wire.pop_front();
        if (!pkt.from_master && (pkt.bytes[0] >> 1) == 40u && pkt.bytes.size() >= 9u) {
            pkt.bytes[7] = 0x00u; /* SSP Controller = 0 */
            pkt.bytes[8] = 0x00u; /* Extended features = 0 */
        }
        if (pkt.from_master) {
            btc_lmp_on_pdu(&h.slave, pkt.bytes.data(), (uint8_t)pkt.bytes.size());
        } else {
            if (pkt.bytes.size() >= 2 && (pkt.bytes[0] >> 1) == 3u && pkt.bytes[1] == 17u) {
                btc_lmp_on_encryption_state(&h.master, 0x00u, true);
            }
            btc_lmp_on_pdu(&h.master, pkt.bytes.data(), (uint8_t)pkt.bytes.size());
        }
    }
    CHECK(h.master_done && h.master_ok && h.lk_saved, "Legacy PIN '0000' pairing succeeded");
    CHECK(std::memcmp(h.master.link_key, h.slave.link_key, 16) == 0, "Legacy Combination Key matches");
    CHECK(std::memcmp(h.master.last_kc_prime, h.slave.last_kc_prime, 16) == 0, "Legacy E3 Kc' matches");
    return 0;
}

/* The speaker of the sound trials wants multi-slot packets, and the C6 takes 1-slot packets only.
 *  - Sound trial 8, 2026-11-11: every LMP_max_slot_req was answered at once with LMP_not_accepted and an
 *    LMP_max_slot 1, the speaker asked again at once, and the exchange ran about 50 times a second for the whole
 *    connection: 113 LMP PDUs a second going out, half of the link.
 *  - Sound trial 10: the request was refused with LMP_not_accepted alone ("Device requests a maximum number of
 *    slots. Remote Device rejects", Core Spec Vol 2 Part C 4.1.10, sequence 20). The loop was gone, and once the
 *    speaker had accepted our own LMP_max_slot_req its packets came in with a bad CRC, 50 a second, until the
 *    setup timed out: it had gone over to packets the C6 cannot take.
 * What worked in trial 8 is kept, at a pace that costs nothing: the speaker's request is answered on the next tick
 * with LMP_not_accepted and LMP_max_slot 1, and the answer to our own request is followed by LMP_max_slot 1 at
 * once, so that the last word the speaker has from us on its packets is always one slot. */
/* The LMP module keeps the last PDUs of the link, both ways: with a device nobody has tried the setup can stop
 * with silence on both sides (Sony WH-1000XM3, 2026-11-15) and the counters do not say at which PDU. */
static int test_lmp_keeps_a_trace_of_the_link(void)
{
    const uint8_t master_bd[6] = {0x36, 0x10, 0xAA, 0xBB, 0xCC, 0xDD};
    const uint8_t slave_bd[6]  = {0x99, 0x88, 0x77, 0x66, 0x55, 0x44};

    LmpTestHarness h;
    btc_lmp_ops_t m_ops = { &h, harness_send_master, harness_start_enc_master, harness_rand,
                            harness_on_name, harness_on_lk, harness_on_done, harness_on_slots, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr };
    btc_lmp_ops_t s_ops = { &h, harness_send_slave, nullptr, harness_rand, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr };
    btc_lmp_init(&h.master, &m_ops, master_bd, "Tab5 Classic", "0000");
    btc_lmp_init(&h.slave, &s_ops, slave_bd, "Speaker", "0000");
    h.slave.is_slave_sim = true;
    btc_lmp_start(&h.slave, master_bd, BTC_LMP_GOAL_CONNECT);
    btc_lmp_start(&h.master, slave_bd, BTC_LMP_GOAL_CONNECT);
    /* A role switch request of the peer (LMP_switch_req = 19, TID 1): received, then refused with not_accepted. */
    uint8_t sw_req[5] = { (uint8_t)((19u << 1) | 1u), 0x10, 0x00, 0x00, 0x00 };
    h.wire.push_back({false, std::vector<uint8_t>(sw_req, sw_req + 5)});
    pump_lmp_wire(h);
    CHECK(h.master_done && h.master_ok, "the setup of the traced link completed");

    btc_lmp_rec_t rec[BTC_LMP_TRACE];
    const uint8_t n = btc_lmp_trace_read(&h.master, rec, BTC_LMP_TRACE);
    CHECK(n > 10u && n <= BTC_LMP_TRACE, "the trace holds the PDUs of the setup");
    CHECK(rec[0].dir == 0u && rec[0].len >= 1u, "the first record is the first PDU the master sent");
    int got_switch = -1, refused_switch = -1;
    for (int i = 0; i < n; i++) {
        if (rec[i].dir == 1u && rec[i].d[0] == sw_req[0] && rec[i].len == 5u && rec[i].d[1] == 0x10u) got_switch = i;
        if (rec[i].dir == 0u && (rec[i].d[0] >> 1) == 4u && rec[i].d[1] == 19u) refused_switch = i;
    }
    CHECK(got_switch >= 0, "a received PDU is in the trace with its opcode, TID, length and first parameter");
    CHECK(refused_switch > got_switch, "the answer sent to it follows it in the trace");
    CHECK(btc_lmp_trace_read(&h.master, rec, 3u) == 3u && rec[2].dir <= 1u, "a short read gives the oldest records");

    /* The tick counter tells a stall from a quick exchange: two ticks, then one more PDU. */
    btc_lmp_on_tick(&h.master);
    btc_lmp_on_tick(&h.master);
    uint8_t auto_rate[2] = { (uint8_t)(35u << 1), 0xEEu };
    btc_lmp_on_pdu(&h.master, auto_rate, 2u);
    const uint8_t n2 = btc_lmp_trace_read(&h.master, rec, BTC_LMP_TRACE);
    CHECK(n2 == n + 1u && rec[n2 - 1u].tick == rec[n - 1u].tick + 2u && rec[n2 - 1u].d[1] == 0xEEu,
          "a record carries the tick count of its moment");

    /* More PDUs than the trace holds: the oldest go. */
    for (unsigned i = 0; i < BTC_LMP_TRACE + 6u; i++) {
        auto_rate[1] = (uint8_t)i;
        btc_lmp_on_pdu(&h.master, auto_rate, 2u);
    }
    CHECK(btc_lmp_trace_read(&h.master, rec, BTC_LMP_TRACE) == BTC_LMP_TRACE, "the trace is full, not longer");
    CHECK(rec[0].d[1] == 6u && rec[BTC_LMP_TRACE - 1u].d[1] == BTC_LMP_TRACE + 5u, "the oldest records were dropped");

    /* A new link starts with an empty trace. */
    h.wire.clear();
    btc_lmp_start(&h.master, slave_bd, BTC_LMP_GOAL_NAME_ONLY);
    const uint8_t n3 = btc_lmp_trace_read(&h.master, rec, BTC_LMP_TRACE);
    CHECK(n3 >= 1u && n3 < 8u && rec[0].dir == 0u && rec[0].tick == 0u, "a new link starts the trace again");
    return 0;
}

/* Sony WH-1000XM3, 2026-11-15 (LMP trace of the failed connection): the headphones accept the connection, then
 * answer the first LMP_io_capability_req with LMP_not_accepted_ext, error 0x24 "LMP PDU not allowed" - it reaches
 * them before they have asked for our features, which they do right after LMP_setup_complete. The module then
 * waited for ever and the host gave up after 12 s. */
static void feed_xm3_until_pairing_starts(LmpTestHarness &h)
{
    const uint8_t version_res[]  = { (uint8_t)(38u << 1), 0x07, 0x0A, 0x00, 0x07, 0x00 };
    const uint8_t features_res[] = { (uint8_t)(40u << 1), 0xFF, 0xFF, 0x8F, 0xFE, 0x9B, 0xFF, 0x59, 0x83 };
    const uint8_t ext_res[]      = { (uint8_t)(127u << 1), 4, 1, 2, 0x03, 0, 0, 0, 0, 0, 0, 0 };
    const uint8_t accepted[]     = { (uint8_t)(3u << 1), 51 };
    const uint8_t setup_done[]   = { (uint8_t)((49u << 1) | 1u) };
    btc_lmp_on_pdu(&h.master, version_res, sizeof(version_res));
    btc_lmp_on_pdu(&h.master, features_res, sizeof(features_res));
    btc_lmp_on_pdu(&h.master, ext_res, sizeof(ext_res));
    btc_lmp_on_pdu(&h.master, accepted, sizeof(accepted));
    btc_lmp_on_pdu(&h.master, setup_done, sizeof(setup_done));
}

static int count_io_capability_reqs(const LmpTestHarness &h)
{
    int n = 0;
    for (const auto &p : h.wire) {
        if (p.from_master && p.bytes.size() == 5u && (p.bytes[0] >> 1) == 127u && p.bytes[1] == 25u) n++;
    }
    return n;
}

static int test_lmp_pairing_request_refused_at_first_is_sent_again(void)
{
    const uint8_t master_bd[6] = {0x36, 0x10, 0xAA, 0xBB, 0xCC, 0xDD};
    const uint8_t peer_bd[6]   = {0x99, 0x88, 0x77, 0x66, 0x55, 0x44};
    const uint8_t not_allowed[]     = { (uint8_t)(127u << 1), 2, 127, 25, 0x24 };
    const uint8_t pairing_refused[] = { (uint8_t)(127u << 1), 2, 127, 25, 0x18 };

    LmpTestHarness h;
    btc_lmp_ops_t m_ops = { &h, harness_send_master, harness_start_enc_master, harness_rand,
                            harness_on_name, harness_on_lk, harness_on_done, harness_on_slots, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr };
    btc_lmp_init(&h.master, &m_ops, master_bd, "Tab5 Classic", "0000");
    btc_lmp_start(&h.master, peer_bd, BTC_LMP_GOAL_CONNECT);
    feed_xm3_until_pairing_starts(h);
    CHECK(count_io_capability_reqs(h) == 1, "pairing starts with LMP_io_capability_req");

    btc_lmp_on_pdu(&h.master, not_allowed, sizeof(not_allowed));
    CHECK(!h.master_done, "'LMP PDU not allowed' is not the end of the setup");
    btc_lmp_on_tick(&h.master);
    CHECK(count_io_capability_reqs(h) == 1, "the request is not repeated at once");
    btc_lmp_on_tick(&h.master);
    CHECK(count_io_capability_reqs(h) == 2, "it is sent again about a second later");

    /* A peer that keeps refusing: three more tries, then the setup fails with the peer's reason. */
    for (int i = 0; i < 3; i++) {
        btc_lmp_on_pdu(&h.master, not_allowed, sizeof(not_allowed));
        btc_lmp_on_tick(&h.master);
        btc_lmp_on_tick(&h.master);
    }
    CHECK(count_io_capability_reqs(h) == 4 && h.master_done && !h.master_ok && h.master_err == 0x24u,
          "after three repeats the setup fails with the peer's reason");

    /* Any other refusal ends the setup at once: 0x18, the peer does not allow pairing (not in pairing mode). */
    LmpTestHarness h2;
    btc_lmp_ops_t m2_ops = { &h2, harness_send_master, harness_start_enc_master, harness_rand,
                             harness_on_name, harness_on_lk, harness_on_done, harness_on_slots, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr };
    btc_lmp_init(&h2.master, &m2_ops, master_bd, "Tab5 Classic", "0000");
    btc_lmp_start(&h2.master, peer_bd, BTC_LMP_GOAL_CONNECT);
    feed_xm3_until_pairing_starts(h2);
    btc_lmp_on_pdu(&h2.master, pairing_refused, sizeof(pairing_refused));
    CHECK(h2.master_done && !h2.master_ok && h2.master_err == 0x18u, "'pairing not allowed' fails the setup at once");
    btc_lmp_on_tick(&h2.master);
    btc_lmp_on_tick(&h2.master);
    CHECK(count_io_capability_reqs(h2) == 1, "and nothing is sent again");
    return 0;
}

static int test_lmp_peer_stays_on_one_slot_without_a_loop(void)
{
    const uint8_t master_bd[6] = {0x36, 0x10, 0xAA, 0xBB, 0xCC, 0xDD};
    LmpTestHarness h;
    btc_lmp_ops_t m_ops = { &h, harness_send_master, harness_start_enc_master, harness_rand,
                            harness_on_name, harness_on_lk, harness_on_done, harness_on_slots, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr };
    btc_lmp_init(&h.master, &m_ops, master_bd, "Tab5 Classic", "0000");

    const uint8_t tid_peer = 1u; /* the Peripheral started the transaction */
    const uint8_t max_slot_req[2] = { (uint8_t)((46u << 1) | tid_peer), 5u };
    btc_lmp_on_pdu(&h.master, max_slot_req, sizeof(max_slot_req));
    btc_lmp_on_pdu(&h.master, max_slot_req, sizeof(max_slot_req));
    CHECK(h.wire.empty(), "LMP_max_slot_req is not answered at once: that is what ran in a loop");
    btc_lmp_on_tick(&h.master);
    CHECK(h.wire.size() == 2u, "the tick answers the request once, with two PDUs");
    CHECK(h.wire[0].bytes.size() == 3u && h.wire[0].bytes[0] == (uint8_t)((4u << 1) | tid_peer) &&
          h.wire[0].bytes[1] == 46u, "LMP_max_slot_req for 5 slots is refused with LMP_not_accepted");
    CHECK(h.wire[1].bytes.size() == 2u && (h.wire[1].bytes[0] >> 1) == 45u && h.wire[1].bytes[1] == 1u,
          "and the speaker is told again that it has one slot");
    h.wire.clear();
    btc_lmp_on_tick(&h.master);
    CHECK(h.wire.empty(), "a tick with no request waiting sends nothing");

    const uint8_t accepted_ours[2] = { (uint8_t)((3u << 1) | 0u), 46u };
    btc_lmp_on_pdu(&h.master, accepted_ours, sizeof(accepted_ours));
    CHECK(h.master_slots == 3u, "our packets may take 3 slots once the speaker accepted LMP_max_slot_req");
    CHECK(h.wire.size() == 1u && (h.wire[0].bytes[0] >> 1) == 45u && h.wire[0].bytes[1] == 1u,
          "the speaker's own packets stay at one slot: LMP_max_slot 1 follows its LMP_accepted");
    h.wire.clear();

    const uint8_t incr_power[2] = { (uint8_t)((31u << 1) | tid_peer), 0u };
    btc_lmp_on_pdu(&h.master, incr_power, sizeof(incr_power));
    CHECK(h.wire.size() == 1u && (h.wire[0].bytes[0] >> 1) == 33u, "LMP_incr_power_req is answered with LMP_max_power");
    h.wire.clear();

    const uint8_t decr_power[2] = { (uint8_t)((32u << 1) | tid_peer), 0u };
    btc_lmp_on_pdu(&h.master, decr_power, sizeof(decr_power));
    CHECK(h.wire.size() == 1u && (h.wire[0].bytes[0] >> 1) == 34u, "LMP_decr_power_req is answered with LMP_min_power");
    h.wire.clear();

    const uint8_t auto_rate[1]      = { (uint8_t)((35u << 1) | tid_peer) };
    const uint8_t preferred_rate[2] = { (uint8_t)((36u << 1) | tid_peer), 0x01u };
    btc_lmp_on_pdu(&h.master, auto_rate, sizeof(auto_rate));
    btc_lmp_on_pdu(&h.master, preferred_rate, sizeof(preferred_rate));
    CHECK(h.wire.empty(), "LMP_auto_rate and LMP_preferred_rate ask for nothing and get no answer");
    return 0;
}

/* Sound trial 11, 2026-11-11: the stream lost 1.3 packets a second although the link carried 113 to 115 of the
 * 115 packets a second: it stops for 60 to 120 ms several times a second, and a packet that found the controller
 * full was thrown away. The packets wait in a queue instead; when that is full too, the oldest one goes. */
static int test_media_queue_bridges_a_gap(void)
{
    static btc_media_queue_t q;
    btc_media_queue_reset(&q);
    CHECK(btc_media_queue_front(&q) == nullptr, "an empty queue has no front");

    uint8_t pkt[BTC_MEDIA_PKT_MAX + 1u];
    /* A gap of 120 ms: fourteen packets of 8.7 ms arrive while nothing leaves. */
    for (uint8_t i = 0; i < 14u; i++) {
        std::memset(pkt, i, sizeof(pkt));
        CHECK(btc_media_queue_push(&q, pkt, 147u, 3u), "a packet of three 49-byte frames is taken");
    }
    CHECK(q.count == 14u && q.dropped == 0u && q.high_water == 14u, "nothing is lost in a 120 ms gap");
    for (uint8_t i = 0; i < 14u; i++) {
        const btc_media_pkt_t *p = btc_media_queue_front(&q);
        CHECK(p != nullptr && p->len == 147u && p->frames == 3u && p->data[0] == i && p->data[146] == i,
              "the packets leave in the order they came, unchanged");
        btc_media_queue_pop(&q);
    }
    CHECK(q.count == 0u && btc_media_queue_front(&q) == nullptr, "the queue is empty again");

    /* A gap longer than the queue: the oldest packets go, the newest stay. */
    for (uint16_t i = 0; i < BTC_MEDIA_QUEUE_DEPTH + 3u; i++) {
        std::memset(pkt, (int)(i & 0xFFu), sizeof(pkt));
        CHECK(btc_media_queue_push(&q, pkt, 147u, 3u), "a packet is taken even when the queue is full");
    }
    CHECK(q.count == BTC_MEDIA_QUEUE_DEPTH && q.dropped == 3u, "three packets too many: three lost");
    CHECK(btc_media_queue_front(&q)->data[0] == 3u, "the three oldest were the ones lost");

    CHECK(!btc_media_queue_push(&q, pkt, 0u, 3u), "an empty packet is not taken");
    CHECK(!btc_media_queue_push(&q, pkt, BTC_MEDIA_PKT_MAX + 1u, 3u), "a packet that is too long is not taken");
    CHECK(q.count == BTC_MEDIA_QUEUE_DEPTH && q.dropped == 3u, "and neither of them costs a waiting packet");
    return 0;
}

/* Sound trial 12, 2026-11-11: smooth at bitpool 18, and the owner hears what bitpool 18 sounds like. How much
 * more the link carries depends on the speaker and is found while playing (btc_rate.h). */
static uint16_t joint_stereo_frame_bytes(void *ctx, uint8_t bitpool)
{
    sbc_params_t p = *static_cast<const sbc_params_t *>(ctx);
    p.bitpool = bitpool;
    return sbc_frame_length(&p);
}

static int test_rate_follows_the_link(void)
{
    sbc_params_t sbc = { SBC_FREQ_44100, 16u, SBC_MODE_JOINT_STEREO, SBC_ALLOC_LOUDNESS, 8u, 18u };
    uint8_t k = 0, m = 0;

    /* Packing: the frames per media packet that need the fewest 3-slot packets of 168 bytes per frame. */
    CHECK(btc_rate_packing(49u, 168u, 668u, &k, &m) && k == 3u && m == 1u, "bitpool 18: three frames in one packet");
    CHECK(btc_rate_packing(63u, 168u, 668u, &k, &m) && k == 5u && m == 2u, "bitpool 25: five frames in two packets");
    CHECK(btc_rate_packing(69u, 168u, 668u, &k, &m) && k == 7u && m == 3u, "bitpool 28: seven frames in three");
    CHECK(btc_rate_packing(83u, 168u, 668u, &k, &m) && k == 5u && m == 3u, "bitpool 35: five frames in three");
    CHECK(btc_rate_packing(63u, 168u, 200u, &k, &m) && k == 2u && m == 1u, "a small MTU keeps to one packet");
    CHECK(!btc_rate_packing(600u, 168u, 668u, &k, &m), "a frame that fits no three packets is refused");

    btc_rate_t r;
    btc_rate_init(&r, 18u, 18u, 53u, 168u, 668u, joint_stereo_frame_bytes, &sbc);
    /* Six frames of 53 bytes fill two packets as three of 49 fill one: bitpool 20 costs what 18 costs. */
    CHECK(r.bitpool == 20u, "the start is the highest bitpool that costs no more than the one asked for");
    CHECK(btc_rate_load(&r, 18u) == btc_rate_load(&r, 20u) && btc_rate_load(&r, 21u) > btc_rate_load(&r, 20u),
          "bitpool 21 is the first that costs more");

    /* What a stream starts with is a guess: the first way up goes at once as far as three good windows leave room, 85 % of
     * 60 % busy here. */
    CHECK(btc_rate_end_window(&r, 55u, 0u) == 20u && btc_rate_end_window(&r, 60u, 0u) == 20u, "not at once");
    btc_rate_end_window(&r, 50u, 0u);
    CHECK(60u * btc_rate_load(&r, r.bitpool) < 85u * btc_rate_load(&r, 20u) &&
          60u * btc_rate_load(&r, btc_rate_step_up(&r, r.bitpool)) >= 85u * btc_rate_load(&r, 20u) && r.bitpool == 28u,
          "the first way up: all of it");
    btc_rate_init(&r, 18u, 18u, 53u, 168u, 668u, joint_stereo_frame_bytes, &sbc);
    CHECK(btc_rate_end_window(&r, 97u, 0u) == 20u && btc_rate_end_window(&r, 60u, 0u) == 20u && !r.glimpse,
          "a full link: one step at a time after that");

    /* From there on a step at a time. A link with room: 60 % busy. The next step costs 375 against 333 3-slot packets per
     * 1000 frames, which would make it 67 % busy: up, after three windows in a row. */
    btc_rate_init(&r, 18u, 18u, 53u, 168u, 668u, joint_stereo_frame_bytes, &sbc);
    r.glimpse = false;
    CHECK(btc_rate_end_window(&r, 60u, 0u) == 20u && btc_rate_end_window(&r, 60u, 0u) == 20u, "not at once");
    CHECK(btc_rate_end_window(&r, 60u, 0u) == 23u, "up to the top of the next step after three good windows");
    /* 82 % busy now, and the step after (400 against 375) would be 87 %: no further. */
    for (int i = 0; i < 6; i++) {
        CHECK(btc_rate_end_window(&r, 82u, 0u) == 23u, "no step up that would leave too little room");
    }
    /* The link gets worse (the speaker starts to scan more, say): 97 % busy. Down at once, and no way back up
     * for ten windows however good they look. */
    CHECK(btc_rate_end_window(&r, 97u, 0u) == 20u, "down a step when the link is full");
    for (int i = 0; i < 10; i++) {
        CHECK(btc_rate_end_window(&r, 40u, 0u) == 20u, "held after a step down");
    }
    CHECK(btc_rate_end_window(&r, 40u, 0u) == 20u && btc_rate_end_window(&r, 40u, 0u) == 20u &&
          btc_rate_end_window(&r, 40u, 0u) == 23u, "and up again after the hold and three good windows");
    /* A lost packet takes it down whatever the load was. */
    CHECK(btc_rate_end_window(&r, 50u, 1u) == 20u, "down a step when a packet was lost");
    CHECK(btc_rate_end_window(&r, 99u, 0u) == 20u, "never below the lowest bitpool");

    /* A link with plenty of room climbs to the top and stays there. */
    btc_rate_init(&r, 18u, 18u, 35u, 168u, 668u, joint_stereo_frame_bytes, &sbc);
    uint8_t bp = r.bitpool;
    for (int i = 0; i < 60; i++) {
        const uint8_t next = btc_rate_end_window(&r, 10u, 0u);
        CHECK(next >= bp, "a quiet link never takes the bitpool down");
        bp = next;
    }
    CHECK(bp == 35u, "a quiet link reaches the highest bitpool the speaker allows");

    /* The limits can be set lower, to leave the radio time for something else (Wi-Fi shares it): the same loads
     * that let the bitpool climb above now hold it, and take it down. A new stream starts with the defaults. */
    btc_rate_init(&r, 18u, 18u, 53u, 168u, 668u, joint_stereo_frame_bytes, &sbc);
    btc_rate_set_limits(&r, 60u, 70u);
    for (int i = 0; i < 6; i++) {
        CHECK(btc_rate_end_window(&r, 55u, 0u) == 20u, "55 % busy would become 62 % a step up: over the limit of 60");
    }
    CHECK(btc_rate_end_window(&r, 50u, 0u) == 20u && btc_rate_end_window(&r, 50u, 0u) == 20u &&
          btc_rate_end_window(&r, 50u, 0u) == 23u, "50 % busy would become 56 %: a step up");
    CHECK(btc_rate_end_window(&r, 72u, 0u) == 20u, "72 % busy is over the limit of 70: a step down");
    {
        btc_rate_t q = r;
        q.hold_windows = 0u;
        for (int i = 0; i < 20; i++) {
            CHECK(btc_rate_end_shared_window(&q, 0u) == 20u, "a window shared with something else: neither up nor down");
        }
        CHECK(btc_rate_end_window(&q, 50u, 0u) == 20u && btc_rate_end_window(&q, 50u, 0u) == 20u &&
              btc_rate_end_shared_window(&q, 0u) == 20u && btc_rate_end_window(&q, 50u, 0u) == 23u,
              "and the windows before it still count");
        CHECK(btc_rate_end_shared_window(&q, 1u) == 20u && q.hold_windows == BTC_RATE_HOLD_WINDOWS, "a lost packet counts");
    }
    btc_rate_init(&r, 18u, 18u, 53u, 168u, 668u, joint_stereo_frame_bytes, &sbc);
    CHECK(r.up_pct == BTC_RATE_UP_PCT && r.down_pct == BTC_RATE_DOWN_PCT, "a new stream starts with the defaults");
    btc_rate_set_limits(&r, 99u, 20u);
    CHECK(r.up_pct == 19u && r.down_pct == 20u, "the step-up limit stays under the step-down limit");
    btc_rate_set_limits(&r, 0u, 200u);
    CHECK(r.up_pct == 1u && r.down_pct == 100u, "limits out of range are brought into it");
    return 0;
}

/* Local change: the stream task's loop against a link that carries `dh3_per_s` 3-slot packets a second and is away for
 * 90 ms of every 300 ms, as headphones that keep scanning are. `react` false: the bitpool moves at the two-second windows
 * only, as before. */
struct RateRun {
    uint32_t lost = 0u;
    uint32_t lost_after_10s = 0u;
    uint32_t most_waiting = 0u;
    uint8_t  settled = 0u;   /* bitpool at the end */
    uint32_t moves = 0u;     /* changes of the bitpool */
    /* a receiver that starts to play when it has `buffer_ms` (RateLink), and again after it ran dry */
    uint32_t gaps = 0u;
    uint32_t late_ms = 0u;   /* the longest a packet took to get through */
    uint8_t  lowest = 0xFFu;
    uint32_t answers = 0u;   /* of browsing */
};

struct RateLink {
    uint32_t away_ms = 90u, every_ms = 300u;
    uint16_t mtu     = 668u;
    sbc_freq_t freq  = SBC_FREQ_44100;
    bool     packets = false; /* the controller takes 8 media packets, as btc_host.cpp gives it, not 8 3-slot packets */
    bool     start   = false; /* btc_rate_start_watch as well */
    uint32_t buffer_ms = 150u;
    uint32_t phase_ms  = 0u; /* where in the absences' rhythm the stream starts */
    uint32_t dead_ms   = 0u; /* nothing gets through before: a link that has just come up */
    uint32_t still_at_ms = 0u, still_ms = 0u; /* the link stands still for a role switch, */
    bool     told = false;                    /* and btc_rate.h is told (btc_rate_stood_still) */
    uint32_t browse_at_ms = 0u, browse_ms = 0u; /* browsing: each answer is asked for 10 ms after the one before, */
    uint32_t browse_dh3 = 0u;                 /* takes so many 3-slot packets with its question, and goes as btc_gap_t lets it */
    uint32_t encoder_ms = 0u;                 /* a packet of music takes so long to make, and what browses does not run then */
    bool     emptied = true;                  /* btc_gap_idle is told that the link ran empty */
};

static RateRun run_rate(uint32_t dh3_per_s, uint8_t start, bool react, uint16_t depth, uint32_t seconds,
                        uint32_t later_dh3_per_s = 0u, const RateLink &link = RateLink())
{
    static btc_media_queue_t q;
    static uint8_t pkt[BTC_MEDIA_PKT_MAX];
    sbc_params_t sbc = { link.freq, 16u, SBC_MODE_JOINT_STEREO, SBC_ALLOC_LOUDNESS, 8u, 35u };
    const uint32_t frame_us = 128u * 1000000u / sbc_sample_rate_hz(link.freq);
    btc_media_queue_reset(&q);
    btc_rate_t r;
    btc_rate_init(&r, start, 10u, 53u, 168u, link.mtu, joint_stereo_frame_bytes, &sbc);

    RateRun out;
    std::deque<uint32_t> held;     /* link.packets: the 3-slot packets of each media packet in the controller */
    std::deque<std::pair<uint32_t, uint32_t>> made; /* when each packet not through yet was made, and its length in us */
    double   buffered_ms = 0.0;    /* at the receiver */
    bool     plays = false;
    int64_t  next_pkt_us = 0, window_us = 0;
    uint32_t in_flight = 0u;       /* 3-slot packets the controller holds, at most 8 */
    double   served = 0.0;
    uint32_t busy_ms = 0u, lost_seen = 0u;
    bool     stood = false;
    std::deque<bool> music; /* link.packets: whether what is in the controller is music */
    btc_gap_t gap = {};
    uint32_t asked_ms = 0u; /* the next answer is there */
    bool     answering = false, shared = false, emptied = false;
    for (uint32_t ms = 1u; ms <= seconds * 1000u; ms++) {
        const int64_t now_us = (int64_t)ms * 1000;
        const uint32_t rate = (later_dh3_per_s != 0u && ms > seconds * 500u) ? later_dh3_per_s : dh3_per_s;
        const bool still = ms > link.still_at_ms && ms <= link.still_at_ms + link.still_ms;
        const bool here  = ms > link.dead_ms && !still && (ms + link.phase_ms) % link.every_ms >= link.away_ms;
        stood = stood || (still && link.told);
        busy_ms += in_flight ? 1u : 0u;
        if (here && in_flight) {
            served += (double)rate * link.every_ms / (link.every_ms - link.away_ms) / 1000.0;
            while (served >= 1.0 && in_flight) {
                served -= 1.0;
                in_flight--;
                if (!held.empty() && --held.front() == 0u) {
                    held.pop_front();
                    const bool of_music = music.front();
                    music.pop_front();
                    if (!of_music) {
                        answering = false;
                        asked_ms  = ms + 10u;
                        out.answers++;
                        continue;
                    }
                    out.late_ms = std::max(out.late_ms, ms - made.front().first);
                    buffered_ms += made.front().second / 1000.0;
                    made.pop_front();
                }
            }
            emptied = emptied || (in_flight == 0u && q.count == 0u);
        }
        if (plays) {
            buffered_ms -= 1.0;
            if (buffered_ms < 0.0) {
                buffered_ms = 0.0;
                plays = false;
                out.gaps++;
            }
        } else if (buffered_ms >= link.buffer_ms) {
            plays = true;
        }
        const auto hand_over = [&] {
            for (const btc_media_pkt_t *p = btc_media_queue_front(&q); p; p = btc_media_queue_front(&q)) {
                const uint32_t n = (p->len + BTC_RATE_MEDIA_OVERHEAD + 167u) / 168u;
                if (link.packets ? held.size() == 8u : in_flight + n > 8u) {
                    break;
                }
                if (link.packets) {
                    held.push_back(n);
                    music.push_back(true);
                }
                in_flight += n;
                btc_rate_sent(&r, p->len);
                btc_media_queue_pop(&q);
            }
        };
        hand_over();
        if (ms > link.browse_at_ms && ms <= link.browse_at_ms + link.browse_ms && !answering && ms >= asked_ms && held.size() < 8u &&
            (link.encoder_ms == 0u || now_us + (int64_t)link.encoder_ms * 1000 < next_pkt_us) &&
            btc_gap_may_send(&gap, now_us, btc_gap_idle(emptied && link.emptied, (int)held.size(), q.count))) {
            btc_gap_sent(&gap);
            emptied = false;
            held.push_back(link.browse_dh3);
            music.push_back(false);
            in_flight += link.browse_dh3;
            answering = shared = true;
        }
        if (stood) {
            window_us = now_us;
            busy_ms   = 0u;
            lost_seen = out.lost;
        } else if (now_us - window_us >= 2000000) {
            const uint8_t before = r.bitpool;
            if (shared) {
                btc_rate_end_shared_window(&r, out.lost - lost_seen);
            } else {
                btc_rate_end_window(&r, busy_ms * 1000u / 20u / 1000u, out.lost - lost_seen);
            }
            shared = false;
            out.moves += r.bitpool != before;
            window_us = now_us;
            busy_ms   = 0u;
            lost_seen = out.lost;
        }
        if (now_us < next_pkt_us) {
            continue;
        }
        uint8_t k = 1u, m = 1u;
        const uint16_t fb = joint_stereo_frame_bytes(&sbc, r.bitpool);
        btc_rate_packing(fb, 168u, link.mtu, &k, &m);
        next_pkt_us += (int64_t)k * frame_us;
        if (q.count == depth) { /* a queue shorter than the array: what btc_media_queue_push does when it is full */
            btc_media_queue_pop(&q);
            if (link.packets) {
                made.erase(made.begin() + (long)std::count(music.begin(), music.end(), true));
            }
            out.lost++;
            out.lost_after_10s += ms > 10000u;
        }
        btc_media_queue_push(&q, pkt, (uint16_t)(k * fb), k);
        if (link.packets) {
            made.emplace_back(ms, k * frame_us);
        }
        hand_over();
        out.most_waiting = q.count > out.most_waiting ? q.count : out.most_waiting;
        if (stood) {
            btc_rate_stood_still(&r, now_us, (uint16_t)(made.size() - 1u), q.count, k, frame_us);
            stood = still;
        } else if (react) {
            const uint8_t before = r.bitpool;
            if (link.start) {
                btc_rate_start_watch(&r, now_us, (uint16_t)(made.size() - 1u), k, frame_us);
            }
            btc_rate_queue(&r, now_us, q.count, depth, k, frame_us);
            out.moves += r.bitpool != before;
        }
        out.lowest = std::min(out.lowest, r.bitpool);
    }
    out.settled = r.bitpool;
    return out;
}

/* Local change: a source that is the peripheral. The central asks every `asks_us`; an answer carries one 3-slot packet, built
 * right after the exchange before it, and the central's next packet acknowledges it. One in a hundred of either side is
 * lost. `counted` false: the load is the time the controller held something, as before. */
struct AskedRun {
    uint32_t lost = 0u;
    uint8_t  settled = 0u, lowest = 0xFFu;
    double   used = 0.0, held = 0.0; /* in the last window */
};

static AskedRun run_asked(uint32_t asks_us, uint8_t start, bool counted, uint32_t seconds, uint32_t seed)
{
    static btc_media_queue_t q;
    static uint8_t pkt[BTC_MEDIA_PKT_MAX];
    sbc_params_t sbc = { SBC_FREQ_44100, 16u, SBC_MODE_JOINT_STEREO, SBC_ALLOC_LOUDNESS, 8u, 35u };
    btc_media_queue_reset(&q);
    btc_rate_t r;
    btc_rate_init(&r, start, 10u, 53u, 168u, 668u, joint_stereo_frame_bytes, &sbc);
    std::minstd_rand rng(seed);
    const auto lossy = [&] { return rng() % 100u == 0u; };
    AskedRun out;
    std::deque<uint32_t> held; /* the 3-slot packets left of each media packet in the controller, at most 8 of them */
    bool     built = false, sent = false; /* the next answer has a packet; the last one had, and it arrived */
    uint64_t next_ask = asks_us;
    int64_t  next_pkt = 0, window = 0;
    uint32_t held_us = 0u, lost_seen = 0u;
    uint16_t answers = 0u, spare = 0u;
    for (uint32_t us = 100u; us <= seconds * 1000000u; us += 100u) {
        held_us += held.empty() ? 0u : 100u;
        if (us >= next_ask) {
            next_ask += asks_us;
            if (!lossy()) { /* heard: the acknowledgement of our last answer, then this one */
                uint32_t left = 0u;
                if (sent) {
                    if (--held.front() == 0u) {
                        held.pop_front();
                    }
                    sent = false;
                }
                for (const uint32_t n : held) {
                    left += n;
                }
                const bool data = built && left != 0u;
                answers++;
                spare += data ? 0u : 1u;
                sent  = data && !lossy();
                built = left != 0u; /* for the one after this: what waits now */
            }
        }
        const auto hand_over = [&] {
            for (const btc_media_pkt_t *p = btc_media_queue_front(&q); p && held.size() < 8u; p = btc_media_queue_front(&q)) {
                held.push_back((p->len + BTC_RATE_MEDIA_OVERHEAD + 167u) / 168u);
                btc_rate_sent(&r, p->len);
                btc_media_queue_pop(&q);
            }
        };
        hand_over();
        if ((int64_t)us - window >= 2000000) {
            const uint32_t held_pct = held_us / 20000u;
            btc_rate_end_window(&r, counted ? btc_rate_busy(held_pct, answers, spare) : held_pct, out.lost - lost_seen);
            out.used   = answers ? 100.0 * (answers - spare) / answers : 0.0;
            out.held   = held_pct;
            out.lowest = std::min(out.lowest, r.bitpool);
            window = us, held_us = 0u, answers = spare = 0u, lost_seen = out.lost;
        }
        if ((int64_t)us < next_pkt) {
            continue;
        }
        uint8_t k = 1u, m = 1u;
        const uint16_t fb = joint_stereo_frame_bytes(&sbc, r.bitpool);
        btc_rate_packing(fb, 168u, 668u, &k, &m);
        next_pkt += (int64_t)k * 2902;
        if (q.count == 32u) {
            out.lost++;
        }
        btc_media_queue_push(&q, pkt, (uint16_t)(k * fb), k);
        hand_over();
        btc_rate_start_watch(&r, us, (uint16_t)(q.count + held.size() - 1u), k, 2902u);
        btc_rate_queue(&r, us, q.count, 32u, k, 2902u);
    }
    out.settled = r.bitpool;
    return out;
}

static int test_rate_when_asked(void)
{
    CHECK(btc_rate_busy(99u, 400u, 100u) == 75u, "a quarter of the answers had nothing to carry: 75 %");
    CHECK(btc_rate_busy(60u, 400u, 100u) == 60u, "never more than the time something was held");
    CHECK(btc_rate_busy(99u, 0u, 0u) == 99u && btc_rate_busy(99u, 49u, 40u) == 99u && btc_rate_busy(99u, 100u, 101u) == 99u,
          "no counts, too few, or wrong ones: the time counts");
    CHECK(btc_rate_busy(100u, 65535u, 0u) == 100u && btc_rate_busy(100u, 1000u, 1000u) == 0u &&
          btc_rate_busy(100u, 1000u, 1u) == 100u, "all or none of them");
    sbc_params_t sbc = { SBC_FREQ_44100, 16u, SBC_MODE_JOINT_STEREO, SBC_ALLOC_LOUDNESS, 8u, 35u };
    btc_rate_t r;
    btc_rate_init(&r, 10u, 10u, 53u, 168u, 668u, joint_stereo_frame_bytes, &sbc);
    printf("  asked every   bitpool by the time held: settled, lowest, lost   by the answers: settled, lowest, lost (used, held)\n");
    for (uint32_t asks_us = 2500u; asks_us <= 10000u; asks_us += 625u) {
        for (const uint8_t start : { (uint8_t)35u, (uint8_t)20u }) {
            for (uint32_t seed = 1u; seed <= 3u; seed++) {
                const AskedRun was = run_asked(asks_us, start, false, 90u, seed);
                const AskedRun now = run_asked(asks_us, start, true, 90u, seed);
                if (seed == 1u) {
                    printf("  %8u us   %36u, %6u, %4u   %23u, %6u, %4u (%.0f %%, %.0f %%)\n", (unsigned)asks_us, was.settled,
                           was.lowest, (unsigned)was.lost, now.settled, now.lowest, (unsigned)now.lost, now.used, now.held);
                }
                CHECK(now.lost == 0u && now.settled >= was.settled, "nothing lost, and no less than before");
                /* what the link carries, three quarters of it: one 3-slot packet an exchange */
                const uint32_t room = 1000000u / asks_us * 75u / 100u; /* a second */
                CHECK(btc_rate_load(&r, btc_rate_step_up(&r, now.settled)) * 345u / 1000u >= room || now.settled >= 50u,
                      "three quarters of the exchanges are used");
            }
        }
    }
    return 0;
}

/* Browsing while the music takes nearly all of the link: it neither makes gaps at a receiver that buffers 150 ms nor costs
 * bitrate, and does not stand still either. An answer of up to 18 packets stands for what one cost on the boards
 * (2026-12-25) with its question and the acknowledgements, more than its length. At 224 packets a second bitpool 42 keeps
 * the link 92 % busy, as there. On one that is 95 % busy an answer of 18 every second is more than what is left. */
static int test_browsing_next_to_music(void)
{
    printf("  3-slot packets/s   away   each answer   gaps, longest, lowest bitpool, answers in 20 s\n");
    for (const uint32_t away : { 0u, 60u, 90u }) {
        for (uint32_t c = 224u; c <= 266u; c += 6u) {
            RateLink l = { away, 300u, 668u, SBC_FREQ_44100, true };
            l.start = true;
            const uint8_t alone = run_rate(c, 35u, true, 32u, 60u, 0u, l).lowest;
            for (const uint32_t n : { 5u, 9u, 13u, 18u }) {
                l.browse_at_ms  = 12000u;
                l.browse_ms     = 20000u;
                l.browse_dh3    = n;
                const RateRun r = run_rate(c, 35u, true, 32u, 60u, 0u, l);
                if (away == 60u && c % 12u == 8u) {
                    printf("  %16u %6u %13u   %4u, %4u ms, %14u, %7u\n", (unsigned)c, (unsigned)away, (unsigned)n,
                           (unsigned)r.gaps, (unsigned)r.late_ms, r.lowest, (unsigned)r.answers);
                }
                CHECK(r.gaps == 0u && r.lost == 0u, "no gap");
                CHECK(r.lowest == alone, "no lower bitpool than without");
                CHECK(r.answers >= 18u, "and answers all the time");
            }
        }
    }
    /* A C3: the link is empty only while the encoder has the CPU. */
    printf("  encoder   3-slot packets/s   answers in 20 s, told of the empty link and not\n");
    for (const uint32_t ms : { 5u, 8u }) {
        for (uint32_t c = 224u; c <= 254u; c += 6u) {
            RateLink l = { 0u, 300u, 668u, SBC_FREQ_44100, true };
            l.start        = true;
            l.browse_at_ms = 12000u;
            l.browse_ms    = 20000u;
            l.browse_dh3   = 2u;
            l.encoder_ms   = ms;
            const RateRun r = run_rate(c, 35u, true, 32u, 60u, 0u, l);
            l.emptied = false;
            const RateRun was = run_rate(c, 35u, true, 32u, 60u, 0u, l);
            printf("  %4u ms   %16u   %7u, %7u\n", (unsigned)ms, (unsigned)c, (unsigned)r.answers, (unsigned)was.answers);
            CHECK(r.gaps == 0u && r.lost == 0u && r.answers >= 100u, "no gap, and five answers a second");
        }
    }
    return 0;
}

/* The first seconds: gaps at a receiver that buffers 150 ms, with and without btc_rate_start_watch. At bitpool 35 the
 * stream asks for 207 3-slot packets a second. */
static int test_rate_at_the_start(void)
{
    sbc_params_t sbc = { SBC_FREQ_44100, 16u, SBC_MODE_JOINT_STEREO, SBC_ALLOC_LOUDNESS, 8u, 35u };
    btc_rate_t r;
    btc_rate_init(&r, 10u, 10u, 53u, 168u, 668u, joint_stereo_frame_bytes, &sbc);
    printf("  3-slot packets/s   away      without: gaps, longest, settled    with: gaps, longest, lowest, settled\n");
    for (const uint16_t depth : { 32u, 12u }) {
        for (const uint32_t away : { 0u, 60u, 90u }) {
            for (uint32_t c = 90u; c <= 240u; c += 10u) {
                RateLink l = { away, 300u, 668u, SBC_FREQ_44100, true };
                const RateRun was = run_rate(c, 35u, true, depth, 60u, 0u, l);
                l.start = true;
                const RateRun now = run_rate(c, 35u, true, depth, 60u, 0u, l);
                if (depth == 32u) {
                    printf("  %16u %6u   %14u, %4u ms, %7u   %11u, %4u ms, %6u, %7u\n", (unsigned)c, (unsigned)away,
                           (unsigned)was.gaps, (unsigned)was.late_ms, was.settled, (unsigned)now.gaps,
                           (unsigned)now.late_ms, now.lowest, now.settled);
                }
                CHECK(now.gaps <= was.gaps && now.lost <= was.lost, "never more gaps, never more lost");
                CHECK(now.gaps <= (c < 160u ? 1u : 0u), "no gap when the link carries three quarters of it");
                uint8_t near = btc_rate_step_down(&r, btc_rate_step_down(&r, was.settled));
                near = depth == 12u ? btc_rate_step_down(&r, near) : near; /* what it is held to fills that queue at the start */
                CHECK(now.settled >= near, "not much below before");
                CHECK(c < 210u || now.lowest >= 34u, "a link that carries it keeps it, absences or not");
                /* and after a pause: where it was, without a gap */
                const RateRun again = run_rate(c, now.settled, true, depth, 60u, 0u, l);
                CHECK(again.gaps == 0u && again.lost == 0u, "no gap after a pause");
            }
        }
    }
    /* Longer absences, further apart: the queue empties before each. */
    for (uint32_t c = 220u; c <= 400u; c += 20u) {
        for (uint32_t phase = 0u; phase < 410u; phase += 10u) {
            RateLink l = { 120u, 410u, 668u, SBC_FREQ_44100, true };
            l.start    = true;
            l.phase_ms = phase;
            CHECK(run_rate(c, 35u, true, 32u, 6u, 0u, l).lowest >= 34u, "absences alone take nothing down");
        }
    }
    /* A link that has only just come up: nothing in the first 0.15 s, 3-slot packets from then on. On the boards
     * (2026-12-25, an ESP32-C6 that paged an ESP32-C3) that was taken for a link that carries next to nothing. */
    printf("  3-slot packets/s   away      nothing for 0.15 s first: gaps, lowest, settled after 20 s\n");
    for (const uint32_t away : { 0u, 60u, 90u }) {
        for (uint32_t c = 120u; c <= 240u; c += 20u) {
            RateLink l = { away, 300u, 668u, SBC_FREQ_44100, true };
            l.start   = true;
            const RateRun live = run_rate(c, 35u, true, 32u, 60u, 0u, l);
            l.dead_ms = 150u;
            const RateRun now = run_rate(c, 35u, true, 32u, 20u, 0u, l);
            l.start = false;
            const RateRun was = run_rate(c, 35u, true, 32u, 20u, 0u, l);
            printf("  %16u %6u   %33u, %6u, %7u\n", (unsigned)c, (unsigned)away, (unsigned)now.gaps, now.lowest, now.settled);
            CHECK(now.gaps <= (c < 180u ? 1u : 0u) && now.gaps <= was.gaps && now.lost == 0u, "no more gaps for that");
            CHECK(btc_rate_load(&r, now.lowest) * 100u >= std::min(c * 1000u / 345u, 600u) * 45u, "not less than half of it");
            CHECK(now.settled >= btc_rate_step_down(&r, btc_rate_step_down(&r, live.settled)), "back up within 20 s");
        }
    }
    /* A role switch or a new key: the link stands still for 0.1 to 0.7 s, right after the start, in the first seconds or
     * later. Nothing but that must not cost any sound quality for longer than it takes. */
    printf("  still at, for     3-slot packets/s   without telling: lowest, after 20 s    told: lowest, after 20 s, lost\n");
    for (const uint32_t at : { 100u, 180u, 700u, 3000u, 9000u }) {
        for (const uint32_t len : { 100u, 300u, 450u, 700u }) {
            for (uint32_t c = 120u; c <= 280u; c += 20u) {
                for (const uint32_t away : { 0u, 60u }) {
                    RateLink l = { away, 300u, 668u, SBC_FREQ_44100, true };
                    l.start = true;
                    const RateRun live = run_rate(c, 35u, true, 32u, 20u, 0u, l);
                    l.still_at_ms = at;
                    l.still_ms    = len;
                    const RateRun was = run_rate(c, 35u, true, 32u, 20u, 0u, l);
                    l.told = true;
                    const RateRun now = run_rate(c, 35u, true, 32u, 20u, 0u, l);
                    if (away == 60u && (at == 180u || at == 9000u) && (len == 300u || len == 700u) && c % 40u == 0u) {
                        printf("  %5u %5u ms %16u   %23u, %11u   %14u, %11u, %4u\n", (unsigned)at, (unsigned)len,
                               (unsigned)c, was.lowest, was.settled, now.lowest, now.settled, (unsigned)now.lost);
                    }
                    CHECK(now.lost == 0u || len > 300u || c < 160u, "a queue of 32 packets covers 0.3 s");
                    CHECK(now.lowest >= btc_rate_step_down(&r, btc_rate_step_down(&r, live.lowest)), "a standstill is no slow link");
                    CHECK(now.settled >= btc_rate_step_down(&r, btc_rate_step_down(&r, live.settled)), "nor later on");
                    CHECK(c < 240u || now.lowest >= 34u, "a link that carries it keeps it");
                }
            }
        }
    }
    /* A packet of 5 frames, 14.5 ms, every 14.5 ms; `waiting` of them by the time since the start. */
    std::vector<int64_t> steps; /* when, in ms */
    const auto play = [&](int64_t from_ms, int64_t to_ms, auto waiting) {
        for (int64_t us = from_ms * 1000; us < to_ms * 1000; us += 14512) {
            const uint8_t before = r.bitpool;
            if (btc_rate_start_watch(&r, us + 1, (uint16_t)waiting(us / 1000), 5u, 2902u) != before) {
                steps.push_back(us / 1000);
            }
        }
        return r.bitpool;
    };
    const auto fresh = [&] { btc_rate_init(&r, 35u, 10u, 53u, 168u, 668u, joint_stereo_frame_bytes, &sbc); };
    fresh();
    const uint8_t top = r.bitpool;
    CHECK(play(0, 1000, [](int64_t ms) { return ms % 290 < 270 ? 9 : 0; }) == top, "empty for a moment in every 0.3 s");
    fresh();
    CHECK(play(0, 290, [](int64_t) { return 9; }) == top && play(290, 400, [](int64_t) { return 9; }) < top,
          "0.3 to 0.4 s without such a moment");
    fresh();
    const uint8_t down = play(0, 600, [](int64_t ms) { return ms / 50; }); /* 29 % stay behind */
    CHECK(down < top && btc_rate_load(&r, down) * 100u <= btc_rate_load(&r, top) * 73u && down >= 20u,
          "down by about that");
    CHECK(btc_rate_end_window(&r, 100u, 0u) == down && btc_rate_end_window(&r, 100u, 0u) == down,
          "busy with what has stayed behind: no further down for that");
    CHECK(btc_rate_end_window(&r, 100u, 1u) < down, "but a packet lost counts");
    /* The way up from there: one step to where the load leaves no more room, by the busiest of three windows; the next ones
     * as ever. */
    const auto up_from = [&](uint32_t busy1, uint32_t busy2, uint32_t busy3) {
        fresh();
        play(0, 600, [](int64_t ms) { return ms / 20; }); /* 73 % stay behind */
        play(600, 5100, [](int64_t) { return 0; });
        const uint8_t low = r.bitpool;
        const bool waits = btc_rate_end_window(&r, busy1, 0u) == low && btc_rate_end_window(&r, busy2, 0u) == low;
        btc_rate_end_window(&r, busy3, 0u);
        return waits ? low : 0xFFu;
    };
    const uint8_t low = up_from(40u, 40u, 40u);
    CHECK(low != 0xFFu && low < 20u && r.bitpool > btc_rate_step_up(&r, btc_rate_step_up(&r, low)), "several steps at once");
    CHECK(40u * btc_rate_load(&r, r.bitpool) < 85u * btc_rate_load(&r, low) &&
          40u * btc_rate_load(&r, btc_rate_step_up(&r, r.bitpool)) >= 85u * btc_rate_load(&r, low), "as far as there is room");
    const uint8_t far = r.bitpool;
    for (int i = 0; i < 3; i++) {
        btc_rate_end_window(&r, 10u, 0u);
    }
    CHECK(r.bitpool == btc_rate_step_up(&r, far), "one step at a time after that");
    for (int k = 0; k < 3; k++) {
        CHECK(up_from(k == 0 ? 65u : 40u, k == 1 ? 65u : 40u, k == 2 ? 65u : 40u) == low &&
              65u * btc_rate_load(&r, r.bitpool) < 85u * btc_rate_load(&r, low) && r.bitpool > low, "the busiest one says how far");
    }
    CHECK(up_from(40u, 40u, 90u) == low && r.bitpool == low, "no room, no step");
    CHECK(up_from(1u, 1u, 1u) == low && r.bitpool == 53u, "to the highest there is, and no further");
    /* The queue fills up after all, once: down, what is lost by the end of that window is the same moment, and three good
     * windows later all the way. Again within BTC_RATE_AGAIN_WINDOWS: held, and step by step. */
    CHECK(up_from(90u, 90u, 90u) == low, "still from the start");
    const auto fill = [&](int64_t at_us) {
        btc_rate_queue(&r, at_us, 20u, 32u, 5u, 2902u);
        btc_rate_sent(&r, 5000u);
        const uint8_t down = btc_rate_queue(&r, at_us + 500000, 31u, 32u, 5u, 2902u);
        btc_rate_queue(&r, at_us + 600000, 0u, 32u, 5u, 2902u);
        return btc_rate_end_window(&r, 99u, 7u) == down ? down : (uint8_t)0u;
    };
    const uint8_t full = fill(10000000);
    CHECK(full != 0u && full < low, "down, once");
    CHECK(btc_rate_end_window(&r, 40u, 0u) == full && btc_rate_end_window(&r, 40u, 0u) == full, "not up at once");
    CHECK(btc_rate_end_window(&r, 40u, 0u) > btc_rate_step_up(&r, btc_rate_step_up(&r, full)), "then several steps");
    const uint8_t again = fill(20000000);
    for (uint32_t i = 0; i < BTC_RATE_HOLD_WINDOWS + BTC_RATE_UP_WINDOWS; i++) {
        CHECK(again != 0u && r.bitpool == again, "down and held");
        btc_rate_end_window(&r, 5u, 0u);
    }
    CHECK(r.bitpool == btc_rate_step_up(&r, again), "the second time step by step");
    for (uint32_t i = 0; i < BTC_RATE_AGAIN_WINDOWS; i++) {
        btc_rate_end_window(&r, 99u, 0u);
    }
    CHECK(fill(90000000) != 0u && r.hold_windows == 0u && r.glimpse, "a minute later it counts as the first again");
    /* A loss before: the link is not what it looked like, so step by step. */
    fresh();
    play(0, 600, [](int64_t ms) { return ms / 20; });
    play(600, 5100, [](int64_t) { return 0; });
    const uint8_t less = btc_rate_end_window(&r, 40u, 1u);
    for (uint32_t i = 0; i < BTC_RATE_HOLD_WINDOWS + BTC_RATE_UP_WINDOWS; i++) {
        btc_rate_end_window(&r, 20u, 0u);
    }
    CHECK(less < low && r.bitpool == btc_rate_step_up(&r, less), "after a loss step by step");
    /* Nothing in the first 0.15 s, then nearly everything: down by what stayed behind since the start, not in the 0.15 s. */
    fresh();
    const uint8_t late = play(0, 420, [](int64_t ms) { return ms < 150 ? ms * 10 / 145 : 10 + (ms - 150) / 80; });
    CHECK(late < top && btc_rate_load(&r, late) * 100u >= btc_rate_load(&r, top) * 40u, "a slow beginning is not all");
    /* And the same after a step down: what waited by then is not counted a second time. */
    fresh();
    const uint8_t once = play(0, 400, [](int64_t) { return 4; });
    const uint8_t twice = play(400, 1300, [](int64_t ms) { return std::min<int64_t>(18, 4 + (ms - 400) / 10); });
    CHECK(once < top && twice < once && btc_rate_load(&r, twice) * 100u >= btc_rate_load(&r, once) * 65u,
          "by what has come since");
    fresh();
    steps.clear();
    play(0, 2000, [](int64_t ms) { return ms < 520 ? ms / 50 : std::max<int64_t>(0, 10 - (ms - 520) / 70); });
    CHECK(steps.size() == 1u, "what waits gets less: once is enough");
    fresh();
    steps.clear();
    play(0, 1500, [](int64_t ms) { return ms < 520 ? ms / 50 : ms < 700 ? 0 : 9; });
    CHECK(steps.size() == 2u && steps[1] - steps[0] >= 790 && steps[1] - steps[0] <= 850,
          "as much again: once more, 0.8 s after the first");
    fresh();
    CHECK(play(0, 5100, [](int64_t) { return 1; }) == top && play(5100, 9000, [](int64_t) { return 9; }) == top,
          "the start is over: btc_rate_queue watches now");
    CHECK(btc_rate_end_window(&r, 100u, 0u) < top, "and the windows");
    /* A careful start: nothing stays behind, so the windows of the first 5 s count for the way up, all the way after 6 s
     * instead of 11. Not when something had stayed behind, nor for the way down. */
    const auto careful = [&](uint32_t busy, int64_t behind_ms, uint32_t windows) {
        btc_rate_init(&r, 17u, 10u, 53u, 168u, 668u, joint_stereo_frame_bytes, &sbc);
        play(0, 1990, [&](int64_t ms) { return ms < 900 ? ms * behind_ms / 14512 : 0; });
        for (uint32_t i = 1u; i < windows; i++) {
            btc_rate_end_window(&r, busy, 0u);
            play(2000 * i - 10, 2000 * i + 1990, [](int64_t) { return 0; });
        }
        return btc_rate_end_window(&r, busy, 0u);
    };
    CHECK(careful(40u, 0, 3u) > btc_rate_step_up(&r, btc_rate_step_up(&r, 17u)), "three good windows from the start: several steps up");
    btc_rate_init(&r, 17u, 10u, 53u, 168u, 668u, joint_stereo_frame_bytes, &sbc);
    const uint8_t first = r.bitpool;
    CHECK(careful(100u, 0, 2u) == first, "busy in the first seconds: not down for that");
    CHECK(careful(40u, 400, 3u) < first, "something stayed behind: not up yet");
    /* The queue fills up at the start: as little to go by, so the way up is as after btc_rate_start_watch, and what waits
     * then has 0.8 s from its next look to get less. */
    const auto overflow = [&](int64_t at_ms) {
        fresh();
        play(0, at_ms - 500, [](int64_t) { return 0; });
        btc_rate_queue(&r, (at_ms - 500) * 1000, 0u, 32u, 5u, 2902u);
        btc_rate_sent(&r, 12000u);
        return btc_rate_queue(&r, at_ms * 1000, 30u, 32u, 5u, 2902u);
    };
    const uint8_t cut = overflow(700);
    btc_rate_queue(&r, 800000, 0u, 32u, 5u, 2902u);
    play(700, 5200, [](int64_t) { return 0; });
    for (int i = 0; i < 4; i++) { /* the window it fell into, and three */
        CHECK(r.bitpool == cut && cut < top, "down, and not up at once");
        btc_rate_end_window(&r, 10u, 0u);
    }
    CHECK(r.bitpool > btc_rate_step_up(&r, btc_rate_step_up(&r, cut)), "after a full queue at the start: several steps up");
    overflow(700);
    steps.clear();
    play(700, 2200, [](int64_t) { return 9; });
    CHECK(steps.size() == 1u && steps[0] >= 1780 && steps[0] <= 1850, "not twice for the same, but if it stays that way");
    /* A standstill: the windows before it do not count for the way up, nor does a loss in the window it fell into. */
    fresh();
    play(0, 5100, [](int64_t) { return 0; });
    btc_rate_end_window(&r, 10u, 0u);
    btc_rate_end_window(&r, 10u, 0u);
    btc_rate_stood_still(&r, 6000000, 0u, 0u, 5u, 2902u);
    play(6000, 11200, [](int64_t) { return 0; });
    btc_rate_end_window(&r, 10u, 0u);
    btc_rate_end_window(&r, 10u, 0u);
    CHECK(r.bitpool == top && btc_rate_end_window(&r, 10u, 0u) > btc_rate_step_up(&r, top), "three windows after it, then all the way");
    const uint8_t slow = overflow(700);
    CHECK(btc_rate_end_window(&r, 100u, 0u) == slow, "the queue empties");
    btc_rate_stood_still(&r, 1000000, 28u, 20u, 5u, 2902u);
    CHECK(btc_rate_end_window(&r, 100u, 1u) == slow && btc_rate_end_window(&r, 100u, 1u) < slow, "the second loss counts");
    btc_rate_init(&r, 35u, 10u, 53u, 168u, 668u, joint_stereo_frame_bytes, &sbc);
    btc_rate_set_limits(&r, 60u, 70u);
    const uint8_t found = btc_rate_end_window(&r, 100u, 1u);
    btc_rate_resume(&r);
    CHECK(found < 35u && r.bitpool == found && r.down_pct == 70u && r.max_bitpool == 53u, "a pause changes nothing");
    return 0;
}

/* Local change: a link with room for 35 is as good as gone for 1.5 s, once: the bitpool has to come down for it and must not
 * stay there (2026-12-26: 42 to 13 for five bad seconds, and 13 to 17 for the next 25). */
static int test_rate_after_a_bad_moment(void)
{
    for (const uint16_t depth : { 32u, 16u }) {
        RateLink link;
        link.packets = link.start = true;
        const RateRun calm = run_rate(300u, 35u, true, depth, 60u, 0u, link);
        link.still_at_ms = 20000u;
        link.still_ms    = 1500u;
        const RateRun bad = run_rate(300u, 35u, true, depth, 60u, 0u, link);
        printf("  a bad moment at 20 s: bitpool %u, without it %u, lowest %u\n", bad.settled, calm.settled, bad.lowest);
        CHECK(calm.settled >= 35u && bad.lowest < 25u, "the moment is bad enough to matter");
        CHECK(bad.settled == calm.settled, "40 s later all is as before");
    }
    return 0;
}

static int test_rate_on_a_link_that_falls_behind(void)
{
    sbc_params_t sbc = { SBC_FREQ_44100, 16u, SBC_MODE_JOINT_STEREO, SBC_ALLOC_LOUDNESS, 8u, 35u };
    btc_rate_t r;
    btc_rate_init(&r, 10u, 10u, 53u, 168u, 668u, joint_stereo_frame_bytes, &sbc);

    printf("  3-slot packets/s   windows only: lost, bitpool   with the queue watched: lost, bitpool, moves, most waiting\n");
    for (uint32_t c = 90u; c <= 240u; c += 10u) {
        const RateRun was = run_rate(c, 35u, false, 32u, 60u);
        const RateRun now = run_rate(c, 35u, true, 32u, 60u);
        printf("  %16u   %18u, %7u   %28u, %7u, %5u, %12u\n", (unsigned)c, (unsigned)was.lost, was.settled,
               (unsigned)now.lost, now.settled, (unsigned)now.moves, (unsigned)now.most_waiting);
        CHECK(now.lost <= was.lost, "watching the queue never loses more");
        CHECK(now.lost_after_10s == 0u, "nothing is lost once the stream has settled");
        CHECK(now.lost == 0u, "the bitpool comes down before the queue is full");
        CHECK(now.settled >= btc_rate_step_down(&r, was.settled), "and the sound is at most one step below before");
        CHECK(btc_rate_load(&r, now.settled) * 34453u / 100000u <= c, "the link carries what the bitpool asks for");
    }
    /* A short queue (the low memory setting) and a link that gets worse while playing. */
    for (uint32_t c = 120u; c <= 240u; c += 20u) {
        const RateRun low = run_rate(c, 35u, true, 12u, 60u);
        CHECK(low.lost_after_10s == 0u, "a short queue settles too");
        const RateRun worse = run_rate(230u, 35u, true, 32u, 60u, c);
        CHECK(worse.lost == 0u, "a link that gets worse in the middle loses nothing");
    }
    /* A short queue, media packets counted when the controller takes them, and longer absences: the queue is over full
     * in each of them and nearly empty in between, so the measurement can fall on the good moments every time. What the
     * windows lose takes the bitpool down then (it stayed where it was, losing five packets a second for ever). */
    const RateLink links[] = {
        { 120u, 400u, 335u, SBC_FREQ_32000, true }, { 120u, 410u, 668u, SBC_FREQ_44100, true },
        { 120u, 400u, 335u, SBC_FREQ_44100, true }, { 120u, 400u, 668u, SBC_FREQ_44100, true },
        { 90u, 300u, 335u, SBC_FREQ_48000, true },
    };
    for (const RateLink &l : links) {
        for (const uint16_t depth : { 8u, 12u, 32u }) {
            for (uint32_t c = 90u; c <= 200u; c += 10u) {
                const RateRun was = run_rate(c, 35u, false, depth, 60u, 0u, l);
                const RateRun now = run_rate(c, 35u, true, depth, 60u, 0u, l);
                CHECK(now.lost_after_10s <= was.lost_after_10s + 12u, "a loss that goes on takes the bitpool down");
            }
        }
    }
    return 0;
}

/* =========================================================================
 * 5. L2CAP + SDP + AVDTP 1.3 + RTP SBC Media + AVRCP Test
 * ========================================================================= */
struct MockSink {
    btc_upper_t          src = {};
    std::deque<std::vector<uint8_t>> to_sink;
    std::deque<std::vector<uint8_t>> to_src;

    uint16_t sdp_src_cid   = 0;
    uint16_t sig_src_cid   = 0;
    uint16_t media_src_cid = 0;
    uint16_t avctp_src_cid = 0;

    bool     ready      = false;
    bool     streaming  = false;
    bool     avrcp_up   = false;
    int      media_pkts = 0;
    uint16_t last_media_len = 0;
    uint16_t last_media_seq = 0;  /* RTP sequence number and timestamp of the last media packet */
    uint32_t last_media_ts  = 0;
    bool     refuse_sends   = false; /* as a controller with no room: the stack's send hook returns false */
    int      refuse_audio   = 0;     /* so many requests for the AVDTP signalling channel get refuse_result */
    uint16_t refuse_result  = 0x0004u; /* Connection refused - no resources available */
    int      sig_conn_reqs  = 0;     /* requests for the AVDTP signalling channel seen */
    std::vector<uint8_t> last_avctp;  /* the last AVCTP frame the source sent */
    bt_classic_media_cmd_t last_cmd = BTC_MEDIA_CMD_NONE;
};

static bool mock_send_from_src(void *ctx, const uint8_t *sdu, uint16_t len)
{
    auto *m = static_cast<MockSink *>(ctx);
    if (m->refuse_sends) {
        return false;
    }
    m->to_sink.emplace_back(sdu, sdu + len);
    return true;
}

static void mock_send_to_src(MockSink *m, uint16_t dcid, const uint8_t *pay, uint16_t plen)
{
    std::vector<uint8_t> sdu(4u + plen);
    sdu[0] = (uint8_t)(plen & 0xFFu);
    sdu[1] = (uint8_t)((plen >> 8) & 0xFFu);
    sdu[2] = (uint8_t)(dcid & 0xFFu);
    sdu[3] = (uint8_t)((dcid >> 8) & 0xFFu);
    if (plen > 0u) std::memcpy(&sdu[4], pay, plen);
    m->to_src.push_back(std::move(sdu));
}

static void mock_sink_handle_pdu(MockSink *m, const uint8_t *sdu, uint16_t len)
{
    if (len < 4u) return;
    uint16_t plen = (uint16_t)(sdu[0] | (sdu[1] << 8));
    uint16_t cid  = (uint16_t)(sdu[2] | (sdu[3] << 8));
    const uint8_t *p = &sdu[4];

    if (cid == 0x0001u) {
        /* L2CAP Signaling */
        uint8_t code = p[0], id = p[1];
        if (code == 0x02u /* CONN_REQ */) {
            uint16_t psm  = (uint16_t)(p[4] | (p[5] << 8));
            uint16_t scid = (uint16_t)(p[6] | (p[7] << 8));
            uint16_t dcid = 0x0060u;
            if (psm == 0x0001u)      { dcid = 0x0061u; m->sdp_src_cid = scid; }
            else if (psm == 0x0019u) {
                if (m->sig_src_cid == 0) {
                    m->sig_conn_reqs++;
                    if (m->refuse_audio > 0) {
                        m->refuse_audio--;
                        uint8_t no[12] = { 0x03u, id, 8, 0, 0, 0, (uint8_t)scid, (uint8_t)(scid >> 8),
                                           (uint8_t)m->refuse_result, (uint8_t)(m->refuse_result >> 8), 0, 0 };
                        mock_send_to_src(m, 0x0001u, no, sizeof(no));
                        return;
                    }
                }
                if (m->sig_src_cid == 0) { dcid = 0x0062u; m->sig_src_cid = scid; }
                else                     { dcid = 0x0063u; m->media_src_cid = scid; }
            } else if (psm == 0x0017u) { dcid = 0x0064u; m->avctp_src_cid = scid; }

            uint8_t rsp[12] = { 0x03u, id, 8, 0,
                                (uint8_t)dcid, (uint8_t)(dcid >> 8),
                                (uint8_t)scid, (uint8_t)(scid >> 8),
                                0, 0, 0, 0 };
            mock_send_to_src(m, 0x0001u, rsp, sizeof(rsp));

            uint8_t creq[12] = { 0x04u, 0x21u, 8, 0,
                                 (uint8_t)scid, (uint8_t)(scid >> 8), 0, 0,
                                 0x01u, 0x02u, 0xA0u, 0x02u /* MTU 672 */ };
            mock_send_to_src(m, 0x0001u, creq, sizeof(creq));
        } else if (code == 0x04u /* CONF_REQ */) {
            uint16_t dcid = (uint16_t)(p[4] | (p[5] << 8));
            uint16_t scid = (dcid == 0x0061u) ? m->sdp_src_cid :
                            (dcid == 0x0062u) ? m->sig_src_cid :
                            (dcid == 0x0063u) ? m->media_src_cid : m->avctp_src_cid;
            uint8_t crsp[10] = { 0x05u, id, 6, 0,
                                 (uint8_t)scid, (uint8_t)(scid >> 8), 0, 0, 0, 0 };
            mock_send_to_src(m, 0x0001u, crsp, sizeof(crsp));
        } else if (code == 0x06u /* DISCONN_REQ */) {
            uint8_t drsp[8] = { 0x07u, id, 4, 0, p[4], p[5], p[6], p[7] };
            mock_send_to_src(m, 0x0001u, drsp, sizeof(drsp));
        }
        return;
    }

    if (cid == 0x0061u /* SDP */) {
        uint8_t rsp[9] = { 0x07u /* SearchAttrRsp */, p[1], p[2], 0x00, 0x04, 0x00, 0x01, 0x00, 0x00 };
        mock_send_to_src(m, m->sdp_src_cid, rsp, sizeof(rsp));
    } else if (cid == 0x0062u /* AVDTP Sig */) {
        uint8_t lbl = (uint8_t)(p[0] & 0xF0u);
        uint8_t sig = (uint8_t)(p[1] & 0x3Fu);
        if (sig == 0x01u /* DISCOVER */) {
            /* SEP #2: Audio Sink */
            uint8_t r[4] = { (uint8_t)(lbl | 0x02u), 0x01u, (uint8_t)(2u << 2), 0x08u /* Audio SNK */ };
            mock_send_to_src(m, m->sig_src_cid, r, sizeof(r));
        } else if (sig == 0x02u /* GET_CAPABILITIES */) {
            uint8_t r[12] = {
                (uint8_t)(lbl | 0x02u), 0x02u,
                0x01u, 0x00u, /* Media Transport */
                0x07u, 0x06u, 0x00u, 0x00u, 0x3Fu /* 44.1/48k, all modes */, 0x15u /* 16blk,8sb,Loud */, 2u, 53u
            };
            mock_send_to_src(m, m->sig_src_cid, r, sizeof(r));
        } else if (sig == 0x03u || sig == 0x06u || sig == 0x07u || sig == 0x09u) {
            uint8_t r[2] = { (uint8_t)(lbl | 0x02u), sig };
            mock_send_to_src(m, m->sig_src_cid, r, sizeof(r));
        }
    } else if (cid == 0x0064u /* AVCTP */) {
        m->last_avctp.assign(p, p + plen);
    } else if (cid == 0x0063u /* AVDTP Media */) {
        m->media_pkts++;
        m->last_media_len = plen;
        if (plen >= 12u) {
            m->last_media_seq = (uint16_t)((p[2] << 8) | p[3]);
            m->last_media_ts  = ((uint32_t)p[4] << 24) | ((uint32_t)p[5] << 16) | ((uint32_t)p[6] << 8) | p[7];
        }
    }
}

static void pump_upper(MockSink &m)
{
    int guard = 0;
    while ((!m.to_sink.empty() || !m.to_src.empty()) && guard++ < 256) {
        while (!m.to_sink.empty()) {
            auto pkt = std::move(m.to_sink.front());
            m.to_sink.pop_front();
            mock_sink_handle_pdu(&m, pkt.data(), (uint16_t)pkt.size());
        }
        while (!m.to_src.empty()) {
            auto pkt = std::move(m.to_src.front());
            m.to_src.pop_front();
            btc_upper_on_l2cap_pdu(&m.src, pkt.data(), (uint16_t)pkt.size());
        }
    }
}

static int test_l2cap_avdtp_avrcp(void)
{
    MockSink m;
    btc_upper_ops_t ops = {
        .ctx            = &m,
        .send_l2cap_pdu = mock_send_from_src,
        .on_avdtp_ready = [](void *c, const sbc_params_t *, uint16_t) { static_cast<MockSink *>(c)->ready = true; },
        .on_stream_state = [](void *c, bool s) { static_cast<MockSink *>(c)->streaming = s; },
        .on_avrcp_state = [](void *c, bool up) { static_cast<MockSink *>(c)->avrcp_up = up; },
        .on_media_cmd   = [](void *c, bt_classic_media_cmd_t cmd) { static_cast<MockSink *>(c)->last_cmd = cmd; },
        .on_peer_volume = nullptr,
        .on_stream_config = nullptr, /* local change: every member named (GCC and clang -Wextra) */
        .on_media_rx    = nullptr,
        .on_delay_report = nullptr,
        .on_avdtp_result = nullptr,
        .on_avrcp_event = nullptr,
        .player_take    = nullptr,
        .player_give    = nullptr,
        .on_rfcomm_chan = nullptr, /* local change: voice */
        .on_rfcomm_pdu  = nullptr,
        .on_sdp_result  = nullptr,
        .link_encrypted = nullptr,
        .link_paused = nullptr,
    };

    btc_upper_init(&m.src, &ops, 35u, true);
    btc_upper_start_initiator(&m.src);
    pump_upper(m);

    CHECK(m.ready, "SDP -> AVDTP DISCOVER..OPEN -> Media L2CAP ready");
    CHECK(m.avrcp_up, "AVRCP AVCTP L2CAP channel opened");
    CHECK(m.src.negotiated_sbc.freq == SBC_FREQ_44100 && m.src.negotiated_sbc.bitpool == 35u,
          "Negotiated 44.1 kHz Joint-Stereo bitpool=35");

    {
        /* The configuration allows every bitpool the speaker takes, so that the stream can follow the link. */
        uint8_t bp_min = 0, bp_max = 0;
        btc_upper_bitpool_range(&m.src, &bp_min, &bp_max);
        CHECK(bp_min == 2u && bp_max == 53u, "the configured bitpool range is the speaker's, 2 to 53");
    }
    CHECK(btc_upper_request_start(&m.src), "AVDTP_START sent");
    pump_upper(m);
    CHECK(m.streaming && btc_upper_can_send_media(&m.src), "AVDTP streaming active");

    uint8_t dummy_sbc[83 * 3] = {};
    CHECK(btc_upper_send_media_packet(&m.src, dummy_sbc, sizeof(dummy_sbc), 3u, 128u), "Sent RTP+SBC media packet");
    pump_upper(m);
    CHECK(m.media_pkts == 1 && m.last_media_len == 12u + 1u + 83u * 3u, "Sink received exact 262-byte RTP+SBC PDU");

    /* A packet the controller has no room for waits and is offered again (btc_media_queue.h). The sequence number
     * and the timestamp belong to packets that went out: were they counted on every offer, the speaker would see
     * packets missing that it has in fact received. A packet that is given up is counted, so that the speaker
     * sees that one as missing. */
    const uint16_t seq1 = m.last_media_seq;
    const uint32_t ts1  = m.last_media_ts;
    m.refuse_sends = true;
    CHECK(!btc_upper_send_media_packet(&m.src, dummy_sbc, sizeof(dummy_sbc), 3u, 128u), "no room: the packet is not sent");
    CHECK(!btc_upper_send_media_packet(&m.src, dummy_sbc, sizeof(dummy_sbc), 3u, 128u), "nor on the second offer");
    m.refuse_sends = false;
    CHECK(btc_upper_send_media_packet(&m.src, dummy_sbc, sizeof(dummy_sbc), 3u, 128u), "room again: it goes out");
    pump_upper(m);
    CHECK(m.media_pkts == 2, "the packet that waited arrives");
    CHECK(m.last_media_seq == (uint16_t)(seq1 + 1u), "with the next sequence number, whatever the number of offers");
    CHECK(m.last_media_ts == ts1 + 3u * 128u, "and the timestamp of the samples that follow the first packet");
    btc_upper_skip_media_packet(&m.src, 3u, 128u);
    CHECK(btc_upper_send_media_packet(&m.src, dummy_sbc, sizeof(dummy_sbc), 3u, 128u), "the packet after a lost one");
    pump_upper(m);
    CHECK(m.last_media_seq == (uint16_t)(seq1 + 3u) && m.last_media_ts == ts1 + 3u * 3u * 128u,
          "a packet given up leaves its gap in the sequence numbers and the timestamps");

    /* Simulate speaker user pressing NEXT track button via AVRCP PASSTHROUGH (0x4B) */
    uint8_t pt_next[8] = { 0x10u /* label=1, cmd */, 0x11, 0x0E, 0x00u /* Control */, 0x48u, 0x7Cu, 0x4Bu, 0x00u };
    mock_send_to_src(&m, 0x0042u /* local AVCTP cid? find dynamically */, pt_next, sizeof(pt_next));
    for (size_t i = 0; i < BTC_L2CAP_MAX_CHANS; i++) {
        if (m.src.chans[i].state == BTC_CHAN_OPEN && m.src.chans[i].role == BTC_CHAN_ROLE_AVCTP) {
            m.to_src.clear();
            mock_send_to_src(&m, m.src.chans[i].local_cid, pt_next, sizeof(pt_next));
            break;
        }
    }
    pump_upper(m);
    CHECK(m.last_cmd == BTC_MEDIA_CMD_NEXT, "AVRCP PASSTHROUGH NEXT button decoded");

    /* The source lists EVENT_PLAYBACK_STATUS_CHANGED among its events (GetCapabilities), so a speaker that
     * registers for it gets INTERIM with the status, not a rejection it may answer by asking again. */
    uint8_t reg_status[18] = { 0x20u /* label=2, cmd */, 0x11, 0x0E, 0x03u /* Notify */, 0x48u, 0x00u,
                               0x00, 0x19, 0x58, 0x31u /* RegisterNotification */, 0x00u, 0x00, 0x05,
                               0x01u /* PLAYBACK_STATUS_CHANGED */, 0x00, 0x00, 0x00, 0x00 };
    m.last_avctp.clear();
    for (size_t i = 0; i < BTC_L2CAP_MAX_CHANS; i++) {
        if (m.src.chans[i].state == BTC_CHAN_OPEN && m.src.chans[i].role == BTC_CHAN_ROLE_AVCTP) {
            mock_send_to_src(&m, m.src.chans[i].local_cid, reg_status, sizeof(reg_status));
            break;
        }
    }
    pump_upper(m);
    CHECK(m.last_avctp.size() == 15u && m.last_avctp[0] == 0x22u /* label=2, response */ &&
          m.last_avctp[3] == 0x0Fu /* INTERIM */ && m.last_avctp[9] == 0x31u && m.last_avctp[13] == 0x01u &&
          m.last_avctp[14] == 0x01u /* playing */, "RegisterNotification for the playback status is answered INTERIM");

    /* The volume. A speaker that accepts SetAbsoluteVolume sets its own level and wants the samples at full
     * scale; one that rejects the command leaves the level to the source. Only its answer tells which. */
    uint16_t avctp_cid = 0;
    for (size_t i = 0; i < BTC_L2CAP_MAX_CHANS; i++) {
        if (m.src.chans[i].state == BTC_CHAN_OPEN && m.src.chans[i].role == BTC_CHAN_ROLE_AVCTP) {
            avctp_cid = m.src.chans[i].local_cid;
        }
    }
    CHECK(!btc_upper_peer_sets_volume(&m.src), "before the speaker has answered, the source scales the samples");
    m.last_avctp.clear();
    btc_upper_set_volume(&m.src, 128u);
    pump_upper(m);
    CHECK(m.last_avctp.size() == 14u && m.last_avctp[9] == 0x50u && m.last_avctp[13] == 64u,
          "SetAbsoluteVolume carries the level in 7 bits");
    const uint8_t label = (uint8_t)(m.last_avctp.empty() ? 0u : (m.last_avctp[0] & 0xF0u));
    uint8_t vol_rsp[14] = { (uint8_t)(label | 0x02u) /* response */, 0x11, 0x0E, 0x09u /* ACCEPTED */, 0x48u, 0x00u,
                            0x00, 0x19, 0x58, 0x50u /* SetAbsoluteVolume */, 0x00u, 0x00, 0x01, 64u };
    mock_send_to_src(&m, avctp_cid, vol_rsp, sizeof(vol_rsp));
    pump_upper(m);
    CHECK(btc_upper_peer_sets_volume(&m.src), "a speaker that accepted SetAbsoluteVolume sets the level itself");
    vol_rsp[3] = 0x0Au; /* REJECTED */
    mock_send_to_src(&m, avctp_cid, vol_rsp, sizeof(vol_rsp));
    pump_upper(m);
    CHECK(!btc_upper_peer_sets_volume(&m.src), "a speaker that rejected SetAbsoluteVolume leaves the level to us");
    vol_rsp[3] = 0x09u;
    mock_send_to_src(&m, avctp_cid, vol_rsp, sizeof(vol_rsp));
    pump_upper(m);
    btc_upper_reset(&m.src);
    CHECK(!btc_upper_peer_sets_volume(&m.src), "a new connection starts without that knowledge");
    return 0;
}

/* =========================================================================
 * 6. The remembered devices (btc_bonds.h)
 * ========================================================================= */
/* The L2CAP frames of a link are kept for a diagnosis: with a device whose setup stops after pairing the counters
 * do not say at which frame of SDP or AVDTP. */
static int test_upper_keeps_a_trace_of_the_l2cap_frames(void)
{
    MockSink m;
    btc_upper_ops_t ops = {
        .ctx            = &m,
        .send_l2cap_pdu = mock_send_from_src,
        .on_avdtp_ready = [](void *c, const sbc_params_t *, uint16_t) { static_cast<MockSink *>(c)->ready = true; },
        .on_stream_state = [](void *c, bool s) { static_cast<MockSink *>(c)->streaming = s; },
        .on_avrcp_state = nullptr,
        .on_media_cmd   = nullptr,
        .on_peer_volume = nullptr,
        .on_stream_config = nullptr, /* local change: every member named (GCC and clang -Wextra) */
        .on_media_rx    = nullptr,
        .on_delay_report = nullptr,
        .on_avdtp_result = nullptr,
        .on_avrcp_event = nullptr,
        .player_take    = nullptr,
        .player_give    = nullptr,
        .on_rfcomm_chan = nullptr, /* local change: voice */
        .on_rfcomm_pdu  = nullptr,
        .on_sdp_result  = nullptr,
        .link_encrypted = nullptr,
        .link_paused = nullptr,
    };
    btc_upper_init(&m.src, &ops, 35u, true);
    btc_upper_rec_t rec[BTC_UPPER_TRACE];
    CHECK(btc_upper_trace_read(&m.src, rec, BTC_UPPER_TRACE) == 0u, "no frames yet: the trace is empty");

    btc_upper_start_initiator(&m.src);
    btc_upper_on_tick(&m.src);
    btc_upper_on_tick(&m.src);
    pump_upper(m);
    CHECK(m.ready, "the traced link reached the media channel");

    const uint8_t n = btc_upper_trace_read(&m.src, rec, BTC_UPPER_TRACE);
    CHECK(n > 12u && n <= BTC_UPPER_TRACE, "the trace holds the frames of the setup");
    /* L2CAP_ConnectionRequest on the signalling channel: code 0x02, identifier, length 4, PSM 0x0001 (SDP). */
    CHECK(rec[0].dir == 0u && rec[0].cid == 0x0001u && rec[0].len == 8u && rec[0].tick == 0u &&
              rec[0].d[0] == 0x02u && rec[0].d[4] == 0x01u && rec[0].d[5] == 0x00u,
          "the first record is the connection request for SDP, sent before any tick");
    CHECK(rec[1].dir == 1u && rec[1].cid == 0x0001u && rec[1].d[0] == 0x03u && rec[1].tick == 2u,
          "the peer's connection response follows, with the tick count of its moment");
    int sdp_req = -1, sdp_rsp = -1;
    for (int i = 0; i < n; i++) {
        if (rec[i].dir == 0u && rec[i].cid == 0x0061u && rec[i].d[0] == 0x06u) sdp_req = i;
        if (rec[i].dir == 1u && rec[i].cid >= 0x0040u && rec[i].d[0] == 0x07u && rec[i].len == 9u) sdp_rsp = i;
    }
    CHECK(sdp_req > 1 && sdp_rsp > sdp_req, "a data frame is there with its channel, length and first bytes");
    CHECK(btc_upper_trace_read(&m.src, rec, 2u) == 2u && rec[1].d[0] == 0x03u, "a short read gives the oldest records");

    /* A frame shorter than its header says is dropped; the trace shows that it came. */
    const uint8_t cut[6] = { 0x20, 0x00, 0x40, 0x00, 0x07, 0x00 };
    btc_upper_on_l2cap_pdu(&m.src, cut, sizeof(cut));
    const uint8_t n2 = btc_upper_trace_read(&m.src, rec, BTC_UPPER_TRACE);
    CHECK(n2 == n + 1u && rec[n2 - 1u].dir == 2u && rec[n2 - 1u].len == 0x20u && rec[n2 - 1u].d[0] == 0x07u,
          "a cut frame is marked as such");

    /* Media packets would push everything else out of the trace within a second. */
    CHECK(btc_upper_request_start(&m.src), "start requested");
    pump_upper(m);
    const uint8_t before_media = btc_upper_trace_read(&m.src, rec, BTC_UPPER_TRACE);
    uint8_t sbc[83 * 3] = {};
    CHECK(m.streaming && btc_upper_send_media_packet(&m.src, sbc, sizeof(sbc), 3u, 128u), "a media packet went out");
    CHECK(btc_upper_trace_read(&m.src, rec, BTC_UPPER_TRACE) == before_media, "media packets are not traced");

    /* The end of the link clears the layer's state, not the trace: it is read after the failure. */
    btc_upper_reset(&m.src);
    CHECK(btc_upper_trace_read(&m.src, rec, BTC_UPPER_TRACE) == before_media, "the trace outlives the link");
    btc_upper_trace_clear(&m.src);
    CHECK(btc_upper_trace_read(&m.src, rec, BTC_UPPER_TRACE) == 0u, "a new link starts with an empty trace");

    /* More frames than the trace holds: the oldest go. */
    for (unsigned i = 0; i < BTC_UPPER_TRACE + 5u; i++) {
        const uint8_t echo[9] = { 0x05, 0x00, 0x01, 0x00, 0x08 /* echo request */, (uint8_t)i, 0x01, 0x00, 0x5A };
        btc_upper_on_l2cap_pdu(&m.src, echo, sizeof(echo));
    }
    const uint8_t n3 = btc_upper_trace_read(&m.src, rec, BTC_UPPER_TRACE);
    CHECK(n3 == BTC_UPPER_TRACE && rec[n3 - 1u].dir == 0u && rec[n3 - 1u].d[0] == 0x09u &&
              rec[n3 - 1u].d[1] == (uint8_t)(BTC_UPPER_TRACE + 4u),
          "a full trace keeps the newest frames, the last one being the answer to the last request");
    return 0;
}

static btc_upper_ops_t plain_upper_ops(MockSink *m)
{
    btc_upper_ops_t ops = {
        .ctx            = m,
        .send_l2cap_pdu = mock_send_from_src,
        .on_avdtp_ready = [](void *c, const sbc_params_t *, uint16_t) { static_cast<MockSink *>(c)->ready = true; },
        .on_stream_state = [](void *c, bool s) { static_cast<MockSink *>(c)->streaming = s; },
        .on_avrcp_state = nullptr,
        .on_media_cmd   = nullptr,
        .on_peer_volume = nullptr,
        .on_stream_config = nullptr, /* local change: every member named (GCC and clang -Wextra) */
        .on_media_rx    = nullptr,
        .on_delay_report = nullptr,
        .on_avdtp_result = nullptr,
        .on_avrcp_event = nullptr,
        .player_take    = nullptr,
        .player_give    = nullptr,
        .on_rfcomm_chan = nullptr, /* local change: voice */
        .on_rfcomm_pdu  = nullptr,
        .on_sdp_result  = nullptr,
        .link_encrypted = nullptr,
        .link_paused = nullptr,
    };
    return ops;
}

static void tick_upper(MockSink &m, int ticks)
{
    for (int i = 0; i < ticks; i++) {
        btc_upper_on_tick(&m.src);
        pump_upper(m);
    }
}

/* One frame from the peer, handled at once. */
static void feed_src(MockSink &m, uint16_t cid, const uint8_t *pay, uint16_t plen)
{
    mock_send_to_src(&m, cid, pay, plen);
    auto f = std::move(m.to_src.back());
    m.to_src.pop_back();
    btc_upper_on_l2cap_pdu(&m.src, f.data(), (uint16_t)f.size());
}

/* The peer opens an L2CAP channel to the source and both sides configure it. Returns the source's CID for it, or 0
 * when the source did not answer as it should. What the source sent after its configuration is left in to_sink. */
static uint16_t peer_opens_channel(MockSink &m, uint16_t psm, uint16_t their_cid, uint16_t their_mtu)
{
    m.to_sink.clear();
    const uint8_t conn_req[8] = { 0x02u, 0x31u, 4, 0, (uint8_t)psm, (uint8_t)(psm >> 8),
                                  (uint8_t)their_cid, (uint8_t)(their_cid >> 8) };
    feed_src(m, 0x0001u, conn_req, sizeof(conn_req));
    if (m.to_sink.size() != 2u) {
        return 0u;
    }
    const std::vector<uint8_t> rsp = m.to_sink[0], creq = m.to_sink[1];
    if (rsp[4] != 0x03u || rsp[10] != (uint8_t)their_cid || rsp[12] != 0u || rsp[13] != 0u || creq[4] != 0x04u ||
        creq[8] != (uint8_t)their_cid) {
        return 0u;
    }
    const uint16_t our_cid = (uint16_t)(rsp[8] | (rsp[9] << 8));
    m.to_sink.clear();
    const uint8_t their_cfg[12] = { 0x04u, 0x32u, 8, 0, (uint8_t)our_cid, (uint8_t)(our_cid >> 8), 0, 0,
                                    0x01u, 0x02u, (uint8_t)their_mtu, (uint8_t)(their_mtu >> 8) };
    const uint8_t our_cfg_ok[10] = { 0x05u, creq[5], 6, 0, (uint8_t)our_cid, (uint8_t)(our_cid >> 8), 0, 0, 0, 0 };
    feed_src(m, 0x0001u, their_cfg, sizeof(their_cfg));
    feed_src(m, 0x0001u, our_cfg_ok, sizeof(our_cfg_ok));
    return our_cid;
}

/* Sony WH-1000XM3, 2026-11-15: the request for the audio signalling channel came back "pending" and then "refused
 * - no resources", and the setup stood still until its time was up. The request goes out again a second later, a
 * few times, and what the peer said is kept for the message to the user. */
static int test_upper_refused_audio_channel_is_asked_for_again(void)
{
    {
        MockSink m;
        btc_upper_ops_t ops = plain_upper_ops(&m);
        m.refuse_audio = 2;
        btc_upper_init(&m.src, &ops, 35u, true);
        btc_upper_start_initiator(&m.src);
        pump_upper(m);
        CHECK(!m.ready && m.sig_conn_reqs == 1, "refused: nothing more goes out at once");
        CHECK(btc_upper_audio_refusal(&m.src) == 0x0004u, "the peer's result is kept");
        tick_upper(m, 1);
        CHECK(m.sig_conn_reqs == 1, "half a second later: still waiting");
        tick_upper(m, 1);
        CHECK(m.sig_conn_reqs == 2 && !m.ready, "a second later the request went out again, and was refused again");
        tick_upper(m, BTC_UPPER_AUDIO_RETRY_TICKS);
        CHECK(m.sig_conn_reqs == 3 && m.ready, "the third request is accepted and the setup reaches the media channel");
        CHECK(btc_upper_audio_refusal(&m.src) == 0u, "a refusal that was overcome is forgotten");
        tick_upper(m, 8);
        CHECK(m.sig_conn_reqs == 3, "no request after the channel is open");
    }
    {
        /* A sink that keeps refusing is not asked for ever. */
        MockSink m;
        btc_upper_ops_t ops = plain_upper_ops(&m);
        m.refuse_audio = 1000;
        btc_upper_init(&m.src, &ops, 35u, true);
        btc_upper_start_initiator(&m.src);
        pump_upper(m);
        tick_upper(m, 40);
        CHECK(m.sig_conn_reqs == 1 + (int)BTC_UPPER_AUDIO_RETRIES && !m.ready, "the number of requests is limited");
        CHECK(btc_upper_audio_refusal(&m.src) == 0x0004u, "and the refusal stays known");
    }
    {
        /* Other refusals do not pass with time: a security block is not asked again. */
        MockSink m;
        btc_upper_ops_t ops = plain_upper_ops(&m);
        m.refuse_audio  = 1000;
        m.refuse_result = 0x0003u;
        btc_upper_init(&m.src, &ops, 35u, true);
        btc_upper_start_initiator(&m.src);
        pump_upper(m);
        tick_upper(m, 10);
        CHECK(m.sig_conn_reqs == 1 && btc_upper_audio_refusal(&m.src) == 0x0003u, "a security refusal is final");
    }
    {
        /* The sink refuses and then opens the channel itself: that channel is used, and no request of ours goes
         * out next to it. */
        MockSink m;
        btc_upper_ops_t ops = plain_upper_ops(&m);
        m.refuse_audio = 1000;
        btc_upper_init(&m.src, &ops, 35u, true);
        btc_upper_start_initiator(&m.src);
        pump_upper(m);
        CHECK(m.sig_conn_reqs == 1 && m.to_sink.empty(), "refused, nothing in flight");

        CHECK(peer_opens_channel(m, 0x0019u, 0x0070u, 672u) != 0u, "the source accepts the channel the sink opens");
        bool discover = false;
        for (const auto &f : m.to_sink) {
            if (f.size() == 6u && f[2] == 0x70u && f[3] == 0x00u && (f[4] & 0x03u) == 0u && f[5] == 0x01u) discover = true;
        }
        CHECK(discover, "AVDTP discovery goes out on the channel the sink opened");
        CHECK(btc_upper_audio_refusal(&m.src) == 0u, "the refusal is forgotten with the channel open");
        m.to_sink.clear();
        for (int i = 0; i < 8; i++) {
            btc_upper_on_tick(&m.src);
        }
        CHECK(m.to_sink.empty(), "no connection request of ours follows");
    }
    return 0;
}

/* One SDP request of the peer on its channel; returns the source's answer, the SDP PDU without the L2CAP header
 * (empty when the answer is not exactly one frame on the peer's channel). */
static std::vector<uint8_t> sdp_ask(MockSink &m, uint16_t our_cid, uint16_t their_cid, uint8_t pdu,
                                    const std::vector<uint8_t> &params)
{
    std::vector<uint8_t> req = { pdu, 0x00u, 0x07u, (uint8_t)(params.size() >> 8), (uint8_t)params.size() };
    req.insert(req.end(), params.begin(), params.end());
    m.to_sink.clear();
    feed_src(m, our_cid, req.data(), (uint16_t)req.size());
    if (m.to_sink.size() != 1u) {
        return {};
    }
    const std::vector<uint8_t> &f = m.to_sink[0];
    if (f.size() < 9u || (uint16_t)(f[2] | (f[3] << 8)) != their_cid || f[5] != 0x00u || f[6] != 0x07u ||
        (size_t)((f[7] << 8) | f[8]) != f.size() - 9u) {
        return {};
    }
    return std::vector<uint8_t>(f.begin() + 4, f.end());
}

static std::vector<uint8_t> cat(std::initializer_list<std::vector<uint8_t>> parts)
{
    std::vector<uint8_t> out;
    for (const auto &part : parts) {
        out.insert(out.end(), part.begin(), part.end());
    }
    return out;
}

/* The source's SDP server, as Core Spec Vol 3 Part B asks: the attributes the request names, not more bytes than it
 * allows (nor than the channel's MTU), the rest on the continuation. Sony WH-1000XM3, 2026-11-15: its SDP channel
 * has an MTU of 48 and its request allows 32 bytes; the old answer of 68 bytes in one frame was dropped, and the
 * headphones never opened the audio channel. */
static int test_sdp_server_answers_within_the_limits_of_the_request(void)
{
    /* The two records, attribute by attribute (ID as a 16-bit unsigned integer, then the value). */
    const std::vector<uint8_t> a_handle   = { 0x09, 0x00, 0x00, 0x0A, 0x00, 0x01, 0x00, 0x01 };
    const std::vector<uint8_t> a_classes  = { 0x09, 0x00, 0x01, 0x35, 0x03, 0x19, 0x11, 0x0A };
    const std::vector<uint8_t> a_protocol = { 0x09, 0x00, 0x04, 0x35, 0x10, 0x35, 0x06, 0x19, 0x01, 0x00, 0x09, 0x00,
                                              0x19, 0x35, 0x06, 0x19, 0x00, 0x19, 0x09, 0x01, 0x03 };
    const std::vector<uint8_t> a_profile  = { 0x09, 0x00, 0x09, 0x35, 0x08, 0x35, 0x06, 0x19, 0x11, 0x0D, 0x09, 0x01,
                                              0x03 };
    const std::vector<uint8_t> a_features = { 0x09, 0x03, 0x11, 0x09, 0x00, 0x01 };
    const std::vector<uint8_t> a2dp_all =
        cat({ { 0x35, 56 }, a_handle, a_classes, a_protocol, a_profile, a_features }); /* 58 bytes */
    const std::vector<uint8_t> r_handle   = { 0x09, 0x00, 0x00, 0x0A, 0x00, 0x01, 0x00, 0x02 };
    const std::vector<uint8_t> r_classes  = { 0x09, 0x00, 0x01, 0x35, 0x06, 0x19, 0x11, 0x0E, 0x19, 0x11, 0x0C };
    const std::vector<uint8_t> r_protocol = { 0x09, 0x00, 0x04, 0x35, 0x10, 0x35, 0x06, 0x19, 0x01, 0x00, 0x09, 0x00,
                                              0x17, 0x35, 0x06, 0x19, 0x00, 0x17, 0x09, 0x01, 0x04 };
    const std::vector<uint8_t> r_profile  = { 0x09, 0x00, 0x09, 0x35, 0x08, 0x35, 0x06, 0x19, 0x11, 0x0E, 0x09, 0x01,
                                              SOFTBR_WITH_COVER_ART ? 0x06 : 0x05 };
#if SOFTBR_WITH_COVER_ART /* Local change: AVRCP 1.6 with the pictures' channel: OBEX on PSM 0x1005 */
    const std::vector<uint8_t> r_cover    = { 0x09, 0x00, 0x0D, 0x35, 0x0F, 0x35, 0x0D, 0x35, 0x06, 0x19, 0x01, 0x00, 0x09, 0x10,
                                              0x05, 0x35, 0x03, 0x19, 0x00, 0x08 };
#else
    const std::vector<uint8_t> r_cover;
#endif
    const std::vector<uint8_t> r_features = { 0x09, 0x03, 0x11, 0x09, SOFTBR_WITH_COVER_ART ? 0x01 : 0x00,
                                              SOFTBR_WITH_TRACK_INFO ? 0x13 : 0x03 };
    const std::vector<uint8_t> avrcp_all =
        cat({ { 0x35, (uint8_t)(59u + r_cover.size()) }, r_handle, r_classes, r_protocol, r_profile, r_cover, r_features });
    const uint8_t all_n = (uint8_t)avrcp_all.size();

    const std::vector<uint8_t> for_source  = { 0x35, 0x03, 0x19, 0x11, 0x0A }; /* search pattern: AudioSource */
    const std::vector<uint8_t> every_attr  = { 0x35, 0x05, 0x0A, 0x00, 0x00, 0xFF, 0xFF };
    const std::vector<uint8_t> profile_only = { 0x35, 0x03, 0x09, 0x00, 0x09 };
    const std::vector<uint8_t> no_more     = { 0x00 };

    {
        /* The headphones' channel and request: MTU 48, at most 32 bytes, the profile descriptor list only. */
        MockSink m;
        btc_upper_ops_t ops = plain_upper_ops(&m);
        btc_upper_init(&m.src, &ops, 35u, true);
        const uint16_t cid = peer_opens_channel(m, 0x0001u, 0x0070u, 48u);
        CHECK(cid != 0u, "the source accepts an SDP channel of the peer");

        std::vector<uint8_t> rsp =
            sdp_ask(m, cid, 0x0070u, 0x06u, cat({ for_source, { 0x00, 0x20 }, profile_only, no_more }));
        const std::vector<uint8_t> want_profile = cat({ { 0x35, 15, 0x35, 13 }, a_profile });
        CHECK(rsp.size() == 5u + 2u + 17u + 1u && rsp[0] == 0x07u && rsp[5] == 0x00u && rsp[6] == 17u &&
                  std::equal(want_profile.begin(), want_profile.end(), rsp.begin() + 7) && rsp.back() == 0x00u,
              "only the attribute that was asked for comes back, in one frame that fits the MTU");

        /* Everything, 32 bytes at a time: two answers, the first with a continuation state. */
        const std::vector<uint8_t> whole = cat({ { 0x35, 58 }, a2dp_all }); /* 60 bytes */
        rsp = sdp_ask(m, cid, 0x0070u, 0x06u, cat({ for_source, { 0x00, 0x20 }, every_attr, no_more }));
        CHECK(rsp.size() == 5u + 2u + 32u + 3u && rsp.size() <= 48u && rsp[6] == 32u, "the first part: 32 bytes");
        CHECK(std::equal(whole.begin(), whole.begin() + 32, rsp.begin() + 7), "they are the start of the answer");
        const std::vector<uint8_t> state(rsp.end() - 3, rsp.end());
        CHECK(state[0] == 0x02u, "followed by a continuation state of two bytes");
        rsp = sdp_ask(m, cid, 0x0070u, 0x06u, cat({ for_source, { 0x00, 0x20 }, every_attr, state }));
        CHECK(rsp.size() == 5u + 2u + 28u + 1u && rsp[6] == 28u && rsp.back() == 0x00u &&
                  std::equal(whole.begin() + 32, whole.end(), rsp.begin() + 7),
              "the request with that state brings the rest, and the answer ends there");

        /* A request that allows more than the channel carries is limited by the channel. */
        rsp = sdp_ask(m, cid, 0x0070u, 0x06u, cat({ for_source, { 0x00, 0xFF }, every_attr, no_more }));
        CHECK(rsp.size() == 48u && rsp[6] == 38u && rsp[rsp.size() - 3u] == 0x02u,
              "the MTU of the channel limits a part as well");

        /* A continuation state that points past the end. */
        rsp = sdp_ask(m, cid, 0x0070u, 0x06u, cat({ for_source, { 0x00, 0x20 }, every_attr, { 0x02, 0x01, 0x00 } }));
        CHECK(rsp == std::vector<uint8_t>({ 0x01, 0x00, 0x07, 0x00, 0x02, 0x00, 0x05 }),
              "a continuation state that is not ours: error 0x0005");
        rsp = sdp_ask(m, cid, 0x0070u, 0x06u, cat({ for_source, { 0x00, 0x06 }, every_attr, no_more }));
        CHECK(rsp == std::vector<uint8_t>({ 0x01, 0x00, 0x07, 0x00, 0x02, 0x00, 0x03 }),
              "fewer than seven bytes allowed: invalid request syntax");
    }
    {
        /* A roomy channel: whole answers, and the records are well-formed (each sequence as long as it says). */
        MockSink m;
        btc_upper_ops_t ops = plain_upper_ops(&m);
        btc_upper_init(&m.src, &ops, 35u, true);
        const uint16_t cid = peer_opens_channel(m, 0x0001u, 0x0070u, 672u);
        CHECK(cid != 0u, "SDP channel with the default MTU");

        std::vector<uint8_t> rsp =
            sdp_ask(m, cid, 0x0070u, 0x06u, cat({ for_source, { 0xFF, 0xFF }, every_attr, no_more }));
        CHECK(rsp == cat({ { 0x07, 0x00, 0x07, 0x00, 63, 0x00, 60, 0x35, 58 }, a2dp_all, no_more }),
              "the whole AudioSource record in one answer");

        /* AVRCP by a 128-bit UUID (0000110E-0000-1000-8000-00805F9B34FB) and two single attribute IDs. */
        const std::vector<uint8_t> for_avrcp128 = { 0x35, 0x11, 0x1C, 0x00, 0x00, 0x11, 0x0E, 0x00, 0x00, 0x10, 0x00,
                                                    0x80, 0x00, 0x00, 0x80, 0x5F, 0x9B, 0x34, 0xFB };
        rsp = sdp_ask(m, cid, 0x0070u, 0x06u,
                      cat({ for_avrcp128, { 0xFF, 0xFF }, { 0x35, 0x06, 0x09, 0x00, 0x01, 0x09, 0x00, 0x09 }, no_more }));
        CHECK(rsp == cat({ { 0x07, 0x00, 0x07, 0x00, 31, 0x00, 28, 0x35, 26, 0x35, 24 }, r_classes, r_profile, no_more }),
              "a 128-bit UUID finds the AVRCP record; two single IDs give two attributes");

        /* L2CAP (0x0100) is in both records. */
        rsp = sdp_ask(m, cid, 0x0070u, 0x06u,
                      cat({ { 0x35, 0x03, 0x19, 0x01, 0x00 }, { 0xFF, 0xFF }, { 0x35, 0x03, 0x09, 0x00, 0x00 }, no_more }));
        CHECK(rsp == cat({ { 0x07, 0x00, 0x07, 0x00, 25, 0x00, 22, 0x35, 20, 0x35, 8 }, a_handle, { 0x35, 8 },
                           r_handle, no_more }),
              "a pattern both records hold gives both, in the order of their handles");

        /* Serial Port (0x1101) is in none: an empty list, not an error. */
        rsp = sdp_ask(m, cid, 0x0070u, 0x06u, cat({ { 0x35, 0x03, 0x19, 0x11, 0x01 }, { 0xFF, 0xFF }, every_attr, no_more }));
        CHECK(rsp == std::vector<uint8_t>({ 0x07, 0x00, 0x07, 0x00, 0x05, 0x00, 0x02, 0x35, 0x00, 0x00 }),
              "no record matches: an empty list");
        /* A pattern asks for all of its UUIDs: AudioSource and Serial Port together match nothing. */
        rsp = sdp_ask(m, cid, 0x0070u, 0x06u,
                      cat({ { 0x35, 0x06, 0x19, 0x11, 0x0A, 0x19, 0x11, 0x01 }, { 0xFF, 0xFF }, every_attr, no_more }));
        CHECK(rsp == std::vector<uint8_t>({ 0x07, 0x00, 0x07, 0x00, 0x05, 0x00, 0x02, 0x35, 0x00, 0x00 }),
              "every UUID of the pattern has to be in the record");

        /* SDP_ServiceSearchRequest: handles; SDP_ServiceAttributeRequest: one record by its handle. */
        rsp = sdp_ask(m, cid, 0x0070u, 0x02u, cat({ for_source, { 0x00, 0x10 }, no_more }));
        CHECK(rsp == std::vector<uint8_t>({ 0x03, 0x00, 0x07, 0x00, 0x09, 0x00, 0x01, 0x00, 0x01, 0x00, 0x01, 0x00,
                                            0x01, 0x00 }),
              "the search alone gives the handle of the AudioSource record");
        rsp = sdp_ask(m, cid, 0x0070u, 0x02u, cat({ { 0x35, 0x03, 0x19, 0x01, 0x00 }, { 0x00, 0x01 }, no_more }));
        CHECK(rsp.size() == 14u && rsp[6] == 0x01u && rsp[8] == 0x01u && rsp[12] == 0x01u,
              "not more handles than the request allows");
        rsp = sdp_ask(m, cid, 0x0070u, 0x04u, cat({ { 0x00, 0x01, 0x00, 0x02 }, { 0xFF, 0xFF }, every_attr, no_more }));
        CHECK(rsp == cat({ { 0x05, 0x00, 0x07, 0x00, (uint8_t)(all_n + 3u), 0x00, all_n }, avrcp_all, no_more }),
              "the attributes of the AVRCP record by its handle");
        rsp = sdp_ask(m, cid, 0x0070u, 0x04u, cat({ { 0x00, 0x01, 0x00, 0x01 }, { 0x00, 0x14 }, every_attr, no_more }));
        CHECK(rsp.size() == 5u + 2u + 20u + 3u && std::equal(a2dp_all.begin(), a2dp_all.begin() + 20, rsp.begin() + 7),
              "and in parts when the request allows only so many bytes");
        rsp = sdp_ask(m, cid, 0x0070u, 0x04u, cat({ { 0x00, 0x01, 0x00, 0x09 }, { 0xFF, 0xFF }, every_attr, no_more }));
        CHECK(rsp == std::vector<uint8_t>({ 0x01, 0x00, 0x07, 0x00, 0x02, 0x00, 0x02 }), "an unknown handle: error 0x0002");
        rsp = sdp_ask(m, cid, 0x0070u, 0x06u, { 0x35, 0x09, 0x19 });
        CHECK(rsp == std::vector<uint8_t>({ 0x01, 0x00, 0x07, 0x00, 0x02, 0x00, 0x03 }), "a cut request: error 0x0003");
    }
    return 0;
}

/* Local change: music and calls together: the records of both, whose list is longer than a one-byte length says. */
static int test_sdp_records_of_music_and_calls(void)
{
#if SOFTBR_WITH_VOICE
    const std::vector<uint8_t> for_l2cap  = { 0x35, 0x03, 0x19, 0x01, 0x00 };
    const std::vector<uint8_t> every_attr = { 0x35, 0x05, 0x0A, 0x00, 0x00, 0xFF, 0xFF };
    const std::vector<uint8_t> no_more    = { 0x00 };
    for (const bool sink : { false, true }) {
        const uint16_t recs = sink ? BTC_VOICE_REC_HFP_HF | BTC_VOICE_REC_HSP_HS | BTC_VOICE_WIDE_BAND
                                   : BTC_VOICE_REC_HFP_AG | BTC_VOICE_REC_HSP_AG | BTC_VOICE_WIDE_BAND;
        std::vector<uint8_t> alone[2], both;
        size_t n_recs = 0u;
        for (int k = 0; k < 4; k++) { /* the music's, the calls', both whole, both in parts of 48 bytes */
            MockSink m;
            btc_upper_ops_t ops = plain_upper_ops(&m);
            btc_upper_init(&m.src, &ops, 35u, true);
            btc_upper_set_role(&m.src, sink ? BTC_UPPER_SINK : BTC_UPPER_SOURCE);
            btc_upper_set_voice(&m.src, k != 0 ? recs : 0u, k < 2); /* no records: "calls only" says nothing */
            btc_upper_reset(&m.src); /* kept */
            const uint16_t cid = peer_opens_channel(m, 0x0001u, 0x0070u, k == 3 ? 48u : 672u);
            CHECK(cid != 0u, "SDP channel");
            std::vector<uint8_t> state = no_more, got;
            int parts = 0;
            do {
                const std::vector<uint8_t> rsp =
                    sdp_ask(m, cid, 0x0070u, 0x06u, cat({ for_l2cap, { 0xFF, 0xFF }, every_attr, state }));
                CHECK(rsp.size() > 8u && rsp[0] == 0x07u && rsp.size() <= (k == 3 ? 48u : 672u), "an answer");
                const size_t n = (size_t)((rsp[5] << 8) | rsp[6]);
                CHECK(rsp.size() > 7u + n, "its length");
                got.insert(got.end(), rsp.begin() + 7, rsp.begin() + 7 + (long)n);
                state.assign(rsp.begin() + 7 + (long)n, rsp.end());
                parts++;
            } while (state[0] != 0u && parts < 40);
            /* each record a sequence, all of them as long as the list says */
            const bool   wide = got[0] == 0x36u;
            const size_t head = wide ? 3u : 2u, len = wide ? (size_t)((got[1] << 8) | got[2]) : got[1];
            CHECK((wide || got[0] == 0x35u) && len == got.size() - head && wide == (len > 255u), "the list's length");
            n_recs = 0u;
            for (size_t at = head; at < got.size(); at += 2u + got[at + 1u]) {
                CHECK(got[at] == 0x35u && at + 2u + got[at + 1u] <= got.size(), "a record");
                n_recs++;
            }
            const std::vector<uint8_t> body(got.begin() + (long)head, got.end());
            if (k < 2) {
                alone[k] = body;
                CHECK(n_recs >= 2u, "records");
            } else if (k == 2) {
                both = body;
                CHECK(parts == 1 && body == cat({ alone[0], alone[1] }), "the music's records, then the calls'");
                CHECK(wide || !sink || SOFTBR_WITH_AVRCP == 0, "a sink's five need the longer form of the length");
            } else {
                CHECK(parts > 5 && body == both, "the same in parts");
            }
            if (k == 2) {
                /* each by its handle, all different */
                std::vector<uint8_t> rsp = sdp_ask(m, cid, 0x0070u, 0x02u, cat({ for_l2cap, { 0x00, 0x10 }, no_more }));
                CHECK(rsp.size() == 9u + 4u * n_recs + 1u && rsp[8] == n_recs, "a handle for each");
                std::vector<uint8_t> by_handle;
                for (size_t i = 0; i < n_recs; i++) {
                    const std::vector<uint8_t> h(rsp.begin() + 9 + 4 * (long)i, rsp.begin() + 13 + 4 * (long)i);
                    const std::vector<uint8_t> one =
                        sdp_ask(m, cid, 0x0070u, 0x04u, cat({ h, { 0xFF, 0xFF }, every_attr, no_more }));
                    CHECK(one.size() > 8u && one[0] == 0x05u, "the record of a handle");
                    by_handle.insert(by_handle.end(), one.begin() + 7, one.end() - 1);
                }
                CHECK(by_handle == both, "the handles name the records in their order");
            }
        }
        std::printf("PASS: SDP, %s: %u records of music and calls, %u bytes, whole and in 48-byte parts\n",
                    sink ? "a headset" : "a phone", (unsigned)n_recs, (unsigned)both.size());
    }
#endif
    return 0;
}

/* Local change: the extended inquiry response (btc_eir.h) */
static int test_eir(void)
{
    uint8_t   e[BTC_EIR_MAX];
    btc_eir_t r;
    const uint16_t sink[] = {0x110B, 0x110E, 0x110C};
    size_t n = btc_eir_build(e, "Box", sink, 3);
    const uint8_t want[] = {0x07, 0x03, 0x0B, 0x11, 0x0E, 0x11, 0x0C, 0x11, 0x04, 0x09, 'B', 'o', 'x'};
    CHECK(n == sizeof(want) && memcmp(e, want, sizeof(want)) == 0 && e[n] == 0u && e[BTC_EIR_MAX - 1u] == 0u,
          "EIR: services, then the name, then zeros");
    btc_eir_parse(e, sizeof(e), &r);
    CHECK(strcmp(r.name, "Box") == 0 && r.name_full && r.services == BTC_EIR_SVC_AUDIO_SINK, "EIR: read back");

    const uint16_t all[] = {0x110A, 0x1108, 0x111F, 0x1234};
    std::string longname(80, 'x');
    n = btc_eir_build(e, longname.c_str(), all, 4);
    btc_eir_parse(e, sizeof(e), &r);
    CHECK(n == 10u + 2u + 63u && strlen(r.name) == 63u && !r.name_full &&
          r.services == (BTC_EIR_SVC_AUDIO_SOURCE | BTC_EIR_SVC_HEADSET | BTC_EIR_SVC_GATEWAY),
          "EIR: a long name goes as a shortened one");
    /* 62 bytes and a character of 3: cut before it, not in it */
    std::string utf(62, 'a');
    utf += "\xE2\x99\xAB";
    (void)btc_eir_build(e, utf.c_str(), nullptr, 0);
    btc_eir_parse(e, sizeof(e), &r);
    CHECK(strlen(r.name) == 62u && !r.name_full, "EIR: no half characters");
    CHECK(btc_eir_build(e, "", nullptr, 0) == 0u, "EIR: nothing to say");

    /* from others: the whole name wins over the short one in either order; other types, odd lengths, an early end */
    const uint8_t a[] = {0x03, 0x08, 'S', 'p', 0x02, 0x0A, 0x04, 0x04, 0x09, 'S', 'p', 'k', 0x03, 0x02, 0x0B, 0x11, 0x00, 0x03, 0x03, 0x0A, 0x11};
    btc_eir_parse(a, sizeof(a), &r);
    CHECK(strcmp(r.name, "Spk") == 0 && r.name_full && r.services == BTC_EIR_SVC_AUDIO_SINK, "EIR: a zero length ends it");
    const uint8_t b[] = {0x04, 0x09, 'S', 'p', 'k', 0x03, 0x08, 'S', 'p'};
    btc_eir_parse(b, sizeof(b), &r);
    CHECK(strcmp(r.name, "Spk") == 0 && r.name_full, "EIR: the short name does not replace the whole one");
    const uint8_t c[] = {0x04, 0x03, 0x0B, 0x11, 0x0A, 0x09, 0x09, 'S', 'p'};
    btc_eir_parse(c, sizeof(c), &r);
    CHECK(r.name[0] == '\0' && r.services == BTC_EIR_SVC_AUDIO_SINK, "EIR: half a UUID and a cut structure are left out");
    btc_eir_parse(c, 0u, &r);
    CHECK(r.name[0] == '\0' && r.services == 0u && !r.name_full, "EIR: empty");
    const uint8_t d[] = {0x01, 0x09, 0x05, 0x09, 'A', 0x00, 'B', 'C'};
    btc_eir_parse(d, sizeof(d), &r);
    CHECK(strcmp(r.name, "A") == 0, "EIR: a name ends at a zero byte");
    return 0;
}

static int test_bonds_remember_several_devices(void)
{
    const uint8_t a[6] = {0xA0, 1, 2, 3, 4, 5}, b[6] = {0xB0, 1, 2, 3, 4, 5}, c[6] = {0xC0, 1, 2, 3, 4, 5};
    const uint8_t d[6] = {0xD0, 1, 2, 3, 4, 5}, e[6] = {0xE0, 1, 2, 3, 4, 5};
    btc_bonds_t l = {};
    CHECK(sizeof(btc_bond_t) == 96u, "the record keeps the layout of the first version (a stored speaker stays paired)");
    CHECK(btc_bonds_find(&l, a) == -1, "an empty list remembers nobody");

    btc_bond_t *ra = btc_bonds_touch(&l, a);
    CHECK(l.count == 1u && ra == &l.items[0] && memcmp(ra->addr, a, 6) == 0 && ra->magic == BTC_BOND_MAGIC,
          "a new device gets a record at the front");
    memset(ra->link_key, 0x11, 16);
    std::snprintf(ra->name, sizeof(ra->name), "Speaker A");
    btc_bond_t *rb = btc_bonds_touch(&l, b);
    memset(rb->link_key, 0x22, 16);
    std::snprintf(rb->name, sizeof(rb->name), "Headphones B");
    CHECK(l.count == 2u && btc_bonds_find(&l, b) == 0 && btc_bonds_find(&l, a) == 1, "the newest is first");

    ra = btc_bonds_touch(&l, a);
    CHECK(l.count == 2u && btc_bonds_find(&l, a) == 0 && btc_bonds_find(&l, b) == 1 && ra->link_key[0] == 0x11 &&
          strcmp(ra->name, "Speaker A") == 0, "using a remembered device moves it to the front with its key and name");

    (void)btc_bonds_touch(&l, c);
    (void)btc_bonds_touch(&l, d);
    CHECK(l.count == 4u, "four devices are remembered");
    (void)btc_bonds_touch(&l, e);
    CHECK(l.count == 4u && btc_bonds_find(&l, e) == 0 && btc_bonds_find(&l, b) == -1 && btc_bonds_find(&l, a) == 3,
          "a fifth pushes out the one used longest ago");

    uint8_t stored[BTC_BONDS_STORE_MAX + 4u];
    CHECK(btc_bonds_store(&l, stored, 16u) == 0u, "a buffer that is too small gets nothing");
    const size_t n = btc_bonds_store(&l, stored, sizeof(stored));
    CHECK(n == 8u + 4u * sizeof(btc_bond_t), "the stored form is a header and the records");
    btc_bonds_t back = {};
    CHECK(btc_bonds_load(&back, stored, n) && back.count == 4u && btc_bonds_find(&back, e) == 0 &&
          btc_bonds_find(&back, a) == 3 && back.items[3].link_key[5] == 0x11 &&
          strcmp(back.items[3].name, "Speaker A") == 0, "the list comes back as it was stored");

    CHECK(btc_bonds_remove(&l, d) && l.count == 3u && btc_bonds_find(&l, d) == -1 && btc_bonds_find(&l, e) == 0 &&
          btc_bonds_find(&l, c) == 1 && btc_bonds_find(&l, a) == 2, "forgetting one keeps the order of the others");
    CHECK(!btc_bonds_remove(&l, d), "forgetting a device that is not remembered changes nothing");

    /* What the first version stored: one record by itself. */
    btc_bond_t old = {};
    old.magic = BTC_BOND_MAGIC;
    memcpy(old.addr, a, 6);
    memset(old.link_key, 0x77, 16);
    std::snprintf(old.name, sizeof(old.name), "X8 Pro");
    CHECK(btc_bonds_load(&back, reinterpret_cast<const uint8_t *>(&old), sizeof(old)) && back.count == 1u &&
          btc_bonds_find(&back, a) == 0 && back.items[0].link_key[15] == 0x77 &&
          strcmp(back.items[0].name, "X8 Pro") == 0, "the single record of the first version is read as a list of one");

    /* Anything else is not ours. */
    stored[0] ^= 0xFFu;
    CHECK(!btc_bonds_load(&back, stored, n) && back.count == 0u, "a wrong magic leaves the list empty");
    stored[0] ^= 0xFFu;
    CHECK(!btc_bonds_load(&back, stored, n - 1u) && back.count == 0u, "a cut-off list is refused");
    stored[4] = 9u;
    CHECK(!btc_bonds_load(&back, stored, n) && back.count == 0u, "a count beyond the limit is refused");
    stored[4] = 4u;
    stored[8] ^= 0xFFu; /* the magic of the first record */
    CHECK(!btc_bonds_load(&back, stored, n) && back.count == 0u, "a record without its magic is refused");
    return 0;
}

/* Local change: the module as the peripheral of a link the peer opened (btc_lmp_start_peripheral), against the
 * module as the central: SSP pairing, authentication and encryption led by the central, the peripheral's
 * controller told to start encryption before its LMP_accepted goes out, and both setups reported done. */
struct PeriphSide {
    bool    done = false, ok = false, enc_on = false, enc_called = false, lk = false;
    uint8_t kc[16] = {}, key[16] = {};
};
static PeriphSide g_per;

static void per_on_done(void *ctx, bool ok, uint8_t err)
{
    (void)ctx;
    (void)err;
    g_per.done = true;
    g_per.ok   = ok;
}

static void per_on_lk(void *ctx, const uint8_t bd[6], const uint8_t lk[16])
{
    (void)ctx;
    (void)bd;
    g_per.lk = true;
    std::memcpy(g_per.key, lk, 16u);
}

static void per_on_enc(void *ctx, bool on, const uint8_t kc[16])
{
    auto *h = static_cast<LmpTestHarness *>(ctx);
    g_per.enc_called = true;
    g_per.enc_on     = on;
    if (kc) {
        std::memcpy(g_per.kc, kc, 16u);
    }
    /* what the engine reports after BR_VS_SLAVE_ENC */
    btc_lmp_on_encryption_state(&h->slave, 0x00u, on);
}

static int test_lmp_as_peripheral(void)
{
    const uint8_t central_bd[6] = {0x36, 0x10, 0xAA, 0xBB, 0xCC, 0xDD};
    const uint8_t periph_bd[6]  = {0x99, 0x88, 0x77, 0x66, 0x55, 0x44};
    LmpTestHarness h;
    g_per = PeriphSide();
    btc_lmp_ops_t m_ops = { &h, harness_send_master, harness_start_enc_master, harness_rand,
                            harness_on_name, harness_on_lk, harness_on_done, harness_on_slots, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr };
    btc_lmp_ops_t p_ops = { &h, harness_send_slave, nullptr, harness_rand,
                            nullptr, per_on_lk, per_on_done, nullptr, per_on_enc, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr };
    btc_lmp_init(&h.master, &m_ops, central_bd, "Central", "0000");
    btc_lmp_init(&h.slave, &p_ops, periph_bd, "Sink", "0000");

    btc_lmp_start_peripheral(&h.slave, central_bd);
    CHECK(h.slave.is_slave_sim, "started as the peripheral");
    CHECK(!h.wire.empty() && (h.wire.front().bytes[0] >> 1) == 37u && (h.wire.front().bytes[0] & 1u) == 1u,
          "the peripheral asks for the central's version, with TID 1");
    btc_lmp_start(&h.master, periph_bd, BTC_LMP_GOAL_CONNECT);
    pump_lmp_wire(h);

    CHECK(h.master_done && h.master_ok, "the central's setup completed");
    CHECK(g_per.done && g_per.ok, "the peripheral's setup completed with the central's LMP_setup_complete");
    CHECK(h.lk_saved && g_per.lk && std::memcmp(h.saved_lk, g_per.key, 16) == 0, "both sides hold the same link key");
    CHECK(g_per.enc_called && g_per.enc_on, "the peripheral's controller was told to start encryption");
    CHECK(std::memcmp(g_per.kc, h.master.last_kc_prime, 16) == 0, "with the central's Kc'");
    CHECK(h.slave.encrypted && h.master.encrypted, "both sides encrypted");

    /* the role is kept from one start to the next until set again */
    btc_lmp_set_peripheral(&h.slave, false);
    CHECK(!h.slave.is_slave_sim, "back to the central's role for a link we open");
    std::printf("PASS: LMP as the peripheral (SSP, authentication, encryption)\n");
    return 0;
}

/* Local change: a peripheral whose radio takes 1-slot packets only refuses the central's LMP_max_slot_req for three
 * (at the pace of its tick, as the central does), and the central stays at one slot. */
static int test_lmp_peripheral_refuses_three_slots(void)
{
    const uint8_t central_bd[6] = {0x36, 0x10, 0xAA, 0xBB, 0xCC, 0xDD};
    const uint8_t periph_bd[6]  = {0x99, 0x88, 0x77, 0x66, 0x55, 0x44};
    LmpTestHarness h;
    g_per = PeriphSide();
    btc_lmp_ops_t m_ops = { &h, harness_send_master, harness_start_enc_master, harness_rand,
                            harness_on_name, harness_on_lk, harness_on_done, harness_on_slots, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr };
    btc_lmp_ops_t p_ops = { &h, harness_send_slave, nullptr, harness_rand,
                            nullptr, per_on_lk, per_on_done, nullptr, per_on_enc, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr };
    btc_lmp_init(&h.master, &m_ops, central_bd, "Central", "0000");
    btc_lmp_init(&h.slave, &p_ops, periph_bd, "Sink", "0000");
    CHECK(h.slave.peripheral_rx_slots == 3u, "three slots by default");
    btc_lmp_set_peripheral_rx_slots(&h.slave, 1u);
    btc_lmp_start_peripheral(&h.slave, central_bd);
    btc_lmp_start(&h.master, periph_bd, BTC_LMP_GOAL_CONNECT);
    pump_lmp_wire(h);
    CHECK(h.master_done && h.master_ok && g_per.done, "the setup completed on both sides");
    CHECK(h.slave.peripheral_rx_slots == 1u, "the setting is kept by the start");
    CHECK(h.master_slots == 1u, "one slot while the request waits for the tick");
    btc_lmp_on_tick(&h.slave);
    pump_lmp_wire(h);
    /* LMP_not_accepted for LMP_max_slot_req (opcode 46), then LMP_max_slot 1: the last word is one slot */
    btc_lmp_rec_t rec[BTC_LMP_TRACE];
    const uint8_t n = btc_lmp_trace_read(&h.master, rec, BTC_LMP_TRACE);
    bool refused = false;
    for (int i = 0; i < n; i++) {
        refused |= rec[i].dir == 1u && (rec[i].d[0] >> 1) == 4u && rec[i].d[1] == 46u;
    }
    CHECK(refused && h.master_slots == 1u && h.master_slots_why != 1u, "refused: the central stays at one slot");
    std::printf("PASS: a 1-slot peripheral refuses three slots\n");
    return 0;
}

/* Local change: a central whose radio takes 3-slot packets (central_rx_slots 3) tells the controller, then the
 * peripheral with LMP_max_slot 3 after the setup, and accepts the peripheral's LMP_max_slot_req for three at once. */
static int     g_rx_slots_calls;
static uint8_t g_rx_slots_val;
static bool    g_rx_slots_late;
static uint8_t g_per_slots = 1u;

static void central_on_rx_slots(void *ctx, uint8_t slots)
{
    auto *h = static_cast<LmpTestHarness *>(ctx);
    g_rx_slots_calls++;
    g_rx_slots_val = slots;
    for (const LmpPkt &pkt : h->wire) {
        g_rx_slots_late |= pkt.from_master && pkt.bytes.size() >= 2 && (pkt.bytes[0] >> 1) == 45u && pkt.bytes[1] == 3u;
    }
}

static void per_on_slots(void *ctx, uint8_t slots, uint8_t why, uint8_t err)
{
    (void)ctx;
    (void)why;
    (void)err;
    g_per_slots = slots;
}

static int test_lmp_central_lets_the_peripheral_send_three_slots(void)
{
    const uint8_t central_bd[6] = {0x36, 0x10, 0xAA, 0xBB, 0xCC, 0xDD};
    const uint8_t periph_bd[6]  = {0x99, 0x88, 0x77, 0x66, 0x55, 0x44};
    LmpTestHarness h;
    g_per = PeriphSide();
    btc_lmp_ops_t m_ops = { &h, harness_send_master, harness_start_enc_master, harness_rand,
                            harness_on_name, harness_on_lk, harness_on_done, harness_on_slots, nullptr,
                            central_on_rx_slots, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr };
    btc_lmp_ops_t p_ops = { &h, harness_send_slave, nullptr, harness_rand,
                            nullptr, per_on_lk, per_on_done, per_on_slots, per_on_enc, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr };
    btc_lmp_init(&h.master, &m_ops, central_bd, "Central", "0000");
    btc_lmp_init(&h.slave, &p_ops, periph_bd, "Source", "0000");
    CHECK(h.master.central_rx_slots < 3u, "one slot by default");
    btc_lmp_set_central_rx_slots(&h.master, 3u);
    btc_lmp_start_peripheral(&h.slave, central_bd);
    btc_lmp_start(&h.master, periph_bd, BTC_LMP_GOAL_CONNECT);
    pump_lmp_wire(h);
    CHECK(h.master_done && h.master_ok && g_per.done, "the setup completed on both sides");
    CHECK(h.master.central_rx_slots == 3u, "the setting is kept by the start");
    CHECK(g_rx_slots_calls >= 1 && g_rx_slots_val == 3u && !g_rx_slots_late,
          "the controller is told before LMP_max_slot 3 goes out");
    CHECK(g_per_slots == 3u, "the peripheral may send 3-slot packets");

    /* the peripheral asks for three slots itself: LMP_max_slot_req (46), TID 1 */
    const int calls = g_rx_slots_calls;
    const uint8_t req[2] = { (uint8_t)((46u << 1) | 1u), 3u };
    h.wire.push_back({false, std::vector<uint8_t>(req, req + 2)});
    pump_lmp_wire(h);
    btc_lmp_on_tick(&h.master);
    pump_lmp_wire(h);
    btc_lmp_rec_t rec[BTC_LMP_TRACE];
    const uint8_t n = btc_lmp_trace_read(&h.master, rec, BTC_LMP_TRACE);
    bool accepted = false;
    bool refused  = false;
    for (int i = 0; i < n; i++) {
        accepted |= rec[i].dir == 0u && (rec[i].d[0] >> 1) == 3u && rec[i].d[1] == 46u;
        refused  |= rec[i].dir == 0u && (rec[i].d[0] >> 1) == 4u && rec[i].d[1] == 46u;
    }
    CHECK(accepted && !refused && g_rx_slots_calls > calls, "LMP_max_slot_req 3 accepted, the controller told first");

    /* a central whose radio takes one slot (the default) keeps the peripheral at one */
    LmpTestHarness h1;
    g_per = PeriphSide();
    g_per_slots = 1u;
    btc_lmp_ops_t m1_ops = { &h1, harness_send_master, harness_start_enc_master, harness_rand,
                             harness_on_name, harness_on_lk, harness_on_done, harness_on_slots, nullptr,
                             central_on_rx_slots, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr };
    btc_lmp_ops_t p1_ops = { &h1, harness_send_slave, nullptr, harness_rand,
                             nullptr, per_on_lk, per_on_done, per_on_slots, per_on_enc, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr };
    btc_lmp_init(&h1.master, &m1_ops, central_bd, "Central", "0000");
    btc_lmp_init(&h1.slave, &p1_ops, periph_bd, "Source", "0000");
    const int calls1 = g_rx_slots_calls;
    btc_lmp_start_peripheral(&h1.slave, central_bd);
    btc_lmp_start(&h1.master, periph_bd, BTC_LMP_GOAL_CONNECT);
    pump_lmp_wire(h1);
    CHECK(h1.master_done && h1.master_ok && g_per.done, "the setup completed on both sides (1 slot)");
    CHECK(g_per_slots == 1u && g_rx_slots_calls == calls1, "a 1-slot central lets the peripheral send one slot");
    std::printf("PASS: a 3-slot central lets the peripheral send three slots\n");
    return 0;
}

/* Local change: role switch (Core Spec Vol 2 Part C 4.4.2) between two of these modules, each with a stand-in for its
 * controller: LMP_slot_offset and LMP_switch_req built as br_engine builds them, the switch armed on both sides and
 * then reported with HCI_Role_Change (done, or failed), encryption stopped by the central's LMP_stop_encryption_req. */
struct SwSide;
struct SwHarness {
    btc_lmp_t lmp[2] = {};
    std::deque<std::pair<int, std::vector<uint8_t>>> wire; /* sender, PDU */
    uint32_t prng = 0x5EED1234u;
    bool     done[2] = {}, ok[2] = {}, armed[2] = {}, enc_called[2] = {}, enc_on[2] = {};
    uint32_t instant[2] = {};
    uint16_t offset_seen[2] = {};
    uint8_t  outcome = 0x00u; /* what the controllers report once both armed */
    uint8_t  refuse[2] = {};  /* a controller that refuses to arm, with this status; the other one then times out */
    bool     refused[2] = {};
    int      role_events = 0;
    std::vector<uint8_t> sent_ops[2];
    std::vector<uint8_t> sent_tid[2];
    std::vector<uint8_t> sent_ext[2]; /* the second opcode of an escape 4 PDU */
};
struct SwSide {
    SwHarness *h;
    int        id;
};

static void sw_put(SwSide *s, const uint8_t *pdu, uint8_t len)
{
    s->h->sent_ops[s->id].push_back((uint8_t)(pdu[0] >> 1));
    s->h->sent_tid[s->id].push_back((uint8_t)(pdu[0] & 1u));
    if ((pdu[0] >> 1) == 127u && len >= 2u) {
        s->h->sent_ext[s->id].push_back(pdu[1]);
    }
    s->h->wire.push_back({s->id, std::vector<uint8_t>(pdu, pdu + len)});
}
static void sw_send(void *ctx, const uint8_t *pdu, uint8_t len) { sw_put(static_cast<SwSide *>(ctx), pdu, len); }
static void sw_start_enc(void *ctx, const uint8_t en_rand[16], const uint8_t kc[16])
{
    (void)kc;
    uint8_t p[17] = { (uint8_t)(17u << 1) };
    std::memcpy(&p[1], en_rand, 16u);
    sw_put(static_cast<SwSide *>(ctx), p, 17u);
}
static void sw_rand(void *ctx, uint8_t *out, size_t len)
{
    SwHarness *h = static_cast<SwSide *>(ctx)->h;
    for (size_t i = 0; i < len; i++) {
        h->prng ^= h->prng << 13;
        h->prng ^= h->prng >> 17;
        h->prng ^= h->prng << 5;
        out[i] = (uint8_t)h->prng;
    }
}
static void sw_done(void *ctx, bool ok, uint8_t err)
{
    (void)err;
    SwSide *s = static_cast<SwSide *>(ctx);
    s->h->done[s->id] = true;
    s->h->ok[s->id]   = ok;
}
static void sw_per_enc(void *ctx, bool on, const uint8_t kc[16])
{
    (void)kc;
    SwSide *s = static_cast<SwSide *>(ctx);
    s->h->enc_called[s->id] = true;
    s->h->enc_on[s->id]     = on;
    btc_lmp_on_encryption_state(&s->h->lmp[s->id], 0x00u, on);
}
static void sw_slot_offset(void *ctx, uint8_t tid)
{
    SwSide *s = static_cast<SwSide *>(ctx);
    const uint16_t off = (uint16_t)(400u + 100u * (unsigned)s->id);
    uint8_t p[9] = { (uint8_t)((52u << 1) | tid), (uint8_t)off, (uint8_t)(off >> 8) };
    std::memcpy(&p[3], s->h->lmp[s->id].local_bdaddr, 6u);
    sw_put(s, p, 9u);
}
static void sw_request(void *ctx, uint8_t tid)
{
    SwSide *s = static_cast<SwSide *>(ctx);
    if (s->h->lmp[s->id].is_slave_sim) {
        sw_slot_offset(ctx, tid);
    }
    const uint32_t i27 = 0x123450u + (unsigned)s->id;
    uint8_t p[5] = { (uint8_t)((19u << 1) | tid), (uint8_t)i27, (uint8_t)(i27 >> 8), (uint8_t)(i27 >> 16),
                     (uint8_t)(i27 >> 24) };
    sw_put(s, p, 5u);
}
static void sw_arm(void *ctx, uint32_t instant27, uint16_t off)
{
    SwSide *s = static_cast<SwSide *>(ctx);
    SwHarness *h = s->h;
    const int o = 1 - s->id;
    if (h->refuse[s->id] != 0u) {
        h->refused[s->id] = true;
        btc_lmp_on_role_change(&h->lmp[s->id], h->refuse[s->id], !h->lmp[s->id].is_slave_sim);
        if (h->armed[o]) {
            h->armed[o] = false;
            h->role_events++;
            btc_lmp_on_role_change(&h->lmp[o], 0x35u, !h->lmp[o].is_slave_sim);
        }
        return;
    }
    if (h->refused[o]) {
        h->refused[o] = false;
        h->role_events++;
        btc_lmp_on_role_change(&h->lmp[s->id], 0x35u, !h->lmp[s->id].is_slave_sim);
        return;
    }
    h->armed[s->id]       = true;
    h->instant[s->id]     = instant27;
    h->offset_seen[s->id] = off;
    if (h->armed[0] && h->armed[1]) {
        /* both controllers switch at the instant: HCI_Role_Change on both */
        h->armed[0] = h->armed[1] = false;
        h->role_events++;
        const bool c0 = !h->lmp[0].is_slave_sim, c1 = !h->lmp[1].is_slave_sim;
        btc_lmp_on_role_change(&h->lmp[0], h->outcome, h->outcome == 0u ? !c0 : c0);
        btc_lmp_on_role_change(&h->lmp[1], h->outcome, h->outcome == 0u ? !c1 : c1);
    }
}
static void sw_stop_enc(void *ctx)
{
    static const uint8_t p[1] = { (uint8_t)(18u << 1) };
    sw_put(static_cast<SwSide *>(ctx), p, 1u);
}

static void sw_pump(SwHarness &h)
{
    int guard = 0;
    while ((!h.wire.empty() || time_goes_on(&h.lmp[1], &h.lmp[0])) && guard++ < 512) {
        if (h.wire.empty()) continue;
        auto pkt = std::move(h.wire.front());
        h.wire.pop_front();
        const int from = pkt.first, to = 1 - from;
        const std::vector<uint8_t> &b = pkt.second;
        /* the central's controller: encryption on with the peripheral's LMP_accepted(17), off once its
         * LMP_stop_encryption_req is through */
        if (b.size() >= 2 && (b[0] >> 1) == 3u && b[1] == 17u) {
            btc_lmp_on_encryption_state(&h.lmp[to], 0x00u, true);
        }
        btc_lmp_on_pdu(&h.lmp[to], b.data(), (uint8_t)b.size());
        if (b.size() == 1 && (b[0] >> 1) == 18u) {
            btc_lmp_on_encryption_state(&h.lmp[from], 0x00u, false);
        }
    }
}

static bool sw_sent(const SwHarness &h, int k, uint8_t op)
{
    return std::find(h.sent_ops[k].begin(), h.sent_ops[k].end(), op) != h.sent_ops[k].end();
}

static void sw_setup(SwHarness &h, SwSide side[2], bool ok0, bool ok1, bool ask1, bool pause = true)
{
    static const uint8_t bd[2][6] = { {0x36, 0x10, 0xAA, 0xBB, 0xCC, 0xDD}, {0x99, 0x88, 0x77, 0x66, 0x55, 0x44} };
    for (int k = 0; k < 2; k++) {
        side[k] = { &h, k };
        btc_lmp_ops_t ops = {};
        ops.ctx = &side[k];
        ops.send_lmp = sw_send;
        ops.start_encryption = sw_start_enc;
        ops.random_bytes = sw_rand;
        ops.on_setup_done = sw_done;
        ops.peripheral_encryption = sw_per_enc;
        ops.send_slot_offset = sw_slot_offset;
        ops.request_switch = sw_request;
        ops.role_switch = sw_arm;
        ops.stop_encryption = sw_stop_enc;
        btc_lmp_init(&h.lmp[k], &ops, bd[k], k ? "Phone" : "Board", "0000");
    }
    btc_lmp_set_role_switch(&h.lmp[0], ok0, false);
    btc_lmp_set_role_switch(&h.lmp[1], ok1, ask1);
    /* node 1 opens the link: node 0 is its peripheral */
    btc_lmp_start_peripheral(&h.lmp[0], bd[1]);
    btc_lmp_set_peripheral(&h.lmp[1], false);
    btc_lmp_start(&h.lmp[1], bd[0], BTC_LMP_GOAL_CONNECT);
    sw_pump(h);
    if (!h.lmp[0].peer_pause || !h.lmp[1].peer_pause) {
        h.done[0] = false; /* our own feature bit: both have it */
    }
    if (!pause) {
        h.lmp[0].peer_pause = h.lmp[1].peer_pause = false; /* as with older devices */
    }
    for (int k = 0; k < 2; k++) {
        h.sent_ops[k].clear();
        h.sent_tid[k].clear();
        h.sent_ext[k].clear();
    }
}

/* Local change: with peers that pause encryption for it, and with others, where it is stopped and started. */
static int test_lmp_role_switch(bool pause)
{
    /* A. The peripheral asks (encrypted link): encryption off, LMP_slot_offset, LMP_switch_req, the switch, and the
     * new central starts encryption again. */
    {
        SwHarness h;
        SwSide side[2];
        sw_setup(h, side, true, true, false, pause);
        btc_lmp_set_role_switch(&h.lmp[0], true, true); /* node 0, the peripheral, asks */
        CHECK(h.done[0] && h.ok[0] && h.done[1] && h.ok[1], "switch A: both setups done");
        CHECK(h.lmp[0].encrypted && h.lmp[1].encrypted, "switch A: encrypted before");
        CHECK(h.lmp[0].peer_role_switch && h.lmp[1].peer_role_switch, "switch A: both features say role switch");
        uint8_t kc_before[16];
        std::memcpy(kc_before, h.lmp[0].last_kc_prime, 16u);
        h.sent_ops[0].clear();
        h.sent_tid[0].clear();
        btc_lmp_on_tick(&h.lmp[0]);
        sw_pump(h);
        CHECK(h.role_events == 1, "switch A: switched once");
        CHECK(!h.lmp[0].is_slave_sim && h.lmp[1].is_slave_sim, "switch A: node 0 is the central now");
        CHECK(h.lmp[0].sw_last_status == 0u && h.lmp[1].sw_last_status == 0u, "switch A: reported done");
        CHECK(h.offset_seen[1] == 400u && h.instant[0] == 0xFFFFFFFFu && h.instant[1] == 0x123450u,
              "switch A: the central armed it with the peripheral's offset and instant");
        int i_mode0 = -1, i_off = -1, i_req = -1;
        for (size_t i = 0; i < h.sent_ops[0].size(); i++) {
            if (h.sent_ops[0][i] == (pause ? 127u : 15u) && i_mode0 < 0) i_mode0 = (int)i;
            if (h.sent_ops[0][i] == 52u && i_off < 0) i_off = (int)i;
            if (h.sent_ops[0][i] == 19u && i_req < 0) i_req = (int)i;
        }
        CHECK(i_mode0 >= 0 && i_mode0 < i_off && i_off < i_req, "switch A: encryption off, slot offset, request");
        CHECK(sw_sent(h, 0, 15u) == !pause && sw_sent(h, 0, 16u) == !pause, "switch A: its mode only without the pause");
        CHECK(h.sent_tid[0][(size_t)i_req] == 1u, "switch A: the request with the peripheral's TID");
        CHECK(h.enc_called[0] && h.enc_called[1], "switch A: both peripherals' controllers told about encryption");
        CHECK(h.lmp[0].encrypted && h.lmp[1].encrypted && h.enc_on[1], "switch A: encrypted again after the switch");
        CHECK(std::memcmp(h.lmp[0].last_kc_prime, h.lmp[1].last_kc_prime, 16) == 0 &&
              std::memcmp(h.lmp[0].last_kc_prime, kc_before, 16) != 0, "switch A: a new Kc', the same on both sides");
        size_t start = h.sent_ops[0].size(); /* local change: the last PDU may answer a question of the peripheral */
        while (start > 0u && h.sent_ops[0][start - 1u] != 17u) start--;
        CHECK(start > 0u && h.sent_tid[0][start - 1u] == 0u, "switch A: the new central's PDUs with TID 0");
        btc_lmp_on_tick(&h.lmp[0]);
        sw_pump(h);
        CHECK(h.role_events == 1, "switch A: asked only once");
    }
    /* B. The central asks, the peripheral accepts: LMP_slot_offset before LMP_accepted. */
    {
        SwHarness h;
        SwSide side[2];
        sw_setup(h, side, true, true, false, pause);
        h.sent_ops[0].clear();
        h.sent_tid[0].clear();
        CHECK(btc_lmp_request_switch(&h.lmp[1]), "switch B: the central asks (encrypted: it stops encryption first)");
        sw_pump(h);
        CHECK(h.role_events == 1 && !h.lmp[0].is_slave_sim && h.lmp[1].is_slave_sim, "switch B: roles exchanged");
        bool off_then_acc = false;
        for (size_t i = 0; i + 1u < h.sent_ops[0].size(); i++) {
            off_then_acc = off_then_acc || (h.sent_ops[0][i] == 52u && h.sent_ops[0][i + 1u] == 3u);
        }
        CHECK(off_then_acc, "switch B: the peripheral sent LMP_slot_offset, then LMP_accepted");
        CHECK(h.lmp[0].encrypted && h.lmp[1].encrypted, "switch B: encrypted again by the new central");
        CHECK(h.offset_seen[1] == 400u && h.instant[1] == 0xFFFFFFFFu && h.instant[0] == 0x123451u,
              "switch B: armed on both sides with the central's instant");
    }
    /* C. A peer without the feature: not asked; a request to a module that cannot switch is refused with 0x21. */
    {
        SwHarness h;
        SwSide side[2];
        sw_setup(h, side, true, false, false, pause);
        btc_lmp_set_role_switch(&h.lmp[0], true, true);
        CHECK(!h.lmp[0].peer_role_switch, "switch C: the central's features say no role switch");
        btc_lmp_on_tick(&h.lmp[0]);
        sw_pump(h);
        CHECK(h.role_events == 0 && h.lmp[0].sw_state == BTC_SW_IDLE, "switch C: not asked");
        uint8_t req[5] = { (uint8_t)((19u << 1) | 1u), 0x10u, 0x00u, 0x00u, 0x00u };
        h.sent_ops[1].clear();
        h.sent_tid[1].clear();
        h.wire.push_back({0, std::vector<uint8_t>(req, req + 5)});
        sw_pump(h);
        CHECK(h.sent_ops[1].size() == 1u && h.sent_ops[1][0] == 4u, "switch C: refused (LMP_not_accepted)");
        CHECK(h.role_events == 0 && !h.armed[1], "switch C: nothing armed");
    }
    /* D. The controllers report a failed switch: roles as before, encryption started again, asked once more. */
    {
        SwHarness h;
        SwSide side[2];
        sw_setup(h, side, true, true, false, pause);
        btc_lmp_set_role_switch(&h.lmp[0], true, true);
        h.outcome = 0x35u;
        btc_lmp_on_tick(&h.lmp[0]);
        sw_pump(h);
        CHECK(h.role_events == 1 && h.lmp[0].is_slave_sim && !h.lmp[1].is_slave_sim, "switch D: roles kept");
        CHECK(h.lmp[0].sw_last_status == 0x35u, "switch D: failure reported");
        CHECK(h.lmp[0].encrypted && h.lmp[1].encrypted, "switch D: encrypted again by the old central");
        h.outcome = 0x00u;
        btc_lmp_on_tick(&h.lmp[0]);
        sw_pump(h);
        CHECK(h.role_events == 2 && !h.lmp[0].is_slave_sim, "switch D: the second request went through");
    }
    /* E. Both ask at once: the central's request wins (0x23 to the peripheral's). */
    {
        SwHarness h;
        SwSide side[2];
        sw_setup(h, side, true, true, false, pause);
        h.lmp[0].encrypted = h.lmp[1].encrypted = false; /* as if stopped before */
        h.sent_ops[1].clear();
        h.sent_tid[1].clear();
        CHECK(btc_lmp_request_switch(&h.lmp[0]) && btc_lmp_request_switch(&h.lmp[1]), "switch E: both ask");
        sw_pump(h);
        bool collided = false;
        for (uint8_t op : h.sent_ops[1]) {
            collided = collided || op == 4u;
        }
        CHECK(collided, "switch E: the central refused the peripheral's request");
        CHECK(h.role_events == 1 && !h.lmp[0].is_slave_sim, "switch E: one switch, the central's");
    }
    /* F. The central's LMP accepts but its controller cannot (a radio without the peripheral role, 0x11): the
     * peripheral times out (0x35), encryption comes back, and its second request is refused with 0x21. */
    {
        SwHarness h;
        SwSide side[2];
        sw_setup(h, side, true, true, false, pause);
        btc_lmp_set_role_switch(&h.lmp[0], true, true);
        h.refuse[1] = 0x11u;
        btc_lmp_on_tick(&h.lmp[0]);
        sw_pump(h);
        CHECK(h.role_events == 1 && h.lmp[0].is_slave_sim && !h.lmp[1].is_slave_sim, "switch F: roles kept");
        CHECK(h.lmp[0].sw_last_status == 0x35u && h.lmp[1].sw_last_status == 0x11u, "switch F: both ends reported");
        CHECK(!h.lmp[1].role_switch_ok && h.lmp[1].sw_state == BTC_SW_IDLE, "switch F: the central refuses from now");
        CHECK(h.lmp[0].encrypted && h.lmp[1].encrypted, "switch F: encrypted again");
        h.sent_ops[1].clear();
        h.sent_tid[1].clear();
        btc_lmp_on_tick(&h.lmp[0]);
        sw_pump(h);
        bool refused21 = false;
        for (uint8_t op : h.sent_ops[1]) {
            refused21 = refused21 || op == 4u;
        }
        CHECK(refused21 && h.role_events == 1, "switch F: the second request refused, no switch");
        CHECK(h.lmp[0].sw_last_status == 0x21u && h.lmp[0].encrypted && h.lmp[1].encrypted,
              "switch F: 0x21, and encrypted again");
        btc_lmp_on_tick(&h.lmp[0]);
        sw_pump(h);
        CHECK(h.lmp[0].sw_state == BTC_SW_IDLE && h.role_events == 1, "switch F: not asked a third time");
    }
    std::printf("PASS: LMP role switch (asked by either side, encryption %s, refused, failed, collision, a controller "
                "that cannot)\n", pause ? "paused and resumed" : "stopped and started again");
    return 0;
}

/* Local change: a new key before the cipher's clock comes round, by a pause or by stop and start (4.2.5.4 to 4.2.5.8). */
static int test_lmp_key_refresh(void)
{
    const auto until = [](SwHarness &h, uint32_t age, bool t0, bool t1) {
        for (uint32_t k = 0; k < 2u; k++) {
            h.lmp[k].key_ticks = age - 1u;
            h.sent_ops[k].clear();
            h.sent_tid[k].clear();
            h.sent_ext[k].clear();
        }
        if (t0) btc_lmp_on_tick(&h.lmp[0]);
        if (t1) btc_lmp_on_tick(&h.lmp[1]);
    };
    const auto fine = [](const SwHarness &h, const uint8_t old_kc[16]) {
        return h.lmp[0].encrypted && h.lmp[1].encrypted && h.lmp[0].ep_state == BTC_EP_OFF &&
               h.lmp[1].ep_state == BTC_EP_OFF && !h.lmp[0].ep_ours && !h.lmp[1].ep_ours &&
               h.lmp[0].key_ticks < 2u && h.lmp[1].key_ticks < 2u &&
               std::memcmp(h.lmp[0].last_kc_prime, h.lmp[1].last_kc_prime, 16) == 0 &&
               std::memcmp(h.lmp[0].last_kc_prime, old_kc, 16) != 0 && h.lmp[0].is_slave_sim && !h.lmp[1].is_slave_sim;
    };
    using V = std::vector<uint8_t>;
    /* but for the peripheral's question about the name, which brings something through the new cipher, and its answer */
    const auto ops_of = [](const SwHarness &h, int k) {
        V v;
        std::copy_if(h.sent_ops[k].begin(), h.sent_ops[k].end(), std::back_inserter(v), [](uint8_t op) { return op > 2u; });
        return v;
    };
    uint8_t kc[16];
    for (int pause = 1; pause >= 0; pause--) {
        SwHarness h;
        SwSide side[2];
        sw_setup(h, side, true, true, false, pause != 0);
        CHECK(h.lmp[0].encrypted && h.lmp[1].encrypted && h.lmp[0].key_ticks == 0u, "refresh: encrypted");
        std::memcpy(kc, h.lmp[0].last_kc_prime, 16u);
        until(h, BTC_LMP_KEY_TICKS - 1u, true, true);
        CHECK(h.wire.empty(), "refresh: not before 20 h");
        /* the central, node 1 */
        until(h, BTC_LMP_KEY_TICKS, true, true);
        CHECK(h.wire.size() == 1u && h.wire[0].first == 1, "refresh: the central asks at 20 h");
        sw_pump(h);
        CHECK(fine(h, kc), "refresh: a new key on both sides, the central's");
        if (pause) {
            CHECK((ops_of(h, 1) == V{ 127u, 18u, 17u }) && (h.sent_ext[1] == V{ 23u }), "Sequences 48 and 52, the central");
            CHECK((ops_of(h, 0) == V{ 127u, 3u, 3u }) && (h.sent_ext[0] == V{ 23u }), "Sequences 48 and 52, the peripheral");
        } else {
            CHECK((ops_of(h, 1) == V{ 15u, 18u, 15u, 16u, 17u }) && h.sent_ext[1].empty(), "stop and start, the central");
            CHECK((ops_of(h, 0) == V{ 3u, 3u, 3u, 3u, 3u }), "stop and start, the peripheral");
        }
        /* the peripheral, node 0, with a central that does not think of it */
        std::memcpy(kc, h.lmp[0].last_kc_prime, 16u);
        until(h, BTC_LMP_KEY_PERIPH - 1u, true, false);
        CHECK(h.wire.empty(), "refresh: the peripheral waits an hour longer");
        until(h, BTC_LMP_KEY_PERIPH, true, false);
        CHECK(h.wire.size() == 1u && h.wire[0].first == 0, "refresh: then it asks");
        sw_pump(h);
        CHECK(fine(h, kc), "refresh: a new key on both sides, the peripheral's");
        if (pause) {
            CHECK((ops_of(h, 0) == V{ 127u, 3u, 127u, 3u }) && (h.sent_ext[0] == V{ 23u, 24u }), "Sequences 50 and 53, the peripheral");
            CHECK((ops_of(h, 1) == V{ 18u, 17u }), "Sequences 50 and 53, the central");
            for (size_t i = 0; i < h.sent_ops[0].size(); i++) {
                CHECK(h.sent_ops[0][i] != 127u || h.sent_tid[0][i] == 1u, "with the peripheral's TID");
            }
        } else {
            CHECK((ops_of(h, 0) == V{ 15u, 3u, 15u, 3u, 3u }) && (ops_of(h, 1) == V{ 3u, 18u, 3u, 16u, 17u }),
                  "stop and start, asked for by the peripheral");
        }
        /* both at once */
        std::memcpy(kc, h.lmp[0].last_kc_prime, 16u);
        until(h, BTC_LMP_KEY_PERIPH, true, true);
        CHECK(h.wire.size() == 2u, "refresh: both ask");
        sw_pump(h);
        CHECK(fine(h, kc), "refresh: both at once");
        CHECK(std::count(h.sent_ops[1].begin(), h.sent_ops[1].end(), 17u) == 1 &&
              std::count(h.sent_ops[1].begin(), h.sent_ops[1].end(), 18u) == 1 &&
              std::count(h.sent_ops[1].begin(), h.sent_ops[1].end(), 16u) == (pause ? 0 : 1) &&
              std::count(h.sent_ext[1].begin(), h.sent_ext[1].end(), 2u) == 0, "refresh: both at once: one stop, one start");
        const uint8_t yes[2] = { (uint8_t)(3u << 1), 15u };
        btc_lmp_on_pdu(&h.lmp[1], yes, 2u);
        CHECK(h.wire.empty() && fine(h, kc), "an answer that nothing asked for");
        if (!pause) { /* the same, and the answer to the central's own request is a refusal */
            SwHarness g;
            SwSide g_side[2];
            sw_setup(g, g_side, true, true, false, false);
            until(g, BTC_LMP_KEY_PERIPH, true, true);
            g.wire.clear();
            const uint8_t off[2] = { (uint8_t)((15u << 1) | 1u), 0u }, no[3] = { (uint8_t)(4u << 1), 15u, 0x23u };
            btc_lmp_on_pdu(&g.lmp[1], off, 2u);
            btc_lmp_on_pdu(&g.lmp[1], no, 3u);
            CHECK(g.lmp[1].ep_ours && g.lmp[1].ep_state == BTC_EP_STOPPING && g.lmp[1].setup_ok, "a late refusal");
            btc_lmp_on_encryption_state(&g.lmp[1], 0x00u, false);
            g.wire.clear();
            btc_lmp_on_pdu(&g.lmp[1], no, 3u);
            CHECK(btc_lmp_link_useless(&g.lmp[1]), "encryption that is refused afterwards ends the link");
        }
        /* a call: a pause does not end it, but it can wait; without the pause encryption stays on for its length */
        std::memcpy(kc, h.lmp[0].last_kc_prime, 16u);
        h.lmp[0].sync_state = h.lmp[1].sync_state = BTC_SYNC_ON;
        until(h, BTC_LMP_KEY_LATE - 1u, true, true);
        CHECK(h.wire.empty(), "refresh: not during a call");
        until(h, BTC_LMP_KEY_LATE, true, true);
        CHECK(h.wire.empty() == (pause == 0), "refresh: but when it gets late, by a pause");
        sw_pump(h);
        CHECK(pause ? fine(h, kc) : (h.lmp[0].encrypted && h.lmp[0].key_ticks == BTC_LMP_KEY_LATE), "refresh: late");
        h.lmp[0].sync_state = h.lmp[1].sync_state = BTC_SYNC_IDLE;
        if (!pause) {
            btc_lmp_on_tick(&h.lmp[1]);
            sw_pump(h);
            CHECK(fine(h, kc), "refresh: at the end of the call");
        }
        /* not on the way to something else */
        std::memcpy(kc, h.lmp[0].last_kc_prime, 16u);
        until(h, BTC_LMP_KEY_TICKS, false, true);
        CHECK(!btc_lmp_request_switch(&h.lmp[1]), "no switch while a new key is made");
        sw_pump(h);
        CHECK(fine(h, kc), "refresh: undisturbed");
        h.lmp[1].sw_state = BTC_SW_REQ_SENT;
        until(h, BTC_LMP_KEY_TICKS, false, true);
        CHECK(h.wire.empty(), "no new key during a switch");
        h.lmp[1].sw_state = BTC_SW_IDLE;
        h.lmp[1].ssp_active = true;
        until(h, BTC_LMP_KEY_TICKS, false, true);
        CHECK(h.wire.empty(), "nor during a pairing");
        h.lmp[1].ssp_active = false;

        /* refused: encryption stays on, asked again after 5 min, and the link ends before the clock comes round */
        until(h, BTC_LMP_KEY_TICKS, false, true);
        h.wire.clear();
        const uint8_t no_ext[5] = { (uint8_t)(127u << 1), 2u, 127u, 23u, 0x23u }, no_mode[3] = { (uint8_t)(4u << 1), 15u, 0x25u };
        const auto refuse = [&](int k) { btc_lmp_on_pdu(&h.lmp[k], pause ? no_ext : no_mode, pause ? 5u : 3u); };
        refuse(1);
        CHECK(h.lmp[1].encrypted && h.lmp[1].ep_state == BTC_EP_OFF && !h.lmp[1].ep_ours && h.wire.empty(), "refused");
        for (uint32_t i = 1u; i < BTC_LMP_KEY_RETRY; i++) {
            btc_lmp_on_tick(&h.lmp[1]);
        }
        CHECK(h.wire.empty(), "refused: not asked again at once");
        btc_lmp_on_tick(&h.lmp[1]);
        CHECK(h.wire.size() == 1u, "refused: asked again");
        refuse(1);
        CHECK(!btc_lmp_link_useless(&h.lmp[1]), "refused: the link is as good as before");
        /* the same for a switch */
        CHECK(btc_lmp_request_switch(&h.lmp[1]) && h.lmp[1].sw_state == BTC_SW_STOP_ENC, "a switch asks as well");
        refuse(1);
        CHECK(h.lmp[1].encrypted && h.lmp[1].sw_state == BTC_SW_IDLE && !h.lmp[1].enc_before_switch &&
              h.lmp[1].sw_last_status == (pause ? 0x23u : 0x25u), "refused: no switch");
        h.wire.clear();
        h.lmp[1].key_ticks = BTC_LMP_KEY_END - 1u;
        CHECK(!btc_lmp_link_useless(&h.lmp[1]), "the key is nearly too old");
        btc_lmp_on_tick(&h.lmp[1]);
        CHECK(btc_lmp_link_useless(&h.lmp[1]), "a key that is too old ends the link");
    }
    /* no answer at all, in either state */
    for (int step = 0; step < 4; step++) {
        SwHarness h;
        SwSide side[2];
        sw_setup(h, side, true, true, false, true);
        const bool central = step < 2;
        until(h, BTC_LMP_KEY_PERIPH, !central, central);
        btc_lmp_t *l = &h.lmp[central ? 1 : 0];
        for (uint32_t i = 0; i < 30u && (step & 1) != 0; i++) {
            btc_lmp_on_tick(l);
        }
        if (step == 1) {
            h.wire.clear();
            const uint8_t p[2] = { (uint8_t)((127u << 1) | 1u), 23u };
            btc_lmp_on_pdu(l, p, 2u);
        } else if (step == 3) {
            h.wire.clear();
            const uint8_t p[1] = { (uint8_t)(18u << 1) };
            btc_lmp_on_pdu(l, p, 1u);
        }
        CHECK(l->ep_state == (step == 1 ? BTC_EP_STOPPING : step == 3 ? BTC_EP_RESUMING : BTC_EP_ASKED), "waits");
        for (uint32_t i = 0; i + 1u < BTC_LMP_EP_TICKS; i++) {
            btc_lmp_on_tick(l);
        }
        CHECK(!btc_lmp_link_useless(l), "it has 30 s");
        btc_lmp_on_tick(l);
        CHECK(btc_lmp_link_useless(l), "a pause without an end ends the link");
        if (step == 1) { /* and so does a new key that the other side does not take */
            SwHarness g;
            SwSide g_side[2];
            sw_setup(g, g_side, true, true, false, true);
            until(g, BTC_LMP_KEY_TICKS, false, true);
            const uint8_t p[2] = { (uint8_t)((127u << 1) | 1u), 23u };
            btc_lmp_on_pdu(&g.lmp[1], p, 2u);
            g.wire.clear();
            btc_lmp_on_pdu(&g.lmp[1], p, 2u);
            CHECK(g.lmp[1].ep_ours && g.wire.empty(), "a second answer changes nothing");
            btc_lmp_on_encryption_state(&g.lmp[1], 0x00u, false);
            CHECK(g.lmp[1].ep_state == BTC_EP_RESUMING && !btc_lmp_link_useless(&g.lmp[1]), "resuming");
            btc_lmp_on_encryption_state(&g.lmp[1], 0x06u, false);
            CHECK(btc_lmp_link_useless(&g.lmp[1]), "no encryption, no link");
        }
    }
    /* the peer pauses and does no more: the same. A peer that stops encryption: the same too. */
    for (int pause = 0; pause < 2; pause++) {
        for (int k = 0; k < 2; k++) {
            SwHarness h;
            SwSide side[2];
            sw_setup(h, side, true, true, false, pause != 0);
            const uint8_t tid = k == 0 ? 0u : 1u; /* the other one's */
            const uint8_t ask[2] = { (uint8_t)(((pause ? 127u : 15u) << 1) | tid), (uint8_t)(pause ? 23u : 0u) };
            btc_lmp_on_pdu(&h.lmp[k], ask, 2u);
            CHECK(h.lmp[k].ep_state == BTC_EP_STOPPING && !h.lmp[k].ep_ours, "asked by the peer");
            h.wire.clear();
            h.lmp[k].key_ticks = BTC_LMP_KEY_PERIPH;
            btc_lmp_on_tick(&h.lmp[k]);
            CHECK(h.wire.empty() && h.lmp[k].key_ticks == BTC_LMP_KEY_PERIPH + 1u, "not asked for as well");
            if (k == 0) {
                const uint8_t stop[1] = { (uint8_t)(18u << 1) };
                btc_lmp_on_pdu(&h.lmp[0], stop, 1u);
            } else {
                btc_lmp_on_encryption_state(&h.lmp[1], 0u, false);
            }
            h.wire.clear();
            CHECK(!h.lmp[k].encrypted && h.lmp[k].ep_state == BTC_EP_PAUSED, "paused by the peer");
            for (uint32_t i = 0; i < BTC_LMP_EP_TICKS; i++) {
                CHECK(!btc_lmp_link_useless(&h.lmp[k]), "it is the peer's to resume");
                btc_lmp_on_tick(&h.lmp[k]);
            }
            CHECK(h.wire.empty() && btc_lmp_link_useless(&h.lmp[k]), "it did not");
            CHECK(h.lmp[k].key_ticks == BTC_LMP_KEY_PERIPH + 1u + BTC_LMP_EP_TICKS, "the cipher's clock goes on meanwhile");
        }
    }
    /* A central that takes the rules of a collision to the letter: it refuses our request and goes on with its own. */
    {
        SwHarness h;
        SwSide side[2];
        sw_setup(h, side, true, true, false, true);
        until(h, BTC_LMP_KEY_PERIPH, true, false);
        const uint8_t its[2] = { (uint8_t)(127u << 1), 23u }, no[5] = { (uint8_t)((127u << 1) | 1u), 2u, 127u, 23u, 0x23u };
        btc_lmp_on_pdu(&h.lmp[0], its, 2u);
        CHECK(h.wire.size() == 1u, "ours is the answer to its request");
        btc_lmp_on_pdu(&h.lmp[0], no, 5u);
        CHECK(h.wire.size() == 2u && h.wire[1].second[0] == ((127u << 1) | 1u) && h.wire[1].second[1] == 23u,
              "refused: then a second one is");
        const uint8_t stop[1] = { (uint8_t)(18u << 1) };
        btc_lmp_on_pdu(&h.lmp[0], stop, 1u);
        CHECK(!h.lmp[0].encrypted && h.lmp[0].ep_state == BTC_EP_PAUSED && h.wire.size() == 3u, "and it resumes, not we");
    }
    /* What does not fit is refused: 0x24. */
    {
        SwHarness h;
        SwSide side[2];
        sw_setup(h, side, true, true, false, true);
        const auto answer = [&](int k, uint8_t ext) {
            const uint8_t p[2] = { (uint8_t)((127u << 1) | (k == 0 ? 0u : 1u)), ext };
            h.wire.clear();
            btc_lmp_on_pdu(&h.lmp[k], p, 2u);
            return h.wire.size() == 1u && h.wire[0].second.size() == 5u && h.wire[0].second[1] == 2u &&
                   h.wire[0].second[3] == ext ? h.wire[0].second[4] : 0u;
        };
        CHECK(answer(0, 24u) == 0x24u && answer(1, 24u) == 0x24u, "resume: not paused");
        const uint8_t stop[1] = { (uint8_t)(18u << 1) };
        h.lmp[0].sync_state = BTC_SYNC_ON;
        h.wire.clear();
        btc_lmp_on_pdu(&h.lmp[0], stop, 1u);
        CHECK(h.lmp[0].encrypted && h.wire.size() == 1u && h.wire[0].second[0] >> 1 == 4u, "no stop in a call without a pause");
        CHECK(answer(0, 23u) == 0u && h.wire.size() == 1u && h.wire[0].second[1] == 23u, "a pause in a call");
        btc_lmp_on_pdu(&h.lmp[0], stop, 1u);
        CHECK(!h.lmp[0].encrypted, "and the stop with it");
        h.lmp[0].encrypted = h.lmp[1].encrypted = false;
        h.lmp[1].ep_state = BTC_EP_OFF;
        CHECK(answer(0, 23u) == 0x24u && answer(1, 23u) == 0x24u, "pause: not encrypted");
        CHECK(answer(1, 24u) == 0x24u, "resume: off, but not paused");
        CHECK(answer(0, 24u) == 0x24u, "resume: the peripheral's to ask");
        /* and no switch while encryption is on its way back */
        h.lmp[1].ep_state = BTC_EP_RESUMING;
        const uint8_t sw[5] = { (uint8_t)((19u << 1) | 1u), 0x10u, 0x00u, 0x00u, 0x00u };
        h.wire.clear();
        btc_lmp_on_pdu(&h.lmp[1], sw, 5u);
        CHECK(h.wire.size() == 1u && h.wire[0].second[0] >> 1 == 4u && h.wire[0].second[2] == 0x2Au, "no switch then");
    }
    std::printf("PASS: LMP pause and resume of encryption, new keys in time (either side, both, in a call, refused, "
                "no answer)\n");
    return 0;
}

/* Local change, voice: SCO and eSCO links (Core Spec Vol 2 Part C 4.6.1, 4.6.2) between two of these modules, and
 * against PDUs of another stack: requests by either side, counter proposals, refusals, a collision, removal. */
struct VcSide;
struct VcHarness {
    btc_lmp_t lmp[2] = {};
    std::deque<std::pair<int, std::vector<uint8_t>>> wire;
    uint32_t prng = 0x0BADC0DEu;
    bool     done[2] = {}, ok[2] = {};
    bool     take_req[2] = { true, true }; /* sync_request answers */
    bool     take_add[2] = { true, true }; /* sync_add answers */
    int      adds[2] = {}, removes[2] = {}, outcomes[2] = {}, removed[2] = {}, asked[2] = {};
    btc_lmp_sync_t added[2] = {};
    uint8_t  status[2] = { 0xFFu, 0xFFu }, reason[2] = {};
    bool     hold = false; /* PDUs stay on the wire, for a look at them */
};
struct VcSide {
    VcHarness *h;
    int        id;
};
static void vc_send(void *ctx, const uint8_t *pdu, uint8_t len)
{
    VcSide *s = static_cast<VcSide *>(ctx);
    s->h->wire.push_back({s->id, std::vector<uint8_t>(pdu, pdu + len)});
}
static void vc_start_enc(void *ctx, const uint8_t en_rand[16], const uint8_t kc[16])
{
    (void)kc;
    uint8_t p[17] = { (uint8_t)(17u << 1) };
    std::memcpy(&p[1], en_rand, 16u);
    vc_send(ctx, p, 17u);
}
static void vc_rand(void *ctx, uint8_t *out, size_t len)
{
    VcHarness *h = static_cast<VcSide *>(ctx)->h;
    for (size_t i = 0; i < len; i++) {
        h->prng ^= h->prng << 13;
        h->prng ^= h->prng >> 17;
        h->prng ^= h->prng << 5;
        out[i] = (uint8_t)h->prng;
    }
}
static void vc_done(void *ctx, bool ok, uint8_t err)
{
    (void)err;
    VcSide *s = static_cast<VcSide *>(ctx);
    s->h->done[s->id] = true;
    s->h->ok[s->id]   = ok;
}
static void vc_per_enc(void *ctx, bool on, const uint8_t kc[16])
{
    (void)kc;
    VcSide *s = static_cast<VcSide *>(ctx);
    btc_lmp_on_encryption_state(&s->h->lmp[s->id], 0x00u, on);
}
static bool vc_request(void *ctx, const btc_lmp_sync_t *p)
{
    (void)p;
    VcSide *s = static_cast<VcSide *>(ctx);
    s->h->asked[s->id]++;
    return s->h->take_req[s->id];
}
static bool vc_add(void *ctx, const btc_lmp_sync_t *p)
{
    VcSide *s = static_cast<VcSide *>(ctx);
    if (!s->h->take_add[s->id]) {
        return false;
    }
    s->h->adds[s->id]++;
    s->h->added[s->id] = *p;
    return true;
}
static void vc_remove(void *ctx)
{
    VcSide *s = static_cast<VcSide *>(ctx);
    s->h->removes[s->id]++;
}
static void vc_outcome(void *ctx, uint8_t status, const btc_lmp_sync_t *p)
{
    (void)p;
    VcSide *s = static_cast<VcSide *>(ctx);
    s->h->outcomes[s->id]++;
    s->h->status[s->id] = status;
}
static void vc_removed(void *ctx, uint8_t reason)
{
    VcSide *s = static_cast<VcSide *>(ctx);
    s->h->removed[s->id]++;
    s->h->reason[s->id] = reason;
}
static void vc_pump(VcHarness &h)
{
    int guard = 0;
    while ((!h.wire.empty() || time_goes_on(&h.lmp[1], &h.lmp[0])) && guard++ < 512) {
        if (h.wire.empty()) continue;
        auto pkt = std::move(h.wire.front());
        h.wire.pop_front();
        const int from = pkt.first, to = 1 - from;
        const std::vector<uint8_t> &b = pkt.second;
        if (b.size() >= 2 && (b[0] >> 1) == 3u && b[1] == 17u) {
            btc_lmp_on_encryption_state(&h.lmp[to], 0x00u, true);
        }
        btc_lmp_on_pdu(&h.lmp[to], b.data(), (uint8_t)b.size());
    }
}
/* node 1 opens the link: node 0 is its peripheral */
/* The eSCO window both sides offer: none where the radio holds the slot after a reception (run.sh builds that too) */
#ifndef BTC_RX_HOLDS_NEXT_SLOT
#define BTC_RX_HOLDS_NEXT_SLOT 0
#endif
static const uint8_t VC_W = BTC_RX_HOLDS_NEXT_SLOT ? 0u : 2u;

static void vc_setup(VcHarness &h, VcSide side[2], bool voice0, bool voice1)
{
    static const uint8_t bd[2][6] = { {0x36, 0x10, 0xAA, 0xBB, 0xCC, 0xDD}, {0x99, 0x88, 0x77, 0x66, 0x55, 0x44} };
    for (int k = 0; k < 2; k++) {
        side[k] = { &h, k };
        btc_lmp_ops_t ops = {};
        ops.ctx = &side[k];
        ops.send_lmp = vc_send;
        ops.start_encryption = vc_start_enc;
        ops.random_bytes = vc_rand;
        ops.on_setup_done = vc_done;
        ops.peripheral_encryption = vc_per_enc;
        ops.sync_request = vc_request;
        ops.sync_add = vc_add;
        ops.sync_remove = vc_remove;
        ops.on_sync = vc_outcome;
        ops.on_sync_removed = vc_removed;
        btc_lmp_init(&h.lmp[k], &ops, bd[k], k ? "Phone" : "Board", "0000");
    }
    btc_lmp_set_voice(&h.lmp[0], voice0);
    btc_lmp_set_voice(&h.lmp[1], voice1);
    btc_lmp_start_peripheral(&h.lmp[0], bd[1]);
    btc_lmp_set_peripheral(&h.lmp[1], false);
    btc_lmp_start(&h.lmp[1], bd[0], BTC_LMP_GOAL_CONNECT);
    vc_pump(h);
}
static bool vc_same(const btc_lmp_sync_t &a, const btc_lmp_sync_t &b)
{
    return a.esco == b.esco && a.handle == b.handle && a.lt_addr == b.lt_addr && a.init2 == b.init2 &&
           a.t_slots == b.t_slots && a.d_slots == b.d_slots && a.w_slots == b.w_slots && a.len == b.len &&
           a.air_mode == b.air_mode;
}
/* the last PDU node `from` put on the wire */
static std::vector<uint8_t> vc_last(const VcHarness &h, int from)
{
    for (auto it = h.wire.rbegin(); it != h.wire.rend(); ++it) {
        if (it->first == from) {
            return it->second;
        }
    }
    return {};
}

#if SOFTBR_WITH_MSBC == 0
/* Built without wideband speech: not offered, and a request for it refused before the host hears of it; CVSD as ever. */
static int test_lmp_voice_without_msbc(void)
{
    VcHarness h;
    VcSide side[2];
    vc_setup(h, side, true, true);
    CHECK(h.ok[0] && h.ok[1], "no mSBC: setup done");
    h.wire.clear();
    const uint8_t ask[9] = { (uint8_t)(39u << 1) };
    btc_lmp_on_pdu(&h.lmp[0], ask, 9u);
    const std::vector<uint8_t> feat = vc_last(h, 0);
    CHECK(feat.size() == 9u && (feat[0] >> 1) == 40u && (feat[3] & 0x01u) != 0u && (feat[3] & 0x08u) == 0u,
          "no mSBC: the features have CVSD and no transparent data");
    h.wire.clear();
    uint8_t req[16] = { (uint8_t)(127u << 1), 12u, 1u, 2u, 0u, 2u, 6u, 0u, 7u, 7u, 30u, 0u, 30u, 0u, 3u, 0u };
    btc_lmp_on_pdu(&h.lmp[0], req, 16u);
    const std::vector<uint8_t> no = vc_last(h, 0);
    CHECK(no.size() == 5u && no[0] == (uint8_t)(127u << 1) && no[1] == 2u && no[2] == 127u && no[3] == 12u &&
          no[4] == 0x1Du, "no mSBC: transparent eSCO refused with SCO Air Mode Rejected");
    CHECK(h.asked[0] == 0 && h.adds[0] == 0, "no mSBC: neither the host nor the controller hears of it");
    h.wire.clear();
    req[14] = 2u;
    btc_lmp_on_pdu(&h.lmp[0], req, 16u);
    CHECK(h.asked[0] == 1 && h.adds[0] == 1 && h.added[0].air_mode == 2u, "no mSBC: CVSD on eSCO taken");
    return 0;
}
#endif

static int test_lmp_voice_links(void)
{
    /* A. The central asks for eSCO (transparent), both controllers get the same link, the central removes it. */
    {
        VcHarness h;
        VcSide side[2];
        vc_setup(h, side, true, true);
        CHECK(h.done[0] && h.ok[0] && h.done[1] && h.ok[1], "voice A: both setups done");
        CHECK(h.lmp[0].peer_feat_sco && h.lmp[0].peer_feat_esco && h.lmp[1].peer_feat_sco && h.lmp[1].peer_feat_esco,
              "voice A: the features say SCO, HV3 and EV3 both ways");
        CHECK(btc_lmp_sync_open(&h.lmp[1], true, 3u), "voice A: the central asks for eSCO");
        CHECK(!btc_lmp_sync_open(&h.lmp[1], true, 3u), "voice A: one request at a time");
        const std::vector<uint8_t> req = vc_last(h, 1);
        CHECK(req.size() == 16u && req[0] == (uint8_t)(127u << 1) && req[1] == 12u, "voice A: LMP_eSCO_link_req, TID 0");
        CHECK(req[8] == 0x07u && req[9] == 0x07u && req[10] == 30u && req[12] == 30u && req[15] == 0u,
              "voice A: EV3 both ways, 30 bytes, negotiation state 0");
        vc_pump(h);
        CHECK(h.adds[0] == 1 && h.adds[1] == 1 && vc_same(h.added[0], h.added[1]), "voice A: the same link on both");
        const btc_lmp_sync_t &a = h.added[0];
        CHECK(a.esco && a.handle == 1u && a.lt_addr == 2u && !a.init2 && a.t_slots == 6u && a.d_slots == 2u &&
              a.w_slots == VC_W && a.len == 30u && a.air_mode == 3u, "voice A: EV3, LT_ADDR 2, T 6, D 2, W 2 (or 0), 30 bytes");
        CHECK(h.asked[0] == 1 && h.asked[1] == 0, "voice A: the peripheral's host was asked");
        CHECK(h.status[0] == 0u && h.status[1] == 0u && h.outcomes[0] == 1 && h.outcomes[1] == 1, "voice A: done on both");
        CHECK(h.lmp[0].sync_state == BTC_SYNC_ON && h.lmp[1].sync_state == BTC_SYNC_ON, "voice A: on");
        CHECK(btc_lmp_sync_close(&h.lmp[1], 0x13u), "voice A: the central removes it");
        vc_pump(h);
        CHECK(h.removes[0] == 1 && h.removes[1] == 1, "voice A: removed from both controllers");
        CHECK(h.removed[0] == 1 && h.reason[0] == 0x13u && h.removed[1] == 1 && h.reason[1] == 0x16u,
              "voice A: removal reported, with the peer's reason and ours");
        CHECK(h.lmp[0].sync_state == BTC_SYNC_IDLE && h.lmp[1].sync_state == BTC_SYNC_IDLE, "voice A: idle again");
    }
    /* B. The peripheral asks for eSCO: the central answers with its parameters, the peripheral accepts them. */
    {
        VcHarness h;
        VcSide side[2];
        vc_setup(h, side, true, true);
        CHECK(btc_lmp_sync_open(&h.lmp[0], true, 2u), "voice B: the peripheral asks for eSCO (CVSD)");
        const std::vector<uint8_t> req = vc_last(h, 0);
        CHECK(req.size() == 16u && req[0] == (uint8_t)((127u << 1) | 1u) && req[2] == 0u && req[3] == 0u,
              "voice B: TID 1, no handle, no LT_ADDR");
        vc_pump(h);
        CHECK(h.adds[0] == 1 && h.adds[1] == 1 && vc_same(h.added[0], h.added[1]), "voice B: the same link on both");
        CHECK(h.added[0].handle == 1u && h.added[0].lt_addr == 2u && h.added[0].air_mode == 2u, "voice B: the central's");
        CHECK(h.asked[1] == 1 && h.status[0] == 0u && h.status[1] == 0u, "voice B: the central's host asked, done");
        CHECK(btc_lmp_sync_close(&h.lmp[0], 0x13u), "voice B: the peripheral removes it");
        vc_pump(h);
        CHECK(h.removes[0] == 1 && h.removes[1] == 1 && h.removed[0] == 1 && h.removed[1] == 1, "voice B: removed");
    }
    /* C. SCO with HV3 asked for by the central, removed by the peripheral; D. asked for by the peripheral. */
    for (int starter = 1; starter >= 0; starter--) {
        VcHarness h;
        VcSide side[2];
        vc_setup(h, side, true, true);
        CHECK(!btc_lmp_sync_open(&h.lmp[starter], false, 3u), "voice C/D: no transparent data on SCO");
        CHECK(btc_lmp_sync_open(&h.lmp[starter], false, 2u), "voice C/D: SCO asked for");
        const std::vector<uint8_t> req = vc_last(h, starter);
        CHECK(req.size() == 7u && (req[0] >> 1) == 43u && (req[0] & 1u) == (starter ? 0u : 1u) && req[5] == 2u,
              "voice C/D: LMP_SCO_link_req with HV3 and the starter's TID");
        vc_pump(h);
        CHECK(h.adds[0] == 1 && h.adds[1] == 1 && vc_same(h.added[0], h.added[1]), "voice C/D: the same link on both");
        const btc_lmp_sync_t &a = h.added[0];
        CHECK(!a.esco && a.handle == 1u && a.t_slots == 6u && a.d_slots == 2u && a.w_slots == 0u && a.len == 30u &&
              a.air_mode == 2u, "voice C/D: HV3, T 6, D 2, CVSD");
        CHECK(h.status[0] == 0u && h.status[1] == 0u, "voice C/D: done on both");
        CHECK(btc_lmp_sync_close(&h.lmp[1 - starter], 0x13u), "voice C/D: the other side removes it");
        vc_pump(h);
        CHECK(h.removes[0] == 1 && h.removes[1] == 1, "voice C/D: removed");
    }
    /* E. A central of another make asks for 2-EV3 with Tesco 12, Wesco 4, 60 bytes: our counter proposal is EV3, T 6,
     * W 2, 30 bytes (negotiation state 4, its handle, LT_ADDR and D kept); it accepts, and that is the link. */
    {
        VcHarness h;
        VcSide side[2];
        vc_setup(h, side, true, true);
        const uint8_t q[16] = { (uint8_t)(127u << 1), 12u, 5u, 3u, 0x02u, 4u, 12u, 4u, 0x26u, 0x26u, 60u, 0u, 60u, 0u,
                                3u, 0u };
        btc_lmp_on_pdu(&h.lmp[0], q, 16u);
        const std::vector<uint8_t> c = vc_last(h, 0);
        CHECK(c.size() == 16u && c[0] == (uint8_t)(127u << 1) && c[1] == 12u && c[2] == 5u && c[3] == 3u &&
              c[4] == 0x02u && c[5] == 4u && c[6] == 6u && c[7] == 2u && c[8] == 7u && c[9] == 7u && c[10] == 30u &&
              c[12] == 30u && c[14] == 3u && c[15] == 4u, "voice E: our counter proposal (a window: we are the peripheral)");
        CHECK(h.adds[0] == 0, "voice E: nothing added yet");
        const uint8_t acc[4] = { (uint8_t)(127u << 1), 1u, 127u, 12u };
        btc_lmp_on_pdu(&h.lmp[0], acc, 4u);
        const btc_lmp_sync_t &a = h.added[0];
        CHECK(h.adds[0] == 1 && a.handle == 5u && a.lt_addr == 3u && a.init2 && a.t_slots == 6u && a.d_slots == 4u &&
              a.w_slots == 2u && a.len == 30u && a.air_mode == 3u, "voice E: the link of our proposal");
        CHECK(h.status[0] == 0u, "voice E: done");
        /* its removal, with a wrong handle first */
        const uint8_t bad[4] = { (uint8_t)(127u << 1), 13u, 9u, 0x13u };
        btc_lmp_on_pdu(&h.lmp[0], bad, 4u);
        const std::vector<uint8_t> r = vc_last(h, 0);
        CHECK(r.size() == 5u && r[1] == 2u && r[3] == 13u && r[4] == 0x1Eu && h.removes[0] == 0,
              "voice E: a removal of another handle refused");
        const uint8_t rem[4] = { (uint8_t)(127u << 1), 13u, 5u, 0x13u };
        btc_lmp_on_pdu(&h.lmp[0], rem, 4u);
        CHECK(h.removes[0] == 1 && h.removed[0] == 1 && h.reason[0] == 0x13u, "voice E: removed");
    }
    /* F. Requests we cannot take: HV1, u-law; a peer that insists on EDR gets refused after our counter proposals. */
    {
        VcHarness h;
        VcSide side[2];
        vc_setup(h, side, true, true);
        const uint8_t hv1[7] = { (uint8_t)(43u << 1), 1u, 0u, 0u, 2u, 0u, 2u };
        btc_lmp_on_pdu(&h.lmp[0], hv1, 7u);
        std::vector<uint8_t> r = vc_last(h, 0);
        CHECK(r.size() == 3u && (r[0] >> 1) == 4u && r[1] == 43u && r[2] == 0x20u, "voice F: HV1 refused (0x20)");
        const uint8_t ulaw[7] = { (uint8_t)(43u << 1), 1u, 0u, 0u, 6u, 2u, 0u };
        btc_lmp_on_pdu(&h.lmp[0], ulaw, 7u);
        r = vc_last(h, 0);
        CHECK(r.size() == 3u && r[2] == 0x1Du, "voice F: u-law refused (0x1D)");
        CHECK(h.adds[0] == 0 && h.lmp[0].sync_state == BTC_SYNC_IDLE, "voice F: nothing added");
        const uint8_t edr[16] = { (uint8_t)(127u << 1), 12u, 5u, 3u, 0u, 0u, 12u, 2u, 0x26u, 0x26u, 60u, 0u, 60u, 0u,
                                  2u, 0u };
        int counters = 0;
        for (int i = 0; i < 6; i++) {
            btc_lmp_on_pdu(&h.lmp[0], edr, 16u);
            r = vc_last(h, 0);
            if (r.size() == 16u) {
                counters++;
            } else {
                break;
            }
        }
        CHECK(counters == 3 && r.size() == 5u && r[1] == 2u && r[3] == 12u && r[4] == 0x20u,
              "voice F: three counter proposals, then refused (0x20)");
        CHECK(h.adds[0] == 0 && h.lmp[0].sync_state == BTC_SYNC_IDLE && h.status[0] == 0x20u, "voice F: no link");
    }
    /* G. Voice off: refused with 0x1A as before, and the features say nothing of it. */
    {
        VcHarness h;
        VcSide side[2];
        vc_setup(h, side, false, true);
        CHECK(!h.lmp[1].peer_feat_sco && !h.lmp[1].peer_feat_esco, "voice G: no voice bits in the features");
        CHECK(!btc_lmp_sync_open(&h.lmp[0], true, 2u), "voice G: nothing to ask for");
        CHECK(!btc_lmp_sync_open(&h.lmp[1], true, 2u), "voice G: the peer's features say no");
        const uint8_t sco[7] = { (uint8_t)(43u << 1), 1u, 0u, 2u, 6u, 2u, 2u };
        btc_lmp_on_pdu(&h.lmp[0], sco, 7u);
        std::vector<uint8_t> r = vc_last(h, 0);
        CHECK(r.size() == 3u && r[1] == 43u && r[2] == 0x1Au, "voice G: SCO refused (0x1A)");
        const uint8_t esco[16] = { (uint8_t)(127u << 1), 12u, 1u, 2u, 0u, 2u, 6u, 2u, 7u, 7u, 30u, 0u, 30u, 0u, 2u, 0u };
        btc_lmp_on_pdu(&h.lmp[0], esco, 16u);
        r = vc_last(h, 0);
        CHECK(r.size() == 5u && r[1] == 2u && r[3] == 12u && r[4] == 0x1Au, "voice G: eSCO refused (0x1A)");
    }
    /* H. Both ask at once: the central's transaction goes on, the peripheral's is refused with 0x23. */
    {
        VcHarness h;
        VcSide side[2];
        vc_setup(h, side, true, true);
        CHECK(btc_lmp_sync_open(&h.lmp[0], true, 2u) && btc_lmp_sync_open(&h.lmp[1], true, 3u), "voice H: both ask");
        vc_pump(h);
        CHECK(h.adds[0] == 1 && h.adds[1] == 1 && vc_same(h.added[0], h.added[1]) && h.added[0].air_mode == 3u,
              "voice H: one link, the central's");
        CHECK(h.status[0] == 0u && h.status[1] == 0u && h.lmp[0].sync_state == BTC_SYNC_ON &&
              h.lmp[1].sync_state == BTC_SYNC_ON, "voice H: on, on both");
    }
    /* I. The peripheral's host declines; J. its controller cannot; K. the central's controller cannot after the
     * peripheral accepted: removed again at once. */
    {
        VcHarness h;
        VcSide side[2];
        vc_setup(h, side, true, true);
        h.take_req[0] = false;
        CHECK(btc_lmp_sync_open(&h.lmp[1], true, 2u), "voice I: asked");
        vc_pump(h);
        CHECK(h.adds[0] == 0 && h.adds[1] == 0 && h.status[1] == 0x0Du && h.lmp[1].sync_state == BTC_SYNC_IDLE,
              "voice I: refused (0x0D)");
        h.take_req[0] = true;
        h.take_add[0] = false;
        CHECK(btc_lmp_sync_open(&h.lmp[1], false, 2u), "voice J: asked");
        vc_pump(h);
        CHECK(h.adds[0] == 0 && h.adds[1] == 0 && h.status[1] == 0x0Du && h.status[0] == 0x0Du, "voice J: refused");
        h.take_add[0] = true;
        h.take_add[1] = false;
        CHECK(btc_lmp_sync_open(&h.lmp[1], true, 2u), "voice K: asked");
        vc_pump(h);
        CHECK(h.adds[0] == 1 && h.removes[0] == 1 && h.adds[1] == 0 && h.status[1] == 0x0Du &&
              h.lmp[0].sync_state == BTC_SYNC_IDLE && h.lmp[1].sync_state == BTC_SYNC_IDLE,
              "voice K: added on the peripheral, removed again");
        CHECK(h.removes[1] == 0 && h.removed[1] == 0 && h.removed[0] == 1, "voice K: nothing to remove on the central");
    }
    /* L. A peripheral of another make answers our request with Tesco 8 and no window: 30 bytes every 8 slots is
     * 48 kbit/s, short of the 64 of CVSD or mSBC: our counter proposal (Tesco 6, its window kept, negotiation state
     * 4); then Tesco 6 without a window, which we take. */
    {
        VcHarness h;
        VcSide side[2];
        vc_setup(h, side, true, true);
        CHECK(btc_lmp_sync_open(&h.lmp[1], true, 3u), "voice L: asked");
        h.wire.clear();
        const uint8_t c[16] = { (uint8_t)(127u << 1), 12u, 1u, 2u, 0u, 2u, 8u, 0u, 7u, 7u, 30u, 0u, 30u, 0u, 3u, 1u };
        btc_lmp_on_pdu(&h.lmp[1], c, 16u);
        std::vector<uint8_t> r = vc_last(h, 1);
        CHECK(r.size() == 16u && r[1] == 12u && r[2] == 1u && r[3] == 2u && r[6] == 6u && r[7] == 0u && r[15] == 4u &&
              h.adds[1] == 0, "voice L: Tesco 8 countered with Tesco 6 (state 4), its window (none) kept");
        const uint8_t c2[16] = { (uint8_t)(127u << 1), 12u, 1u, 2u, 0u, 4u, 6u, 0u, 7u, 7u, 30u, 0u, 30u, 0u, 3u, 1u };
        btc_lmp_on_pdu(&h.lmp[1], c2, 16u);
        r = vc_last(h, 1);
        CHECK(r.size() == 4u && r[1] == 1u && r[2] == 127u && r[3] == 12u, "voice L: LMP_accepted_ext");
        const btc_lmp_sync_t &a = h.added[1];
        CHECK(h.adds[1] == 1 && a.handle == 1u && a.lt_addr == 2u && a.t_slots == 6u && a.w_slots == 0u &&
              a.d_slots == 4u && h.status[1] == 0u, "voice L: its parameters, our handle and LT_ADDR");
    }
    std::printf("PASS: LMP SCO and eSCO (either side asks, counter proposals, refusals, a collision, removal)\n");
    return 0;
}

/* Local change, voice2: negotiation against scripted peers of another make. Node 1 is the central, node 0 the
 * peripheral; PDUs go to one node by hand and its answers are read off the wire. */
static std::vector<uint8_t> vn_esco(uint8_t tid, uint8_t handle, uint8_t lt, uint8_t d, uint8_t t, uint8_t w,
                                    uint8_t pkt, uint8_t len, uint8_t air, uint8_t neg)
{
    return { (uint8_t)((127u << 1) | tid), 12u, handle, lt, 0u, d, t, w, pkt, pkt, len, 0u, len, 0u, air, neg };
}
static void vn_in(VcHarness &h, int to, const std::vector<uint8_t> &p)
{
    h.wire.clear();
    btc_lmp_on_pdu(&h.lmp[to], p.data(), (uint8_t)p.size());
}
static bool vn_is_esco_req(const std::vector<uint8_t> &r) { return r.size() == 16u && (r[0] >> 1) == 127u && r[1] == 12u; }
static bool vn_is_sco_req(const std::vector<uint8_t> &r) { return r.size() == 7u && (r[0] >> 1) == 43u; }

static int test_lmp_voice_negotiation(void)
{
    /* a. A peripheral that insists on a 2-slot window, against a central whose radio holds the slot after a
     * reception: our counter proposals (window 0, state 4), then 0x20; CVSD falls back to SCO, which it takes. */
    {
        VcHarness h;
        VcSide side[2];
        vc_setup(h, side, true, true);
        btc_lmp_set_voice_radio(&h.lmp[1], true);
        h.wire.clear();
        CHECK(btc_lmp_sync_open2(&h.lmp[1], BTC_SYNC_EV3 | BTC_SYNC_HV3, 2u), "neg a: asked, eSCO then SCO");
        std::vector<uint8_t> r = vc_last(h, 1);
        CHECK(vn_is_esco_req(r) && r[7] == 0u && r[15] == 0u && (r[0] & 1u) == 0u, "neg a: eSCO, no window, state 0");
        int counters = 0;
        for (int i = 0; i < 6 && vn_is_esco_req(r); i++) {
            vn_in(h, 1, vn_esco(0u, 1u, 2u, 2u, 6u, 2u, 7u, 30u, 2u, 1u)); /* it prefers a window */
            r = vc_last(h, 1);
            if (vn_is_esco_req(r)) {
                CHECK(r[6] == 6u && r[7] == 0u && r[8] == 7u && r[10] == 30u && r[14] == 2u && r[15] == 4u,
                      "neg a: our counter: EV3, T 6, W 0, CVSD, state 4");
                counters++;
            }
        }
        /* the refusal and the SCO request that follows it are both on the wire */
        CHECK(counters == 3, "neg a: three counter proposals");
        bool refused = false;
        for (auto &w : h.wire) {
            refused = refused || (w.first == 1 && w.second.size() == 5u && w.second[1] == 2u && w.second[3] == 12u &&
                                  w.second[4] == 0x20u);
        }
        CHECK(refused && vn_is_sco_req(r) && r[5] == 2u && r[4] == 6u && r[6] == 2u && (r[0] & 1u) == 0u,
              "neg a: refused (0x20), then LMP_SCO_link_req (HV3, T 6, CVSD, our TID)");
        CHECK(h.outcomes[1] == 0 && h.adds[1] == 0, "neg a: the host not told yet");
        const uint8_t acc[2] = { (uint8_t)(3u << 1), 43u };
        vn_in(h, 1, std::vector<uint8_t>(acc, acc + 2));
        CHECK(h.adds[1] == 1 && !h.added[1].esco && h.added[1].t_slots == 6u && h.outcomes[1] == 1 &&
              h.status[1] == 0u && h.lmp[1].sync_fallbacks == 1u, "neg a: SCO HV3 up, one outcome");
    }
    {
        /* a, mSBC: no SCO for transparent data; the host hears 0x20 (HFP then goes to CVSD) */
        VcHarness h;
        VcSide side[2];
        vc_setup(h, side, true, true);
        btc_lmp_set_voice_radio(&h.lmp[1], true);
        CHECK(btc_lmp_sync_open2(&h.lmp[1], BTC_SYNC_EV3 | BTC_SYNC_HV3, 3u), "neg a msbc: asked");
        for (int i = 0; i < 4; i++) {
            vn_in(h, 1, vn_esco(0u, 1u, 2u, 2u, 6u, 2u, 7u, 30u, 3u, 1u));
        }
        CHECK(h.outcomes[1] == 1 && h.status[1] == 0x20u && h.adds[1] == 0 && h.lmp[1].sync_state == BTC_SYNC_IDLE,
              "neg a msbc: refused after three counters, no SCO");
    }
    {
        /* a, a central whose radio takes a window: the peripheral's window is taken */
        VcHarness h;
        VcSide side[2];
        vc_setup(h, side, true, true);
        btc_lmp_set_voice_radio(&h.lmp[1], false);
        CHECK(btc_lmp_sync_open(&h.lmp[1], true, 2u), "neg a2: asked");
        vn_in(h, 1, vn_esco(0u, 1u, 2u, 2u, 6u, 2u, 7u, 30u, 2u, 1u));
        const std::vector<uint8_t> r = vc_last(h, 1);
        CHECK(r.size() == 4u && r[1] == 1u && h.adds[1] == 1 && h.added[1].w_slots == 2u, "neg a2: window taken");
    }
    {
        /* a, the peripheral asks first with a window, the central holds the slot after a reception: answered with
         * W 0 (state 4); it insists; after three counters refused (no SCO from us: its host asked) */
        VcHarness h;
        VcSide side[2];
        vc_setup(h, side, true, true);
        btc_lmp_set_voice_radio(&h.lmp[1], true);
        vn_in(h, 1, vn_esco(1u, 0u, 0u, 0u, 6u, 2u, 7u, 30u, 2u, 0u));
        std::vector<uint8_t> r = vc_last(h, 1);
        CHECK(vn_is_esco_req(r) && (r[0] & 1u) == 1u && r[2] == 1u && r[3] == 2u && r[7] == 0u && r[15] == 4u,
              "neg a3: our request in its transaction (TID 1), handle 1, LT_ADDR 2, W 0, state 4");
        for (int i = 0; i < 4; i++) {
            vn_in(h, 1, vn_esco(1u, 1u, 2u, 2u, 6u, 2u, 7u, 30u, 2u, 1u));
        }
        r = vc_last(h, 1);
        CHECK(r.size() == 5u && r[4] == 0x20u && h.adds[1] == 0 && h.lmp[1].sync_state == BTC_SYNC_IDLE &&
              h.status[1] == 0x20u, "neg a3: refused (0x20), told");
        /* its controller falls back to SCO by itself: our SCO request answers it, it accepts */
        const uint8_t sco[7] = { (uint8_t)((43u << 1) | 1u), 0u, 0u, 0u, 6u, 2u, 2u };
        vn_in(h, 1, std::vector<uint8_t>(sco, sco + 7));
        r = vc_last(h, 1);
        CHECK(vn_is_sco_req(r) && (r[0] & 1u) == 1u && r[1] == 1u && r[3] == 2u && r[5] == 2u,
              "neg a3: its SCO request answered with ours (handle 1, D 2, HV3)");
        const uint8_t acc[2] = { (uint8_t)((3u << 1) | 1u), 43u };
        vn_in(h, 1, std::vector<uint8_t>(acc, acc + 2));
        CHECK(h.adds[1] == 1 && !h.added[1].esco && h.status[1] == 0u, "neg a3: SCO up");
    }
    /* b. A central that offers 2-EV3 at Tesco 12 first, then EV5 at Tesco 12: our counters keep EV3, T 6, 30 bytes
     * (the window it asked for, as we are the peripheral); it takes the second. */
    {
        VcHarness h;
        VcSide side[2];
        vc_setup(h, side, true, true);
        vn_in(h, 0, vn_esco(0u, 3u, 4u, 4u, 12u, 4u, 0x26u, 60u, 2u, 0u));
        std::vector<uint8_t> r = vc_last(h, 0);
        CHECK(vn_is_esco_req(r) && (r[0] & 1u) == 0u && r[2] == 3u && r[3] == 4u && r[5] == 4u && r[6] == 6u &&
              r[7] == 2u && r[8] == 7u && r[10] == 30u && r[15] == 4u, "neg b: 2-EV3 T 12 countered (EV3 T 6 W 2, 4)");
        vn_in(h, 0, vn_esco(0u, 3u, 4u, 4u, 12u, 2u, 0x0Du, 60u, 2u, 1u));
        r = vc_last(h, 0);
        CHECK(vn_is_esco_req(r) && r[6] == 6u && r[8] == 7u && r[15] == 4u, "neg b: EV5 T 12 countered");
        const uint8_t acc[4] = { (uint8_t)(127u << 1), 1u, 127u, 12u };
        vn_in(h, 0, std::vector<uint8_t>(acc, acc + 4));
        const btc_lmp_sync_t &a = h.added[0];
        CHECK(h.adds[0] == 1 && a.esco && a.handle == 3u && a.lt_addr == 4u && a.t_slots == 6u && a.d_slots == 4u &&
              a.w_slots == 2u && a.len == 30u && h.status[0] == 0u, "neg b: EV3 T 6 W 2, its handle, LT_ADDR and D");
    }
    {
        /* b, the peripheral offers 2-EV3 at Tesco 12 to a central that holds the slot after a reception: our request
         * (EV3, T 6, W 0, state 4), which it accepts */
        VcHarness h;
        VcSide side[2];
        vc_setup(h, side, true, true);
        btc_lmp_set_voice_radio(&h.lmp[1], true);
        vn_in(h, 1, vn_esco(1u, 0u, 0u, 0u, 12u, 2u, 0x26u, 60u, 3u, 0u));
        std::vector<uint8_t> r = vc_last(h, 1);
        CHECK(vn_is_esco_req(r) && r[6] == 6u && r[7] == 0u && r[8] == 7u && r[10] == 30u && r[14] == 3u &&
              r[15] == 4u, "neg b2: our request (EV3 T 6 W 0, transparent kept, state 4)");
        const uint8_t acc[4] = { (uint8_t)((127u << 1) | 1u), 1u, 127u, 12u };
        vn_in(h, 1, std::vector<uint8_t>(acc, acc + 4));
        CHECK(h.adds[1] == 1 && h.added[1].t_slots == 6u && h.added[1].w_slots == 0u && h.status[1] == 0u,
              "neg b2: up");
    }
    {
        /* b, a central's request with no LT_ADDR for the link: refused at once (0x1E), nothing to counter */
        VcHarness h;
        VcSide side[2];
        vc_setup(h, side, true, true);
        vn_in(h, 0, vn_esco(0u, 1u, 0u, 2u, 6u, 0u, 7u, 30u, 2u, 0u));
        const std::vector<uint8_t> r = vc_last(h, 0);
        CHECK(r.size() == 5u && r[4] == 0x1Eu && h.adds[0] == 0 && h.lmp[0].sync_state == BTC_SYNC_IDLE,
              "neg b3: LT_ADDR 0 refused (0x1E)");
    }
    /* c. A peer that refuses eSCO outright: SCO for CVSD (asked for both), the refusal for eSCO alone; a peer whose
     * features have no eSCO gets SCO straight away. */
    for (int who = 1; who >= 0; who--) {
        VcHarness h;
        VcSide side[2];
        vc_setup(h, side, true, true);
        CHECK(btc_lmp_sync_open2(&h.lmp[who], BTC_SYNC_EV3 | BTC_SYNC_HV3, 2u), "neg c: asked");
        const uint8_t tid = who ? 0u : 1u;
        const uint8_t no[5] = { (uint8_t)((127u << 1) | tid), 2u, 127u, 12u, 0x1Au };
        vn_in(h, who, std::vector<uint8_t>(no, no + 5));
        std::vector<uint8_t> r = vc_last(h, who);
        CHECK(vn_is_sco_req(r) && (r[0] & 1u) == tid && h.outcomes[who] == 0, "neg c: SCO asked for next");
        if (who == 1) {
            const uint8_t acc[2] = { (uint8_t)(3u << 1), 43u };
            vn_in(h, 1, std::vector<uint8_t>(acc, acc + 2));
        } else {
            /* the central answers a peripheral's SCO request with its own */
            const uint8_t sco[7] = { (uint8_t)((43u << 1) | 1u), 1u, 0u, 2u, 6u, 2u, 2u };
            vn_in(h, 0, std::vector<uint8_t>(sco, sco + 7));
            r = vc_last(h, 0);
            CHECK(r.size() == 2u && (r[0] >> 1) == 3u && r[1] == 43u, "neg c: the central's SCO request accepted");
        }
        CHECK(h.adds[who] == 1 && !h.added[who].esco && h.outcomes[who] == 1 && h.status[who] == 0u, "neg c: SCO up");
    }
    {
        VcHarness h;
        VcSide side[2];
        vc_setup(h, side, true, true);
        CHECK(btc_lmp_sync_open(&h.lmp[1], true, 2u), "neg c2: eSCO alone");
        const uint8_t no[5] = { (uint8_t)(127u << 1), 2u, 127u, 12u, 0x1Au };
        vn_in(h, 1, std::vector<uint8_t>(no, no + 5));
        CHECK(h.wire.empty() && h.outcomes[1] == 1 && h.status[1] == 0x1Au, "neg c2: refused, told, no SCO");
        h.lmp[1].peer_feat_esco = false;
        h.wire.clear();
        CHECK(btc_lmp_sync_open2(&h.lmp[1], BTC_SYNC_EV3 | BTC_SYNC_HV3, 2u), "neg c3: asked");
        CHECK(vn_is_sco_req(vc_last(h, 1)), "neg c3: no eSCO in its features: SCO at once");
        h.lmp[1].sync_state = BTC_SYNC_IDLE;
        CHECK(!btc_lmp_sync_open2(&h.lmp[1], BTC_SYNC_EV3 | BTC_SYNC_HV3, 3u), "neg c3: nothing for mSBC");
    }
    /* d. Requests that cross. Our central's and the peripheral's: we refuse its own with 0x23, it accepts ours. Our
     * peripheral's and the central's: ours gives way, its refusal of ours (0x23) changes nothing, we accept its own;
     * the host hears one outcome. */
    {
        VcHarness h;
        VcSide side[2];
        vc_setup(h, side, true, true);
        CHECK(btc_lmp_sync_open(&h.lmp[1], true, 2u), "neg d: the central asks");
        vn_in(h, 1, vn_esco(1u, 0u, 0u, 0u, 6u, 2u, 7u, 30u, 2u, 0u));
        std::vector<uint8_t> r = vc_last(h, 1);
        CHECK(r.size() == 5u && (r[0] & 1u) == 1u && r[4] == 0x23u && h.lmp[1].sync_state == BTC_SYNC_ASKED,
              "neg d: its request refused (0x23, its TID), ours goes on");
        const uint8_t acc[4] = { (uint8_t)(127u << 1), 1u, 127u, 12u };
        vn_in(h, 1, std::vector<uint8_t>(acc, acc + 4));
        CHECK(h.adds[1] == 1 && h.status[1] == 0u && h.outcomes[1] == 1, "neg d: ours up");
    }
    {
        VcHarness h;
        VcSide side[2];
        vc_setup(h, side, true, true);
        CHECK(btc_lmp_sync_open(&h.lmp[0], true, 3u), "neg d2: the peripheral asks");
        vn_in(h, 0, vn_esco(0u, 1u, 2u, 2u, 6u, 0u, 7u, 30u, 3u, 0u));
        std::vector<uint8_t> r = vc_last(h, 0);
        CHECK(r.size() == 4u && (r[0] & 1u) == 0u && r[1] == 1u && h.adds[0] == 1 && h.outcomes[0] == 1 &&
              h.status[0] == 0u, "neg d2: the central's request accepted, the host told");
        const uint8_t no[5] = { (uint8_t)((127u << 1) | 1u), 2u, 127u, 12u, 0x23u };
        vn_in(h, 0, std::vector<uint8_t>(no, no + 5));
        CHECK(h.wire.empty() && h.outcomes[0] == 1 && h.lmp[0].sync_state == BTC_SYNC_ON,
              "neg d2: its refusal of ours changes nothing");
    }
    {
        /* d, two of ours asking at once with SCO after eSCO allowed on both */
        VcHarness h;
        VcSide side[2];
        vc_setup(h, side, true, true);
        CHECK(btc_lmp_sync_open2(&h.lmp[0], BTC_SYNC_EV3 | BTC_SYNC_HV3, 2u) &&
              btc_lmp_sync_open2(&h.lmp[1], BTC_SYNC_EV3 | BTC_SYNC_HV3, 2u), "neg d3: both ask");
        vc_pump(h);
        CHECK(h.adds[0] == 1 && h.adds[1] == 1 && vc_same(h.added[0], h.added[1]) && h.added[0].esco &&
              h.outcomes[0] == 1 && h.outcomes[1] == 1 && h.status[0] == 0u && h.status[1] == 0u &&
              h.lmp[0].sync_fallbacks == 0u && h.lmp[1].sync_fallbacks == 0u, "neg d3: one eSCO link, no SCO tried");
    }
    /* e. The controller refuses a link LMP agreed on: removed at LMP level (0x0D), the host told. */
    {
        VcHarness h;
        VcSide side[2];
        vc_setup(h, side, true, true);
        CHECK(btc_lmp_sync_open(&h.lmp[1], true, 2u), "neg e: asked");
        vc_pump(h);
        CHECK(h.lmp[1].sync_state == BTC_SYNC_ON && h.removed[1] == 0, "neg e: up");
        h.wire.clear();
        btc_lmp_sync_add_failed(&h.lmp[1], 0x12u);
        std::vector<uint8_t> r = vc_last(h, 1);
        CHECK(r.size() == 4u && (r[0] >> 1) == 127u && r[1] == 13u && r[2] == 1u && r[3] == 0x0Du,
              "neg e: LMP_remove_eSCO_link_req, reason 0x0D");
        CHECK(h.removes[1] == 1 && h.removed[1] == 1 && h.reason[1] == 0x0Du && h.lmp[1].sync_state == BTC_SYNC_IDLE,
              "neg e: gone, the host told (0x0D)");
        vc_pump(h);
        CHECK(h.removed[0] == 1 && h.reason[0] == 0x0Du && h.lmp[0].sync_state == BTC_SYNC_IDLE &&
              h.removed[1] == 1, "neg e: the peer removed it too, its answer dropped");
        btc_lmp_sync_add_failed(&h.lmp[1], 0x12u);
        CHECK(h.wire.empty(), "neg e: nothing when no link is up");
    }
    /* f. A role switch under way: a request refused with 0x2A and none made; no switch while a link is up. */
    {
        VcHarness h;
        VcSide side[2];
        vc_setup(h, side, true, true);
        h.lmp[0].sw_state = BTC_SW_REQ_SENT;
        vn_in(h, 0, vn_esco(0u, 1u, 2u, 2u, 6u, 0u, 7u, 30u, 2u, 0u));
        std::vector<uint8_t> r = vc_last(h, 0);
        CHECK(r.size() == 5u && r[4] == 0x2Au && h.adds[0] == 0, "neg f: refused during a switch (0x2A)");
        CHECK(!btc_lmp_sync_open(&h.lmp[0], true, 2u), "neg f: none asked for during a switch");
        h.lmp[0].sw_state = BTC_SW_IDLE;
        CHECK(btc_lmp_sync_open(&h.lmp[1], true, 2u), "neg f: asked");
        vc_pump(h);
        btc_lmp_set_role_switch(&h.lmp[0], true, false);
        h.lmp[0].ops.role_switch = [](void *, uint32_t, uint16_t) {};
        const uint8_t sw[5] = { (uint8_t)(19u << 1), 0u, 0u, 0u, 0u };
        vn_in(h, 0, std::vector<uint8_t>(sw, sw + 5));
        r = vc_last(h, 0);
        CHECK(r.size() == 3u && r[1] == 19u && r[2] == 0x21u, "neg f: LMP_switch_req refused while voice is up (0x21)");
    }
    std::printf("PASS: LMP voice negotiation against other stacks (a window insisted on, EDR and EV5 first, eSCO "
                "refused and SCO after it, crossing requests, the controller refusing, a role switch)\n");
    return 0;
}

/* Local change, fix-voice: the cases of a review of the voice2 change. Node 1 is the central, node 0 the peripheral. */
static int test_lmp_voice_review(void)
{
    /* each case on its own: all of them run, and every one that fails is reported */
    static int (*const cases[])(void) = {
    /* 1. A phone as the central that asks for 2-EV3 at Tesco 12 first on every call: countered each time, then our
     * counter proposal accepted. Our counters of one transaction must not count against the next: the fourth call
     * is countered like the first (it was refused at once with 0x20). */
    []() -> int {
        VcHarness h;
        VcSide side[2];
        vc_setup(h, side, true, true);
        for (int call = 0; call < 5; call++) {
            vn_in(h, 0, vn_esco(0u, 3u, 4u, 4u, 12u, 4u, 0x26u, 60u, 2u, 0u));
            std::vector<uint8_t> r = vc_last(h, 0);
            CHECK(vn_is_esco_req(r) && r[6] == 6u && r[8] == 7u && r[15] == 4u,
                  "review 1: each call's 2-EV3 T 12 countered (EV3 T 6, state 4), not refused");
            const uint8_t acc[4] = { (uint8_t)(127u << 1), 1u, 127u, 12u };
            vn_in(h, 0, std::vector<uint8_t>(acc, acc + 4));
            CHECK(h.adds[0] == call + 1 && h.lmp[0].sync_state == BTC_SYNC_ON, "review 1: the call's link up");
            const uint8_t rem[4] = { (uint8_t)(127u << 1), 13u, 3u, 0x13u };
            vn_in(h, 0, std::vector<uint8_t>(rem, rem + 4));
            CHECK(h.removes[0] == call + 1 && h.lmp[0].sync_state == BTC_SYNC_IDLE, "review 1: removed");
        }
        /* a transaction that used all three counters, then the next one: countered again */
        for (int i = 0; i < 4; i++) {
            vn_in(h, 0, vn_esco(0u, 3u, 4u, 4u, 12u, 4u, 0x26u, 60u, 2u, 0u));
        }
        CHECK(vc_last(h, 0).size() == 5u, "review 1: refused after three counters in one transaction");
        vn_in(h, 0, vn_esco(0u, 3u, 4u, 4u, 12u, 4u, 0x26u, 60u, 2u, 0u));
        CHECK(vn_is_esco_req(vc_last(h, 0)), "review 1: the next transaction countered again");
        return 0;
    },
    /* 3. A peripheral's request: its D (and timing control flags) are the central's to fill in. EV3 T 6 with the
     * window we take and D 0 is answered with state 0 (it was 1); an odd D of a peripheral that left it as it was is
     * ignored too (it was answered with state 4, its "values not supported"); one with another T still gets 1. */
    []() -> int {
        VcHarness h;
        VcSide side[2];
        vc_setup(h, side, true, true);
        vn_in(h, 1, vn_esco(1u, 0u, 0u, 0u, 6u, VC_W, 7u, 30u, 2u, 0u));
        std::vector<uint8_t> r = vc_last(h, 1);
        CHECK(vn_is_esco_req(r) && r[2] == 1u && r[3] == 2u && r[5] == 2u && r[15] == 0u,
              "review 3: D 0 from the peripheral: our request with D 2, state 0");
        return 0;
    },
    []() -> int {
        VcHarness h;
        VcSide side[2];
        vc_setup(h, side, true, true);
        vn_in(h, 1, vn_esco(1u, 0u, 0u, 5u, 6u, VC_W, 7u, 30u, 2u, 0u));
        std::vector<uint8_t> r = vc_last(h, 1);
        CHECK(vn_is_esco_req(r) && r[5] == 2u && r[15] == 0u, "review 3: D 5 from the peripheral ignored, state 0");
        const uint8_t acc[4] = { (uint8_t)((127u << 1) | 1u), 1u, 127u, 12u };
        vn_in(h, 1, std::vector<uint8_t>(acc, acc + 4));
        CHECK(h.adds[1] == 1 && h.added[1].d_slots == 2u && h.status[1] == 0u, "review 3: up with our D");
        return 0;
    },
    []() -> int {
        VcHarness h;
        VcSide side[2];
        vc_setup(h, side, true, true);
        vn_in(h, 1, vn_esco(1u, 0u, 0u, 0u, 8u, VC_W, 7u, 30u, 2u, 0u));
        std::vector<uint8_t> r = vc_last(h, 1);
        CHECK(vn_is_esco_req(r) && r[6] == 6u && r[15] == 4u, "review 3: T 8 still countered with state 4");
        return 0;
    },
    /* 4. SCO with transparent data (mSBC without a CRC): refused with 0x1D from either role. */
    []() -> int {
        VcHarness h;
        VcSide side[2];
        vc_setup(h, side, true, true);
        const uint8_t sco[7] = { (uint8_t)(43u << 1), 1u, 0u, 2u, 6u, 2u, 3u };
        vn_in(h, 0, std::vector<uint8_t>(sco, sco + 7));
        std::vector<uint8_t> r = vc_last(h, 0);
        CHECK(r.size() == 3u && (r[0] >> 1) == 4u && r[1] == 43u && r[2] == 0x1Du && h.adds[0] == 0,
              "review 4: HV3 with transparent data refused by the peripheral (0x1D)");
        const uint8_t psco[7] = { (uint8_t)((43u << 1) | 1u), 0u, 0u, 0u, 6u, 2u, 3u };
        vn_in(h, 1, std::vector<uint8_t>(psco, psco + 7));
        r = vc_last(h, 1);
        CHECK(r.size() == 3u && r[1] == 43u && r[2] == 0x1Du && h.adds[1] == 0,
              "review 4: and by the central (0x1D)");
        return 0;
    },
    /* 5a. An LMP_accepted_ext of an eSCO request while our SCO request is under way (the same TID after the
     * fallback): not taken for the SCO request's acceptance. */
    []() -> int {
        VcHarness h;
        VcSide side[2];
        vc_setup(h, side, true, true);
        CHECK(btc_lmp_sync_open(&h.lmp[1], false, 2u), "review 5a: SCO asked for");
        const uint8_t acc_ext[4] = { (uint8_t)(127u << 1), 1u, 127u, 12u };
        vn_in(h, 1, std::vector<uint8_t>(acc_ext, acc_ext + 4));
        CHECK(h.adds[1] == 0 && h.lmp[1].sync_state == BTC_SYNC_ASKED, "review 5a: a stray eSCO acceptance ignored");
        const uint8_t acc[2] = { (uint8_t)(3u << 1), 43u };
        vn_in(h, 1, std::vector<uint8_t>(acc, acc + 2));
        CHECK(h.adds[1] == 1 && !h.added[1].esco && h.status[1] == 0u, "review 5a: the SCO acceptance taken");
        return 0;
    },
    /* 5b. Our request refused as a collision (0x2A: the peer is in another transaction; 0x23 from a central whose own
     * request comes after): no SCO request into it; the same request again after two ticks; the host hears only the
     * outcome. A central's request that comes meanwhile ends it. */
    []() -> int {
        VcHarness h;
        VcSide side[2];
        vc_setup(h, side, true, true);
        CHECK(btc_lmp_sync_open2(&h.lmp[1], BTC_SYNC_EV3 | BTC_SYNC_HV3, 2u), "review 5b: asked, eSCO then SCO");
        const uint8_t no[5] = { (uint8_t)(127u << 1), 2u, 127u, 12u, 0x2Au };
        vn_in(h, 1, std::vector<uint8_t>(no, no + 5));
        CHECK(h.wire.empty() && h.outcomes[1] == 0 && h.lmp[1].sync_fallbacks == 0u,
              "review 5b: 0x2A: no SCO request, the host not told");
        btc_lmp_on_tick(&h.lmp[1]);
        CHECK(h.wire.empty(), "review 5b: not at once");
        btc_lmp_on_tick(&h.lmp[1]);
        std::vector<uint8_t> r = vc_last(h, 1);
        CHECK(vn_is_esco_req(r) && (r[0] & 1u) == 0u && r[14] == 2u, "review 5b: the eSCO request again");
        h.wire.clear();
        vn_in(h, 1, std::vector<uint8_t>(no, no + 5));
        btc_lmp_on_tick(&h.lmp[1]);
        btc_lmp_on_tick(&h.lmp[1]);
        CHECK(vn_is_esco_req(vc_last(h, 1)), "review 5b: and a second time");
        vn_in(h, 1, std::vector<uint8_t>(no, no + 5));
        CHECK(h.outcomes[1] == 1 && h.status[1] == 0x2Au && h.lmp[1].sync_fallbacks == 0u,
              "review 5b: after two, the host told 0x2A (still no SCO)");
        btc_lmp_on_tick(&h.lmp[1]);
        btc_lmp_on_tick(&h.lmp[1]);
        CHECK(h.wire.empty(), "review 5b: nothing more");
        /* asked again: now the peer is free and accepts */
        CHECK(btc_lmp_sync_open2(&h.lmp[1], BTC_SYNC_EV3 | BTC_SYNC_HV3, 2u), "review 5b: asked again");
        vc_pump(h);
        CHECK(h.adds[1] == 1 && h.added[1].esco && h.status[1] == 0u, "review 5b: eSCO up");
        return 0;
    },
    []() -> int {
        VcHarness h;
        VcSide side[2];
        vc_setup(h, side, true, true);
        CHECK(btc_lmp_sync_open2(&h.lmp[0], BTC_SYNC_EV3 | BTC_SYNC_HV3, 3u), "review 5b2: the peripheral asks");
        const uint8_t no[5] = { (uint8_t)((127u << 1) | 1u), 2u, 127u, 12u, 0x23u };
        vn_in(h, 0, std::vector<uint8_t>(no, no + 5));
        CHECK(h.wire.empty() && h.outcomes[0] == 0, "review 5b2: 0x23 before the central's request: wait for it");
        vn_in(h, 0, vn_esco(0u, 1u, 2u, 2u, 6u, 0u, 7u, 30u, 3u, 0u));
        std::vector<uint8_t> r = vc_last(h, 0);
        CHECK(r.size() == 4u && r[1] == 1u && h.adds[0] == 1 && h.outcomes[0] == 1 && h.status[0] == 0u,
              "review 5b2: the central's request taken, the host told once");
        btc_lmp_on_tick(&h.lmp[0]);
        btc_lmp_on_tick(&h.lmp[0]);
        btc_lmp_on_tick(&h.lmp[0]);
        CHECK(h.wire.size() == 1u && h.outcomes[0] == 1, "review 5b2: no request of ours after it");
        return 0;
    },
    /* 5c. The peripheral counters our eSCO request with a set we take, and our controller cannot: refused (0x0D), no
     * SCO request after it (as when the controller refuses after LMP_accepted_ext). */
    []() -> int {
        VcHarness h;
        VcSide side[2];
        vc_setup(h, side, true, true);
        CHECK(btc_lmp_sync_open2(&h.lmp[1], BTC_SYNC_EV3 | BTC_SYNC_HV3, 2u), "review 5c: asked");
        h.take_add[1] = false;
        vn_in(h, 1, vn_esco(0u, 1u, 2u, 4u, 6u, 0u, 7u, 30u, 2u, 1u));
        bool sco = false;
        for (auto &w : h.wire) {
            sco = sco || (w.first == 1 && vn_is_sco_req(w.second));
        }
        std::vector<uint8_t> r = vc_last(h, 1);
        CHECK(!sco && r.size() == 5u && r[4] == 0x0Du && h.outcomes[1] == 1 && h.status[1] == 0x0Du &&
              h.lmp[1].sync_fallbacks == 0u, "review 5c: refused (0x0D), no SCO after it, the host told");
        return 0;
    },
    };
    int failed = 0;
    for (auto c : cases) {
        failed += c() != 0 ? 1 : 0;
    }
    if (failed != 0) {
        std::fprintf(stderr, "FAIL: %d of %zu review cases\n", failed, sizeof(cases) / sizeof(cases[0]));
        return 1;
    }
    std::printf("PASS: LMP voice, review cases (counters per transaction, a peripheral's D, no transparent SCO, "
                "acceptances matched by type, collisions asked again, no SCO after the controller refused)\n");
    return 0;
}

/* Local change: the encryption key size. The peripheral answers our LMP_encryption_key_size_req (opcode 16) with a
 * counter-proposal of `size` bytes, or, with size 0, accepts it before we have asked. */
static int enc_key_size_case(uint8_t size, bool *ok, uint8_t *err, int *starts, int *refused)
{
    const uint8_t central_bd[6] = {0x36, 0x10, 0xAA, 0xBB, 0xCC, 0xDD};
    const uint8_t periph_bd[6]  = {0x99, 0x88, 0x77, 0x66, 0x55, 0x44};
    LmpTestHarness h;
    btc_lmp_ops_t m_ops = { &h, harness_send_master, harness_start_enc_master, harness_rand,
                            harness_on_name, harness_on_lk, harness_on_done, harness_on_slots, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr };
    btc_lmp_ops_t s_ops = { &h, harness_send_slave, nullptr, harness_rand, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr };
    btc_lmp_init(&h.master, &m_ops, central_bd, "Central", "0000");
    btc_lmp_init(&h.slave, &s_ops, periph_bd, "Peripheral", "0000");
    h.slave.is_slave_sim = true;
    btc_lmp_start(&h.slave, central_bd, BTC_LMP_GOAL_CONNECT);
    btc_lmp_start(&h.master, periph_bd, BTC_LMP_GOAL_CONNECT);
    *starts = *refused = 0;
    if (size == 0u) {
        const uint8_t acc[2] = { (uint8_t)(3u << 1), 16u };
        btc_lmp_on_pdu(&h.master, acc, 2u);
    }
    for (int guard = 0; (!h.wire.empty() || time_goes_on(&h.master)) && guard < 256; guard++) {
        if (h.wire.empty()) continue;
        LmpPkt pkt = std::move(h.wire.front());
        h.wire.pop_front();
        const uint8_t op = (uint8_t)(pkt.bytes[0] >> 1);
        if (pkt.from_master) {
            *starts += op == 17u ? 1 : 0;
            *refused += (op == 4u && pkt.bytes[1] == 16u) ? 1 : 0;
            if (op == 16u && size != 0u) {
                const uint8_t counter[2] = { pkt.bytes[0], size };
                h.slave.enc_key_size = size;
                btc_lmp_on_pdu(&h.master, counter, 2u);
                continue;
            }
            btc_lmp_on_pdu(&h.slave, pkt.bytes.data(), (uint8_t)pkt.bytes.size());
        } else {
            if (pkt.bytes.size() >= 2 && op == 3u && pkt.bytes[1] == 17u) {
                btc_lmp_on_encryption_state(&h.master, 0x00u, true);
            }
            btc_lmp_on_pdu(&h.master, pkt.bytes.data(), (uint8_t)pkt.bytes.size());
        }
        if (size == 0u && *starts > 0 && !h.master.has_link_key) {
            *refused = -1; /* encryption started without a key */
            break;
        }
    }
    CHECK(h.master_done, "the setup ended");
    *ok  = h.master_ok;
    *err = h.master_err;
    CHECK(!*ok || std::memcmp(h.master.last_kc_prime, h.slave.last_kc_prime, 16u) == 0, "both sides have the same key");
    return 0;
}

/* Local change: PDUs about encryption that come at the wrong time, from a peer that has lost its way or from someone else
 * while the link is in clear. */
static void sw_enc_stub(void *ctx, bool on, const uint8_t kc[16])
{
    (void)kc;
    SwSide *s = static_cast<SwSide *>(ctx);
    s->h->enc_called[s->id] = true; /* on: reported once the central has shown that it has the key */
    s->h->enc_on[s->id]     = on;
}

static int test_lmp_encryption_out_of_turn(void)
{
    const auto count = [](const SwHarness &h, int k, uint8_t op) {
        return std::count(h.sent_ops[k].begin(), h.sent_ops[k].end(), op);
    };
    const auto get = [](SwHarness &h, int k, std::vector<uint8_t> pdu) { /* from the other side */
        pdu[0] = (uint8_t)((pdu[0] << 1) | (k == 0 ? 0u : 1u));
        h.wire.clear();
        btc_lmp_on_pdu(&h.lmp[k], pdu.data(), (uint8_t)pdu.size());
    };
    const auto refused = [](const SwHarness &h, uint8_t op) {
        return h.wire.size() == 1u && h.wire[0].second.size() == 3u && (h.wire[0].second[0] >> 1) == 4u &&
               h.wire[0].second[1] == op && h.wire[0].second[2] == 0x24u;
    };
    const auto start = [](uint8_t x) {
        std::vector<uint8_t> p(17u, x);
        p[0] = 17u;
        return p;
    };
    /* a stop that nobody asked for: the peripheral's frames are not held back for it */
    {
        SwHarness h;
        SwSide side[2];
        sw_setup(h, side, true, true, false, true);
        get(h, 0, { 18u });
        CHECK(refused(h, 18u) && h.lmp[0].encrypted && h.enc_on[0], "LMP_stop_encryption_req out of the blue");
        get(h, 0, { 127u, 23u });
        get(h, 0, { 18u });
        CHECK(!h.lmp[0].encrypted && !h.enc_on[0], "after a pause it is taken");
        get(h, 0, { 18u });
        CHECK(refused(h, 18u), "but once");
    }
    /* a link without encryption has no key that gets old */
    {
        SwHarness h;
        SwSide side[2];
        sw_setup(h, side, true, true, false);
        for (auto &l : h.lmp) {
            l.encrypted = false;
            btc_lmp_on_tick(&l);
            CHECK(l.key_ticks == 0u, "no key");
        }
    }
    /* no encryption asked for again and again: the 30 s go on, and the central stops it once and starts it again */
    {
        SwHarness h;
        SwSide side[2];
        sw_setup(h, side, true, true, false, false);
        for (uint32_t i = 0; i < BTC_LMP_EP_TICKS; i++) {
            CHECK(!btc_lmp_link_useless(&h.lmp[0]), "it has 30 s");
            get(h, 0, { 15u, 0u });
            CHECK(h.wire.size() == 1u && (h.wire[0].second[0] >> 1) == 3u && h.lmp[0].ep_state == BTC_EP_STOPPING, "accepted");
            btc_lmp_on_tick(&h.lmp[0]);
        }
        CHECK(btc_lmp_link_useless(&h.lmp[0]), "and no longer");
        h.lmp[1].key_ticks = BTC_LMP_KEY_TICKS;
        btc_lmp_on_tick(&h.lmp[1]);
        CHECK(h.lmp[1].ep_state == BTC_EP_ASKED, "the central asks");
        get(h, 1, { 15u, 0u });
        get(h, 1, { 15u, 0u });
        CHECK(h.lmp[1].ep_ours && count(h, 1, 18u) == 1, "both ask, the peripheral twice: one stop, and still ours");
        btc_lmp_on_encryption_state(&h.lmp[1], 0x00u, false);
        CHECK(h.lmp[1].ep_state == BTC_EP_RESUMING, "so we start it again");
    }
    /* the peripheral asks (for a new key, or for a switch), the central has asked first and refuses: the peripheral lets it */
    for (int sw = 0; sw < 2; sw++) {
        SwHarness h;
        SwSide side[2];
        sw_setup(h, side, true, true, false, false);
        if (sw) {
            CHECK(btc_lmp_request_switch(&h.lmp[0]) && h.lmp[0].sw_state == BTC_SW_STOP_ENC, "a switch");
        } else {
            h.lmp[0].key_ticks = BTC_LMP_KEY_PERIPH;
            btc_lmp_on_tick(&h.lmp[0]);
        }
        CHECK(h.lmp[0].ep_state == BTC_EP_ASKED && count(h, 0, 15u) == 1, "the peripheral asks");
        get(h, 0, { 15u, 0u });
        const uint8_t no[3] = { (uint8_t)((4u << 1) | 1u), 15u, 0x23u };
        btc_lmp_on_pdu(&h.lmp[0], no, 3u);
        CHECK(h.lmp[0].ep_state == BTC_EP_STOPPING && !h.lmp[0].ep_ours && h.lmp[0].sw_state == BTC_SW_IDLE &&
              (!sw || h.lmp[0].sw_last_status == 0x23u), "refused: the central's goes on");
        get(h, 0, { 18u });
        CHECK(h.lmp[0].ep_state == BTC_EP_PAUSED && h.wire.size() == 1u && count(h, 0, 15u) == 1 && count(h, 0, 19u) == 0,
              "and it is the central that goes on after the stop");
    }
    /* the peripheral stops it and starts it again: no role switch between that and encryption */
    {
        SwHarness h;
        SwSide side[2];
        sw_setup(h, side, true, true, false, false);
        get(h, 1, { 15u, 0u });
        btc_lmp_on_encryption_state(&h.lmp[1], 0x00u, false);
        CHECK(h.lmp[1].ep_state == BTC_EP_PAUSED, "stopped");
        get(h, 1, { 15u, 1u });
        CHECK(h.lmp[1].ep_state == BTC_EP_RESUMING && count(h, 1, 16u) == 1, "on its way back");
        get(h, 1, { 19u, 1u, 2u, 3u, 0u });
        CHECK(h.wire.size() == 1u && (h.wire[0].second[0] >> 1) == 4u && h.wire[0].second[2] == 0x2Au, "no switch now");
        /* the size is agreed on again here, and not once the start is out */
        get(h, 1, { 16u, 15u });
        CHECK(count(h, 1, 17u) == 1 && h.lmp[1].enc_key_size == 15u, "a smaller size, and the start");
        get(h, 1, { 16u, 7u });
        CHECK(refused(h, 16u) && h.lmp[1].enc_key_size == 15u && count(h, 1, 17u) == 1, "no other size after the start");
    }
    /* the size of the key, and a second start: the central, during and after a pause */
    {
        SwHarness h;
        SwSide side[2];
        sw_setup(h, side, true, true, false, true);
        get(h, 1, { 16u, 7u });
        CHECK(refused(h, 16u) && h.lmp[1].enc_key_size == 16u, "not while encrypted");
        get(h, 1, { 127u, 23u }); /* the peripheral's pause: it resumes */
        btc_lmp_on_encryption_state(&h.lmp[1], 0x00u, false);
        get(h, 1, { 16u, 7u });
        CHECK(refused(h, 16u) && h.lmp[1].enc_key_size == 16u, "not in a pause");
        get(h, 1, { 127u, 24u });
        CHECK(count(h, 1, 17u) == 1, "resumed");
        uint8_t kc[16];
        std::memcpy(kc, h.lmp[1].last_kc_prime, 16u);
        get(h, 1, { 16u, 7u });
        CHECK(refused(h, 16u), "not while it starts");
        get(h, 1, { 3u, 16u });
        get(h, 1, { 127u, 24u });
        CHECK(count(h, 1, 17u) == 1 && std::memcmp(kc, h.lmp[1].last_kc_prime, 16) == 0, "one start, one key");
        btc_lmp_on_encryption_state(&h.lmp[1], 0x00u, true);
        CHECK(h.lmp[1].encrypted && h.lmp[1].ep_state == BTC_EP_OFF && h.lmp[1].key_ticks == 0u, "on again");
    }
    /* the same for the peripheral; and a central that starts with the EN_RAND it had: the key's age goes on */
    {
        SwHarness h;
        SwSide side[2];
        sw_setup(h, side, true, true, false, true);
        h.lmp[0].ops.peripheral_encryption = sw_enc_stub;
        get(h, 0, { 16u, 7u });
        CHECK(refused(h, 16u) && h.lmp[0].enc_key_size == 16u, "the peripheral: not while encrypted");
        get(h, 0, start(1u));
        CHECK(refused(h, 17u) && h.lmp[0].encrypted, "nor a start");
        uint8_t kc[16];
        const uint8_t rand_of[4] = { 1u, 1u, 2u, 2u };
        for (int round = 0; round < 4; round++) {
            h.lmp[0].key_ticks = 1000u;
            get(h, 0, { 127u, 23u });
            get(h, 0, { 18u });
            btc_lmp_on_encryption_state(&h.lmp[0], 0x00u, false);
            get(h, 0, { 16u, 7u });
            CHECK(refused(h, 16u) && h.lmp[0].enc_key_size == 16u, "the peripheral: not in a pause");
            btc_lmp_on_tick(&h.lmp[0]);
            get(h, 0, start(rand_of[round]));
            CHECK(!h.wire.empty() && (h.wire[0].second[0] >> 1) == 3u && h.enc_on[0], "resumed: never refused (4.2.5.6)");
            CHECK((round != 0 && std::memcmp(kc, h.lmp[0].last_kc_prime, 16) == 0) == ((round & 1) != 0), "the key it says");
            std::memcpy(kc, h.lmp[0].last_kc_prime, 16u);
            get(h, 0, { 16u, 7u });
            CHECK(refused(h, 16u), "the peripheral: not while it starts");
            get(h, 0, start(9u));
            CHECK(refused(h, 17u) && std::memcmp(kc, h.lmp[0].last_kc_prime, 16) == 0, "one start");
            btc_lmp_on_encryption_state(&h.lmp[0], 0x00u, true);
            CHECK(h.lmp[0].encrypted && h.lmp[0].ep_state == BTC_EP_OFF, "on again");
            CHECK(h.lmp[0].key_ticks == ((round & 1) != 0 ? 1001u : 0u), "a new key is new, the old one gets older");
            CHECK(!h.lmp[0].kc_again, "said once: the next start may be ours, after a role switch");
        }
        /* stopped, not paused: the size is agreed on again */
        get(h, 0, { 15u, 0u });
        get(h, 0, { 18u });
        btc_lmp_on_encryption_state(&h.lmp[0], 0x00u, false);
        get(h, 0, { 15u, 1u });
        get(h, 0, { 16u, 15u });
        CHECK(h.wire.size() == 1u && (h.wire[0].second[0] >> 1) == 3u && h.lmp[0].enc_key_size == 15u, "a smaller size after a stop");
        get(h, 0, start(3u));
        btc_lmp_on_encryption_state(&h.lmp[0], 0x00u, true);
        /* a pause of our own */
        h.lmp[0].key_ticks = BTC_LMP_KEY_PERIPH;
        btc_lmp_on_tick(&h.lmp[0]);
        CHECK(h.lmp[0].ep_state == BTC_EP_ASKED && count(h, 0, 127u) > 0, "ours");
        get(h, 0, { 18u });
        btc_lmp_on_encryption_state(&h.lmp[0], 0x00u, false);
        CHECK(h.lmp[0].ep_state == BTC_EP_RESUMING && !h.lmp[0].encrypted, "paused, and we ask for it to go on");
        get(h, 0, { 16u, 7u });
        CHECK(refused(h, 16u) && h.lmp[0].enc_key_size == 15u, "nor in a pause of ours");
    }
    std::printf("PASS: encryption: what comes out of turn stops, starts and changes nothing\n");
    return 0;
}

static int test_lmp_encryption_key_size(void)
{
    bool ok; uint8_t err; int starts, refused;
    if (enc_key_size_case(7u, &ok, &err, &starts, &refused) != 0) return 1;
    CHECK(ok && starts == 1 && refused == 0, "a counter-proposal of 7 bytes is taken and encryption starts");
    if (enc_key_size_case(16u, &ok, &err, &starts, &refused) != 0) return 1;
    CHECK(ok && starts == 1 && refused == 0, "a counter-proposal of 16 bytes too");
    for (uint8_t n : { (uint8_t)1u, (uint8_t)6u, (uint8_t)17u, (uint8_t)255u }) {
        if (enc_key_size_case(n, &ok, &err, &starts, &refused) != 0) return 1;
        CHECK(!ok && err == 0x2Fu && starts == 0 && refused == 1, "a key below 7 or above 16 bytes ends the setup (0x2F)");
    }
    if (enc_key_size_case(0u, &ok, &err, &starts, &refused) != 0) return 1;
    CHECK(ok && refused == 0, "an acceptance nobody asked for starts nothing");

    /* the peripheral: a start of encryption without a link key, and a short key from the central */
    const uint8_t central_bd[6] = {0x36, 0x10, 0xAA, 0xBB, 0xCC, 0xDD};
    const uint8_t periph_bd[6]  = {0x99, 0x88, 0x77, 0x66, 0x55, 0x44};
    LmpTestHarness h;
    btc_lmp_ops_t s_ops = { &h, harness_send_slave, nullptr, harness_rand, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr };
    btc_lmp_init(&h.slave, &s_ops, periph_bd, "Peripheral", "0000");
    btc_lmp_start_peripheral(&h.slave, central_bd);
    h.wire.clear();
    uint8_t start[17] = { (uint8_t)(17u << 1) };
    btc_lmp_on_pdu(&h.slave, start, sizeof(start));
    CHECK(!h.slave.encrypted && h.wire.size() == 1u && (h.wire[0].bytes[0] >> 1) == 4u && h.wire[0].bytes[1] == 17u &&
          h.wire[0].bytes[2] == 0x06u, "encryption without a link key is refused (0x06)");
    h.wire.clear();
    const uint8_t shorty[2] = { (uint8_t)(16u << 1), 5u };
    btc_lmp_on_pdu(&h.slave, shorty, 2u);
    CHECK(!h.wire.empty() && (h.wire[0].bytes[0] >> 1) == 4u && h.wire[0].bytes[1] == 16u && h.wire[0].bytes[2] == 0x20u &&
          h.slave.enc_key_size == 16u, "a central's 5-byte key is refused (0x20)");
    std::printf("PASS: encryption keys of 7 to 16 bytes only, never without a link key\n");
    return 0;
}

/* Local change: a central that has not shown a link key gets SDP and nothing else, and pairs only when we allow it. */
static int stranger_pdu(LmpTestHarness *h, const uint8_t *pdu, uint8_t len, uint8_t op, uint8_t ext, uint8_t err)
{
    h->wire.clear();
    btc_lmp_on_pdu(&h->slave, pdu, len);
    CHECK(h->wire.size() == 1u && !h->slave.has_link_key, "one answer, no key");
    const std::vector<uint8_t> &a = h->wire[0].bytes;
    if (ext != 0u) { /* [escape 4][not_accepted_ext 2][127][opcode][error] */
        CHECK(a.size() == 5u && (a[0] >> 1) == 127u && a[1] == 2u && a[3] == ext && a[4] == err, "refused, extended");
    } else {
        CHECK(a.size() == 3u && (a[0] >> 1) == 4u && a[1] == op && a[2] == err, "refused");
    }
    return 0;
}

static bool g_link_encrypted;
static bool link_encrypted(void *ctx) { (void)ctx; return g_link_encrypted; }
static std::vector<std::vector<uint8_t>> g_l2cap_out;
static bool keep_l2cap(void *ctx, const uint8_t *sdu, uint16_t len)
{
    (void)ctx;
    g_l2cap_out.emplace_back(sdu, sdu + len);
    return true;
}

/* The result of an L2CAP connection request for `psm` (0xFFFF: no answer). */
static unsigned conn_result(btc_upper_t *u, uint16_t psm)
{
    static uint8_t ident = 1u;
    const uint8_t req[12] = { 8, 0, 1, 0, 2, ++ident, 4, 0, (uint8_t)psm, (uint8_t)(psm >> 8), 0x40, 0x00 };
    g_l2cap_out.clear();
    btc_upper_on_l2cap_pdu(u, req, sizeof(req));
    for (const auto &f : g_l2cap_out) {
        if (f.size() >= 16u && f[2] == 1u && f[4] == 3u) {
            return (unsigned)(f[12] | (f[13] << 8));
        }
    }
    return 0xFFFFu;
}

static int test_strangers_get_nothing(void)
{
    const uint8_t central_bd[6] = {0x36, 0x10, 0xAA, 0xBB, 0xCC, 0xDD};
    const uint8_t periph_bd[6]  = {0x99, 0x88, 0x77, 0x66, 0x55, 0x44};
    LmpTestHarness h;
    btc_lmp_ops_t s_ops = {};
    s_ops.ctx = &h;
    s_ops.send_lmp = harness_send_slave;
    s_ops.random_bytes = harness_rand;
    btc_lmp_init(&h.slave, &s_ops, periph_bd, "Peripheral", "0000");
    btc_lmp_set_voice(&h.slave, true);
    btc_lmp_set_pairable(&h.slave, false);
    btc_lmp_start_peripheral(&h.slave, central_bd);

    const uint8_t io_cap[5]  = { (uint8_t)(127u << 1), 25u, 0x03u, 0x00u, 0x02u };
    const uint8_t in_rand[17] = { (uint8_t)(8u << 1) };
    const uint8_t sco[7]     = { (uint8_t)(43u << 1), 1u, 0u, 0u, 6u, 2u, 2u };
    if (stranger_pdu(&h, io_cap, sizeof(io_cap), 0u, 25u, 0x18u) != 0) return 1;
    if (stranger_pdu(&h, in_rand, sizeof(in_rand), 8u, 0u, 0x18u) != 0) return 1;
    if (stranger_pdu(&h, sco, sizeof(sco), 43u, 0u, 0x0Eu) != 0) return 1;
    CHECK(!h.slave.ssp_active && !h.slave.legacy_active, "no pairing under way");

    /* "your key is missing" without a question of ours: the bond stays and we start no pairing */
    const uint8_t key[16] = { 1, 2, 3 };
    btc_lmp_set_link_key(&h.slave, key);
    const uint8_t no_key[3] = { (uint8_t)(4u << 1), 11u, 0x06u };
    h.wire.clear();
    btc_lmp_on_pdu(&h.slave, no_key, sizeof(no_key));
    CHECK(h.wire.empty() && h.slave.has_link_key, "a refusal of nothing changes nothing");
    btc_lmp_clear_link_key(&h.slave);

    /* the setting is kept from one link to the next; when on, pairing is answered */
    btc_lmp_start_peripheral(&h.slave, central_bd);
    if (stranger_pdu(&h, io_cap, sizeof(io_cap), 0u, 25u, 0x18u) != 0) return 1;
    btc_lmp_set_pairable(&h.slave, true);
    btc_lmp_start_peripheral(&h.slave, central_bd);
    h.wire.clear();
    btc_lmp_on_pdu(&h.slave, io_cap, sizeof(io_cap));
    CHECK(h.wire.size() == 1u && h.wire[0].bytes[1] == 26u && h.slave.ssp_active, "pairable: LMP_io_capability_res");

    /* a link nobody secures is not kept: 80 ticks of it unencrypted in one go, or a setup that failed */
    btc_lmp_start_peripheral(&h.slave, central_bd);
    for (int i = 0; i < 79; i++) {
        btc_lmp_on_tick(&h.slave);
    }
    CHECK(!btc_lmp_link_useless(&h.slave), "79 ticks unencrypted: kept");
    h.slave.encrypted = true;
    btc_lmp_on_tick(&h.slave);
    h.slave.encrypted = false; /* a moment only, as in a key refresh or a role switch */
    btc_lmp_on_tick(&h.slave);
    CHECK(!btc_lmp_link_useless(&h.slave), "encryption off for a moment: kept");
    for (int i = 0; i < 79; i++) {
        btc_lmp_on_tick(&h.slave);
    }
    CHECK(btc_lmp_link_useless(&h.slave), "80 ticks unencrypted: not kept");
    btc_lmp_start_peripheral(&h.slave, central_bd);
    CHECK(!btc_lmp_link_useless(&h.slave), "a new link starts from nothing");

    /* a known address without the right key, while hidden: the setup fails, the bond is the host's and stays */
    btc_lmp_set_pairable(&h.slave, false);
    btc_lmp_set_link_key(&h.slave, key);
    btc_lmp_start_peripheral(&h.slave, central_bd);
    h.slave.waiting_sres = true; /* our LMP_au_rand is out */
    const uint8_t wrong[5] = { (uint8_t)(12u << 1), 1u, 2u, 3u, 4u };
    btc_lmp_on_pdu(&h.slave, wrong, sizeof(wrong));
    CHECK(btc_lmp_link_useless(&h.slave) && !h.slave.ssp_active && !h.slave.legacy_active, "the wrong key: not kept");
    btc_lmp_clear_link_key(&h.slave);
    btc_lmp_set_pairable(&h.slave, true);

    static btc_upper_t u;
    btc_upper_ops_t ops = {};
    ops.send_l2cap_pdu = keep_l2cap;
    ops.link_encrypted = link_encrypted;
    btc_upper_init(&u, &ops, 35u, true);
    btc_upper_set_role(&u, BTC_UPPER_SINK);
    g_link_encrypted = false;
    CHECK(conn_result(&u, 0x0019u) == 0x0003u && conn_result(&u, 0x0017u) == 0x0003u, "in clear: security block");
    CHECK(conn_result(&u, 0x0003u) == 0x0003u, "whether we serve it or not");
    CHECK(conn_result(&u, 0x0001u) == 0u, "SDP is served");
    g_link_encrypted = true;
    CHECK(conn_result(&u, 0x0019u) == 0u && conn_result(&u, 0x0017u) == 0u, "encrypted: audio and AVRCP");

    btc_upper_init(&u, &ops, 35u, true);
    btc_upper_set_voice(&u, BTC_VOICE_REC_HFP_HF, true);
    g_link_encrypted = false;
    CHECK(conn_result(&u, 0x0003u) == 0x0003u && !btc_upper_rfcomm_open(&u), "no RFCOMM in clear, theirs or ours");
    g_link_encrypted = true;
    CHECK(conn_result(&u, 0x0003u) == 0u, "encrypted: RFCOMM");

    /* a channel of ours that is closed before the peer has answered: its end has no number yet */
    static std::vector<std::vector<uint8_t>> sigs;
    ops.send_l2cap_pdu = [](void *, const uint8_t *p, uint16_t n) { sigs.emplace_back(p, p + n); return true; };
    btc_upper_init(&u, &ops, 35u, true);
    btc_upper_set_voice(&u, BTC_VOICE_REC_HFP_HF, true);
    CHECK(btc_upper_rfcomm_open(&u) && sigs.size() == 1u && sigs[0][4] == 0x02u, "L2CAP_CONNECTION_REQ");
    const uint8_t our = sigs[0][10];
    btc_upper_rfcomm_close(&u);
    CHECK(sigs.size() == 1u, "nothing to say yet");
    const uint8_t rsp[16] = { 12u, 0u, 1u, 0u, 0x03u, sigs[0][5], 8u, 0u, 0x71u, 0u, our, 0u, 0u, 0u, 0u, 0u };
    btc_upper_on_l2cap_pdu(&u, rsp, sizeof(rsp));
    CHECK(sigs.size() == 2u && sigs[1][4] == 0x06u && sigs[1][8] == 0x71u && sigs[1][10] == our, "then its end");
    std::printf("PASS: an unencrypted link gets SDP only, no voice, and pairs only when allowed\n");
    return 0;
}

/* Local change: what the review before the first release found. */
static int  g_review_enc;
static void review_enc(void *ctx, bool on, const uint8_t kc[16]) { (void)ctx; (void)kc; g_review_enc = on ? 1 : 0; }

static bool review_has(const LmpTestHarness &h, uint8_t op, uint8_t of)
{
    for (const auto &p : h.wire) {
        if ((p.bytes[0] >> 1) == op && (of == 0xFFu || (p.bytes.size() >= 2u && p.bytes[1] == of))) return true;
    }
    return false;
}

static int test_lmp_encrypted_means_proven(void)
{
    const uint8_t central_bd[6] = {0x36, 0x10, 0xAA, 0xBB, 0xCC, 0xDD};
    const uint8_t periph_bd[6]  = {0x99, 0x88, 0x77, 0x66, 0x55, 0x44};
    const uint8_t key[16] = { 1, 2, 3 };
    LmpTestHarness h;
    btc_lmp_ops_t ops = {};
    ops.ctx = &h;
    ops.send_lmp = harness_send_slave;
    ops.random_bytes = harness_rand;
    ops.on_setup_done = per_on_done;
    ops.peripheral_encryption = review_enc;
    btc_lmp_init(&h.slave, &ops, periph_bd, "Peripheral", "0000");
    btc_lmp_set_link_key(&h.slave, key);
    btc_lmp_start_peripheral(&h.slave, central_bd);
    g_per = PeriphSide();
    g_review_enc = -1;

    /* a central that only has the address: LMP_setup_complete in clear, then LMP_start_encryption_req */
    const uint8_t done[1] = { (uint8_t)(49u << 1) };
    btc_lmp_on_pdu(&h.slave, done, 1u);
    CHECK(review_has(h, 49u, 0xFFu) && !g_per.done, "LMP_setup_complete in clear is answered and ends no setup");
    h.wire.clear();
    const uint8_t start[17] = { (uint8_t)(17u << 1), 9u };
    btc_lmp_on_pdu(&h.slave, start, sizeof(start));
    CHECK(g_review_enc == -1 && review_has(h, 4u, 17u), "no encryption before an authentication");
    const uint8_t rand[17] = { (uint8_t)(11u << 1), 7u };
    btc_lmp_on_pdu(&h.slave, rand, sizeof(rand));
    CHECK(review_has(h, 12u, 0xFFu), "our answer, which it need not even look at");
    h.wire.clear();
    btc_lmp_on_pdu(&h.slave, start, sizeof(start));
    CHECK(g_review_enc == 1 && review_has(h, 3u, 17u), "encryption is turned on and accepted");
    CHECK(!h.slave.encrypted && !g_per.done, "but the link counts as encrypted only when the central has shown the key");
    CHECK(h.wire.size() == 2u && (h.wire[1].bytes[0] >> 1) == 1u, "which our LMP_name_req asks it to do");
    for (int i = 0; i < 80; i++) {
        btc_lmp_on_tick(&h.slave);
    }
    CHECK(btc_lmp_link_useless(&h.slave), "a central that never does is not kept");
    btc_lmp_on_encryption_state(&h.slave, 0u, true);
    CHECK(h.slave.encrypted && g_per.done && g_per.ok, "the controller's report ends the setup");

    /* during a call encryption stays on; only the central stops it */
    h.slave.sync_state = BTC_SYNC_ON;
    const uint8_t off[2] = { (uint8_t)(15u << 1), 0u }, stop[1] = { (uint8_t)(18u << 1) };
    h.wire.clear();
    btc_lmp_on_pdu(&h.slave, off, 2u);
    btc_lmp_on_pdu(&h.slave, stop, 1u);
    CHECK(review_has(h, 4u, 15u) && review_has(h, 4u, 18u) && h.slave.encrypted && g_review_enc == 1,
          "no end of encryption during a call");
    h.slave.sync_state = BTC_SYNC_IDLE;
    btc_lmp_on_pdu(&h.slave, off, 2u);
    btc_lmp_on_pdu(&h.slave, stop, 1u);
    CHECK(!h.slave.encrypted && g_review_enc == 0, "without a call the central may stop it");
    const uint8_t shorty[2] = { (uint8_t)(16u << 1), 5u };
    btc_lmp_on_pdu(&h.slave, shorty, 2u);
    CHECK(btc_lmp_link_useless(&h.slave), "a 5-byte key ends the link after the setup too");

    btc_lmp_init(&h.slave, &ops, periph_bd, "Central", "0000");
    btc_lmp_start(&h.slave, central_bd, BTC_LMP_GOAL_CONNECT);
    h.slave.encrypted = true;
    h.wire.clear();
    btc_lmp_on_pdu(&h.slave, stop, 1u);
    CHECK(review_has(h, 4u, 18u) && h.slave.encrypted, "a peripheral cannot stop it by LMP_stop_encryption_req");
    btc_lmp_link_ended(&h.slave);
    CHECK(!h.slave.encrypted, "nothing of it is left when the link has ended");

    /* a key refresh: the question after the second start is one that may be asked again (not LMP_version_req) */
    btc_lmp_set_link_key(&h.slave, key);
    btc_lmp_start_peripheral(&h.slave, central_bd);
    h.slave.remote_name_done = true;
    btc_lmp_on_pdu(&h.slave, rand, sizeof(rand));
    h.wire.clear();
    btc_lmp_on_pdu(&h.slave, start, sizeof(start));
    CHECK(review_has(h, 1u, 0u) && !review_has(h, 37u, 0xFFu), "LMP_name_req again");

    /* its answer counts only when it came encrypted: the name goes into the bond */
    h.slave.remote_name_done = false;
    const uint8_t named[17] = { (uint8_t)(2u << 1), 0u, 3u, 'x', 'y', 'z' };
    btc_lmp_on_pdu(&h.slave, named, sizeof(named));
    CHECK(!h.slave.remote_name_done, "a name in clear is not the bonded device's");
    btc_lmp_on_encryption_state(&h.slave, 0u, true);
    btc_lmp_on_pdu(&h.slave, named, sizeof(named));
    CHECK(h.slave.remote_name_done, "the same one encrypted is");
    h.slave.clear_ticks = 5u;
    btc_lmp_on_encryption_state(&h.slave, 0u, true);
    CHECK(h.slave.clear_ticks == 0u, "the next pause has its full time");
    std::printf("PASS: encrypted means that the peer has shown the key\n");
    return 0;
}

static int test_lmp_unasked_answers(void)
{
    const uint8_t central_bd[6] = {0x36, 0x10, 0xAA, 0xBB, 0xCC, 0xDD};
    const uint8_t periph_bd[6]  = {0x99, 0x88, 0x77, 0x66, 0x55, 0x44};
    LmpTestHarness h;
    btc_lmp_ops_t ops = {};
    ops.ctx = &h;
    ops.send_lmp = harness_send_slave;
    ops.random_bytes = harness_rand;
    ops.on_remote_name = harness_on_name;
    btc_lmp_init(&h.slave, &ops, periph_bd, "Board", "0000");

    /* "not accepted" of a pairing request we never sent */
    for (int central = 0; central < 2; central++) {
        btc_lmp_set_peripheral(&h.slave, false);
        if (central) {
            btc_lmp_start(&h.slave, central_bd, BTC_LMP_GOAL_CONNECT);
        } else {
            btc_lmp_start_peripheral(&h.slave, central_bd);
        }
        for (uint8_t op : { (uint8_t)8u, (uint8_t)12u }) {
            h.wire.clear();
            const uint8_t no[3] = { (uint8_t)(4u << 1), op, 0x05u };
            btc_lmp_on_pdu(&h.slave, no, sizeof(no));
            CHECK(h.wire.empty() && !h.slave.legacy_active && std::strcmp(h.slave.pin_code, "0000") == 0,
                  "changes no PIN and starts no pairing");
        }
    }
    /* one we did send: the second PIN on this link, the first again on the next */
    h.slave.legacy_active = h.slave.legacy_we_initiated = true;
    const uint8_t no[3] = { (uint8_t)(4u << 1), 8u, 0x05u };
    btc_lmp_on_pdu(&h.slave, no, sizeof(no));
    CHECK(std::strcmp(h.slave.pin_code, "1234") == 0 && review_has(h, 8u, 0xFFu), "the second PIN is tried");
    btc_lmp_start(&h.slave, central_bd, BTC_LMP_GOAL_CONNECT);
    CHECK(std::strcmp(h.slave.pin_code, "0000") == 0 && h.slave.pin_len == 4u, "the next link starts with the first");

    /* names: only what we asked for */
    uint8_t name[17] = { (uint8_t)(2u << 1), 0u, 3u, 'a', 'b', 'c' };
    btc_lmp_start_peripheral(&h.slave, central_bd);
    btc_lmp_on_pdu(&h.slave, name, sizeof(name));
    CHECK(h.learned_name[0] == '\0', "a name nobody asked for is dropped");
    btc_lmp_set_peripheral(&h.slave, false);
    btc_lmp_start(&h.slave, central_bd, BTC_LMP_GOAL_NAME_ONLY);
    name[1] = 14u;
    btc_lmp_on_pdu(&h.slave, name, sizeof(name));
    CHECK(h.learned_name[0] == '\0', "and a part of it we did not ask for");
    name[1] = 0u;
    btc_lmp_on_pdu(&h.slave, name, sizeof(name));
    CHECK(std::strcmp(h.learned_name, "abc") == 0, "the one we asked for is taken");
    name[3] = 'x';
    btc_lmp_on_pdu(&h.slave, name, sizeof(name));
    CHECK(std::strcmp(h.learned_name, "abc") == 0, "once");

    /* a stranger who becomes the peripheral of the link it opened stays a stranger */
    btc_lmp_set_pairable(&h.slave, false);
    btc_lmp_start_peripheral(&h.slave, central_bd);
    btc_lmp_on_role_change(&h.slave, 0u, true);
    CHECK(!h.slave.is_slave_sim, "we are the central now");
    const uint8_t io_cap[5]  = { (uint8_t)(127u << 1), 25u, 0x03u, 0x00u, 0x02u };
    const uint8_t in_rand[17] = { (uint8_t)(8u << 1) };
    if (stranger_pdu(&h, io_cap, sizeof(io_cap), 0u, 25u, 0x18u) != 0) return 1;
    if (stranger_pdu(&h, in_rand, sizeof(in_rand), 8u, 0u, 0x18u) != 0) return 1;
    btc_lmp_set_peripheral(&h.slave, false);
    btc_lmp_start(&h.slave, central_bd, BTC_LMP_GOAL_CONNECT);
    h.slave.peer_feat_rcvd = true; /* without simple pairing */
    h.wire.clear();
    btc_lmp_on_pdu(&h.slave, in_rand, sizeof(in_rand));
    CHECK(review_has(h, 3u, 8u), "on a link we open, pairing is answered");

    /* a page only for the name is no pairing, whoever answers it, and shows nothing of the key of the link before */
    const uint8_t key[16] = { 1, 2, 3 };
    const uint8_t au_rand[17] = { (uint8_t)(11u << 1), 7u };
    btc_lmp_set_link_key(&h.slave, key);
    btc_lmp_start(&h.slave, central_bd, BTC_LMP_GOAL_NAME_ONLY);
    if (stranger_pdu(&h, io_cap, sizeof(io_cap), 0u, 25u, 0x18u) != 0) return 1;
    if (stranger_pdu(&h, in_rand, sizeof(in_rand), 8u, 0u, 0x18u) != 0) return 1;
    if (stranger_pdu(&h, au_rand, sizeof(au_rand), 11u, 0u, 0x06u) != 0) return 1;

    /* answers about encryption before we have asked for it */
    btc_lmp_start(&h.slave, central_bd, BTC_LMP_GOAL_CONNECT);
    h.wire.clear();
    const uint8_t enc_no[3] = { (uint8_t)(4u << 1), 15u, 0x25u }, enc_yes[2] = { (uint8_t)(3u << 1), 15u };
    btc_lmp_on_pdu(&h.slave, enc_no, sizeof(enc_no));
    btc_lmp_on_pdu(&h.slave, enc_yes, sizeof(enc_yes));
    CHECK(h.wire.empty() && h.slave.enc_retry_in == 0u && h.slave.enc_retries == 0u, "start nothing");

    /* encryption came back before the switch was refused: the switch's exception ends with it, also for voice */
    h.slave.encrypted = h.slave.enc_before_switch = true;
    h.slave.sw_state = BTC_SW_REQ_SENT;
    const uint8_t sw_no[3] = { (uint8_t)(4u << 1), 19u, 0x21u };
    btc_lmp_on_pdu(&h.slave, sw_no, sizeof(sw_no));
    CHECK(!h.slave.enc_before_switch, "nothing is left of a refused switch");
    std::printf("PASS: answers nobody asked for change nothing; a role switch opens no pairing\n");
    return 0;
}

static int test_upper_review(void)
{
    /* a mono stream: 16 bits in each of 8 subbands at most; more made the encoder look for ever */
    sbc_params_t p = {};
    p.freq = SBC_FREQ_44100; p.blocks = 16u; p.subbands = 8u; p.alloc = SBC_ALLOC_LOUDNESS;
    static sbc_enc_t enc;
    static uint8_t out[1024];
    int16_t pcm[256];
    for (int i = 0; i < 256; i++) pcm[i] = (int16_t)(i * 97);
    for (sbc_mode_t mode : { SBC_MODE_MONO, SBC_MODE_DUAL_CHANNEL, SBC_MODE_STEREO, SBC_MODE_JOINT_STEREO }) {
        p.mode = mode;
        p.bitpool = 255u;
        sbc_enc_init(&enc, &p);
        enc.params.bitpool = 255u; /* as the stream task sets it */
        const size_t n = sbc_encode_frame(&enc, pcm, 2, out, sizeof(out));
        sbc_params_t q;
        CHECK(n > 0u && sbc_parse_header(out, n, &q) && sbc_frame_length(&q) == n, "a frame with a bitpool in range");
    }

    /* the same asked for by a peer */
    static MockSink m;
    m = MockSink();
    btc_upper_ops_t mops = plain_upper_ops(&m);
    btc_upper_init(&m.src, &mops, 35u, true);
    const uint16_t sig = peer_opens_channel(m, 0x0019u, 0x0070u, 672u);
    CHECK(sig != 0u, "the peer's signalling channel");
    m.to_sink.clear();
    uint8_t set[14] = { 0x10u, 0x03u, 1u << 2, 1u << 2, 0x01u, 0x00u, 0x07u, 0x06u, 0x00u, 0x00u, 0x28u, 0x15u, 129u,
                        250u };
    feed_src(m, sig, set, sizeof(set));
    CHECK(!m.to_sink.empty() && (m.to_sink[0][4] & 3u) == 3u, "mono with at least 129 is refused");
    m.to_sink.clear();
    set[12] = 2u;
    feed_src(m, sig, set, sizeof(set));
    uint8_t lo = 0u, hi = 0u;
    btc_upper_bitpool_range(&m.src, &lo, &hi);
    CHECK(!m.to_sink.empty() && (m.to_sink[0][4] & 3u) == 2u && hi <= 128u, "mono up to 250 is taken, and 128 used");

    /* the media channel comes after AVDTP_OPEN */
    static btc_upper_t u;
    btc_upper_ops_t ops = {};
    ops.send_l2cap_pdu = keep_l2cap;
    ops.link_encrypted = link_encrypted;
    g_link_encrypted = true;
    btc_upper_init(&u, &ops, 35u, true);
    btc_upper_set_role(&u, BTC_UPPER_SINK);
    CHECK(conn_result(&u, 0x0019u) == 0u && conn_result(&u, 0x0019u) == 0x0004u, "a media channel before AVDTP_OPEN");

    /* encryption off again: nothing passes on the channels that are open */
    static MockSink e;
    e = MockSink();
    btc_upper_ops_t eops = plain_upper_ops(&e);
    eops.link_encrypted = link_encrypted;
    btc_upper_init(&e.src, &eops, 35u, true);
    const uint16_t cid = peer_opens_channel(e, 0x0019u, 0x0071u, 672u);
    const uint8_t discover[2] = { 0x20u, 0x01u };
    e.to_sink.clear();
    feed_src(e, cid, discover, sizeof(discover));
    CHECK(e.to_sink.size() == 1u, "AVDTP_DISCOVER is answered");
    g_link_encrypted = false;
    e.to_sink.clear();
    feed_src(e, cid, discover, sizeof(discover));
    CHECK(e.to_sink.empty(), "in clear it is not");
    g_link_encrypted = true;
    const uint16_t avctp = peer_opens_channel(e, 0x0017u, 0x0072u, 672u);
    CHECK(avctp != 0u, "the peer's control channel");
    g_link_encrypted = false;
    e.to_sink.clear();
    btc_upper_set_volume(&e.src, 100u);
    CHECK(e.to_sink.empty(), "no volume in clear");
    btc_l2cap_chan_t &med = e.src.chans[BTC_L2CAP_MAX_CHANS - 1u];
    CHECK(med.state == BTC_CHAN_CLOSED, "a free channel");
    med.state = BTC_CHAN_OPEN;
    med.role = BTC_CHAN_ROLE_AVDTP_MEDIA;
    med.psm = 0x0019u;
    med.remote_cid = 0x0073u;
    med.remote_mtu = 672u;
    e.src.avdtp_streaming = true;
    (void)btc_upper_request_suspend(&e.src);
    CHECK(e.to_sink.empty(), "no stream command in clear");
    btc_upper_on_tick(&e.src);
    CHECK(e.to_sink.empty(), "nor later, while it is off");
    g_link_encrypted = true;
    CHECK(e.src.cmd_n == 1u && e.src.cmd_held, "the command waits");
    e.src.sep_state = BTC_SEP_STREAMING;
    (void)btc_upper_request_get_configuration(&e.src);
    CHECK(e.to_sink.empty() && e.src.cmd_n == 2u, "a new one does not overtake it");
    btc_upper_on_tick(&e.src);
    CHECK(e.to_sink.size() == 2u && e.src.cmd_sig == 0x09u, "AVDTP_SUSPEND and the volume go out when it is on again");
    e.to_sink.clear();
    btc_upper_on_tick(&e.src);
    CHECK(e.to_sink.empty(), "and once");
    const uint8_t suspended[2] = { (uint8_t)((e.src.avdtp_tx_label - 1u) << 4 | 0x02u), 0x09u };
    feed_src(e, cid, suspended, sizeof(suspended));
    CHECK(e.src.cmd_sig == 0x04u && e.src.cmd_n == 0u && !e.src.cmd_held, "then the other command");
    e.src.cmd_sig = 0u;
    g_link_encrypted = false;
    e.to_sink.clear();
    (void)btc_upper_request_get_configuration(&e.src);
    CHECK(btc_upper_request_abort(&e.src) && e.to_sink.empty() && e.src.cmd_n == 1u, "AVDTP_ABORT waits, alone");
    g_link_encrypted = true;
    const uint8_t close_req[3] = { 0x30u, 0x08u, 1u << 2 };
    feed_src(e, cid, close_req, sizeof(close_req));
    CHECK(e.src.cmd_n == 0u && !e.src.cmd_held, "and is not sent when the peer has closed the stream before");
    g_link_encrypted = false;
    e.src.avdtp_streaming = true;
    (void)btc_upper_request_suspend(&e.src);
    CHECK(e.src.cmd_n == 1u && e.src.cmd_held, "a suspend waits");
    (void)btc_upper_request_start(&e.src);
    CHECK(e.src.cmd_n == 0u && !e.src.cmd_held, "withdrawn by a start: nobody waits any more");
    g_link_encrypted = true;
    e.src.avdtp_streaming = true;
    e.to_sink.clear();

    /* a stream over a short pause: it goes on, its packets wait */
    static bool paused;
    paused = false;
    e.src.ops.link_paused = [](void *) { return paused; };
    g_link_encrypted = false;
    CHECK(!btc_upper_can_send_media(&e.src), "off for good: no stream");
    paused = true;
    CHECK(btc_upper_can_send_media(&e.src) && !btc_upper_send_media_packet(&e.src, out, 60u, 1u, 128u) &&
              e.to_sink.empty(), "off for a moment: a stream, and no packet in clear");

    /* an SDP answer that says "more" and brings nothing, for ever */
    static int asked, ended;
    asked = ended = 0;
    ops.on_sdp_result = [](void *, uint16_t, const uint8_t *lists, uint16_t) { ended += lists ? 0 : 1; };
    btc_upper_init(&u, &ops, 35u, true);
    btc_upper_set_voice(&u, BTC_VOICE_REC_HFP_HF, true);
    g_l2cap_out.clear();
    CHECK(btc_upper_sdp_query(&u, 0x111Fu) && g_l2cap_out.size() == 1u, "our SDP channel");
    const std::vector<uint8_t> req = g_l2cap_out[0];
    const uint8_t rsp[16] = { 12, 0, 1, 0, 3, req[5], 8, 0, 0x72u, 0, req[10], req[11], 0, 0, 0, 0 };
    g_l2cap_out.clear();
    btc_upper_on_l2cap_pdu(&u, rsp, sizeof(rsp));
    CHECK(!g_l2cap_out.empty(), "configured");
    const uint8_t cfg_ok[14] = { 10, 0, 1, 0, 5, g_l2cap_out[0][5], 6, 0, req[10], req[11], 0, 0, 0, 0 };
    const uint8_t cfg[12] = { 8, 0, 1, 0, 4, 0x33u, 4, 0, req[10], req[11], 0, 0 };
    btc_upper_on_l2cap_pdu(&u, cfg_ok, sizeof(cfg_ok));
    g_l2cap_out.clear();
    btc_upper_on_l2cap_pdu(&u, cfg, sizeof(cfg));
    for (int i = 0; i < 50; i++) {
        const std::vector<std::vector<uint8_t>> sent = std::move(g_l2cap_out);
        g_l2cap_out.clear();
        for (const auto &f : sent) {
            if (f.size() > 9u && f[2] == 0x72u && f[4] == 0x06u) {
                asked++;
                const uint8_t more[13] = { 9, 0, req[10], req[11], 0x07u, f[5], f[6], 0, 4, 0, 0, 1, 0 };
                btc_upper_on_l2cap_pdu(&u, more, sizeof(more));
            }
        }
    }
    CHECK(asked == 1 && ended == 1, "the question ends there");
    std::printf("PASS: bitpool limits, no media channel before AVDTP_OPEN, nothing in clear, SDP that never ends\n");
    return 0;
}

/* Local change: the supervision timeout goes from the central to the peripheral and to both controllers, also after a
 * role switch; quality of service requests, test mode and opcodes that do not exist get the answers of the spec. */
struct LstoSide {
    std::vector<uint16_t> told;
    std::vector<std::vector<uint8_t>> sent;
};

static int test_lmp_supervision_and_qos(void)
{
    const uint8_t bd[6] = {0x36, 0x10, 0xAA, 0xBB, 0xCC, 0xDD};
    LstoSide s;
    btc_lmp_ops_t ops = {};
    ops.ctx = &s;
    ops.send_lmp = [](void *ctx, const uint8_t *pdu, uint8_t len) {
        static_cast<LstoSide *>(ctx)->sent.emplace_back(pdu, pdu + len);
    };
    ops.on_supervision_timeout = [](void *ctx, uint16_t slots) { static_cast<LstoSide *>(ctx)->told.push_back(slots); };
    /* the answer to one PDU with TID 0, as [opcode, parameters...]; empty for none */
    auto answer = [&s](btc_lmp_t *l, std::vector<uint8_t> pdu) {
        pdu[0] = (uint8_t)(pdu[0] << 1);
        s.sent.clear();
        btc_lmp_on_pdu(l, pdu.data(), (uint8_t)pdu.size());
        std::vector<uint8_t> a = s.sent.empty() ? std::vector<uint8_t>() : s.sent.back();
        if (!a.empty()) {
            a[0] = (uint8_t)(a[0] >> 1);
        }
        return s.sent.size() > 1u ? std::vector<uint8_t>{ 0xEEu } : a;
    };
    using V = std::vector<uint8_t>;

    btc_lmp_t l = {};
    btc_lmp_init(&l, &ops, bd, "Sink", "0000");
    btc_lmp_start_peripheral(&l, bd);
    CHECK(answer(&l, { 55u, 0x80u, 0x0Cu }).empty() && s.told == std::vector<uint16_t>{ 0x0C80u },
          "the peripheral's controller gets the central's supervision timeout, without an answer");
    CHECK(answer(&l, { 55u, 0x80u }).empty() && s.told.size() == 1u, "a short one is ignored");
    CHECK(answer(&l, { 41u, 40u, 0u, 1u }).empty(), "the central's poll interval needs no answer");
    CHECK(answer(&l, { 42u, 6u, 0u, 1u }) == (V{ 3u, 42u }), "the peripheral takes any poll interval");
    CHECK(answer(&l, { 42u, 6u, 0u }) == (V{ 4u, 42u, 0x1Eu }), "a request without its last byte");
    CHECK(answer(&l, { 56u }) == (V{ 4u, 56u, 0x24u }), "no test mode");
    CHECK(answer(&l, { 21u, 0u, 1u, 0u, 0u, 0u, 0u }) == (V{ 4u, 21u, 0x1Au }), "hold: a feature we do not have");
    CHECK(answer(&l, { 70u }) == (V{ 4u, 70u, 0x19u }), "an opcode that does not exist");
    CHECK(answer(&l, { 127u, 23u }) == (V{ 127u, 2u, 127u, 23u, 0x24u }), "encryption pause: not encrypted");
    for (const uint8_t f5 : { 0x18u, 0x04u }) {
        (void)answer(&l, { 40u, 0xFFu, 0xFFu, 0x8Fu, 0xFEu, 0xDBu, (uint8_t)f5, 0x5Bu, 0x87u });
        CHECK(l.peer_pause == (f5 == 0x04u), "a peer that can pause encryption");
    }
    CHECK(answer(&l, { 66u }) == (V{ 4u, 66u, 0x1Au }), "the one for AES-CCM: not a feature of ours");
    CHECK(answer(&l, { 127u, 99u }) == (V{ 127u, 2u, 127u, 99u, 0x19u }), "an extended opcode that does not exist");

    /* the role changes: ours to say, then the other side's again */
    s.told.clear();
    s.sent.clear();
    btc_lmp_on_role_change(&l, 0x00u, true);
    int said = 0;
    for (const V &p : s.sent) {
        said += (p[0] >> 1) == 55u && p.size() == 3u && p[1] == 0x40u && p[2] == 0x1Fu;
    }
    CHECK(said == 1 && s.told.back() == 8000u, "the new central says 5 s and keeps it");
    btc_lmp_on_role_change(&l, 0x00u, false);
    CHECK(s.told.back() == 0x7D00u, "the new peripheral waits 20 s until it is told");
    btc_lmp_on_role_change(&l, 0x35u, false);
    CHECK(s.told.size() == 2u, "a failed switch changes nothing");

    btc_lmp_set_peripheral(&l, false);
    btc_lmp_start(&l, bd, BTC_LMP_GOAL_CONNECT);
    s.told.clear();
    CHECK(answer(&l, { 55u, 0x80u, 0x0Cu }).empty() && s.told.empty(), "a peripheral does not set the central's");
    CHECK(answer(&l, { 42u, 23u, 0u, 1u }) == (V{ 4u, 42u, 0x2Cu }), "more polls than the engine sends");
    CHECK(answer(&l, { 42u, 24u, 0u, 1u }) == (V{ 3u, 42u }), "a poll interval the engine keeps");
    std::printf("PASS: LMP supervision timeout, quality of service, unknown PDUs\n");
    return 0;
}

/* Local change: Sniff mode (Core Spec Vol 2 Part C 4.5.3, Part B 8.7). The controllers here do what BR_VS_SNIFF says and
 * watch the order that the specification asks of the central: Sniff Transition mode before any PDU that changes the mode. */
struct SnBench;
struct SnSide {
    SnBench *b;
    int      id;
};
struct SnBench {
    VcHarness h;
    VcSide    side[2];
    SnSide    ctx[2];
    int       mode[2] = {}, due[2] = { -1, -1 }; /* 0 active, 1 transition, 2 sniff */
    btc_lmp_sniff_t par[2] = {};
    std::vector<uint16_t> told[2];
    int       wrong = 0;
    bool      deaf[2] = {}; /* its answers to sniff PDUs are lost */
    btc_lmp_ops_t voice_ops[2] = {};

    static void send(void *ctx, const uint8_t *pdu, uint8_t len)
    {
        SnSide *s = static_cast<SnSide *>(ctx);
        SnBench &b = *s->b;
        const uint8_t op = (uint8_t)(pdu[0] >> 1);
        const bool sniffs = op == 23u || op == 24u || (op == 3u && (pdu[1] == 23u || pdu[1] == 24u));
        if (sniffs && !b.h.lmp[s->id].is_slave_sim && b.mode[s->id] != 1 &&
            !(op == 3u && pdu[1] == 24u && b.mode[s->id] == 0)) { /* LMP_unsniff_req in Active mode */
            b.wrong++;
        }
        if (sniffs && b.deaf[s->id]) {
            return;
        }
        vc_send(&b.side[s->id], pdu, len);
    }
    static void sniff(void *ctx, uint8_t what, uint8_t tid, const btc_lmp_sniff_t *p)
    {
        SnSide *s = static_cast<SnSide *>(ctx);
        SnBench &b = *s->b;
        const int k = s->id;
        if (p) {
            b.par[k] = *p;
        }
        b.due[k] = -1;
        if (what == BTC_SNIFF_ACTIVE) {
            b.mode[k] = 0;
        } else if (what == BTC_SNIFF_ON_WHEN_SENT || what == BTC_SNIFF_ACTIVE_WHEN_SENT) {
            b.due[k] = what == BTC_SNIFF_ON_WHEN_SENT ? 2 : 0;
        } else if (!b.h.lmp[k].is_slave_sim) {
            b.mode[k] = 1;
        }
        if (what == BTC_SNIFF_ASK) {
            const btc_lmp_sniff_t &q = b.par[k];
            const uint8_t pdu[10] = { (uint8_t)((23u << 1) | tid), 0x02u, (uint8_t)q.d, (uint8_t)(q.d >> 8), (uint8_t)q.t,
                                      (uint8_t)(q.t >> 8), (uint8_t)q.attempt, (uint8_t)(q.attempt >> 8),
                                      (uint8_t)q.timeout, (uint8_t)(q.timeout >> 8) };
            b.par[k].flags = 0x02u;
            send(ctx, pdu, sizeof(pdu));
        }
    }
    void pump()
    {
        vc_pump(h);
        for (int k = 0; k < 2; k++) { /* all acknowledged */
            mode[k] = due[k] >= 0 ? due[k] : mode[k];
            due[k]  = -1;
        }
    }
    void tick(int n)
    {
        for (int i = 0; i < n; i++) {
            btc_lmp_on_tick(&h.lmp[0]);
            btc_lmp_on_tick(&h.lmp[1]);
            pump();
        }
    }
    void in(int to, const std::vector<uint8_t> &p) { btc_lmp_on_pdu(&h.lmp[to], p.data(), (uint8_t)p.size()); }
    /* node 0 is the peripheral, node 1 the central */
    explicit SnBench(bool can0 = true, bool can1 = true, uint16_t after0 = 0u, uint16_t after1 = 0u)
    {
        static const uint8_t bd[2][6] = { {0x36, 0x10, 0xAA, 0xBB, 0xCC, 0xDD}, {0x99, 0x88, 0x77, 0x66, 0x55, 0x44} };
        vc_setup(h, side, true, true); /* its callbacks, and a link that is set up again below with Sniff mode */
        for (int k = 0; k < 2; k++) {
            ctx[k] = { this, k };
            voice_ops[k] = h.lmp[k].ops;
        }
        h.wire.clear();
        const bool can[2] = { can0, can1 };
        const uint16_t after[2] = { after0, after1 };
        for (int k = 0; k < 2; k++) {
            btc_lmp_ops_t ops = {};
            ops.ctx = &ctx[k];
            ops.send_lmp = send;
            ops.start_encryption = [](void *c, const uint8_t r[16], const uint8_t kc[16]) { vc_start_enc(vs(c), r, kc); };
            ops.random_bytes = [](void *c, uint8_t *o, size_t n) { vc_rand(vs(c), o, n); };
            ops.on_setup_done = [](void *c, bool ok, uint8_t e) { vc_done(vs(c), ok, e); };
            ops.peripheral_encryption = [](void *c, bool on, const uint8_t kc[16]) { vc_per_enc(vs(c), on, kc); };
            ops.sync_request = [](void *c, const btc_lmp_sync_t *p) { return vc_request(vs(c), p); };
            ops.sync_add = [](void *c, const btc_lmp_sync_t *p) {
                SnSide *s = static_cast<SnSide *>(c);
                s->b->wrong += s->id == 1 && s->b->mode[1] == 2; /* the central: they may be the anchor points' slots */
                return vc_add(vs(c), p);
            };
            ops.sync_remove = [](void *c) { vc_remove(vs(c)); };
            ops.on_sync = [](void *c, uint8_t st, const btc_lmp_sync_t *p) { vc_outcome(vs(c), st, p); };
            ops.on_sync_removed = [](void *c, uint8_t r) { vc_removed(vs(c), r); };
            ops.request_switch = [](void *c, uint8_t tid) {
                const uint8_t p[5] = { (uint8_t)((19u << 1) | tid), 1u, 2u, 3u, 0u };
                send(c, p, sizeof(p));
            };
            ops.role_switch = [](void *c, uint32_t, uint16_t) {
                SnSide *s = static_cast<SnSide *>(c);
                s->b->wrong += s->b->mode[s->id] == 2;
                s->b->switches++;
            };
            ops.sniff = sniff;
            ops.on_sniff = [](void *c, uint16_t t) {
                SnSide *s = static_cast<SnSide *>(c);
                s->b->told[s->id].push_back(t);
            };
            btc_lmp_init(&h.lmp[k], &ops, bd[k], k ? "Phone" : "Board", "0000");
            btc_lmp_set_voice(&h.lmp[k], true);
            btc_lmp_set_sniff(&h.lmp[k], can[k], after[k], 800u);
        }
        h.done[0] = h.done[1] = h.ok[0] = h.ok[1] = false;
        btc_lmp_start_peripheral(&h.lmp[0], bd[1]);
        btc_lmp_set_peripheral(&h.lmp[1], false);
        btc_lmp_start(&h.lmp[1], bd[0], BTC_LMP_GOAL_CONNECT);
        pump();
        h.lmp[0].sn_idle = h.lmp[1].sn_idle = 0u; /* the quiet time is counted from here, without that of the setup */
    }
    int switches = 0;
    static VcSide *vs(void *c) { SnSide *s = static_cast<SnSide *>(c); return &s->b->side[s->id]; }
    bool both(int m) const { return mode[0] == m && mode[1] == m; }
    bool same() const
    {
        return par[0].t == par[1].t && par[0].d == par[1].d && par[0].attempt == par[1].attempt &&
               par[0].timeout == par[1].timeout && par[0].flags == par[1].flags;
    }
};
static std::vector<uint8_t> sn_req(uint8_t tid, uint16_t d, uint16_t t, uint16_t attempt, uint16_t timeout, uint8_t flags = 0u)
{
    return { (uint8_t)((23u << 1) | tid), flags, (uint8_t)d, (uint8_t)(d >> 8), (uint8_t)t, (uint8_t)(t >> 8),
             (uint8_t)attempt, (uint8_t)(attempt >> 8), (uint8_t)timeout, (uint8_t)(timeout >> 8) };
}

static int test_lmp_sniff_mode(void)
{
    using V = std::vector<uint8_t>;
    using T = std::vector<uint16_t>;
    { /* the features, and a peer without it */
        SnBench b(true, false, 4u, 0u);
        CHECK(b.h.ok[0] && b.h.ok[1] && b.h.lmp[1].peer_sniff && !b.h.lmp[0].peer_sniff, "the feature bit says who can");
        b.tick(30);
        CHECK(b.both(0) && b.told[0].empty() && b.par[0].t == 0u, "nothing is asked of a peer that cannot");
        b.in(1, sn_req(1u, 0u, 800u, 4u, 1u));
        CHECK(vc_last(b.h, 1) == (V{ 4u << 1 | 1u, 23u, 0x1Au }), "refused as unsupported");
        b.in(1, { (24u << 1) | 1u });
        CHECK(vc_last(b.h, 1) == (V{ 4u << 1 | 1u, 24u, 0x1Au }), "so is LMP_unsniff_req");
    }
    for (int k = 0; k < 2; k++) { /* asked by the peripheral (0), by the central (1) */
        SnBench b(true, true, k == 0 ? 10u : 0u, k == 1 ? 10u : 0u);
        b.tick(9);
        btc_lmp_sniff_work(&b.h.lmp[k], false, 0u, 1u);
        b.tick(9);
        CHECK(b.both(0), "not before the link has been quiet for that long");
        b.tick(1);
        CHECK(b.both(2) && b.same() && b.par[0].t == 800u && b.par[0].attempt == 4u && b.par[0].timeout == BTC_SNIFF_TIMEOUT &&
              b.told[0] == T{ 800u } && b.told[1] == T{ 800u }, "Sniff mode on both sides with the same parameters");
        CHECK(btc_lmp_sniff_slots(&b.h.lmp[k]) == 800u, "the interval can be asked for");
        b.in(k, sn_req(k == 0 ? 0u : 1u, 0u, 400u, 4u, 1u));
        CHECK(vc_last(b.h, k) == (V{ (uint8_t)(4u << 1 | (k == 0 ? 0u : 1u)), 23u, 0x24u }), "no new parameters meanwhile");
        b.h.wire.clear();
        b.in(k, { (uint8_t)(3u << 1 | (k == 0 ? 1u : 0u)), 24u });
        b.pump();
        CHECK(b.both(2) && btc_lmp_sniff_slots(&b.h.lmp[k]) == 800u, "an answer to an LMP_unsniff_req that was not sent");

        /* a word or two waits for the next meeting, a talk ends it */
        btc_lmp_sniff_work(&b.h.lmp[k], false, 2u, 9u);
        b.tick(2);
        btc_lmp_sniff_work(&b.h.lmp[k], false, 2u, 9u);
        b.pump();
        CHECK(b.both(2), "two frames in a second stay");
        btc_lmp_sniff_work(&b.h.lmp[k], false, 1u, 0u);
        CHECK(b.mode[k] == (k == 1 ? 1 : 2), "the central is in Sniff Transition mode until the answer");
        b.pump();
        CHECK(b.both(0) && b.told[k].back() == 0u && b.told[1 - k].back() == 0u, "three end it");

        /* music */
        b.tick(9);
        CHECK(b.both(0), "quiet time counts from the end of Sniff mode");
        b.tick(1);
        CHECK(b.both(2), "and again");
        btc_lmp_sniff_work(&b.h.lmp[1 - k], true, 0u, 0u);
        b.pump();
        CHECK(b.both(0), "the other side leaves it when it has something to play");
        b.tick(12);
        CHECK(b.both(0) && vc_last(b.h, 1 - k).empty(), "and refuses it while that goes on");
        btc_lmp_sniff_work(&b.h.lmp[1 - k], false, 0u, 0u);
        b.tick(15);
        CHECK(b.both(0), "after a refusal ten seconds pass");
        b.tick(8);
        CHECK(b.both(2), "before it is asked again");
        CHECK(btc_lmp_sniff_leave(&b.h.lmp[0]) && btc_lmp_sniff_leave(&b.h.lmp[1]), "both leave at once");
        b.pump();
        CHECK(b.both(0) && !btc_lmp_sniff_leave(&b.h.lmp[0]) && b.wrong == 0, "that ends in Active mode as well");
        b.par[k].t = 0u;
        btc_lmp_sniff_work(&b.h.lmp[k], true, 0u, 0u);
        b.tick(30);
        CHECK(b.both(0) && b.par[k].t == 0u, "not asked for while we play");
        btc_lmp_sniff_work(&b.h.lmp[k], false, 0u, 0u);
        btc_lmp_on_tick(&b.h.lmp[k]);
        CHECK(b.par[k].t == 800u, "asked for after it");
        btc_lmp_sniff_work(&b.h.lmp[k], true, 0u, 0u);
        b.pump();
        CHECK(b.both(0) && b.told[k].back() == 0u, "music that begins before the answer ends it at once");
        btc_lmp_sniff_work(&b.h.lmp[k], false, 0u, 0u);
        btc_lmp_set_sniff(&b.h.lmp[k], true, 0u, 800u);
        b.tick(100);
        CHECK(b.both(0), "not asked for any more");
    }
    { /* both ask at the same time: the central's request goes on */
        SnBench b;
        b.par[0].t = 0u;
        btc_lmp_set_sniff(&b.h.lmp[0], true, 1u, 400u);
        btc_lmp_set_sniff(&b.h.lmp[1], true, 1u, 600u);
        btc_lmp_on_tick(&b.h.lmp[0]);
        btc_lmp_on_tick(&b.h.lmp[1]);
        b.pump();
        CHECK(b.both(2) && b.same() && b.par[0].t == 600u && b.told[0] == T{ 600u } && b.told[1] == T{ 600u } && b.wrong == 0,
              "a collision ends with the central's parameters on both sides");
    }
    for (int k = 0; k < 2; k++) { /* a peer written from the specification */
        const uint8_t tid = k == 0 ? 0u : 1u; /* of what it begins */
        SnBench b;
        auto ans = [&](const V &p) { b.h.wire.clear(); b.in(k, p); return vc_last(b.h, k); };
        const uint8_t no = (uint8_t)(4u << 1 | tid), yes = (uint8_t)(3u << 1 | tid);
        for (const V &bad : { sn_req(tid, 0u, 0u, 4u, 1u), sn_req(tid, 0u, 401u, 4u, 1u), sn_req(tid, 3u, 400u, 4u, 1u),
                              sn_req(tid, 400u, 400u, 4u, 1u), sn_req(tid, 0u, 400u, 0u, 1u) }) {
            CHECK(ans(bad) == (V{ no, 23u, 0x1Eu }), "parameters that make no sense");
        }
        V cut = sn_req(tid, 0u, 400u, 4u, 1u);
        cut.pop_back();
        CHECK(ans(cut) == (V{ no, 23u, 0x1Eu }) && b.told[k].empty(), "a request without its last byte");
        CHECK(ans({ (uint8_t)(24u << 1 | tid) }) == (V{ yes, 24u }) && b.told[k].empty(), "Active mode already: nothing to do");
        /* 5 s of supervision: 1332 slots are six meetings */
        CHECK(ans(sn_req(tid, 1400u, 2048u, 4u, 1u)) == sn_req(tid, 1400u % 1332u, 1332u, 4u, 1u, 2u), "too long: shorter?");
        CHECK(ans(sn_req(tid, 0u, 2048u, 4u, 1u)) == sn_req(tid, 0u, 1332u, 4u, 1u, 2u), "still too long: asked once more");
        CHECK(ans(sn_req(tid, 0u, 2048u, 4u, 1u)) == (V{ no, 23u, 0x20u }) && b.mode[k] == 0, "then refused");
        CHECK(ans(sn_req(tid, 0u, 4u, 2u, 0u)) == sn_req(tid, 0u, 12u, 2u, 0u, 2u), "too short: longer?");
        CHECK(ans({ yes, 23u }).empty(), "taken");
        b.pump();
        CHECK(b.mode[k] == 2 && b.told[k] == T{ 12u } && b.par[k].t == 12u, "with our parameters");
        CHECK(ans({ (uint8_t)(24u << 1 | tid) }) == (V{ yes, 24u }), "left on request");
        CHECK(k == 1 ? b.mode[k] == 1 && b.due[k] == 0 : b.mode[k] == 0, "the peripheral at once, the central when that is heard");
        b.pump();
        CHECK(b.mode[k] == 0 && b.told[k].back() == 0u, "Active mode");
        CHECK(ans(sn_req(tid, 6u, 400u, 4u, 1u, 0x02u)) == (V{ yes, 23u }), "a request as it should be");
        CHECK(b.due[k] == 2 && b.par[k].d == 6u && b.par[k].t == 400u && b.par[k].flags == 2u && b.par[k].attempt == 4u &&
              b.par[k].timeout == 1u, "taken as it is");
        CHECK(b.wrong == 0, "the central's order");
        btc_lmp_link_ended(&b.h.lmp[k]);
        CHECK(b.told[k].back() == 0u && btc_lmp_sniff_slots(&b.h.lmp[k]) == 0u, "the link ends in Sniff mode");
    }
    { /* a peer that says no, says nothing, or never answers LMP_unsniff_req */
        SnBench b(true, true, 1u, 0u);
        int asked = 0;
        std::vector<int> at;
        auto run = [&](int ticks, const V &answer) {
            for (int i = 0; i < ticks; i++) {
                b.h.wire.clear();
                btc_lmp_on_tick(&b.h.lmp[0]);
                if (!b.h.wire.empty() && b.h.wire.back().second[0] == (23u << 1 | 1u)) {
                    asked++;
                    at.push_back(i);
                    if (!answer.empty()) {
                        b.in(0, answer);
                    }
                }
            }
        };
        run(150, { 4u << 1 | 1u, 23u, 0x0Cu });
        CHECK(at == (std::vector<int>{ 0, 20, 60, 140 }), "asked again after 10, 20 and 40 s");
        asked = 0;
        run(3000, { 4u << 1 | 1u, 23u, 0x1Au });
        CHECK(asked == 1 && b.told[0].empty(), "never again after \"unsupported\"");
        SnBench e(true, true, 1u, 0u);
        const V no = { 4u << 1 | 1u, 23u, 0x0Cu }, yes = { 3u << 1 | 1u, 23u };
        for (int i = 0; i < 3; i++) {
            btc_lmp_on_tick(&e.h.lmp[0]);
            e.in(0, { 3u << 1, 23u });
            e.in(0, { 4u << 1, 23u, 0x0Cu });
            CHECK(e.h.lmp[0].sn_state == BTC_SN_ASKED && e.told[0].empty(), "an answer with the central's TID is not ours");
            e.in(0, i == 1 ? yes : no);
            if (i == 1) {
                CHECK(e.told[0] == T{ 800u }, "taken at the second try");
                e.in(0, { 24u << 1 });
                e.told[0].clear();
            } else {
                CHECK(e.h.lmp[0].sn_pause == 20u, "a refusal after that counts as the first again");
                e.h.lmp[0].sn_pause = 0u;
            }
        }
        SnBench c(true, true, 0u, 1u);
        c.deaf[0] = true;
        c.tick(1);
        CHECK(c.mode[1] == 1 && c.mode[0] == 2, "the central waits for the answer");
        c.tick(58);
        CHECK(c.mode[1] == 1, "for 30 s");
        c.tick(2);
        CHECK(c.mode[1] == 0 && c.told[1].empty(), "and goes on in Active mode");
        SnBench d(true, true, 0u, 1u);
        d.tick(1);
        d.deaf[0] = true;
        CHECK(d.both(2) && btc_lmp_sniff_leave(&d.h.lmp[1]), "leaving");
        d.pump();
        btc_lmp_set_sniff(&d.h.lmp[1], true, 0u, 800u);
        d.tick(61);
        CHECK(d.mode[1] == 0 && d.told[1] == (T{ 800u, 0u }), "is over after 30 s, answered or not");
    }
    for (int k = 0; k < 2; k++) { /* a call begins in Sniff mode: Active mode first, then its slots */
        for (int types = 1; types <= 2; types++) {
            SnBench b(true, true, k == 0 ? 1u : 0u, k == 1 ? 1u : 0u);
            b.tick(1);
            btc_lmp_set_sniff(&b.h.lmp[k], true, 0u, 800u);
            CHECK(b.both(2), "idle");
            CHECK(btc_lmp_sync_open2(&b.h.lmp[k], (uint8_t)types, 2u), "a call");
            b.pump();
            CHECK(b.h.adds[0] == 1 && b.h.adds[1] == 1 && b.h.outcomes[k] == 1 && b.h.status[k] == 0u, "it is up");
            b.tick(2);
            CHECK(b.both(0) && b.wrong == 0 && b.told[0] == (T{ 800u, 0u }) && b.told[1] == (T{ 800u, 0u }), "in Active mode");
            b.in(k, sn_req(k == 0 ? 0u : 1u, 0u, 400u, 4u, 1u));
            CHECK(vc_last(b.h, k) == (V{ (uint8_t)(4u << 1 | (k == 0 ? 0u : 1u)), 23u, 0x0Cu }), "no Sniff mode during a call");
            b.h.wire.clear();
            b.par[k].t = 0u;
            btc_lmp_set_sniff(&b.h.lmp[k], true, 1u, 800u);
            b.tick(30);
            CHECK(b.both(0) && b.par[k].t == 0u, "nor asked for");
        }
    }
    { /* a central that opens a call in Sniff mode: its slots are its own business, but the ACL needs Active mode */
        SnBench b(true, true, 0u, 1u);
        b.tick(1);
        b.h.wire.clear();
        b.in(0, { 43u << 1, 1u, 0u, 0u, 6u, 2u, 2u }); /* SCO, HV3, CVSD */
        CHECK(b.both(2) && b.h.adds[0] == 1 && b.h.wire.size() == 2u && b.h.wire[0].second == (V{ 3u << 1, 43u }), "the call");
        CHECK(b.h.wire[1].second == (V{ 24u << 1 | 1u }), "then LMP_unsniff_req at once");
        b.pump();
        CHECK(b.both(0), "Active mode");
    }
    { /* the peripheral asks for two while we, the central, leave Sniff mode: one waits, the other is refused */
        for (int esco = 0; esco < 2; esco++) {
            SnBench b(true, true, 0u, 1u);
            b.tick(1);
            b.h.wire.clear();
            const V one = { 43u << 1 | 1u, 1u, 0u, 0u, 6u, 2u, 2u };
            const V two = { 127u << 1 | 1u, 12u, 0u, 1u, 0u, 0u, 6u, 0u, 7u, 7u, 30u, 0u, 30u, 0u, 2u, 0u };
            b.in(1, one);
            CHECK(b.h.adds[1] == 0 && b.h.wire.size() == 1u && vc_last(b.h, 1) == (V{ 24u << 1 }), "Active mode first");
            b.in(1, esco ? two : one);
            CHECK(b.h.adds[1] == 0 && b.h.wire.size() == 2u, "nor the second in Sniff mode");
            CHECK(vc_last(b.h, 1) == (esco ? V{ 127u << 1 | 1u, 2u, 127u, 12u, 0x2Au } : V{ 4u << 1 | 1u, 43u, 0x2Au }),
                  "one transaction at a time");
        }
    }
    { /* a call asked for while our own request is out, and one that cannot be had after all */
        SnBench b(true, true, 0u, 1u);
        btc_lmp_on_tick(&b.h.lmp[1]);
        CHECK(btc_lmp_sync_open2(&b.h.lmp[1], BTC_SYNC_EV3, 2u), "a call");
        btc_lmp_set_sniff(&b.h.lmp[1], true, 0u, 800u);
        b.pump();
        CHECK(b.both(0) && b.h.outcomes[1] == 1 && b.h.status[1] == 0u && b.wrong == 0, "in Sniff mode for a moment only");
        SnBench c(true, true, 0u, 1u);
        c.tick(1);
        CHECK(c.both(2) && btc_lmp_sync_open2(&c.h.lmp[1], BTC_SYNC_EV3, 2u), "a call");
        btc_lmp_set_voice(&c.h.lmp[1], false);
        c.pump();
        CHECK(c.both(0) && c.h.outcomes[1] == 1 && c.h.status[1] != 0u, "the host hears that it did not work");
    }
    if (SOFTBR_WITH_ROLE_SWITCH != 0) { /* a role switch */
        SnBench b(true, true, 1u, 0u);
        b.tick(1);
        btc_lmp_set_sniff(&b.h.lmp[0], true, 0u, 800u);
        for (int k = 0; k < 2; k++) {
            btc_lmp_set_role_switch(&b.h.lmp[k], true, false);
            b.h.lmp[k].peer_role_switch = true;
            b.h.lmp[k].encrypted = false;
        }
        CHECK(b.both(2) && !btc_lmp_request_switch(&b.h.lmp[0]), "ours not in Sniff mode");
        b.h.wire.clear();
        b.in(1, { 19u << 1 | 1u, 1u, 2u, 3u, 0u });
        CHECK(vc_last(b.h, 1) == (V{ 4u << 1 | 1u, 19u, 0x21u }) && b.switches == 0 && b.both(2), "nor the peer's");
        b.h.wire.clear();
        CHECK(btc_lmp_sniff_leave(&b.h.lmp[1]), "leaving");
        b.in(1, { 19u << 1 | 1u, 1u, 2u, 3u, 0u });
        CHECK(vc_last(b.h, 1) == (V{ 4u << 1 | 1u, 19u, 0x21u }) && b.switches == 0, "nor before Sniff mode is over");
        b.pump();
        b.in(1, { 19u << 1 | 1u, 1u, 2u, 3u, 0u });
        CHECK(b.switches == 1 && b.both(0) && b.wrong == 0, "then it is taken");
    }
    { /* a shorter supervision timeout: as asked for by us, by the peer, and in Sniff mode */
        SnBench b(true, true, 1u, 0u);
        b.in(0, { 55u << 1, 0x80u, 0x0Cu }); /* 3200 slots */
        b.tick(1);
        CHECK(b.both(2) && b.par[1].t == 532u, "six meetings fit into it");
        btc_lmp_set_sniff(&b.h.lmp[0], true, 0u, 800u);
        b.h.wire.clear();
        b.in(0, { 55u << 1, 0xE8u, 0x03u }); /* 1000 */
        CHECK(vc_last(b.h, 0) == (V{ 24u << 1 | 1u }), "at once");
        b.pump();
        CHECK(b.both(0), "Sniff mode ends when two do not");
        b.in(0, { 55u << 1, 0x20u, 0x00u }); /* 32: 5 slots an interval */
        btc_lmp_set_sniff(&b.h.lmp[0], true, 1u, 800u);
        b.par[0].t = 1u;
        b.tick(30);
        CHECK(b.both(0) && b.par[0].t == 1u, "none that is too short");
        b.in(0, sn_req(0u, 0u, 400u, 4u, 1u));
        CHECK(vc_last(b.h, 0) == (V{ 4u << 1, 23u, 0x20u }), "and no counter proposal of 0 slots");
    }
    { /* the next link */
        const uint8_t bd[6] = {0x36, 0x10, 0xAA, 0xBB, 0xCC, 0xDD};
        SnBench b(true, true, 0u, 1u);
        b.tick(1);
        btc_lmp_start(&b.h.lmp[1], bd, BTC_LMP_GOAL_CONNECT);
        CHECK(btc_lmp_sniff_slots(&b.h.lmp[1]) == 0u && b.h.lmp[1].sniff_ok && b.h.lmp[1].sniff_after == 1u &&
              b.h.lmp[1].sniff_t == 800u, "starts in Active mode, with the settings");
        btc_lmp_set_sniff(&b.h.lmp[1], true, 1u, 4u);
        CHECK(b.h.lmp[1].sniff_t == BTC_SNIFF_T_MIN, "an interval that is too short");
        btc_lmp_set_sniff(&b.h.lmp[1], true, 1u, 4001u);
        CHECK(b.h.lmp[1].sniff_t == BTC_SNIFF_T_MAX, "and one that is too long");
    }
    std::printf("PASS: LMP Sniff mode (either side, counter proposals, a collision, refusals, silence, music, calls, a role "
                "switch, a short supervision timeout)\n");
    return 0;
}

/* Local change: pairing with the user (btc_lmp_set_confirm): numeric comparison, a plain yes, passkey entry against a
 * peer with keys only (written here from the specification, not with the module), and peers that break the order. */
struct PairUser {
    std::vector<std::array<uint32_t, 3>> asked; /* what, number, ok */
    bool    lk = false, done = false, ok = false;
    uint8_t key[16] = {};
    uint8_t err = 0;
};
struct PairSideCtx {
    std::deque<LmpPkt> *wire;
    btc_lmp_t          *self;
    bool                central;
    PairUser            u;
    uint32_t            prng;
};
static void ps_send(void *ctx, const uint8_t *pdu, uint8_t len)
{
    auto *s = static_cast<PairSideCtx *>(ctx);
    s->wire->push_back({ s->central, std::vector<uint8_t>(pdu, pdu + len) });
}
static void ps_enc(void *ctx, const uint8_t en_rand[16], const uint8_t kc[16])
{
    (void)kc;
    uint8_t p[17] = { (uint8_t)(17u << 1) };
    std::memcpy(&p[1], en_rand, 16u);
    ps_send(ctx, p, 17u);
}
static void ps_periph_enc(void *ctx, bool on, const uint8_t kc[16])
{
    (void)kc;
    btc_lmp_on_encryption_state(static_cast<PairSideCtx *>(ctx)->self, 0x00u, on);
}
static void ps_rand(void *ctx, uint8_t *out, size_t len)
{
    auto *s = static_cast<PairSideCtx *>(ctx);
    for (size_t i = 0; i < len; i++) {
        s->prng = s->prng * 1103515245u + 12345u;
        out[i]  = (uint8_t)(s->prng >> 16);
    }
}
static void ps_key(void *ctx, const uint8_t bd[6], const uint8_t lk[16])
{
    (void)bd;
    auto *s = static_cast<PairSideCtx *>(ctx);
    s->u.lk = true;
    std::memcpy(s->u.key, lk, 16u);
}
static void ps_done(void *ctx, bool ok, uint8_t err)
{
    auto *s = static_cast<PairSideCtx *>(ctx);
    s->u.done = true;
    s->u.ok   = ok;
    s->u.err  = err;
}
static void ps_pairing(void *ctx, uint8_t what, uint32_t number, bool ok)
{
    static_cast<PairSideCtx *>(ctx)->u.asked.push_back({ what, number, ok ? 1u : 0u });
}

static const uint8_t kPairA[6] = { 0x36, 0x10, 0xAA, 0xBB, 0xCC, 0xDD };
static const uint8_t kPairB[6] = { 0x99, 0x88, 0x77, 0x66, 0x55, 0x44 };

struct PairBench {
    std::deque<LmpPkt> wire;
    btc_lmp_t          a = {}, b = {}; /* a: the central, connects; b: the peripheral */
    PairSideCtx        ca, cb;
    bool               b_has_ssp = true;
    bool               meet = false; /* the peripheral asks for a pairing just as the central does */
    std::vector<uint8_t> met;        /* the central's answer to that */
    PairBench(uint8_t confirm_a, uint8_t confirm_b, uint32_t seed)
        : ca{ &wire, &a, true, {}, seed }, cb{ &wire, &b, false, {}, seed ^ 0xA5A5A5A5u }
    {
        for (PairSideCtx *s : { &ca, &cb }) {
            btc_lmp_ops_t o = {};
            o.ctx = s;
            o.send_lmp = ps_send;
            o.start_encryption = ps_enc;
            o.random_bytes = ps_rand;
            o.on_link_key = ps_key;
            o.on_setup_done = ps_done;
            o.on_pairing = ps_pairing;
            if (!s->central) {
                o.peripheral_encryption = ps_periph_enc;
            }
            btc_lmp_init(s->self, &o, s->central ? kPairA : kPairB, s->central ? "A" : "B", "0000");
        }
        btc_lmp_set_confirm(&a, confirm_a);
        btc_lmp_set_confirm(&b, confirm_b);
    }
    void start()
    {
        btc_lmp_start_peripheral(&b, kPairA);
        btc_lmp_start(&a, kPairB, BTC_LMP_GOAL_CONNECT);
        pump();
    }
    void pump()
    {
        for (int guard = 0; (!wire.empty() || time_goes_on(&a, &b)) && guard < 2000; guard++) {
            if (wire.empty()) continue;
            LmpPkt p = std::move(wire.front());
            wire.pop_front();
            if (!p.from_master && !b_has_ssp && (p.bytes[0] >> 1) == 40u && p.bytes.size() >= 9u) {
                p.bytes[7] = p.bytes[8] = 0u; /* a device from before 2.1 */
            }
            if (!p.from_master && p.bytes.size() >= 2u && (p.bytes[0] >> 1) == 3u && p.bytes[1] == 17u) {
                btc_lmp_on_encryption_state(&a, 0x00u, true);
            }
            if (meet && p.from_master && p.bytes.size() == 5u && (p.bytes[0] >> 1) == 127u && p.bytes[1] == 25u) {
                const uint8_t its[5] = { (uint8_t)(127u << 1 | 1u), 25u, 1u, 0u, 0x05u };
                meet = false;
                btc_lmp_on_pdu(&a, its, 5u);
                met = wire.empty() ? std::vector<uint8_t>{} : wire.back().bytes;
            }
            btc_lmp_on_pdu(p.from_master ? &b : &a, p.bytes.data(), (uint8_t)p.bytes.size());
        }
    }
    bool paired() const
    {
        return ca.u.lk && cb.u.lk && std::memcmp(ca.u.key, cb.u.key, 16) == 0 && a.encrypted && b.encrypted && ca.u.ok &&
               cb.u.ok;
    }
    bool failed() const { return !ca.u.lk && !cb.u.lk && !a.encrypted && !b.encrypted; }
};
static bool last_is(const PairUser &u, size_t n, uint32_t what, uint32_t ok)
{
    return u.asked.size() == n && u.asked.back()[0] == what && u.asked.back()[2] == ok;
}

static int test_pairing_with_the_user(void)
{
    enum { NONE = BTC_CONFIRM_NONE, ASK = BTC_CONFIRM_ASK, DISPLAY = BTC_CONFIRM_DISPLAY };
    /* two displays: the same number on both, the key only after both have said yes, whoever is first */
    uint32_t numbers[4] = {};
    for (int i = 0; i < 4; i++) {
        PairBench h(DISPLAY, DISPLAY, 77u + (uint32_t)i);
        h.start();
        CHECK(last_is(h.ca.u, 1u, BTC_PAIR_COMPARE, 0u) && last_is(h.cb.u, 1u, BTC_PAIR_COMPARE, 0u), "both are asked");
        numbers[i] = h.ca.u.asked[0][1];
        CHECK(numbers[i] == h.cb.u.asked[0][1] && numbers[i] < 1000000u, "both see the same six digits");
        CHECK(btc_lmp_pairing_waits(&h.a) && btc_lmp_pairing_waits(&h.b), "the host has to be patient");
        btc_lmp_t *first = (i & 1) ? &h.a : &h.b, *second = (i & 1) ? &h.b : &h.a;
        CHECK(btc_lmp_confirm(first, true), "one yes");
        h.pump();
        CHECK(h.failed() && !h.ca.u.done && !h.cb.u.done, "one yes is not enough");
        CHECK(!btc_lmp_confirm(first, true) && !btc_lmp_confirm(first, false), "answered already");
        CHECK(btc_lmp_confirm(second, true), "the other yes");
        h.pump();
        CHECK(h.paired(), "paired after two");
        CHECK(last_is(h.ca.u, 2u, BTC_PAIR_DONE, 1u) && last_is(h.cb.u, 2u, BTC_PAIR_DONE, 1u), "both hear that it is over");
        CHECK(!btc_lmp_confirm(&h.a, false) && !btc_lmp_pairing_waits(&h.a), "and nothing more is asked");
        static const uint8_t kNone[48] = {};
        for (const btc_lmp_t *l : { &h.a, &h.b }) {
            CHECK(!std::memcmp(l->priv_d_le, kNone, 24) && !std::memcmp(l->dhkey_le, kNone, 24), "no secret is left of it");
        }
        CHECK(h.a.local_iocap[2] == 0x05u, "general bonding, against a man in the middle");
        /* a key from before: no questions */
        h.ca.u = {};
        h.cb.u = {};
        h.start();
        CHECK(h.a.encrypted && h.b.encrypted && h.ca.u.asked.empty() && h.cb.u.asked.empty(), "bonded: not asked again");
    }
    CHECK(numbers[0] != numbers[1] && numbers[1] != numbers[2] && numbers[2] != numbers[3], "a number for each pairing");

    /* a no: from the one that connects, from the other before and after the first one's yes, and no answer at all */
    for (int i = 0; i < 5; i++) {
        PairBench h(DISPLAY, DISPLAY, 200u + (uint32_t)i);
        h.start();
        switch (i) {
        case 0: btc_lmp_confirm(&h.a, false); h.pump(); break;
        case 1: btc_lmp_confirm(&h.b, false); h.pump();
            CHECK(last_is(h.cb.u, 2u, BTC_PAIR_DONE, 0u) && !btc_lmp_pairing_waits(&h.b), "off the display at once");
            CHECK(!h.cb.u.done && h.b.ssp_active, "the peripheral's no waits for the central's check");
            btc_lmp_confirm(&h.a, true); h.pump(); break;
        case 2: btc_lmp_confirm(&h.a, true); h.pump(); btc_lmp_confirm(&h.b, false); h.pump(); break;
        case 3:
            for (unsigned t = 0; t + 1u < BTC_LMP_PAIR_TICKS; t++) { btc_lmp_on_tick(&h.a); }
            h.pump();
            CHECK(!h.ca.u.done, "time to think");
            btc_lmp_on_tick(&h.a); h.pump(); break;
        default: /* the peripheral says no, the central never says anything: over all the same */
            btc_lmp_confirm(&h.b, false);
            for (unsigned t = 0; t < BTC_LMP_PAIR_TICKS; t++) { btc_lmp_on_tick(&h.b); }
            h.wire.clear();
            btc_lmp_link_ended(&h.a);
            break;
        }
        CHECK(h.failed(), "a no: no key");
        CHECK(last_is(h.ca.u, 2u, BTC_PAIR_DONE, 0u) && last_is(h.cb.u, 2u, BTC_PAIR_DONE, 0u), "both hear that it failed");
        CHECK(h.cb.u.done && !h.cb.u.ok && btc_lmp_link_useless(&h.b), "the peripheral's setup is over");
        CHECK(i == 4 || (h.ca.u.done && !h.ca.u.ok && h.ca.u.err == 0x05u), "the central's as well");
        CHECK(!h.a.ssp_active && !h.b.ssp_active, "no pairing left");
    }

    /* who is asked when one of them has no display: only the one the other came to */
    static const struct { uint8_t a, b; int asks_a, asks_b; } kWho[] = {
        { NONE, NONE, 0, 0 }, { DISPLAY, NONE, 0, 0 }, { ASK, NONE, 0, 0 }, { NONE, ASK, 0, 1 },
        { NONE, DISPLAY, 0, 1 }, { ASK, ASK, 0, 1 }, { DISPLAY, ASK, 0, 1 }, { ASK, DISPLAY, 0, 1 },
    };
    for (const auto &w : kWho) {
        for (int yes = 0; yes < 2; yes++) {
            PairBench h(w.a, w.b, 300u);
            h.start();
            CHECK((int)h.ca.u.asked.size() == w.asks_a && (int)h.cb.u.asked.size() == w.asks_b, "who is asked");
            if (w.asks_b) {
                CHECK(h.cb.u.asked[0][0] == BTC_PAIR_ASK && h.failed(), "a plain question, and nothing before it");
                btc_lmp_confirm(&h.b, yes != 0);
                h.pump();
            }
            CHECK((!w.asks_b || yes) ? h.paired() : h.failed(), "as the user said");
        }
    }

    /* a PIN, from a central that says the peripheral is from before 2.1: the same question */
    for (int yes = 0; yes < 2; yes++) {
        PairBench h(NONE, DISPLAY, 400u);
        h.b_has_ssp = false;
        h.start();
        CHECK(h.cb.u.asked.size() == 1u && h.cb.u.asked[0][0] == BTC_PAIR_ASK && h.failed(), "a PIN: asked first");
        CHECK(btc_lmp_pairing_waits(&h.b), "the PIN waits");
        btc_lmp_confirm(&h.b, yes != 0);
        h.pump();
        CHECK(yes ? h.paired() : h.failed() && btc_lmp_link_useless(&h.b), "the PIN as the user said");
        CHECK(last_is(h.cb.u, 2u, BTC_PAIR_DONE, (uint32_t)yes), "the question about the PIN is over");
    }

    /* nor does a second request get past the question, or start another pairing after the no */
    {
        PairBench h(DISPLAY, DISPLAY, 450u);
        h.start();
        const uint32_t number = h.b.passkey;
        auto ask = [&](btc_lmp_t &l, uint8_t tid, uint8_t cap) {
            const uint8_t p[5] = { (uint8_t)(127u << 1 | tid), 25u, cap, 0u, 0x03u };
            h.wire.clear();
            btc_lmp_on_pdu(&l, p, 5u);
            const std::vector<uint8_t> r = h.wire.empty() ? std::vector<uint8_t>{} : h.wire.back().bytes;
            h.wire.clear();
            return r.size() == 5u && r[1] == 2u && r[2] == 127u && r[3] == 25u ? r[4] : (uint8_t)0u;
        };
        CHECK(ask(h.b, 0u, 3u) == 0x24u && ask(h.a, 1u, 3u) == 0x24u, "not in the middle of one");
        CHECK(h.cb.u.asked.size() == 1u && h.b.passkey == number && h.b.pair_prompt != 0u, "the question stands");
        btc_lmp_set_pairable(&h.b, false);
        CHECK(ask(h.b, 0u, 3u) == 0x18u, "nor when it may not pair any more");
        btc_lmp_set_pairable(&h.b, true);
        const uint8_t key[3] = { (uint8_t)(127u << 1), 30u, 1u };
        for (unsigned t = 0; t < BTC_LMP_PAIR_TICKS; t++) {
            CHECK(!h.cb.u.done, "time to think");
            btc_lmp_on_pdu(&h.b, key, 3u); /* LMP_keypress_notification: there are no keys to press */
            btc_lmp_on_tick(&h.b);
        }
        btc_lmp_confirm(&h.a, true);
        h.pump();
        CHECK(h.failed() && h.cb.u.done && last_is(h.cb.u, 2u, BTC_PAIR_DONE, 0u), "no more than that");
        CHECK(ask(h.b, 0u, 3u) == 0x18u && h.cb.u.asked.size() == 2u, "one that failed is not tried again");

        PairBench c(DISPLAY, DISPLAY, 452u);
        c.meet = true;
        c.start();
        CHECK(c.met == std::vector<uint8_t>({ 127u << 1 | 1u, 2u, 127u, 25u, 0x23u }), "both at once: the central's goes on");
        CHECK(c.ca.u.asked.size() == 1u && c.cb.u.asked.size() == 1u && c.a.passkey == c.b.passkey, "and is the only one");
        CHECK(btc_lmp_confirm(&c.a, true) && btc_lmp_confirm(&c.b, true), "both say yes");
        c.pump();
        CHECK(c.paired(), "paired");

        PairBench g(DISPLAY, DISPLAY, 451u);
        btc_lmp_start_peripheral(&g.b, kPairA);
        auto ask_g = [&](uint8_t cap) {
            const uint8_t p[5] = { 127u << 1, 25u, cap, 0u, 0x03u };
            g.wire.clear();
            btc_lmp_on_pdu(&g.b, p, 5u);
            return g.wire.empty() ? std::vector<uint8_t>{} : g.wire.back().bytes;
        };
        CHECK(ask_g(4u) == (std::vector<uint8_t>{ 127u << 1, 2u, 127u, 25u, 0x1Eu }) && !g.b.ssp_active, "no such capability");
        g.b.ssp_active = g.b.ssp_we_initiated = true; /* our own request meets the central's */
        CHECK(ask_g(1u)[1] == 26u && g.b.ssp_active && !g.b.ssp_we_initiated, "ours gives way");
        CHECK(ask_g(1u) == (std::vector<uint8_t>{ 127u << 1, 2u, 127u, 25u, 0x24u }), "once");
    }

    /* the easy way round it: a PIN from a device that can do better, or has not said that it cannot */
    {
        const uint8_t rand0[17] = { 8u << 1 }, rand1[17] = { 8u << 1 | 1u };
        auto taken = [](PairBench &h, btc_lmp_t &l, const uint8_t *p) {
            h.wire.clear();
            btc_lmp_on_pdu(&l, p, 17u);
            const auto &r = h.wire.back().bytes;
            return h.wire.size() == 1u && (r[0] >> 1) == 3u && r[1] == 8u ? 0u : (r[0] >> 1) == 4u && r[1] == 8u ? r[2] : 0xFFu;
        };
        PairBench h(DISPLAY, NONE, 460u);
        btc_lmp_start_peripheral(&h.b, kPairA);
        btc_lmp_start(&h.a, kPairB, BTC_LMP_GOAL_CONNECT);
        CHECK(taken(h, h.a, rand1) == 0x24u, "a link we opened: not before its features");
        h.a.peer_feat_rcvd = h.a.peer_ssp_ctrl = true;
        CHECK(taken(h, h.a, rand1) == 0x24u, "nor before its extended ones");
        h.a.peer_ext_feat_rcvd = h.a.peer_ssp_host = true;
        CHECK(taken(h, h.a, rand1) == 0x24u, "nor with simple pairing");
        h.a.peer_ssp_host = false;
        CHECK(taken(h, h.a, rand1) == 0u, "one from before 2.1");
        CHECK(taken(h, h.b, rand0) == 0u, "one that comes to us and says nothing");
        PairBench g(NONE, NONE, 461u);
        btc_lmp_start_peripheral(&g.b, kPairA);
        g.b.peer_feat_rcvd = g.b.peer_ssp_ctrl = g.b.peer_ext_feat_rcvd = g.b.peer_ssp_host = true;
        CHECK(taken(g, g.b, rand0) == 0x24u, "or says that it can");
        PairBench f(DISPLAY, DISPLAY, 462u);
        f.start();
        f.b.peer_ssp_host = f.a.peer_ssp_host = false;
        CHECK(taken(f, f.b, rand0) == 0x24u && taken(f, f.a, rand1) == 0x24u, "nor in the middle of the other kind");
        CHECK(f.b.pair_prompt != 0u && f.b.ssp_active && !f.b.legacy_active, "whose question stands");
    }

    /* an answer that makes no sense; and a pairing that fails leaves no secrets */
    {
        PairBench h(DISPLAY, DISPLAY, 470u);
        btc_lmp_start_peripheral(&h.b, kPairA);
        btc_lmp_start(&h.a, kPairB, BTC_LMP_GOAL_CONNECT);
        for (int i = 0; i < 2000 && !h.wire.empty(); i++) {
            LmpPkt p = std::move(h.wire.front());
            h.wire.pop_front();
            if (!p.from_master && (p.bytes[0] >> 1) == 127u && p.bytes[1] == 26u) {
                p.bytes[2] = 0x04u;
            }
            btc_lmp_on_pdu(p.from_master ? &h.b : &h.a, p.bytes.data(), (uint8_t)p.bytes.size());
        }
        CHECK(h.ca.u.done && !h.ca.u.ok && h.ca.u.err == 0x1Eu && h.ca.u.asked.empty() && h.failed(), "no such capability");
        PairBench g(DISPLAY, DISPLAY, 471u);
        g.start();
        static const uint8_t kNone[24] = {};
        CHECK(std::memcmp(g.a.dhkey_le, kNone, 24) != 0 && std::memcmp(g.b.priv_d_le, kNone, 24) != 0, "secrets");
        btc_lmp_confirm(&g.a, false);
        g.pump();
        for (const btc_lmp_t *l : { &g.a, &g.b }) {
            CHECK(!std::memcmp(l->priv_d_le, kNone, 24) && !std::memcmp(l->dhkey_le, kNone, 24) && l->passkey == 0u, "gone");
        }
    }

    /* the link goes while the question is out */
    {
        PairBench h(DISPLAY, DISPLAY, 500u);
        h.start();
        btc_lmp_link_ended(&h.a);
        btc_lmp_start_peripheral(&h.b, kPairA);
        CHECK(last_is(h.ca.u, 2u, BTC_PAIR_DONE, 0u) && last_is(h.cb.u, 2u, BTC_PAIR_DONE, 0u), "off the display");
        CHECK(!btc_lmp_confirm(&h.a, true) && !btc_lmp_confirm(&h.b, true), "a late answer is for nothing");
        static const uint8_t kNone[24] = {};
        CHECK(!std::memcmp(h.a.priv_d_le, kNone, 24) && !std::memcmp(h.a.dhkey_le, kNone, 24), "nor is a secret left");
        PairBench g(NONE, NONE, 501u);
        g.start();
        CHECK(g.paired() && std::memcmp(g.a.last_kc_prime, kNone, 16) != 0, "encrypted");
        btc_lmp_link_ended(&g.a);
        CHECK(!std::memcmp(g.a.last_kc_prime, kNone, 16) && !std::memcmp(g.a.latest_aco, kNone, 12) && !g.a.has_aco, "keys gone");
    }
    std::printf("PASS: pairing with the user's yes (numeric comparison, plain question, PIN)\n");
    return 0;
}

/* A peer with keys and no display, by the text of Vol 2 Part C 4.2.7 and Part H 7.7. `typed`: the number its user enters.
 * Or, with `shows`, one with a display: `typed` is on it. */
struct KeyboardPeer {
    btc_lmp_t *l;
    std::deque<LmpPkt> *wire;
    bool     central, initiator;
    uint32_t typed = 0u;
    uint8_t  d[24], pk[48], their_pk[48] = {}, dh[24], n[16] = {}, their_n[16] = {}, their_c[16] = {};
    uint8_t  their_cap[3] = {}, cap[3] = { 0x02u, 0x00u, 0x03u };
    unsigned got_pk = 0u, sent_pk = 0u, round = 0u, seq = 1u;
    bool     key = false, refused = false, waiting = false, bad = false;
    bool     cheats = false; /* takes whatever we commit to, to get as far as it can without the number */
    bool     shows  = false;
    unsigned commits = 0u;   /* of ours */
    std::vector<uint8_t> keys; /* LMP_keypress_notification */
    uint8_t  lk[16] = {};
    const uint8_t *me() const { return central ? kPairA : kPairB; }
    const uint8_t *them() const { return central ? kPairB : kPairA; }
    KeyboardPeer(btc_lmp_t *lmp, std::deque<LmpPkt> *w, bool is_central, bool starts)
        : l(lmp), wire(w), central(is_central), initiator(starts)
    {
        uint8_t seed[24];
        for (int i = 0; i < 24; i++) { seed[i] = (uint8_t)(i * 7 + 3); }
        btc_p192_gen_keypair(seed, d, pk);
    }
    void tx(std::vector<uint8_t> p)
    {
        p[0] = (uint8_t)((p[0] << 1) | (central ? 0u : 1u));
        btc_lmp_on_pdu(l, p.data(), (uint8_t)p.size());
    }
    void tx16(uint8_t op, const uint8_t *v)
    {
        std::vector<uint8_t> p(17, op);
        std::memcpy(&p[1], v, 16u);
        tx(p);
    }
    uint8_t z() const { return (uint8_t)(0x80u | ((typed >> round) & 1u)); }
    void commit()
    {
        for (auto &x : n) { x = (uint8_t)(seq * 31u + round * 5u); seq++; }
        uint8_t c[16];
        br_ssp_f1(pk, their_pk, 24u, n, z(), c);
        tx16(63u, c);
    }
    void check()
    {
        uint8_t r[16] = {}, e[16];
        for (int i = 0; i < 4; i++) { r[i] = (uint8_t)(typed >> (8 * i)); }
        br_ssp_f3(dh, 24u, n, their_n, r, cap, me(), them(), e);
        tx16(65u, e);
    }
    void chunk() { tx16(62u, &pk[16u * sent_pk++]); }
    void wait() { if (shows) { commit(); } else { waiting = true; } }
    void enter(uint32_t number) /* the user has typed it */
    {
        typed = number;
        waiting = false;
        if (initiator || their_c[0] || their_c[1] || their_c[2]) { commit(); }
        run();
    }
    void run()
    {
        for (int guard = 0; !wire->empty() && guard < 2000; guard++) {
            LmpPkt p = std::move(wire->front());
            wire->pop_front();
            on(p.bytes);
        }
    }
    void on(const std::vector<uint8_t> &p)
    {
        const uint8_t op = (uint8_t)(p[0] >> 1);
        if (op == 127u && p[1] == 25u) { std::memcpy(their_cap, &p[2], 3u); tx({ 127u, 26u, cap[0], cap[1], cap[2] }); return; }
        if (op == 127u && p[1] == 26u) { std::memcpy(their_cap, &p[2], 3u); tx({ 61u, 1u, 1u, 48u }); return; }
        if (op == 127u && p[1] == 28u) { refused = true; return; }
        if (op == 127u && p[1] == 30u) { keys.push_back(p[2]); return; }
        if (op == 61u) { got_pk = 0u; tx({ 3u, 61u }); return; }
        if (op == 62u) {
            std::memcpy(&their_pk[16u * got_pk++], &p[1], 16u);
            const bool all = got_pk == 3u;
            if (all) { bad |= !btc_p192_compute_dhkey(d, their_pk, dh); }
            tx({ 3u, 62u });
            if (all && !initiator) { tx({ 61u, 1u, 1u, 48u }); }
            if (all && initiator) { wait(); }
            return;
        }
        if (op == 63u) { std::memcpy(their_c, &p[1], 16u); commits++;
            bad |= (p[0] & 1u) != (initiator == central ? 0u : 1u); /* both belong to the initiator's transaction */
            if (initiator) { tx16(64u, n); } else if (round == 0u) { wait(); } else { commit(); }
            return; }
        if (op == 64u) {
            uint8_t c[16];
            std::memcpy(their_n, &p[1], 16u);
            br_ssp_f1(their_pk, pk, 24u, their_n, z(), c);
            if (std::memcmp(c, their_c, 16) != 0 && !cheats) { refused = true; tx({ 4u, 64u, 5u }); return; }
            if (!initiator) { tx({ 3u, 64u }); tx16(64u, n); return; } /* the round is over with its LMP_accepted */
            round++;
            tx({ 3u, 64u });
            if (round < 20u) { commit(); } else { check(); }
            return;
        }
        if (op == 65u) {
            uint8_t r[16] = {}, e[16];
            for (int i = 0; i < 4; i++) { r[i] = (uint8_t)(typed >> (8 * i)); }
            br_ssp_f3(dh, 24u, their_n, n, r, their_cap, them(), me(), e);
            if (std::memcmp(e, &p[1], 16) != 0) { bad = true; tx({ 4u, 65u, 5u }); return; }
            const uint8_t *na = initiator ? n : their_n, *nb = initiator ? their_n : n;
            br_ssp_f2(dh, 24u, na, nb, initiator ? me() : them(), initiator ? them() : me(), lk);
            key = true;
            tx({ 3u, 65u });
            if (!initiator) { check(); }
            return;
        }
        if (op == 3u) {
            if (p[1] == 61u || (p[1] == 62u && sent_pk < 3u)) { chunk(); }
            if (p[1] == 64u && !initiator) { round++; }
            return;
        }
        if (op == 4u && p[1] >= 61u && p[1] <= 65u) { refused = true; }
    }
};

static int test_pairing_with_a_keyboard(void)
{
    for (int turn = 0; turn < 10; turn++) {
        const bool we_start = (turn & 1) != 0, right = (turn & 2) == 0 && turn < 8, cancel = (turn & 4) != 0;
        std::deque<LmpPkt> wire;
        btc_lmp_t l = {};
        PairSideCtx c{ &wire, &l, we_start, {}, 900u + (uint32_t)turn };
        btc_lmp_ops_t o = {};
        o.ctx = &c;
        o.send_lmp = ps_send;
        o.random_bytes = ps_rand;
        o.on_link_key = ps_key;
        o.on_setup_done = ps_done;
        o.on_pairing = ps_pairing;
        btc_lmp_init(&l, &o, we_start ? kPairA : kPairB, "D", "0000");
        btc_lmp_set_confirm(&l, BTC_CONFIRM_DISPLAY);
        KeyboardPeer k(&l, &wire, !we_start, !we_start);
        k.cheats = turn >= 8;
        if (we_start) {
            btc_lmp_start(&l, kPairB, BTC_LMP_GOAL_CONNECT);
            wire.clear();
            l.peer_ssp_ctrl = l.peer_ssp_host = true;
            k.tx({ 4u, 51u, 6u }); /* LMP_host_connection_req: authentication first */
        } else {
            btc_lmp_start_peripheral(&l, kPairA);
            wire.clear();
            k.tx({ 127u, 25u, k.cap[0], k.cap[1], k.cap[2] });
        }
        k.run();
        CHECK(c.u.asked.size() == 1u && c.u.asked[0][0] == BTC_PAIR_SHOW, "a peer with keys: we show the number");
        CHECK(k.waiting && !c.u.lk && !k.key, "and wait until it is typed");
        const uint32_t number = c.u.asked[0][1];
        CHECK(number < 1000000u, "six digits");
        CHECK(btc_lmp_confirm(&l, true) && c.u.asked.size() == 1u, "a yes says nothing here");
        for (int t = 0; t < 45; t++) { btc_lmp_on_tick(&l); }
        k.tx({ 127u, 30u, 1u }); /* LMP_keypress_notification */
        for (int t = 0; t < 30; t++) { btc_lmp_on_tick(&l); }
        CHECK(c.u.asked.size() == 1u && !c.u.done, "keys being pressed: more time");
        if (cancel) {
            CHECK(btc_lmp_confirm(&l, false), "called off here");
        }
        k.enter(right ? number : number ^ (1u << 13));
        if (right && !cancel) {
            CHECK(k.key && c.u.lk && std::memcmp(k.lk, c.u.key, 16) == 0 && !k.bad, "the right number: the same key");
            CHECK(last_is(c.u, 2u, BTC_PAIR_DONE, 1u) && k.round == 20u, "after 20 rounds");
        } else {
            CHECK(!k.key && !c.u.lk && k.refused && c.u.done && !c.u.ok, "a wrong number, or called off: no key");
            CHECK(last_is(c.u, 2u, BTC_PAIR_DONE, 0u), "and the number goes off the display");
            CHECK(cancel || k.round == 13u, "at the bit that is wrong");
        }
    }
    std::printf("PASS: pairing with a number typed on the other device\n");
    return 0;
}

/* What an outside review of the pairing found (2026-12-25) */
static int test_pairing_holds_its_course(void)
{
    enum { NONE = BTC_CONFIRM_NONE, DISPLAY = BTC_CONFIRM_DISPLAY };
    /* another setting while the number is on the displays: it is for the next pairing */
    for (int i = 0; i < 2; i++) {
        PairBench h(DISPLAY, DISPLAY, 300u + (uint32_t)i);
        btc_lmp_t *changes = i ? &h.a : &h.b, *other = i ? &h.b : &h.a;
        h.start();
        btc_lmp_set_confirm(changes, NONE);
        CHECK(btc_lmp_confirm(other, true), "the other user says yes");
        h.pump();
        CHECK(h.failed() && !h.ca.u.done && !h.cb.u.done, "ours has still to be asked");
        CHECK(btc_lmp_confirm(changes, true), "and says yes too");
        h.pump();
        CHECK(h.paired(), "paired after two");
        btc_lmp_set_confirm(changes, NONE); /* the host says it again and again */
        CHECK(changes->confirm == NONE, "for the next one");
    }
    /* a refusal of our request that comes when the request has been answered long since */
    for (int late = 0; late < 2; late++) {
        PairBench h(DISPLAY, DISPLAY, 310u);
        h.start();
        CHECK(last_is(h.ca.u, 1u, BTC_PAIR_COMPARE, 0u), "asked");
        const uint8_t no[5] = { (uint8_t)(127u << 1 | 1u), 2u, (uint8_t)(late ? 127u : 125u), 25u, (uint8_t)(late ? 0x24u : 0x18u) };
        btc_lmp_on_pdu(&h.a, no, 5u);
        for (int t = 0; t < 8; t++) { btc_lmp_on_tick(&h.a); }
        h.pump();
        CHECK(h.ca.u.asked.size() == 1u && h.a.ssp_active && !h.ca.u.done, "changes nothing");
        btc_lmp_confirm(&h.a, true);
        btc_lmp_confirm(&h.b, true);
        h.pump();
        CHECK(h.paired(), "paired");
    }
    { /* the same between the answer and our key: a retry would start in the middle of the pairing */
        PairBench h(NONE, NONE, 311u);
        btc_lmp_start_peripheral(&h.b, kPairA);
        btc_lmp_start(&h.a, kPairB, BTC_LMP_GOAL_CONNECT);
        unsigned refusals = 0u, asked = 0u;
        for (int guard = 0; (!h.wire.empty() || time_goes_on(&h.a)) && guard < 2000; guard++) {
            if (h.wire.empty()) continue;
            LmpPkt p = std::move(h.wire.front());
            h.wire.pop_front();
            asked += p.from_master && (p.bytes[0] >> 1) == 127u && p.bytes[1] == 25u;
            if (!p.from_master && p.bytes.size() >= 2u && (p.bytes[0] >> 1) == 3u && p.bytes[1] == 17u) {
                btc_lmp_on_encryption_state(&h.a, 0x00u, true);
            }
            btc_lmp_on_pdu(p.from_master ? &h.b : &h.a, p.bytes.data(), (uint8_t)p.bytes.size());
            if (h.a.ssp_active && h.a.tx_encap_hdr_sent && !h.a.local_pk_sent && refusals++ == 0u) {
                const uint8_t no[5] = { (uint8_t)(127u << 1 | 1u), 2u, 127u, 25u, 0x24u };
                btc_lmp_on_pdu(&h.a, no, 5u);
                for (int t = 0; t < 8; t++) { btc_lmp_on_tick(&h.a); }
            }
        }
        CHECK(refusals != 0u && asked == 1u && h.paired(), "one request, and paired");
    }
    { /* before the answer, a refusal of something else */
        PairBench h(NONE, NONE, 312u);
        btc_lmp_start_peripheral(&h.b, kPairA);
        btc_lmp_start(&h.a, kPairB, BTC_LMP_GOAL_CONNECT);
        bool said = false;
        for (int guard = 0; !h.wire.empty() && guard < 2000; guard++) {
            const LmpPkt p = h.wire.front();
            h.wire.pop_front();
            btc_lmp_on_pdu(p.from_master ? &h.b : &h.a, p.bytes.data(), (uint8_t)p.bytes.size());
            if (h.a.ssp_active && !h.a.tx_encap_hdr_sent && !said) {
                const uint8_t no[5] = { (uint8_t)(127u << 1 | 1u), 2u, 125u, 25u, 0x18u };
                btc_lmp_on_pdu(&h.a, no, 5u);
                CHECK(h.a.ssp_active && !h.ca.u.done, "not of our request");
                said = true;
            }
        }
        CHECK(said && h.ca.u.lk && h.cb.u.lk, "paired");
    }
    { /* a PIN that waits for the user, and another setting meanwhile */
        PairBench h(NONE, BTC_CONFIRM_ASK, 313u);
        btc_lmp_start_peripheral(&h.b, kPairA);
        h.wire.clear();
        const uint8_t in_rand[17] = { 8u << 1 };
        for (int again = 0; again < 2; again++) {
            btc_lmp_on_pdu(&h.b, in_rand, 17u);
            CHECK(last_is(h.cb.u, 1u, BTC_PAIR_ASK, 0u) && h.wire.empty(), "the user is asked, once, and nothing said before");
            btc_lmp_set_confirm(&h.b, NONE);
        }
    }
    /* a key that is none: said so, instead of LMP_accepted and silence (4.2.7.4.1) */
    for (int i = 0; i < 2; i++) {
        PairBench h(NONE, NONE, 320u);
        btc_lmp_start_peripheral(&h.b, kPairA);
        btc_lmp_start(&h.a, kPairB, BTC_LMP_GOAL_CONNECT);
        const bool from_a = i == 0;
        unsigned part = 0u;
        std::vector<std::vector<uint8_t>> answers;
        for (int guard = 0; !h.wire.empty() && guard < 2000; guard++) {
            LmpPkt p = std::move(h.wire.front());
            h.wire.pop_front();
            const uint8_t op = p.bytes[0] >> 1;
            if (p.from_master == from_a && op == 62u) {
                std::memset(&p.bytes[1], 0x11, 16u); /* a point that is not on the curve */
                part++;
            }
            if (p.from_master != from_a && part != 0u && (op == 3u || op == 4u) && p.bytes[1] == 62u) { answers.push_back(p.bytes); }
            btc_lmp_on_pdu(p.from_master ? &h.b : &h.a, p.bytes.data(), (uint8_t)p.bytes.size());
        }
        CHECK(part == 3u && answers.size() == 3u, "three parts");
        CHECK((answers[1][0] >> 1) == 3u && (answers[2][0] >> 1) == 4u && answers[2][2] == 0x05u, "the last one refused");
        CHECK(h.failed(), "no key");
    }
    /* a pairing has failed: no other one on this link, with a PIN either */
    for (int i = 0; i < 2; i++) {
        PairBench h(DISPLAY, DISPLAY, 330u);
        h.start();
        btc_lmp_t *l = i ? &h.a : &h.b;
        l->peer_ssp_ctrl = l->peer_ssp_host = false; /* had it said that it is from before 2.1 */
        btc_lmp_confirm(&h.a, false);
        h.pump();
        CHECK(h.failed(), "no");
        const size_t asked = (i ? h.ca : h.cb).u.asked.size();
        h.wire.clear();
        uint8_t in_rand[17] = { (uint8_t)(8u << 1 | (i ? 1u : 0u)) };
        btc_lmp_on_pdu(l, in_rand, 17u);
        CHECK(h.wire.size() == 1u && h.wire[0].bytes == (std::vector<uint8_t>{ (uint8_t)(4u << 1 | (i ? 1u : 0u)), 8u, 0x18u }), "refused");
        CHECK((i ? h.ca : h.cb).u.asked.size() == asked, "and nobody asked again");
    }
    std::printf("PASS: a pairing holds its course\n");
    return 0;
}

static bool type(btc_lmp_t *l, const char *keys)
{
    bool all = true;
    for (; *keys != 0; keys++) { all = btc_lmp_pair_key(l, *keys) && all; }
    return all;
}

/* The number typed here: the peer shows it. */
static int test_typing_the_number(void)
{
    enum { RIGHT, ZEROS, MENDED, WRONG, NO, LATE_NO, SLOW, RUSH, CASES };
    for (int turn = 0; turn < 2 * CASES; turn++) {
        const bool we_start = (turn & 1) != 0;
        const int  what     = turn / 2;
        std::deque<LmpPkt> wire;
        btc_lmp_t l = {};
        PairSideCtx c{ &wire, &l, we_start, {}, 700u + (uint32_t)turn };
        btc_lmp_ops_t o = {};
        o.ctx = &c;
        o.send_lmp = ps_send;
        o.random_bytes = ps_rand;
        o.on_link_key = ps_key;
        o.on_setup_done = ps_done;
        o.on_pairing = ps_pairing;
        btc_lmp_init(&l, &o, we_start ? kPairA : kPairB, "K", "0000");
        btc_lmp_set_confirm(&l, BTC_CONFIRM_KEYBOARD);
        KeyboardPeer k(&l, &wire, !we_start, !we_start);
        k.shows  = true;
        k.cap[0] = 0x01u;
        k.typed  = what == ZEROS ? 407u : what == RUSH ? 0u : 583016u;
        CHECK(!btc_lmp_pair_key(&l, '1'), "nothing was asked");
        if (we_start) {
            btc_lmp_start(&l, kPairB, BTC_LMP_GOAL_CONNECT);
            wire.clear();
            l.peer_ssp_ctrl = l.peer_ssp_host = true;
            k.tx({ 4u, 51u, 6u });
        } else {
            btc_lmp_start_peripheral(&l, kPairA);
            wire.clear();
            k.tx({ 127u, 25u, k.cap[0], k.cap[1], k.cap[2] });
        }
        k.run();
        CHECK(k.their_cap[0] == 0x02u && k.their_cap[2] == 0x05u, "keys only, against a man in the middle");
        CHECK(last_is(c.u, 1u, BTC_PAIR_TYPE, 0u), "the number is to be typed");
        CHECK(k.commits == 0u && !k.refused && k.round == 0u && btc_lmp_pairing_waits(&l), "and we say nothing until it is");
        CHECK(k.keys == std::vector<uint8_t>{ 0u }, "but that we are at it");
        CHECK(btc_lmp_confirm(&l, true) && k.commits == 0u && l.pair_prompt != 0u, "a yes is no number");
        switch (what) {
        case RIGHT:
            CHECK(!btc_lmp_pair_key(&l, 'x') && !btc_lmp_pair_key(&l, '/') && !btc_lmp_pair_key(&l, ':'), "digits only");
            for (const char *d = "583016"; *d != 0; d++) { /* 6 s for each */
                for (int t = 0; t < 12; t++) { btc_lmp_on_tick(&l); }
                CHECK(btc_lmp_pair_key(&l, *d) && !btc_lmp_link_useless(&l), "a digit");
            }
            CHECK(!btc_lmp_pair_key(&l, '1'), "six of them");
            k.run();
            CHECK(k.commits == 0u && !c.u.done, "nothing goes out before Enter");
            CHECK(btc_lmp_pair_key(&l, '\r') && !btc_lmp_pair_key(&l, '\r') && !btc_lmp_pair_key(&l, '1'), "Enter, once");
            break;
        case ZEROS:
            CHECK(!btc_lmp_pair_key(&l, '\r') && l.passkey_round == 0u, "Enter needs a number");
            CHECK(type(&l, "407\n"), "the zeros before it may be left out");
            break;
        case MENDED:
            CHECK(!btc_lmp_pair_key(&l, '\b'), "nothing to take back");
            CHECK(type(&l, "584\b3917\b\b") && type(&l, "\b0") && type(&l, "16\r"), "mended on the way");
            CHECK(k.keys == std::vector<uint8_t>{ 0u }, "not delivered yet");
            break;
        case WRONG: CHECK(type(&l, "583017\r"), "one digit wrong"); break;
        case NO: CHECK(type(&l, "583") && btc_lmp_confirm(&l, false) && !btc_lmp_pair_key(&l, '0'), "called off"); break;
        case LATE_NO:
            CHECK(type(&l, "583016\r") && !btc_lmp_confirm(&l, true) && btc_lmp_confirm(&l, false) && !btc_lmp_confirm(&l, false), "called off after Enter, once");
            break;
        case SLOW:
            CHECK(type(&l, "583016"), "all of it, but no Enter");
            for (unsigned t = 0; t < BTC_LMP_PAIR_TICKS; t++) {
                CHECK(!c.u.done && l.pair_prompt != 0u, "time to type");
                btc_lmp_on_tick(&l);
            }
            break;
        default: {
            /* a peer that goes on as if it had been typed: with what it would be if nothing counted as 000000 */
            wire.clear();
            if (we_start) { /* its commitment before ours */
                k.commit();
                CHECK(wire.size() == 1u && wire[0].bytes == (std::vector<uint8_t>{ 4u << 1 | 1u, 63u, 0x24u }), "not its turn");
            } else {        /* its number before our commitment */
                k.tx16(64u, k.n);
                CHECK(wire.size() == 1u && wire[0].bytes == (std::vector<uint8_t>{ 4u << 1, 64u, 0x24u }), "not its turn");
                wire.clear();
                k.commit();
                CHECK(wire.size() == 1u && wire[0].bytes == (std::vector<uint8_t>{ 4u << 1, 63u, 0x24u }), "nor a second one");
            }
            wire.clear();
            CHECK(l.passkey_round == 0u && l.pair_prompt != 0u && !c.u.lk, "nothing has happened");
            continue;
        }
        }
        k.run();
        if (what <= MENDED) {
            CHECK(k.key && c.u.lk && std::memcmp(k.lk, c.u.key, 16) == 0 && !k.bad && k.round == 20u, "the right number: the same key");
            CHECK(last_is(c.u, 2u, BTC_PAIR_DONE, 1u) && l.passkey == 0u, "over, and forgotten");
        } else {
            CHECK(!k.key && !c.u.lk && k.refused && c.u.done && !c.u.ok && c.u.err == 0x05u, "no key");
            CHECK(last_is(c.u, 2u, BTC_PAIR_DONE, 0u) && l.passkey == 0u, "over");
            CHECK(k.commits == (what == WRONG || what == LATE_NO ? 1u : 0u), "at the first bit, or with nothing said");
        }
        const std::vector<uint8_t> six{ 0u, 1u, 1u, 1u, 1u, 1u, 1u }, mended{ 0u, 1u, 1u, 1u, 2u, 1u, 1u, 1u, 1u, 2u, 2u, 2u, 1u, 1u, 1u, 4u };
        std::vector<uint8_t> want = six;
        if (what == RIGHT || what == WRONG || what == LATE_NO) { want.push_back(4u); }
        if (what == ZEROS) { want = { 0u, 1u, 1u, 1u, 4u }; }
        if (what == MENDED) { want = mended; }
        if (what == NO) { want = { 0u, 1u, 1u, 1u }; }
        CHECK(k.keys == want, "each key was told, not which");
        if (what == RIGHT && !we_start) { /* once more on the same link: nothing is left of the first */
            KeyboardPeer m(&l, &wire, true, true);
            m.shows  = true;
            m.cap[0] = 0x01u;
            m.typed  = 31415u;
            c.u.lk   = false;
            m.tx({ 127u, 25u, m.cap[0], m.cap[1], m.cap[2] });
            m.run();
            CHECK(last_is(c.u, 3u, BTC_PAIR_TYPE, 0u) && type(&l, "031415\r"), "typed once more");
            m.run();
            CHECK(m.key && c.u.lk && std::memcmp(m.lk, c.u.key, 16) == 0 && !m.bad && last_is(c.u, 4u, BTC_PAIR_DONE, 1u), "paired again");
        }
    }

    /* two of these modules, by what each has; with keys on both the same number is typed on both */
    static const struct { uint8_t a, b; } kWho[] = {
        { BTC_CONFIRM_KEYBOARD, BTC_CONFIRM_DISPLAY },  { BTC_CONFIRM_DISPLAY, BTC_CONFIRM_KEYBOARD },
        { BTC_CONFIRM_KEYBOARD, BTC_CONFIRM_KEYBOARD }, { BTC_CONFIRM_KEYBOARD, BTC_CONFIRM_NONE },
        { BTC_CONFIRM_KEYBOARD, BTC_CONFIRM_ASK },      { BTC_CONFIRM_NONE, BTC_CONFIRM_KEYBOARD },
        { BTC_CONFIRM_ASK, BTC_CONFIRM_KEYBOARD },
    };
    for (const auto &w : kWho) {
        for (int right = 0; right < 2; right++) {
            PairBench h(w.a, w.b, 600u + (uint32_t)right);
            h.start();
            const bool passkey = w.a >= BTC_CONFIRM_DISPLAY && w.b >= BTC_CONFIRM_DISPLAY;
            if (!passkey) { /* a peer without either: as with a button */
                CHECK(h.ca.u.asked.empty(), "one we connect to was picked already");
                if (w.b != BTC_CONFIRM_NONE) {
                    CHECK(last_is(h.cb.u, 1u, BTC_PAIR_ASK, 0u) && !btc_lmp_pair_key(&h.b, '1'), "a plain question");
                    btc_lmp_confirm(&h.b, right != 0);
                    h.pump();
                }
                CHECK(right || w.b == BTC_CONFIRM_NONE ? h.paired() : h.failed(), "as the user said");
                continue;
            }
            uint32_t number = 271828u;
            for (const PairSideCtx *s : { &h.ca, &h.cb }) {
                const bool types = (s == &h.ca ? w.a : w.b) == BTC_CONFIRM_KEYBOARD;
                CHECK(last_is(s->u, 1u, types ? BTC_PAIR_TYPE : BTC_PAIR_SHOW, 0u), "one shows, or both type");
                number = types ? number : s->u.asked[0][1];
            }
            CHECK(h.failed(), "nothing before it is typed");
            for (btc_lmp_t *l : { &h.b, &h.a }) {
                char keys[8];
                std::snprintf(keys, sizeof(keys), "%06u\r", (unsigned)(right || l == &h.b ? number : number ^ 0x40u));
                if ((l == &h.a ? w.a : w.b) == BTC_CONFIRM_KEYBOARD) {
                    CHECK(type(l, keys), "typed");
                    h.pump();
                }
            }
            const bool same = right || w.a != BTC_CONFIRM_KEYBOARD; /* the wrong one goes in at the central */
            CHECK(same ? h.paired() : h.failed(), "the same number, or no key");
            CHECK(last_is(h.ca.u, 2u, BTC_PAIR_DONE, same) && last_is(h.cb.u, 2u, BTC_PAIR_DONE, same), "both hear of it");
        }
    }
    std::printf("PASS: pairing with a number typed on this device\n");
    return 0;
}

/* Peers that send the PDUs of a pairing in another order, or twice: what a man in the middle would need. */
static int test_pairing_keeps_the_order(void)
{
    auto refused = [](const std::deque<LmpPkt> &w, uint8_t op) {
        return w.size() == 1u && (w[0].bytes[0] >> 1) == 4u && w[0].bytes[1] == op && w[0].bytes[2] == 0x24u;
    };
    for (int central = 0; central < 2; central++) {
        PairBench h(BTC_CONFIRM_DISPLAY, BTC_CONFIRM_DISPLAY, 600u);
        btc_lmp_t &l = central ? h.a : h.b;
        const uint8_t tid = central ? 1u : 0u;
        const std::vector<uint8_t> hdr = { (uint8_t)((61u << 1) | tid), 1u, 1u, 48u };
        std::vector<uint8_t> confirm(17, 0x11), number(17, 0x22), check(17, 0x33);
        confirm[0] = (uint8_t)((63u << 1) | tid);
        number[0]  = (uint8_t)((64u << 1) | tid);
        check[0]   = (uint8_t)((65u << 1) | tid);
        auto put = [&](const std::vector<uint8_t> &p) {
            h.wire.clear();
            btc_lmp_on_pdu(&l, p.data(), (uint8_t)p.size());
        };
        h.start(); /* up to the question: keys and nonces are exchanged */
        CHECK(l.pair_answer == BTC_ANSWER_WAIT, "at the question");
        uint8_t pk[48], nonce[16];
        std::memcpy(pk, l.peer_pk_le, 48u);
        std::memcpy(nonce, l.peer_nonce_le, 16u);
        put(hdr);
        CHECK(refused(h.wire, 61u), "no second key");
        put(confirm);
        CHECK(refused(h.wire, 63u), "no second commitment");
        put(number);
        CHECK(refused(h.wire, 64u), "no second nonce");
        CHECK(std::memcmp(pk, l.peer_pk_le, 48) == 0 && std::memcmp(nonce, l.peer_nonce_le, 16) == 0, "both as they were");
        put(check);
        CHECK(!h.ca.u.lk && !h.cb.u.lk, "no key out of a wrong check");
        CHECK(central ? refused(h.wire, 65u) : (h.wire.size() == 1u && h.wire[0].bytes[2] == 0x05u && h.cb.u.done),
              "before ours it is not due; as the responder it is wrong");

        put({ (uint8_t)((62u << 1) | tid), 1u, 1u, 1u, 1u, 1u, 1u, 1u, 1u, 1u, 1u, 1u, 1u, 1u, 1u, 1u, 1u });
        CHECK(h.wire.empty() || refused(h.wire, 62u), "nor a part of a key that was not announced");

        /* right after the keys: a nonce nobody committed to, a check without nonces */
        PairBench g(BTC_CONFIRM_DISPLAY, BTC_CONFIRM_DISPLAY, 601u);
        btc_lmp_t &m = central ? g.a : g.b;
        btc_lmp_start_peripheral(&g.b, kPairA);
        btc_lmp_start(&g.a, kPairB, BTC_LMP_GOAL_CONNECT);
        for (int i = 0; i < 2000 && !g.wire.empty(); i++) {
            LmpPkt p = std::move(g.wire.front());
            g.wire.pop_front();
            if ((p.bytes[0] >> 1) == 63u) {
                break; /* the commitment is lost */
            }
            btc_lmp_on_pdu(p.from_master ? &g.b : &g.a, p.bytes.data(), (uint8_t)p.bytes.size());
        }
        CHECK(m.ssp_active && m.dhkey_ready, "the keys are exchanged");
        g.wire.clear();
        btc_lmp_on_pdu(&m, check.data(), 17u);
        CHECK(refused(g.wire, 65u), "a check before the nonces");
        if (central) {
            g.wire.clear();
            btc_lmp_on_pdu(&m, number.data(), 17u);
            CHECK(refused(g.wire, 64u) && g.ca.u.asked.empty(), "a nonce without a commitment to it");
        }
    }
    /* a nonce that is not the one committed to */
    {
        PairBench g(BTC_CONFIRM_DISPLAY, BTC_CONFIRM_DISPLAY, 650u);
        btc_lmp_start_peripheral(&g.b, kPairA);
        btc_lmp_start(&g.a, kPairB, BTC_LMP_GOAL_CONNECT);
        for (int i = 0; i < 2000 && !g.wire.empty(); i++) {
            LmpPkt p = std::move(g.wire.front());
            g.wire.pop_front();
            if (!p.from_master && (p.bytes[0] >> 1) == 64u) {
                p.bytes[9] ^= 0x10u;
            }
            btc_lmp_on_pdu(p.from_master ? &g.b : &g.a, p.bytes.data(), (uint8_t)p.bytes.size());
        }
        CHECK(g.ca.u.asked.empty() && g.ca.u.done && !g.ca.u.ok && g.ca.u.err == 0x05u, "another nonce than promised");
        CHECK(g.failed() && last_is(g.cb.u, 2u, BTC_PAIR_DONE, 0u), "both give up");
    }
    /* our own key as the peer's */
    PairBench h(BTC_CONFIRM_NONE, BTC_CONFIRM_NONE, 700u);
    btc_lmp_start_peripheral(&h.b, kPairA);
    const std::vector<uint8_t> cap = { (uint8_t)(127u << 1), 25u, 0x03u, 0x00u, 0x02u }, hdr = { (uint8_t)(61u << 1), 1u, 1u, 48u };
    btc_lmp_on_pdu(&h.b, cap.data(), 5u);
    h.wire.clear();
    std::vector<uint8_t> part(17, (uint8_t)(62u << 1));
    btc_lmp_on_pdu(&h.b, part.data(), 17u);
    CHECK(refused(h.wire, 62u) && h.b.rx_encap_bytes == 0u, "a key that was not announced");
    btc_lmp_start(&h.a, kPairB, BTC_LMP_GOAL_CONNECT);
    h.a.ssp_active = h.a.ssp_we_initiated = true;
    h.wire.clear();
    const uint8_t early[4] = { (uint8_t)(61u << 1 | 1u), 1u, 1u, 48u };
    btc_lmp_on_pdu(&h.a, early, 4u);
    CHECK(refused(h.wire, 61u), "the initiator's key goes first");
    btc_lmp_on_pdu(&h.b, hdr.data(), 4u);
    for (unsigned i = 0; i < 3u; i++) {
        std::vector<uint8_t> p(17, (uint8_t)(62u << 1));
        std::memcpy(&p[1], &h.b.local_pk_le[16u * i], 16u);
        btc_lmp_on_pdu(&h.b, p.data(), 17u);
    }
    CHECK(h.cb.u.done && !h.cb.u.ok && !h.b.ssp_active && !h.b.dhkey_ready, "our own public key is refused");
    std::printf("PASS: a pairing keeps its order\n");
    return 0;
}

/* Local change: the order of a setup as the central, against a speaker in security mode 4 (Core Spec Vol 3 Part C 5.2.2) that
 * keeps to Vol 2 Part C 4.2.1.1, 2.5.1 and 4.2.5.1. The board used to pair and encrypt before the connection was complete,
 * asked for encryption over the speaker's half of the mutual authentication, and answered requests it has to refuse: the two
 * sides then made different keys, or the speaker waited for a start that never came. */
struct OrderBench : LmpTestHarness {
    OrderBench()
    {
        btc_lmp_ops_t m = {}, s = {};
        m.ctx = s.ctx = this;
        m.send_lmp = harness_send_master;
        s.send_lmp = harness_send_slave;
        m.start_encryption = harness_start_enc_master;
        m.random_bytes = s.random_bytes = harness_rand;
        m.on_link_key = harness_on_lk;
        m.on_setup_done = harness_on_done;
        btc_lmp_init(&master, &m, kBoard, "Board", "0000");
        btc_lmp_init(&slave, &s, kSpeaker, "Speaker", "0000");
        slave.is_slave_sim = true;
    }
    bool early = false; /* pairing, authentication or encryption before our LMP_setup_complete */
    static constexpr uint8_t kBoard[6] = {0x36, 0x10, 0xAA, 0xBB, 0xCC, 0xDD}, kSpeaker[6] = {0x99, 0x88, 0x77, 0x66, 0x55, 0x44};

    void start()
    {
        btc_lmp_start(&slave, kBoard, BTC_LMP_GOAL_CONNECT);
        btc_lmp_start(&master, kSpeaker, BTC_LMP_GOAL_CONNECT);
    }
    bool step() /* one PDU to its side */
    {
        if (wire.empty()) return false;
        const LmpPkt pkt = wire.front();
        wire.pop_front();
        if (pkt.from_master) {
            /* LMP_io_capability_req, LMP_au_rand and the like */
            const uint8_t op = pkt.bytes[0] >> 1;
            early = early || (sent(49u) == 0 && (op == 11u || op == 15u || (op == 127u && pkt.bytes[1] == 25u)));
            btc_lmp_on_pdu(&slave, pkt.bytes.data(), (uint8_t)pkt.bytes.size());
            return true;
        }
        if (pkt.bytes.size() >= 2u && (pkt.bytes[0] >> 1) == 3u && pkt.bytes[1] == 17u) {
            btc_lmp_on_encryption_state(&master, 0x00u, true);
        }
        btc_lmp_on_pdu(&master, pkt.bytes.data(), (uint8_t)pkt.bytes.size());
        return true;
    }
    void run()
    {
        for (int i = 0; i < 400 && step(); i++) {}
    }
    void ticks(int n)
    {
        while (n-- > 0) btc_lmp_on_tick(&master);
    }
    int sent(uint8_t op) const { return (int)std::count(master_tx_log_ops.begin(), master_tx_log_ops.end(), op); }
    /* a PDU of the speaker, with its transaction ID, and what the board sends for it */
    std::vector<std::vector<uint8_t>> say(std::vector<uint8_t> pdu)
    {
        std::deque<LmpPkt> before;
        before.swap(wire);
        pdu[0] = (uint8_t)((pdu[0] << 1) | 1u);
        btc_lmp_on_pdu(&master, pdu.data(), (uint8_t)pdu.size());
        std::vector<std::vector<uint8_t>> out;
        for (const auto &p : wire) out.push_back(p.bytes);
        wire.swap(before);
        return out;
    }
    std::vector<std::vector<uint8_t>> challenge()
    {
        std::vector<uint8_t> au(17u, 0x5Au);
        au[0] = 11u;
        return say(au);
    }
    void bonded(const uint8_t key[16])
    {
        btc_lmp_set_link_key(&master, key);
        btc_lmp_set_link_key(&slave, key);
    }
};
constexpr uint8_t OrderBench::kBoard[6], OrderBench::kSpeaker[6];

static bool one_answer(const std::vector<std::vector<uint8_t>> &out, std::vector<uint8_t> pdu)
{
    pdu[0] = (uint8_t)((pdu[0] << 1) | 1u);
    return out.size() == 1u && out[0] == pdu;
}

static int test_lmp_setup_comes_before_security(void)
{
    static const uint8_t key[16] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 };
    /* a new pairing: LMP_setup_complete first, then the pairing, then encryption */
    {
        OrderBench h;
        h.start();
        h.run();
        h.ticks(2);
        h.run();
        CHECK(h.master_done && h.master_ok && h.master.encrypted, "paired and encrypted");
        CHECK(h.sent(49u) == 1 && !h.early, "after LMP_setup_complete");
    }
    /* it waits for the speaker's LMP_setup_complete, which a device in mode 3 sends after its own security procedures */
    {
        OrderBench h;
        h.bonded(key);
        h.start();
        while (h.sent(49u) == 0 && h.step()) {}
        CHECK(h.sent(49u) == 1 && h.sent(11u) == 0, "our half of the setup is done, no challenge yet");
        h.wire.clear();
        (void)h.say({ 49u });
        CHECK(h.sent(11u) == 1 && h.sent(49u) == 1, "with the speaker's it goes on");
    }
    /* a speaker that never sends it is not waited for for ever */
    {
        OrderBench h;
        h.bonded(key);
        h.start();
        while (h.sent(49u) == 0 && h.step()) {}
        h.wire.clear();
        h.ticks(1);
        CHECK(h.sent(11u) == 0, "a moment");
        h.ticks(1);
        CHECK(h.sent(11u) == 1 && !h.master_done, "then without it");
        h.ticks(5);
        (void)h.say({ 49u });
        CHECK(h.sent(11u) == 1, "and once");
    }
    std::printf("PASS: the setup is complete before pairing and encryption\n");
    return 0;
}

static int test_lmp_both_have_the_same_key(void)
{
    static const uint8_t key[16] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 };
    /* after a new pairing the speaker's half of the mutual authentication comes before encryption */
    {
        OrderBench h;
        h.start();
        h.run();
        CHECK(h.master.authenticated && h.sent(15u) == 0, "the speaker's turn");
        const auto out = h.challenge();
        CHECK(out.size() == 2u && (out[0][0] >> 1) == 12u && (out[1][0] >> 1) == 15u, "LMP_sres, then LMP_encryption_mode_req");
        h.ticks(4);
        CHECK(h.sent(15u) == 1, "once");
    }
    /* a speaker that leaves it out */
    {
        OrderBench h;
        h.start();
        h.run();
        h.ticks(1);
        CHECK(h.sent(15u) == 0, "a moment");
        h.ticks(1);
        h.run();
        CHECK(h.sent(15u) == 1 && h.master_ok && h.master.encrypted, "then without it");
    }
    /* with a saved key nothing is waited for */
    {
        OrderBench h;
        h.bonded(key);
        h.start();
        h.run();
        CHECK(h.master_ok && h.master.encrypted && std::memcmp(h.master.last_kc_prime, h.slave.last_kc_prime, 16) == 0, "at once");
    }
    /* both ask at the same time: the central's goes on (2.5.1), and its number makes the key */
    {
        OrderBench h;
        h.bonded(key);
        h.start();
        while (!h.master.waiting_sres && h.step()) {}
        CHECK(one_answer(h.challenge(), { 4u, 11u, 0x23u }), "the speaker's is refused");
        h.run();
        CHECK(h.master_ok && std::memcmp(h.master.last_kc_prime, h.slave.last_kc_prime, 16) == 0, "the same key");
    }
    /* none between our request for encryption and its start (4.2.5.1) */
    {
        OrderBench h;
        h.bonded(key);
        h.start();
        while (h.sent(15u) == 0 && h.step()) {}
        uint8_t aco[12];
        std::memcpy(aco, h.master.latest_aco, 12u);
        CHECK(one_answer(h.challenge(), { 4u, 11u, 0x24u }) && std::memcmp(aco, h.master.latest_aco, 12u) == 0, "refused");
        h.run();
        CHECK(h.master_ok && std::memcmp(h.master.last_kc_prime, h.slave.last_kc_prime, 16) == 0, "the same key");
        CHECK(h.challenge().size() == 1u && h.master.encrypted, "with encryption on it is answered");
    }
    std::printf("PASS: both sides make the key of the same authentication\n");
    return 0;
}

static int test_lmp_speaker_asks_for_encryption(void)
{
    static const uint8_t key[16] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 };
    /* it is on: accepted, the speaker would hold its traffic back until a start that does not come */
    {
        OrderBench h;
        h.bonded(key);
        h.start();
        h.run();
        for (uint8_t mode = 1u; mode <= 2u; mode++) {
            CHECK(one_answer(h.say({ 15u, mode }), { 4u, 15u, 0x24u }) && h.master.encrypted, "refused, and it stays on");
        }
    }
    /* our own request is on its way */
    {
        OrderBench h;
        h.bonded(key);
        h.start();
        while (h.sent(15u) == 0 && h.step()) {}
        CHECK(one_answer(h.say({ 15u, 1u }), { 4u, 15u, 0x23u }), "ours goes on");
        h.run();
        CHECK(h.master_ok && h.master.encrypted && h.sent(16u) == 1, "to its end");
    }
    /* our challenge is */
    {
        OrderBench h;
        h.bonded(key);
        h.start();
        while (!h.master.waiting_sres && h.step()) {}
        h.master.has_aco = true;
        CHECK(one_answer(h.say({ 15u, 1u }), { 4u, 15u, 0x2Au }), "that goes on first");
        h.run();
        CHECK(h.master_ok && h.master.encrypted, "and then ours");
    }
    /* it has asked for our key and not shown its own: anybody can do that */
    {
        OrderBench h;
        h.bonded(key);
        h.start();
        while (h.sent(49u) == 0 && h.step()) {}
        h.wire.clear();
        CHECK(h.challenge().size() == 1u && h.master.has_aco && !h.master.authenticated, "answered, before our own challenge");
        CHECK(one_answer(h.say({ 15u, 1u }), { 4u, 15u, 0x25u }) && !h.master.enc_started, "no encryption before that");
        h.ticks(2);
        CHECK(h.sent(11u) == 1 && !h.master_done, "which goes out as ever");
    }
    /* it starts another pairing while we wait for its half of the authentication */
    {
        OrderBench h;
        h.start();
        h.run();
        CHECK(h.master.enc_wait != 0u, "waiting");
        (void)h.say({ 127u, 25u, 3u, 0u, 2u });
        CHECK(h.master.ssp_active, "another pairing");
        h.ticks(4);
        CHECK(h.sent(15u) == 0, "no request in the middle of it");
    }
    /* it asks first, while we wait for its half of the authentication or to ask again: we go on from there, in its transaction */
    for (int again = 0; again < 2; again++) {
        OrderBench h;
        h.start();
        h.run();
        if (again) {
            h.ticks(2);
            h.wire.clear();
            (void)h.say({ 4u, 15u, 0x25u });
            CHECK(!h.master.enc_started && h.master.enc_retry_in != 0u, "ours was refused");
        }
        const int asked = h.sent(15u);
        const auto out = h.say({ 15u, 1u });
        CHECK(out.size() == 2u && out[0] == std::vector<uint8_t>({ (uint8_t)((3u << 1) | 1u), 15u }) &&
              out[1] == std::vector<uint8_t>({ (uint8_t)((16u << 1) | 1u), 16u }), "accepted, and the key's size with its ID");
        CHECK(h.master.enc_tid == 1u, "the start too");
        h.ticks(6);
        CHECK(h.sent(15u) == asked, "no request of our own");
        h.wire.clear();
        (void)h.say({ 3u, 16u });
        btc_lmp_on_encryption_state(&h.master, 0x00u, true);
        CHECK(h.master_done && h.master_ok && h.master.encrypted, "the setup is done with it");
    }
    std::printf("PASS: a speaker that asks for encryption itself\n");
    return 0;
}

int main(void)
{
    std::printf("=== p4_bt_classic host tests ===\n");
#if SOFTBR_WITH_MSBC == 0
    if (test_lmp_voice_without_msbc() != 0) return 1; /* a build of its own: the others expect mSBC */
    std::printf("ALL PASS\n");
    return 0;
#endif
    if (test_sbc_codec() != 0)         return 1;
    if (test_p192_ecdh() != 0)         return 1;
    if (test_p192_official_sample_data() != 0) return 1;
    if (test_lmp_ssp_and_legacy() != 0) return 1;
    if (test_lmp_peer_stays_on_one_slot_without_a_loop() != 0) return 1;
    if (test_lmp_keeps_a_trace_of_the_link() != 0) return 1;
    if (test_lmp_pairing_request_refused_at_first_is_sent_again() != 0) return 1;
    if (test_lmp_setup_comes_before_security() != 0) return 1; /* local change */
    if (test_lmp_both_have_the_same_key() != 0) return 1; /* local change */
    if (test_lmp_speaker_asks_for_encryption() != 0) return 1; /* local change */
    if (test_lmp_as_peripheral() != 0) return 1;
    if (test_lmp_peripheral_refuses_three_slots() != 0) return 1;
    if (test_lmp_central_lets_the_peripheral_send_three_slots() != 0) return 1;
    if (test_lmp_role_switch(true) != 0 || test_lmp_role_switch(false) != 0) return 1;
    if (test_lmp_key_refresh() != 0) return 1;
    if (test_lmp_encryption_out_of_turn() != 0) return 1;
    if (test_lmp_supervision_and_qos() != 0) return 1; /* local change */
    if (test_lmp_sniff_mode() != 0) return 1; /* local change */
    if (test_lmp_encryption_key_size() != 0) return 1; /* local change */
    if (test_pairing_with_the_user() != 0) return 1; /* local change */
    if (test_pairing_with_a_keyboard() != 0) return 1; /* local change */
    if (test_typing_the_number() != 0) return 1; /* local change */
    if (test_pairing_holds_its_course() != 0) return 1; /* local change */
    if (test_pairing_keeps_the_order() != 0) return 1; /* local change */
    if (test_strangers_get_nothing() != 0) return 1; /* local change */
    if (test_lmp_encrypted_means_proven() != 0) return 1; /* local change */
    if (test_lmp_unasked_answers() != 0) return 1; /* local change */
    if (test_upper_review() != 0) return 1; /* local change */
    if (test_lmp_voice_links() != 0) return 1; /* local change, voice */
    if (test_lmp_voice_negotiation() != 0) return 1; /* local change, voice2 */
    if (test_lmp_voice_review() != 0) return 1; /* local change, fix-voice */
    if (test_media_queue_bridges_a_gap() != 0) return 1;
    if (test_rate_follows_the_link() != 0) return 1;
    if (test_rate_after_a_bad_moment() != 0) return 1;
    if (test_rate_on_a_link_that_falls_behind() != 0) return 1;
    if (test_browsing_next_to_music() != 0) return 1;
    if (test_rate_at_the_start() != 0) return 1;
    if (test_rate_when_asked() != 0) return 1;
    if (test_l2cap_avdtp_avrcp() != 0) return 1;
    if (test_upper_keeps_a_trace_of_the_l2cap_frames() != 0) return 1;
    if (test_upper_refused_audio_channel_is_asked_for_again() != 0) return 1;
    if (test_sdp_server_answers_within_the_limits_of_the_request() != 0) return 1;
    if (test_sdp_records_of_music_and_calls() != 0) return 1;
    if (test_bonds_remember_several_devices() != 0) return 1;
    if (test_eir() != 0) return 1; /* local change */
    std::printf("ALL PASS\n");
    return 0;
}
