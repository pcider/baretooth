/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Additional permission under AGPL section 7: see ADDITIONAL-PERMISSION.md */
/*
 * Pairing with data passed another way (Out of Band, Core Spec Vol 2 Part H 7.2.2, Part C 4.2.7.3.5): two link managers
 * and a wire between them; what goes over it is checked against the formulas with the secrets of both sides.
 */
#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <functional>
#include <vector>

#include "br_crypto.h"
#include "btc_lmp.h"
#include "btc_oob.h"
#include "btc_p256.h"

#define CHECK(c, ...) do { if (!(c)) { std::printf("FAIL [%s:%d] ", __FILE__, __LINE__); std::printf(__VA_ARGS__); std::printf("\n"); return 1; } } while (0)

using Pdu = std::vector<uint8_t>;
enum { C = 0, P = 1 };

static const uint8_t kAddr[2][6] = { { 0x36, 0x10, 0xAA, 0xBB, 0xCC, 0xDD }, { 0x99, 0x88, 0x77, 0x66, 0x55, 0x44 } };

static void take(btc_oob_t *o, const btc_oob_data_t &d) { btc_oob_accept(o, &d); }
static btc_oob_key_t &got(btc_oob_t &o, bool sc)
{
#if SOFTBR_WITH_SECURE_CONNECTIONS
    if (sc) return o.from256;
#endif
    (void)sc;
    return o.from192;
}

struct Bench;
struct Node {
    Bench *b;
    int    id;
    bool   done = false, ok = false, lk = false;
    uint8_t lkey[16] = {}, err = 0;
    std::vector<int> asked;
};
struct Bench {
    btc_lmp_t lmp[2] = {};
    btc_oob_t oob[2] = {};
    Node      n[2];
    std::deque<std::pair<int, Pdu>> wire;
    std::vector<std::pair<int, Pdu>> log;
    std::function<bool(int, Pdu &)> filter;
    uint32_t  prng;
    uint8_t   dh[32] = {}, pk[2][64] = {}; /* the secret, and both keys, as long as they are there */

    explicit Bench(bool sc_c, bool sc_p, uint32_t seed);
    static void rnd(void *ctx, uint8_t *out, size_t len)
    {
        Bench *b = static_cast<Bench *>(ctx);
        for (size_t i = 0; i < len; i++) {
            b->prng = b->prng * 1103515245u + 12345u;
            out[i]  = (uint8_t)(b->prng >> 16);
        }
    }
    /* What `from` gives out gets to the other one (whose = the address it is said to be of) */
    btc_oob_data_t give(int from, bool p256 = true)
    {
        btc_oob_data_t d = {};
        btc_oob_t made = {}; /* as the host does it: beside what is in use */
        btc_oob_create(&made, p256, rnd, this, &d);
        btc_oob_put(&oob[from], &made);
        std::memcpy(d.addr, kAddr[from], 6u);
        return d;
    }
    void pass(int from, bool p256 = true) { take(&oob[1 - from], give(from, p256)); }
    void start()
    {
        for (Node &k : n) {
            k.done = k.ok = k.lk = false;
            k.asked.clear();
        }
        log.clear();
        btc_lmp_start_peripheral(&lmp[P], kAddr[C]);
        btc_lmp_start(&lmp[C], kAddr[P], BTC_LMP_GOAL_CONNECT);
        pump();
    }
    void end()
    {
        wire.clear();
        btc_lmp_link_ended(&lmp[C]);
        btc_lmp_link_ended(&lmp[P]);
    }
    void pump()
    {
        for (int guard = 0; guard < 3000; guard++) {
            if (wire.empty()) {
                if (lmp[C].setup_wait == 0u && lmp[C].enc_wait == 0u) break;
                btc_lmp_on_tick(&lmp[C]); /* it waits for a part of the setup which the module leaves out as the peripheral */
                continue;
            }
            auto x = std::move(wire.front());
            wire.pop_front();
            const int to = 1 - x.first;
            if (filter && !filter(x.first, x.second)) {
                continue;
            }
            const Pdu &p = x.second;
            log.push_back(x);
            if (!lmp[to].is_slave_sim && p.size() >= 2u && (p[0] >> 1) == 3u && p[1] == 17u) {
                btc_lmp_on_encryption_state(&lmp[to], 0u, true);
            }
            btc_lmp_on_pdu(&lmp[to], p.data(), (uint8_t)p.size());
            if (lmp[to].dhkey_ready && lmp[to].ssp_active) {
                std::memcpy(dh, lmp[to].dhkey_le, sizeof(lmp[to].dhkey_le));
                std::memcpy(pk[to], lmp[to].local_pk_le, sizeof(lmp[to].local_pk_le));
                std::memcpy(pk[1 - to], lmp[to].peer_pk_le, sizeof(lmp[to].peer_pk_le));
            }
        }
    }
    int sent(int from, int op, int second = -1, Pdu *last = nullptr) const
    {
        int k = 0;
        for (const auto &x : log) {
            if (x.first == from && (x.second[0] >> 1) == op && (second < 0 || (x.second.size() > 1u && x.second[1] == second))) {
                k++;
                if (last) *last = x.second;
            }
        }
        return k;
    }
    bool paired() const
    {
        return n[C].lk && n[P].lk && std::memcmp(n[C].lkey, n[P].lkey, 16) == 0 && lmp[C].encrypted && lmp[P].encrypted;
    }
    bool failed(uint8_t err = 0x05u) const
    {
        return !n[C].lk && !n[P].lk && !lmp[C].encrypted && !lmp[P].encrypted && ((n[C].done && !n[C].ok) || (n[P].done && !n[P].ok)) &&
               (n[C].err == err || n[P].err == err);
    }
    /* the OOB flag that `from` sent with its IO capability */
    int flag(int from) const
    {
        Pdu p;
        return sent(from, 127, from == C ? 25 : 26, &p) == 1 && p.size() == 5u ? p[3] : -1;
    }
};

static void to_wire(void *ctx, const uint8_t *pdu, uint8_t len)
{
    Node *s = static_cast<Node *>(ctx);
    s->b->wire.push_back({ s->id, Pdu(pdu, pdu + len) });
}

Bench::Bench(bool sc_c, bool sc_p, uint32_t seed) : n{ { this, C }, { this, P } }, prng(seed)
{
    for (int k = 0; k < 2; k++) {
        btc_lmp_ops_t o = {};
        o.ctx = &n[k];
        o.send_lmp = to_wire;
        o.random_bytes = [](void *ctx, uint8_t *out, size_t len) { rnd(static_cast<Node *>(ctx)->b, out, len); };
        o.start_encryption = [](void *ctx, const uint8_t en_rand[16], const uint8_t *) {
            uint8_t p[17] = { (uint8_t)(17u << 1) };
            std::memcpy(&p[1], en_rand, 16u);
            to_wire(ctx, p, 17u);
        };
        o.peripheral_encryption = [](void *ctx, bool on, const uint8_t *) {
            Node *s = static_cast<Node *>(ctx);
            btc_lmp_on_encryption_state(&s->b->lmp[s->id], 0u, on);
        };
#if SOFTBR_WITH_SECURE_CONNECTIONS
        o.start_encryption_aes = [](void *ctx, const uint8_t en_rand[16], const uint8_t *, const uint8_t *) {
            uint8_t p[17] = { (uint8_t)(17u << 1) };
            std::memcpy(&p[1], en_rand, 16u);
            to_wire(ctx, p, 17u);
        };
        o.peripheral_encryption_aes = [](void *ctx, const uint8_t *, const uint8_t *) {
            Node *s = static_cast<Node *>(ctx);
            btc_lmp_on_encryption_state(&s->b->lmp[s->id], 0u, true);
        };
#endif
        o.on_link_key = [](void *ctx, const uint8_t *, const uint8_t lk[16]) {
            Node *s = static_cast<Node *>(ctx);
            s->lk = true;
            std::memcpy(s->lkey, lk, 16u);
        };
        o.on_setup_done = [](void *ctx, bool ok, uint8_t err) {
            Node *s = static_cast<Node *>(ctx);
            s->done = true;
            s->ok   = ok;
            s->err  = err;
        };
        o.on_pairing = [](void *ctx, uint8_t what, uint32_t, bool) { static_cast<Node *>(ctx)->asked.push_back(what); };
        btc_lmp_init(&lmp[k], &o, kAddr[k], k ? "P" : "C", "0000");
        btc_lmp_set_secure(&lmp[k], k ? sc_p : sc_c);
        btc_lmp_set_oob(&lmp[k], &oob[k]);
    }
}

static const uint8_t kNone[16] = {};

/* Ea = f3(DHKey, Na, Nb, rb, IOcapA, A, B) and Eb = f3(DHKey, Nb, Na, ra, IOcapB, B, A) out of what was on the air */
static bool checks_are_right(const Bench &b, const uint8_t *ra, const uint8_t *rb, size_t w)
{
    Pdu ca, cb, na, nb, ea, eb;
    if (b.sent(C, 127, 25, &ca) != 1 || b.sent(P, 127, 26, &cb) != 1 || b.sent(C, 64, -1, &na) != 1 || b.sent(P, 64, -1, &nb) != 1 ||
        b.sent(C, 65, -1, &ea) != 1 || b.sent(P, 65, -1, &eb) != 1) {
        return false;
    }
    uint8_t e[16];
    br_ssp_f3(b.dh, w, &na[1], &nb[1], rb, &ca[2], kAddr[C], kAddr[P], e);
    if (std::memcmp(e, &ea[1], 16) != 0) {
        return false;
    }
    br_ssp_f3(b.dh, w, &nb[1], &na[1], ra, &cb[2], kAddr[P], kAddr[C], e);
    return std::memcmp(e, &eb[1], 16) == 0;
}

/* Data from both, from the one that is called, and from the one that calls */
static int test_directions(bool sc)
{
    for (int who = 1; who < 4; who++) {
        const bool from_c = (who & 1) != 0, from_p = (who & 2) != 0;
        for (uint8_t mode : { BTC_CONFIRM_NONE, BTC_CONFIRM_ASK, BTC_CONFIRM_DISPLAY, BTC_CONFIRM_KEYBOARD }) {
            Bench b(sc, sc, 10u + (uint32_t)who);
            const btc_oob_data_t dp = b.give(P);
            if (from_p) take(&b.oob[C], dp);
            const btc_oob_data_t dc = b.give(C); /* new data to give out leaves what it has got alone */
            const btc_oob_key_t &kc = sc ? dc.p256 : dc.p192, &kp = sc ? dp.p256 : dp.p192;
            CHECK(kc.set && kp.set && std::memcmp(kc.r, kp.r, 16) != 0 && std::memcmp(kc.r, kNone, 16) != 0, "there is data");
            if (from_c) take(&b.oob[P], dc);
            for (btc_lmp_t &l : b.lmp) {
                btc_lmp_set_confirm(&l, mode);
                btc_lmp_set_pairable(&l, false); /* the data is the permission */
            }
            b.start();
            CHECK(b.flag(C) == (from_p ? 1 : 0) && b.flag(P) == (from_c ? 1 : 0), "each says what it has");
            Pdu cap[2];
            CHECK(b.sent(C, 127, 25, &cap[C]) == 1 && b.sent(P, 127, 26, &cap[P]) == 1, "both told");
            for (int k = 0; k < 2; k++) {
                CHECK(cap[k][4] == (mode >= BTC_CONFIRM_DISPLAY || cap[k][3] != 0u ? 5u : 4u), "data is a check against one in between");
            }
            CHECK(b.paired(), "paired: from the caller %d, from the called %d, mode %d", from_c, from_p, mode);
            CHECK(b.n[C].asked.empty() && b.n[P].asked.empty(), "the data is the answer");
            CHECK(b.sent(C, 63) == 0 && b.sent(P, 63) == 0, "the commitments went the other way");
            CHECK(checks_are_right(b, from_c ? kc.r : kNone, from_p ? kp.r : kNone, sc ? 32u : 24u), "as Part H 7.7.4 has it");
            /* the key on the air is the one whose hash was given */
            const size_t w = sc ? 32u : 24u;
            uint8_t h[16];
            for (int k = 0; k < 2; k++) {
                const btc_oob_key_t &q = k == C ? kc : kp;
                br_ssp_f1(b.pk[k], b.pk[k], w, q.r, 0u, h);
                CHECK(!(k == C ? from_c : from_p) || std::memcmp(h, q.c, 16) == 0, "C = f1(PKx, PKx, r, 0)");
            }
            /* used up: what was given out by those whose data was used, and what was got */
            CHECK((b.oob[C].own == 0u) == from_c, "the caller's is used up when it was used");
            CHECK((b.oob[P].own == 0u) == from_p, "the called one's is used up when it was used");
            for (const btc_lmp_t &l : b.lmp) {
                CHECK(!std::memcmp(l.oob_r_own, kNone, 16) && !std::memcmp(l.oob_r_peer, kNone, 16), "no secret stays behind");
            }
            CHECK(b.oob[C].peer == 0u && b.oob[P].peer == 0u, "what was got as well");
            CHECK(!btc_lmp_oob_busy(&b.lmp[C]) && !btc_lmp_oob_busy(&b.lmp[P]), "free for the next");
        }
    }
    std::printf("PASS: data of either side or both, P-%d\n", sc ? 256 : 192);
    return 0;
}

/* Data that is wrong, of another device, for the other curve, or that was never given */
/* A pairing with a PIN that the other one starts */
static bool pin_refused(Bench &b, int to)
{
    Pdu p(17, 0x5A);
    p[0] = (uint8_t)(8u << 1 | (to == C ? 1u : 0u));
    b.wire.clear();
    btc_lmp_on_pdu(&b.lmp[to], p.data(), 17u);
    const bool no = b.wire.size() == 1u && (b.wire[0].second[0] >> 1) == 4u && b.wire[0].second[1] == 8u;
    b.wire.clear();
    return no;
}

static int test_wrong_data(bool sc)
{
    enum { HASH, RANDOM, OTHER_KEY, STALE, CASES };
    for (int to = 0; to < 2; to++) { /* who has got it */
        for (int what = 0; what < CASES; what++) {
            Bench b(sc, sc, 50u + (uint32_t)what);
            btc_lmp_set_pairable(&b.lmp[P], true);
            btc_oob_data_t d = b.give(1 - to);
            btc_oob_key_t &k = sc ? d.p256 : d.p192;
            if (what == HASH) k.c[to == C ? 0 : 15] ^= 1u;
            if (what == RANDOM) k.r[15] ^= 0x80u;
            if (what == OTHER_KEY) { /* somebody in between has a hash of its own */
                Bench m(sc, sc, 999u);
                const btc_oob_data_t e = m.give(1 - to);
                k = sc ? e.p256 : e.p192;
            }
            if (what == STALE) {
                (void)b.give(1 - to); /* new data since */
            }
            take(&b.oob[to], d);
            b.start();
            CHECK(b.failed(), "case %d to %d: no key", what, to);
            CHECK((b.oob[to].peer & (BTC_OOB_P192 | BTC_OOB_P256)) == 0u && b.oob[1 - to].own == 0u, "and the data is gone (Vol 3 Part C 5.2.2.7)");
            CHECK(!std::memcmp(b.oob[to].from192.r, kNone, 16) && !std::memcmp(b.oob[1 - to].seed192, kNone, 16) &&
                  !std::memcmp(b.oob[1 - to].r192, kNone, 16), "also from the memory");
            Pdu no;
            CHECK(b.sent(to, 4, 64, &no) == 1 && no[2] == 0x05u, "at the other's number (4.2.7.3.5.1, .2)");
            /* it does not pair without a check instead: not on this link, not with a PIN, and not on the next */
            CHECK(pin_refused(b, to), "no PIN after it, case %d to %d", what, to);
            for (int again = 0; again < 2; again++) {
                b.end();
                b.start();
                CHECK(!b.n[C].lk && !b.n[P].lk && b.n[to].asked.empty(), "nor later");
                CHECK(pin_refused(b, to), "nor with a PIN");
            }
            b.end();
            if (what == STALE) {
                b.pass(1 - to);
            } else {
                take(&b.oob[to], btc_oob_data_t{});
            }
            b.start();
            CHECK(b.paired() && b.flag(to) == (what == STALE ? 1 : 0), "until there is new data, or the application lets it");
        }
        /* it knows our hash but not our secret */
        Bench b(sc, sc, 60u);
        b.pass(1 - to);
        btc_oob_key_t &q = got(b.oob[to], sc);
        std::memset(q.r, 0, 16u);
        const size_t w = sc ? 32u : 24u;
        b.filter = [&](int from, Pdu &) {
            if (from != to && b.lmp[from].local_pk_sent) { /* and has made the hash fit once it knew the key */
                br_ssp_f1(b.lmp[from].local_pk_le, b.lmp[from].local_pk_le, w, q.r, 0u, q.c);
            }
            return true;
        };
        btc_lmp_set_pairable(&b.lmp[P], true);
        b.start();
        CHECK(b.failed(), "a hash without the secret is not enough");
        CHECK(b.sent(1 - to, 4, 65) == 1 || b.sent(to, 4, 65) == 1, "it comes out at the last check");
    }
    /* one that says it has data of ours: nobody gave it any. No way around the user, whichever of the two it is. */
    for (int liar = 0; liar < 2; liar++) {
        for (int pairable = 0; pairable < 2; pairable++) {
            for (int gave = 0; gave < 3; gave++) { /* nothing, to somebody else, and only for the other curve */
                Bench b(sc, sc, 70u);
                btc_lmp_set_pairable(&b.lmp[P], pairable != 0);
                btc_lmp_set_confirm(&b.lmp[1 - liar], BTC_CONFIRM_ASK);
                if (gave) (void)b.give(1 - liar, gave == 1);
                btc_oob_data_t zero = {};
                std::memcpy(zero.addr, kAddr[1 - liar], 6u);
                zero.p192.set = zero.p256.set = true; /* no hash and a secret of zeros: what "nothing" could be taken for */
                take(&b.oob[liar], zero);
                b.filter = [&](int from, Pdu &) {
                    if (from != liar && b.lmp[from].local_pk_sent) {
                        btc_oob_key_t &k = got(b.oob[liar], sc);
                        br_ssp_f1(b.lmp[from].local_pk_le, b.lmp[from].local_pk_le, sc ? 32u : 24u, k.r, 0u, k.c);
                    }
                    return true;
                };
                b.start();
                CHECK(b.failed(liar == C && !pairable && (!gave || (gave == 2 && sc)) ? 0x18u : 0x05u), "liar %d pairable %d gave %d", liar, pairable, gave);
                CHECK(b.n[1 - liar].asked.empty() && !b.n[1 - liar].lk, "no key and no question");
            }
        }
    }
    { /* nor at one that does without data altogether */
        Bench b(sc, sc, 71u);
        b.pass(P);
        btc_lmp_set_oob(&b.lmp[P], nullptr);
        b.start();
        CHECK(!b.n[C].lk && !b.n[P].lk, "it does not know what the other means");
    }
    { /* 1 is "received", the rest is reserved (Vol 2 Part C, LMP_IO_capability_req) */
        Bench b(sc, sc, 72u);
        b.filter = [](int from, Pdu &p) {
            if (from == C && (p[0] >> 1) == 127u && p[1] == 25u) p[3] = 2u;
            return true;
        };
        b.start();
        CHECK(b.sent(P, 63) == 1, "an ordinary pairing");
    }
    std::printf("PASS: wrong data and claims of data, P-%d\n", sc ? 256 : 192);
    return 0;
}

/* A device that says it is from before 2.1, starts a pairing with the data all the same, calls it off, and then wants one
 * with a PIN. `role`: ours. */
static int test_from_data_to_pin(bool sc)
{
    for (int role = 0; role < 2; role++) {
        for (int told = 0; told < 2; told++) {
            for (int gave = 0; gave < 2; gave++) { /* we have its data, or only it has ours */
                Bench b(sc, sc, 140u);
                b.pass(gave ? role : 1 - role);
                btc_lmp_start_peripheral(&b.lmp[P], kAddr[C]);
                btc_lmp_start(&b.lmp[C], kAddr[P], BTC_LMP_GOAL_CONNECT);
                b.wire.clear();
                const uint8_t tid = role == C ? 1u : 0u, esc = (uint8_t)(127u << 1 | tid);
                Pdu features(9);
                features[0] = (uint8_t)(40u << 1 | tid);
                if (told) btc_lmp_on_pdu(&b.lmp[role], features.data(), 9u);
                const Pdu cap{ esc, 25u, 3u, (uint8_t)gave, 4u }, off{ esc, 29u };
                btc_lmp_on_pdu(&b.lmp[role], cap.data(), 5u);
                CHECK(btc_lmp_oob_busy(&b.lmp[role]) || !told, "begun");
                btc_lmp_on_pdu(&b.lmp[role], off.data(), 2u);
                CHECK(!b.lmp[role].ssp_active, "called off");
                CHECK(pin_refused(b, role), "role %d told %d gave %d", role, told, gave);
            }
        }
    }
    std::printf("PASS: no PIN after a pairing with data, P-%d\n", sc ? 256 : 192);
    return 0;
}

/* New data while a pairing is on its way: not from the moment on that it says who has what */
static int test_no_change_on_the_way(bool sc)
{
    for (int stop = 0; stop < 2; stop++) { /* before the answer to LMP_IO_capability_req, and after it */
        Bench b(sc, sc, 150u);
        b.pass(P);
        b.filter = [&](int from, Pdu &p) { return !(from == P && (stop ? (p[0] >> 1) == 61u : (p[0] >> 1) == 127u && p[1] == 26u)); };
        b.start();
        CHECK(b.lmp[C].ssp_active && btc_lmp_oob_busy(&b.lmp[C]), "in use, stop %d", stop);
        CHECK(btc_lmp_oob_busy(&b.lmp[P]), "there as well");
        b.end();
        CHECK(!btc_lmp_oob_busy(&b.lmp[C]) && !btc_lmp_oob_busy(&b.lmp[P]), "free again");
        for (const btc_lmp_t &l : b.lmp) {
            CHECK(!std::memcmp(l.oob_r_own, kNone, 16) && !std::memcmp(l.oob_r_peer, kNone, 16), "with no secret left in it");
        }
    }
    { /* once both have said that they have nothing, new data is for the next pairing */
        Bench b(sc, sc, 151u);
        b.filter = [&](int from, Pdu &p) { return !(from == C && (p[0] >> 1) == 61u); };
        b.start();
        for (const btc_lmp_t &l : b.lmp) { CHECK(l.ssp_active && !btc_lmp_oob_busy(&l), "nothing in use"); }
    }
    std::printf("PASS: no change of the data on the way, P-%d\n", sc ? 256 : 192);
    return 0;
}

/* Data that does not apply is none: an ordinary pairing, with its question */
static int test_not_for_this_one(bool sc)
{
    { /* of another device */
        Bench b(sc, sc, 80u);
        btc_oob_data_t d = b.give(P);
        d.addr[0] ^= 1u;
        take(&b.oob[C], d);
        b.start();
        CHECK(b.flag(C) == 0 && b.flag(P) == 0 && b.paired() && b.sent(P, 63) == 1, "Just Works");
        CHECK(b.oob[C].peer != 0u && b.oob[P].own != 0u, "kept for the one it is of");
        Bench g(sc, sc, 86u);
        d = g.give(P);
        d.addr[5] ^= 0x80u;
        take(&g.oob[C], d);
        g.pass(C);
        g.start();
        CHECK(g.flag(C) == 0 && g.flag(P) == 1 && g.paired() && g.oob[C].peer != 0u, "also when the other side has ours");
    }
    { /* a link that is only for the name of the other one */
        Bench b(sc, sc, 87u);
        b.pass(P);
        btc_lmp_start(&b.lmp[C], kAddr[P], BTC_LMP_GOAL_NAME_ONLY);
        b.wire.clear();
        const Pdu req{ (uint8_t)(127u << 1 | 1u), 25u, 3u, 0u, 4u };
        btc_lmp_on_pdu(&b.lmp[C], req.data(), 5u);
        CHECK(b.wire.size() == 1u && b.wire[0].second == (Pdu{ (uint8_t)(127u << 1 | 1u), 2u, 127u, 25u, 0x18u }), "no pairing there");
    }
    { /* an address and nothing else, as on the tag of many headphones */
        Bench b(sc, sc, 81u);
        btc_oob_data_t d = {};
        std::memcpy(d.addr, kAddr[P], 6u);
        take(&b.oob[C], d);
        b.start();
        CHECK(b.flag(C) == 0 && b.paired(), "Just Works");
    }
    { /* a stranger meets a board that has given data to somebody: not without the user, and the data stays */
        Bench b(sc, sc, 82u);
        const btc_oob_data_t d = b.give(P);
        const btc_oob_key_t &gave = sc ? d.p256 : d.p192;
        btc_lmp_set_confirm(&b.lmp[P], BTC_CONFIRM_ASK);
        b.start();
        CHECK(b.n[P].asked == std::vector<int>{ BTC_PAIR_ASK } && !b.n[P].lk, "asked as ever");
        CHECK(b.lmp[P].ssp_active && !btc_lmp_oob_busy(&b.lmp[P]), "no reason to wait with new data");
        btc_lmp_confirm(&b.lmp[P], true);
        b.pump();
        CHECK(b.paired() && b.oob[P].own != 0u, "paired, the data is still out");
        uint8_t h[16];
        br_ssp_f1(b.pk[P], b.pk[P], sc ? 32u : 24u, gave.r, 0u, h);
        CHECK(std::memcmp(h, gave.c, 16) != 0, "with another key than the one it stands for");
    }
    { /* not discoverable, nothing given: refused as ever */
        Bench b(sc, sc, 83u);
        btc_lmp_set_pairable(&b.lmp[P], false);
        (void)b.give(P);
        b.start();
        CHECK(b.failed(0x18u) && b.oob[P].own != 0u, "a stranger without it does not get in");
    }
    { /* bonded: the key counts, the data waits for a pairing */
        Bench b(sc, sc, 84u);
        b.start();
        CHECK(b.paired(), "bonded");
        b.end();
        b.pass(P);
        b.start();
        CHECK(b.sent(C, 127, 25) == 0 && b.lmp[C].encrypted && b.oob[C].peer != 0u, "no pairing");
    }
    { /* the link ends in the middle: the data is good for the next try */
        Bench b(sc, sc, 85u);
        b.pass(P);
        b.filter = [&](int from, Pdu &p) { return !(from == P && (p[0] >> 1) == 64u); };
        b.start();
        CHECK(!b.n[C].lk && b.oob[C].peer != 0u && b.oob[P].own != 0u, "in the middle");
        b.end();
        b.filter = nullptr;
        b.start();
        CHECK(b.paired() && b.flag(C) == 1, "paired at the next");
    }
    std::printf("PASS: data that is of no use here, P-%d\n", sc ? 256 : 192);
    return 0;
}

#if SOFTBR_WITH_SECURE_CONNECTIONS
/* Table 4.24: data of the curve that this pairing does not use counts as none. The application gave it to be sure of the
 * device, so there is no pairing without it instead: a device in between could say it has the other curve only. */
static int test_other_curve(void)
{
    for (int k = 0; k < 4; k++) {
        const bool sc_c = (k & 1) != 0, sc_p = (k & 2) != 0, both = sc_c && sc_p;
        Bench b(sc_c, sc_p, 90u + (uint32_t)k);
        btc_oob_data_t d = b.give(P);
        (both ? d.p256 : d.p192).set = false;
        take(&b.oob[C], d);
        b.start();
        CHECK(b.failed() && b.sent(C, 127, 25) == 0 && b.oob[C].peer != 0u, "no data for this curve: no pairing");
        b.end();
        take(&b.oob[C], btc_oob_data_t{});
        b.start();
        CHECK(b.paired() && b.flag(C) == 0, "without the data as ever");
        Bench g(sc_c, sc_p, 97u + (uint32_t)k); /* the same at the one that is called */
        d = g.give(C);
        (both ? d.p256 : d.p192).set = false;
        take(&g.oob[P], d);
        g.start();
        Pdu no;
        CHECK(!g.n[P].lk && g.sent(P, 127, 2, &no) == 1 && no[4] == 0x05u && g.oob[P].peer != 0u, "refused");
        Bench e(sc_c, sc_p, 95u + (uint32_t)k);
        e.pass(P);
        e.start();
        CHECK(e.flag(C) == 1 && e.paired() && btc_lmp_key_secure(&e.lmp[C]) == both, "data for both curves: the right one");
        Bench f(sc_c, sc_p, 99u);
        f.pass(P, false);
        f.start();
        CHECK(both ? f.failed() : f.flag(C) == 1 && f.paired(), "a board without Secure Connections gives P-192's only");
    }
    /* nor with a PIN, for a device that says it is from before 2.1 */
    for (int to = 0; to < 2; to++) {
        for (int gave = 0; gave < 2; gave++) {
            Bench b(false, false, 130u);
            if (gave) b.pass(1 - to);
            btc_lmp_start_peripheral(&b.lmp[P], kAddr[C]);
            btc_lmp_start(&b.lmp[C], kAddr[P], BTC_LMP_GOAL_CONNECT);
            b.wire.clear();
            const uint8_t tid = to == C ? 1u : 0u;
            Pdu features(9), auth{ (uint8_t)(4u << 1 | tid), 51u, 6u }, in_rand(17, 0x5A);
            features[0] = (uint8_t)(40u << 1 | tid); /* LMP_features_res: nothing */
            in_rand[0]  = (uint8_t)(8u << 1 | tid);
            btc_lmp_on_pdu(&b.lmp[to], features.data(), 9u);
            btc_lmp_on_pdu(&b.lmp[to], auth.data(), 3u);
            int asked = 0, refused = 0;
            for (const auto &x : b.wire) asked += (x.second[0] >> 1) == 8u;
            b.wire.clear();
            btc_lmp_on_pdu(&b.lmp[to], in_rand.data(), 17u);
            for (const auto &x : b.wire) refused += (x.second[0] >> 1) == 4u && x.second[1] == 8u;
            CHECK(to == P || asked == 1 - gave, "we ask for none, %d", asked);
            CHECK(refused == gave, "and take none: to %d gave %d: %d", to, gave, refused);
        }
    }
    std::printf("PASS: data for either curve\n");
    return 0;
}

#endif

/* PDUs out of their order */
static int test_order(bool sc)
{
    for (int to = 0; to < 2; to++) {
        Bench b(sc, sc, 110u);
        b.pass(P);
        b.pass(C);
        b.filter = [&](int from, Pdu &p) { return !(from == 1 - to && (p[0] >> 1) == 64u); }; /* its number is lost */
        b.start();
        CHECK(!b.n[to].lk && !b.n[to].done && btc_lmp_oob_busy(&b.lmp[to]), "up to the other's number");
        const uint8_t tid = to == C ? 1u : 0u;
        auto refused = [&](Pdu p) {
            const uint8_t op = p[0];
            p[0] = (uint8_t)((op << 1) | tid);
            p.resize(17u, 0x5Au);
            b.wire.clear();
            btc_lmp_on_pdu(&b.lmp[to], p.data(), (uint8_t)p.size());
            const bool r = b.wire.size() == 1u && b.wire[0].second == Pdu{ (uint8_t)((4u << 1) | tid), op, 0x24u };
            b.wire.clear();
            return r;
        };
        CHECK(refused({ 63u }), "a commitment has no place in it");
        CHECK(refused({ 65u }), "no last check before the numbers");
        CHECK(!b.n[to].lk && b.lmp[to].ssp_active, "nothing has come of it");
        b.end();
        CHECK(!btc_lmp_oob_busy(&b.lmp[to]), "the link is gone");
    }
    std::printf("PASS: messages at the wrong place, P-%d\n", sc ? 256 : 192);
    return 0;
}

#if SOFTBR_WITH_SECURE_CONNECTIONS
/* The block for the other channel (Vol 3 Part C 5.2.2.7) */
static int test_block(void)
{
    Bench b(true, true, 120u);
    btc_oob_data_t d = b.give(P);
    d.cod = 0x240414u;
    std::snprintf(d.name, sizeof(d.name), "Speaker");
    uint8_t block[BTC_OOB_BLOCK_MAX];
    std::memset(block, 0xEE, sizeof(block));
    const size_t n = btc_oob_write(&d, block, sizeof(block));
    CHECK(n == 8u + 5u + 4u * 18u + 9u && block[0] == n && block[1] == 0u, "its length, the length included");
    CHECK(std::memcmp(&block[2], kAddr[P], 6) == 0, "the address, least significant octet first");
    CHECK(block[8] == 4u && block[9] == 0x0Du && block[10] == 0x14u && block[11] == 0x04u && block[12] == 0x24u, "class of device");
    CHECK(block[13] == 17u && block[14] == 0x0Eu && std::memcmp(&block[15], d.p192.c, 16) == 0, "hash C-192");
    CHECK(block[31] == 17u && block[32] == 0x0Fu && std::memcmp(&block[33], d.p192.r, 16) == 0, "randomizer R-192");
    CHECK(block[49] == 17u && block[50] == 0x1Du && std::memcmp(&block[51], d.p256.c, 16) == 0, "hash C-256");
    CHECK(block[67] == 17u && block[68] == 0x1Eu && std::memcmp(&block[69], d.p256.r, 16) == 0, "randomizer R-256");
    CHECK(block[85] == 8u && block[86] == 0x09u && std::memcmp(&block[87], "Speaker", 7) == 0, "the name");

    btc_oob_data_t q;
    CHECK(btc_oob_read(block, n, &q), "read back");
    CHECK(std::memcmp(q.addr, d.addr, 6) == 0 && q.cod == d.cod && std::strcmp(q.name, "Speaker") == 0 && q.p192.set && q.p256.set &&
          std::memcmp(q.p192.c, d.p192.c, 16) == 0 && std::memcmp(q.p192.r, d.p192.r, 16) == 0 &&
          std::memcmp(q.p256.c, d.p256.c, 16) == 0 && std::memcmp(q.p256.r, d.p256.r, 16) == 0, "the same");

    for (size_t k = 0; k < n; k++) { /* each length cut out of a buffer of just that size */
        std::vector<uint8_t> cut(block, block + k);
        CHECK(!btc_oob_read(cut.data(), cut.size(), &q), "cut off");
        CHECK(btc_oob_write(&d, cut.data(), k) <= k, "no more than there is room for");
    }
    std::vector<uint8_t> more(block, block + n);
    more.resize(n + 40u, 0xEEu); /* a page of a tag is longer than the block */
    CHECK(btc_oob_read(more.data(), more.size(), &q) && std::strcmp(q.name, "Speaker") == 0, "what follows is not read");

    { /* a long name is cut and says so; the keys go first */
        btc_oob_data_t l = d;
        std::memset(l.name, 'n', sizeof(l.name) - 1u);
        l.name[sizeof(l.name) - 1u] = 0;
        uint8_t small[100];
        const size_t m = btc_oob_write(&l, small, sizeof(small));
        CHECK(m == 100u && small[86] == 0x08u && btc_oob_read(small, m, &q) && std::strlen(q.name) == 13u && q.p256.set, "shortened");
        CHECK(btc_oob_write(&l, small, 84u) == 0u, "no block without the keys");
        CHECK(btc_oob_write(&l, small, 87u) == 85u, "nor a name without a letter");
    }
    { /* C without R: R counts as 0 (Vol 2 Part H 7.2.2). R without C is nothing. A tag of another length is not taken. */
        std::vector<uint8_t> t{ 0, 0 };
        t.insert(t.end(), kAddr[P], kAddr[P] + 6);
        auto tag = [&](uint8_t type, size_t len, uint8_t v) { t.push_back((uint8_t)(len + 1u)); t.push_back(type); t.insert(t.end(), len, v); };
        tag(0x0E, 16, 0x21); tag(0x1E, 16, 0x22); tag(0xFF, 5, 0x23); t.push_back(0); /* the rest is padding */
        t.resize(t.size() + 6u);
        t[0] = (uint8_t)t.size();
        CHECK(btc_oob_read(t.data(), t.size(), &q) && q.p192.set && q.p192.c[0] == 0x21u && !std::memcmp(q.p192.r, kNone, 16) && !q.p256.set,
              "the hash alone, or the secret alone");
        t.resize(8); tag(0x0E, 15, 0x21); t[0] = (uint8_t)t.size();
        CHECK(btc_oob_read(t.data(), t.size(), &q) && !q.p192.set, "a hash that is too short");
        t.resize(8); tag(0x0E, 16, 0x21); tag(0x0F, 15, 0x22); t[0] = (uint8_t)t.size();
        CHECK(btc_oob_read(t.data(), t.size(), &q) && q.p192.set && !std::memcmp(q.p192.r, kNone, 16), "a secret that is too short");
        t.resize(8); tag(0x0D, 2, 0x21); tag(0x0D, 4, 0x21); t[0] = (uint8_t)t.size();
        CHECK(btc_oob_read(t.data(), t.size(), &q) && q.cod == 0u, "a class of device of another length");
        t.resize(8); t.push_back(0); tag(0x0E, 16, 0x21); t[0] = (uint8_t)t.size();
        CHECK(btc_oob_read(t.data(), t.size(), &q) && !q.p192.set, "nothing comes after the padding");
        t.resize(8); tag(0x0E, 16, 0x21); t[0] = (uint8_t)(t.size() - 1u);
        CHECK(!btc_oob_read(t.data(), t.size(), &q), "a tag that goes on after the end");
        t.resize(8); tag(0x09, 40, 'n'); t[0] = (uint8_t)t.size();
        CHECK(btc_oob_read(t.data(), t.size(), &q) && std::strlen(q.name) == 32u, "a long name is cut");
        tag(0x08, 2, 'm'); t[0] = (uint8_t)t.size();
        CHECK(btc_oob_read(t.data(), t.size(), &q) && std::strcmp(q.name, "mm") == 0, "the last name counts, and only it");
        t.resize(8); t[0] = 8;
        CHECK(btc_oob_read(t.data(), t.size(), &q) && !q.p192.set && !q.p256.set, "an address alone");
        t[0] = 7;
        CHECK(!btc_oob_read(t.data(), t.size(), &q), "shorter than an address");
        t.resize(8); t.push_back(40); t.push_back(0x0E); t.resize(20); t[0] = 20;
        CHECK(!btc_oob_read(t.data(), t.size(), &q), "a tag longer than the block");
    }
    /* one that is taken in again after all: the way of the application */
    Bench e(true, true, 121u);
    const btc_oob_data_t g = e.give(P);
    const size_t m = btc_oob_write(&g, block, sizeof(block));
    CHECK(btc_oob_read(block, m, &q), "read");
    take(&e.oob[C], q);
    e.start();
    CHECK(e.paired() && e.flag(C) == 1, "paired by the block");
    std::printf("PASS: the block\n");
    return 0;
}

#endif

/* ---- btc_lmp_set_level: what a pairing has to prove ---- */
enum { DISPLAY_ONLY = 4 }; /* beside BTC_CONFIRM_*: it shows a number and has no buttons, which we never are */

struct User { /* who answers every question with yes, and types what is to be typed */
    Bench &b;
    uint32_t number[2] = {};
    explicit User(Bench &bench) : b(bench) {}
    void go()
    {
        static User *me;
        me = this;
        for (int k = 0; k < 2; k++) {
            b.lmp[k].ops.on_pairing = [](void *ctx, uint8_t what, uint32_t number, bool) {
                Node *s = static_cast<Node *>(ctx);
                s->asked.push_back(what);
                if (what != BTC_PAIR_DONE) me->number[s->id] = number;
            };
        }
        b.start();
        size_t seen[2] = {};
        for (int guard = 0; guard < 8; guard++) {
            for (int k = 0; k < 2; k++) {
                if (b.n[k].asked.size() == seen[k]) continue;
                seen[k] = b.n[k].asked.size();
                const int what = b.n[k].asked.back();
                if (what == BTC_PAIR_TYPE) {
                    char d[8];
                    const bool shown = !b.n[1 - k].asked.empty() && b.n[1 - k].asked.back() == BTC_PAIR_SHOW;
                    std::snprintf(d, sizeof(d), "%06u\r", shown ? (unsigned)number[1 - k] : 123456u);
                    for (const char *p = d; *p; p++) btc_lmp_pair_key(&b.lmp[k], *p);
                } else if (what != BTC_PAIR_DONE) {
                    btc_lmp_confirm(&b.lmp[k], true);
                }
            }
            b.pump();
        }
    }
    bool compared() const { return b.n[C].asked.size() == 2u && b.n[C].asked[0] == BTC_PAIR_COMPARE && number[C] == number[P]; }
};

/* Core Spec Vol 3 Part C Table 5.7, by what each side is; both ask for a check when they can do one */
static bool table_says_checked(int a, int b)
{
    if (a > b) std::swap(a, b);
    if (a <= BTC_CONFIRM_ASK) return false;                                     /* no input and no output on one side */
    if (a == BTC_CONFIRM_DISPLAY && b == DISPLAY_ONLY) return false;            /* a comparison that one side skips */
    return true;                                                                /* compared, or typed */
}

/* Every kind of device against every other, with data passed or without, both levels, on either side */
static int test_levels(bool sc_c, bool sc_p)
{
    int paired = 0, refused = 0;
    const bool sc = sc_c && sc_p;
    for (int mc = 0; mc < 4; mc++) for (int mp = 0; mp < 5; mp++) for (int data = 0; data < 4; data++)
    for (uint8_t lc = 0; lc < 3; lc++) for (uint8_t lp = 0; lp < 3; lp++) {
        Bench b(sc_c, sc_p, 200u + (uint32_t)(mc * 64 + mp * 8 + data));
        if (data & 1) b.pass(C, true);
        if (data & 2) b.pass(P, true);
        btc_lmp_set_confirm(&b.lmp[C], (uint8_t)mc);
        btc_lmp_set_confirm(&b.lmp[P], (uint8_t)(mp == DISPLAY_ONLY ? BTC_CONFIRM_DISPLAY : mp));
        btc_lmp_set_pairable(&b.lmp[P], true);
        btc_lmp_set_level(&b.lmp[C], lc);
        btc_lmp_set_level(&b.lmp[P], lp);
        if (mp == DISPLAY_ONLY) {
            b.filter = [&](int from, Pdu &p) {
                if (from == P && p.size() == 5u && (p[0] >> 1) == 127u && p[1] == 26u) p[2] = b.lmp[P].local_iocap[0] = 0u;
                return true;
            };
        }
        User u(b);
        u.go();
        /* data is no data when it is for the other curve; block and all, what was handed over has both here */
        const bool checked = data != 0 || table_says_checked(mc, mp);
        const uint8_t top = std::max(lc, lp);
        const bool good = top == BTC_LEVEL_ANY || (checked && (top != BTC_LEVEL_SECURE || sc));
        if (mp == DISPLAY_ONLY && (lp != BTC_LEVEL_ANY || (mc == BTC_CONFIRM_KEYBOARD && data == 0))) {
            continue; /* what our own link manager does not know how to be */
        }
        CHECK(good ? b.paired() : !b.n[C].lk && !b.n[P].lk && !b.lmp[C].encrypted && !b.lmp[P].encrypted,
              "modes %d %d data %d levels %u %u: %s", mc, mp, data, lc, lp, good ? "pairs" : "does not pair");
        if (!good) {
            CHECK((b.n[C].done && !b.n[C].ok) || (b.n[P].done && !b.n[P].ok), "and says so");
            CHECK(b.n[C].asked.empty() && b.n[P].asked.empty(), "before anybody is asked, modes %d %d levels %u %u", mc, mp, lc, lp);
            CHECK(b.sent(C, 8) + b.sent(P, 8) == 0, "no PIN instead");
            CHECK(lc != BTC_LEVEL_SECURE || sc || b.sent(C, 127, 25) == 0, "without Secure Connections it does not even begin");
            for (int k = 0; k < 2; k++) CHECK((k ? lp : lc) == 0 || pin_refused(b, k), "nor one the other asks for");
            CHECK(!btc_lmp_key_checked(&b.lmp[C]) && !btc_lmp_key_checked(&b.lmp[P]), "no key");
            refused++;
            continue;
        }
        CHECK(btc_lmp_key_checked(&b.lmp[C]) == checked && (mp == DISPLAY_ONLY || btc_lmp_key_checked(&b.lmp[P]) == checked),
              "modes %d %d data %d levels %u %u: checked %d", mc, mp, data, lc, lp, checked);
        CHECK(btc_lmp_key_secure(&b.lmp[C]) == sc && btc_lmp_key_secure(&b.lmp[P]) == sc, "the curve");
        CHECK(mc != BTC_CONFIRM_DISPLAY || mp != BTC_CONFIRM_DISPLAY || data != 0 || u.compared(), "both were asked for one number");
        /* the level stays for the next link, and the key made here is told once */
        b.end();
        btc_lmp_clear_link_key(&b.lmp[C]);
        btc_lmp_clear_link_key(&b.lmp[P]);
        CHECK(!btc_lmp_key_checked(&b.lmp[C]) && !btc_lmp_key_checked(&b.lmp[P]), "gone with the key");
        paired++;
        if (data != 0 && !(mp == DISPLAY_ONLY && mc == BTC_CONFIRM_KEYBOARD)) { /* used up: the next pairing goes by what the two are */
            u.go();
            const bool c2 = table_says_checked(mc, mp), g2 = top == BTC_LEVEL_ANY || (c2 && (top != BTC_LEVEL_SECURE || sc));
            CHECK(b.paired() == g2 && (!g2 || btc_lmp_key_checked(&b.lmp[C]) == c2), "modes %d %d levels %u %u: the next one", mc, mp, lc, lp);
        }
    }
    std::printf("PASS: levels, Secure Connections %d %d: %d pairings, %d refused\n", sc_c, sc_p, paired, refused);
    return paired > 100 && refused > 100 ? 0 : 1;
}

/* A device from before 2.1, which has the PIN alone: only where any pairing will do; and a stored key is used at any level */
static int test_level_pin()
{
    for (uint8_t lc = 0; lc < 3; lc++) for (uint8_t lp = 0; lp < 3; lp++) {
        Bench b(false, false, 300u);
        btc_lmp_set_level(&b.lmp[C], lc);
        btc_lmp_set_level(&b.lmp[P], lp);
        btc_lmp_set_pairable(&b.lmp[P], true);
        b.filter = [](int, Pdu &p) {
            if (((p[0] >> 1) == 39u || (p[0] >> 1) == 40u) && p.size() == 9u) p[1 + 6] &= (uint8_t)~0x08u; /* no simple pairing */
            if ((p[0] >> 1) == 127u && (p[1] == 3u || p[1] == 4u) && p[2] == 1u) p[4] &= (uint8_t)~0x01u;
            return true;
        };
        b.start();
        const bool good = lc == 0 && lp == 0;
        CHECK(b.paired() == good && (b.sent(C, 8) != 0) == (lc == 0), "PIN, levels %u %u", lc, lp);
        CHECK(!btc_lmp_key_checked(&b.lmp[C]) && !btc_lmp_key_checked(&b.lmp[P]), "it checks nothing");
        if (!good) CHECK(!b.n[C].lk && !b.n[P].lk && (b.n[C].done || b.n[P].done) && !b.n[C].ok, "refused");
        /* which key is good enough is the caller's to say: one that is there is used */
        b.end();
        const uint8_t key[16] = { 1, 2, 3, 4, 5, 6, 7, 8, 9 };
        for (btc_lmp_t &l : b.lmp) btc_lmp_set_link_key(&l, key);
        b.start();
        CHECK(b.lmp[C].encrypted && b.lmp[P].encrypted && b.sent(C, 8) == 0 && !btc_lmp_key_checked(&b.lmp[C]), "a stored key, levels %u %u", lc, lp);
        /* and one that the other has lost is not made up for by less */
        b.end();
        btc_lmp_clear_link_key(&b.lmp[P]);
        b.start();
        CHECK(b.paired() == good, "a lost key, levels %u %u", lc, lp);
    }
    std::printf("PASS: levels and a PIN\n");
    return 0;
}

/* ---- Between the lines of a pairing: what comes at the wrong moment, or from somebody else ---- */
static Pdu ext(uint8_t tid, std::initializer_list<uint8_t> rest)
{
    Pdu p{ (uint8_t)(127u << 1 | tid) };
    p.insert(p.end(), rest);
    return p;
}
static void hear(Bench &b, int to, const Pdu &p) { btc_lmp_on_pdu(&b.lmp[to], p.data(), (uint8_t)p.size()); }
static bool on_wire(const Bench &b, int from, const Pdu &p)
{
    return std::find(b.wire.begin(), b.wire.end(), std::make_pair(from, p)) != b.wire.end();
}

/* The data arrives while the two pair without it: that key is not one that was checked, and accepting it is put off */
static int test_data_comes_late(bool sc)
{
    for (int who = 0; who < 2; who++) for (uint8_t mode : { BTC_CONFIRM_NONE, BTC_CONFIRM_ASK }) for (int stop : { 61, 63, 64, 65 }) {
        Bench b(sc, sc, 400u + (uint32_t)stop);
        btc_lmp_set_confirm(&b.lmp[P], mode);
        int kept_from = -1;
        Pdu kept;
        b.filter = [&](int from, Pdu &p) {
            if (kept_from < 0 && (p[0] >> 1) == stop) { kept_from = from; kept = p; return false; }
            return true;
        };
        User u(b);
        u.go();
        CHECK(kept_from >= 0 && b.lmp[who].ssp_active, "in the middle, at %d", stop);
        CHECK(btc_lmp_pairs_with(&b.lmp[who], kAddr[1 - who]) && !btc_lmp_pairs_with(&b.lmp[who], kAddr[who]), "with that one");
        b.pass(1 - who); /* the host would have waited */
        b.filter = nullptr;
        b.wire.push_back({ kept_from, kept });
        b.pump();
        for (int k = 0; k < 2; k++) if (b.n[k].asked.size() && b.n[k].asked.back() == BTC_PAIR_ASK) btc_lmp_confirm(&b.lmp[k], true);
        b.pump();
        CHECK(b.paired(), "paired as they began, at %d mode %d", stop, mode);
        CHECK(!btc_lmp_key_checked(&b.lmp[C]) && !btc_lmp_key_checked(&b.lmp[P]), "nothing was checked, at %d mode %d", stop, mode);
        CHECK(!btc_lmp_pairs_with(&b.lmp[who], kAddr[1 - who]), "over");
    }
    std::printf("PASS: data that comes during a pairing, P-%d\n", sc ? 256 : 192);
    return 0;
}

/* The pairing was checked, the link is not encrypted yet, and somebody else speaks up: nothing less on this link */
static int test_no_less_after_a_check(bool sc)
{
    for (int data = 0; data < 2; data++) for (int me = 0; me < 2; me++) for (int how = 0; how < 3; how++) {
        Bench b(sc, sc, 500u + (uint32_t)how);
        if (data) b.pass(1 - me);
        for (btc_lmp_t &l : b.lmp) btc_lmp_set_confirm(&l, data ? BTC_CONFIRM_NONE : BTC_CONFIRM_DISPLAY);
        b.filter = [&](int, Pdu &p) { return (p[0] >> 1) != 11u; }; /* no LMP_au_rand arrives */
        User u(b);
        u.go();
        CHECK(b.n[me].lk && btc_lmp_key_checked(&b.lmp[me]) && !b.lmp[me].encrypted, "a checked key, no encryption yet");
        const size_t asked = b.n[me].asked.size();
        const uint8_t tid = me == C ? 1u : 0u;
        b.n[me].lk = false;
        b.wire.clear();
        if (how == 0) {
            if (me == P) continue; /* it has asked nothing */
            hear(b, me, { (uint8_t)(4u << 1), 11u, 0x06u });
        } else if (how == 1) {
            if (me == P) continue;
            Pdu wrong(sc ? 17 : 5, 0x55);
            wrong[0] = (uint8_t)((sc ? 11u : 12u) << 1);
            hear(b, me, wrong);
            if (sc) hear(b, me, { (uint8_t)(12u << 1), 1, 2, 3, 4 });
        } else {
            hear(b, me, ext(tid, { 25u, 3u, 0u, 4u }));
            CHECK(!b.lmp[me].ssp_active, "no second pairing without a check, me %d data %d", me, data);
        }
        if (b.lmp[me].ssp_active) hear(b, me, ext(0u, { 26u, 3u, 0u, 4u })); /* it pairs anew: with "neither keys nor a display" */
        CHECK(!b.lmp[me].ssp_active && !b.n[me].lk && b.n[me].asked.size() == asked, "me %d data %d how %d: refused, and nobody is asked", me, data, how);
        /* the next link is another one */
        b.end();
        btc_lmp_clear_link_key(&b.lmp[C]);
        btc_lmp_clear_link_key(&b.lmp[P]);
        for (btc_lmp_t &l : b.lmp) btc_lmp_set_confirm(&l, BTC_CONFIRM_NONE);
        for (btc_oob_t &o : b.oob) o = {};
        b.filter = nullptr;
        b.start();
        CHECK(b.paired(), "any pairing will do there");
    }
    std::printf("PASS: nothing less after a check, P-%d\n", sc ? 256 : 192);
    return 0;
}

#if SOFTBR_WITH_SECURE_CONNECTIONS
/* A central that remembers our features asks for none, and shows none of its own: we ask. Or it does not wait for us. */
static int test_features_from_memory(void)
{
    for (int how = 0; how < 3; how++) for (int key = 0; key < 3; key++) for (uint8_t lvl = 0; lvl < 3; lvl++) for (int sc_c = 0; sc_c < 2; sc_c++) {
        if (lvl == BTC_LEVEL_SECURE && !sc_c) continue;
        Bench b(sc_c != 0, true, 600u + (uint32_t)how);
        for (btc_lmp_t &l : b.lmp) {
            btc_lmp_set_confirm(&l, BTC_CONFIRM_DISPLAY);
            btc_lmp_set_level(&l, lvl);
        }
        static const uint8_t k[16] = { 9, 8, 7, 6, 5, 4, 3, 2, 1 };
        if (key == 2 && !sc_c) continue;
        if (key) for (btc_lmp_t &l : b.lmp) { btc_lmp_set_link_key(&l, k); btc_lmp_set_key_secure(&l, key == 2); }
        std::vector<std::pair<int, Pdu>> late;
        b.filter = [&](int from, Pdu &p) {
            const bool x = (p[0] >> 1) == 127u;
            if (how != 1 && from == C && x && p[1] == 3u) { /* out of its memory */
                Pdu r = ext(0u, { 4u, p[2], 2u, 0, 0, 0, 0, 0, 0, 0, 0 });
                if (p[2] == 1u) r[4] = 0x09u;
                if (p[2] == 2u) r[5] = 0x03u;
                b.wire.push_front({ P, r });
                return false;
            }
            if (how == 2 && from == C && x && p[1] == 4u) { late.push_back({ from, p }); return false; } /* its answers take their time */
            return true;
        };
        User u(b);
        u.go();
        for (int guard = 0; guard < 6 && !late.empty(); guard++) {
            CHECK(!b.lmp[P].encrypted && b.sent(P, 127, 26) == 0 && b.sent(P, 12) == 0, "waits, how %d key %d level %d", how, key, lvl);
            auto now = std::move(late);
            late.clear();
            const auto f = b.filter;
            b.filter = nullptr;
            for (auto &m : now) hear(b, P, m.second);
            b.filter = f;
            b.pump();
        }
        if (how == 2 && key == 0) { /* the questions came after that */
            for (btc_lmp_t &l : b.lmp) if (l.pair_prompt) btc_lmp_confirm(&l, true);
            b.pump();
        }
        CHECK(b.lmp[C].encrypted && b.lmp[P].encrypted, "how %d key %d level %d, theirs %d: up", how, key, lvl, sc_c);
        CHECK(btc_lmp_link_secure(&b.lmp[P]) == (sc_c != 0) && btc_lmp_link_secure(&b.lmp[C]) == (sc_c != 0), "with what both have");
        CHECK(key ? b.sent(C, 127, 25) == 0 : b.paired(), "how %d key %d: no pairing but the one that is needed", how, key);
        CHECK(b.sent(P, 127, 2) == 0 && b.sent(P, 4) == 0, "nothing refused");
        for (uint8_t page = 1; page < 3; page++) {
            int n = 0;
            for (const auto &x : b.log) n += x.first == P && (x.second[0] >> 1) == 127u && x.second[1] == 3u && x.second[2] == page;
            CHECK(n <= 1, "page %d asked for %d times", page, n);
        }
    }
    std::printf("PASS: a central that knows our features already\n");
    return 0;
}

/* The peripheral authenticates of its own accord, before it takes the connection */
static int test_peripheral_authenticates_first(void)
{
    static const uint8_t k[16] = { 9, 8, 7, 6, 5, 4, 3, 2, 1 }, rp[16] = { 1, 1, 2, 3, 5, 8, 13, 21 };
    for (int early = 0; early < 2; early++) {
        Bench b(true, true, 700u);
        for (btc_lmp_t &l : b.lmp) { btc_lmp_set_link_key(&l, k); btc_lmp_set_key_secure(&l, true); }
        std::vector<std::pair<int, Pdu>> held;
        b.filter = [&](int from, Pdu &p) {
            const bool hold = from == P && ((p[0] >> 1) == 3u && p[1] == 51u);
            const bool page2 = early && from == P && (p[0] >> 1) == 127u && p[1] == 4u && p[2] == 2u;
            if (hold || page2) held.push_back({ from, p });
            return !hold && !page2;
        };
        b.start();
        CHECK(held.size() == 1u && !b.lmp[C].encrypted, "up to there");
        Pdu ask(17);
        ask[0] = (uint8_t)(11u << 1 | 1u);
        std::memcpy(&ask[1], rp, 16);
        hear(b, C, ask);
        if (early) { /* page 2 says that it is to be the secure one: no answer before that */
            CHECK(b.wire.empty(), "waits for page 2");
            hear(b, C, held[0].second);
            held.clear();
        }
        Pdu rc;
        for (const auto &x : b.wire) if (x.first == C && (x.second[0] >> 1) == 11u) rc = x.second;
        CHECK(rc.size() == 17u && (rc[0] & 1u) == 1u, "its number, in the peripheral's transaction");
        if (early) { /* the rest of the setup goes on meanwhile */
            b.wire.erase(std::remove_if(b.wire.begin(), b.wire.end(), [](const std::pair<int, Pdu> &x) { return (x.second[0] >> 1) == 11u; }), b.wire.end());
            b.pump();
        }
        b.wire.clear();
        uint8_t sc4[4], sp4[4], aco[8];
        br_sc_h4_h5(k, kAddr[C], kAddr[P], &rc[1], rp, sc4, sp4, aco);
        if (early) { /* LMP_accepted for the connection may come right in the middle too */
            hear(b, C, { (uint8_t)(3u << 1), 51u });
            CHECK(b.wire.size() == 1u && on_wire(b, C, { (uint8_t)(49u << 1) }), "LMP_setup_complete, and not a second one in the middle of it");
            b.wire.clear();
        }
        hear(b, C, { (uint8_t)(12u << 1 | 1u), sp4[0], sp4[1], sp4[2], sp4[3] });
        CHECK(on_wire(b, C, { (uint8_t)(12u << 1 | 1u), sc4[0], sc4[1], sc4[2], sc4[3] }) && on_wire(b, C, { (uint8_t)(15u << 1), 1u }),
              "answered, and on to encryption");
        b.wire.clear();
        hear(b, C, { (uint8_t)(3u << 1), 51u });
        CHECK(early ? b.wire.empty() : b.wire.size() == 1u && on_wire(b, C, { (uint8_t)(49u << 1) }), "LMP_setup_complete, once");
        b.wire.clear();
        for (int t = 0; t < 4; t++) btc_lmp_on_tick(&b.lmp[C]);
        CHECK(!b.lmp[C].setup_wait && std::none_of(b.wire.begin(), b.wire.end(), [](const std::pair<int, Pdu> &x) { return (x.second[0] >> 1) == 11u; }),
              "no second authentication");
        CHECK(btc_lmp_key_secure(&b.lmp[C]) && !b.lmp[C].setup_finished, "the key stays");
    }
    std::printf("PASS: the peripheral authenticates first\n");
    return 0;
}
#endif

/* Refused for another reason than a lost key: the key is as good as before */
static int test_refused_is_not_lost(bool sc)
{
    static const uint8_t k[16] = { 9, 8, 7, 6, 5, 4, 3, 2, 1 };
    for (uint8_t err : { 0x06, 0x05, 0x23, 0x24, 0x2A }) for (int again = 0; again < 2; again++) {
        Bench b(sc, sc, 800u);
        for (btc_lmp_t &l : b.lmp) { btc_lmp_set_link_key(&l, k); btc_lmp_set_key_secure(&l, sc); }
        int left = again ? 1 : 100;
        b.filter = [&](int from, Pdu &p) {
            if (from != C || (p[0] >> 1) != 11u || left == 0) return true;
            left--;
            b.wire.push_front({ P, { (uint8_t)(4u << 1), 11u, err } });
            return false;
        };
        b.start();
        for (int t = 0; t < 40; t++) { btc_lmp_on_tick(&b.lmp[C]); b.pump(); }
        const bool lost = err == 0x06u || err == 0x05u;
        CHECK((b.sent(C, 127, 25) != 0) == lost, "0x%02X: pairs anew %d", err, lost);
        if (!lost) {
            CHECK(b.lmp[C].has_link_key && std::memcmp(b.lmp[C].link_key, k, 16) == 0, "0x%02X: kept", err);
            const bool up = again && err == 0x24u;
            CHECK(b.lmp[C].encrypted == up && b.n[C].done && b.n[C].ok == up, "0x%02X: asked again %d", err, again);
        }
    }
    std::printf("PASS: a refusal that says nothing about the key, P-%d\n", sc ? 256 : 192);
    return 0;
}

/* Encryption is for two that have shown each other the key (4.2.5) */
static int test_encryption_needs_authentication(bool sc)
{
    static const uint8_t k[16] = { 9, 8, 7, 6, 5, 4, 3, 2, 1 };
    for (int skip = 0; skip < 2; skip++) {
        Bench b(sc, sc, 900u);
        btc_lmp_set_link_key(&b.lmp[P], k);
        btc_lmp_set_key_secure(&b.lmp[P], sc);
        b.filter = [&](int from, Pdu &p) { return !(from == C && ((p[0] >> 1) == 11u || ((p[0] >> 1) == 127u && p[1] == 25u))); };
        b.start(); /* the central has no key and does not say so */
        b.wire.clear();
        if (!skip) {
            hear(b, P, { (uint8_t)(15u << 1), 1u });
            CHECK(on_wire(b, P, { (uint8_t)(4u << 1), 15u, 0x25u }), "not yet");
        }
        hear(b, P, { (uint8_t)(16u << 1), 16u });
        Pdu go(17, 0x77);
        go[0] = (uint8_t)(17u << 1);
        hear(b, P, go);
        CHECK(!b.lmp[P].encrypted && !b.lmp[P].enc_settled && on_wire(b, P, { (uint8_t)(4u << 1), 17u, 0x24u }), "nor so");
    }
    std::printf("PASS: no encryption before an authentication, P-%d\n", sc ? 256 : 192);
    return 0;
}

/* A request for a new pairing while the key is being shown or put to use: later. Only the central may ask in the middle of
 * its own authentication: our answer was wrong for it */
static int test_no_pairing_with_the_key_in_use(bool sc)
{
    static const uint8_t k[16] = { 9, 8, 7, 6, 5, 4, 3, 2, 1 };
    for (int me = 0; me < 2; me++) for (int stop : { 11, 12, 15, 16, 17, 3 }) {
        Bench b(sc, sc, 1200u + (uint32_t)stop);
        for (btc_lmp_t &l : b.lmp) { btc_lmp_set_link_key(&l, k); btc_lmp_set_key_secure(&l, sc); }
        /* as the controller does it: nothing has come through the cipher yet */
        b.lmp[P].ops.peripheral_encryption = [](void *, bool, const uint8_t *) {};
#if SOFTBR_WITH_SECURE_CONNECTIONS
        b.lmp[P].ops.peripheral_encryption_aes = [](void *, const uint8_t *, const uint8_t *) {};
#endif
        b.filter = [&](int, Pdu &p) { return stop == 3 ? (p[0] >> 1) != 3 || p[1] != 17u : (p[0] >> 1) != stop; };
        b.start();
        CHECK(!b.lmp[C].encrypted && !b.lmp[P].encrypted && b.lmp[me].has_link_key, "stopped at %d", stop);
        b.wire.clear();
        const uint8_t tid = me == C ? 1u : 0u;
        const bool may = me == P && stop != 3; /* the peripheral hears of the encryption with 17 */
        hear(b, me, ext(tid, { 25u, 3u, 0u, 4u }));
        CHECK(b.lmp[me].ssp_active == may, "me %d, stopped at %d", me, stop);
        CHECK(may ? on_wire(b, me, ext(tid, { 26u, 3u, 0u, b.lmp[me].local_iocap[2] })) : on_wire(b, me, ext(tid, { 2u, 127u, 25u, 0x24u })),
              "me %d, stopped at %d: the answer", me, stop);
        CHECK(b.lmp[me].has_link_key && std::memcmp(b.lmp[me].link_key, k, 16) == 0, "the key stays until there is another");
    }
    std::printf("PASS: no pairing while the key is in use, P-%d\n", sc ? 256 : 192);
    return 0;
}

#if SOFTBR_WITH_SECURE_CONNECTIONS
/* A request for a pairing waits for the central's pages: no PIN meanwhile, and none of it when the central calls it off */
static int test_request_waits()
{
    for (int how = 0; how < 4; how++) {
        Bench b(true, true, 1300u + (uint32_t)how);
        std::vector<Pdu> late;
        b.filter = [&](int from, Pdu &p) {
            if (from != C) return true;
            if ((p[0] >> 1) == 127u && p[1] == 4u) { late.push_back(p); return false; }
            return (p[0] >> 1) != 127u || p[1] != 3u; /* it asks for nothing */
        };
        b.start();
        CHECK(late.size() == 1u, "asked for page 1");
        b.wire.clear();
        hear(b, P, ext(0u, { 25u, 3u, 0u, 4u }));
        CHECK(b.wire.empty() && !b.lmp[P].ssp_active, "it waits");
        if (how == 1) {
            Pdu pin(17, 0x33);
            pin[0] = (uint8_t)(8u << 1);
            hear(b, P, pin);
            CHECK(on_wire(b, P, { (uint8_t)(4u << 1), 8u, 0x24u }), "no PIN instead");
        } else if (how == 2) {
            hear(b, P, ext(0u, { 27u }));
        }
        b.wire.clear();
        b.filter = nullptr;
        if (how == 3) {
            hear(b, P, ext(0u, { 2u, 127u, 3u, 0x1Fu })); /* it has no such page after all */
        } else {
            hear(b, P, late[0]);
        }
        for (int n = 0; n < 4 && !b.wire.empty(); n++) { /* page 2 */
            auto x = b.wire.front();
            b.wire.pop_front();
            if (x.first == P && (x.second[0] >> 1) == 127u && x.second[1] == 3u) {
                CHECK(x.second[2] == 2u, "then for page 2");
                hear(b, P, ext(1u, { 4u, 2u, 2u, 0u, 3u, 0u, 0u, 0u, 0u, 0u, 0u }));
            } else {
                b.wire.push_front(x);
                break;
            }
        }
        CHECK(on_wire(b, P, ext(0u, { 26u, 3u, 0u, b.lmp[P].local_iocap[2] })) == (how != 2), "answered then, unless it is over (%d)", how);
        CHECK(b.lmp[P].ssp_active == (how != 2), "how %d", how);
        for (const auto &x : b.wire) {
            CHECK(how != 2 || (x.second[0] >> 1) != 127u || x.second[1] != 2u, "nor refused: nobody asks any more");
        }
    }
    std::printf("PASS: a request that waits for the pages\n");
    return 0;
}

/* The central asks for our page 1 before it has answered about its features: that shows its own, and is not asked for again */
static int test_shown_with_a_question()
{
    for (int sc_c = 0; sc_c < 2; sc_c++) {
        Bench b(sc_c != 0, true, 1400u);
        std::vector<Pdu> held;
        bool asked = false;
        b.filter = [&](int from, Pdu &p) {
            if (from == C && (p[0] >> 1) == 40u && !asked) { held.push_back(p); return false; }
            if (from == C && (p[0] >> 1) == 127u && p[1] == 3u && !asked) {
                asked = true;
                if (!held.empty()) b.wire.push_front({ C, held[0] }); /* right after this one */
            }
            return true;
        };
        b.start();
        CHECK(asked && held.size() == 1u, "in that order");
        CHECK(b.paired() && btc_lmp_link_secure(&b.lmp[P]) == (sc_c != 0), "paired with what both have");
        CHECK(b.sent(P, 127, 3) == sc_c, "only page 2 is asked for, if at all: %d", b.sent(P, 127, 3));
    }
    std::printf("PASS: pages shown with a question\n");
    return 0;
}
#endif

#if SOFTBR_WITH_ROLE_SWITCH
/* The two change places: not in the middle of a pairing, an authentication or the setup */
static int test_no_switch_in_the_middle(bool sc)
{
    static int switched;
    for (int me = 0; me < 2; me++) for (int stop : { 40, 51, 127, 61, 63, 65, 11, 12, 15, 16, 0 }) {
        Bench b(sc, sc, 1000u + (uint32_t)stop);
        for (btc_lmp_t &l : b.lmp) {
            l.ops.role_switch = [](void *, uint32_t, uint16_t) { switched++; };
            l.ops.request_switch = [](void *, uint8_t) {};
            l.ops.stop_encryption = [](void *) {};
            btc_lmp_set_role_switch(&l, true, false);
        }
        switched = 0;
        b.filter = [&](int, Pdu &p) { return stop == 0 || (p[0] >> 1) != stop; };
        b.start();
        CHECK(b.lmp[me].setup_finished == (stop == 0), "stopped at %d", stop);
        b.wire.clear();
        const uint8_t tid = me == C ? 1u : 0u;
        if (stop == 0) btc_lmp_on_encryption_state(&b.lmp[me], 0u, false);
        hear(b, me, { (uint8_t)(19u << 1 | tid), 0, 1, 0, 0 });
        CHECK(switched == (stop == 0), "me %d, stopped at %d: %d", me, stop, switched);
        if (stop != 0) {
            CHECK(on_wire(b, me, { (uint8_t)(4u << 1 | tid), 19u, 0x21u }), "refused");
            CHECK(!btc_lmp_request_switch(&b.lmp[me]), "nor do we ask");
        }
    }
    { /* a new pairing on a link that is up */
        Bench b(sc, sc, 1050u);
        b.lmp[C].ops.role_switch = [](void *, uint32_t, uint16_t) { switched++; };
        btc_lmp_set_role_switch(&b.lmp[C], true, false);
        b.start();
        btc_lmp_on_encryption_state(&b.lmp[C], 0u, false);
        hear(b, C, ext(1u, { 25u, 3u, 0u, 4u }));
        CHECK(b.lmp[C].ssp_active, "it pairs again");
        b.wire.clear();
        switched = 0;
        hear(b, C, { (uint8_t)(19u << 1 | 1u), 0, 1, 0, 0 });
        CHECK(switched == 0 && on_wire(b, C, { (uint8_t)(4u << 1 | 1u), 19u, 0x2Au }), "one thing at a time");
    }
    std::printf("PASS: no change of places in the middle, P-%d\n", sc ? 256 : 192);
    return 0;
}
#endif

/* The rest of what the review had: a new key is not a checked one, and the reason for a request that comes too late */
static int test_small_things()
{
    Bench b(false, false, 1100u);
    b.pass(P);
    b.start();
    CHECK(b.paired() && btc_lmp_key_checked(&b.lmp[C]), "checked");
    const uint8_t k[16] = { 4, 4, 4 };
    btc_lmp_set_link_key(&b.lmp[C], k);
    CHECK(!btc_lmp_key_checked(&b.lmp[C]), "another key");
    Bench c(false, false, 1101u);
    c.filter = [&](int from, Pdu &p) { return !(from == P && (p[0] >> 1) == 63u); };
    c.start();
    CHECK(c.lmp[C].ssp_active && c.lmp[C].ssp_we_initiated && c.lmp[C].tx_encap_hdr_sent, "in the middle");
    c.wire.clear();
    hear(c, C, ext(1u, { 25u, 3u, 0u, 4u }));
    CHECK(c.wire.size() == 1u && c.wire[0].second == ext(1u, { 2u, 127u, 25u, 0x24u }), "not allowed now, and no collision");
    std::printf("PASS: small things\n");
    return 0;
}

/* One in N of them with "K N" after the name: they run side by side. */
int main(int argc, char **argv)
{
    const bool Sc = SOFTBR_WITH_SECURE_CONNECTIONS != 0;
    std::vector<std::function<int()>> all{ test_level_pin, test_small_things };
    for (int sc = 0; sc < 1 + Sc; sc++) {
        for (int (*t)(bool) : { test_directions, test_wrong_data, test_not_for_this_one, test_order, test_from_data_to_pin, test_no_change_on_the_way,
                                test_data_comes_late, test_no_less_after_a_check, test_refused_is_not_lost, test_encryption_needs_authentication,
                                test_no_pairing_with_the_key_in_use }) {
            all.push_back([t, sc] { return t(sc != 0); });
        }
#if SOFTBR_WITH_ROLE_SWITCH
        all.push_back([sc] { return test_no_switch_in_the_middle(sc != 0); });
#endif
        all.push_back([sc] { return test_levels(sc != 0, sc != 0); });
    }
#if SOFTBR_WITH_SECURE_CONNECTIONS
    all.insert(all.end(), { test_features_from_memory, test_peripheral_authenticates_first, test_request_waits, test_shown_with_a_question, test_other_curve, test_block,
                            [] { return test_levels(true, false); }, [] { return test_levels(false, true); } });
#endif
    const size_t k = argc > 2 ? (size_t)atoi(argv[1]) : 0u, n = argc > 2 ? (size_t)atoi(argv[2]) : 1u;
    int bad = 0;
    for (size_t i = k; i < all.size(); i += n) bad += all[i]();
    std::printf(bad ? "out of band: %d FAILED\n" : "out of band: all passed\n", bad);
    return bad ? 1 : 0;
}
