/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Additional permission under AGPL section 7: see ADDITIONAL-PERMISSION.md */
/*
 * The peer's side of a channel in L2CAP's enhanced retransmission mode, for the fuzz targets of what runs over one
 * (fuzz_browse.cpp, fuzz_cover.cpp). The input gives payloads; numbers and checksum of a frame are made right here.
 */
#pragma once

#include "btc_ertm.h"
#include "btc_l2cap_avdtp.h"

#include <stddef.h>
#include <stdint.h>
#include <cstdlib>
#include <cstring>

namespace {

constexpr uint16_t kControl = 0x0072u, kData = 0x0074u; /* the peer's channels */

struct Reader {
    const uint8_t *p;
    size_t         n, pos = 0u;
    bool    more() const { return pos < n; }
    uint8_t u8() { return pos < n ? p[pos++] : (uint8_t)0u; }
    uint16_t u16() { const uint8_t lo = u8(); return (uint16_t)(lo | (u8() << 8)); }
};

struct Peer {
    btc_upper_t u;
    bool        fail;
    bool        hold;          /* gap_may_send says no */
    uint8_t     ident;         /* of the host's last configuration request */
    uint16_t    control, data; /* the host's channels */
    uint8_t     tx, rx;        /* the peer's numbers */
    uint16_t    mtu;           /* as agreed last: it can change while the channel is open */
    uint16_t    mtu_asked;     /* in the request that the host is answering, 0: nothing about it */
    uint16_t    mtu_part;      /* in the parts before it, of a request in several */
};

void ensure(bool ok)
{
    if (!ok) {
        std::abort();
    }
}

/* The MTU in a configuration request. An option that is longer than the request ends the list, as at the host. */
uint16_t asked_mtu(const uint8_t *p, uint16_t len)
{
    uint16_t mtu = 0u;
    for (uint16_t at = 8u; at + 2u <= len && at + 2u + p[at + 1u] <= len; at = (uint16_t)(at + 2u + p[at + 1u])) {
        if ((p[at] & 0x7Fu) == 1u && p[at + 1u] >= 2u) {
            mtu = (uint16_t)(p[at + 2u] | (p[at + 3u] << 8));
            mtu = mtu < 48u ? (uint16_t)48u : mtu;
        }
    }
    return mtu;
}

void pdu(Peer *c, uint16_t cid, const uint8_t *p, uint16_t len)
{
    uint8_t *b = static_cast<uint8_t *>(std::malloc(4u + len));
    if (!b) {
        return;
    }
    b[0] = (uint8_t)len;
    b[1] = (uint8_t)(len >> 8);
    b[2] = (uint8_t)cid;
    b[3] = (uint8_t)(cid >> 8);
    if (len > 0u) {
        std::memcpy(&b[4], p, len);
    }
    c->mtu_asked = cid == 1u && len >= 8u && p[0] == 0x04u ? asked_mtu(p, len) : (uint16_t)0u;
    btc_upper_on_l2cap_pdu(&c->u, b, (uint16_t)(4u + len));
    std::free(b);
}

/* What the host sends: its channels' numbers, and the frames' limits. */
void host_sent(Peer *c, const uint8_t *b, uint16_t len)
{
    ensure(len >= 4u && (uint16_t)(b[0] | (b[1] << 8)) == len - 4u);
    const uint16_t cid = (uint16_t)(b[2] | (b[3] << 8));
    if (cid == 1u && len >= 12u) {
        if (b[4] == 0x03u && b[12] == 0u && b[13] == 0u) {
            (b[10] == (uint8_t)kControl ? c->control : c->data) = (uint16_t)(b[8] | (b[9] << 8));
        } else if (b[4] == 0x04u) {
            c->ident = b[5];
        }
        const uint16_t theirs = (uint16_t)(b[8] | (b[9] << 8)), last = (uint16_t)(b[10] | (b[11] << 8));
        if ((b[4] == 0x02u && theirs != 1u) || (b[4] == 0x03u && last == kData && b[12] == 0u && b[13] == 0u)) {
            c->mtu      = 672u; /* a new channel, until the peer says something else */
            c->mtu_part = 0u;
        } else if (b[4] == 0x05u && theirs == kData && len >= 14u && b[12] == 0u && b[13] == 0u) {
            const uint16_t mtu = c->mtu_asked != 0u ? c->mtu_asked : c->mtu_part;
            const bool     more = (last & 1u) != 0u;
            c->mtu_part = more ? mtu : (uint16_t)0u;
            c->mtu      = more || mtu == 0u ? c->mtu : mtu;
        }
    } else if (cid == kData && len >= 8u && !(b[4] & 1u)) {
        c->rx = (uint8_t)(((b[4] >> 1) + 1u) & 63u);
        ensure((b[5] >> 6) != 1u || (uint16_t)(b[6] | (b[7] << 8)) <= c->mtu);
        ensure((b[5] >> 6) != 0u || len - 8u <= c->mtu);
    }
}

bool cb_may_send(void *ctx)
{
    return !static_cast<Peer *>(ctx)->hold;
}

/* The peer's configuration: an MTU, and for the channel with the mode its window, tries and frame size. */
void configure(Peer *c, uint16_t ours, const uint8_t *options, uint8_t n)
{
    uint8_t conf[32] = { 0x04u, 0x12u, (uint8_t)(4u + n), 0u, (uint8_t)ours, (uint8_t)(ours >> 8), 0u, 0u };
    std::memcpy(&conf[8], options, n);
    pdu(c, 1u, conf, (uint16_t)(8u + n));
}

/* A channel the peer asks for, and the answer to the host's request; then the configuration. */
void open_channel(Peer *c, uint16_t psm, uint16_t theirs, const uint8_t *options, uint8_t n)
{
    const uint8_t req[8] = { 0x02u, 0x11u, 4u, 0u, (uint8_t)psm, (uint8_t)(psm >> 8), (uint8_t)theirs, (uint8_t)(theirs >> 8) };
    pdu(c, 1u, req, sizeof(req));
    const uint16_t ours = theirs == kControl ? c->control : c->data;
    configure(c, ours, options, n);
    const uint8_t rsp[10] = { 0x05u, c->ident, 6u, 0u, (uint8_t)ours, (uint8_t)(ours >> 8), 0u, 0u, 0u, 0u };
    pdu(c, 1u, rsp, sizeof(rsp));
}

void open_control(Peer *c)
{
    const uint8_t mtu[4] = { 0x01u, 0x02u, 0xA0u, 0x02u };
    open_channel(c, 0x0017u, kControl, mtu, sizeof(mtu));
}

struct Options {
    uint8_t b[15];
};

/* The peer's MTU, window, tries and frame size, from the input */
Options mode_options(Peer *c, Reader *r)
{
    c->mtu = (uint16_t)(48u + r->u16() % 700u);
    const uint16_t mps = (uint16_t)(48u + r->u16() % 700u);
    const uint8_t  window = (uint8_t)(1u + r->u8() % 63u), tries = (uint8_t)(r->u8() % 12u);
    return { { 0x01u, 0x02u, (uint8_t)c->mtu, (uint8_t)(c->mtu >> 8), 0x04u, 0x09u, 0x03u, window, tries, 0u, 0u, 0u, 0u,
               (uint8_t)mps, (uint8_t)(mps >> 8) } };
}

/* A frame of the mode with a right checksum. */
void frame(Peer *c, uint16_t control, const uint8_t *p, uint16_t len)
{
    uint8_t b[4u + 2u + 700u];
    len = len > 660u ? (uint16_t)660u : len;
    const uint16_t n = (uint16_t)(len + 4u);
    b[0] = (uint8_t)n;
    b[1] = (uint8_t)(n >> 8);
    b[2] = (uint8_t)c->data;
    b[3] = (uint8_t)(c->data >> 8);
    b[4] = (uint8_t)control;
    b[5] = (uint8_t)(control >> 8);
    if (len > 0u) {
        std::memcpy(&b[6], p, len);
    }
    const uint16_t crc = btc_ertm_crc(0u, b, (uint16_t)(6u + len));
    b[6u + len] = (uint8_t)crc;
    b[7u + len] = (uint8_t)(crc >> 8);
    pdu(c, c->data, &b[4], n);
}

/* A frame in order, its payload from the input; `right` puts the message's header right. Bits of op: 3: call that,
 * 4 and 5: which part of a message it is, 7: a bit of its control field turned over. */
template <typename F> void data_frame(Peer *c, Reader *r, uint8_t op, uint16_t least, F right)
{
    uint16_t len = r->u16();
    len = (uint16_t)(len % 661u);
    len = len > r->n - r->pos ? (uint16_t)(r->n - r->pos) : len;
    uint16_t control = (uint16_t)((((op >> 4) & 3u) << 14) | ((uint16_t)c->rx << 8) | ((uint16_t)c->tx << 1));
    uint8_t  p[661];
    std::memcpy(p, r->p + r->pos, len);
    r->pos += len;
    if ((op & 8u) && len >= least) {
        right(p, len);
    }
    c->tx = (uint8_t)((c->tx + 1u) & 63u);
    if (op & 0x80u) {
        control = (uint16_t)(control ^ (1u << (r->u8() & 15u)));
    }
    frame(c, control, p, len);
}

/* A supervisory frame; most say what has come. */
void supervisory(Peer *c, Reader *r, uint8_t op)
{
    uint16_t control = (uint16_t)(0x0001u | ((op >> 1) & 0x0Cu) | ((op & 0x20u) ? 0x10u : 0u) | ((op & 0x40u) ? 0x80u : 0u) |
                                  ((uint16_t)c->rx << 8));
    if (op & 0x80u) {
        control = (uint16_t)(control ^ (r->u8() << 8));
    }
    frame(c, control, nullptr, 0u);
}

/* A message of the control channel. */
void control_message(Peer *c, Reader *r, uint8_t op)
{
    uint8_t p[13u + 16u] = { (uint8_t)(op & 0xF0u), 0x11u, 0x0Eu, r->u8(), 0x48u, 0x00u, 0x00u, 0x19u, 0x58u, r->u8(), 0u, 0u, 0u };
    if (op & 8u) {
        p[0] = (uint8_t)(p[0] | 2u);
    }
    const uint8_t n = (uint8_t)(r->u8() % 17u);
    p[12] = n;
    for (uint8_t i = 0u; i < n; i++) {
        p[13u + i] = r->u8();
    }
    pdu(c, c->control, p, (uint16_t)(13u + n));
}

/* Signalling, as it comes. */
void signalling(Peer *c, Reader *r, uint8_t op)
{
    uint8_t       p[24];
    const uint8_t n = (uint8_t)(r->u8() % 21u);
    p[0] = r->u8();
    p[1] = (op & 0x10u) ? c->ident : r->u8();
    p[2] = n;
    p[3] = 0u;
    for (uint8_t i = 0u; i < n; i++) {
        p[4u + i] = r->u8();
    }
    pdu(c, 1u, p, (uint16_t)(4u + n));
}

} /* namespace */
