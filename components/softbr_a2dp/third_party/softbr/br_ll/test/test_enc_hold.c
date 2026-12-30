/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Additional permission under AGPL section 7: see ADDITIONAL-PERMISSION.md */
/*
 * Encryption that stops, pauses and starts (Core Spec Vol 2 Part C 4.2.5.3 to 4.2.5.6), with a peer that does not keep to
 * the order: nothing of the user's goes out in clear, and it all goes on afterwards.
 */
#include "br_engine_int.h"

#include <stdio.h>
#include <string.h>

#define CHECK(cond, msg) do { \
	if (!(cond)) { \
		fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg)); \
		return 1; \
	} \
} while (0)

static uint32_t g_now, g_on, g_off; /* BR_VSEVT_ENC_STATE: on, off */
static uint8_t  g_status;           /* of the last HCI_Command_Complete */
static uint8_t  g_voice;            /* Packet_Status_Flag of the last voice packet */

static int  m_tx(void *ctx, const br_radio_tx_req_t *tx) { (void)ctx; (void)tx; return 0; }
static int  m_rx(void *ctx, const br_radio_rx_req_t *rx) { (void)ctx; (void)rx; return 0; }
static int  m_tx_rx(void *ctx, const br_radio_tx_req_t *tx, const br_radio_rx_req_t *rx) { (void)ctx; (void)tx; (void)rx; return 0; }
static void m_void(void *ctx) { (void)ctx; }
static void m_caps(void *ctx, br_radio_caps_t *out) { (void)ctx; out->sched_lead_us = 200u; out->max_pipelined_slots = 4u; }
static uint32_t m_now(void *ctx) { (void)ctx; return g_now; }
static void m_rand(void *ctx, uint8_t *b, uint16_t n) { (void)ctx; memset(b, 0x42, n); }
static void m_timer(void *ctx, uint32_t d) { (void)ctx; (void)d; }
static void m_host(void *ctx, const uint8_t *h4, uint16_t len)
{
	(void)ctx;
	if (len >= 12u && h4[1] == BR_HCI_EVT_VENDOR && h4[7] == BR_VSEVT_ENC_STATE) {
		*(h4[11] ? &g_on : &g_off) += 1u;
	} else if (len >= 7u && h4[1] == BR_HCI_EVT_CMD_COMPLETE) {
		g_status = h4[6];
	} else if (h4[0] == BR_H4_SCO) {
		g_voice = (uint8_t)(h4[2] >> 4);
	}
}

static uint64_t g_mem[24576u / 8u];

/* A link with encryption on. */
static br_engine_t *linked(bool periph)
{
	static const br_platform_ops_t ops = {
		.schedule_tx = m_tx, .schedule_rx = m_rx, .schedule_tx_rx = m_tx_rx, .cancel_all = m_void, .radio_caps = m_caps,
		.hci_to_host = m_host, .now_us = m_now, .random = m_rand, .timer_start = m_timer, .timer_stop = m_void,
	};
	static const uint8_t seed[6] = { 0x24, 0x6F, 0x28, 0xAA, 0xBB, 0xCC };
	g_now = 10000u;
	g_on = g_off = 0u;
	br_engine_t *e = br_engine_init(g_mem, sizeof(g_mem), &ops, seed);
	br_i_link_fields_init(e);
	e->is_slave  = periph;
	e->lt_addr   = 1u;
	e->enc_tx_on = e->enc_rx_on = true;
	return e;
}

static uint8_t g_tid; /* the transaction ID in the top bit of the handle */
static void vendor(br_engine_t *e, uint8_t sub, const uint8_t *arg, uint8_t n)
{
	uint8_t h4[64] = { 0x01u, 0x31u, 0xFCu, (uint8_t)(7u + n), 'B', 'R', 'C', '6', sub, 0x00u, (uint8_t)(0x0Bu | g_tid << 7) };
	if (n != 0u) {
		memcpy(&h4[11], arg, n);
	}
	g_status = 0xFFu;
	(void)br_engine_hci_from_host(e, h4, (uint16_t)(11u + n));
}

static void send_lmp(br_engine_t *e, uint8_t a, uint8_t b)
{
	const uint8_t p[3] = { 2u, a, b };
	vendor(e, BR_VS_SEND_LMP, p, 3u);
}

static void heard(br_engine_t *e, const uint8_t *pdu, uint16_t n)
{
	uint8_t body[20], hdr[2];
	const uint16_t hb = br_acl_hdr_pack(false, BR_LLID_LMP, 1u, n, hdr);
	memcpy(body, hdr, hb);
	memcpy(&body[hb], pdu, n);
	br_i_accept_payload(e, false, body, (uint16_t)(hb + n));
}

static void queue_frame(br_engine_t *e, uint16_t len)
{
	acl_sdu_slot_t *s = &e->acl_q[e->acl_tail];
	memset(s, 0, sizeof(*s));
	memset(s->data, 0xA5, len);
	s->len      = len;
	s->in_use   = true;
	e->acl_tail = (uint8_t)((e->acl_tail + 1u) % BR_ACL_TX_CREDITS);
	e->acl_count++;
}

/* The next packet: its LLID (0: nothing to send), its length and whether it is in cipher. */
typedef struct { uint8_t llid; uint16_t len; bool enc; uint8_t first; } pkt_t;
static pkt_t next(br_engine_t *e)
{
	br_pkt_hdr_t h;
	uint8_t body[240], llid = 0u, flow = 0u, hb = 0u;
	uint16_t n = 0u, len = 0u;
	bool enc = false;
	memset(&h, 0, sizeof(h));
	br_i_prepare_next_acl_tx(e, 0x100u, &h, body, &n, &enc);
	if (n == 0u || !br_acl_hdr_unpack(br_pkt_is_multislot(h.type), body, n, &llid, &flow, &len, &hb)) {
		return (pkt_t){ 0u, 0u, false, 0u };
	}
	return (pkt_t){ llid, len, enc, len ? body[hb] : 0u };
}

static const uint8_t k_no_pause[5] = { (uint8_t)((127u << 1) | 1u), 2u, 127u, 23u, 0x23u };
static const uint8_t k_no_mode[3]  = { (uint8_t)((4u << 1) | 1u), 15u, 0x23u };
static const uint8_t k_started[2]  = { (uint8_t)(3u << 1), 17u };
static const uint8_t k_no_encryption[2] = { (uint8_t)(15u << 1), 0u };
static const uint8_t k_pause[2]    = { (uint8_t)(127u << 1), 23u };

/* Our LMP_stop_encryption_req is out; before the peripheral acknowledges it, it refuses or accepts something. */
static int stop_and_stray(const uint8_t *pdu, uint16_t n)
{
	br_engine_t *e = linked(false);
	queue_frame(e, 100u);
	vendor(e, BR_VS_STOP_ENC_LMP, NULL, 0u);
	CHECK(g_status == 0u, "the stop is taken");
	e->state = BR_STATE_CONNECTED;
	const pkt_t p = next(e);
	CHECK(p.llid == BR_LLID_LMP && p.enc && (p.first >> 1) == 18u, "LMP_stop_encryption_req, in cipher");
	heard(e, pdu, n);
	CHECK(e->enc_hold && g_on == 0u && !br_i_acl_open(e), "a stray answer lets nothing go");
	br_i_process_acl_ack(e);
	CHECK(!e->enc_tx_on && !e->enc_rx_on && g_off == 1u && g_on == 0u, "encryption is off");
	CHECK(e->enc_hold && next(e).llid == 0u, "and the frame waits");
	/* on again: a second start meanwhile is refused, as the answer to the first is on its way */
	const uint8_t start[32] = { 1u, 2u, 3u };
	vendor(e, BR_VS_START_ENC, start, 32u);
	CHECK(g_status == 0u && e->enc_rx_on && !e->enc_tx_on, "started");
	uint8_t other[32] = { 1u, 2u, 3u };
	memset(&other[16], 0x77, 16);
	vendor(e, BR_VS_START_ENC, other, 32u);
	CHECK(g_status == 0x0Cu && e->kc_prime[0] == 0u && e->lmp_count == 1u, "not started twice");
	(void)next(e);
	br_i_process_acl_ack(e);
	CHECK(next(e).llid == 0u, "still waiting");
	heard(e, k_started, 2u);
	CHECK(g_on == 1u && !e->enc_hold, "on again");
	const pkt_t f = next(e);
	CHECK(f.llid == BR_LLID_L2CAP_START && f.enc, "the frame goes, in cipher");
	return 0;
}

/* LMP_start_encryption_req goes in the transaction of the LMP_encryption_mode_req, ours or the peripheral's (4.2.5). */
static int start_in_its_transaction(uint8_t tid)
{
	br_engine_t *e = linked(false);
	vendor(e, BR_VS_STOP_ENC_LMP, NULL, 0u);
	e->state = BR_STATE_CONNECTED;
	(void)next(e);
	br_i_process_acl_ack(e);
	const uint8_t start[32] = { 1u, 2u, 3u }, taken[2] = { (uint8_t)((3u << 1) | tid), 17u };
	g_tid = tid;
	vendor(e, BR_VS_START_ENC, start, 32u);
	g_tid = 0u;
	const pkt_t p = next(e);
	CHECK(g_status == 0u && p.llid == BR_LLID_LMP && p.first == (uint8_t)((17u << 1) | tid), "the start has its ID");
	br_i_process_acl_ack(e);
	heard(e, taken, 2u);
	CHECK(g_on == 1u && e->enc_tx_on, "and is answered with it");
	return 0;
}

/* A central that stops encryption while a piece of a frame of ours has no acknowledgement. */
static int stop_with_a_piece_in_flight(void)
{
	br_engine_t *e = linked(true);
	queue_frame(e, 100u);
	const uint8_t off[17] = { 0u }, on[17] = { 1u, 9u };
	const pkt_t a = next(e);
	CHECK(a.llid == BR_LLID_L2CAP_START && a.enc && a.len < 100u, "the first piece");
	br_i_process_acl_ack(e);
	const pkt_t b = next(e);
	CHECK(b.llid == BR_LLID_L2CAP_CONT && b.enc && b.len > 0u, "the second one");
	vendor(e, BR_VS_SLAVE_ENC, off, 17u);
	send_lmp(e, (uint8_t)(3u << 1), 18u);
	CHECK(!e->enc_tx_on && e->enc_hold, "off");
	const pkt_t c = next(e);
	CHECK(c.llid == BR_LLID_L2CAP_CONT && c.len == 0u, "flushed (Vol 2 Part B 7.6.3): not again in clear");
	br_i_process_acl_ack(e);
	const pkt_t d = next(e);
	CHECK(d.llid == BR_LLID_LMP && !d.enc && (d.first >> 1) == 3u, "LMP_accepted");
	br_i_process_acl_ack(e);
	CHECK(next(e).llid == 0u, "and the frame waits");
	/* on again: the frames go after our LMP_accepted, not before it */
	vendor(e, BR_VS_SLAVE_ENC, on, 17u);
	CHECK(e->enc_tx_on && next(e).llid == 0u, "in cipher, but not answered yet");
	send_lmp(e, (uint8_t)(3u << 1), 17u);
	/* someone without the key asks for no encryption: nothing that is not in cipher counts yet */
	heard(e, k_no_encryption, 2u);
	heard(e, k_pause, 2u);
	CHECK(e->sl.enc_tentative && !e->enc_hold, "requests in clear hold nothing back");
	const pkt_t g = next(e);
	CHECK(g.llid == BR_LLID_LMP && g.enc, "LMP_accepted in cipher");
	br_i_process_acl_ack(e);
	const pkt_t f = next(e);
	CHECK(f.llid == BR_LLID_L2CAP_START && f.enc && f.len == a.len, "the frame from its first byte");
	e->sl.enc_tentative = false; /* the central has the key */
	heard(e, k_pause, 2u);
	CHECK(e->enc_hold, "now they do");
	return 0;
}

/* The requests that end a stretch of cipher, ours or the peer's: the user's frames wait from then on, until a refusal. */
static int asked_and_refused(void)
{
	static const uint8_t k_aes[17] = { (uint8_t)(66u << 1), 1u, 2u };
	static const struct { const uint8_t *ask; uint8_t n; const uint8_t no[5]; uint8_t no_n; } k[] = {
		{ k_no_encryption, 2u, { (uint8_t)(4u << 1), 15u, 0x23u }, 3u },
		{ k_pause, 2u, { (uint8_t)(127u << 1), 2u, 127u, 23u, 0x23u }, 5u },
		{ k_aes, 17u, { (uint8_t)(4u << 1), 66u, 0x23u }, 3u }, /* LMP_pause_encryption_aes_req */
	};
	for (unsigned i = 0u; i < 6u; i++) {
		const bool ours = i >= 3u;
		br_engine_t *e = linked(i % 2u != 0u);
		queue_frame(e, 20u);
		uint8_t p[18] = { k[i % 3u].n };
		memcpy(&p[1], k[i % 3u].ask, k[i % 3u].n);
		if (ours) {
			vendor(e, BR_VS_SEND_LMP, p, (uint8_t)(1u + k[i % 3u].n));
		} else {
			heard(e, k[i % 3u].ask, k[i % 3u].n);
		}
		CHECK(e->enc_hold && !br_i_acl_open(e), "asked: the frames wait");
		p[0] = k[i % 3u].no_n;
		memcpy(&p[1], k[i % 3u].no, k[i % 3u].no_n);
		if (ours) {
			heard(e, k[i % 3u].no, k[i % 3u].no_n);
		} else {
			vendor(e, BR_VS_SEND_LMP, p, (uint8_t)(1u + k[i % 3u].no_n));
		}
		CHECK(!e->enc_hold && br_i_acl_open(e), "refused: they go on");
	}
	return 0;
}

/* Both have asked, and the central has refused the peripheral's request: its own goes on (2.5.1). The transaction ID in the
 * refusal says whose it was. */
static int both_asked(void)
{
	static const uint8_t k_aes = (uint8_t)(66u << 1), k_pau = (uint8_t)(127u << 1), k_mod = (uint8_t)(15u << 1);
	for (unsigned i = 0u; i < 6u; i++) {
		const bool periph = i >= 3u;
		br_engine_t *e = linked(periph);
		queue_frame(e, 20u);
		uint8_t central[18] = { 0u }, own[18] = { 0u }, no[6] = { 0u };
		uint8_t n = 2u, m = 3u;
		if (i % 3u == 0u) {
			n = 17u;
			central[1] = k_aes;
			no[1] = (uint8_t)((4u << 1) | 1u); no[2] = 66u; no[3] = 0x23u;
		} else if (i % 3u == 1u) {
			central[1] = k_pau; central[2] = 23u;
			m = 5u;
			no[1] = (uint8_t)((127u << 1) | 1u); no[2] = 2u; no[3] = 127u; no[4] = 23u; no[5] = 0x23u;
		} else {
			central[1] = k_mod;
			no[1] = (uint8_t)((4u << 1) | 1u); no[2] = 15u; no[3] = 0x23u;
		}
		memcpy(own, central, sizeof(own));
		own[1] |= 1u; /* the peripheral's */
		central[0] = own[0] = n;
		no[0] = m;
		vendor(e, BR_VS_SEND_LMP, periph ? own : central, (uint8_t)(1u + n));
		heard(e, periph ? &central[1] : &own[1], n);
		if (periph) {
			heard(e, &no[1], m);
		} else {
			vendor(e, BR_VS_SEND_LMP, no, (uint8_t)(1u + m));
		}
		CHECK(e->enc_hold && !br_i_acl_open(e), "one of the two goes on");
		/* and that one is refused too */
		no[1] &= 0xFEu;
		if (periph) {
			vendor(e, BR_VS_SEND_LMP, no, (uint8_t)(1u + m));
		} else {
			heard(e, &no[1], m);
		}
		CHECK(!e->enc_hold, "none is left");
	}
	/* a peer that gets the ID wrong, in the refusal of the only one: the frames do not wait for ever */
	br_engine_t *e = linked(true);
	send_lmp(e, (uint8_t)((127u << 1) | 1u), 23u);
	CHECK(e->enc_hold, "asked");
	static const uint8_t k_no[5] = { (uint8_t)(127u << 1), 2u, 127u, 23u, 0x23u };
	heard(e, k_no, 5u);
	CHECK(!e->enc_hold, "refused");
	/* a pause that the central asked for and that is over leaves nothing behind for the peripheral's */
	e->enc_asks = 1u;
	send_lmp(e, (uint8_t)((127u << 1) | 1u), 23u);
	heard(e, k_no, 5u);
	CHECK(!e->enc_hold, "refused again");
	return 0;
}

/* Voice while one side may be in cipher and the other not: an HV3 would be noise, an EV3 fails its CRC. */
static int voice_meanwhile(void)
{
	for (unsigned i = 0u; i < 8u; i++) {
		const bool hold = (i & 1u) != 0u, cipher = (i & 2u) != 0u, esco = (i & 4u) != 0u;
		br_engine_t *e = linked(true);
		e->enc_hold  = hold;
		e->enc_rx_on = cipher;
		br_sco_t *s = &e->sco;
		s->on   = true;
		s->esco = esco;
		s->len  = BR_SCO_PKT_BYTES;
		br_sco_item_t *it = &s->it[0];
		it->rx_tag = TAG_MAKE(PHASE_SCO, 1u);
		it->used = it->picked = it->heard = it->got = true;
		it->res.hdr.type = BR_PKT_HV3;
		const br_radio_rx_ind_t ind = { 0 };
		g_voice = 0xFFu;
		CHECK(br_sco_on_rx(e, it->rx_tag, &ind), "a voice slot's report");
		CHECK(g_voice == (hold && !(esco && cipher) ? 2u : 0u), "silent in between");
	}
	return 0;
}

int main(void)
{
	if (stop_and_stray(k_no_pause, 5u) != 0 || stop_and_stray(k_no_mode, 3u) != 0 || stop_and_stray(k_started, 2u) != 0 ||
	    stop_with_a_piece_in_flight() != 0 || asked_and_refused() != 0 || both_asked() != 0 || voice_meanwhile() != 0 ||
	    start_in_its_transaction(0u) != 0 || start_in_its_transaction(1u) != 0) {
		return 1;
	}
	printf("test_enc_hold: OK\n");
	return 0;
}
