/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Additional permission under AGPL section 7: see ADDITIONAL-PERMISSION.md */
/*
 * Soft-BR peripheral role: inquiry scan, page scan, the peripheral's page response, and the connection as the
 * peripheral (Core Spec Vol 2 Part B 8.3, 8.4.3, 8.5).
 *
 * A peripheral answers one slot (625 us) after the start of the packet it answers. These radios cannot build a
 * packet in the 250 us between the end of a full 1-slot packet and its answer, so every answer is built before the
 * slot: the data packet in flight (or the next one) and a NULL, for an answer after a 1-slot packet and, when the
 * central may send 3-slot packets, after a 3-slot one. The radio interrupt decodes the central's packet with the
 * masks worked out beforehand (br_fast.c) and picks the answer, writing only its header (ARQN). Scanning answers
 * an ID at the time it came plus 625 us; a radio that cannot turn around that fast reports the answer as skipped,
 * and the next windows are laid on the central's slot grid learned from that ID, so the answer is queued with the
 * window (the central's train comes back to the same frequency every 10 ms or so).
 */
#include "br_engine_int.h"
#include <string.h>

#if SOFTBR_WITH_INCOMING /* local change */

#define CLK_MASK           0x0FFFFFFFu

#define SL_SCAN_WIN_US   1250u          /* a scan window searches for the access code this long */
#define SL_SCAN_TURN_US  12500u         /* page scan and inquiry scan take turns this long when both are on */
#define SL_ANSWER_US     625u
#define SL_GRID_US       1280000u       /* a learned slot grid is tried this long (one scan frequency) */
#define SL_GRID_WIN_US   40u
#define SL_RESP_FRAMES   8u             /* pagerespTO */
#define SL_NEW_CONN_US   (32u * BR_TWO_SLOTS_US) /* newconnectionTO */
#define SL_SYNC_WIN_US   30u            /* connected: search this long past the expected time (the radio adds its
                                         * own early margin) */
#define SL_DRIFT_DIV     25000u         /* both clocks at 20 ppm: 1 us of uncertainty per 25 ms without a packet */
#define SL_DRIFT_MAX_US  300u
#define SL_SNIFF_DRIFT_DIV    3700u   /* local change: in Sniff mode the central's clock may be off by 250 ppm (Vol 2 */
#define SL_SNIFF_DRIFT_MAX_US 750u    /* Part B 1.1): room for two lost meetings a second apart before sl_rate knows it */
#define SL_RATE_ONE           (1 << 24)
#define SL_RATE_MAX           (SL_RATE_ONE / 1000 * 6 / 10) /* 600 ppm: 250 on both sides and the crystals */
#define SL_RATE_MIN_US        100000u
#define SL_SNIFF_NEAR         12u     /* clock ticks: how much later the window after an empty one may be */
#define SL_GUARD_US      3000u          /* a report this long after the slot's end is taken as lost */
#define SL_MARGIN_US     110u           /* on top of the radio's lead, as for the central (pick_next_master_clk) */
#define SL_LIGHT_US      300u           /* local change: time to build a window without data, until it is known */
#define SL_BUILD_MAX_US  1600u          /* longest time to build a slot's answers that the lead allows for */
#define SL_INQ_BACKOFF   1024u          /* inquiry response backoff: up to 1023 slots */
#define SL_AFTER_SLOTS   4u     /* so many central slots are tried for it, from the first that can be reached */
#define SL_AFTER_SCORE   2u     /* slot_after.score of a slot just taken up */
#define SL_AFTER_HIT     2u     /* what a hit adds, where a miss takes 1: kept if it works in more than one window of three */
#define SL_AFTER_BEST    12u    /* and at most */
#define SL_AFTER_RETRY   4u     /* slot_after.every at first; doubled up to: */
#define SL_AFTER_RETRIES 128u
#define SL_AFTER_USUAL   0xFFu  /* no slot, but the usual rule */
#define SL_AGAIN         2u     /* so many repetitions of a packet that did not come are waited for, in their slots */
#define SL_STEP_AFTER    3u             /* local change: empty exchanges in a row before the phase step (sl_link_arm) */

/* Local change, off by default (0): a central that sends in every one of its slots (an iPhone, a PC with an Intel radio) acknowledges
 * our packet in the slot right after it, where a C3 or S3 cannot listen (its answer's item ends about when that packet
 * begins). The next packet, which it hears, comes after an answer slot without a packet and so says NAK, always: the same
 * packet went for ever and pairing never ended (seen on the air 2026-12-30: 24 of 24 POLLs we were deaf to said ACK, 32 of
 * 32 that we heard said NAK). A NAK in a later slot says nothing about our packet, so after this many of them, each after
 * another transmission, it counts as delivered. A guess: a packet can be lost that way. Meant to carry the first LMP
 * exchanges to a role switch; it was used with 5 on an ESP32-S3. */
#ifndef SL_BLIND_SENDS
#define SL_BLIND_SENDS 0
#endif

static const br_pkt_hdr_t k_null_hdr = { .lt_addr = 0u, .type = BR_PKT_NULL, .flow = 1u, .arqn = 0u, .seqn = 0u };

/* Our native clock CLKN in 312.5 us ticks. Its wrap with the microsecond clock moves it once every 71 minutes,
 * which only moves the scan frequencies. */
static uint32_t sl_clkn(uint32_t us)
{
	return ((us / 625u) * 2u + (((us % 625u) >= 313u) ? 1u : 0u)) & CLK_MASK;
}

/* The local time of central clock clk (even). */
static uint32_t sl_us_of(const br_slave_t *s, uint32_t clk)
{
	const int32_t d  = (int32_t)(((clk - s->pclk) & CLK_MASK) << 4) >> 4;
	int64_t       us = (int64_t)d * 625 / 2;
#if SOFTBR_WITH_SNIFF
	us += us * s->rate / SL_RATE_ONE; /* local change: 0 but in Sniff mode */
#endif
	return s->pclk_us + (uint32_t)us; /* modulo 2^32, no signed overflow */
}

#if SOFTBR_WITH_SNIFF
/* Local change: a packet came dt us from where it was expected, `since` after the last one. In Sniff mode both clocks may
 * be off by 250 ppm (Vol 2 Part B 1.1), 200 us from one meeting to the next: followed, so that some lost meetings in a
 * row do not put the central outside the window. */
static void sl_rate(br_engine_t *e, int32_t dt, uint32_t since)
{
	br_slave_t *s = &e->sl;
	if (e->sniff.mode == SNIFF_OFF && !e->sniff.due) {
		s->rate = 0;
	} else if (since >= SL_RATE_MIN_US && since < 0x40000000u) {
		const int32_t r = s->rate + (int32_t)((int64_t)dt * SL_RATE_ONE / (int64_t)since) * 3 / 4;
		s->rate = (r > SL_RATE_MAX) ? SL_RATE_MAX : (r < -SL_RATE_MAX) ? -SL_RATE_MAX : r;
	}
}
#endif

/* Local change, role switch: the central's clock now, its local time, and whether a window would reach the instant. */
uint32_t br_slave_central_clk_now(const br_engine_t *e)
{
	const br_slave_t *s = &e->sl;
	const int32_t d = (int32_t)(br_i_now(e) - s->pclk_us);
	const int32_t t = (d >= 0) ? (int32_t)((int64_t)d * 2 / 625) : -(int32_t)((-(int64_t)d * 2 + 624) / 625);
	return (s->pclk + (uint32_t)t) & CLK_MASK;
}

uint32_t br_slave_us_of(const br_engine_t *e, uint32_t clk)
{
	return sl_us_of(&e->sl, clk);
}

bool br_slave_rs_due(br_engine_t *e, uint32_t clk)
{
	if (BR_RS_PHASE(e) != RS_ARMED || !e->rs.to_central) {
		return false;
	}
	const int32_t left = (int32_t)(((e->rs.instant - clk) & CLK_MASK) << 4) >> 4;
	return left < (int32_t)BR_RS_QUIET_TICKS;
}

static uint32_t sl_lead(br_engine_t *e, bool light);

/* The search window of a connection slot: how far before the expected time it opens and how far past it it looks,
 * from the drift since the last packet heard. */
static void sl_win(const br_engine_t *e, uint32_t now, uint32_t *early, uint32_t *m)
{
#if SOFTBR_WITH_SNIFF
	const bool     sniff = e->sniff.mode != SNIFF_OFF || e->sniff.due; /* local change: the central may be there first */
#else
	const bool     sniff = false;
#endif
	const uint32_t most  = sniff ? SL_SNIFF_DRIFT_MAX_US : SL_DRIFT_MAX_US;
	uint32_t w = SL_SYNC_WIN_US + (now - e->sl.sync_us) / (sniff ? SL_SNIFF_DRIFT_DIV : SL_DRIFT_DIV);
	if (w > most) {
		w = most;
	}
	*m     = w;
	*early = (w > 60u) ? w - 60u : 0u; /* the radio opens about 80 us early by itself */
}

#if SOFTBR_WITH_VOICE
uint32_t br_slave_voice_window(br_engine_t *e, uint32_t *early, uint32_t *m)
{
	const br_slave_t *s = &e->sl;
	const uint32_t now = br_i_now(e);
	sl_win(e, now, early, m);
	const uint32_t lead = sl_lead(e, false);
	e->sco.diag.lead_us = lead; /* local change, voice */
	const uint32_t earliest = now + lead;
	uint32_t clk = (br_slave_central_clk_now(e) + 3u) & 0x0FFFFFFCu;
	for (uint8_t i = 0; i < 16u && (int32_t)(sl_us_of(s, clk) - *early - earliest) < 0; i++) {
		clk = (clk + 4u) & CLK_MASK;
	}
	return clk;
}
#endif

static void sl_caps(br_engine_t *e, br_radio_caps_t *caps)
{
	memset(caps, 0, sizeof(*caps));
	if (e->ops.radio_caps) {
		e->ops.radio_caps(e->ops.ctx, caps);
	}
}

static uint32_t sl_lead(br_engine_t *e, bool light)
{
	br_radio_caps_t caps;
	sl_caps(e, &caps);
	return (caps.reply_lead_us != 0u ? caps.reply_lead_us : caps.sched_lead_us) + SL_MARGIN_US + (light ? e->sl.light_us : e->sl.build_us);
}

/* Called when the answers are built: how long that took goes into the next lead. The longest recent one counts; it
 * fades by a sixteenth of the difference per slot. Without it every window of the C6 came too late (2026-12-16). */
static void sl_built(br_engine_t *e, uint32_t since, bool light)
{
	uint16_t *b = light ? &e->sl.light_us : &e->sl.build_us;
	uint32_t t = br_i_now(e) - since;
	if (t > SL_BUILD_MAX_US) {
		t = SL_BUILD_MAX_US;
	}
	*b = (uint16_t)((t >= *b) ? t : *b - (*b - t + 15u) / 16u);
	if (!light && e->sl.light_us > SL_LIGHT_US) {
		/* local change: an exchange without data is built only where one with data takes too long, so one slow build would
		 * have ruled it out for good (2026-12-25: 700 us in the books, 300 to 400 needed) */
		e->sl.light_us = (uint16_t)(e->sl.light_us - (e->sl.light_us - SL_LIGHT_US + 15u) / 16u);
	}
}

static void sl_timer(br_engine_t *e, uint32_t delay_us)
{
	if (e->ops.timer_start) {
		bool any = false; /* local change, voice: no later than the guard of a voice exchange */
		const uint32_t d = br_sco_next_deadline(e, &any);
		if (any) {
			int32_t left = (int32_t)(d - br_i_now(e));
			left = (left < 50) ? 50 : left;
			if ((uint32_t)left < delay_us) {
				delay_us = (uint32_t)left;
			}
		}
		e->ops.timer_start(e->ops.ctx, delay_us);
	}
}

static inline bool BR_ISR_CODE sl_sync_ok(const br_radio_rx_ind_t *ind, uint32_t sw_hi)
{
	if (ind->skipped || !ind->sync_matched) {
		return false;
	}
	if (ind->raw_len == 0u && ind->rx_len == 0u) {
		return ind->rx_hdr == (uint8_t)sw_hi; /* ended early (br_platform.h, id_only): 40 of the 64 bits checked */
	}
	if (ind->raw_payload == NULL || ind->raw_len < 2u) {
		return false;
	}
	uint32_t d = ((uint32_t)ind->rx_hdr | ((uint32_t)ind->rx_len << 8) | ((uint32_t)ind->raw_payload[0] << 16) |
	              ((uint32_t)ind->raw_payload[1] << 24)) ^ sw_hi;
	uint8_t n = 0;
	while (d != 0u) {
		d &= d - 1u;
		n++;
	}
	return n <= 3u;
}

static void sl_clear_x(br_xchg_t *x)
{
	x->armed        = false;
	x->picked       = false;
	x->replied      = false;
	x->replied_data = false;
	x->first_tx     = false;
	x->acked        = false;
	x->late         = false;
	x->nak          = false;
	x->sent_next    = false;
	x->plain        = false;
	x->try_plain    = false;
	x->want         = 0u;
	x->mask_to      = 0u;
	x->mask_first   = 0u;
	x->rx_enc       = false;
	x->has_data     = false;
	x->after        = false;
	x->light        = false;
	x->has_next     = false;
	x->reply_ok[0]  = false;
	x->reply_ok[1]  = false;
	memset(&x->res, 0, sizeof(x->res));
}

static void sl_to_scan(br_engine_t *e)
{
	br_slave_t *s = &e->sl;
	sl_clear_x(&s->x);
	s->st   = (s->scan_enable != 0u && e->ops.schedule_rx_reply) ? SL_SCAN : SL_OFF;
	s->grid = false;
	s->scan_swap_us = br_i_now(e); /* not 0: compared with a clock that wraps */
	if (s->st == SL_SCAN) {
		br_slave_step(e);
	}
}

/* ==== Scanning ==== */

static void sl_inq_backoff(br_engine_t *e)
{
	br_slave_t *s = &e->sl;
	uint8_t r[2] = { 0u, 0u };
	if (e->ops.random) {
		e->ops.random(e->ops.ctx, r, 2u);
	}
	const uint32_t slots = ((uint32_t)r[0] | ((uint32_t)r[1] << 8)) % SL_INQ_BACKOFF;
	s->inq_waiting = true;
	s->inq_wait_us = br_i_now(e) + slots * BR_SLOT_US;
}

static void sl_scan_arm(br_engine_t *e)
{
	br_slave_t *s = &e->sl;
	br_xchg_t  *x = &s->x;
	const uint32_t now = br_i_now(e);
	if (s->inq_waiting && (int32_t)(now - s->inq_wait_us) >= 0) {
		s->inq_waiting = false;
	}
	if (s->grid && (int32_t)(now - s->grid_end_us) >= 0) {
		s->grid = false;
	}
	const bool want_inq  = (s->scan_enable & 1u) != 0u && !s->inq_waiting;
	const bool want_page = (s->scan_enable & 2u) != 0u;
	if (!want_inq && !want_page) {
		if (s->inq_waiting) {
			sl_timer(e, s->inq_wait_us - now);
		}
		return;
	}
	if ((int32_t)(now - s->scan_swap_us) >= 0) {
		s->scan_inquiry = !s->scan_inquiry;
		s->scan_swap_us = now + SL_SCAN_TURN_US;
	}
	bool inquiry = want_inq && (!want_page || s->scan_inquiry);

	uint32_t start = now + sl_lead(e, false);
	const int32_t busy = (int32_t)(s->busy_until_us - start);
#if SOFTBR_WITH_EIR
	const bool answering = s->pend_tag != 0u || s->eir_out;
	s->eir_out = s->eir_out && busy > 0 && busy < 20000;
#else
	const bool answering = s->pend_tag != 0u;
#endif
	if (answering && busy > 0 && busy < 20000) {
		start = s->busy_until_us; /* our answer to the last ID is still on the air */
	}
	uint32_t win   = SL_SCAN_WIN_US;
	if (s->grid) {
		/* the next central slot of the grid: the ID comes back to this frequency on it, sooner or later */
		inquiry = s->grid_inquiry;
		const uint32_t k = (start - s->grid_us + BR_TWO_SLOTS_US - 1u) / BR_TWO_SLOTS_US;
		start = s->grid_us + k * BR_TWO_SLOTS_US;
		win   = SL_GRID_WIN_US;
	}
	const uint32_t clkn = sl_clkn(start);
	const uint32_t giac = br_ulap(BR_LAP_GIAC, BR_DCI_UAP);
	uint64_t sw;
	uint8_t xs, ch;
	br_radio_tx_req_t *tx = &x->reply[0][0];
	s->scan_seq = (uint16_t)(s->scan_seq + 1u);
	if (inquiry) {
		xs = (uint8_t)(((clkn >> 12) + s->inq_n) & 0x1Fu);
		ch = br_hop_inquiry_scan(giac, clkn, s->inq_n);
		sw = br_syncword_from_lap(BR_LAP_GIAC);
		/* our FHS (Core Spec Vol 2 Part B 8.4.3): on the inquiry response hop of the scan frequency, whitened with
		 * X_ir; its clock field is the native clock about when it goes out (within the window) */
		uint8_t xir = 0;
		const uint8_t rch = br_hop_inquiry_rsp(giac, (uint32_t)xs << 12, 0u, &xir);
		br_fhs_t fhs;
		memset(&fhs, 0, sizeof(fhs));
		fhs.parity34        = e->local_cac_sw & 0x3FFFFFFFFULL;
		fhs.lap             = e->local_lap;
		fhs.sr              = 1u;
		fhs.sp              = 2u;
		fhs.uap             = e->local_uap;
		fhs.nap             = e->local_nap;
		fhs.class_of_device = e->cod;
		fhs.lt_addr         = 0u;
		fhs.clk27_2         = (sl_clkn(start + SL_ANSWER_US) >> 2) & 0x03FFFFFFu;
#if SOFTBR_WITH_EIR
		fhs.eir             = e->eir_len != 0u && e->ops.schedule_tx != NULL;
#endif
		uint8_t fhs18[18];
		br_fhs_pack(&fhs, fhs18);
		br_pkt_hdr_t h = { .lt_addr = 0u, .type = BR_PKT_FHS, .flow = 1u, .arqn = 0u, .seqn = 0u };
		(void)br_air_build_packet_tx(sw, BR_DCI_UAP, br_whiten_seed_x(xir), &h, fhs18, 18u, NULL, NULL, rch,
				start + SL_ANSWER_US, e->knobs.tx_mode, tx);
	} else {
		xs = (uint8_t)((clkn >> 12) & 0x1Fu);
		ch = br_hop_page_scan(e->local_ulap, clkn);
		sw = e->local_cac_sw;
		const uint8_t rch = br_hop_slave_page_rsp(e->local_ulap, ((uint32_t)xs << 12) | 2u, 0u);
		br_air_build_id_tx(e->local_cac_sw, rch, start + SL_ANSWER_US, e->knobs.tx_mode, e->knobs.id_ends_with_sync, tx);
	}
	tx->slot_tag = TAG_MAKE(PHASE_REPLY, s->scan_seq);

	br_radio_rx_req_t rx;
	memset(&rx, 0, sizeof(rx));
	rx.anchor_us       = start;
	rx.rx_sync_win_us  = (uint16_t)win;
	rx.max_duration_us = (uint16_t)(win + 100u);
	rx.chan_1mhz       = ch;
	rx.access_addr     = (uint32_t)(sw & 0xFFFFFFFFULL);
	rx.sync_word       = sw;
	rx.id_only         = true;
	rx.allow_short     = true;
	rx.slot_tag        = TAG_MAKE(PHASE_SCAN, s->scan_seq);

	sl_clear_x(x);
	x->kind         = XK_SCAN;
	x->scan_inquiry = inquiry;
	x->sw_hi        = (uint32_t)(sw >> 32);
	x->rx_tag       = rx.slot_tag;
	x->expect_us    = start;
	x->deadline_us  = start + win + SL_ANSWER_US + SL_GUARD_US;
	s->scan_x       = xs;
	x->armed        = true;
	sl_built(e, now, false);
	if (e->ops.schedule_rx_reply(e->ops.ctx, &rx, tx) != 0) {
		x->armed = false;
		sl_timer(e, BR_TWO_SLOTS_US);
		return;
	}
	sl_timer(e, x->deadline_us - now);
}

#if SOFTBR_WITH_EIR
/* Local change: our extended inquiry response behind the FHS that answers the ID of id_us: same channel, same
 * whitening, 1250 us after the FHS's start. Queued when the ID is reported, so 1.8 ms ahead less the report's delay;
 * a radio that refuses it leaves the searching device with the FHS. */
static void sl_eir_send(br_engine_t *e, uint32_t id_us)
{
	br_slave_t *s = &e->sl;
	if (e->eir_len == 0u || e->ops.schedule_tx == NULL) {
		return;
	}
	uint8_t xir = 0;
	const uint8_t ch = br_hop_inquiry_rsp(br_ulap(BR_LAP_GIAC, BR_DCI_UAP), (uint32_t)s->scan_x << 12, 0u, &xir);
	uint8_t body[2u + BR_EIR_TX_MAX];
	const uint16_t hb = br_acl_hdr_pack(br_pkt_is_multislot(e->eir_type), BR_LLID_L2CAP_START, 0u, e->eir_len, body);
	memcpy(&body[hb], e->eir_data, e->eir_len);
	const br_pkt_hdr_t h = { .lt_addr = 0u, .type = e->eir_type, .flow = 0u, .arqn = 0u, .seqn = 0u };
	br_radio_tx_req_t tx;
	(void)br_air_build_packet_tx(br_syncword_from_lap(BR_LAP_GIAC), BR_DCI_UAP, br_whiten_seed_x(xir), &h, body,
			(uint16_t)(hb + e->eir_len), NULL, NULL, ch, id_us + SL_ANSWER_US + BR_EIR_AFTER_US, e->knobs.tx_mode, &tx);
	tx.slot_tag = TAG_MAKE(PHASE_EIR, s->scan_seq);
	if (e->ops.schedule_tx(e->ops.ctx, &tx) != 0) {
		s->diag.eir_refused++;
		return;
	}
	s->diag.eir_sent++;
	s->eir_out       = true;
	s->busy_until_us = tx.anchor_us + tx.duration_us;
}

/* HCI_Write_Extended_Inquiry_Response: FEC_Required, 240 bytes. The shortest packet that holds the significant part, a
 * DM one when it is as short. */
uint8_t br_slave_set_eir(br_engine_t *e, const uint8_t *p, uint8_t plen)
{
	if (plen < 1u + BR_EIR_DATA) {
		return 0x12u;
	}
	const bool fec = p[0] != 0u;
	uint32_t n = 0;
	while (n < BR_EIR_DATA && p[1u + n] != 0u) {
		n += (uint32_t)p[1u + n] + 1u;
	}
	if (n > BR_EIR_DATA) {
		return 0x12u;
	}
	if (n > (fec ? 121u : BR_EIR_TX_MAX)) {
		return 0x36u; /* Extended Inquiry Response Too Large */
	}
	e->eir_type = (n <= 17u) ? BR_PKT_DM1 : (n <= 27u && !fec) ? BR_PKT_DH1 : (n <= 121u) ? BR_PKT_DM3 : BR_PKT_DH3;
	memcpy(e->eir_data, &p[1], n);
	e->eir_len = (uint8_t)n;
	return 0x00u;
}
#endif

static void sl_scan_done(br_engine_t *e, const br_radio_rx_ind_t *ind)
{
	br_slave_t *s = &e->sl;
	br_xchg_t  *x = &s->x;
	x->armed = false;
	if (!sl_sync_ok(ind, x->sw_hi) || ind->rx_timestamp_us == 0u) {
		br_slave_step(e);
		return;
	}
	if (x->scan_inquiry) {
		s->diag.inq_heard++;
#if SOFTBR_WITH_EIR
		if (x->replied) {
			sl_eir_send(e, ind->rx_timestamp_us);
		}
#endif
		/* an answer is counted when the radio reports it sent (br_slave_on_tx), whichever report comes first */
		br_slave_step(e);
		return;
	}
	s->diag.ids_heard++;
	if (!x->replied) {
		br_slave_step(e);
		return;
	}
	s->diag.ids_answered++;
	s->resp_x  = s->scan_x;
	s->resp_us = ind->rx_timestamp_us;
	s->resp_n  = 1u;
	s->grid    = false;
	s->st      = SL_WAIT_FHS;
	br_slave_step(e);
}

/* The answer to an ID could not go out in time: lay the next windows on the central's slot grid. */
static void sl_answer_late(br_engine_t *e, bool inquiry, uint32_t id_us)
{
	br_slave_t *s = &e->sl;
	s->diag.answers_late++;
	if (e->ops.cancel_all) {
		e->ops.cancel_all(e->ops.ctx);
	}
	sl_clear_x(&s->x);
	s->st           = SL_SCAN;
	s->grid         = true;
	s->grid_inquiry = inquiry;
	s->grid_us      = id_us;
	s->grid_end_us  = id_us + SL_GRID_US;
	br_slave_step(e);
}

/* ==== Page response: the central's FHS and our acknowledgement ==== */

/* Local change, role switch (br_engine.c): the new central's FHS comes in the old central slots (ours) from the instant on, on
 * our old channel and access code; the ID answers it as in a page. The new central's slots are the slot offset after them. */
#define SL_RS_WIN_US 50u

static void sl_rs_fhs_arm(br_engine_t *e)
{
	br_slave_t *s = &e->sl;
	br_xchg_t  *x = &s->x;
	br_rs_t    *r = &e->rs;
	const uint32_t now      = br_i_now(e);
	const uint32_t earliest = now + sl_lead(e, false);
	uint32_t k  = r->k;
	uint32_t at = r->t0_us + k * BR_TWO_SLOTS_US;
	while ((int32_t)(at - SL_RS_WIN_US - earliest) < 0) {
		k++;
		at += BR_TWO_SLOTS_US;
	}
	if ((int32_t)(at - r->end_us) >= 0 || k > 64u) {
		br_rs_fail(e);
		return;
	}
	r->k = (uint8_t)k;
	const uint32_t oc  = (r->instant + 4u * k) & CLK_MASK;
	br_afh_state_t *afh = br_i_afh_at(e, oc);
	const uint8_t  ch  = br_hop_connection(e->local_ulap, oc, afh);
	const uint8_t  rch = afh->enabled ? ch : br_hop_connection(e->local_ulap, (oc + 2u) & CLK_MASK, afh);

	sl_clear_x(x);
	br_fast_rx_prepare(&x->fast, e->local_cac_sw, e->local_uap, br_whiten_seed_clk(oc), NULL, 20u);
	br_radio_tx_req_t *tx = &x->reply[0][0];
	br_air_build_id_tx(e->local_cac_sw, rch, at + SL_ANSWER_US, e->knobs.tx_mode, e->knobs.id_ends_with_sync, tx);
	tx->slot_tag = TAG_MAKE(PHASE_REPLY, 0x200u | k);

	br_radio_rx_req_t rx;
	memset(&rx, 0, sizeof(rx));
	rx.anchor_us       = at - SL_RS_WIN_US;
	rx.rx_sync_win_us  = (uint16_t)(2u * SL_RS_WIN_US);
	rx.max_duration_us = (uint16_t)(2u * SL_RS_WIN_US + 450u);
	rx.chan_1mhz       = ch;
	rx.access_addr     = (uint32_t)(e->local_cac_sw & 0xFFFFFFFFULL);
	rx.sync_word       = e->local_cac_sw;
	rx.max_len         = BR_RX_LEN_1SLOT;
	rx.allow_short     = true;
	rx.slot_tag        = TAG_MAKE(PHASE_XCHG, 0x200u | k);

	x->kind        = XK_FHS;
	x->rx_tag      = rx.slot_tag;
	x->expect_us   = at;
	x->deadline_us = at + rx.max_duration_us + SL_ANSWER_US + SL_GUARD_US;
	x->sw_hi       = (uint32_t)(e->local_cac_sw >> 32);
	x->armed       = true;
	sl_built(e, now, false);
	if (e->ops.schedule_rx_reply(e->ops.ctx, &rx, tx) != 0) {
		x->armed = false; /* the same one again while there is time for it, then the next */
		sl_timer(e, 200u);
		return;
	}
	sl_timer(e, x->deadline_us - now);
}

static void sl_rs_fhs_done(br_engine_t *e, const br_radio_rx_ind_t *ind)
{
	br_slave_t *s = &e->sl;
	br_xchg_t  *x = &s->x;
	br_fhs_t fhs;
	uint8_t  bd[6];
	bool ok = x->replied && x->res.crc_ok && x->res.hdr.type == BR_PKT_FHS && ind->rx_timestamp_us != 0u;
	if (ok) {
		br_fhs_unpack(x->body, &fhs);
		br_parts_to_bdaddr(fhs.lap, fhs.uap, fhs.nap, bd);
		ok = memcmp(bd, e->peer_bdaddr, 6) == 0 && fhs.lt_addr != 0u; /* from the device we agreed it with */
	}
	if (!ok) {
		e->rs.k = (uint8_t)(e->rs.k + 1u);
		br_slave_step(e);
		return;
	}
	e->rs.diag.fhs_rx++;
	/* the new piconet: the new central's access code (its LAP, as in a page), clock and hop sequence, no AFH */
	e->peer_lap    = fhs.lap;
	e->peer_uap    = fhs.uap;
	e->peer_nap    = fhs.nap;
	e->peer_ulap   = br_ulap(fhs.lap, fhs.uap);
	e->peer_dac_sw = br_syncword_from_lap(fhs.lap);
	e->lt_addr     = fhs.lt_addr;
	s->pclk            = (fhs.clk27_2 << 2) & CLK_MASK;
	/* its clock at the FHS; that pair of slots began this long before, unless its slots and ours are the same */
	s->pclk_us         = ind->rx_timestamp_us - (e->rs.offset_us ? BR_TWO_SLOTS_US - e->rs.offset_us : 0u);
	s->sync_us         = br_i_now(e);
	s->next_clk        = (s->pclk + 4u) & CLK_MASK;
	s->new_conn_end_us = s->sync_us + BR_RS_TIMEOUT_US;
	s->expect_long     = false;
	s->arqn            = 0u;
	s->data_sent       = false;
	memset(&e->afh, 0, sizeof(e->afh));
	e->afh_pending = false;
	e->rs.phase    = RS_NEW;
	s->st          = SL_NEW_CONN;
	br_slave_step(e);
}

static void sl_fhs_arm(br_engine_t *e)
{
	br_slave_t *s = &e->sl;
	if (BR_RS_PHASE(e) == RS_TDD) {
		sl_rs_fhs_arm(e);
		return;
	}
	br_xchg_t  *x = &s->x;
	const uint32_t now      = br_i_now(e);
	const uint32_t earliest = now + sl_lead(e, false);
	uint8_t  n  = s->resp_n;
	/* the FHS comes at the start of a central slot: 1250 us after an ID in the first half of the central's slot,
	 * 937.5 us after one in the second half (a train sends two IDs per slot); the window takes both */
	uint32_t at = s->resp_us + (uint32_t)n * BR_TWO_SLOTS_US - 313u;
	while ((int32_t)(at - earliest) < 0 && n <= SL_RESP_FRAMES) {
		n++;
		at += BR_TWO_SLOTS_US;
	}
	if (n > SL_RESP_FRAMES) {
		sl_to_scan(e); /* pagerespTO */
		return;
	}
	s->resp_n = n;
	const uint8_t xprs = (uint8_t)((s->resp_x + n) & 0x1Fu);
	const uint8_t ch   = br_hop_slave_page_rsp(e->local_ulap, (uint32_t)s->resp_x << 12, n);
	const uint8_t rch  = br_hop_slave_page_rsp(e->local_ulap, ((uint32_t)s->resp_x << 12) | 2u, n);

	sl_clear_x(x);
	br_fast_rx_prepare(&x->fast, e->local_cac_sw, e->local_uap, br_whiten_seed_x(xprs), NULL, 20u);
	br_radio_tx_req_t *tx = &x->reply[0][0];
	br_air_build_id_tx(e->local_cac_sw, rch, at + 313u + SL_ANSWER_US, e->knobs.tx_mode, e->knobs.id_ends_with_sync, tx);
	tx->slot_tag = TAG_MAKE(PHASE_REPLY, 0x100u | n);

	br_radio_rx_req_t rx;
	memset(&rx, 0, sizeof(rx));
	rx.anchor_us       = at;
	rx.rx_sync_win_us  = (uint16_t)(313u + 2u * SL_SYNC_WIN_US);
	rx.max_duration_us = (uint16_t)(313u + 2u * SL_SYNC_WIN_US + 450u);
	rx.chan_1mhz       = ch;
	rx.access_addr     = (uint32_t)(e->local_cac_sw & 0xFFFFFFFFULL);
	rx.sync_word       = e->local_cac_sw;
	rx.max_len         = BR_RX_LEN_1SLOT;
	rx.allow_short     = true;
	rx.slot_tag        = TAG_MAKE(PHASE_XCHG, 0x100u | n);

	x->kind        = XK_FHS;
	x->rx_tag      = rx.slot_tag;
	x->expect_us   = at + 313u;
	x->deadline_us = at + rx.max_duration_us + SL_ANSWER_US + SL_GUARD_US;
	x->sw_hi       = (uint32_t)(e->local_cac_sw >> 32);
	x->armed       = true;
	sl_built(e, now, false);
	if (e->ops.schedule_rx_reply(e->ops.ctx, &rx, tx) != 0) {
		x->armed = false; /* the same one again while there is time for it, then the next */
		sl_timer(e, 200u);
		return;
	}
	sl_timer(e, x->deadline_us - now);
}

static void sl_fhs_done(br_engine_t *e, const br_radio_rx_ind_t *ind)
{
	br_slave_t *s = &e->sl;
	br_xchg_t  *x = &s->x;
	x->armed = false;
	if (BR_RS_PHASE(e) == RS_TDD) {
		sl_rs_fhs_done(e, ind);
		return;
	}
	if (!x->replied || !x->res.crc_ok || x->res.hdr.type != BR_PKT_FHS || ind->rx_timestamp_us == 0u) {
		s->resp_n = (uint8_t)(s->resp_n + 1u);
		br_slave_step(e);
		return;
	}
	br_fhs_t fhs;
	br_fhs_unpack(x->body, &fhs);
	s->diag.fhs_heard++;
	br_parts_to_bdaddr(fhs.lap, fhs.uap, fhs.nap, e->peer_bdaddr);
	e->peer_lap    = fhs.lap;
	e->peer_uap    = fhs.uap;
	e->peer_nap    = fhs.nap;
	e->peer_ulap   = br_ulap(fhs.lap, fhs.uap);
	e->peer_dac_sw = br_syncword_from_lap(fhs.lap); /* in this role: the central's access code */
	e->lt_addr     = fhs.lt_addr;
	/* "the clock ... at the start of the slot the FHS is sent in": CLK27-2 of it (Vol 2 Part B 6.5.1.4) */
	s->pclk            = (fhs.clk27_2 << 2) & CLK_MASK;
	s->pclk_us         = ind->rx_timestamp_us;
	s->sync_us         = br_i_now(e);
	s->next_clk        = (s->pclk + 4u) & CLK_MASK;
	s->new_conn_end_us = s->sync_us + SL_NEW_CONN_US;
	s->miss_run        = 0u;
	s->last_x_valid    = false;
	s->expect_long     = false;
	s->arqn            = 0u;
	s->data_sent       = false;
	memset(&e->afh, 0, sizeof(e->afh));
	e->afh_pending = false;
	e->enc_rx_on   = false;
	e->enc_tx_on   = false;
	s->enc_stop_tentative = false; /* local change */
	s->st          = SL_NEW_CONN;
	br_slave_step(e);
}

/* ==== Connected ==== */

/* Local change: what the peripheral knows about its central begins here, for a link that came up and for one on which the
 * roles were switched. */
void br_slave_fresh(br_engine_t *e)
{
	br_slave_t *s = &e->sl;
	s->data_sent   = false;
	s->arqn        = 0u;
	s->last_x_valid = false;
	s->last_x_heard = false;
	s->last_x_data = false;
	s->last_x_long = false;
	s->blind_n     = 0u;
	s->skips       = false;
	s->refused     = false;
	s->again_n     = 0u;
	s->ks_d[0]     = 0u;
	s->ks_d[1]     = 0u;
	for (uint8_t i = 0u; i < 2u; i++) {
		s->slot_after[i].step  = SL_AFTER_USUAL;
		s->slot_after[i].score = SL_AFTER_SCORE;
	}
	if (s->light_us == 0u) {
		s->light_us = SL_LIGHT_US;
	}
}

static void sl_link_up(br_engine_t *e)
{
	br_slave_t *s = &e->sl;
	br_i_link_fields_init(e);
	e->is_slave  = true;
	s->st        = SL_LINK;
	br_slave_fresh(e);
	s->diag.links++;
	/* HCI_Connection_Request first, so the host knows the link is one the peer opened (we are the peripheral);
	 * accepted at once */
	uint8_t p[10];
	memcpy(p, e->peer_bdaddr, 6);
	p[6] = 0u;
	p[7] = 0u;
	p[8] = 0u;
	p[9] = 0x01u; /* ACL */
	br_i_send_hci_evt(e, BR_HCI_EVT_CONN_REQUEST, p, sizeof(p));
	br_i_send_conn_complete(e, 0x00u);
}

/* LMP PDUs the baseband acts on itself: LMP_set_afh (Vol 2 Part C 4.1.4) from the central. */
static void sl_sniff_lmp(br_engine_t *e, bool multislot, const uint8_t *body, uint16_t len)
{
	uint8_t llid = 0, flow = 0, hb = 0;
	uint16_t plen = 0;
	if (!br_acl_hdr_unpack(multislot, body, len, &llid, &flow, &plen, &hb) || llid != BR_LLID_LMP || plen < 16u) {
		return;
	}
	const uint8_t *pay = &body[hb];
	if ((pay[0] >> 1) != 60u) {
		return;
	}
	const uint32_t inst27 = (uint32_t)pay[1] | ((uint32_t)pay[2] << 8) | ((uint32_t)pay[3] << 16) |
	                        ((uint32_t)pay[4] << 24);
	br_i_afh_pend(e, (inst27 << 1) & 0x0FFFFFFCu, pay[5] != 0u, &pay[6]);
}

/* Local change: one random bit, from the platform's random source eight at a time. */
static bool sl_coin(br_engine_t *e)
{
	br_slave_t *s = &e->sl;
	if (s->coin_n == 0u) {
		s->coin = 0x5Au;
		if (e->ops.random) {
			e->ops.random(e->ops.ctx, &s->coin, 1u);
		}
		s->coin_n = 8u;
	}
	const bool b = (s->coin & 1u) != 0u;
	s->coin = (uint8_t)(s->coin >> 1);
	s->coin_n--;
	return b;
}

static uint8_t sl_slots(uint8_t type)
{
	return br_pkt_slot_count(type);
}

/* A key stream is for a slot, but only a payload uses it, and most windows of a sink hear none: of eight streams of 192
 * bytes that an ESP32-C6 made it used one, 28 % of its time (2026-12-28). So a window gets none, and the packet's is made
 * once its header has come in, 1.5 ms before the end of a 3-slot packet; and an answer gets one ahead only while we have
 * something to send. The header of a 1-slot packet leaves little time, and on the C6 none (its first look comes at the end
 * of the packet): after one with a payload the next SL_SHORT_IDLE windows get SL_KS_FIRST bytes, enough for another. */
#define SL_KS_FIRST   32u
#define SL_TX_IDLE    32u /* exchanges, some 50 ms */
#define SL_SHORT_IDLE 32u

/* The bytes of key stream that a packet of this type needs and does not have */
static uint8_t BR_ISR_CODE sl_mask_wants(const br_xchg_t *x, uint8_t type)
{
	const uint8_t slots = br_pkt_has_crc(type) ? br_pkt_slot_count(type) : 0u;
	const uint8_t to    = slots == 1u ? SL_KS_FIRST : slots == 3u ? x->mask_to : 0u;
	return to > x->fast.mask_len ? to : 0u;
}

/* The key stream for the packet that is coming in, up to byte `to`. The task does it, or the interrupt if the task has not
 * got to it by the end of the packet, perhaps in the middle of the task's turn: both write the same. */
BR_ALWAYS_INLINE void sl_mask_more(const br_engine_t *e, br_xchg_t *x, uint8_t to, bool isr)
{
	uint8_t ks[BR_FAST_BODY_MAX];
	br_e0_t state;
	if (x->mask_first != 0u) {
		state = x->key_state;
	} else if (!isr || BR_E0_START_IN_IRAM) {
		br_crypto_e0_start(x->kc_prime, e->peer_bdaddr, x->clk, &state);
	} else {
		return;
	}
	br_crypto_e0_next(&state, ks, (size_t)to - x->mask_first);
	br_fast_rx_extend(&x->fast, br_whiten_seed_clk(x->clk), ks, to);
}

static void sl_ks_rx_ahead(br_engine_t *e, uint32_t clk)
{
	br_crypto_e0_start(e->kc_prime, e->peer_bdaddr, clk, &e->ks_rx_state);
	br_crypto_e0_next(&e->ks_rx_state, e->ks_rx_buf, SL_KS_FIRST);
	e->ks_rx_clk = clk;
	e->ks_rx_len = SL_KS_FIRST;
}

/* Local change: the key streams of the next exchange, made while this one is on the air. They depend on the slot only,
 * and the next exchange most often comes as long after this one as the last time. On the ESP32-C3 they are two thirds of
 * the time an answer of 3 slots takes to build, and with 1.5 ms for that it heard every second packet of its central
 * (2026-12-25). As for the central (br_engine.c, M1), whose buffers these are. How long depends on whether this exchange
 * hears a packet: one of a sender goes as the last one did, one of a receiver hears nothing. */
static void sl_ks_ahead(br_engine_t *e, uint32_t clk, bool after_long_rx)
{
	br_slave_t *s = &e->sl;
	const bool sends = e->enc_tx_on && s->tx_idle < SL_TX_IDLE;
	const uint8_t d  = s->ks_d[sends && s->last_x_heard ? 1 : 0];
	e->ks_valid  = false;
	e->ks_rx_len = 0u;
	if (!BR_KS_AHEAD(e) || BR_SCO_ON(e) || d == 0u) {
		return;
	}
	const uint32_t next = (clk + d) & CLK_MASK;
	if (e->enc_rx_on && s->short_idle < SL_SHORT_IDLE) {
		sl_ks_rx_ahead(e, next);
	}
	if (sends) {
		e->ks_clk = (next + (after_long_rx ? 6u : 2u)) & CLK_MASK;
		br_crypto_e0_keystream(e->kc_prime, e->peer_bdaddr, e->ks_clk, e->ks_buf, BR_KS_BYTES);
		e->ks_valid = true;
	}
}

static __attribute__((noinline)) void rx_more(br_engine_t *e)
{
	br_xchg_t *x = &e->sl.x;
	const uint8_t to = x->want;
	x->want = 0u;
	if (x->fast.mask_len < to) {
		sl_mask_more(e, x, to, false);
		e->sl.diag.more_task++;
	}
}

bool BR_ISR_CODE br_engine_rx_wants(const br_engine_t *e)
{
	const br_xchg_t *x = &e->sl.x;
	return x->want != 0u && x->armed && !x->picked;
}

BR_HOT void br_engine_rx_more(br_engine_t *e)
{
	const br_xchg_t *x = &e->sl.x;
	if (x->want != 0u && x->armed && !x->picked) {
		rx_more(e);
	}
}

/* A packet of the central, decoded; in RAM for the interrupt */
static void BR_ISR_CODE sl_decode(br_engine_t *e, br_xchg_t *x, const br_radio_rx_ind_t *ind)
{
	br_fast_rx_decode(&x->fast, ind, &x->res, x->body);
	const uint8_t to = (x->res.cut_off && x->rx_enc) ? sl_mask_wants(x, x->res.hdr.type) : 0u;
	if (to != 0u && (BR_E0_START_IN_IRAM || x->mask_first != 0u)) {
		/* (else the packet has to come again, a 1-slot packet to a window that has its key stream by then) */
		sl_mask_more(e, x, to, true);
		e->sl.diag.more_isr++;
		br_fast_rx_decode(&x->fast, ind, &x->res, x->body);
	}
}

/* Local change: clocks compared, slots reached */
static bool sl_before(uint32_t a, uint32_t b)
{
	return (int32_t)(((a - b) & CLK_MASK) << 4) < 0;
}

static bool sl_reach(const br_slave_t *s, uint32_t clk, uint32_t early, uint32_t earliest)
{
	return (int32_t)(sl_us_of(s, clk) - early - earliest) >= 0;
}

static uint32_t sl_first_after(const br_slave_t *s, uint32_t clk, uint32_t early, uint32_t earliest)
{
	while (!sl_reach(s, clk, early, earliest)) {
		clk = (clk + 4u) & CLK_MASK;
	}
	return clk;
}

static void sl_link_arm(br_engine_t *e)
{
	br_slave_t *s = &e->sl;
	br_xchg_t  *x = &s->x;
	const uint32_t now = br_i_now(e);
	if (s->st == SL_NEW_CONN && (int32_t)(now - s->new_conn_end_us) >= 0) {
		if (BR_RS_PHASE(e) == RS_NEW) {
			br_rs_fail(e); /* local change: back to the old piconet */
			return;
		}
		sl_to_scan(e); /* newconnectionTO: the central never came */
		return;
	}
	if (s->st == SL_LINK && (int32_t)(now - s->sync_us) >= (int32_t)e->lsto_us) {
		br_i_teardown_to_idle(e, 0x08u, true); /* Connection Timeout; scanning resumes */
		return;
	}
	if (s->st == SL_LINK && br_i_detach_step(e, now)) {
		return; /* local change */
	}
#if SOFTBR_WITH_SNIFF
	br_i_sniff_due(e);
	const bool sniffing = s->st == SL_LINK && e->sniff.mode == SNIFF_ON && !BR_SCO_ON(e); /* local change */
#else
	const bool sniffing = false;
#endif
	uint32_t m = 0, early = 0;
	sl_win(e, now, &early, &m);
	const uint32_t first = (s->next_clk + 3u) & 0x0FFFFFFCu; /* central slots are at multiples of 4 */
	const uint32_t full = now + sl_lead(e, false);
	const bool     link = s->st == SL_LINK && !BR_SCO_ON(e); /* local change, as all that follows up to `want` */
	uint32_t       clk  = sl_first_after(s, first, early, full);
	const bool     skipped = s->skips;
	if (link && !s->last_x_heard && !sniffing) {
		s->skips = clk != first; /* the radio cannot listen in every slot, as things are now */
	}
	/* which slot after an exchange the central uses depends on its radio: the one after it, or one, two or more later when
	 * it has to queue its next packet first or keeps its window open for a 3-slot packet that does not come (the C6 as the
	 * central: 3.75 ms after its last packet, whatever we answered). The acknowledgement of our packet comes there and
	 * nowhere else, since a packet after an answer slot without a packet says NAK. A radio that listens in one of these
	 * slots only (the C3), and always in the wrong one, sends the same packet for ever (2026-12-25: a C6 central heard 3131
	 * good DH3 packets, and no stream started). So the slot is learned, for our answers of 1 and of 3 slots by itself: the
	 * usual rule until it has missed twice at the start, or in more than two windows of three later on (nothing comes after
	 * the last packet of a burst), then the next one, over four slots. The earliest that works is the right one: a central
	 * that gets no answer sends again, so a window that comes just so much later hears nearly every packet too, at half the
	 * speed. So all earlier slots and the usual rule are tried again, one at a time, soon at first and then ever less
	 * often. Not in Sniff mode: its meetings can be over before the learned slot. With four slots to meet in, the central
	 * acknowledged our packet in the third and fourth, we listened in the first of every meeting only, and the packet went
	 * for ever (sim_duplex --sniff 800 4 1). There every slot that can be reached is listened in. */
	const uint32_t   base = s->last_x_heard ? s->after_clk : first; /* the first central slot after that exchange */
	br_slot_after_t *p    = &s->slot_after[s->last_x_long];
	const bool learned    = link && s->last_x_heard && s->skips && !sniffing;
	uint8_t    step       = learned ? p->step : SL_AFTER_USUAL;
	bool       retry      = false;
	if (step != SL_AFTER_USUAL && p->hits >= p->every &&
	    (p->retry == SL_AFTER_USUAL || !sl_before((base + 4u * p->retry) & CLK_MASK, clk))) {
		retry = true;
		step  = p->retry;
	}
	/* the acknowledgement of our packet comes once, there. A radio that builds its answers before it listens (the C3) can
	 * miss that slot while the packet waits: building it once more takes too long, the acknowledgement is not heard, so it
	 * is built again, for ever (2026-12-24: no L2CAP channel came up, or audio stopped; sim_duplex --p-build). Where that
	 * is so the window after our packet has a NULL alone for its answer, built in a third of the time; the packet goes
	 * again in the window after it if it has to. */
	const uint32_t ack = step != SL_AFTER_USUAL ? (base + 4u * step) & CLK_MASK : (first + 4u) & CLK_MASK;
	const uint32_t quick = now + sl_lead(e, true);
	bool light = link && s->last_x_data && s->data_sent && e->arq_waiting_ack && !sl_before(ack, first) &&
	             !sl_reach(s, ack, early, full) && sl_reach(s, ack, early, quick);
	if (light) {
		clk = step != SL_AFTER_USUAL ? ack : sl_first_after(s, first, early, quick);
	}
	const uint32_t soonest = clk;
	if (s->st == SL_LINK && s->last_x_heard && first == ((s->last_x_clk + 4u) & CLK_MASK) &&
	    clk == ((first + 8u) & CLK_MASK) && !BR_SCO_ON(e) && !sniffing) {
		clk = (clk + 4u) & CLK_MASK; /* after a 1-slot packet, too late for the slot after `first`: on to the next one of
		                              * that central's rhythm (3-slot packets have another) */
	}
	/* A slot that is too close (or was: the radio refused its window, since the answers took longer to build than the last
	 * ones) tells nothing about where the central sends: it is not judged. The next one it can be heard in is as long after
	 * that one as that one is after its last packet: it has no answer, so it sends again. The same after a window at the
	 * right place that heard nothing. Before, the C3 went on two slots later, between the two, and took that miss for one
	 * of the learned slot: enough of those and it moved to the slot of the repetition for good, at half the speed (both
	 * sides recorded, 2026-12-25; sim_duplex --p-slow). */
	bool after = learned && first == base;
	if (s->last_x_heard || sniffing) {
		s->again_n = 0u;
	}
	if (step != SL_AFTER_USUAL) {
		clk         = (base + 4u * step) & CLK_MASK;
		s->again_d  = (uint8_t)((clk - s->last_x_clk) & CLK_MASK);
		s->again_n  = s->last_x_long ? 0u : SL_AGAIN; /* (when ours did not arrive, it does not wait for 3 slots) */
		while (sl_before(clk, soonest)) {
			clk   = (clk + s->again_d) & CLK_MASK;
			after = false;
		}
		s->again_clk = (clk + s->again_d) & CLK_MASK;
	} else if (link && s->again_n != 0u) {
		while (sl_before(s->again_clk, soonest)) {
			s->again_clk = (s->again_clk + s->again_d) & CLK_MASK;
		}
		if (sl_before(s->again_clk, (soonest + (s->skips ? 8u : 4u)) & CLK_MASK)) { /* no time for a window before it */
			s->again_n--;
			clk          = s->again_clk;
			s->again_clk = (clk + s->again_d) & CLK_MASK;
		}
	}
	const uint32_t want = clk;
	/* local change: a radio that cannot listen in the central slot after an empty window (the C3: one exchange at a
	 * time, queued 300 us ahead or more with its answers built first) listens every second central slot at best, on a grid that
	 * stays put while nothing is heard. A central that sends every second slot itself (the C6 with work to do) or polls
	 * every 24 slots on the other half of the pairs is then never heard, and the link ends by supervision timeout (rows
	 * C and D, 2026-12-22: in their first seconds; sim_duplex --c3-periph). One central slot more at random after empty
	 * windows moves the grid onto either half and onto any poll period: after three in a row on a link (a streaming
	 * central's own rhythm leaves single gaps, and stepping on those lost a third of the packets heard), after one
	 * while a new connection waits for the central's first POLL (newconnectionTO is 32 slots). Also in the window after
	 * such a late one, when that can be in time: 8 clock ticks then 4 or, with the step, 12 then nothing are 12 either way,
	 * the length of a voice instance. A central that has not heard yet that a call is over sends at one place of each:
	 * in one case of three it was never heard, and neither was our answer that ends the call, for as long as the link
	 * lasted (2026-12-25; sim_duplex --voice-end --p-build). */
	bool fixed = false; /* local change: at an anchor point of Sniff mode, where the central is sure to be */
#if SOFTBR_WITH_SNIFF
	if (sniffing) {
		fixed = br_i_sniff_slot(e, clk) != clk || br_i_sniff_anchor(e, clk) == clk;
	} else if (e->sniff.due && e->sniff.next == SNIFF_ON && s->st == SL_LINK && !BR_SCO_ON(e)) {
		/* our LMP_accepted is out: the central may be in Sniff mode already, with its acknowledgement at the anchor
		 * points only: not past one with a window that begins shortly before it */
		const uint32_t a = br_i_sniff_anchor(e, clk);
		if (((a - clk) & CLK_MASK) <= SL_SNIFF_NEAR) {
			fixed = true;
			light = light && a == clk;
			clk   = a;
		}
	}
#endif
	if (s->miss_run >= (s->st == SL_NEW_CONN ? 1u : SL_STEP_AFTER) && (clk != first || (link && skipped)) &&
	    !BR_SCO_ON(e) && !fixed && sl_coin(e)) {
		clk = (clk + 4u) & CLK_MASK;
		s->diag.phase_steps++;
	}
#if SOFTBR_WITH_SNIFF
	/* local change: in Sniff mode only the slots in which the central may send; asleep until shortly before them */
	while (sniffing) {
		const uint32_t w = br_i_sniff_slot(e, clk);
		if (w == clk) {
			br_i_sniff_at(e, clk);
			break;
		}
		clk   = w;
		light = false;
		const int32_t spare = (int32_t)(sl_us_of(s, clk) - early - now - sl_lead(e, false));
		if (spare > 3000) {
			sl_timer(e, (uint32_t)spare - 1500u > BR_SNIFF_NAP_US ? BR_SNIFF_NAP_US : (uint32_t)spare - 1500u);
			return;
		}
		if (spare < 0) {
			clk = (clk + 4u) & CLK_MASK;
		}
	}
#endif
	/* local change, voice: the exchange goes after the voice slots queued and ends before the next reserved slot
	 * not queued yet; it takes the central's 3-slot packets only where they fit; ours stay at one slot */
	bool expect_long = s->expect_long;
	if (BR_SCO_ON(e)) {
		uint32_t from = 0u, to = 0u;
		if (!br_sco_pool_free(e) || !br_sco_periph_acl_room(e, clk, &from, &to)) {
			sl_timer(e, 2000u); /* the next voice exchange's report calls again */
			return;
		}
		if ((int32_t)(((from - clk) & CLK_MASK) << 4) >> 4 > 0) {
			clk = from;
		}
		const int32_t room = (int32_t)(((to - clk) & CLK_MASK) << 4) >> 4;
		if (room < 4) {
			sl_timer(e, 2000u); /* the next voice exchange's report calls again */
			return;
		}
		expect_long     = expect_long && room >= 8;
#if SOFTBR_WITH_VOICE
		e->acl_slot_cap = 1u;
#endif
	}
	if (br_slave_rs_due(e, clk)) {
		br_rs_begin(e); /* local change: the instant of an agreed role switch; we become the central */
		return;
	}
	const uint32_t expect = sl_us_of(s, clk);
	br_afh_state_t *afh = br_i_afh_at(e, clk);
	const uint8_t ch = br_hop_connection(e->peer_ulap, clk, afh);
#if SOFTBR_WITH_SECURE_CONNECTIONS
	if (e->ccm.day_on) {
		(void)br_i_ccm_day(e, clk); /* local change */
	}
#endif

	sl_clear_x(x);
	x->after         = after && clk == want; /* local change */
	x->after_step    = (uint8_t)(((clk - base) & CLK_MASK) >> 2);
	x->after_soonest = (uint8_t)(((soonest - base) & CLK_MASK) >> 2);
	x->after_retry   = retry;
	x->presume       = SL_BLIND_SENDS != 0 && link && s->blind_n == SL_BLIND_SENDS && clk != ((s->last_x_clk + 4u) & CLK_MASK);
	const bool     ccm = BR_CCM(e); /* local change: the cipher does not depend on the slot */
	/* a packet's key stream when one comes; all of it now as long as the key is in doubt (below) */
	const bool     later = e->enc_rx_on && !ccm && !s->enc_tentative;
	const bool     none  = later && s->short_idle >= SL_SHORT_IDLE;
	const bool     split = later && expect_long;
	const uint16_t pay = none ? 0u : split ? SL_KS_FIRST : expect_long ? BR_FAST_BODY_MAX : (ccm ? 32u + BR_MIC_BYTES : 32u);
	uint8_t ks[BR_FAST_BODY_MAX];
	const uint8_t *rks = NULL;
	x->rx_enc = e->enc_rx_on;
	if (ccm) {
		rks = NULL;
	} else if (none) {
		memcpy(x->kc_prime, e->kc_prime, sizeof(x->kc_prime));
	} else if (e->enc_rx_on && e->ks_rx_len >= pay && e->ks_rx_clk == clk) {
		rks = e->ks_rx_buf; /* local change: sl_ks_ahead */
		x->key_state = e->ks_rx_state;
	} else if (e->enc_rx_on) {
		br_crypto_e0_start(e->kc_prime, e->peer_bdaddr, clk, &x->key_state);
		br_crypto_e0_next(&x->key_state, ks, pay);
		rks = ks;
	}
	x->mask_first = later && !none ? SL_KS_FIRST : 0u;
	x->mask_to    = split ? BR_FAST_BODY_MAX : 0u;
	br_fast_rx_prepare(&x->fast, e->peer_dac_sw, e->peer_uap, br_whiten_seed_clk(clk), rks, pay);
	x->fast.mic = ccm && e->enc_rx_on;
	if (e->enc_rx_on && s->enc_tentative) {
		/* The central sends LMP_start_encryption_req in clear and sends it again in clear if our acknowledgement is
		 * lost; with only the encrypted mask that copy fails its CRC for ever (sim_duplex, 1% loss: a link stuck on
		 * its NAKs). Until an encrypted payload of the central has been seen, a packet that fails is tried in clear. */
		br_fast_rx_prepare(&x->fast_plain, e->peer_dac_sw, e->peer_uap, br_whiten_seed_clk(clk), NULL, pay);
		x->try_plain = true;
	} else if (!e->enc_rx_on && s->enc_stop_tentative) {
		/* Local change: the other way. The central sends LMP_stop_encryption_req encrypted and sends it again encrypted
		 * if our acknowledgement is lost, after we turned E0 off: until a clear payload of the central has been seen, a
		 * packet that fails is tried with the old key ("plain" then means the other mask). */
		if (!ccm) {
			br_crypto_e0_keystream(e->kc_prime, e->peer_bdaddr, clk, ks, pay);
		}
		br_fast_rx_prepare(&x->fast_plain, e->peer_dac_sw, e->peer_uap, br_whiten_seed_clk(clk), ccm ? NULL : ks, pay);
		x->fast_plain.mic = ccm;
		x->try_plain = true;
	}

	/* what we send: the packet waiting for its acknowledgement, the next one, or nothing */
	br_pkt_hdr_t hdr;
	uint8_t body[240];
	uint16_t len  = 0u;
	bool     enc  = false;
	if (light) {
		memset(&hdr, 0, sizeof(hdr)); /* reply[n][0] is not built and sl_which does not take it */
		x->light    = true;
		x->has_data = true;
	} else {
		const uint32_t retrans = e->stats.tx_retrans;
		br_i_prepare_next_acl_tx(e, (clk + 2u) & CLK_MASK, &hdr, body, &len, &enc);
		e->stats.tx_retrans = retrans; /* counted when it goes out */
		x->has_data = (hdr.type != BR_PKT_POLL);
	}
	x->data_is_l2cap = e->arq_is_l2cap_frag;
	hdr.lt_addr      = e->lt_addr;
	x->data_hdr      = hdr;
	/* the packet after it, for an answer to its acknowledgement: without it that answer is a NULL, and a central
	 * that then has nothing to send waits its POLL interval (sim_duplex: 157 kbit/s from the peripheral with
	 * 3-slot packets) */
	const bool want_next = x->has_data && !light && s->data_sent && br_i_peek_next_acl(e, &x->next);
	if (want_next) {
		x->next_hdr = (br_pkt_hdr_t){ .lt_addr = e->lt_addr, .type = x->next.type, .flow = 1u, .arqn = 0u,
		                              .seqn = x->next.seqn };
	}

	/* local change: with AES-CCM one packet for whichever slot it goes in */
	const uint8_t *next_body = x->next.body;
	uint16_t       next_len  = x->next.body_len;
	x->next.encrypt = want_next && x->next.encrypt && e->enc_tx_on;
	if (ccm) {
		if (x->has_data && !light && enc && e->enc_tx_on) {
			len = br_i_seal(e, &hdr, body, len, false);
		}
		if (x->next.encrypt) {
			memcpy(ks, x->next.body, x->next.body_len);
			next_len  = br_i_seal(e, &x->next_hdr, ks, x->next.body_len, true);
			next_body = ks;
		}
	}
	for (uint8_t i = 0; i < 2u; i++) {
		if (i == 1u && !expect_long) {
			continue;
		}
		const uint32_t rclk = (clk + (i ? 6u : 2u)) & CLK_MASK;
		const uint32_t at   = expect + (i ? 3u * BR_SLOT_US : BR_SLOT_US);
		/* "the Peripheral responds ... on the same RF channel that was used by the Central" under AFH (2.6.4.7) */
		const uint8_t rch   = afh->enabled ? ch : br_hop_connection(e->peer_ulap, rclk, afh);
		const uint8_t seed  = br_whiten_seed_clk(rclk);
		e0_cb_ctx_t e0 = { .kc_prime = e->kc_prime, .master_bdaddr = e->peer_bdaddr, .clk = rclk, .ks = NULL, .ks_len = 0u };
		/* one key stream for both packets that may go out in this slot (ks: br_fast_rx_prepare is done with it).
		 * Ciphering each by itself took the build past the next central slot (ESP32-C6, 2026-12-18: 634 us, and 4 in 10
		 * packets of the central were not heard) */
		const bool     e0_tx = enc && e->enc_tx_on && !ccm;
		const uint16_t n1 = (x->has_data && !light && e0_tx) ? (uint16_t)(len + 2u) : 0u;
		const uint16_t n2 = (x->next.encrypt && !ccm) ? (uint16_t)(x->next.body_len + 2u) : 0u;
		const uint16_t kn = (n1 > n2) ? n1 : n2;
		if (kn != 0u && kn <= BR_KS_BYTES && e->ks_valid && e->ks_clk == rclk) {
			e0.ks     = e->ks_buf; /* local change: sl_ks_ahead */
			e0.ks_len = kn;
			e->build_times.ks_hits++;
		} else if (kn != 0u && kn <= sizeof(ks)) {
			br_crypto_e0_keystream(e->kc_prime, e->peer_bdaddr, rclk, ks, kn);
			e0.ks     = ks;
			e0.ks_len = kn;
			e->build_times.ks_misses++;
		}
		if (x->has_data && !light) {
			(void)br_air_build_packet_tx(e->peer_dac_sw, e->peer_uap, seed, &hdr, body, len,
					e0_tx ? br_i_e0_cipher : NULL, e0_tx ? &e0 : NULL, rch, at,
					e->knobs.tx_mode, &x->reply[i][0]);
			x->reply[i][0].slot_tag = TAG_MAKE(PHASE_REPLY, rclk);
		}
		br_pkt_hdr_t nh = k_null_hdr;
		nh.lt_addr = e->lt_addr;
		(void)br_air_build_packet_tx(e->peer_dac_sw, e->peer_uap, seed, &nh, NULL, 0u, NULL, NULL, rch, at,
				e->knobs.tx_mode, &x->reply[i][1]);
		x->reply[i][1].slot_tag = TAG_MAKE(PHASE_REPLY, rclk);
		if (want_next) {
			const bool nenc = x->next.encrypt && !ccm;
			(void)br_air_build_packet_tx(e->peer_dac_sw, e->peer_uap, seed, &x->next_hdr, next_body,
					next_len, nenc ? br_i_e0_cipher : NULL, nenc ? &e0 : NULL, rch, at, e->knobs.tx_mode,
					&x->reply[i][2]);
			x->reply[i][2].slot_tag = TAG_MAKE(PHASE_REPLY, rclk);
		}
		x->reply_white[i] = br_fast_header_white(seed);
		x->reply_ok[i]    = true;
	}
	x->has_next = want_next;

	br_radio_rx_req_t rx;
	memset(&rx, 0, sizeof(rx));
	rx.anchor_us       = expect - early;
	rx.rx_sync_win_us  = (uint16_t)(early + m);
	rx.max_len         = expect_long ? BR_RX_LEN_3SLOT : BR_RX_LEN_1SLOT;
	if (ccm && (e->enc_rx_on || x->try_plain)) {
		rx.max_len = expect_long ? BR_RX_LEN_3SLOT_MIC : BR_RX_LEN_1SLOT_MIC; /* local change */
	}
	rx.max_duration_us = (uint16_t)(early + m + 64u + ((uint32_t)rx.max_len + 2u) * 8u);
	rx.chan_1mhz       = ch;
	rx.access_addr     = (uint32_t)(e->peer_dac_sw & 0xFFFFFFFFULL);
	rx.sync_word       = e->peer_dac_sw;
	rx.slot_tag        = TAG_MAKE(PHASE_XCHG, clk);

	x->kind        = XK_LINK;
	x->clk         = clk;
	x->expect_us   = expect;
	x->rx_tag      = rx.slot_tag;
	x->deadline_us = expect + 4u * BR_SLOT_US + SL_GUARD_US;
	x->sw_hi       = (uint32_t)(e->peer_dac_sw >> 32);
	x->armed       = true;
	e->acl_end_clk = (clk + (expect_long ? 6u : 2u) + 2u) & CLK_MASK; /* local change, voice: with our answer */
	sl_built(e, now, light);
	/* the answer the radio should reserve time for: after a 3-slot packet when long ones are expected */
	if (e->ops.schedule_rx_reply(e->ops.ctx, &rx, &x->reply[expect_long ? 1 : 0][x->has_data && !light ? 0 : 1]) != 0) {
		/* The slot after it at once, the first time. The C3 refuses a window right after its own answer, and is asked for
		 * one when it has built the last answers fast. Two slots of waiting made it miss the next one as well, in which
		 * the C6 as the central sends: 8 % of its packets came twice, and the bitrate fell in a third of the runs
		 * (2026-12-29; sim_duplex --p-gap) */
		x->armed    = false;
		s->next_clk = (clk + 4u) & CLK_MASK;
		sl_timer(e, s->refused ? BR_TWO_SLOTS_US : 1u);
		s->refused  = true;
		return;
	}
	s->refused = false;
	s->diag.exchanges++;
	s->diag.win_half[(clk >> 2) & 1u]++;
	if (s->last_x_valid) {
		const uint32_t g = ((clk - s->last_x_clk) & CLK_MASK) >> 2;
		const uint32_t b = (g >= 8u ? 8u : (g == 0u ? 1u : g)) - 1u;
		if (s->last_x_heard) {
			s->diag.gap_heard[b]++;
		} else {
			s->diag.gap_miss[b]++;
		}
		s->ks_d[s->last_x_heard ? 1 : 0] = g < 32u ? (uint8_t)(4u * g) : 0u; /* local change: sl_ks_ahead */
	}
	sl_timer(e, x->deadline_us - now);
	s->short_idle = s->short_idle < SL_SHORT_IDLE ? (uint8_t)(s->short_idle + 1u) : SL_SHORT_IDLE;
	s->tx_idle = x->has_data ? 0u : s->tx_idle < SL_TX_IDLE ? (uint8_t)(s->tx_idle + 1u) : SL_TX_IDLE;
	sl_ks_ahead(e, clk, expect_long);
}

/* Local change: an ACL payload with something in it, not an FHS and not a header that cannot be: the CRC alone lets one
 * of 65536 random packets through. */
static bool sl_has_data(const br_fast_res_t *r, const uint8_t *body)
{
	uint8_t llid = 0, flow = 0;
	uint16_t plen = 0;
	uint8_t hb = 0;
	return r->hdr.type != BR_PKT_FHS &&
	       br_acl_hdr_unpack(br_pkt_is_multislot(r->hdr.type), body, r->body_len, &llid, &flow, &plen, &hb) &&
	       llid != 0u && plen > 0u;
}

/* Local change: another slot to look in. */
static void sl_slot_take(br_slave_t *s, br_slot_after_t *p, uint8_t step, uint8_t soonest)
{
	p->step  = step;
	p->score = SL_AFTER_SCORE;
	p->hits  = 0u;
	p->every = SL_AFTER_RETRY;
	p->retry = step != SL_AFTER_USUAL && step > soonest ? (uint8_t)(step - 1u) : (uint8_t)SL_AFTER_USUAL;
	s->diag.slot_steps[p == &s->slot_after[1] ? 1 : 0]++;
}

/* Local change: a window that sl_link_arm placed by slot_after (`n`: our last answer had 3 slots) is over. `right`: with
 * the packet it was for. */
static void sl_slot_judge(br_engine_t *e, bool n, bool right)
{
	br_slave_t      *s = &e->sl;
	const br_xchg_t *x = &s->x;
	br_slot_after_t *p = &s->slot_after[n];
	if (x->after_retry) {
		p->hits = 0u;
		if (right) {
			sl_slot_take(s, p, p->retry, x->after_soonest);
		} else if (p->retry != SL_AFTER_USUAL) {
			p->retry = p->retry > x->after_soonest ? (uint8_t)(p->retry - 1u) : (uint8_t)SL_AFTER_USUAL;
		} else { /* all of them: from the one before this again, but later */
			p->retry = p->step > x->after_soonest ? (uint8_t)(p->step - 1u) : (uint8_t)SL_AFTER_USUAL;
			p->every = p->every < SL_AFTER_RETRIES ? (uint8_t)(2u * p->every) : p->every;
		}
		return;
	}
	if (right) {
		p->score = p->score + SL_AFTER_HIT < SL_AFTER_BEST ? (uint8_t)(p->score + SL_AFTER_HIT) : (uint8_t)SL_AFTER_BEST;
		p->hits  = p->hits < SL_AFTER_RETRIES ? (uint8_t)(p->hits + 1u) : p->hits;
		return;
	}
	if (--p->score != 0u) {
		return;
	}
	if (p->step == SL_AFTER_USUAL) {
		p->usual_step = x->after_step;
		sl_slot_take(s, p, x->after_soonest == x->after_step ? (uint8_t)(x->after_step + 1u) : x->after_soonest, x->after_soonest);
	} else if (x->after_step + 1u < x->after_soonest + SL_AFTER_SLOTS) {
		const uint8_t next = (uint8_t)(x->after_step + 1u);
		sl_slot_take(s, p, next == p->usual_step ? (uint8_t)(next + 1u) : next, x->after_soonest);
	} else {
		sl_slot_take(s, p, SL_AFTER_USUAL, x->after_soonest);
	}
}

/* What an exchange of the link brought. Local change: `came` also without a report of it (`ind` skipped), once the radio
 * interrupt has picked the answer: that has acknowledged the central's packet, which comes no more, and may have sent our
 * next one, whose SEQN is used then. Forgotten, the one was missing, and the next PDU took the SEQN of the other: the
 * central took it for a repetition (a call's end lost its LMP_accepted_ext and RFCOMM its credits, 2026-12-25). */
static void sl_link_take(br_engine_t *e, const br_radio_rx_ind_t *ind)
{
	br_slave_t *s = &e->sl;
	br_xchg_t  *x = &s->x;
	x->armed = false;
	const bool came = x->picked || !ind->skipped;
	if (!x->picked && !ind->skipped) {
		sl_decode(e, x, ind); /* a radio that did not ask: no answer went out */
	}
	const br_fast_res_t *r = &x->res;
	const bool heard = came && r->hec_ok && r->hdr.lt_addr == e->lt_addr;
	uint32_t next = (x->clk + 4u) & CLK_MASK;
	if (x->late) {
		s->diag.replies_late++;
	}
	if (x->replied) {
		s->diag.replies++;
		if (x->replied_data) {
			s->diag.replies_data++;
		}
#if SOFTBR_WITH_SOURCE
		/* local change, BR_VS_GET_LOAD: a NULL because there was nothing to send, and not because the central took
		 * nothing, or the time was short */
		if (x->res.hdr.flow != 0u && br_i_acl_open(e) && s->load_n != 0xFFFFu) {
			s->load_n++;
			if (!x->light && (!x->has_data || (x->acked && !x->has_next))) {
				s->load_spare++;
			}
		}
#endif
	}
	if (BR_SCO_ON(e)) {
		br_sco_acl_count(e, x->clk, heard); /* local change */
	}
	if (heard) {
		const uint32_t now = br_i_now(e);
		s->diag.heard++;
		s->diag.heard_half[(x->clk >> 2) & 1u]++;
		if (s->last_x_valid && s->last_x_heard && s->miss_run == 0u) {
			const uint32_t g = ((x->clk - s->last_x_clk) & CLK_MASK) >> 2;
			s->diag.gap_pkts[(g >= 8u ? 8u : (g == 0u ? 1u : g)) - 1u]++;
		}
		s->miss_run = 0u;
		e->stats.rx_hec_ok++;
		if (ind->rx_timestamp_us != 0u) {
			const int32_t dt = (int32_t)(ind->rx_timestamp_us - x->expect_us);
			if (s->diag.heard == 1u || dt < s->diag.t_min_us) {
				s->diag.t_min_us = dt;
			}
			if (s->diag.heard == 1u || dt > s->diag.t_max_us) {
				s->diag.t_max_us = dt;
			}
#if SOFTBR_WITH_SNIFF
			sl_rate(e, dt, ind->rx_timestamp_us - s->pclk_us);
#endif
			s->pclk    = x->clk; /* follow the central's clock */
			s->pclk_us = ind->rx_timestamp_us;
		}
		s->sync_us         = now;
		e->last_peer_rx_us = now;
		if (s->st == SL_NEW_CONN && BR_RS_PHASE(e) == RS_NEW) {
			br_rs_peripheral_up(e); /* local change: the role switch is through */
		} else if (s->st == SL_NEW_CONN) {
			sl_link_up(e);
		}
		e->peer_flow_go = (r->hdr.flow != 0u);
		if (x->acked) {
			s->diag.presumed += r->hdr.arqn == 0u ? 1u : 0u;
			s->blind_n = 0u;
		} else if (x->nak && s->last_x_data && x->clk != ((s->last_x_clk + 4u) & CLK_MASK) && s->blind_n != SL_BLIND_SENDS) {
			s->blind_n++;
		}
		if (x->acked && x->sent_next) {
			br_i_process_acl_ack(e);
			br_i_commit_next(e, &x->next); /* already on its way: data_sent is about it (the interrupt set it) */
		} else if (x->acked) {
			s->data_sent = false;
			br_i_process_acl_ack(e);
		} else if (x->nak) {
			e->stats.tx_naks++;
		}
		const uint8_t slots = sl_slots(r->hdr.type);
		if (slots > 1u && !s->expect_long) {
			/* a 3-slot packet in a 1-slot window (cut off, or short enough to fit but with its answer slot not
			 * built): take long ones from the next slot on */
			s->expect_long = true;
			s->diag.mode_switches++;
		} else if (s->expect_long && slots == 1u && r->hdr.type != BR_PKT_NULL) {
			br_radio_caps_t caps;
			sl_caps(e, &caps);
			if (!caps.answers_early) { /* its answer slot passed inside the long window */
				s->expect_long = false;
				s->diag.mode_switches++;
			}
		}
		if (br_pkt_has_crc(r->hdr.type)) {
			s->short_idle = slots == 1u ? 0u : s->short_idle;
			if (r->crc_ok && !r->cut_off) {
				e->stats.rx_crc_ok++;
				if (slots == 3u) {
					s->diag.heard_3slot++;
					s->diag.replies_3slot += x->replied ? 1u : 0u;
				}
				/* Local change, AES-CCM: a MIC that is wrong although the CRC is right. The interrupt has acknowledged the
				 * packet by its CRC, and whether that was for the central's own it cannot know: see br_i_open. */
				bool has_key = !x->plain && x->rx_enc, again = r->hdr.seqn == e->last_rx_seqn, take = true;
#if SOFTBR_WITH_SECURE_CONNECTIONS
				const bool sealed = BR_CCM(e) && x->fast.mic != x->plain;
				if (BR_CCM(e)) {
					has_key = false;
					take    = sealed || !BR_CLEAR_DATA(e, x->body, r->body_len);
				}
				if (sealed && (!again || e->ccm.missed != 0u)) {
					has_key = br_i_open(e, &x->res.hdr, x->body, &x->res.body_len, again);
					if (!has_key && e->ccm.missed < BR_CCM_MIC_FAILS) {
						e->ccm.missed++;
					}
					if (!has_key && !again) {
						s->arqn = 0u; /* in answers to what has no CRC itself, if the central has not had the first */
						br_i_mic_failed(e);
					}
					again = !has_key;
				}
#endif
				if (has_key && e->enc_rx_on && s->enc_tentative && sl_has_data(r, x->body)) {
					/* The central encrypts now, and has the key. Only now is the link reported encrypted (local change):
					 * what still comes in clear before that is taken as before encryption was asked for, nothing after.
					 * rx_enc: not a clear packet in the slot that was ready when encryption was turned on. */
					s->enc_tentative = false;
					br_i_send_enc_state(e, 0x00u, true);
				}
				if (!x->plain && !x->rx_enc && !e->enc_rx_on && r->body_len > 0u) {
					s->enc_stop_tentative = false; /* local change: the central sends in clear now */
				}
				if (!again) {
					e->last_rx_seqn = r->hdr.seqn;
				}
				if (!again && take) {
					const bool ms = br_pkt_is_multislot(r->hdr.type);
					sl_sniff_lmp(e, ms, x->body, r->body_len);
					br_i_accept_payload(e, ms, x->body, r->body_len);
				}
			} else {
				e->stats.rx_crc_err++;
			}
		}
		uint32_t used = 2u * slots;
		if (x->replied) {
			used += 2u * (x->replied_data ? sl_slots(x->replied_type) : 1u);
		} else if (slots == 1u) {
			used += 2u; /* the answer slot of a 1-slot packet is not a central slot */
		}
		next = (x->clk + used + 3u) & 0x0FFFFFFCu; /* the next central slot */
		s->after_clk = next;
#if SOFTBR_WITH_SNIFF
		/* local change: data one way or the other: listen on. Also when Sniff mode only begins with this packet. */
		if (e->sniff.t != 0u && (br_pkt_has_crc(r->hdr.type) || (x->replied && x->replied_data))) {
			br_i_sniff_at(e, (next - 4u) & CLK_MASK);
			br_i_sniff_data(e, (next - 4u) & CLK_MASK);
		}
#endif
	} else if (!ind->skipped && ind->sync_matched) {
		e->stats.rx_hec_err++;
	}
	if (!heard) {
		s->miss_run++;
		if (s->miss_run > s->diag.miss_run_max) {
			s->diag.miss_run_max = s->miss_run;
		}
	}
	if (x->after) {
		/* local change: sl_link_arm. A packet that does not acknowledge ours counts as none: a central that sends in every
		 * slot is heard in the wrong one too, which came after an answer slot it heard nothing in. */
		sl_slot_judge(e, s->last_x_long, heard && !(s->last_x_data && (x->nak || (x->acked && r->hdr.arqn == 0u))));
	}
	s->last_x_clk   = x->clk;
	s->last_x_heard = heard;
	s->last_x_data  = heard && x->replied && x->replied_data;
	s->last_x_valid = true;
	s->last_x_long = s->last_x_data && sl_slots(x->replied_type) == 3u;
	if (e->state == BR_STATE_CONNECTED || s->st == SL_NEW_CONN) {
		s->next_clk = next;
	}
}

static void sl_link_done(br_engine_t *e, const br_radio_rx_ind_t *ind)
{
	sl_link_take(e, ind);
	if (e->state == BR_STATE_CONNECTED || e->sl.st == SL_NEW_CONN) {
		br_slave_step(e);
	}
}

/* Local change: the exchange that is queued is given up: no report of it will come, or none that is waited for (after
 * cancel_all). The next one is not queued yet. */
void br_slave_give_up(br_engine_t *e)
{
	br_xchg_t *x = &e->sl.x;
	if (!x->armed) {
		return;
	}
	x->armed = false; /* first: the interrupt leaves it alone from here on */
	if (x->kind != XK_LINK) {
		return;
	}
	if (x->picked) {
		br_radio_rx_ind_t none;
		memset(&none, 0, sizeof(none));
		none.skipped = true;
		sl_link_take(e, &none);
	} else {
		e->sl.next_clk = (x->clk + 4u) & CLK_MASK;
	}
}

/* ==== The radio interrupt ==== */

uint8_t BR_ISR_CODE br_engine_peek(br_engine_t *e, uint32_t rx_tag, const br_radio_rx_ind_t *ind)
{
	if (e == NULL || ind == NULL) {
		return 0u;
	}
	bool voice = false;
	const uint8_t v = br_sco_peek(e, rx_tag, ind, &voice); /* local change, voice */
	if (voice) {
		return v;
	}
	br_xchg_t *x = &e->sl.x;
	br_fast_res_t r;
	if (!x->armed || x->picked || rx_tag != x->rx_tag || x->kind != XK_LINK ||
	    !br_fast_rx_header(&x->fast, ind, &r) || r.hdr.lt_addr != e->lt_addr) {
		return 0u;
	}
	const uint8_t slots = br_pkt_slot_count(r.hdr.type);
	x->want = x->rx_enc ? sl_mask_wants(x, r.hdr.type) : 0u;
	const bool answer = r.hdr.type != BR_PKT_NULL && slots <= 3u && x->reply_ok[slots == 3u ? 1 : 0]; /* as below */
	return (uint8_t)(slots | (answer ? BR_PEEK_ANSWER : 0u));
}

/* Local change: which prebuilt answer br_engine_pick_reply sends after a packet of the central with this header: 0 the
 * data packet, 1 a NULL, 2 the packet after the data packet. From the header (ARQN, FLOW) and the state only, so
 * br_engine_reply_guess gives the same before the payload is in. */
static uint8_t BR_ISR_CODE sl_which(const br_engine_t *e, const br_xchg_t *x, const br_pkt_hdr_t *h, bool *acked)
{
	const br_slave_t *s = &e->sl;
	/* our data packet went out (or the radio has not said yet whether its first transmission did: then the central's
	 * ARQN may be about an older packet, and the packet simply goes again) */
	const bool known = x->has_data && s->data_sent && !(s->pend_tag != 0u && s->pend_first);
	const bool go   = h->flow != 0u;
	*acked = known && (h->arqn != 0u || (x->presume && go));
	const bool data = x->has_data && !x->light && !*acked && (!x->data_is_l2cap || go);
	const bool next = !data && *acked && x->has_next && (!x->next.is_l2cap || go);
	return data ? 0u : (next ? 2u : 1u);
}

const br_radio_tx_req_t * BR_ISR_CODE br_engine_reply_guess(br_engine_t *e, uint32_t rx_tag,
		const br_radio_rx_ind_t *ind, uint8_t *slots)
{
	if (e == NULL || ind == NULL) {
		return NULL;
	}
	br_xchg_t *x = &e->sl.x;
	br_fast_res_t r;
	if (!x->armed || x->picked || rx_tag != x->rx_tag || ind->skipped || !ind->sync_matched ||
	    !br_fast_rx_header(&x->fast, ind, &r)) {
		return NULL;
	}
	if (x->kind == XK_FHS) {
		*slots = 1u;
		return (r.hdr.type == BR_PKT_FHS) ? &x->reply[0][0] : NULL;
	}
	if (x->kind != XK_LINK || r.hdr.lt_addr != e->lt_addr || r.hdr.type == BR_PKT_NULL) {
		return NULL;
	}
	*slots = br_pkt_slot_count(r.hdr.type);
	x->want = x->rx_enc ? sl_mask_wants(x, r.hdr.type) : 0u;
	const uint8_t i = (*slots == 1u) ? 0u : (*slots == 3u) ? 1u : 2u;
	if (i > 1u || !x->reply_ok[i]) {
		return NULL;
	}
	/* the packet the pick will send, chosen from ARQN and FLOW as there: a stand-in of another packet can have another
	 * length (a 1-slot data packet and a 3-slot next one, or a 3-slot data packet and the NULL after an
	 * acknowledgement) that the radio has fixed by the time the pick comes (review, 2026-12-22) */
	bool acked = false;
	const uint8_t w = sl_which(e, x, &r.hdr, &acked);
	br_radio_tx_req_t *tx = &x->reply[i][w];
	/* its header with ARQN NAK until the pick writes the real one: a stand-in that has to go out as it is then asks for
	 * the central's packet again instead of acknowledging one that may have failed its CRC */
	br_pkt_hdr_t h = (w == 0u) ? x->data_hdr : (w == 2u ? x->next_hdr : k_null_hdr);
	h.lt_addr = e->lt_addr;
	h.arqn    = 0u;
	h.flow    = 1u;
	(void)br_fast_tx_set_header(tx, x->reply_white[i], e->peer_uap, &h);
	return tx;
}

const br_radio_tx_req_t * BR_ISR_CODE br_engine_pick_reply(br_engine_t *e, uint32_t rx_tag, const br_radio_rx_ind_t *ind)
{
	if (e == NULL || ind == NULL) {
		return NULL;
	}
	bool voice = false;
	const br_radio_tx_req_t *v = br_sco_pick_reply(e, rx_tag, ind, &voice); /* local change, voice */
	if (voice) {
		return v;
	}
	br_slave_t *s = &e->sl;
	br_xchg_t  *x = &s->x;
	if (!x->armed || x->picked || rx_tag != x->rx_tag) {
		return NULL;
	}
	x->picked = true;
	if (ind->skipped) {
		return NULL;
	}
	br_radio_tx_req_t *tx = NULL;
	switch (x->kind) {
	case XK_SCAN:
		if (!sl_sync_ok(ind, x->sw_hi) || ind->rx_timestamp_us == 0u) {
			return NULL;
		}
		tx = &x->reply[0][0];
		tx->anchor_us = ind->rx_timestamp_us + SL_ANSWER_US;
		s->pend_kind  = x->scan_inquiry ? PK_INQ : PK_PAGE;
		s->pend_id_us = ind->rx_timestamp_us;
		break;
	case XK_FHS:
		br_fast_rx_decode(&x->fast, ind, &x->res, x->body);
		if (!x->res.crc_ok || x->res.hdr.type != BR_PKT_FHS || ind->rx_timestamp_us == 0u) {
			return NULL;
		}
		tx = &x->reply[0][0];
		tx->anchor_us = ind->rx_timestamp_us + SL_ANSWER_US;
		s->pend_kind  = PK_FHS;
		break;
	case XK_LINK: {
		sl_decode(e, x, ind);
		if (x->try_plain && x->res.hec_ok && !x->res.crc_ok && (!x->res.cut_off || x->fast.mic) &&
		    br_pkt_has_crc(x->res.hdr.type)) {
			br_fast_res_t pr;
			br_fast_rx_decode(&x->fast_plain, ind, &pr, x->body);
			/* Local change, AES-CCM: "Peripheral is configured to transmit and receive encrypted packets" (Vol 2 Part C
			 * 4.2.5.3), but for a repetition. A new packet in clear comes again encrypted, or was not the central's. */
			if (pr.crc_ok && (!x->fast.mic || pr.hdr.seqn == e->last_rx_seqn)) {
				x->res   = pr;
				x->plain = true;
			}
		}
		const br_fast_res_t *r = &x->res;
		if (!r->hec_ok || r->hdr.lt_addr != e->lt_addr) {
			s->arqn = 0u; /* "no access code ... or the HEC check fails": NAK (Vol 2 Part B 7.6.1) */
			return NULL;
		}
		bool acked = false;
		const uint8_t w = sl_which(e, x, &r->hdr, &acked);
		if (x->has_data && s->data_sent && !(s->pend_tag != 0u && s->pend_first)) {
			x->acked = acked;
			x->nak   = !acked;
		}
		if (br_pkt_has_crc(r->hdr.type)) {
			s->arqn = (r->crc_ok && !r->cut_off) ? 1u : 0u;
		}
		if (r->hdr.type == BR_PKT_NULL) {
			return NULL; /* a NULL wants no answer */
		}
		const uint8_t slots = br_pkt_slot_count(r->hdr.type);
		const uint8_t i     = (slots == 1u) ? 0u : (slots == 3u) ? 1u : 2u;
		if (i > 1u || !x->reply_ok[i]) {
			x->late = true;
			return NULL;
		}
		const bool data = w == 0u;
		const bool next = w == 2u;
		tx = &x->reply[i][w];
		br_pkt_hdr_t h = data ? x->data_hdr : (next ? x->next_hdr : k_null_hdr);
		h.lt_addr = e->lt_addr;
		h.arqn    = s->arqn;
		h.flow    = 1u;
		(void)br_fast_tx_set_header(tx, x->reply_white[i], e->peer_uap, &h);
		if (ind->rx_timestamp_us != 0u) {
			/* one slot after the packet as it came, not as it was expected (drift after a fade) */
			tx->anchor_us = ind->rx_timestamp_us + (i ? 3u * BR_SLOT_US : BR_SLOT_US);
		}
		x->replied_data = data || next;
		x->replied_type = h.type;
		x->sent_next    = next;
		x->first_tx     = next || (data && !s->data_sent);
		s->pend_first   = x->first_tx;
		s->pend_kind    = PK_LINK;
		if (data || next) {
			s->data_sent = true; /* now about the packet just sent */
		}
		break;
	}
	default:
		return NULL;
	}
	x->replied       = true;
	x->reply_tag     = tx->slot_tag;
	s->pend_tag      = tx->slot_tag;
	s->busy_until_us = tx->anchor_us + tx->duration_us;
	return tx;
}

/* ==== Engine entry points ==== */

void br_slave_step(br_engine_t *e)
{
	br_slave_t *s = &e->sl;
	if (s->st == SL_LINK && BR_SCO_ON(e)) {
		br_sco_fill(e, true); /* local change, voice: its exchanges first */
	}
	if (s->x.armed || !e->ops.schedule_rx_reply) {
		return;
	}
	switch (s->st) {
	case SL_SCAN:
		sl_scan_arm(e);
		break;
	case SL_WAIT_FHS:
		sl_fhs_arm(e);
		break;
	case SL_NEW_CONN:
	case SL_LINK:
		sl_link_arm(e);
		if (s->st == SL_LINK && BR_SCO_ON(e)) {
			br_sco_fill_after_acl(e); /* local change, voice: what waited for the exchange */
		}
		break;
	default:
		break;
	}
}

void br_slave_stop(br_engine_t *e)
{
	br_slave_t *s = &e->sl;
	sl_clear_x(&s->x);
	s->st          = SL_OFF;
	s->grid        = false;
	s->inq_waiting = false;
	s->pend_tag    = 0u;
}

void br_slave_resume(br_engine_t *e)
{
	if (e->state == BR_STATE_IDLE && e->sl.st == SL_OFF && e->sl.scan_enable != 0u && e->ops.schedule_rx_reply) {
		sl_to_scan(e);
	}
}

uint8_t br_slave_set_scan(br_engine_t *e, uint8_t scan_enable)
{
	br_slave_t *s = &e->sl;
	s->scan_enable = (uint8_t)(scan_enable & 3u);
	if (e->state != BR_STATE_IDLE) {
		return 0x00u; /* takes effect when the engine is idle again */
	}
	if (s->scan_enable == 0u) {
		if (s->st != SL_OFF) {
			if (e->ops.cancel_all) {
				e->ops.cancel_all(e->ops.ctx);
			}
			br_slave_stop(e);
		}
		return 0x00u;
	}
	if (s->st == SL_OFF) {
		/* a radio without schedule_rx_reply cannot scan: the setting is kept and nothing happens */
		sl_to_scan(e);
	}
	return 0x00u;
}

bool br_slave_on_rx(br_engine_t *e, uint32_t slot_tag, const br_radio_rx_ind_t *ind)
{
	br_slave_t *s = &e->sl;
	br_xchg_t  *x = &s->x;
	if (!x->armed || slot_tag != x->rx_tag) {
		return true; /* a report of a slot given up, or of the central role's pairs before scanning took over */
	}
	switch (x->kind) {
	case XK_SCAN:
		sl_scan_done(e, ind);
		break;
	case XK_FHS:
		sl_fhs_done(e, ind);
		break;
	default:
		sl_link_done(e, ind);
		break;
	}
	return true;
}

bool br_slave_on_tx(br_engine_t *e, uint32_t slot_tag, bool skipped)
{
	br_slave_t *s = &e->sl;
	if (slot_tag != s->pend_tag || s->pend_tag == 0u) {
		return true;
	}
	s->pend_tag = 0u;
	if (!skipped) {
		e->stats.slots_tx++;
		if (s->pend_kind == PK_INQ && s->st == SL_SCAN) {
			/* answered: N goes up by one and the next answer waits a random time (Vol 2 Part B 8.4.3). The first
			 * ID is answered at once since Bluetooth 1.2; the backoff before it, as in 1.1, doubled the time until
			 * a search finds us (local change 2026-12-24) */
			s->diag.inq_answered++;
			s->inq_n = (uint8_t)((s->inq_n + 1u) & 0x1Fu);
			s->grid  = false;
			sl_inq_backoff(e);
		}
		return true;
	}
	s->diag.replies_skipped++;
	switch (s->pend_kind) {
	case PK_PAGE:
		/* our answer to a page ID did not go out (whether the scan report came first or not) */
		if (s->st == SL_SCAN || s->st == SL_WAIT_FHS) {
			sl_answer_late(e, false, s->pend_id_us);
		}
		break;
	case PK_INQ:
		if (s->st == SL_SCAN) {
			s->inq_waiting = false; /* the next ID on the grid is answered */
			sl_answer_late(e, true, s->pend_id_us);
		}
		break;
	case PK_LINK:
		if (s->pend_first) {
			s->data_sent = false; /* never on the air: an acknowledgement cannot be about it */
		}
		break;
	default:
		break; /* PK_FHS: the central sends its FHS again and falls back to paging; newconnectionTO ends ours */
	}
	return true;
}

bool br_slave_on_timer(br_engine_t *e)
{
	br_slave_t *s = &e->sl;
	br_xchg_t  *x = &s->x;
	const uint32_t tnow = br_i_now(e);
	if (br_sco_overdue(e, tnow)) {
		/* local change, voice: a voice exchange's report never came */
		s->diag.reports_lost++;
		if (e->ops.cancel_all) {
			e->ops.cancel_all(e->ops.ctx);
		}
		br_sco_forget(e);
		br_slave_give_up(e);
	}
	if (x->armed) {
		const uint32_t now = br_i_now(e);
		if ((int32_t)(now - x->deadline_us) < 0) {
			sl_timer(e, x->deadline_us - now);
			return true;
		}
		s->diag.reports_lost++;
		if (e->ops.cancel_all) {
			e->ops.cancel_all(e->ops.ctx);
		}
		br_sco_forget(e);
		const bool fhs = x->kind == XK_FHS; /* now: what comes of the exchange may queue another one */
		br_slave_give_up(e);
		if (fhs && BR_RS_PHASE(e) == RS_TDD) {
			e->rs.k = (uint8_t)(e->rs.k + 1u);
		} else if (fhs) {
			s->resp_n = (uint8_t)(s->resp_n + 1u);
		}
	}
	br_slave_step(e);
	return true;
}
#endif /* SOFTBR_WITH_INCOMING */
