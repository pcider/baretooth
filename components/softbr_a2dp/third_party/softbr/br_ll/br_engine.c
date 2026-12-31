/* SPDX-License-Identifier: AGPL-3.0-or-later AND MIT */
/* Additional permission under AGPL section 7: see ADDITIONAL-PERMISSION.md */
/*
 * Soft-BR Master Link Controller Engine (br_engine).
 */
#include "br_engine_int.h"
#include <string.h>

uint32_t br_i_now(const br_engine_t *e)
{
	return e->ops.now_us ? e->ops.now_us(e->ops.ctx) : e->clk_ref_us;
}

/* Local change: once an item this far past the instant is queued, none before it can be any more (items go at most
 * an instance or an exchange ahead of now): the new map is the only one. */
#define BR_AFH_SETTLE_TICKS 1024u

/* The hop state in force at central clock clk. Local change: upstream switched maps at the first item queued at or
 * past the instant, and an item queued after it for an earlier slot (the peripheral's exchange next to voice, an ACL
 * pair before a voice instance queued ahead) then hopped on the new map before its peer did. Each slot now takes the
 * map in force at its own clock, the reserved slots of SCO and eSCO included (Core Spec Vol 2 Part B 2.6.1: the same
 * channel mechanism applies to them), and an instant already past when LMP_set_afh comes takes effect at once (Part C
 * 4.1.4). */
br_afh_state_t *br_i_afh_at(br_engine_t *e, uint32_t clk)
{
	if (!e->afh_pending) {
		return &e->afh;
	}
	const int32_t diff = (int32_t)((clk - e->afh_instant_clk) << 4) >> 4;
	if (diff < 0) {
		return &e->afh;
	}
	if (diff >= (int32_t)BR_AFH_SETTLE_TICKS) {
		e->afh         = e->afh_next;
		e->afh_pending = false;
		return &e->afh;
	}
	return &e->afh_next;
}

void br_i_afh_pend(br_engine_t *e, uint32_t instant_clk, bool enable, const uint8_t map[10])
{
	if (e->afh_pending) {
		e->afh = e->afh_next; /* its instant has passed: the central sends no new map before (Part C 4.1) */
	}
	e->afh_instant_clk    = instant_clk & 0x0FFFFFFCu;
	e->afh_pending_enable = enable;
	memcpy(e->afh_pending_map, map, 10);
	e->afh_pending_map[9] &= 0x7Fu;
	memset(&e->afh_next, 0, sizeof(e->afh_next));
	if (enable) {
		(void)br_afh_init(&e->afh_next, e->afh_pending_map); /* fewer than 20 channels: AFH off */
	}
	e->afh_pending = true;
}

void br_i_chan_count(br_engine_t *e, uint8_t ch, bool heard)
{
	if (ch >= BR_NUM_CHANNELS) {
		return;
	}
	if (e->chan_tried[ch] == 0xFFu) {
		e->chan_tried[ch] >>= 1;
		e->chan_heard[ch] >>= 1;
	}
	e->chan_tried[ch]++;
	if (heard) {
		e->chan_heard[ch]++;
	}
	if (e->win_tried[ch] == 0xFFu) {
		e->win_tried[ch] >>= 1;
		e->win_heard[ch] >>= 1;
	}
	e->win_tried[ch]++;
	if (heard) {
		e->win_heard[ch]++;
	}
}

BR_HOT void br_i_e0_cipher(void *ctx_ptr, uint8_t *buf, size_t len)
{
	const e0_cb_ctx_t *c = (const e0_cb_ctx_t *)ctx_ptr;
	if (c->ks && len <= c->ks_len) {
		size_t i = 0;
		if ((((uintptr_t)buf | (uintptr_t)c->ks) & 3u) == 0u) {
			for (; i + 4u <= len; i += 4u) {
				uint32_t a, b;
				memcpy(&a, __builtin_assume_aligned(&buf[i], 4), 4);
				memcpy(&b, __builtin_assume_aligned(&c->ks[i], 4), 4);
				a ^= b;
				memcpy(__builtin_assume_aligned(&buf[i], 4), &a, 4);
			}
		}
		for (; i < len; i++) {
			buf[i] ^= c->ks[i];
		}
		return;
	}
	br_crypto_e0_xor(c->kc_prime, c->master_bdaddr, c->clk, buf, len);
}

#if SOFTBR_WITH_SECURE_CONNECTIONS
/* Vol 2 Part H 9.1: how often the central's clock has come round by slot clk, counted from the first voice packet of the
 * connection on. Slots are not queued in the order of time (br_sco.c). */
uint16_t br_i_ccm_day(br_engine_t *e, uint32_t clk)
{
	br_ccm_t *c = &e->ccm;
	clk &= 0x0FFFFFFFu;
	const int32_t d = (int32_t)(((clk - c->day_clk) & 0x0FFFFFFFu) << 4) >> 4;
	uint16_t day = c->day;
	if (d > 0 && clk < c->day_clk) {
		day = (uint16_t)((day + 1u) & 0x7FFu);
	} else if (d < 0 && clk > c->day_clk) {
		day = (uint16_t)((day - 1u) & 0x7FFu);
	}
	if (d > 0) {
		c->day     = day;
		c->day_clk = clk;
	}
	return day;
}
#endif

void br_i_voice_ks(br_engine_t *e, uint32_t clk, uint8_t len, uint8_t *ks)
{
#if SOFTBR_WITH_SECURE_CONNECTIONS
	if (BR_CCM(e)) {
		br_ccm_t *c = &e->ccm;
#if SOFTBR_WITH_VOICE
		if (!c->day_on) {
			/* "1 if CLK27 in the first clock format nonce is 0, and initialization procedure 2 ... is used, 0 otherwise" */
			c->day     = (e->sco.init2 && (clk & 0x08000000u) == 0u) ? 1u : 0u;
			c->day_clk = clk & 0x0FFFFFFFu;
			c->day_on  = true;
		}
#endif
		uint8_t nonce[BR_CCM_NONCE];
		br_ccm_nonce_esco(nonce, clk, br_i_ccm_day(e, clk), c->iv);
		memset(ks, 0, BR_SCO_KS_BYTES); /* the CRC goes in clear */
		br_ccm_stream(&c->key, nonce, ks, len);
		return;
	}
#endif
	(void)len;
	br_crypto_e0_keystream(e->kc_prime, BR_PERIPH(e) ? e->peer_bdaddr : e->local_bdaddr, clk, ks, BR_SCO_KS_BYTES);
}

#if SOFTBR_WITH_SECURE_CONNECTIONS
static void ccm_begin(br_engine_t *e, const uint8_t key[16], const uint8_t iv[8])
{
	br_ccm_t *c = &e->ccm;
	c->on        = true;
	c->sealed    = false;
	c->mic_fails = 0u;
	c->missed    = 0u;
	c->tx_count  = 0u;
	c->rx_count  = 0u;
	br_aes_key(&c->key, key);
	memcpy(c->iv, iv, sizeof(c->iv));
	c->heard_us  = br_i_now(e);
}

/* The body of an ACL payload: where it begins and the LLID */
static uint16_t ccm_body(const br_pkt_hdr_t *hdr, const uint8_t *body, uint8_t *llid)
{
	*llid = body[0] & 3u;
	return br_pkt_is_multislot(hdr->type) ? 2u : 1u;
}

uint16_t br_i_seal(br_engine_t *e, const br_pkt_hdr_t *hdr, uint8_t *body, uint16_t len, bool next)
{
	br_ccm_t *c = &e->ccm;
	uint8_t nonce[BR_CCM_NONCE], llid = 0u;
	const uint16_t hb = ccm_body(hdr, body, &llid);
	if (!next) {
		c->sealed = true;
	}
	br_ccm_nonce_acl(nonce, c->tx_count + (next ? 1u : 0u), len == hb && llid == BR_LLID_L2CAP_CONT, BR_PERIPH(e), c->iv);
	br_ccm_seal(&c->key, nonce, (uint8_t)(hdr->lt_addr | (hdr->type << 3)), llid, &body[hb], (uint16_t)(len - hb));
	return (uint16_t)(len + BR_CCM_MIC);
}

bool br_i_open(br_engine_t *e, const br_pkt_hdr_t *hdr, uint8_t *body, uint16_t *len, bool again)
{
	br_ccm_t *c = &e->ccm;
	uint8_t nonce[BR_CCM_NONCE], llid = 0u;
	if (*len == 0u) {
		return false;
	}
	const uint16_t hb = ccm_body(hdr, body, &llid);
	if (*len < hb + BR_CCM_MIC) {
		return false;
	}
	const uint16_t n = (uint16_t)(*len - hb - BR_CCM_MIC);
	uint8_t copy[BR_FAST_BODY_MAX];
	if (n + BR_CCM_MIC > sizeof(copy)) {
		return false;
	}
	/* A packet that the peer had in flight when encryption began, taken here in clear with our acknowledgement lost, was
	 * sent again encrypted, and has counted there and not here: the first one may be the second.
	 * After a packet with a wrong MIC that our interrupt has acknowledged (`missed`, br_slave.c) there are two ways to go on.
	 * It was the peer's own, damaged: its next one has the other SEQN and the next count. Or somebody else sent it: the
	 * peer's comes with the same SEQN and the same count. So each SEQN has its counts, every other one from here on.
	 * Never an earlier one: none is taken twice. */
	const uint64_t from = c->rx_count + (again ? 1u : 0u);
	const uint8_t  more = (c->rx_count == 0u && c->missed == 0u && !again) ? 1u : c->missed;
	const uint8_t  step = c->rx_count == 0u ? 1u : 2u;
	for (uint64_t at = from; at <= c->rx_count + more; at += step) {
		memcpy(copy, &body[hb], n + BR_CCM_MIC);
		br_ccm_nonce_acl(nonce, at, n == 0u && llid == BR_LLID_L2CAP_CONT, !BR_PERIPH(e), c->iv);
		if (br_ccm_open(&c->key, nonce, (uint8_t)(hdr->lt_addr | (hdr->type << 3)), llid, copy, n)) {
			memcpy(&body[hb], copy, n);
			*len        = (uint16_t)(hb + n);
			c->rx_count = at + 1u;
			c->missed   = 0u;
			c->heard_us = br_i_now(e);
			return true;
		}
	}
	return false;
}
#endif

static void sync_clk_to_now(br_engine_t *e, uint32_t now_us)
{
	int32_t diff = (int32_t)(now_us - e->clk_ref_us);
	if (diff >= (int32_t)BR_TWO_SLOTS_US) {
		uint32_t frames = (uint32_t)diff / BR_TWO_SLOTS_US;
		e->clk_ref_us += frames * BR_TWO_SLOTS_US;
		e->clk_ref     = (e->clk_ref + frames * 4u) & 0x0FFFFFFFu;
	}
}

/* Convert an even Master CLK (`(clk & 3) == 0`) near `clk_ref` to controller us timestamp. */
static uint32_t clk_to_us(const br_engine_t *e, uint32_t clk)
{
	int32_t dclk = (int32_t)((clk - e->clk_ref) << 4) >> 4; /* sign-extend 28-bit delta */
	int32_t half_slots = dclk; /* 1 CLK tick = 312.5 us; for even slots dclk is multiple of 2 -> (dclk/2)*625 */
	/* local change: modulo 2^32 in unsigned arithmetic; the signed sum overflowed once clk_ref_us passed 2^31 us
	 * (sim_duplex --clock-start 0x7FFC0000, UBSan) */
	return e->clk_ref_us + (uint32_t)((int64_t)(half_slots / 2) * (int64_t)BR_SLOT_US);
}

/* Local change: one arrival time (us late against the RX anchor) into a min/max/sum set; 0 stamps are "no stamp". */
static void note_arrival(const br_engine_t *e, const br_radio_rx_ind_t *ind, uint32_t rx_clk, uint16_t *n,
		int16_t *mn, int16_t *mx, int32_t *sum)
{
	if (ind->rx_timestamp_us == 0u) {
		return;
	}
	int32_t late = (int32_t)(ind->rx_timestamp_us - clk_to_us(e, rx_clk));
	if (late > 32767) {
		late = 32767;
	} else if (late < -32768) {
		late = -32768;
	}
	if (*n == 0u || late < *mn) {
		*mn = (int16_t)late;
	}
	if (*n == 0u || late > *mx) {
		*mx = (int16_t)late;
	}
	*sum += late;
	(*n)++;
}

static void refresh_local_identity(br_engine_t *e, const uint8_t bd_addr[6])
{
	memcpy(e->local_bdaddr, bd_addr, 6);
	br_bdaddr_to_parts(bd_addr, &e->local_lap, &e->local_uap, &e->local_nap);
	e->local_ulap   = br_ulap(e->local_lap, e->local_uap);
	e->local_cac_sw = br_syncword_from_lap(e->local_lap);
}

size_t br_engine_storage_size(void)
{
	return sizeof(struct br_engine);
}

br_engine_t *br_engine_init(void *storage, size_t storage_bytes,
		const br_platform_ops_t *ops, const uint8_t seed_mac[6])
{
	if (!storage || storage_bytes < sizeof(struct br_engine) || !ops) {
		return NULL;
	}
	br_engine_t *e = (br_engine_t *)storage;
	memset(e, 0, sizeof(*e));
	e->ops = *ops;

	uint8_t derived[6];
	static const uint8_t default_seed[6] = {0x12u, 0x34u, 0x56u, 0x78u, 0x9Au, 0xBCu};
	br_derive_c6_bdaddr(seed_mac ? seed_mac : default_seed, 46u, derived);
#ifdef BR_TEST_LAP
	/* Local change: a bench build that looks like any other device (-DSOFTBR_TEST_LAP=0x...): its LAP has none of the
	 * length bytes ours carry (br_derive_c6_bdaddr) */
	derived[0] = (uint8_t)(BR_TEST_LAP);
	derived[1] = (uint8_t)((BR_TEST_LAP) >> 8);
	derived[2] = (uint8_t)((BR_TEST_LAP) >> 16);
#endif
	refresh_local_identity(e, derived);

	e->knobs.tx_mode             = BR_TX_MODE_IN_PAYLOAD;
	e->knobs.gauss_bt05          = false;
	e->knobs.dh3_max_bytes       = BR_DEFAULT_DH3_CAP;
	e->knobs.poll_interval_slots = 24u;
	e->knobs.prefer_fec_dm       = false;
	e->knobs.blind_poll          = false;
	e->knobs.fast_fhs            = false;
	/* Defaults (bench 2026-11-27): the speculative N=1 FHS with 250 us page-answer windows connects every
	 * device tried (three, one of which takes an FHS only at N=1). Windows under 250 us lose
	 * answers on this radio. br_engine_set_spec_fhs(eng, false) gives upstream's paging back. */
	e->knobs.fast_win_us         = 250u;
	e->knobs.spec_fhs            = true;
	e->knobs.page_ahead          = true;
	e->knobs.ks_ahead            = true;
	e->knobs.fast_pick           = true;
	e->lsto_us                   = BR_LSTO_DEFAULT_US;
	e->cod                       = 0x2C041Cu; /* Audio/Video, rendering and capturing */
	e->rx_slots_allowed          = 1u;

	e->clk_ref_us = e->ops.now_us ? e->ops.now_us(e->ops.ctx) : 0u;
	e->clk_ref    = 0x00001000u;
	br_sco_reset(e); /* local change, voice */
	return e;
}

void br_engine_reset(br_engine_t *e)
{
	if (!e) {
		return;
	}
	if (e->ops.cancel_all) {
		e->ops.cancel_all(e->ops.ctx); /* first: nothing of the peripheral's left on the radio */
	}
	br_slave_stop(e);
#if SOFTBR_WITH_INCOMING
	e->sl.scan_enable = 0u;
#endif
#if SOFTBR_WITH_EIR && SOFTBR_WITH_SCAN
	e->inq_mode = 0u; /* local change: the default after HCI_Reset, as no response of ours is */
	e->eir_wait = false;
#endif
#if SOFTBR_WITH_EIR && SOFTBR_WITH_INCOMING
	e->eir_len = 0u;
#endif
	e->is_slave       = false;
	e->shadow_active = false; /* local change */
	e->ahead_active  = false;
	if (e->ops.timer_stop) {
		e->ops.timer_stop(e->ops.ctx);
	}
	if (e->ops.set_gauss_bt05) {
		e->ops.set_gauss_bt05(e->ops.ctx, false);
	}
	e->state                = BR_STATE_IDLE;
	e->pair_in_flight       = false;
	e->arq_waiting_ack      = false;
	e->lmp_head = e->lmp_tail = e->lmp_count = 0;
	e->acl_head = e->acl_tail = e->acl_count = 0;
	e->rx_reasm_active      = false;
	e->l2cap_paused_for_enc = false;
	e->enc_hold             = false; /* local change */
	e->enc_rx_on            = false;
	e->enc_tx_on            = false;
	e->afh_pending          = false;
	memset(&e->afh, 0, sizeof(e->afh));
	e->rs.phase             = RS_NONE; /* local change */
	e->rs.req_pending       = false;
	e->rs.offset_ok         = false;
	e->enc_stop_pending     = false;
	e->detach               = BR_DETACH_NONE; /* local change */
	br_sco_reset(e);        /* local change, voice */
}

/* ==== HCI Event Helpers ==== */
void br_i_send_hci_evt(br_engine_t *e, uint8_t evt_code, const uint8_t *params, uint8_t plen)
{
	uint8_t h4[260];
	h4[0] = BR_H4_EVT;
	h4[1] = evt_code;
	h4[2] = plen;
	if (plen > 0u && params != NULL) {
		memcpy(&h4[3], params, plen);
	}
	if (e->ops.hci_to_host) {
		e->ops.hci_to_host(e->ops.ctx, h4, (uint16_t)(3u + plen));
	}
}

static void send_cmd_status(br_engine_t *e, uint16_t opcode, uint8_t status)
{
	uint8_t p[4] = {
		status,
		1u,
		(uint8_t)(opcode & 0xFFu),
		(uint8_t)((opcode >> 8) & 0xFFu),
	};
	br_i_send_hci_evt(e, BR_HCI_EVT_CMD_STATUS, p, 4u);
}

static void send_cmd_complete(br_engine_t *e, uint16_t opcode, uint8_t status,
		const uint8_t *ret_extra, uint8_t extra_len)
{
	uint8_t p[252];
	p[0] = 1u;
	p[1] = (uint8_t)(opcode & 0xFFu);
	p[2] = (uint8_t)((opcode >> 8) & 0xFFu);
	p[3] = status;
	if (extra_len > 0u && ret_extra != NULL) {
		memcpy(&p[4], ret_extra, extra_len);
	}
	br_i_send_hci_evt(e, BR_HCI_EVT_CMD_COMPLETE, p, (uint8_t)(4u + extra_len));
}

void br_i_send_conn_complete(br_engine_t *e, uint8_t status)
{
	uint8_t p[11];
	p[0] = status;
	p[1] = (uint8_t)(BR_ACL_HANDLE_BASE & 0xFFu);
	p[2] = (uint8_t)((BR_ACL_HANDLE_BASE >> 8) & 0xFFu);
	memcpy(&p[3], e->peer_bdaddr, 6);
	p[9]  = 0x01u; /* ACL link type */
	p[10] = 0x00u; /* Encryption initially off */
	br_i_send_hci_evt(e, BR_HCI_EVT_CONN_COMPLETE, p, sizeof(p));
}

static void send_disconn_complete(br_engine_t *e, uint8_t reason)
{
	uint8_t p[4] = {
		0x00u,
		(uint8_t)(BR_ACL_HANDLE_BASE & 0xFFu),
		(uint8_t)((BR_ACL_HANDLE_BASE >> 8) & 0xFFu),
		reason,
	};
	br_i_send_hci_evt(e, BR_HCI_EVT_DISCONN_COMPLETE, p, sizeof(p));
}

static void send_num_completed_pkts(br_engine_t *e, uint16_t count)
{
	uint8_t p[5] = {
		1u,
		(uint8_t)(BR_ACL_HANDLE_BASE & 0xFFu),
		(uint8_t)((BR_ACL_HANDLE_BASE >> 8) & 0xFFu),
		(uint8_t)(count & 0xFFu),
		(uint8_t)((count >> 8) & 0xFFu),
	};
	br_i_send_hci_evt(e, BR_HCI_EVT_NUM_COMP_PKTS, p, sizeof(p));
}

static void send_vendor_lmp_rx(br_engine_t *e, const uint8_t *lmp, uint8_t len)
{
	if (len == 0u || len > BR_MAX_DM1_BYTES) {
		return;
	}
	uint8_t p[8 + BR_MAX_DM1_BYTES];
	p[0] = BR_VENDOR_MAGIC_0;
	p[1] = BR_VENDOR_MAGIC_1;
	p[2] = BR_VENDOR_MAGIC_2;
	p[3] = BR_VENDOR_MAGIC_3;
	p[4] = BR_VSEVT_LMP_RX;
	p[5] = (uint8_t)(BR_ACL_HANDLE_BASE & 0xFFu);
	p[6] = (uint8_t)((BR_ACL_HANDLE_BASE >> 8) & 0xFFu);
	p[7] = len;
	memcpy(&p[8], lmp, len);
	br_i_send_hci_evt(e, BR_HCI_EVT_VENDOR, p, (uint8_t)(8u + len));
}

void br_i_send_enc_state(br_engine_t *e, uint8_t status, bool enc_on)
{
	uint8_t p[9] = {
		BR_VENDOR_MAGIC_0, BR_VENDOR_MAGIC_1, BR_VENDOR_MAGIC_2, BR_VENDOR_MAGIC_3,
		BR_VSEVT_ENC_STATE,
		(uint8_t)(BR_ACL_HANDLE_BASE & 0xFFu),
		(uint8_t)((BR_ACL_HANDLE_BASE >> 8) & 0xFFu),
		status,
		enc_on ? 1u : 0u,
	};
	br_i_send_hci_evt(e, BR_HCI_EVT_VENDOR, p, sizeof(p));
}

static void deliver_acl_sdu_to_host(br_engine_t *e, const uint8_t *sdu, uint16_t len)
{
	if (len == 0u || len > BR_ACL_RX_REASM_MAX) {
		return;
	}
	uint8_t h4[5 + BR_ACL_RX_REASM_MAX];
	uint16_t handle_flags = (uint16_t)(BR_ACL_HANDLE_BASE | (0x02u << 12)); /* PB=10 (first auto-flush / complete L2CAP) */
	h4[0] = BR_H4_ACL;
	h4[1] = (uint8_t)(handle_flags & 0xFFu);
	h4[2] = (uint8_t)((handle_flags >> 8) & 0xFFu);
	h4[3] = (uint8_t)(len & 0xFFu);
	h4[4] = (uint8_t)((len >> 8) & 0xFFu);
	memcpy(&h4[5], sdu, len);
	e->stats.acl_sdu_rx++;
	if (e->ops.hci_to_host) {
		e->ops.hci_to_host(e->ops.ctx, h4, (uint16_t)(5u + len));
	}
}

/* Local change, enc_hold: "a device shall finalize the transmission of the current ACL-U data packet" and then ask for
 * encryption to pause or stop, or answer that (Core Spec Vol 2 Part C 4.2.5.1, 4.2.5.5): the PDU waits for the packet's
 * acknowledgement as it is. A refusal, of either side, leaves encryption on, unless our LMP_stop_encryption_req is out:
 * whatever comes then, it goes off with the acknowledgement. */
static void enc_hold_by(br_engine_t *e, const uint8_t *pdu, uint16_t len)
{
	if (!e->enc_tx_on || len < 2u) {
		return;
	}
	const uint8_t op  = (uint8_t)(pdu[0] >> 1);
	const uint8_t bit = (uint8_t)(1u << (pdu[0] & 1u)); /* the transaction ID: who has asked */
	if ((op == 15u && pdu[1] == 0u) || (op == 127u && pdu[1] == 23u) || op == 66u) {
		/* LMP_encryption_mode_req for none, LMP_pause_encryption_req, LMP_pause_encryption_aes_req */
		e->enc_asks = (uint8_t)((e->enc_hold ? e->enc_asks : 0u) | bit);
		e->enc_hold = true;
	} else if (!e->enc_stop_pending &&
	           ((op == 4u && (pdu[1] == 15u || pdu[1] == 66u)) ||
	            (op == 127u && pdu[1] == 2u && len >= 4u && pdu[2] == 127u && pdu[3] == 23u))) {
		/* LMP_not_accepted(_ext). When both have asked the central refuses the peripheral's, and its own goes on (2.5.1) */
		e->enc_hold = e->enc_asks == 3u;
		e->enc_asks = (uint8_t)(e->enc_asks & ~bit);
	}
}

static bool enqueue_lmp_tx(br_engine_t *e, const uint8_t *pdu, uint8_t len)
{
	if (len == 0u || len > BR_MAX_DM1_BYTES || e->lmp_count >= BR_LMP_TX_QUEUE) {
		return false;
	}
	enc_hold_by(e, pdu, len);
	if (BR_PERIPH(e) && e->enc_tx_on && len >= 2u && (pdu[0] >> 1) == 3u && pdu[1] == 17u) {
		e->enc_hold = false; /* local change: our answer to LMP_start_encryption_req; the user's frames go after it */
	}
	e->lmp_q[e->lmp_tail].len = len;
	memcpy(e->lmp_q[e->lmp_tail].data, pdu, len);
	e->lmp_tail = (uint8_t)((e->lmp_tail + 1u) % BR_LMP_TX_QUEUE);
	e->lmp_count++;
	return true;
}

/* Local change: the encryption key and what was made with it, when they are not needed any more. */
static void enc_wipe(br_engine_t *e)
{
	memset(e->kc_prime, 0, sizeof(e->kc_prime));
	memset(e->ks_buf, 0, sizeof(e->ks_buf));
	memset(e->ks_rx_buf, 0, sizeof(e->ks_rx_buf));
	e->rx_idle   = 0u;
	e->ks_valid  = false;
	e->ks_rx_len = 0u;
#if SOFTBR_WITH_SECURE_CONNECTIONS
	e->ccm.on     = false;
	e->ccm.sealed = false;
	memset(&e->ccm.key, 0, sizeof(e->ccm.key));
	memset(e->ccm.iv, 0, sizeof(e->ccm.iv));
#endif
}

void br_i_teardown_to_idle(br_engine_t *e, uint8_t disconn_reason, bool emit_disconn)
{
	br_state_t prev = e->state;
	if (e->ops.cancel_all) {
		e->ops.cancel_all(e->ops.ctx);
	}
	e->shadow_active = false; /* Local change: cancelled with everything else */
	e->ahead_active  = false;
	if (e->ops.timer_stop) {
		e->ops.timer_stop(e->ops.ctx);
	}
	if (e->ops.set_gauss_bt05) {
		e->ops.set_gauss_bt05(e->ops.ctx, false);
	}
	e->state                = BR_STATE_IDLE;
	e->is_slave             = false;
	e->pair_in_flight       = false;
#if SOFTBR_WITH_EIR && SOFTBR_WITH_SCAN
	e->eir_wait             = false; /* local change */
#endif
	e->arq_waiting_ack      = false;
	e->lmp_head = e->lmp_tail = e->lmp_count = 0;
	e->acl_head = e->acl_tail = e->acl_count = 0;
	e->rx_reasm_active      = false;
	e->l2cap_paused_for_enc = false;
	e->enc_hold             = false; /* local change */
	e->enc_rx_on            = false;
	e->enc_tx_on            = false;
	e->afh_pending          = false;
	memset(&e->afh, 0, sizeof(e->afh));
	e->rs.phase             = RS_NONE; /* local change */
	e->rs.req_pending       = false;
	e->rs.offset_ok         = false;
	e->enc_stop_pending     = false;
	e->detach               = BR_DETACH_NONE; /* local change */
	enc_wipe(e);            /* local change */
	br_sco_reset(e);        /* local change, voice: ends with the ACL link */
	br_slave_stop(e);

	if (emit_disconn && prev == BR_STATE_CONNECTED) {
		send_disconn_complete(e, disconn_reason);
	}
	br_slave_resume(e);
}

/* ==== Earliest Schedulable Master-to-Slave Slot Picker ==== */
static uint32_t pick_next_master_clk(br_engine_t *e, uint32_t min_clk)
{
	return br_i_pick_clk(e, min_clk, 0u);
}

uint32_t br_i_clk_to_us(const br_engine_t *e, uint32_t clk)
{
	return clk_to_us(e, clk);
}

/* Local change, voice: the same for br_sco.c, extra_us on top of the build allowance. */
BR_HOT uint32_t br_i_pick_clk(br_engine_t *e, uint32_t min_clk, uint32_t extra_us)
{
	uint32_t now = e->ops.now_us ? e->ops.now_us(e->ops.ctx) : e->clk_ref_us;
	sync_clk_to_now(e, now);

	br_radio_caps_t caps;
	memset(&caps, 0, sizeof(caps));
	if (e->ops.radio_caps) {
		e->ops.radio_caps(e->ops.ctx, &caps);
	}
	/* Ensure anchor_us - 60 - sched_lead >= now + 50 us safety margin once the pair is built: the packet is put
	 * together after this choice, and with a payload to cipher that takes longer than the margin. */
	/* Local change: a connection's pairs go one at a time, so the shorter lead of a radio with nothing else to do holds */
	if (caps.pair_lead_us != 0u && e->state == BR_STATE_CONNECTED && !e->pair_in_flight && !BR_SCO_ON(e)) {
		caps.sched_lead_us = caps.pair_lead_us;
	}
	uint32_t lead_needed = caps.sched_lead_us + 110u;
	uint32_t earliest_us = now + lead_needed + e->build_allow_us[e->build_class] + extra_us;
	e->pick_now_us  = now;
	e->pick_lead_us = caps.sched_lead_us;

	uint32_t cand = e->clk_ref;
	while ((int32_t)(clk_to_us(e, cand) - earliest_us) < 0) {
		cand = (cand + 4u) & 0x0FFFFFFFu;
	}
	if (min_clk != 0u) {
		int32_t diff = (int32_t)((min_clk - cand) << 4) >> 4;
		if (diff > 0) {
			cand = min_clk & ~0x03u;
		}
	}
	return cand & ~0x03u;
}

/* ==== Build Next Active ACL Baseband Packet ==== */
static uint16_t one_slot_cap(uint8_t level)
{
	return (level >= 2u) ? BR_SHORT_DH1_BYTES : BR_MAX_DH1_BYTES;
}

/* What the pair in flight carries. */
enum {
	PAIR_OTHER = 0, /* a POLL of the idle link, or a pair from before the connection */
	PAIR_ARQ,       /* the packet that waits for its acknowledgement */
	PAIR_PROBE,     /* a POLL in that packet's place, to see whether the peer is there at all */
};

/* The size class of the data packet in flight: 0 a multi-slot packet, 1 a 1-slot packet longer than the short
 * one, 2 a packet with nothing smaller to fall back to. Level n of the connection sends no class below n. */
static uint8_t arq_size_class(const br_engine_t *e)
{
	if (br_pkt_is_multislot(e->arq_pkt_type)) {
		return 0u;
	}
	return ((uint16_t)(e->arq_body_len - 1u) > BR_SHORT_DH1_BYTES) ? 1u : 2u;
}

/* A packet size the peer does not take is given up for a smaller one, so that the link does not end in a
 * supervision timeout with the same packet still in flight (sound trials 3 to 6, 2026-11-11: 600 tries of one
 * 3-slot packet). That needs evidence about the size and not about the link: in sound trial 8 the first version,
 * 16 calls for a retransmission in a row, took a link that had carried 3-slot packets for nine seconds down to
 * short 1-slot packets for good, and the simulator shows it doing so when the radio refuses pairs or when nothing
 * at all gets through for a while. So:
 *  - only transmissions that were on the air count, and none while the peer's FLOW bit says STOP;
 *  - after BR_SIZE_ROUND_TRIES of them without an acknowledgement the engine asks whether the peer is there: an
 *    explicit NAK to the last one says so, otherwise one POLL goes out in the packet's place ("it requires a
 *    confirmation from the recipient", Core Spec Vol 2 Part B 6.5.1.3). Silence says the link is down and the
 *    round starts again;
 *  - an answer says only that the peer is back. On the speaker the stretches without any answer last about as
 *    long as twelve 3-slot transmissions take, so twice a second the POLL after such a round was answered, and on
 *    2026-11-12 two of them back to back took a stream that 3-slot packets carried well down to 1-slot packets,
 *    too slow for the sound, until the owner restarted the tablet. So the answer is followed by a short round of
 *    BR_SIZE_CONFIRM_TRIES: the peer is there, and a size it takes gets through now. Only when that round fails
 *    too and the peer answers again is it a strike against the size class;
 *  - a packet of the class acknowledged in its own pair clears the strikes: BR_SIZE_STRIKES in a row take the
 *    level down, for this connection only;
 *  - a lowered level is not for good, because what stopped the size may pass (distance, interference, or a
 *    verdict that was wrong after all): after BR_SIZE_HOLD_US the full size is tried again, and each time it
 *    fails again without a multi-slot packet getting through in between, the wait doubles, up to
 *    BR_SIZE_HOLD_US << BR_SIZE_HOLD_MAX_EXP. */
#define BR_SIZE_ROUND_TRIES   12u
#define BR_SIZE_CONFIRM_TRIES 4u
#define BR_SIZE_STRIKES       2u
#define BR_SIZE_HOLD_US       2000000u
#define BR_SIZE_HOLD_MAX_EXP  4u

static void size_strike(br_engine_t *e, uint8_t cls)
{
	e->arq_unanswered = 0u;
	if (e->size_strikes_total < 0xFFu) {
		e->size_strikes_total++;
	}
	e->size_strikes[cls]++;
	if (e->size_strikes[cls] < BR_SIZE_STRIKES) {
		return;
	}
	e->size_strikes[cls] = 0u;
	e->size_suspect      = false;
	if (e->tx_size_level < (uint8_t)(cls + 1u)) {
		e->tx_size_level = (uint8_t)(cls + 1u);
	}
	const uint32_t now = e->ops.now_us ? e->ops.now_us(e->ops.ctx) : e->clk_ref_us;
	e->size_retry_us   = now + (BR_SIZE_HOLD_US << e->size_hold_exp);
	if (e->size_hold_exp < BR_SIZE_HOLD_MAX_EXP) {
		e->size_hold_exp++;
	}
}

/* The peer answered right after a round of unanswered transmissions: the first time it only starts the short
 * round, the second time in a row it counts against the size. */
static void size_peer_is_there(br_engine_t *e, uint8_t cls)
{
	e->arq_unanswered = 0u;
	if (e->size_suspect) {
		size_strike(e, cls);
	} else {
		e->size_suspect = true;
	}
}

/* A lowered size level ends when its time is up. Asked before every pair, so that a link without data for a long
 * time does not carry a stale deadline around the wrap of the microsecond clock. */
static void size_level_expire(br_engine_t *e)
{
	if (e->tx_size_level == 0u) {
		return;
	}
	const uint32_t now = e->ops.now_us ? e->ops.now_us(e->ops.ctx) : e->clk_ref_us;
	if ((int32_t)(now - e->size_retry_us) < 0) {
		return;
	}
	e->tx_size_level = 0u;
	e->size_suspect  = false;
	memset(e->size_strikes, 0, sizeof(e->size_strikes));
}

/* `kind` and `cls` describe the pair that has just ended and the data packet that was in flight during it;
 * `heard` says whether the peer's header came back in it. */
static void size_evidence(br_engine_t *e, uint8_t kind, uint8_t cls, bool heard)
{
	if (kind == PAIR_PROBE) {
		e->arq_probe_due  = false;
		e->arq_unanswered = 0u;
		if (heard) {
			size_peer_is_there(e, cls);
		} else {
			e->size_suspect = false;
		}
		return;
	}
	if (kind != PAIR_ARQ) {
		return;
	}
	if (!e->arq_waiting_ack) {
		e->size_strikes[cls] = 0u; /* acknowledged in its own pair: this size gets through */
		e->size_suspect      = false;
		if (cls == 0u) {
			e->size_hold_exp = 0u;
		}
		return;
	}
	if (e->arq_unanswered < 0xFFu) {
		e->arq_unanswered++;
	}
	if (e->arq_unanswered < (e->size_suspect ? BR_SIZE_CONFIRM_TRIES : BR_SIZE_ROUND_TRIES)) {
		return;
	}
	if (heard) {
		size_peer_is_there(e, cls);
	} else {
		e->arq_probe_due = true;
	}
}

/* The frame of a data packet longer than the link now takes starts again in smaller packets. The way there is the
 * specification's flush (Core Spec Vol 2 Part B 7.6.2.2): "it shall replace the current packet with an ACL-U
 * continuation packet with the same sequence number as the current packet and length zero", and nothing else goes
 * out until that one is acknowledged. The frame then starts again from its first byte, as a new L2CAP message
 * ("the packet following the flush shall have a start packet indication", 7.6.3); the receiver drops the part it
 * had. When it had the last part, and only its acknowledgement was missing, the frame comes twice: we cannot know. */
static void flush_if_too_long(br_engine_t *e)
{
	/* local change, voice: a multi-slot packet that no longer fits between the voice slots goes the same way */
	const uint8_t level = (BR_ACL_SLOT_CAP(e) < 3u && e->tx_size_level == 0u) ? 1u : e->tx_size_level;
	/* Local change: and one the central did not wait for before it stopped encryption: it does not go again in clear */
	const bool clear = e->enc_hold && !e->enc_tx_on;
	if (!e->arq_is_l2cap_frag || e->acl_count == 0u || (arq_size_class(e) >= level && !clear)) {
		return;
	}
	if (e->tx_flushes < 0xFFu) {
		e->tx_flushes++;
	}
	e->acl_q[e->acl_head].offset = 0u;
	uint8_t hdr[2];
	(void)br_acl_hdr_pack(false, BR_LLID_L2CAP_CONT, 1u, 0u, hdr);
	e->arq_body[0]       = hdr[0];
	e->arq_body_len      = 1u;
	e->arq_pkt_type      = BR_PKT_DM1;
	e->arq_is_l2cap_frag = false;
	e->arq_unanswered    = 0u;
	e->arq_probe_due     = false;
	e->size_suspect      = false;
}

/* The baseband payload of an LMP PDU: its payload header and the PDU. */
static uint16_t lmp_body(const lmp_pdu_t *lmp, uint8_t *body)
{
	uint8_t acl_hdr[2];
	const uint16_t hb = br_acl_hdr_pack(false, BR_LLID_LMP, 1u, lmp->len, acl_hdr);
	body[0] = acl_hdr[0];
	memcpy(&body[hb], lmp->data, lmp->len);
	return (uint16_t)(hb + lmp->len);
}

/* Local change, Secure Connections: the bytes of a 3-slot packet that has a MIC as well. As the central one less in a DM3:
 * it has to be over 175 us before the answer's window (br_c3_radio.c). As the peripheral on the ESP32-C3 and S3 less by
 * the MIC's four: an answer that lasts longer than one without a MIC leaves no time for the next window there. */
static uint16_t with_mic(const br_engine_t *e, bool dm, uint16_t cap)
{
	if (!e->is_slave) {
		return dm ? (uint16_t)(cap - 1u) : cap;
	}
	br_radio_caps_t caps;
	memset(&caps, 0, sizeof(caps));
	if (e->ops.radio_caps) {
		e->ops.radio_caps(e->ops.ctx, &caps);
	}
	const uint16_t most = (uint16_t)((dm ? BR_MAX_DM3_BYTES : BR_MAX_DH3_BYTES) - BR_MIC_BYTES);
	return caps.rx_holds_next_slot && cap > most ? most : cap;
}

/* The next piece of an L2CAP frame from `offset`: the packet type the link takes now and the payload (header and
 * chunk). Returns the payload length; *chunk is the number of frame bytes in it. */
static uint16_t l2cap_body(const br_engine_t *e, const acl_sdu_slot_t *sdu, uint16_t offset, uint8_t *body,
		uint8_t *type_out, uint16_t *chunk_out)
{
	const uint16_t rem  = (uint16_t)(sdu->len - offset);
	const uint8_t  llid = (offset == 0u) ? BR_LLID_L2CAP_START : BR_LLID_L2CAP_CONT;
	/* local change, voice: acl_slot_cap, what fits before the next voice slot */
	uint16_t max_dh3 = (e->tx_max_slots >= 3u && e->tx_size_level == 0u && BR_ACL_SLOT_CAP(e) >= 3u) ?
	                   e->knobs.dh3_max_bytes : BR_MAX_DH1_BYTES;
	if (max_dh3 > BR_MAX_DH3_BYTES) {
		max_dh3 = BR_MAX_DH3_BYTES;
	}
	const bool use_fec = e->knobs.prefer_fec_dm;
	uint8_t pkt_type;
	uint16_t chunk;
	const uint16_t cap1 = use_fec ? BR_MAX_DM1_BYTES : one_slot_cap(e->tx_size_level);
	if (rem <= cap1) {
		pkt_type = use_fec ? BR_PKT_DM1 : BR_PKT_DH1;
		chunk    = rem;
	} else if (max_dh3 <= BR_MAX_DH1_BYTES) {
		pkt_type = use_fec ? BR_PKT_DM1 : BR_PKT_DH1;
		chunk    = cap1;
	} else {
		pkt_type = use_fec ? BR_PKT_DM3 : BR_PKT_DH3;
		uint16_t cap3 = use_fec ? BR_MAX_DM3_BYTES : max_dh3;
		if (BR_CCM(e) && e->enc_tx_on) {
			cap3 = with_mic(e, use_fec, cap3);
		}
		chunk    = (rem > cap3) ? cap3 : rem;
	}
	uint8_t acl_hdr[2];
	const uint16_t hb = br_acl_hdr_pack(br_pkt_is_multislot(pkt_type), llid, 1u, chunk, acl_hdr);
	memcpy(body, acl_hdr, hb);
	memcpy(&body[hb], &sdu->data[offset], chunk);
	*type_out  = pkt_type;
	*chunk_out = chunk;
	return (uint16_t)(hb + chunk);
}

/* Local change (peripheral role): the packet that follows the one in flight once that one is acknowledged, as
 * br_i_prepare_next_acl_tx would build it then, without changing anything. */
bool br_i_peek_next_acl(const br_engine_t *e, br_next_pkt_t *nx)
{
	nx->valid = false;
	if (!e->arq_waiting_ack) {
		return false;
	}
	uint8_t head  = e->acl_head;
	uint8_t count = e->acl_count;
	if (e->arq_is_l2cap_frag && count > 0u && e->acl_q[head].offset >= e->acl_q[head].len) {
		head = (uint8_t)((head + 1u) % BR_ACL_TX_CREDITS); /* the acknowledgement ends this frame */
		count--;
	}
	if (e->lmp_count > 0u) {
		const lmp_pdu_t *lmp = &e->lmp_q[e->lmp_head];
		nx->is_lmp     = true;
		nx->is_l2cap   = false;
		nx->is_enc_req = ((lmp->data[0] >> 1) == 17u);
		nx->encrypt    = e->enc_tx_on && !nx->is_enc_req;
		nx->type       = BR_PKT_DM1;
		nx->body_len   = lmp_body(lmp, nx->body);
	} else if (br_i_acl_open(e) && count > 0u && e->detach == BR_DETACH_NONE) {
		const acl_sdu_slot_t *sdu = &e->acl_q[head];
		nx->is_lmp     = false;
		nx->is_l2cap   = true;
		nx->is_enc_req = false;
		nx->encrypt    = e->enc_tx_on;
		nx->sdu_idx    = head;
		nx->sdu_offset = sdu->offset;
		nx->body_len   = l2cap_body(e, sdu, sdu->offset, nx->body, &nx->type, &nx->chunk);
	} else {
		return false;
	}
	nx->seqn  = (uint8_t)(e->tx_seqn ^ 1u);
	nx->valid = true;
	return true;
}

/* Local change (peripheral role): the peeked packet went out in the answer to the acknowledgement of the one before
 * (br_i_process_acl_ack has run for that one): it is now the packet in flight, as sent. */
void br_i_commit_next(br_engine_t *e, const br_next_pkt_t *nx)
{
	if (nx->is_lmp) {
		if (e->lmp_count > 0u) {
			e->lmp_head = (uint8_t)((e->lmp_head + 1u) % BR_LMP_TX_QUEUE);
			e->lmp_count--;
			e->stats.lmp_tx_cnt++;
		}
	} else if (e->acl_count > 0u && nx->sdu_idx == e->acl_head) {
		e->acl_q[nx->sdu_idx].offset = (uint16_t)(nx->sdu_offset + nx->chunk);
	}
	memcpy(e->arq_body, nx->body, nx->body_len);
	e->arq_body_len         = nx->body_len;
	e->arq_pkt_type         = nx->type;
	e->arq_is_l2cap_frag    = nx->is_l2cap;
	e->arq_is_enc_start_lmp = nx->is_enc_req;
	e->arq_waiting_ack      = true;
	e->arq_naks_in_row      = 0;
	e->arq_unanswered       = 0;
	e->tx_seqn              = nx->seqn;
#if SOFTBR_WITH_SECURE_CONNECTIONS
	e->ccm.sealed           = nx->encrypt; /* as it was built (br_slave.c) */
#endif
}

BR_HOT void br_i_prepare_next_acl_tx(br_engine_t *e, uint32_t tx_clk,
		br_pkt_hdr_t *out_hdr, uint8_t *out_body, uint16_t *out_body_len, bool *out_encrypt)
{
	(void)br_i_afh_at(e, tx_clk);

	size_level_expire(e);

	out_hdr->lt_addr = e->lt_addr;
	out_hdr->flow    = 1u;
	out_hdr->arqn    = e->peer_arqn_to_send;

	e->pair_kind = PAIR_OTHER;

	/* Retransmit unacknowledged packet if still waiting for ACK */
	if (e->arq_waiting_ack) {
		if (e->arq_probe_due) {
			/* See size_evidence. A POLL "does not affect the ARQN and SEQN fields"; it carries the SEQN of the
			 * packet it stands in for. */
			out_hdr->type = BR_PKT_POLL;
			out_hdr->seqn = e->tx_seqn;
			*out_body_len = 0u;
			*out_encrypt  = false;
			e->pair_kind  = PAIR_PROBE;
			if (e->probes < 0xFFFFu) {
				e->probes++;
			}
			return;
		}
		flush_if_too_long(e);
		e->pair_kind   = PAIR_ARQ;
		out_hdr->type  = e->arq_pkt_type;
		out_hdr->seqn  = e->tx_seqn;
		*out_body_len  = e->arq_body_len;
		memcpy(out_body, e->arq_body, e->arq_body_len);
		*out_encrypt   = e->enc_tx_on && !e->arq_is_enc_start_lmp;
		e->stats.tx_retrans++;
		return;
	}

	/* Priority 1: LMP PDU queue (only when no unacked L2CAP fragment is in flight) */
	if (e->lmp_count > 0u) {
		const lmp_pdu_t *lmp = &e->lmp_q[e->lmp_head];
		bool is_enc_req = ((lmp->data[0] >> 1) == 17u); /* LMP_start_encryption_req */

		e->arq_body_len         = lmp_body(lmp, e->arq_body);
		e->arq_pkt_type         = BR_PKT_DM1;
		e->arq_is_l2cap_frag    = false;
		e->arq_is_enc_start_lmp = is_enc_req;
		e->arq_waiting_ack      = true;
		e->arq_naks_in_row      = 0;
		e->arq_unanswered       = 0;
		e->pair_kind            = PAIR_ARQ;
#if SOFTBR_WITH_SECURE_CONNECTIONS
		e->ccm.sealed           = false; /* local change */
#endif

		e->lmp_head = (uint8_t)((e->lmp_head + 1u) % BR_LMP_TX_QUEUE);
		e->lmp_count--;
		e->stats.lmp_tx_cnt++;

		e->tx_seqn ^= 1u;
		out_hdr->type = e->arq_pkt_type;
		out_hdr->seqn = e->tx_seqn;
		*out_body_len = e->arq_body_len;
		memcpy(out_body, e->arq_body, e->arq_body_len);
		*out_encrypt  = e->enc_tx_on && !is_enc_req;
		return;
	}

	/* Priority 2: L2CAP ACL SDU fragment (when not paused for encryption handshake and Slave FLOW==GO) */
	if (br_i_acl_open(e) && e->acl_count > 0u && e->detach == BR_DETACH_NONE) {
		acl_sdu_slot_t *sdu = &e->acl_q[e->acl_head];
		uint8_t pkt_type;
		uint16_t chunk;
		e->arq_body_len         = l2cap_body(e, sdu, sdu->offset, e->arq_body, &pkt_type, &chunk);
		sdu->offset = (uint16_t)(sdu->offset + chunk);

		e->arq_pkt_type         = pkt_type;
		e->arq_is_l2cap_frag    = true;
		e->arq_is_enc_start_lmp = false;
		e->arq_waiting_ack      = true;
		e->arq_naks_in_row      = 0;
		e->arq_unanswered       = 0;
		e->pair_kind            = PAIR_ARQ;
#if SOFTBR_WITH_SECURE_CONNECTIONS
		e->ccm.sealed           = false; /* local change */
#endif

		e->tx_seqn ^= 1u;
		out_hdr->type = pkt_type;
		out_hdr->seqn = e->tx_seqn;
		*out_body_len = e->arq_body_len;
		memcpy(out_body, e->arq_body, e->arq_body_len);
		*out_encrypt  = e->enc_tx_on;
		return;
	}

	/* Priority 3: Idle POLL keepalive */
	out_hdr->type = BR_PKT_POLL;
	out_hdr->seqn = e->tx_seqn;
	*out_body_len = 0u;
	*out_encrypt  = false;
}

/* ==== Master Slot Pair Scheduler ==== */

/* A queued pair ends with the platform's report of its RX slot, matched or not. A radio that loses the report must
 * not stop the engine for good (first run on the ESP32-C6, 2026-11-10: the raw RX item never came back and the
 * inquiry outlived its own time limit), so the timer is set past the end of the pair and gives it up. */
#define BR_PAIR_GUARD_US 2500u /* two frames: the platform's own report of the RX slot comes first */

/* Local change (M5): unanswered blind rounds after unconfirmed speculative hits before a page attempt goes on
 * without the speculative FHS. */
#define BR_SPEC_ALIAS_LIMIT 2u

static bool spec_on(const br_engine_t *e)
{
	return (e->knobs.spec_fhs || e->spec_learned) && !e->spec_suspended;
}

/* Local change (spec_adaptive): the device answered an ID and then took none of our FHS packets, which went at N >= 2
 * (the speculative one is at N=1): treat it as an N=1-only device for the rest of this page attempt. */
static void spec_learn(br_engine_t *e)
{
	if (e->knobs.spec_adaptive && !e->knobs.spec_fhs && !e->spec_learned) {
		/* its scan channel in the next window is reached by the same train position (both clocks move on 1.28 s
		 * together), so page only that one, each ID with its N=1 FHS */
		e->spec_learned  = true;
		e->focus_pos     = e->page_ans_pos;
		e->learned_valid = true;
		memcpy(e->learned_bdaddr, e->peer_bdaddr, 6);
		e->page_progress.spec_learned++;
	}
}

/* A pair that is ready after the radio should have had it is not handed over: the controller's scheduler must
 * never get an item whose start has passed (second sound trial, 2026-11-10: the first 3-slot packet took about
 * 1.5 ms to cipher and pack, arrived late, and the chip hung in the scheduler's queue walk). The pair counts as
 * lost; what it carried goes out again like anything else that was not acknowledged. The measured time raises the
 * allowance at once and lets it sink slowly, so the next choice of a slot leaves room. */
/* Local change, voice: the timer, no later than the guard of anything in flight (the ACL pair, voice slots). */
static void conn_timer(br_engine_t *e, uint32_t delay_us)
{
	if (!e->ops.timer_start) {
		return;
	}
	const uint32_t now = br_i_now(e);
	bool any = false;
	const uint32_t d = br_sco_next_deadline(e, &any);
	if (any) {
		int32_t left = (int32_t)(d - now);
		left = (left < 50) ? 50 : left;
		if ((uint32_t)left < delay_us) {
			delay_us = (uint32_t)left;
		}
	}
	if (e->pair_in_flight) {
		int32_t left = (int32_t)(e->pair_deadline_us - now);
		left = (left < 50) ? 50 : left;
		if ((uint32_t)left < delay_us) {
			delay_us = (uint32_t)left;
		}
	}
	e->ops.timer_start(e->ops.ctx, delay_us);
}

/* Something waits behind the packet that is on its way */
static BR_HOT bool more_to_send(const br_engine_t *e)
{
	uint8_t n = e->acl_count;
	if (n > 0u && e->arq_waiting_ack && e->arq_is_l2cap_frag && e->acl_q[e->acl_head].offset >= e->acl_q[e->acl_head].len) {
		n--; /* its last piece */
	}
	return e->lmp_count > 0u || n > 0u;
}

static BR_HOT bool pair_built_in_time(br_engine_t *e, const br_radio_tx_req_t *tx)
{
	const uint32_t now      = e->ops.now_us ? e->ops.now_us(e->ops.ctx) : e->clk_ref_us;
	const uint32_t built_us = now - e->pick_now_us;
	const uint32_t wanted   = built_us + built_us / 4u;
	uint16_t *allow = &e->build_allow_us[e->build_class];
	if (wanted >= *allow) {
		*allow = (wanted > 20000u) ? 20000u : (uint16_t)wanted;
	} else {
		*allow = (uint16_t)(((uint32_t)*allow * 15u + wanted) / 16u);
	}
	if (built_us > e->build_times.longest_us) {
		e->build_times.longest_us = (built_us > 0xFFFFu) ? 0xFFFFu : (uint16_t)built_us;
	}
	e->build_times.allowance_us = e->build_allow_us[1] > e->build_allow_us[0] ? e->build_allow_us[1]
	                                                                           : e->build_allow_us[0];
	e->turnaround.fast_allowance_us = e->build_allow_us[2];
	if ((int32_t)(tx->anchor_us - tx->lead_us - e->pick_lead_us - now) >= 0) {
		return true;
	}
	e->build_times.late_pairs++;
	return false;
}

static BR_HOT void queue_pair(br_engine_t *e, const br_radio_tx_req_t *tx, const br_radio_rx_req_t *rx)
{
	if (!pair_built_in_time(e, tx)) {
		if (e->ops.timer_start) {
			e->ops.timer_start(e->ops.ctx, 50u);
		}
		return;
	}
	e->pair_in_flight  = true;
	e->pair_rx_tag     = rx->slot_tag;
	e->pair_tx_skipped = false;
	if (e->ops.schedule_tx_rx(e->ops.ctx, tx, rx) != 0) {
		e->pair_in_flight = false;
		if (e->pairs_refused < 0xFFFFu) {
			e->pairs_refused++;
		}
		if (e->ops.timer_start) {
			e->ops.timer_start(e->ops.ctx, 1250u);
		}
		return;
	}
	e->pair_deadline_us = rx->anchor_us + rx->max_duration_us + BR_PAIR_GUARD_US;
	if (e->ops.timer_start) {
		uint32_t now = e->ops.now_us ? e->ops.now_us(e->ops.ctx) : e->clk_ref_us;
		conn_timer(e, e->pair_deadline_us - now);
	}
}

/* Local change (knob spec_fhs): the FHS for N=1 of the page ID sent at id_clk with hop index xp, and the window for its
 * ack, built like the master page response below (same fields, same whitening), queued before any answer is known.
 * The engine's "collect the answer, then decide" path cannot reach N=1 on this radio (the RX item is collected about
 * 1.2 ms after the ID, the next master slot is at 1.25 ms); tab5-a2dp sends its FHS at N=1 from packets built in
 * advance. If nobody answered the ID, this FHS goes out on a frequency nobody listens on. */
static void spec_build(br_engine_t *e, uint32_t id_clk, uint8_t xp, br_radio_tx_req_t *tx, br_radio_rx_req_t *rx)
{
	const uint32_t fclk = (id_clk + 4u) & 0x0FFFFFFFu; /* N=1: the next master slot */
	const uint32_t tx_us = clk_to_us(e, fclk);
	uint8_t xprm = 0;
	const uint8_t ch_tx = br_hop_master_page_rsp_tx(e->peer_ulap, xp, 1u, &xprm);
	const uint8_t ch_rx = br_hop_master_page_rsp_rx(e->peer_ulap, xp, 1u);

	br_fhs_t fhs;
	memset(&fhs, 0, sizeof(fhs));
	fhs.parity34        = e->local_cac_sw & 0x3FFFFFFFFULL;
	fhs.lap             = e->local_lap;
	fhs.eir             = false;
	fhs.sr              = 1u;
	fhs.sp              = 2u;
	fhs.uap             = e->local_uap;
	fhs.nap             = e->local_nap;
	fhs.class_of_device = 0x2C041Cu;
	fhs.lt_addr         = e->lt_addr;
	fhs.clk27_2         = (fclk >> 2) & 0x03FFFFFFu;
	fhs.page_scan_mode  = 0u;
	uint8_t fhs18[18];
	br_fhs_pack(&fhs, fhs18);
	br_pkt_hdr_t hdr = { .lt_addr = 0u, .type = BR_PKT_FHS, .flow = 1u, .arqn = 0u, .seqn = 0u };
	br_air_build_packet_tx(e->peer_dac_sw, e->peer_uap, br_whiten_seed_x(xprm), &hdr, fhs18, 18u, NULL, NULL, ch_tx,
			tx_us, e->knobs.tx_mode, tx);
	tx->slot_tag = TAG_MAKE(PHASE_PAGE_RSP, fclk);

	memset(rx, 0, sizeof(*rx));
	rx->anchor_us       = tx_us + BR_SLOT_US;
	rx->rx_sync_win_us  = 80u;
	rx->max_duration_us = 220u;
	rx->chan_1mhz       = ch_rx;
	rx->access_addr     = (uint32_t)(e->peer_dac_sw & 0xFFFFFFFFULL);
	rx->id_only         = true;
	rx->slot_tag        = TAG_MAKE(PHASE_PAGE_RSP, (fclk + 2u) & 0x0FFFFFFFu);
}

/* The page ID pair for master slot tx_clk at the next position of the current subtrain (advances it), or at the
 * focus position once spec_adaptive has learned one. Returns X; *pos gets (train << 4) | idx16. */
static uint8_t page_id_build(br_engine_t *e, uint32_t tx_clk, br_radio_tx_req_t *tx, br_radio_rx_req_t *rx,
		uint8_t *pos)
{
	uint32_t tx_us = clk_to_us(e, tx_clk);
	uint32_t rx_us = tx_us + BR_SLOT_US;

	uint32_t clke = tx_clk;
	if (e->peer_clk_off & 0x8000u) {
		clke = (tx_clk + (((uint32_t)(e->peer_clk_off & 0x7FFFu)) << 2)) & 0x0FFFFFFCu;
	}
	br_train_t train = (e->page_subtrain < 2u) ? BR_TRAIN_A : BR_TRAIN_B;
	/* Center S0 (idx 4..11 of Train A, where idx 8 == CLKE[16:12]!) so known clock_offset hits immediately! */
	static const uint8_t s_map[4][8] = {
		{ 4, 5, 6, 7, 8, 9,10,11}, /* S0: +-4 around CLKE[16:12] in Train A */
		{ 0, 1, 2, 3,12,13,14,15}, /* S1: outer 8 of Train A */
		{ 4, 5, 6, 7, 8, 9,10,11}, /* S2: center 8 of Train B */
		{ 0, 1, 2, 3,12,13,14,15}, /* S3: outer 8 of Train B */
	};
	uint8_t idx16;
	if (e->spec_learned && spec_on(e)) {
		train = (e->focus_pos >> 4) ? BR_TRAIN_B : BR_TRAIN_A;
		idx16 = e->focus_pos & 0x0Fu;
	} else {
		idx16        = s_map[e->page_subtrain & 3u][e->page_idx8 & 7u];
		e->page_idx8 = (uint8_t)((e->page_idx8 + 1u) & 7u);
	}
	*pos = (uint8_t)(((train == BR_TRAIN_B) ? 0x10u : 0u) | idx16);

	uint8_t xp = 0;
	uint8_t ch_tx = br_hop_train_chan_tx(e->peer_ulap, clke, train, idx16, &xp);
	uint8_t ch_rx = br_hop_train_chan_rx(e->peer_ulap, xp);

	br_air_build_id_tx(e->peer_dac_sw, ch_tx, tx_us, e->knobs.tx_mode, e->knobs.id_ends_with_sync, tx);
	tx->slot_tag = TAG_MAKE(PHASE_PAGE, tx_clk);

	memset(rx, 0, sizeof(*rx));
	rx->anchor_us       = rx_us;
	rx->rx_sync_win_us  = 80u;
	rx->max_duration_us = 220u;
	if (e->knobs.fast_fhs || spec_on(e)) {
		/* Local change: the answer lands ~45 us after the boundary and lasts 68 us. Ending the window early
		 * (instead of the adapter's 500 us floor) leaves time for an FHS at N=1, the next master slot. Bench
		 * (N=1-only headphones): windows under 250 us lose the answer, so the speculative FHS uses at least 250. */
		uint16_t win = e->knobs.fast_win_us;
		if (spec_on(e) && win < 250u) {
			win = 250u;
		}
		rx->max_duration_us = win;
		rx->allow_short     = true;
	}
	rx->chan_1mhz   = ch_rx;
	rx->access_addr = (uint32_t)(e->peer_dac_sw & 0xFFFFFFFFULL);
	rx->id_only     = true;
	rx->slot_tag    = TAG_MAKE(PHASE_PAGE, (tx_clk + 2u) & 0x0FFFFFFFu);
	return xp;
}

/* A page ID with hop index xp was answered in the RX slot rx_clk: on to the master page response. False if the
 * report holds no valid ID. */
static bool page_id_answer(br_engine_t *e, uint32_t rx_clk, uint8_t xp, uint8_t pos, const br_radio_rx_ind_t *ind)
{
	br_rx_decoded_t dec;
	if (!br_air_extract_rx(e->peer_dac_sw, e->peer_uap, 0x7Fu, false, NULL, NULL, ind, &dec) || !dec.sync_ok) {
		return false;
	}
	e->page_ans_pos = pos;
	/* Speaker replied with 68-bit ID(DAC)! Transition immediately to Master Page Response (FHS)! */
	e->page_progress.id_answers++;
	note_arrival(e, ind, rx_clk, &e->page_progress.t_id_n, &e->page_progress.t_id_min,
			&e->page_progress.t_id_max, &e->page_progress.t_id_sum);
	e->state            = BR_STATE_PAGE_MASTER_RSP;
	e->page_frozen_xp   = xp;
	e->page_frozen_clk  = (rx_clk - 2u) & 0x0FFFFFFCu;
	e->page_n_prm       = 1u;
	e->page_rsp_retries = 0u;
	e->blind_active     = false;
	if (e->shadow_active && TAG_CLK(e->shadow_tx_tag) == ((rx_clk + 2u) & 0x0FFFFFFFu)) {
		/* Local change: this ID's speculative FHS is already queued for N=1: it is the first FHS. */
		e->page_progress.fhs_first_cnt++;
		e->page_progress.fhs_first_nsum += 1u;
		e->page_progress.fhs_first_n1++;
		e->page_progress.fhs_tx++;
		e->page_rsp_retries = 1u;
	}
	/* an FHS queued by the main path goes no earlier than the frame after the pair(s) already queued */
	if ((int32_t)((e->next_sched_clk - ((rx_clk + 2u) & 0x0FFFFFFFu)) << 4) < 0) {
		e->next_sched_clk = (rx_clk + 2u) & 0x0FFFFFFFu;
	}
	return true;
}

/* ==== Role switch (local change; Core Spec Vol 2 Part B 8.6.5) ====
 *
 * At the instant both sides stop the old piconet's traffic (TDD switch). The new central sends an FHS in its own slots
 * (the old central's slot plus the slot offset of LMP_slot_offset), on the old piconet's channel for the old central
 * slot it starts in, with the old access code and whitening and the old central's UAP; header LT_ADDR its own old one,
 * payload its address, its clock and the new peripheral's LT_ADDR. The new peripheral answers with an ID 625 us after
 * the FHS (old access code, the channel of the slot after, or the same one under AFH) and goes over to the new
 * piconet. The new central, once it has the ID, polls on the new piconet until the new peripheral answers. Each phase
 * ends after newconnectionTO without progress, and both sides go back to the old piconet with their old roles.
 * Encryption has to be off (the host stops and restarts it); AFH is off on the new piconet until its central sends a
 * map. The baseband's sequence numbers and the packet in flight are kept on both sides, so nothing is lost or
 * delivered twice. */

static void handle_connected_rx(br_engine_t *e, uint32_t rx_clk, const br_radio_rx_ind_t *ind);

#if SOFTBR_WITH_ROLE_SWITCH
static void rs_role_event(br_engine_t *e, uint8_t status, uint8_t role)
{
	uint8_t p[8];
	p[0] = status;
	memcpy(&p[1], e->peer_bdaddr, 6);
	p[7] = role;
	e->rs.diag.last_role = role;
	br_i_send_hci_evt(e, BR_HCI_EVT_ROLE_CHANGE, p, sizeof(p));
}

/* Local change: a BR_VS_ROLE_SWITCH refused. The host's LMP has agreed to the switch by then, so it also hears of it as
 * of a failed switch, roles as before: 0x11 when this radio cannot take the new peripheral's part at all, the reason
 * otherwise. Not while a switch runs, whose own end is reported. */
static void rs_refuse(br_engine_t *e, uint8_t st)
{
	send_cmd_complete(e, BR_HCI_OP_VENDOR_BRC6, st, NULL, 0u);
	if (e->state == BR_STATE_CONNECTED && BR_RS_PHASE(e) == RS_NONE) {
		rs_role_event(e, st, BR_PERIPH(e) ? 1u : 0u);
	}
}

/* The slot offset of LMP_slot_offset as the peripheral: from the start of the central's TX slot to the start of ours
 * (Core Spec Vol 2 Part C 4.4.1), our slots being those of clk_ref. */
static uint16_t rs_slot_offset(br_engine_t *e)
{
	/* local change: our clock is nobody else's yet, and br_rs_begin puts it where this says. Not 0: at 0 an Intel radio and an
	 * Android phone disagree about the clock at the FHS. */
	(void)e;
	return 500u;
}

static bool rs_queue_slot_offset(br_engine_t *e, uint8_t tid)
{
	e->rs.offset_us = rs_slot_offset(e);
	e->rs.offset_ok = true;
	uint8_t pdu[9];
	pdu[0] = (uint8_t)((52u << 1) | (tid & 1u)); /* LMP_slot_offset */
	pdu[1] = (uint8_t)(e->rs.offset_us & 0xFFu);
	pdu[2] = (uint8_t)(e->rs.offset_us >> 8);
	memcpy(&pdu[3], e->local_bdaddr, 6);
	return enqueue_lmp_tx(e, pdu, sizeof(pdu));
}

/* The central's clock now: ours as the central, the one we follow as the peripheral. */
static uint32_t rs_clk_now(br_engine_t *e)
{
	if (BR_PERIPH(e)) {
		return br_slave_central_clk_now(e);
	}
	sync_clk_to_now(e, br_i_now(e));
	return e->clk_ref;
}

void br_rs_begin(br_engine_t *e)
{
	br_sco_reset(e); /* local change, voice: not across a role switch (the host does not ask for one meanwhile) */
	br_rs_t *r = &e->rs;
	r->phase = RS_TDD;
	r->k     = 0u;
	if (r->to_central) {
		/* our slots start the slot offset after the old central's, as LMP_slot_offset said: clk_ref is put on them
		 * exactly (it is nobody else's clock yet), so the drift since then does not count */
		const uint32_t t_b = br_slave_us_of(e, r->instant);
		r->t0_us = t_b + r->offset_us;
		const uint32_t now = br_i_now(e);
		sync_clk_to_now(e, now);
		const int32_t d = (int32_t)(r->t0_us - e->clk_ref_us);
		const int32_t f = (d >= 0) ? (d + 625) / 1250 : -((-d + 625) / 1250);
		r->c0         = (e->clk_ref + (uint32_t)f * 4u) & 0x0FFFFFFCu;
		e->clk_ref    = r->c0;
		e->clk_ref_us = r->t0_us;
		r->end_us     = t_b + BR_RS_TIMEOUT_US;
		e->next_sched_clk = r->c0;
		e->sl.st      = SL_OFF;
		e->sl.x.armed = false;
		e->pair_in_flight = false;
		br_i_schedule_next_step(e);
	} else {
		const uint32_t t_b = clk_to_us(e, r->instant);
		r->t0_us = t_b; /* local change: the FHS comes in our own slot */
		r->end_us = t_b + BR_RS_TIMEOUT_US;
		e->sl.st  = SL_WAIT_FHS;
		e->sl.x.armed = false;
		br_slave_step(e);
	}
}

void br_rs_fail(br_engine_t *e)
{
	br_rs_t *r = &e->rs;
	if (r->phase < RS_TDD) {
		r->phase = RS_NONE;
		return;
	}
	if (e->ops.cancel_all) {
		e->ops.cancel_all(e->ops.ctx);
	}
	e->pair_in_flight = false;
	e->sl.x.armed     = false;
	e->lt_addr        = r->old_lt_addr;
	e->afh            = r->old_afh;
	e->afh_pending    = false;
	if (r->old_afh_pending) {
		br_i_afh_pend(e, r->old_afh_instant, r->old_afh_enable, r->old_afh_map);
	}
	e->state = BR_STATE_CONNECTED;
	r->phase = RS_NONE;
	r->diag.failed++;
	if (r->to_central) {
		/* still the peripheral: the next window at the old central's next slot */
		e->is_slave    = true;
		e->sl.st       = SL_LINK;
		e->sl.next_clk = r->instant;
		rs_role_event(e, 0x35u, 1u); /* Role Switch Failed */
		br_slave_step(e);
	} else {
		e->is_slave       = false;
		e->sl.st          = SL_OFF;
		e->next_sched_clk = 0u;
		e->last_poll_clk  = e->clk_ref;
		rs_role_event(e, 0x35u, 0u);
		br_i_schedule_next_step(e);
	}
}

/* What a new link starts with after a switch (Core Spec Vol 2 Part C 4.1.10: one slot each way). */
static void rs_link_fields(br_engine_t *e)
{
	e->state            = BR_STATE_CONNECTED;
	e->tx_max_slots     = 1u;
	e->tx_size_level    = 0u;
	e->size_suspect     = false;
	e->rx_slots_allowed = 1u;
	e->peer_arqn_to_send = 0u;
	e->enc_tid = 0u;
	/* local change: numbering starts again as on a new link: our first new packet has SEQN 1, the peer's first is new */
	e->tx_seqn          = e->arq_waiting_ack ? 1u : 0u;
	e->last_rx_seqn     = 0xFFu;
	e->last_peer_rx_us  = br_i_now(e);
	memset(&e->afh, 0, sizeof(e->afh));
	e->afh_pending      = false;
#if SOFTBR_WITH_SNIFF
	memset(&e->sniff, 0, sizeof(e->sniff)); /* its anchor points were slots of the old clock */
#endif
#if SOFTBR_WITH_SECURE_CONNECTIONS
	e->ccm.day_on = false; /* the days are the other clock's now */
#endif
	e->rs.phase         = RS_NONE;
	e->rs.diag.done++;
	e->rs.diag.last_k   = e->rs.k;
}

void br_rs_peripheral_up(br_engine_t *e)
{
	rs_link_fields(e);
	e->is_slave        = true;
	e->sl.st           = SL_LINK;
	br_slave_fresh(e); /* among others: the new central's ARQN is about nothing of ours yet */
	e->sl.expect_long  = false;
	rs_role_event(e, 0x00u, 1u);
}

/* The new central's pairs: the FHS on the old piconet's channel, then POLLs on the new one. */
static void rs_central_step(br_engine_t *e)
{
	br_rs_t *r = &e->rs;
	const uint32_t now = br_i_now(e);
	if ((int32_t)(now - r->end_us) >= 0) {
		br_rs_fail(e);
		return;
	}
	e->build_class = 0u;
	/* local change: the FHS goes out on the old central's slot, the slot offset before ours */
	const uint32_t early  = (r->phase == RS_TDD) ? r->offset_us : 0u;
	const uint32_t tx_clk = br_i_pick_clk(e, e->next_sched_clk, early);
	const uint32_t tx_us  = clk_to_us(e, tx_clk) - early;
	br_radio_tx_req_t tx;
	br_radio_rx_req_t rx;
	memset(&rx, 0, sizeof(rx));
	rx.anchor_us       = tx_us + BR_SLOT_US;
	rx.rx_sync_win_us  = 80u;
	if (r->phase == RS_TDD) {
		const uint32_t k = ((tx_clk - r->c0) & 0x0FFFFFFFu) >> 2;
		if (k > 64u || (int32_t)(tx_us - r->end_us) >= 0) {
			br_rs_fail(e);
			return;
		}
		r->k = (uint8_t)k;
		const uint32_t oc = (r->instant + 4u * k) & 0x0FFFFFFFu; /* the old central slot the FHS starts in */
		br_afh_state_t *afh = br_i_afh_at(e, oc);
		const uint8_t ch_tx = br_hop_connection(e->peer_ulap, oc, afh);
		const uint8_t ch_rx = afh->enabled ? ch_tx : br_hop_connection(e->peer_ulap, (oc + 2u) & 0x0FFFFFFFu, afh);
		br_fhs_t fhs;
		memset(&fhs, 0, sizeof(fhs));
		fhs.parity34        = e->local_cac_sw & 0x3FFFFFFFFULL;
		fhs.lap             = e->local_lap;
		fhs.sr              = 1u;
		fhs.sp              = 2u;
		fhs.uap             = e->local_uap;
		fhs.nap             = e->local_nap;
		fhs.class_of_device = e->cod;
		fhs.lt_addr         = r->new_lt_addr;
		/* local change: our own slot begins the slot offset after the FHS, so at the FHS our clock is still the pair before */
		fhs.clk27_2         = ((tx_clk >> 2) - 1u) & 0x03FFFFFFu;
		uint8_t fhs18[18];
		br_fhs_pack(&fhs, fhs18);
		/* "The LT_ADDR in the FHS packet header shall be the former LT_ADDR used by device A"; HEC and CRC with the
		 * UAP of the central of the piconet whose channel this is */
		const br_pkt_hdr_t hdr = { .lt_addr = r->old_lt_addr, .type = BR_PKT_FHS, .flow = 1u, .arqn = 0u, .seqn = 0u };
		br_air_build_packet_tx(e->peer_dac_sw, e->peer_uap, br_whiten_seed_clk(oc), &hdr, fhs18, 18u, NULL, NULL,
				ch_tx, tx_us, e->knobs.tx_mode, &tx);
		rx.max_duration_us = 220u;
		rx.chan_1mhz       = ch_rx;
		rx.access_addr     = (uint32_t)(e->peer_dac_sw & 0xFFFFFFFFULL);
		rx.id_only         = true;
		r->diag.fhs_tx++;
	} else {
		const uint32_t rx_clk = (tx_clk + 2u) & 0x0FFFFFFFu;
		const br_pkt_hdr_t hdr = { .lt_addr = e->lt_addr, .type = BR_PKT_POLL, .flow = 1u, .arqn = 0u,
		                           .seqn = e->tx_seqn };
		br_air_build_packet_tx(e->local_cac_sw, e->local_uap, br_whiten_seed_clk(tx_clk), &hdr, NULL, 0u, NULL, NULL,
				br_hop_connection_79(e->local_ulap, tx_clk), tx_us, e->knobs.tx_mode, &tx);
		rx.max_duration_us = 500u;
		rx.chan_1mhz       = br_hop_connection_79(e->local_ulap, rx_clk);
		rx.access_addr     = (uint32_t)(e->local_cac_sw & 0xFFFFFFFFULL);
		rx.max_len         = BR_RX_LEN_1SLOT;
		r->diag.polls++;
	}
	tx.slot_tag = TAG_MAKE(PHASE_RS, tx_clk);
	rx.slot_tag = TAG_MAKE(PHASE_RS, (tx_clk + 2u) & 0x0FFFFFFFu);
	e->next_sched_clk = (tx_clk + 4u) & 0x0FFFFFFFu;
	queue_pair(e, &tx, &rx);
}

static void rs_central_rx(br_engine_t *e, uint32_t rx_clk, const br_radio_rx_ind_t *ind)
{
	br_rs_t *r = &e->rs;
	if (ind->skipped || !ind->sync_matched) {
		return;
	}
	br_rx_decoded_t dec;
	if (r->phase == RS_TDD) {
		if (br_air_extract_rx(e->peer_dac_sw, e->peer_uap, 0x7Fu, false, NULL, NULL, ind, &dec) && dec.sync_ok) {
			/* the FHS was taken: the new piconet, our access code and hop sequence, no AFH */
			r->phase   = RS_NEW;
			r->end_us  = br_i_now(e) + BR_RS_TIMEOUT_US;
			e->lt_addr = r->new_lt_addr;
			memset(&e->afh, 0, sizeof(e->afh));
			e->afh_pending = false;
		}
		return;
	}
	if (br_air_extract_rx(e->local_cac_sw, e->local_uap, br_whiten_seed_clk(rx_clk), false, NULL, NULL, ind, &dec) &&
	    dec.hec_ok && dec.hdr.lt_addr == e->lt_addr) {
		rs_link_fields(e);
		e->is_slave      = false;
		e->sl.st         = SL_OFF;
		e->last_poll_clk = rx_clk;
		rs_role_event(e, 0x00u, 0u);
		handle_connected_rx(e, rx_clk, ind); /* its ARQN and payload */
	}
}

/* Whether a pair of the central at tx_clk would reach the instant of an agreed switch. */
static bool rs_due(const br_engine_t *e, uint32_t tx_clk)
{
	if (BR_RS_PHASE(e) != RS_ARMED || e->rs.to_central) {
		return false;
	}
	const int32_t left = (int32_t)(((e->rs.instant - tx_clk) & 0x0FFFFFFFu) << 4) >> 4;
	return left < (int32_t)BR_RS_QUIET_TICKS;
}
#endif /* SOFTBR_WITH_ROLE_SWITCH */

/* Local change 2026-12-24: which of the 32 inquiry frequencies the n-th ID of a search goes out on, 0..15 train A and
 * 16..31 train B. All of them in turn, 80 ms a round, and one left out after every 38 IDs. The device that scans moves
 * on by one every 1.28 s, as we do, so it stays at the same place of this list for the whole search and listens for
 * 11.25 ms every 1.28 s (or 2.56 s) there: an order that repeats in step with that never reaches some places. The one
 * before (8 frequencies for 0.64 s, then the next 8) reached 28 % of such devices however long the search was, and 50 %
 * of those that scan interlaced; this one 92 % and 100 % in 10 s (docs/hardware-hacks.md). */
static inline uint8_t inq_place(uint16_t n)
{
	return (uint8_t)((n + n / 38u) & 31u);
}

static void schedule_step(br_engine_t *e);

#if SOFTBR_WITH_SNIFF
/* ==== Local change: Sniff mode (Core Spec Vol 2 Part B 8.7) ==== */
static int32_t clk_sub(uint32_t a, uint32_t b)
{
	return (int32_t)(((a - b) & 0x0FFFFFFFu) << 4) >> 4;
}

static uint32_t sniff_clk_now(br_engine_t *e)
{
#if SOFTBR_WITH_INCOMING
	if (BR_PERIPH(e)) {
		return br_slave_central_clk_now(e);
	}
#endif
	sync_clk_to_now(e, br_i_now(e));
	return e->clk_ref;
}

/* The parameters of an LMP_sniff_req. The first anchor point is the next slot whose number, with the clock's top bit
 * turned over for initialization 2, leaves D when divided by T. The peripheral starts with the one before: the central
 * may have passed it since it asked, and send on in that window. */
static bool sniff_set(br_engine_t *e, uint8_t flags, uint16_t d, uint16_t t, uint16_t attempt, uint16_t timeout)
{
	if (t < 2u || (t & 1u) != 0u || (d & 1u) != 0u || d >= t || attempt == 0u) {
		return false;
	}
	br_sniff_t *s = &e->sniff;
	const uint32_t slot = sniff_clk_now(e) >> 1;
	const uint32_t v    = (flags & 0x02u) ? slot ^ 0x04000000u : slot;
	const uint32_t past = (v + t - d) % t;
	s->t       = (uint32_t)t * 2u;
	s->attempt = (uint32_t)(attempt > t / 2u ? t / 2u : attempt) * 4u;
	s->timeout = (uint32_t)timeout * 4u;
	s->anchor  = ((slot - past + (past != 0u && !BR_PERIPH(e) ? t : 0u)) << 1) & 0x0FFFFFFCu;
	s->until   = (s->anchor + s->attempt) & 0x0FFFFFFFu;
	s->met     = false;
	return true;
}

void br_i_sniff_due(br_engine_t *e)
{
	br_sniff_t *s = &e->sniff;
	if (s->due && e->lmp_count == 0u && !(e->arq_waiting_ack && !e->arq_is_l2cap_frag)) {
		s->due  = false;
		s->mode = s->next;
	}
}

uint32_t br_i_sniff_slot(const br_engine_t *e, uint32_t clk)
{
	const br_sniff_t *s = &e->sniff;
	const int32_t d = clk_sub(clk, s->anchor);
	if (d < 0) {
		return s->anchor;
	}
	const uint32_t k   = (uint32_t)d / s->t;
	const uint32_t end = (k == 0u) ? (uint32_t)clk_sub(s->until, s->anchor) : s->attempt; /* nothing of a window goes */
	return ((uint32_t)d - k * s->t < end) ? clk : (s->anchor + (k + 1u) * s->t) & 0x0FFFFFFFu; /* past the next anchor */
}

void br_i_sniff_at(br_engine_t *e, uint32_t clk)
{
	br_sniff_t *s = &e->sniff;
	const int32_t d = clk_sub(clk, s->anchor);
	if (d >= (int32_t)s->t) {
		s->anchor = (s->anchor + (uint32_t)d / s->t * s->t) & 0x0FFFFFFFu;
		s->until  = (s->anchor + s->attempt) & 0x0FFFFFFFu;
		s->met    = false;
	}
}

void br_i_sniff_data(br_engine_t *e, uint32_t clk)
{
	br_sniff_t *s = &e->sniff;
	const uint32_t until = (clk + s->timeout + 4u) & 0x0FFFFFFFu;
	if (clk_sub(until, s->until) > 0) {
		s->until = until;
	}
}

uint32_t br_i_sniff_anchor(const br_engine_t *e, uint32_t clk)
{
	const br_sniff_t *s = &e->sniff;
	const int32_t d = clk_sub(clk, s->anchor);
	return (d <= 0) ? s->anchor : (s->anchor + ((uint32_t)d + s->t - 1u) / s->t * s->t) & 0x0FFFFFFFu;
}
/* A pair of the longest packets and the time to put the next one together: one that begins closer to an anchor point
 * than this could make us miss it. */
#define SNIFF_PAIR_TICKS 28

/* The central's clock for its next packet, from tx_clk on. False: later (the timer is set). */
static bool sniff_pick(br_engine_t *e, uint32_t now, bool has_work, uint32_t *tx_clk)
{
	br_sniff_t *s = &e->sniff;
	uint32_t clk = *tx_clk;
	if (s->mode == SNIFF_TRANSITION) {
		/* "poll the Peripheral at least once in the sniff attempt transmit slots starting at each sniff anchor point" */
		uint32_t a = br_i_sniff_anchor(e, (e->last_poll_clk + 4u) & 0x0FFFFFFFu);
		if (clk_sub(a, clk) < 0) {
			a = br_i_sniff_anchor(e, clk);
		}
		if (clk_sub(a, clk) < SNIFF_PAIR_TICKS) {
			clk = a;
		}
	} else {
		if (!has_work && s->met && clk_sub(clk, s->anchor) < (int32_t)s->t) {
			clk = (s->anchor + s->t) & 0x0FFFFFFFu; /* they have met in this window: nothing more to say */
		}
		clk = br_i_sniff_slot(e, clk);
	}
	const int32_t wait = (int32_t)(clk_to_us(e, clk) - now);
	if (wait > 6000) {
		const uint32_t nap = (uint32_t)wait - 4500u;
		conn_timer(e, nap > BR_SNIFF_NAP_US ? BR_SNIFF_NAP_US : nap);
		return false;
	}
	*tx_clk = clk;
	return true;
}
#endif

bool br_i_acl_work(const br_engine_t *e)
{
	return e->arq_waiting_ack || (e->lmp_count > 0u) ||
	       (br_i_acl_open(e) && e->acl_count > 0u) ||
	       (e->peer_arqn_to_send == 1u) || e->peer_data_recent;
}

void br_i_schedule_next_step(br_engine_t *e)
{
	if (BR_SL_ST(e) != SL_OFF) {
		br_slave_step(e);
		return;
	}
	schedule_step(e);
	if (BR_SCO_ON(e) && BR_SL_ST(e) == SL_OFF) {
		br_sco_fill_after_acl(e); /* local change, voice: the instance that waited for the ACL's turn */
	}
}

#if SOFTBR_WITH_EIR && SOFTBR_WITH_SCAN
static void eir_end(br_engine_t *e, const uint8_t *data, uint8_t len);

/* Local change: "the device should try to receive the extended inquiry response packet 1250 us after the start of the
 * FHS packet" (Vol 2 Part B 8.4.2), on the channel of the FHS: the window for it at clk. Up to 3 slots long, on a radio
 * that can take them with this access code (sync_word). */
static bool eir_window(br_engine_t *e, uint32_t clk)
{
	if (e->ops.schedule_rx == NULL) {
		return false;
	}
	br_radio_rx_req_t rx;
	memset(&rx, 0, sizeof(rx));
	rx.anchor_us       = clk_to_us(e, clk);
	rx.rx_sync_win_us  = 80u;
	rx.max_duration_us = BR_EIR_WIN_US;
	rx.chan_1mhz       = br_hop_train_chan_rx(e->inq_ulap, e->inq_last_x);
	rx.access_addr     = (uint32_t)(e->inq_sw & 0xFFFFFFFFULL);
	rx.sync_word       = e->inq_sw;
	rx.max_len         = BR_RX_LEN_3SLOT;
	rx.slot_tag        = TAG_MAKE(PHASE_INQ_EIR, clk);
	return e->ops.schedule_rx(e->ops.ctx, &rx) == 0;
}
#endif

static void schedule_step(br_engine_t *e)
{
	if (e->state == BR_STATE_IDLE) {
		return;
	}
	if (BR_SCO_ON(e) && e->state == BR_STATE_CONNECTED && BR_RS_PHASE(e) == RS_NONE) {
		/* local change, voice: its slots first, the ACL in the room they leave */
		const uint32_t t = br_i_now(e);
		const bool wants = e->pair_in_flight || e->arq_waiting_ack || e->lmp_count > 0u ||
		                   (br_i_acl_open(e) && e->acl_count > 0u) ||
		                   e->peer_arqn_to_send == 1u || e->peer_data_recent ||
		                   (int32_t)(clk_to_us(e, (e->last_poll_clk + (e->knobs.poll_interval_slots >= 4u ?
		                             (uint32_t)(e->knobs.poll_interval_slots & ~1u) * 2u : 8u)) & 0x0FFFFFFFu) - t) < 3500;
		br_sco_fill(e, wants);
	}
	if (e->pair_in_flight) {
		return;
	}
#if SOFTBR_WITH_ROLE_SWITCH
	if (BR_RS_PHASE(e) >= RS_TDD) {
		rs_central_step(e); /* local change: the new central of a role switch */
		return;
	}
#endif
	uint32_t now = e->ops.now_us ? e->ops.now_us(e->ops.ctx) : e->clk_ref_us;
	sync_clk_to_now(e, now);
	e->build_class = 0u;

#if SOFTBR_WITH_EIR && SOFTBR_WITH_SCAN
	if (e->eir_wait) {
		eir_end(e, NULL, 0u); /* not heard, or not good */
	}
#endif
	if (SOFTBR_WITH_SCAN != 0 && e->state == BR_STATE_INQUIRY) {
		if ((int32_t)(now - e->inq_end_us) >= 0 ||
		    (e->inq_max_rsp > 0u && e->inq_rsp_cnt >= e->inq_max_rsp)) {
			br_i_teardown_to_idle(e, 0u, false);
			uint8_t status = 0x00u;
			br_i_send_hci_evt(e, BR_HCI_EVT_INQUIRY_COMPLETE, &status, 1u);
			return;
		}
		uint32_t tx_clk = pick_next_master_clk(e, e->next_sched_clk);
		uint32_t tx_us  = clk_to_us(e, tx_clk);
		uint32_t rx_us  = tx_us + BR_SLOT_US;

		const uint8_t place = inq_place(e->inq_ids++);
		br_train_t train = (place < 16u) ? BR_TRAIN_A : BR_TRAIN_B;
		uint8_t idx16    = (uint8_t)(place & 0x0Fu);

		uint8_t x_tx = 0;
		uint8_t ch_tx = br_hop_train_chan_tx(e->inq_ulap, tx_clk, train, idx16, &x_tx);
		uint8_t ch_rx = br_hop_train_chan_rx(e->inq_ulap, x_tx);
		e->inq_last_x = x_tx;

		br_radio_tx_req_t tx;
		br_air_build_id_tx(e->inq_sw, ch_tx, tx_us, e->knobs.tx_mode, e->knobs.id_ends_with_sync, &tx);
		tx.slot_tag = TAG_MAKE(PHASE_INQ, tx_clk);

		br_radio_rx_req_t rx;
		memset(&rx, 0, sizeof(rx));
		rx.anchor_us      = rx_us;
		rx.rx_sync_win_us = 80u;
		rx.max_duration_us = 500u;
		rx.chan_1mhz      = ch_rx;
		rx.access_addr    = (uint32_t)(e->inq_sw & 0xFFFFFFFFULL);
		rx.id_only        = false;
		rx.slot_tag       = TAG_MAKE(PHASE_INQ, (tx_clk + 2u) & 0x0FFFFFFFu);

		e->next_sched_clk = (tx_clk + 4u) & 0x0FFFFFFFu;
		queue_pair(e, &tx, &rx);
#if SOFTBR_WITH_EIR && SOFTBR_WITH_SCAN
		/* Local change: before anyone has answered, on a radio that could not queue it then. It ends before the next ID
		 * when nothing comes, so nothing waits for it unless an FHS asks to (eir_listen). */
		const uint32_t eir_clk = (tx_clk + 6u) & 0x0FFFFFFFu;
		e->eir_queued = (e->eir_ahead && e->pair_in_flight && eir_window(e, eir_clk)) ? TAG_MAKE(PHASE_INQ_EIR, eir_clk) : 0u;
#endif
		return;
	}

	if (e->state == BR_STATE_PAGE) {
		if ((int32_t)(now - e->page_deadline_us) >= 0) {
			bool nr = e->name_req_only;
			uint8_t peer[6];
			memcpy(peer, e->peer_bdaddr, 6);
			br_i_teardown_to_idle(e, 0u, false);
			if (nr) {
				uint8_t p[255];
				memset(p, 0, sizeof(p));
				p[0] = 0x04u; /* Page Timeout */
				memcpy(&p[1], peer, 6);
				br_i_send_hci_evt(e, BR_HCI_EVT_REMOTE_NAME_COMPLETE, p, 255u);
			} else {
				memcpy(e->peer_bdaddr, peer, 6);
				br_i_send_conn_complete(e, 0x04u); /* Page Timeout */
			}
			return;
		}
		if ((int32_t)(now - e->page_subtrain_switch_us) >= 0) {
			e->page_subtrain = (uint8_t)((e->page_subtrain + 1u) & 0x03u);
			e->page_idx8     = 0u;
			e->page_subtrain_switch_us = now + e->page_dwell_us; /* >= the device's T_page_scan (R1 1.28 s, R2 2.56 s) */
		}

		uint32_t tx_clk = pick_next_master_clk(e, e->next_sched_clk);
		br_radio_tx_req_t tx;
		br_radio_rx_req_t rx;
		uint8_t xp = page_id_build(e, tx_clk, &tx, &rx, &e->page_last_pos);
		e->page_last_xp = xp;

		e->next_sched_clk = (tx_clk + 4u) & 0x0FFFFFFFu;
		queue_pair(e, &tx, &rx);
		bool shadowed = false;
		if (spec_on(e) && e->pair_in_flight && !e->shadow_active && e->ops.schedule_tx_rx) {
			br_radio_tx_req_t stx;
			br_radio_rx_req_t srx;
			spec_build(e, tx_clk, xp, &stx, &srx);
			if (e->ops.schedule_tx_rx(e->ops.ctx, &stx, &srx) == 0) {
				e->shadow_active  = true;
				e->shadow_tx_tag  = stx.slot_tag;
				e->shadow_rx_tag  = srx.slot_tag;
				e->page_progress.spec_tx++;
				e->next_sched_clk = (tx_clk + 8u) & 0x0FFFFFFFu; /* the next ID after the shadow pair */
				shadowed = true;
			} else {
				e->page_progress.spec_refused++;
			}
		}
		if (e->ahead_active && (int32_t)(now - e->ahead_deadline_us) >= 0) {
			e->ahead_active = false; /* its report never came */
		}
		if (e->knobs.page_ahead && !shadowed && e->pair_in_flight && !e->ahead_active && e->ops.schedule_tx_rx) {
			/* Local change (M2): this ID's next frame is free, so the next ID goes there now instead of after this
			 * one's report. Waiting for the report needs it back within ~220 us of the RX window (C3 sweep: from
			 * 250 us the train drops to one ID every two frames and misses half the scan windows). */
			const uint32_t a_clk = (tx_clk + 4u) & 0x0FFFFFFFu;
			const uint8_t idx8 = e->page_idx8;
			br_radio_tx_req_t atx;
			br_radio_rx_req_t arx;
			uint8_t apos = 0;
			uint8_t axp = page_id_build(e, a_clk, &atx, &arx, &apos);
			if (e->ops.schedule_tx_rx(e->ops.ctx, &atx, &arx) == 0) {
				e->ahead_active      = true;
				e->ahead_xp          = axp;
				e->ahead_pos         = apos;
				e->ahead_tx_tag      = atx.slot_tag;
				e->ahead_rx_tag      = arx.slot_tag;
				e->ahead_deadline_us = arx.anchor_us + arx.max_duration_us + BR_PAIR_GUARD_US;
				e->page_progress.ahead_tx++;
				e->next_sched_clk    = (tx_clk + 8u) & 0x0FFFFFFFu;
			} else {
				e->page_idx8 = idx8; /* that train position goes out next time */
				e->page_progress.ahead_refused++;
			}
		}
		return;
	}

	if (e->state == BR_STATE_PAGE_MASTER_RSP) {
		/* Local change (knob blind_poll): one FHS went out and no ack was heard. A device that did take the FHS has
		 * moved to the new connection and waits for our POLL there; another FHS would never reach it. So POLL the new
		 * connection once (16 tries); if nothing answers, go back to paging. A device that did not take the FHS
		 * ignores the POLLs. */
		if (e->knobs.blind_poll && e->page_rsp_retries >= 1u && !e->blind_active) {
			e->blind_active      = true;
			e->blind_unconfirmed = false;
			e->state             = BR_STATE_NEW_CONN_POLL;
			e->new_conn_retries = 0u;
			e->page_progress.blind_tries++;
			br_i_schedule_next_step(e);
			return;
		}
		if (e->page_rsp_retries >= 8u) {
			/* Fall back to Page train if Slave missed FHS */
			spec_learn(e);
			e->state = BR_STATE_PAGE;
			br_i_schedule_next_step(e);
			return;
		}
		uint32_t tx_clk = pick_next_master_clk(e, e->next_sched_clk);
		uint32_t tx_us  = clk_to_us(e, tx_clk);
		uint32_t rx_us  = tx_us + BR_SLOT_US;

		/* Compute N_prm from elapsed 1.25ms frames since matched Page ID TX so BLE slot skips never desync X_prm/X_prs! */
		uint32_t elapsed_frames = ((tx_clk - e->page_frozen_clk) & 0x0FFFFFFFu) >> 2;
		if (elapsed_frames > 8u || e->page_rsp_retries >= 8u) {
			spec_learn(e);
			e->state = BR_STATE_PAGE;
			br_i_schedule_next_step(e);
			return;
		}
		uint8_t n_prm = (uint8_t)(elapsed_frames & 0x1Fu);
		if (e->page_rsp_retries == 0u) {
			/* Local change: the frame the first FHS after an answer goes out in (spec: N=1, the next master slot) */
			e->page_progress.fhs_first_cnt++;
			e->page_progress.fhs_first_nsum += n_prm;
			if (n_prm == 1u) {
				e->page_progress.fhs_first_n1++;
			}
		}
		uint8_t xprm = 0;
		uint8_t ch_tx = br_hop_master_page_rsp_tx(e->peer_ulap, e->page_frozen_xp, n_prm, &xprm);
		uint8_t ch_rx = br_hop_master_page_rsp_rx(e->peer_ulap, e->page_frozen_xp, n_prm);

		br_fhs_t fhs;
		memset(&fhs, 0, sizeof(fhs));
		fhs.parity34        = e->local_cac_sw & 0x3FFFFFFFFULL;
		fhs.lap             = e->local_lap;
		fhs.eir             = false;
		fhs.sr              = 1u; /* R1 */
		fhs.sp              = 2u;
		fhs.uap             = e->local_uap;
		fhs.nap             = e->local_nap;
		fhs.class_of_device = 0x2C041Cu; /* Audio/Capturing + Rendering Portable Audio Source */
		fhs.lt_addr         = e->lt_addr;
		fhs.clk27_2         = (tx_clk >> 2) & 0x03FFFFFFu;
		fhs.page_scan_mode  = 0u;

		uint8_t fhs18[18];
		br_fhs_pack(&fhs, fhs18);

		br_pkt_hdr_t hdr = {
			.lt_addr = 0u, /* FHS header always uses LT_ADDR = 0 */
			.type    = BR_PKT_FHS,
			.flow    = 1u,
			.arqn    = 0u,
			.seqn    = 0u,
		};
		br_radio_tx_req_t tx;
		/* FHS in Master Page Response uses paged Slave's DAC, paged Slave's UAP, and 0x60|X_prm whitening! */
		br_air_build_packet_tx(e->peer_dac_sw, e->peer_uap, br_whiten_seed_x(xprm),
				&hdr, fhs18, 18u, NULL, NULL, ch_tx, tx_us, e->knobs.tx_mode, &tx);
		tx.slot_tag = TAG_MAKE(PHASE_PAGE_RSP, tx_clk);

		br_radio_rx_req_t rx;
		memset(&rx, 0, sizeof(rx));
		rx.anchor_us       = rx_us;
		rx.rx_sync_win_us  = 80u;
		rx.max_duration_us = 220u;
		rx.chan_1mhz       = ch_rx;
		rx.access_addr     = (uint32_t)(e->peer_dac_sw & 0xFFFFFFFFULL);
		rx.id_only         = true;
		rx.slot_tag        = TAG_MAKE(PHASE_PAGE_RSP, (tx_clk + 2u) & 0x0FFFFFFFu);

		e->page_n_prm       = (uint8_t)((e->page_n_prm + 1u) & 0x1Fu);
		e->page_rsp_retries++;
		e->page_progress.fhs_tx++;
		e->next_sched_clk   = (tx_clk + 4u) & 0x0FFFFFFFu;
		queue_pair(e, &tx, &rx);
		return;
	}

	if (e->state == BR_STATE_NEW_CONN_POLL) {
		if (e->blind_active && e->new_conn_retries >= 16u) {
			/* Local change: blind POLL round unanswered, so the device had not taken the FHS: page again. */
			e->blind_active = false;
			if (e->blind_unconfirmed) {
				/* Local change (M5): the "ack" was a page-scanning device answering our FHS as an ID. If that keeps
				 * happening, the speculative FHS lands on this device's scan channel just before our real ID for it
				 * (N=1 response channel of X = page channel of X+1) and steals every answer: go on without it. */
				e->blind_unconfirmed = false;
				e->page_progress.spec_alias_fails++;
				if (++e->spec_alias_rounds >= BR_SPEC_ALIAS_LIMIT && !e->spec_suspended) {
					e->spec_suspended = true;
					e->page_progress.spec_suspended++;
				}
			}
			e->state        = BR_STATE_PAGE;
			br_i_schedule_next_step(e);
			return;
		}
		if (e->new_conn_retries >= 32u) {
			/* Local change: newconnectionTO sends both back, the peripheral to its page scan and the central to paging
			 * (Core Spec Vol 2 Part B 8.5), until the page timeout. The link ended with 0x3E here before. */
			e->state = BR_STATE_PAGE;
			br_i_schedule_next_step(e);
			return;
		}
		uint32_t tx_clk = pick_next_master_clk(e, e->next_sched_clk);
		uint32_t tx_us  = clk_to_us(e, tx_clk);
		uint32_t rx_clk = (tx_clk + 2u) & 0x0FFFFFFFu;
		uint32_t rx_us  = tx_us + BR_SLOT_US;

		uint8_t ch_tx = br_hop_connection_79(e->local_ulap, tx_clk);
		uint8_t ch_rx = br_hop_connection_79(e->local_ulap, rx_clk);

		br_pkt_hdr_t hdr = {
			.lt_addr = e->lt_addr,
			.type    = BR_PKT_POLL,
			.flow    = 1u,
			.arqn    = 0u,
			.seqn    = 1u,
		};
		br_radio_tx_req_t tx;
		br_air_build_packet_tx(e->local_cac_sw, e->local_uap, br_whiten_seed_clk(tx_clk),
				&hdr, NULL, 0u, NULL, NULL, ch_tx, tx_us, e->knobs.tx_mode, &tx);
		tx.slot_tag = TAG_MAKE(PHASE_NEW_CONN, tx_clk);

		br_radio_rx_req_t rx;
		memset(&rx, 0, sizeof(rx));
		rx.anchor_us       = rx_us;
		rx.rx_sync_win_us  = 80u;
		rx.max_duration_us = 500u;
		rx.chan_1mhz       = ch_rx;
		rx.access_addr     = (uint32_t)(e->local_cac_sw & 0xFFFFFFFFULL);
		rx.id_only         = false;
		rx.slot_tag        = TAG_MAKE(PHASE_NEW_CONN, rx_clk);

		e->new_conn_retries++;
		e->page_progress.polls_tx++;
		e->next_sched_clk = (tx_clk + 4u) & 0x0FFFFFFFu;
		queue_pair(e, &tx, &rx);
		return;
	}

	if (e->state == BR_STATE_CONNECTED) {
		if ((int32_t)(now - e->last_peer_rx_us) >= (int32_t)e->lsto_us) {
			br_i_teardown_to_idle(e, 0x08u, true); /* Connection Timeout */
			return;
		}
		if (br_i_detach_step(e, now)) {
			return; /* local change */
		}

		/* A peripheral that has just sent data is likely to have more: poll it at once for BR_PEER_DATA_HOLD_US
		 * (50 ms) after its last payload instead of after the idle POLL interval. Without this a peripheral's stream
		 * gets one packet per POLL interval (sim_duplex: 19 kbit/s with 1-slot packets), since its answer to our
		 * acknowledgement is a NULL while its next packet is being built. */
		if (e->peer_data_recent && (int32_t)(now - e->peer_data_us) >= (int32_t)BR_PEER_DATA_HOLD_US) {
			e->peer_data_recent = false;
		}
		bool has_work = br_i_acl_work(e) ||
		                (BR_RS_PHASE(e) == RS_ARMED); /* local change: no sleep past the instant of a switch */

		e->build_class = has_work ? 1u : 0u;
		uint32_t target_min_clk = e->next_sched_clk;
#if SOFTBR_WITH_SNIFF
		br_i_sniff_due(e);
#endif
		const bool sniffing = BR_SNIFF_MODE(e) == SNIFF_ON; /* local change: then sniff_pick says when, not Tpoll */
		if (!has_work && !sniffing) {
			uint32_t poll_step = (uint32_t)(e->knobs.poll_interval_slots & ~1u) * 2u;
			if (poll_step < 8u) {
				poll_step = 8u;
			}
			uint32_t poll_clk = (e->last_poll_clk + poll_step) & 0x0FFFFFFFu;
#if SOFTBR_WITH_SNIFF
			if (e->sniff.mode == SNIFF_TRANSITION) {
				const uint32_t a = br_i_sniff_anchor(e, (e->last_poll_clk + 4u) & 0x0FFFFFFFu);
				poll_clk = (clk_sub(poll_clk, a) > 0) ? a : poll_clk;
			}
#endif
			int32_t wait_us = (int32_t)(clk_to_us(e, poll_clk) - now);
			if (wait_us > 3500) {
				/* Sleep between idle POLLs so BLE/Wi-Fi gets 100% uncontested radio time! */
				e->ks_waited = true;
				conn_timer(e, (uint32_t)(wait_us - 2000));
				return;
			}
			target_min_clk = poll_clk;
		}

		/* Local change (M3): the earliest slot a build whose keystream is ready can make, with that build's own
		 * allowance (build_class 2). The packet goes there when the keystream computed during the last pair is for that
		 * slot (or one master slot after it), and the next keystream is computed for the same distance after the next
		 * answer. Before, that distance came from the slot last used: one slow build (keystream missing) moved the
		 * packet a master slot later, the next keystream was computed for the later slot, and the link stayed there. */
		uint32_t tx_clk;
		uint32_t fast_clk   = 0u;
		bool     fast_tried = false;
		bool     fast       = false;
		if (has_work && e->knobs.fast_pick && BR_KS_AHEAD(e) && e->enc_tx_on && !BR_SCO_ON(e) &&
		    BR_SNIFF_MODE(e) == SNIFF_OFF) {
			fast_tried     = true;
			e->build_class = 2u;
			if (e->build_allow_us[2] == 0u) {
				e->build_allow_us[2] = e->build_allow_us[1];
			}
			fast_clk = pick_next_master_clk(e, target_min_clk);
			const int32_t ahead = (int32_t)(((e->ks_clk - fast_clk) & 0x0FFFFFFFu) << 4) >> 4;
			if (e->ks_valid && ahead >= 0 && ahead <= 4) {
				fast = true;
			} else {
				e->build_class = 1u;
			}
		}
		if (fast) {
			tx_clk = e->ks_clk;
			if (e->turnaround.fast_picks != 0xFFFFu) {
				e->turnaround.fast_picks++;
			}
		} else {
			tx_clk = pick_next_master_clk(e, target_min_clk);
		}
#if SOFTBR_WITH_SNIFF
		if (e->sniff.mode != SNIFF_OFF && !BR_SCO_ON(e)) {
			if (!sniff_pick(e, now, has_work, &tx_clk)) {
				return;
			}
			br_i_sniff_at(e, tx_clk);
		}
#endif
		int32_t room = 0x7FFF; /* local change, voice: clock ticks before the next voice slot not queued yet */
#if SOFTBR_WITH_VOICE
		if (e->sco.on) {
			uint32_t from = 0u, to = 0u;
			if (!br_sco_acl_room(e, &from, &to) || !br_sco_pool_free(e)) {
				conn_timer(e, 2000u); /* voice starts first; or the radio's pool is full of it */
				return;
			}
			/* The first slot after the voice slots only: a peripheral of ours listens there in every instance (its
			 * exchanges go one at a time: after one there it is too late for the next slot but one), any other
			 * peripheral listens there as well. Past it, the first one of the next instance. */
			if (e->sco.yield_on) {
				tx_clk = pick_next_master_clk(e, from); /* an instance given to the ACL: its first slot (br_sco.c) */
			}
			const int32_t past = (int32_t)(((tx_clk - from) & 0x0FFFFFFFu) << 4) >> 4;
			if (past > 0 && !e->sco.stop) {
				conn_timer(e, 2000u); /* the next voice report calls again */
				return;
			}
			if (past < 0) {
				tx_clk = pick_next_master_clk(e, from);
			}
			room = (int32_t)(((to - tx_clk) & 0x0FFFFFFFu) << 4) >> 4;
			if (room < 4) {
				conn_timer(e, 2000u); /* no pair fits before the next voice slot; its report calls again */
				return;
			}
			e->acl_slot_cap = (room >= 8) ? 3u : 1u;
		}
#endif
#if SOFTBR_WITH_ROLE_SWITCH
		if (rs_due(e, tx_clk)) {
			br_rs_begin(e); /* local change: the instant of an agreed role switch */
			return;
		}
#endif
		uint32_t tx_us  = clk_to_us(e, tx_clk);

		br_pkt_hdr_t hdr;
		uint8_t body[240];
		uint16_t body_len = 0;
		bool do_enc = false;
		br_i_prepare_next_acl_tx(e, tx_clk, &hdr, body, &body_len, &do_enc);
#if SOFTBR_WITH_SECURE_CONNECTIONS
		if (e->ccm.day_on) {
			(void)br_i_ccm_day(e, tx_clk);
		}
#endif

		uint8_t slots = br_pkt_slot_count(hdr.type); /* 1 for POLL/DM1/DH1, 3 for DM3/DH3 */
		uint32_t rx_clk = (tx_clk + (uint32_t)slots * 2u) & 0x0FFFFFFFu;
		uint32_t rx_us  = tx_us + (uint32_t)slots * BR_SLOT_US;

		br_afh_state_t *afh = br_i_afh_at(e, tx_clk);
		uint8_t ch_tx = br_hop_connection(e->local_ulap, tx_clk, afh);
		/* Same channel mechanism of AFH (Core Spec Vol 2 Part B 2.6.4.7): "the Peripheral responds with its
		 * packet on the same RF channel that was used by the Central to address that Peripheral". After a
		 * 3-slot packet that is the packet's channel, not the one of the Central slot just before the answer,
		 * which br_hop_connection would give for rx_clk (sound trials 3 to 6: AFH went on when the stream
		 * started and no answer to a 3-slot packet was ever heard). */
		uint8_t ch_rx = afh->enabled ? ch_tx : br_hop_connection(e->local_ulap, rx_clk, afh);

		e0_cb_ctx_t e0_tx = {
			.kc_prime      = e->kc_prime,
			.master_bdaddr = e->local_bdaddr,
			.clk           = tx_clk,
		};
		if (BR_KS_AHEAD(e)) {
			/* how far after the last pair's RX slot this packet went: the radio's report and the build decide it,
			 * and it stays the same from pair to pair, so it predicts the next one (M3: how far it could go with its
			 * keystream ready) */
			uint32_t d = ((fast_tried ? fast_clk : tx_clk) - e->ks_prev_rx_clk) & 0x0FFFFFFFu;
			/* Not from a packet that had to wait for something to send: how late that one was says nothing about the next
			 * (2026-12-26: after each pause of a stream the keystream was made for a slot two or three too late). */
			if (d >= 2u && d <= 18u && ((has_work && !e->ks_waited) || e->ks_delta == 0u)) {
				e->ks_delta = (uint8_t)d;
			}
		}
		if (do_enc && BR_CCM(e)) {
			body_len = br_i_seal(e, &hdr, body, body_len, false); /* local change */
			do_enc   = false;
		}
		if (do_enc && e->knobs.ks_ahead) {
			if (e->ks_valid && e->ks_clk == tx_clk) {
				e0_tx.ks     = e->ks_buf;
				e0_tx.ks_len = BR_KS_BYTES;
				e->build_times.ks_hits++;
			} else {
				e->build_times.ks_misses++;
			}
		}
		e->ks_valid = false;
		br_radio_tx_req_t tx;
		br_air_build_packet_tx(e->local_cac_sw, e->local_uap, br_whiten_seed_clk(tx_clk),
				&hdr, body, body_len,
				do_enc ? br_i_e0_cipher : NULL, do_enc ? &e0_tx : NULL,
				ch_tx, tx_us, e->knobs.tx_mode, &tx);
		tx.slot_tag = TAG_MAKE(PHASE_ACL, tx_clk);

		br_radio_rx_req_t rx;
		memset(&rx, 0, sizeof(rx));
		rx.anchor_us       = rx_us;
		rx.rx_sync_win_us  = 80u;
		rx.max_duration_us = 500u;
		rx.chan_1mhz       = ch_rx;
		rx.access_addr     = (uint32_t)(e->local_cac_sw & 0xFFFFFFFFULL);
		rx.id_only         = false;
		rx.slot_tag        = TAG_MAKE(PHASE_ACL, rx_clk);
		const bool mic     = BR_CCM(e) && e->enc_rx_on;
		rx.max_len         = mic ? BR_RX_LEN_1SLOT_MIC : BR_RX_LEN_1SLOT; /* Local change: says that an answer comes at its slot, up to this long */
		/* Local change: long windows only while the peripheral sends long packets (BR_RX_LONG_HOLD_US); the whole sync
		 * word for a radio that correlates other bits of it to get a length byte for them (the access code is ours,
		 * so this works with any peripheral) */
		if (e->rx_slots_allowed >= 3u && (uint32_t)(now - e->rx_long_us) < BR_RX_LONG_HOLD_US &&
		    (e->rx_long_left > 0u || e->acl_count == 0u) &&
		    room >= (int32_t)slots * 2 + 6) {
			rx.max_len         = mic ? BR_RX_LEN_3SLOT_MIC : BR_RX_LEN_3SLOT; /* the peripheral may answer with a 3-slot packet */
			rx.max_duration_us = 1800u;
			rx.sync_word       = e->local_cac_sw;
		}

		e->pair_chan = ch_tx;
		e->acl_end_clk = (rx_clk + ((rx.max_len > BR_RX_LEN_1SLOT_MIC) ? 6u : 2u)) & 0x0FFFFFFFu; /* local change, voice */
		/* Clear one-shot ACK once sent in a scheduled Master TX */
		e->peer_arqn_to_send = 0u;
		e->last_poll_clk     = tx_clk;
		e->next_sched_clk    = (rx_clk + 2u) & 0x0FFFFFFFu;
		const uint32_t gap_clk = (tx_clk - e->ks_prev_rx_clk) & 0x0FFFFFFFu;
		queue_pair(e, &tx, &rx);
		if (has_work && e->pair_in_flight) {
			/* M3: master slots fall 2, 6, 10 or 14 clock ticks after an answer slot: 1, 3, 5 or 7 slots */
			const uint32_t i = (gap_clk >= 2u && gap_clk <= 14u) ? (gap_clk - 2u) / 4u : 4u;
			if (e->turnaround.gap_slots[i] != 0xFFFFu) {
				e->turnaround.gap_slots[i]++;
			}
		}
		e->ks_prev_rx_clk = rx_clk;
		e->ks_waited      = false;
		e->ks_rx_len      = 0u;
		if (BR_KS_AHEAD(e) && e->enc_rx_on && e->pair_in_flight &&
		    (rx.max_len > BR_RX_LEN_1SLOT || e->rx_idle < BR_RX_IDLE)) {
			/* Local change: the answer's keystream first, it is needed first (see ks_rx_buf). Not for the answers of a
			 * sink, which have no payload but for once in a while. */
			const uint16_t n = (rx.max_len > BR_RX_LEN_1SLOT) ? BR_KS_BYTES : 32u;
			br_crypto_e0_keystream(e->kc_prime, e->local_bdaddr, rx_clk, e->ks_rx_buf, n);
			e->ks_rx_clk = rx_clk;
			e->ks_rx_len = n;
		}
		if (BR_KS_AHEAD(e) && e->enc_tx_on && e->pair_in_flight && more_to_send(e)) {
			/* Local change (M1): the E0 keystream depends on the slot only, not on what the packet will carry. The next
			 * packet goes ks_delta after this pair's RX slot (as the last one did), so compute it now, while this pair
			 * is on the air, instead of between the answer and that slot (~440 of ~650 us of a DH3 build on the
			 * C3). */
			if (e->ks_delta < 2u) {
				e->ks_delta = 2u;
			}
			e->ks_clk   = (rx_clk + e->ks_delta) & 0x0FFFFFFFu;
			br_crypto_e0_keystream(e->kc_prime, e->local_bdaddr, e->ks_clk, e->ks_buf, BR_KS_BYTES);
			e->ks_valid = true;
		}
	}
}

void br_engine_on_tx_done(br_engine_t *e, uint32_t slot_tag, bool skipped)
{
	if (!e) {
		return;
	}
	if (br_sco_on_tx(e, slot_tag, skipped)) {
		return; /* local change, voice */
	}
	if (BR_SL_ST(e) != SL_OFF && br_slave_on_tx(e, slot_tag, skipped)) {
		return;
	}
	if (e->shadow_active && slot_tag == e->shadow_tx_tag) {
		/* Local change: the speculative FHS; not part of the pair in flight */
		if (skipped) {
			e->page_progress.spec_tx_skipped++;
		}
		return;
	}
	if (e->ahead_active && slot_tag == e->ahead_tx_tag) {
		return; /* Local change (M2): the page ID queued ahead; not part of the pair in flight */
	}
	if (skipped) {
		e->stats.slots_skipped++;
		e->pair_tx_skipped = true;
	} else {
		e->stats.slots_tx++;
	}
}

static inq_seen_t *inq_seen_find(br_engine_t *e, const uint8_t bd[6])
{
	for (uint8_t i = 0; i < BR_MAX_INQ_CACHE; i++) {
		if (e->inq_seen[i].used && memcmp(e->inq_seen[i].bd_addr, bd, 6) == 0) {
			return &e->inq_seen[i];
		}
	}
	return NULL;
}

static inq_seen_t *inq_seen_add(br_engine_t *e, const uint8_t bd[6])
{
	for (uint8_t i = 0; i < BR_MAX_INQ_CACHE; i++) {
		if (!e->inq_seen[i].used) {
			e->inq_seen[i].used = true;
			e->inq_seen[i].eir  = false;
			memcpy(e->inq_seen[i].bd_addr, bd, 6);
			return &e->inq_seen[i];
		}
	}
	return NULL;
}

/* Local change: ext: as an Extended_Inquiry_Result, with len bytes of the device's data (none: all zeros) */
static void inq_report(br_engine_t *e, uint32_t rx_clk, const br_fhs_t *fhs, int8_t rssi, bool ext,
		const uint8_t *data, uint8_t len)
{
	uint8_t bd[6];
	br_parts_to_bdaddr(fhs->lap, fhs->uap, fhs->nap, bd);
	uint16_t clk_off = (uint16_t)((fhs->clk27_2 - (rx_clk >> 2)) & 0x7FFFu);

	/* Emit Inquiry_Result_with_RSSI (0x22, 15 bytes) */
#if SOFTBR_WITH_EIR
	uint8_t p[15u + BR_EIR_DATA];
	if (ext) {
		memset(&p[15], 0, BR_EIR_DATA);
		if (len > 0u) {
			memcpy(&p[15], data, len);
		}
	}
#else
	uint8_t p[15];
	(void)ext;
	(void)data;
	(void)len;
#endif
	p[0] = 1u;
	memcpy(&p[1], bd, 6);
	p[7]  = fhs->sr;
	p[8]  = 0u;
	p[9]  = (uint8_t)(fhs->class_of_device & 0xFFu);
	p[10] = (uint8_t)((fhs->class_of_device >> 8) & 0xFFu);
	p[11] = (uint8_t)((fhs->class_of_device >> 16) & 0xFFu);
	p[12] = (uint8_t)(clk_off & 0xFFu);
	p[13] = (uint8_t)((clk_off >> 8) & 0xFFu);
	p[14] = (uint8_t)rssi;
#if SOFTBR_WITH_EIR
	if (ext) {
		br_i_send_hci_evt(e, BR_HCI_EVT_EXT_INQUIRY_RESULT, p, (uint8_t)sizeof(p));
		return;
	}
#endif
	br_i_send_hci_evt(e, BR_HCI_EVT_INQUIRY_RESULT_RSSI, p, 15u);
}

#if SOFTBR_WITH_EIR && SOFTBR_WITH_SCAN
/* Local change: the response to the FHS of fhs_clk is waited for: in the window queued with the ID, or in one queued now.
 * False: no window (too late, or the radio is busy). */
static bool eir_listen(br_engine_t *e, uint32_t fhs_clk)
{
	const uint32_t clk = (fhs_clk + 4u) & 0x0FFFFFFFu, tag = TAG_MAKE(PHASE_INQ_EIR, clk);
	if (e->eir_queued != tag && !eir_window(e, clk)) {
		/* it answers again, after its backoff; one refusal may be another radio's packet in the way */
		e->eir_ahead = e->eir_ahead || e->eir_missed;
		e->eir_missed = true;
		return false;
	}
	e->eir_missed       = false;
	e->pair_in_flight   = true;
	e->pair_rx_tag      = tag;
	e->pair_tx_skipped  = false;
	e->pair_deadline_us = clk_to_us(e, clk) + BR_EIR_WIN_US + BR_PAIR_GUARD_US;
	conn_timer(e, e->pair_deadline_us - br_i_now(e));
	return true;
}

/* The wait for one is over. A device is reported once without its data at most, and again when they come after all. */
static void eir_end(br_engine_t *e, const uint8_t *data, uint8_t len)
{
	e->eir_wait = false;
	uint8_t bd[6];
	br_parts_to_bdaddr(e->eir_fhs.lap, e->eir_fhs.uap, e->eir_fhs.nap, bd);
	inq_seen_t *seen = inq_seen_find(e, bd);
	if (seen != NULL && data == NULL) {
		return;
	}
	if (seen == NULL) {
		seen = inq_seen_add(e, bd);
		e->inq_rsp_cnt++;
	}
	if (seen != NULL) {
		seen->eir = data != NULL;
	}
	inq_report(e, e->eir_clk, &e->eir_fhs, e->eir_rssi, true, data, len);
}

static void eir_heard(br_engine_t *e, const br_radio_rx_ind_t *ind)
{
	br_rx_decoded_t dec;
	if (!e->eir_wait || !ind->sync_matched ||
	    !br_air_extract_rx(e->inq_sw, BR_DCI_UAP, e->eir_seed, false, NULL, NULL, ind, &dec) || !dec.crc_ok ||
	    !br_pkt_has_crc(dec.hdr.type) || dec.hdr.type == BR_PKT_FHS || dec.hdr.lt_addr != 0u) {
		return; /* schedule_step reports the device without it */
	}
	uint8_t llid = 0, flow = 0, hb = 0;
	uint16_t plen = 0;
	if (!br_acl_hdr_unpack(br_pkt_is_multislot(dec.hdr.type), dec.body, dec.body_len, &llid, &flow, &plen, &hb) ||
	    llid != BR_LLID_L2CAP_START || plen > BR_EIR_DATA || (uint32_t)hb + plen > dec.body_len) {
		return;
	}
	e->stats.rx_hec_ok++;
	e->stats.rx_crc_ok++;
	eir_end(e, &dec.body[hb], (uint8_t)plen);
}
#endif

static void handle_inquiry_fhs(br_engine_t *e, uint32_t rx_clk, const br_fhs_t *fhs, int8_t rssi, uint8_t seed)
{
	uint8_t bd[6];
	br_parts_to_bdaddr(fhs->lap, fhs->uap, fhs->nap, bd);
	const inq_seen_t *seen = inq_seen_find(e, bd);
	bool ext = false;
#if SOFTBR_WITH_EIR && SOFTBR_WITH_SCAN
	if (e->inq_mode == 2u && fhs->eir && (seen == NULL || !seen->eir)) {
		ext = true;
		if (eir_listen(e, rx_clk)) {
			e->eir_wait = true;
			e->eir_fhs  = *fhs;
			e->eir_rssi = rssi;
			e->eir_clk  = rx_clk;
			e->eir_seed = seed;
			return;
		}
	}
#else
	(void)seed;
#endif
	if (seen != NULL) {
		return;
	}
	(void)inq_seen_add(e, bd);
	inq_report(e, rx_clk, fhs, rssi, ext, NULL, 0u);
	e->inq_rsp_cnt++;
}

BR_HOT void br_i_process_acl_ack(br_engine_t *e)
{
	if (!e->arq_waiting_ack) {
		return;
	}
	bool was_l2cap = e->arq_is_l2cap_frag;
#if SOFTBR_WITH_SECURE_CONNECTIONS
	if (e->ccm.sealed) {
		e->ccm.sealed = false;
		e->ccm.tx_count++;
	}
#endif
	/* Local change: our LMP_stop_encryption_req (sent encrypted) is through: both directions in clear from now on. The
	 * peripheral turns its side off when its host has the PDU; until then its packets fail and are sent again. */
	if (e->detach == BR_DETACH_SENT && !was_l2cap && e->arq_body_len >= 2u &&
	    (e->arq_body[1] >> 1) == BR_LMP_OP_DETACH) {
		e->detach        = BR_DETACH_ENDING; /* local change: the peer has it: the next step ends the link */
		e->detach_end_us = br_i_now(e);
	}
	const bool enc_stop = e->enc_stop_pending && !was_l2cap && e->arq_body_len >= 2u && (e->arq_body[1] >> 1) == 18u;
	e->arq_waiting_ack      = false;
	e->arq_is_l2cap_frag    = false;
	e->arq_is_enc_start_lmp = false;
	e->arq_naks_in_row      = 0;
	e->arq_unanswered       = 0;
	e->arq_probe_due        = false;
	e->size_suspect         = false;
	e->stats.tx_acks++;
	if (enc_stop) {
		e->enc_stop_pending     = false; /* enc_hold stays */
		e->enc_rx_on            = false;
		e->enc_tx_on            = false;
		e->ks_valid             = false;
		e->l2cap_paused_for_enc = false;
		br_i_send_enc_state(e, 0x00u, false);
	}

	if (was_l2cap && e->acl_count > 0u) {
		acl_sdu_slot_t *sdu = &e->acl_q[e->acl_head];
		if (sdu->offset >= sdu->len) {
			sdu->in_use = false;
			e->acl_head = (uint8_t)((e->acl_head + 1u) % BR_ACL_TX_CREDITS);
			e->acl_count--;
			e->stats.acl_sdu_tx++;
			send_num_completed_pkts(e, 1u);
		}
	}
}

/* A new connection, in either role: nothing in flight, the first packets of each side, one slot each way. */
void br_i_link_fields_init(br_engine_t *e)
{
	e->state              = BR_STATE_CONNECTED;
	e->lsto_us            = BR_LSTO_DEFAULT_US; /* local change */
	e->tx_max_slots       = 1u;
	e->tx_size_level      = 0u;
	e->size_hold_exp      = 0u;
	e->size_retry_us      = 0u;
	e->size_suspect       = false;
	e->tx_flushes         = 0u;
	e->arq_unanswered     = 0u;
	e->arq_probe_due      = false;
	e->pair_kind          = PAIR_OTHER;
	e->size_strikes_total = 0u;
	e->probes             = 0u;
	e->pairs_refused      = 0u;
	e->silent_run         = 0u;
	e->silent_run_max     = 0u;
	memset(e->size_strikes, 0, sizeof(e->size_strikes));
	memset(e->chan_tried, 0, sizeof(e->chan_tried));
	memset(e->chan_heard, 0, sizeof(e->chan_heard));
	memset(e->win_tried, 0, sizeof(e->win_tried));
	memset(e->win_heard, 0, sizeof(e->win_heard));
	e->gap_count  = 0u;
	e->gap_missed = 0u;
	e->tx_seqn            = 1u; /* Next new TX toggles to 0 or 1; POLL used 1 so first DM1 toggles to 0! */
	e->last_rx_seqn       = 0xFFu;
	e->peer_arqn_to_send  = 0u;
	e->peer_flow_go       = true;
	e->arq_waiting_ack    = false;
	e->last_peer_rx_us    = e->ops.now_us ? e->ops.now_us(e->ops.ctx) : e->clk_ref_us;
	e->rx_slots_allowed   = 1u;
	e->enc_hold           = false; /* local change */
	e->enc_tid            = 0u;
	e->lmp_head = e->lmp_tail = e->lmp_count = 0;
	e->acl_head = e->acl_tail = e->acl_count = 0;
	e->rx_reasm_active    = false;
	e->detach             = BR_DETACH_NONE; /* local change */
	br_sco_reset(e);      /* local change, voice */
#if SOFTBR_WITH_SECURE_CONNECTIONS
	memset(&e->ccm, 0, sizeof(e->ccm));
#endif
#if SOFTBR_WITH_SNIFF
	memset(&e->sniff, 0, sizeof(e->sniff));
#endif
}

/* Local change: what a wait for the peer's acknowledgement takes longer in Sniff mode, `meetings` with one that may be
 * lost */
static uint32_t sniff_extra_us(const br_engine_t *e, uint32_t meetings)
{
#if SOFTBR_WITH_SNIFF
	return (e->sniff.mode != SNIFF_OFF) ? meetings * (e->sniff.t / 2u) * BR_SLOT_US : 0u;
#else
	(void)e;
	(void)meetings;
	return 0u;
#endif
}

/* Local change: our host ends the link. The peer is told (LMP_detach) and the link goes when it has acknowledged that,
 * or after BR_DETACH_ACK_US. Without it the peer found out from its supervision timeout, 5 to 20 s later, and could not
 * be connected to until then. */
static void start_detach(br_engine_t *e, uint8_t reason)
{
	if (e->detach != BR_DETACH_NONE) {
		return; /* on its way already */
	}
	const uint8_t pdu[2] = { (uint8_t)((BR_LMP_OP_DETACH << 1) | (BR_PERIPH(e) ? 1u : 0u)), reason };
	if (!enqueue_lmp_tx(e, pdu, 2u)) {
		e->lmp_head = e->lmp_tail = e->lmp_count = 0; /* what waits there no longer matters */
		(void)enqueue_lmp_tx(e, pdu, 2u);
	}
	e->detach        = BR_DETACH_SENT;
	e->detach_reason = 0x16u; /* Connection Terminated by Local Host */
	e->detach_end_us = br_i_now(e) + BR_DETACH_ACK_US + sniff_extra_us(e, 4u); /* the packet in flight goes first */
}

#if SOFTBR_WITH_SECURE_CONNECTIONS
/* Local change: "Anytime the MIC check fails and the CRC passes on a given packet, it is considered an authentication failure"
 * (Vol 2 Part H 9.5) */
void br_i_mic_failed(br_engine_t *e)
{
	if (e->ccm.mic_fails <= BR_CCM_MIC_FAILS) {
		e->ccm.mic_fails++;
	}
	const uint8_t p[8] = {
		BR_VENDOR_MAGIC_0, BR_VENDOR_MAGIC_1, BR_VENDOR_MAGIC_2, BR_VENDOR_MAGIC_3, BR_VSEVT_MIC_FAILED,
		(uint8_t)(BR_ACL_HANDLE_BASE & 0xFFu), (uint8_t)((BR_ACL_HANDLE_BASE >> 8) & 0xFFu), e->ccm.mic_fails,
	};
	br_i_send_hci_evt(e, BR_HCI_EVT_VENDOR, p, sizeof(p));
	if (e->ccm.mic_fails > BR_CCM_MIC_FAILS && e->detach == BR_DETACH_NONE) {
		start_detach(e, 0x0Eu); /* Connection Rejected Due to Security Reasons */
		e->detach_reason = 0x0Eu;
	}
}
#endif

bool br_i_detach_step(br_engine_t *e, uint32_t now)
{
	if (e->detach == BR_DETACH_NONE || (int32_t)(now - e->detach_end_us) < 0) {
		return false;
	}
	br_i_teardown_to_idle(e, e->detach_reason, true);
	return true;
}

/* A packet of the peer whose CRC held and whose SEQN is new: an LMP PDU or a piece of an L2CAP frame. */
void br_i_accept_payload(br_engine_t *e, bool multislot, const uint8_t *body, uint16_t body_len)
{
	uint8_t llid = 0, aflow = 0, hb = 0;
	uint16_t plen = 0;
	if (!br_acl_hdr_unpack(multislot, body, body_len, &llid, &aflow, &plen, &hb)) {
		return;
	}
	(void)aflow;
	const uint8_t *pay = &body[hb];
	if (plen == 0u) {
		return;
	}

	if (llid == BR_LLID_LMP) {
		e->stats.lmp_rx_cnt++;
		/* local change: LMP_encryption_mode_req, LMP_pause_encryption_req and LMP_resume_encryption_req open a transaction of the
		 * peer's; what we stop or start for it carries its TID (an iPhone waits for ever after a stop with ours) */
		if ((pay[0] >> 1) == 15u || ((pay[0] >> 1) == 127u && plen >= 2u && (pay[1] == 23u || pay[1] == 24u))) {
			e->enc_tid = pay[0] & 1u;
		}
		/* Local change. What still comes in clear when encryption has started here holds nothing back, as nothing would
		 * let it go again */
		if (!BR_ENC_TENTATIVE(e)) {
			enc_hold_by(e, pay, plen);
		}
		/* Check atomic E0 startup completion: LMP_accepted(17) or LMP_not_accepted(17, err) */
		if (e->l2cap_paused_for_enc && !e->enc_stop_pending && plen >= 2u) {
			uint8_t op = (uint8_t)(pay[0] >> 1);
			if (op == 3u && pay[1] == 17u) {
				e->enc_tx_on            = true;
				e->l2cap_paused_for_enc = false;
				e->enc_hold             = false; /* local change */
				br_i_send_enc_state(e, 0x00u, true);
			} else if (op == 4u && pay[1] == 17u) {
				uint8_t err = (plen >= 3u) ? pay[2] : 0x1Fu;
				e->enc_rx_on            = false;
				e->enc_tx_on            = false;
				e->l2cap_paused_for_enc = false;
				br_i_send_enc_state(e, err, false);
			}
		}
		if ((pay[0] >> 1) == BR_LMP_OP_DETACH && e->detach == BR_DETACH_NONE) {
			/* Local change: the peer ends the link: up until it has our acknowledgement, no new data from us */
			e->detach        = BR_DETACH_ENDING;
			e->detach_reason = (plen >= 2u && pay[1] != 0u) ? pay[1] : 0x13u;
			e->detach_end_us = br_i_now(e) + (BR_PERIPH(e) ? BR_DETACH_PERIPH_US : BR_DETACH_CENTRAL_US) +
			                   sniff_extra_us(e, 2u);
		}
		send_vendor_lmp_rx(e, pay, (uint8_t)plen);
		return;
	}

	if (llid == BR_LLID_L2CAP_START) {
		if (plen < 4u) {
			e->rx_reasm_active = false;
			return;
		}
		uint16_t l2_len = (uint16_t)((uint16_t)pay[0] | ((uint16_t)pay[1] << 8));
		if (l2_len > BR_ACL_RX_REASM_MAX - 4u) { /* local change: before the sum, which wraps */
			e->rx_reasm_active = false;
			return;
		}
		uint16_t total = (uint16_t)(4u + l2_len);
		uint16_t copy = (plen > total) ? total : plen;
		memcpy(e->rx_reasm_buf, pay, copy);
		e->rx_reasm_len      = copy;
		e->rx_reasm_expected = total;
		if (e->rx_reasm_len >= e->rx_reasm_expected) {
			e->rx_reasm_active = false;
			deliver_acl_sdu_to_host(e, e->rx_reasm_buf, e->rx_reasm_expected);
		} else {
			e->rx_reasm_active = true;
		}
	} else if (llid == BR_LLID_L2CAP_CONT && e->rx_reasm_active) {
		uint16_t space = (uint16_t)(e->rx_reasm_expected - e->rx_reasm_len);
		uint16_t copy  = (plen > space) ? space : plen;
		memcpy(&e->rx_reasm_buf[e->rx_reasm_len], pay, copy);
		e->rx_reasm_len = (uint16_t)(e->rx_reasm_len + copy);
		if (e->rx_reasm_len >= e->rx_reasm_expected) {
			e->rx_reasm_active = false;
			deliver_acl_sdu_to_host(e, e->rx_reasm_buf, e->rx_reasm_expected);
		}
	}
}

/* Local change: LMP_accepted for our LMP_start_encryption_req is the peer's proof that it has the key: "the Peripheral
 * shall start encryption" in both directions before it answers (Vol 2 Part C 4.2.5.3). In clear it proves nothing, and
 * is not taken. */
static bool accepts_enc_in_clear(const br_rx_decoded_t *d)
{
	uint8_t llid = 0, flow = 0, hb = 0;
	uint16_t plen = 0;
	return br_pkt_has_crc(d->hdr.type) &&
	       br_acl_hdr_unpack(br_pkt_is_multislot(d->hdr.type), d->body, d->body_len, &llid, &flow, &plen, &hb) &&
	       llid == BR_LLID_LMP && plen >= 2u && (d->body[hb] >> 1) == 3u && d->body[hb + 1u] == 17u;
}

#if SOFTBR_WITH_SECURE_CONNECTIONS
/* Local change, AES-CCM, after our LMP_start_encryption_req: "Central is configured to transmit unencrypted packets and to
 * receive encrypted packets" (4.2.5.3). What may still come in clear is the last packet again, because our acknowledgement
 * was lost, and the refusal. Another new one the peripheral sends once more, encrypted, or it was not its own. */
static bool clear_and_ours(const br_engine_t *e, const br_rx_decoded_t *d)
{
	uint8_t llid = 0, flow = 0, hb = 0;
	uint16_t plen = 0;
	return d->hdr.seqn == e->last_rx_seqn ||
	       (br_acl_hdr_unpack(br_pkt_is_multislot(d->hdr.type), d->body, d->body_len, &llid, &flow, &plen, &hb) &&
	        llid == BR_LLID_LMP && plen >= 2u && (d->body[hb] >> 1) == 4u && d->body[hb + 1u] == 17u);
}
#else
static bool clear_and_ours(const br_engine_t *e, const br_rx_decoded_t *d)
{
	(void)e; (void)d;
	return true;
}
#endif

static void handle_connected_rx(br_engine_t *e, uint32_t rx_clk, const br_radio_rx_ind_t *ind)
{
	e0_cb_ctx_t e0_rx = {
		.kc_prime      = e->kc_prime,
		.master_bdaddr = e->local_bdaddr,
		.clk           = rx_clk,
	};
	if (e->ks_rx_len != 0u && e->ks_rx_clk == rx_clk) {
		e0_rx.ks     = e->ks_rx_buf; /* Local change: made while the pair was on the air */
		e0_rx.ks_len = e->ks_rx_len;
	}
	br_rx_decoded_t dec;
	bool ok;
	bool sealed = false; /* local change: with a MIC, and encrypted */
#if SOFTBR_WITH_SECURE_CONNECTIONS
	if (BR_CCM(e) && e->enc_rx_on) {
		ok     = br_air_extract_rx_mic(e->local_cac_sw, e->local_uap, br_whiten_seed_clk(rx_clk), ind, &dec);
		sealed = true;
	} else
#endif
	ok = br_air_extract_rx(e->local_cac_sw, e->local_uap, br_whiten_seed_clk(rx_clk),
			false,
			e->enc_rx_on ? br_i_e0_cipher : NULL,
			e->enc_rx_on ? &e0_rx : NULL,
			ind, &dec);

	/* During encryption startup (enc_rx_on && !enc_tx_on), Slave might reject encryption unencrypted */
	if (((ok && dec.hec_ok && !dec.crc_ok) || (!ok && sealed)) && e->enc_rx_on && !e->enc_tx_on) {
		br_rx_decoded_t unenc;
		if (br_air_extract_rx(e->local_cac_sw, e->local_uap, br_whiten_seed_clk(rx_clk),
				false, NULL, NULL, ind, &unenc) && unenc.crc_ok &&
		    !accepts_enc_in_clear(&unenc) && (!sealed || clear_and_ours(e, &unenc))) {
			dec    = unenc;
			ok     = true;
			sealed = false;
		}
	}

	if (!ok || !dec.hec_ok) {
		if (ind->sync_matched) {
			e->stats.rx_hec_err++;
		}
		return;
	}
	if (dec.hdr.type == BR_PKT_FHS) {
		/* Local change: not a packet of the link. A peripheral that took a role switch we could not do sends its FHS on
		 * our channel and access code (docs/peripheral-role.md "Role switch"); its 18 bytes are no ACL payload. */
		return;
	}
	e->stats.rx_hec_ok++;
	e->last_peer_rx_us = e->ops.now_us ? e->ops.now_us(e->ops.ctx) : e->clk_ref_us;
	e->peer_flow_go    = (dec.hdr.flow != 0u);
	e->rx_idle         = br_pkt_has_crc(dec.hdr.type) ? 0u : e->rx_idle < BR_RX_IDLE ? (uint8_t)(e->rx_idle + 1u) : BR_RX_IDLE;
	if (br_pkt_is_multislot(dec.hdr.type)) {
		e->rx_long_us = e->last_peer_rx_us; /* Local change: keep (or go back to) long windows */
		e->rx_long_left = dec.crc_ok ? BR_RX_LONG_CAME : BR_RX_LONG_OWED;
	} else if (e->rx_long_left > 0u) {
		e->rx_long_left--;
	}

	/* Process Slave's ARQN feedback on our previous Master packet (valid whenever HEC passed!). The answer to a POLL
	 * sent in a packet's place (see size_evidence) only shows that the peer is there: a peer that sets ACK on every
	 * POLL would otherwise acknowledge a packet it never took, and one that has the packet acknowledges it again
	 * when it comes once more ("the ARQN bit shall be set to ACK and the payload shall be ignored", 7.6.1). */
	if (e->pair_kind == PAIR_PROBE) {
		/* neither an acknowledgement nor a refusal of the packet */
	} else if (dec.hdr.arqn == 1u) {
		br_i_process_acl_ack(e);
	} else if (e->arq_waiting_ack) {
		e->stats.tx_naks++;
		e->arq_naks_in_row++;
	}

	if (!br_pkt_has_crc(dec.hdr.type)) {
		/* NULL or POLL packet: POLL requires an explicit ACK/response even though no payload */
		if (dec.hdr.type == BR_PKT_POLL) {
			e->peer_arqn_to_send = 1u;
		}
		return;
	}

	if (!dec.crc_ok) {
		e->stats.rx_crc_err++;
		e->peer_arqn_to_send = 0u; /* NAK */
		return;
	}
	if (sealed && dec.hdr.seqn != e->last_rx_seqn && !br_i_open(e, &dec.hdr, dec.body, &dec.body_len, false)) {
		e->peer_arqn_to_send = 0u; /* local change: "A packet reception is successful if ... the MIC and CRC pass" */
		br_i_mic_failed(e);
		return;
	}
	e->stats.rx_crc_ok++;
	e->peer_arqn_to_send = 1u; /* ACK */
	e->peer_data_us      = e->last_peer_rx_us;
	e->peer_data_recent  = true;

	/* Filter duplicate Slave retransmissions via SEQN */
	if (dec.hdr.seqn == e->last_rx_seqn) {
		return;
	}
	e->last_rx_seqn = dec.hdr.seqn;

	if (sealed || !BR_CLEAR_DATA(e, dec.body, dec.body_len)) {
		br_i_accept_payload(e, br_pkt_is_multislot(dec.hdr.type), dec.body, dec.body_len);
	}
}

/* The end of a pair on the connection: the peer's packet, if one came, and what the pair says about the link. */
static void acl_pair_done(br_engine_t *e, uint32_t rx_clk, const br_radio_rx_ind_t *ind)
{
	const uint8_t  kind     = e->pair_kind;
	const bool     data_out = e->arq_waiting_ack && e->arq_is_l2cap_frag;
	const uint8_t  cls      = data_out ? arq_size_class(e) : 2u;
	const uint32_t heard0   = e->stats.rx_hec_ok;
	const uint32_t heard_at = e->last_peer_rx_us;
#if SOFTBR_WITH_SNIFF
	const bool     waits    = e->arq_waiting_ack;
	const uint32_t crcs     = e->stats.rx_crc_ok + e->stats.rx_crc_err;
#endif

	if (ind->sync_matched) {
		handle_connected_rx(e, rx_clk, ind);
	}
	e->pair_kind = PAIR_OTHER;
	if (e->pair_tx_skipped) {
		return; /* nothing went out: the pair says nothing about the peer */
	}
	const bool heard = (e->stats.rx_hec_ok != heard0);

	br_i_chan_count(e, e->pair_chan, heard);
#if SOFTBR_WITH_SNIFF
	if (heard && e->sniff.mode != SNIFF_OFF) {
		const bool data = e->stats.rx_crc_ok + e->stats.rx_crc_err != crcs;
		e->sniff.met = !data; /* it may have more: asked again in this window */
		/* data that the peripheral has acknowledged, or sent: it listens on */
		if ((waits && !e->arq_waiting_ack) || data) {
			br_i_sniff_data(e, (rx_clk - 2u) & 0x0FFFFFFCu); /* the last slot of ours */
		}
	}
#endif
	if (BR_SCO_ON(e)) {
		br_sco_acl_count(e, e->last_poll_clk, heard); /* local change, voice2: where next to voice */
	}
	if (heard) {
		if (e->silent_run >= BR_GAP_MIN_PAIRS) {
			if (e->gap_count < BR_GAP_LOG) {
				const uint32_t len = (e->last_peer_rx_us - heard_at) / 100u;
				br_gap_t *g  = &e->gaps[e->gap_count++];
				g->start_us  = heard_at;
				g->len_100us = (len > 0xFFFFu) ? 0xFFFFu : (uint16_t)len;
				g->pairs     = e->silent_run;
			} else if (e->gap_missed < 0xFFFFu) {
				e->gap_missed++;
			}
		}
		e->silent_run = 0u;
	} else {
		if (e->silent_run < 0xFFFFu) {
			e->silent_run++;
		}
		if (e->silent_run > e->silent_run_max) {
			e->silent_run_max = e->silent_run;
		}
	}
	if (data_out && cls < 2u && e->peer_flow_go) {
		size_evidence(e, kind, cls, heard);
	}
}

void br_engine_on_rx_done(br_engine_t *e, uint32_t slot_tag, const br_radio_rx_ind_t *ind)
{
	if (!e || !ind) {
		return;
	}
	if (br_sco_on_rx(e, slot_tag, ind)) {
		return; /* local change, voice */
	}
	if (BR_SL_ST(e) != SL_OFF && br_slave_on_rx(e, slot_tag, ind)) {
		return;
	}
	if (e->shadow_active && slot_tag == e->shadow_rx_tag) {
		/* Local change: the ack window of the speculative N=1 FHS. An ID with the device's DAC here means it took
		 * the FHS: go to the new connection (any FHS the normal path queued meanwhile is harmless). Accepted in
		 * PAGE too: the device may have answered an ID our short window missed. */
		e->shadow_active = false;
		if (!ind->skipped && ind->sync_matched &&
		    (e->state == BR_STATE_PAGE || e->state == BR_STATE_PAGE_MASTER_RSP)) {
			br_rx_decoded_t dec;
			if (br_air_extract_rx(e->peer_dac_sw, e->peer_uap, 0x7Fu, false, NULL, NULL, ind, &dec) && dec.sync_ok) {
				/* Local change: without an ID answer heard (still PAGE), this may not be an ack at all. A device
				 * still in page scan can take the FHS's access code (its DAC) for an ID and answer on exactly this
				 * channel (sim_c3 --n1). So such a hit polls blind: 16 unanswered POLLs page again instead of
				 * failing the connection. */
				const bool unconfirmed = (e->state == BR_STATE_PAGE);
				e->page_progress.fhs_acks++;
				e->page_progress.spec_hits++;
				note_arrival(e, ind, TAG_CLK(slot_tag), &e->page_progress.t_ack_n, &e->page_progress.t_ack_min,
						&e->page_progress.t_ack_max, &e->page_progress.t_ack_sum);
				if (unconfirmed) {
					e->page_progress.spec_unconfirmed++;
				}
				e->state             = BR_STATE_NEW_CONN_POLL;
				e->new_conn_retries  = 0u;
				e->blind_active      = unconfirmed;
				e->blind_unconfirmed = unconfirmed;
				if (!e->pair_in_flight) {
					br_i_schedule_next_step(e);
				}
			} else {
				e->page_progress.rsp_sync_bad++;
			}
		}
		return;
	}
	if (e->ahead_active && slot_tag == e->ahead_rx_tag) {
		/* Local change (M2): the page ID queued a frame ahead. An answer to it counts like one to the pair in flight,
		 * with its own hop index; its N=1 is the slot after it, which the main path's next pair can still take. */
		e->ahead_active = false;
		if (!ind->skipped && ind->sync_matched && e->state == BR_STATE_PAGE &&
		    page_id_answer(e, TAG_CLK(slot_tag), e->ahead_xp, e->ahead_pos, ind)) {
			e->page_progress.ahead_answers++;
			if (!e->pair_in_flight) {
				br_i_schedule_next_step(e);
			}
		}
		return;
	}
	if (!e->pair_in_flight || slot_tag != e->pair_rx_tag) {
		return; /* the report of a pair already given up: the pair in flight, if any, is another one */
	}
	e->pair_in_flight = false;

	if (ind->skipped) {
		e->stats.slots_skipped++;
		br_i_schedule_next_step(e);
		return;
	}
	e->stats.slots_rx++;
	if (ind->sync_matched) {
		e->stats.rx_sync_ok++;
	}

	uint8_t phase   = (uint8_t)TAG_PHASE(slot_tag);
	uint32_t rx_clk = TAG_CLK(slot_tag);

	if (SOFTBR_WITH_SCAN != 0 && phase == PHASE_INQ && e->state == BR_STATE_INQUIRY && ind->sync_matched) {
		br_rx_decoded_t dec;
		if (br_air_extract_rx(e->inq_sw, BR_DCI_UAP, br_whiten_seed_x(e->inq_last_x),
				true, NULL, NULL, ind, &dec) &&
		    dec.crc_ok && dec.hdr.type == BR_PKT_FHS && dec.body_len == 18u) {
			e->stats.rx_hec_ok++;
			e->stats.rx_crc_ok++;
			br_fhs_t fhs;
			br_fhs_unpack(dec.body, &fhs);
			handle_inquiry_fhs(e, rx_clk, &fhs, ind->rssi_dbm, dec.whiten_seed_used);
		}
#if SOFTBR_WITH_EIR && SOFTBR_WITH_SCAN
	} else if (phase == PHASE_INQ_EIR && e->state == BR_STATE_INQUIRY) {
		eir_heard(e, ind);
#endif
	} else if (phase == PHASE_PAGE && e->state == BR_STATE_PAGE && ind->sync_matched) {
		(void)page_id_answer(e, rx_clk, e->page_last_xp, e->page_last_pos, ind);
	} else if (phase == PHASE_PAGE_RSP && e->state == BR_STATE_PAGE_MASTER_RSP && ind->sync_matched) {
		br_rx_decoded_t dec;
		const bool ack_ok = br_air_extract_rx(e->peer_dac_sw, e->peer_uap, 0x7Fu, false, NULL, NULL, ind, &dec) &&
				dec.sync_ok;
		if (!ack_ok) {
			e->page_progress.rsp_sync_bad++; /* Local change: something matched, but not a valid ID */
		}
		if (ack_ok) {
			/* Speaker acknowledged FHS with second ID(DAC)! Switch to Master CAC + Connection hop! */
			e->page_progress.fhs_acks++;
			note_arrival(e, ind, rx_clk, &e->page_progress.t_ack_n, &e->page_progress.t_ack_min,
					&e->page_progress.t_ack_max, &e->page_progress.t_ack_sum);
			e->state            = BR_STATE_NEW_CONN_POLL;
			e->new_conn_retries = 0u;
		}
	} else if (phase == PHASE_NEW_CONN && e->state == BR_STATE_NEW_CONN_POLL && ind->sync_matched) {
		br_rx_decoded_t dec;
		if (br_air_extract_rx(e->local_cac_sw, e->local_uap, br_whiten_seed_clk(rx_clk),
				false, NULL, NULL, ind, &dec) && dec.hec_ok) {
			/* Connection established on Master CAC! */
			if (e->blind_active) {
				e->page_progress.blind_hits++; /* Local change: it had taken the FHS; we missed its ack */
				e->blind_active = false;
			}
			e->blind_unconfirmed = false;
			e->stats.rx_hec_ok++;
			br_i_link_fields_init(e);
			e->last_poll_clk      = rx_clk;
			br_i_send_conn_complete(e, 0x00u);

			/* Also process payload if Slave already piggybacked an LMP PDU in its first response! */
			if (br_pkt_has_crc(dec.hdr.type) && dec.crc_ok) {
				handle_connected_rx(e, rx_clk, ind);
			}
		}
	} else if (phase == PHASE_ACL && e->state == BR_STATE_CONNECTED) {
		acl_pair_done(e, rx_clk, ind);
#if SOFTBR_WITH_ROLE_SWITCH
	} else if (phase == PHASE_RS && BR_RS_PHASE(e) >= RS_TDD) {
		rs_central_rx(e, rx_clk, ind); /* local change */
#endif
	}

	br_i_schedule_next_step(e);
}

void br_engine_on_timer(br_engine_t *e)
{
	if (!e) {
		return;
	}
	if (BR_SL_ST(e) != SL_OFF && br_slave_on_timer(e)) {
		return;
	}
	const uint32_t now = br_i_now(e);
	const bool voice_late = br_sco_overdue(e, now); /* local change, voice */
	if (e->pair_in_flight || voice_late) {
		const bool pair_late = e->pair_in_flight && (int32_t)(now - e->pair_deadline_us) >= 0;
		if (!pair_late && !voice_late) {
			conn_timer(e, e->pair_deadline_us - now);
			return; /* a wake left over from an earlier timer: the one set for this pair is still to come */
		}
		e->stats.pairs_lost++;
		e->pair_in_flight = false;
		if (e->ops.cancel_all) {
			e->ops.cancel_all(e->ops.ctx);
		}
		e->shadow_active = false; /* Local change: cancelled with everything else */
		e->ahead_active  = false;
		br_sco_forget(e);
	}
	br_i_schedule_next_step(e);
}

/* ==== Host-to-Controller HCI Command & ACL Handler ==== */
static void handle_vendor_brc6(br_engine_t *e, const uint8_t *param, uint8_t plen)
{
	uint8_t sub = param[4];
	switch (sub) {
	case BR_VS_PING: {
		uint32_t now = e->ops.now_us ? e->ops.now_us(e->ops.ctx) : e->clk_ref_us;
		sync_clk_to_now(e, now);
		uint8_t ret[16];
		ret[0] = BR_VENDOR_MAGIC_0;
		ret[1] = BR_VENDOR_MAGIC_1;
		ret[2] = BR_VENDOR_MAGIC_2;
		ret[3] = BR_VENDOR_MAGIC_3;
		ret[4] = BR_VS_PING;
		ret[5] = (uint8_t)e->state;
		memcpy(&ret[6], e->local_bdaddr, 6);
		ret[12] = (uint8_t)(e->clk_ref & 0xFFu);
		ret[13] = (uint8_t)((e->clk_ref >> 8) & 0xFFu);
		ret[14] = (uint8_t)((e->clk_ref >> 16) & 0xFFu);
		ret[15] = (uint8_t)((e->clk_ref >> 24) & 0xFFu);
		send_cmd_complete(e, BR_HCI_OP_VENDOR_BRC6, 0x00u, ret, sizeof(ret));
		break;
	}
#if SOFTBR_WITH_DIAG
	case BR_VS_GET_DIAG: {
		/* The counters, then br_build_times_t as it is, then br_link_diag_t field by field, then br_turnaround_t
		 * (local change M3). The longest silent run starts again with each answer. */
		uint8_t ret[5 + sizeof(br_diag_stats_t) + sizeof(br_build_times_t) + 10u + 14u];
		ret[0] = BR_VENDOR_MAGIC_0;
		ret[1] = BR_VENDOR_MAGIC_1;
		ret[2] = BR_VENDOR_MAGIC_2;
		ret[3] = BR_VENDOR_MAGIC_3;
		ret[4] = BR_VS_GET_DIAG;
		memcpy(&ret[5], &e->stats, sizeof(e->stats));
		memcpy(&ret[5 + sizeof(e->stats)], &e->build_times, sizeof(e->build_times));
		uint8_t *ld = &ret[5 + sizeof(e->stats) + sizeof(e->build_times)];
		ld[0] = e->tx_max_slots;
		ld[1] = e->tx_size_level;
		ld[2] = e->tx_flushes;
		ld[3] = e->size_strikes_total;
		ld[4] = (uint8_t)(e->probes & 0xFFu);
		ld[5] = (uint8_t)(e->probes >> 8);
		ld[6] = (uint8_t)(e->pairs_refused & 0xFFu);
		ld[7] = (uint8_t)(e->pairs_refused >> 8);
		ld[8] = (uint8_t)(e->silent_run_max & 0xFFu);
		ld[9] = (uint8_t)(e->silent_run_max >> 8);
		e->silent_run_max = e->silent_run;
		uint8_t *ta = &ld[10];
		for (uint8_t i = 0u; i < 5u; i++) {
			ta[i * 2u]      = (uint8_t)(e->turnaround.gap_slots[i] & 0xFFu);
			ta[i * 2u + 1u] = (uint8_t)(e->turnaround.gap_slots[i] >> 8);
		}
		ta[10] = (uint8_t)(e->turnaround.fast_allowance_us & 0xFFu);
		ta[11] = (uint8_t)(e->turnaround.fast_allowance_us >> 8);
		ta[12] = (uint8_t)(e->turnaround.fast_picks & 0xFFu);
		ta[13] = (uint8_t)(e->turnaround.fast_picks >> 8);
		send_cmd_complete(e, BR_HCI_OP_VENDOR_BRC6, 0x00u, ret, sizeof(ret));
		break;
	}
#endif
#if SOFTBR_WITH_DIAG
	case BR_VS_GET_GAPS: {
		br_gap_t gaps[BR_GAP_LOG];
		uint16_t missed = 0u;
		const uint8_t n = br_engine_take_gaps(e, gaps, &missed);
		uint8_t ret[5 + 3 + 8u * BR_GAP_LOG];
		ret[0] = BR_VENDOR_MAGIC_0;
		ret[1] = BR_VENDOR_MAGIC_1;
		ret[2] = BR_VENDOR_MAGIC_2;
		ret[3] = BR_VENDOR_MAGIC_3;
		ret[4] = BR_VS_GET_GAPS;
		ret[5] = n;
		ret[6] = (uint8_t)(missed & 0xFFu);
		ret[7] = (uint8_t)(missed >> 8);
		for (uint8_t i = 0; i < n; i++) {
			uint8_t *g = &ret[8u + 8u * i];
			g[0] = (uint8_t)(gaps[i].start_us & 0xFFu);
			g[1] = (uint8_t)((gaps[i].start_us >> 8) & 0xFFu);
			g[2] = (uint8_t)((gaps[i].start_us >> 16) & 0xFFu);
			g[3] = (uint8_t)((gaps[i].start_us >> 24) & 0xFFu);
			g[4] = (uint8_t)(gaps[i].len_100us & 0xFFu);
			g[5] = (uint8_t)(gaps[i].len_100us >> 8);
			g[6] = (uint8_t)(gaps[i].pairs & 0xFFu);
			g[7] = (uint8_t)(gaps[i].pairs >> 8);
		}
		send_cmd_complete(e, BR_HCI_OP_VENDOR_BRC6, 0x00u, ret, (uint8_t)(8u + 8u * n));
		break;
	}
#endif
#if SOFTBR_WITH_DIAG
	case BR_VS_GET_CHAN_STATS: {
		uint8_t ret[5 + 2u * BR_NUM_CHANNELS];
		ret[0] = BR_VENDOR_MAGIC_0;
		ret[1] = BR_VENDOR_MAGIC_1;
		ret[2] = BR_VENDOR_MAGIC_2;
		ret[3] = BR_VENDOR_MAGIC_3;
		ret[4] = BR_VS_GET_CHAN_STATS;
		memcpy(&ret[5], e->chan_tried, BR_NUM_CHANNELS);
		memcpy(&ret[5 + BR_NUM_CHANNELS], e->chan_heard, BR_NUM_CHANNELS);
		send_cmd_complete(e, BR_HCI_OP_VENDOR_BRC6, 0x00u, ret, sizeof(ret));
		break;
	}
#endif
#if SOFTBR_WITH_HOP_MAP
	case BR_VS_GET_CHAN_WINDOW: {
		uint8_t ret[5 + 2u * BR_NUM_CHANNELS];
		ret[0] = BR_VENDOR_MAGIC_0;
		ret[1] = BR_VENDOR_MAGIC_1;
		ret[2] = BR_VENDOR_MAGIC_2;
		ret[3] = BR_VENDOR_MAGIC_3;
		ret[4] = BR_VS_GET_CHAN_WINDOW;
		memcpy(&ret[5], e->win_tried, BR_NUM_CHANNELS);
		memcpy(&ret[5 + BR_NUM_CHANNELS], e->win_heard, BR_NUM_CHANNELS);
		memset(e->win_tried, 0, sizeof(e->win_tried));
		memset(e->win_heard, 0, sizeof(e->win_heard));
		send_cmd_complete(e, BR_HCI_OP_VENDOR_BRC6, 0x00u, ret, sizeof(ret));
		break;
	}
#endif
#if SOFTBR_WITH_INCOMING && SOFTBR_WITH_SOURCE
	case BR_VS_GET_LOAD: { /* local change */
		br_slave_t *s = &e->sl;
		const uint8_t ret[9] = { BR_VENDOR_MAGIC_0, BR_VENDOR_MAGIC_1, BR_VENDOR_MAGIC_2, BR_VENDOR_MAGIC_3,
		                         BR_VS_GET_LOAD, (uint8_t)s->load_n, (uint8_t)(s->load_n >> 8), (uint8_t)s->load_spare,
		                         (uint8_t)(s->load_spare >> 8) };
		s->load_n     = 0u;
		s->load_spare = 0u;
		send_cmd_complete(e, BR_HCI_OP_VENDOR_BRC6, 0x00u, ret, sizeof(ret));
		break;
	}
#endif
	case BR_VS_SET_KNOBS: {
		if (plen < 9u) {
			send_cmd_complete(e, BR_HCI_OP_VENDOR_BRC6, 0x12u, NULL, 0u);
			break;
		}
		e->knobs.tx_mode             = (param[5] != 0u) ? BR_TX_MODE_DIRECT_AA : BR_TX_MODE_IN_PAYLOAD;
		e->knobs.gauss_bt05          = (param[6] != 0u);
		e->knobs.dh3_max_bytes       = (param[7] >= 20u && param[7] <= BR_MAX_DH3_BYTES) ? param[7] : BR_DEFAULT_DH3_CAP;
		e->knobs.poll_interval_slots = (param[8] >= 4u) ? param[8] : 24u;
		if (plen >= 10u) {
			e->knobs.prefer_fec_dm = (param[9] != 0u);
		}
		if (plen >= 11u) {
			e->knobs.id_ends_with_sync = (param[10] != 0u);
		}
		if (e->ops.set_gauss_bt05 && e->state != BR_STATE_IDLE) {
			e->ops.set_gauss_bt05(e->ops.ctx, e->knobs.gauss_bt05);
		}
		send_cmd_complete(e, BR_HCI_OP_VENDOR_BRC6, 0x00u, NULL, 0u);
		break;
	}
	case BR_VS_SET_TX_SLOTS: {
		/* [magic4][0x0A][slots] */
		if (e->state != BR_STATE_CONNECTED || plen < 6u) {
			send_cmd_complete(e, BR_HCI_OP_VENDOR_BRC6, 0x0Cu, NULL, 0u);
			break;
		}
		e->tx_max_slots = (param[5] >= 3u) ? 3u : 1u;
		send_cmd_complete(e, BR_HCI_OP_VENDOR_BRC6, 0x00u, NULL, 0u);
		break;
	}
	case BR_VS_SEND_LMP: {
		/* [magic4][0x04][handle_lo][handle_hi][lmp_len][lmp_bytes...] */
		if (e->state != BR_STATE_CONNECTED || plen < 9u) {
			send_cmd_complete(e, BR_HCI_OP_VENDOR_BRC6, 0x0Cu, NULL, 0u);
			break;
		}
		uint8_t lmp_len = param[7];
		if (lmp_len == 0u || lmp_len > BR_MAX_DM1_BYTES || (uint16_t)(8u + lmp_len) > plen) {
			send_cmd_complete(e, BR_HCI_OP_VENDOR_BRC6, 0x12u, NULL, 0u);
			break;
		}
		if (!enqueue_lmp_tx(e, &param[8], lmp_len)) {
			send_cmd_complete(e, BR_HCI_OP_VENDOR_BRC6, 0x07u, NULL, 0u);
			break;
		}
		send_cmd_complete(e, BR_HCI_OP_VENDOR_BRC6, 0x00u, NULL, 0u);
		br_i_schedule_next_step(e);
		break;
	}
	case BR_VS_START_ENC: {
		/* [magic4][0x05][handle_lo][handle_hi][en_rand16][kc_prime16] (total 39 B) */
		if (e->state != BR_STATE_CONNECTED || BR_PERIPH(e) || plen < 39u || e->l2cap_paused_for_enc) {
			/* local change: nor while it starts or stops: the packets on their way have the key there is */
			send_cmd_complete(e, BR_HCI_OP_VENDOR_BRC6, 0x0Cu, NULL, 0u);
			break;
		}
		const uint8_t *en_rand  = &param[7];
		const uint8_t *kc_prime = &param[23];

		uint8_t pdu[17];
		pdu[0] = (uint8_t)((17u << 1) | e->enc_tid); /* LMP_start_encryption_req */
		e->enc_tid = 0u;
		memcpy(&pdu[1], en_rand, 16);
		if (!enqueue_lmp_tx(e, pdu, 17u)) {
			send_cmd_complete(e, BR_HCI_OP_VENDOR_BRC6, 0x07u, NULL, 0u);
			break;
		}
		memcpy(e->kc_prime, kc_prime, 16);
#if SOFTBR_WITH_SECURE_CONNECTIONS
		e->ccm.on = false;
		if (plen >= 47u) {
			ccm_begin(e, kc_prime, &param[39]);
		}
#endif
		e->l2cap_paused_for_enc = true;
		e->enc_rx_on            = true;
		e->enc_tx_on            = false;
		e->ks_valid             = false; /* a new key */
		e->ks_rx_len            = 0u;
		send_cmd_complete(e, BR_HCI_OP_VENDOR_BRC6, 0x00u, NULL, 0u);
		br_i_schedule_next_step(e);
		break;
	}
	case BR_VS_STOP_ENC: {
		e->enc_rx_on            = false;
		e->enc_tx_on            = false;
		enc_wipe(e);
		e->l2cap_paused_for_enc = false;
		send_cmd_complete(e, BR_HCI_OP_VENDOR_BRC6, 0x00u, NULL, 0u);
		break;
	}
	case BR_VS_SET_AFH: {
		/* [magic4][0x07][handle_lo][handle_hi][mode][map10] (total 18 B) */
		if (e->state != BR_STATE_CONNECTED || BR_PERIPH(e) || plen < 18u) {
			send_cmd_complete(e, BR_HCI_OP_VENDOR_BRC6, 0x0Cu, NULL, 0u);
			break;
		}
		uint8_t mode = param[7];
		const uint8_t *map10 = &param[8];
		if (mode != 0u) {
			br_afh_state_t test_afh;
			if (!br_afh_init(&test_afh, map10)) {
				send_cmd_complete(e, BR_HCI_OP_VENDOR_BRC6, 0x12u, NULL, 0u);
				break;
			}
		}
		uint32_t now = e->ops.now_us ? e->ops.now_us(e->ops.ctx) : e->clk_ref_us;
		sync_clk_to_now(e, now);
		if (e->afh_pending && (int32_t)(((e->clk_ref - e->afh_instant_clk) & 0x0FFFFFFFu) << 4) < 0) {
			/* local change: "The Central shall not send a new LMP_SET_AFH PDU ... until ... the instant has passed"
			 * (Core Spec Vol 2 Part C 4.1) */
			send_cmd_complete(e, BR_HCI_OP_VENDOR_BRC6, 0x0Cu, NULL, 0u);
			break;
		}
		/* 320 slots (200 ms) ahead: past 6 Tpoll at the default Tpoll of 40 slots and past 96 slots, with room for
		 * the PDU's retransmissions on a link bad enough to want a new map. */
		uint32_t inst_clk = (e->clk_ref + 640u) & 0x0FFFFFFCu;
#if SOFTBR_WITH_SNIFF
		if (e->sniff.mode != SNIFF_OFF) { /* local change: time for six meetings before it */
			inst_clk = (inst_clk + 5u * e->sniff.t) & 0x0FFFFFFCu;
		}
#endif
		uint32_t inst27   = (inst_clk >> 1) & 0x07FFFFFFu;

		uint8_t pdu[16];
		pdu[0] = (uint8_t)((60u << 1) | 0u); /* LMP_set_afh, TID=0 */
		pdu[1] = (uint8_t)(inst27 & 0xFFu);
		pdu[2] = (uint8_t)((inst27 >> 8) & 0xFFu);
		pdu[3] = (uint8_t)((inst27 >> 16) & 0xFFu);
		pdu[4] = (uint8_t)((inst27 >> 24) & 0xFFu);
		pdu[5] = (mode != 0u) ? 1u : 0u;
		memcpy(&pdu[6], map10, 10);
		pdu[15] &= 0x7Fu;

		if (!enqueue_lmp_tx(e, pdu, 16u)) {
			send_cmd_complete(e, BR_HCI_OP_VENDOR_BRC6, 0x07u, NULL, 0u);
			break;
		}
		br_i_afh_pend(e, inst_clk, mode != 0u, &pdu[6]);
		send_cmd_complete(e, BR_HCI_OP_VENDOR_BRC6, 0x00u, NULL, 0u);
		br_i_schedule_next_step(e);
		break;
	}
	case BR_VS_SET_RX_SLOTS: {
		/* [magic4][0x0E][slots]: longest packet the peer may send us (we sent it LMP_max_slot), 1 or 3 */
		if (e->state != BR_STATE_CONNECTED || plen < 6u) {
			send_cmd_complete(e, BR_HCI_OP_VENDOR_BRC6, 0x0Cu, NULL, 0u);
			break;
		}
		e->rx_slots_allowed = (param[5] >= 3u) ? 3u : 1u;
		e->rx_long_us       = e->ops.now_us ? e->ops.now_us(e->ops.ctx) : e->clk_ref_us; /* Local change */
		send_cmd_complete(e, BR_HCI_OP_VENDOR_BRC6, 0x00u, NULL, 0u);
		break;
	}
#if SOFTBR_WITH_SNIFF
	case BR_VS_SNIFF: {
		/* Local change: [magic4][0x18][handle2][what][tid][flags][D2][T2][attempt2][timeout2] */
		if (e->state != BR_STATE_CONNECTED || plen < 18u) {
			send_cmd_complete(e, BR_HCI_OP_VENDOR_BRC6, 0x0Cu, NULL, 0u);
			break;
		}
		br_sniff_t *s = &e->sniff;
		const uint8_t what = param[7];
		uint8_t flags = param[9];
		if (what == BR_SNIFF_ASK) { /* "initialization 1 when the MSB of the Central's current clock is 0" */
			flags = (sniff_clk_now(e) & 0x08000000u) != 0u ? 0x02u : 0u;
		}
		const uint16_t t = (uint16_t)(param[12] | ((uint16_t)param[13] << 8));
		uint8_t st = 0u;
		if (what > BR_SNIFF_ACTIVE_WHEN_SENT) {
			st = 0x12u;
		} else if (what != BR_SNIFF_ACTIVE && what != BR_SNIFF_ACTIVE_WHEN_SENT &&
		           (t != 0u || s->t == 0u) &&
		           !sniff_set(e, flags, (uint16_t)(param[10] | ((uint16_t)param[11] << 8)), t,
		                      (uint16_t)(param[14] | ((uint16_t)param[15] << 8)),
		                      (uint16_t)(param[16] | ((uint16_t)param[17] << 8)))) {
			st = 0x12u;
		} else if (what == BR_SNIFF_ASK) {
			uint8_t pdu[10];
			pdu[0] = (uint8_t)((23u << 1) | (param[8] & 1u)); /* LMP_sniff_req */
			pdu[1] = flags;
			memcpy(&pdu[2], &param[10], 8u);
			st = enqueue_lmp_tx(e, pdu, sizeof(pdu)) ? 0u : 0x07u;
		}
		if (st == 0u) {
			s->due = what == BR_SNIFF_ON_WHEN_SENT || what == BR_SNIFF_ACTIVE_WHEN_SENT;
			if (what == BR_SNIFF_ACTIVE) {
				s->mode = SNIFF_OFF;
			} else if (s->due) {
				s->next = (what == BR_SNIFF_ON_WHEN_SENT) ? SNIFF_ON : SNIFF_OFF;
			} else if (!BR_PERIPH(e)) {
				s->mode = SNIFF_TRANSITION;
			}
		}
		send_cmd_complete(e, BR_HCI_OP_VENDOR_BRC6, st, NULL, 0u);
		br_i_schedule_next_step(e);
		break;
	}
#endif
	case BR_VS_SET_LSTO: {
		/* Local change: [magic4][0x17][slots2]. Under 250 ms a few lost packets would end the link; a link without a
		 * timeout would keep a peer that is gone for ever, and us from the next one. */
		if (e->state != BR_STATE_CONNECTED || plen < 7u) {
			send_cmd_complete(e, BR_HCI_OP_VENDOR_BRC6, 0x0Cu, NULL, 0u);
			break;
		}
		uint32_t slots = (uint32_t)param[5] | ((uint32_t)param[6] << 8);
		slots = (slots == 0u) ? 0xFFFFu : (slots < 400u) ? 400u : slots;
		e->lsto_us = slots * 625u;
		send_cmd_complete(e, BR_HCI_OP_VENDOR_BRC6, 0x00u, NULL, 0u);
		break;
	}
#if SOFTBR_WITH_INCOMING
	case BR_VS_SLAVE_ENC: {
		/* [magic4][0x0F][handle_lo][handle_hi][on][kc_prime16] (total 24 B). The peripheral's side of
		 * LMP_start_encryption_req (Core Spec Vol 2 Part C 4.2.5.3): "the Peripheral shall start encryption"
		 * in both directions on receiving it, so the LMP_accepted the host queues next goes out encrypted.
		 * on = 0: LMP_stop_encryption_req, both directions back to clear. */
		if (e->state != BR_STATE_CONNECTED || !BR_PERIPH(e) || plen < 24u) {
			send_cmd_complete(e, BR_HCI_OP_VENDOR_BRC6, 0x0Cu, NULL, 0u);
			break;
		}
		if (param[7] != 0u) {
			memcpy(e->kc_prime, &param[8], 16);
#if SOFTBR_WITH_SECURE_CONNECTIONS
			e->ccm.on = false;
			if (plen >= 32u) {
				ccm_begin(e, &param[8], &param[24]);
			}
#endif
		}
		e->sl.enc_stop_tentative = e->enc_rx_on && param[7] == 0u; /* local change: see br_slave.c */
		e->enc_hold = e->enc_hold || (param[7] == 0u && e->enc_tx_on); /* local change; until LMP_accepted: enqueue_lmp_tx */
		e->enc_rx_on = (param[7] != 0u);
		e->enc_tx_on = (param[7] != 0u);
		e->ks_valid  = false;
		e->ks_rx_len = 0u;
		e->sl.enc_tentative = (param[7] != 0u);
		send_cmd_complete(e, BR_HCI_OP_VENDOR_BRC6, 0x00u, NULL, 0u);
		if (param[7] == 0u) {
			br_i_send_enc_state(e, 0x00u, false);
		} /* local change: on is reported when the central has shown that it has the key (br_slave.c, enc_tentative) */
		break;
	}
#endif
#if SOFTBR_WITH_ROLE_SWITCH
	case BR_VS_SLOT_OFFSET: {
		/* Local change: [magic4][0x10][handle2][tid] as the peripheral */
		if (e->state != BR_STATE_CONNECTED || !BR_PERIPH(e) || e->sl.st != SL_LINK || plen < 8u) {
			send_cmd_complete(e, BR_HCI_OP_VENDOR_BRC6, 0x0Cu, NULL, 0u);
			break;
		}
		if (!rs_queue_slot_offset(e, param[7])) {
			send_cmd_complete(e, BR_HCI_OP_VENDOR_BRC6, 0x07u, NULL, 0u);
			break;
		}
		const uint8_t ret[2] = { (uint8_t)(e->rs.offset_us & 0xFFu), (uint8_t)(e->rs.offset_us >> 8) };
		send_cmd_complete(e, BR_HCI_OP_VENDOR_BRC6, 0x00u, ret, 2u);
		br_i_schedule_next_step(e);
		break;
	}
	case BR_VS_SWITCH_REQ: {
		/* Local change: [magic4][0x11][handle2][tid]. As the peripheral the slot offset goes first (Part C 4.4.2). */
		const bool periph = BR_PERIPH(e) && e->sl.st == SL_LINK;
		if (e->state != BR_STATE_CONNECTED || BR_RS_PHASE(e) != RS_NONE || e->enc_rx_on || e->enc_tx_on || plen < 8u ||
		    (!periph && (BR_PERIPH(e) || !e->ops.schedule_rx_reply)) || e->lmp_count + 2u > BR_LMP_TX_QUEUE) {
			send_cmd_complete(e, BR_HCI_OP_VENDOR_BRC6, 0x0Cu, NULL, 0u);
			break;
		}
		if (periph) {
			(void)rs_queue_slot_offset(e, param[7]);
		}
		const uint32_t inst = (rs_clk_now(e) + BR_RS_INSTANT_TICKS) & 0x0FFFFFFCu;
		const uint32_t i27  = inst >> 1;
		uint8_t pdu[5] = { (uint8_t)((19u << 1) | (param[7] & 1u)), (uint8_t)i27, (uint8_t)(i27 >> 8),
		                   (uint8_t)(i27 >> 16), (uint8_t)(i27 >> 24) };
		(void)enqueue_lmp_tx(e, pdu, sizeof(pdu));
		e->rs.req_pending = true;
		e->rs.req_instant = inst;
		send_cmd_complete(e, BR_HCI_OP_VENDOR_BRC6, 0x00u, &pdu[1], 4u);
		br_i_schedule_next_step(e);
		break;
	}
	case BR_VS_ROLE_SWITCH: {
		/* Local change: [magic4][0x12][handle2][instant4][offset2] */
		const bool periph = BR_PERIPH(e) && e->sl.st == SL_LINK;
		if (e->state != BR_STATE_CONNECTED || BR_RS_PHASE(e) != RS_NONE || e->enc_rx_on || e->enc_tx_on || plen < 13u ||
		    (!periph && BR_PERIPH(e))) {
			rs_refuse(e, 0x0Cu);
			break;
		}
#if SOFTBR_WITH_SNIFF
		if (e->sniff.mode != SNIFF_OFF) { /* "shall not be performed if the physical link is in Sniff ... mode" */
			rs_refuse(e, 0x0Cu);
			break;
		}
#endif
		if (!periph && !e->ops.schedule_rx_reply) {
			rs_refuse(e, 0x11u); /* this radio is never a peripheral, so not the new one of a switch either */
			break;
		}
		const uint32_t i27 = (uint32_t)param[7] | ((uint32_t)param[8] << 8) | ((uint32_t)param[9] << 16) |
		                     ((uint32_t)param[10] << 24);
		const uint16_t off = (uint16_t)(param[11] | (param[12] << 8));
		uint32_t inst;
		if (i27 == 0xFFFFFFFFu) {
			if (!e->rs.req_pending) {
				rs_refuse(e, 0x0Cu);
				break;
			}
			inst = e->rs.req_instant;
		} else {
			inst = (i27 << 1) & 0x0FFFFFFEu;
			inst = ((inst & 2u) ? inst + 2u : inst) & 0x0FFFFFFCu; /* a central slot, not before the instant */
		}
		e->rs.req_pending = false;
		if (!periph && off >= BR_TWO_SLOTS_US) {
			rs_refuse(e, 0x12u);
			break;
		}
		/* the last old pair must still fit before the instant */
		const int32_t left = (int32_t)(((inst - rs_clk_now(e)) & 0x0FFFFFFFu) << 4) >> 4;
		if (left < (int32_t)(BR_RS_QUIET_TICKS + 8u)) {
			rs_refuse(e, 0x28u); /* Instant Passed */
			break;
		}
		br_rs_t *r = &e->rs;
		r->to_central = periph;
		r->instant    = inst;
		if (periph) {
			if (!r->offset_ok) {
				r->offset_us = rs_slot_offset(e);
			}
		} else {
			r->offset_us = off;
		}
		r->offset_ok       = false;
		r->old_lt_addr     = e->lt_addr;
		r->new_lt_addr     = periph ? 1u : 0u; /* the new central gives it; the new peripheral learns it from the FHS */
		r->old_afh         = e->afh;
		r->old_afh_pending = e->afh_pending;
		r->old_afh_instant = e->afh_instant_clk;
		r->old_afh_enable  = e->afh_pending_enable;
		memcpy(r->old_afh_map, e->afh_pending_map, 10);
		r->phase = RS_ARMED;
		r->diag.armed++;
		send_cmd_complete(e, BR_HCI_OP_VENDOR_BRC6, 0x00u, NULL, 0u);
		br_i_schedule_next_step(e);
		break;
	}
#endif
	case BR_VS_STOP_ENC_LMP: {
		/* Local change: [magic4][0x13][handle2] as the central (Core Spec Vol 2 Part C 4.2.5.4, after the peer accepted
		 * LMP_encryption_mode_req for no encryption) */
		const uint8_t pdu[1] = { (uint8_t)((18u << 1) | e->enc_tid) }; /* LMP_stop_encryption_req */
		if (e->state != BR_STATE_CONNECTED || BR_PERIPH(e) || !e->enc_tx_on || e->enc_stop_pending) {
			send_cmd_complete(e, BR_HCI_OP_VENDOR_BRC6, 0x0Cu, NULL, 0u);
			break;
		}
		if (!enqueue_lmp_tx(e, pdu, 1u)) {
			send_cmd_complete(e, BR_HCI_OP_VENDOR_BRC6, 0x07u, NULL, 0u);
			break;
		}
		e->enc_stop_pending     = true;
		e->l2cap_paused_for_enc = true;
		e->enc_hold             = true;
		send_cmd_complete(e, BR_HCI_OP_VENDOR_BRC6, 0x00u, NULL, 0u);
		br_i_schedule_next_step(e);
		break;
	}
	case BR_VS_SET_BD_ADDR: {
		if (e->state != BR_STATE_IDLE || plen < 12u) {
			send_cmd_complete(e, BR_HCI_OP_VENDOR_BRC6, 0x0Cu, NULL, 0u);
			break;
		}
		uint8_t bd[6];
		if (param[11] != 0u) {
			br_derive_c6_bdaddr(&param[5], 46u, bd);
		} else {
			memcpy(bd, &param[5], 6);
		}
		refresh_local_identity(e, bd);
		send_cmd_complete(e, BR_HCI_OP_VENDOR_BRC6, 0x00u, bd, 6u);
		break;
	}
	case BR_VS_ABORT_ALL: {
		br_i_teardown_to_idle(e, 0x16u, true);
		send_cmd_complete(e, BR_HCI_OP_VENDOR_BRC6, 0x00u, NULL, 0u);
		break;
	}
#if SOFTBR_WITH_VOICE
	case BR_VS_SCO_ADD: {
		/* Local change, voice: [magic4][0x14][handle2][esco][lt_addr][T][D][W][flags][len][idle] */
		const uint8_t st = (plen >= 15u) ? br_sco_add(e, &param[5], (uint8_t)(plen - 5u)) : 0x12u;
		/* the sub-opcode after the status: the host learns of a refusal and tells LMP (local change, voice2) */
		const uint8_t ret[5] = { param[0], param[1], param[2], param[3], BR_VS_SCO_ADD };
		send_cmd_complete(e, BR_HCI_OP_VENDOR_BRC6, st, ret, sizeof(ret));
		if (st == 0u) {
			br_i_schedule_next_step(e);
		}
		break;
	}
	case BR_VS_SCO_REMOVE: {
		br_sco_remove(e);
		send_cmd_complete(e, BR_HCI_OP_VENDOR_BRC6, 0x00u, NULL, 0u);
		break;
	}
	case BR_VS_GET_SCO_DIAG: {
		uint8_t ret[5 + sizeof(br_sco_diag_t)];
		ret[0] = BR_VENDOR_MAGIC_0;
		ret[1] = BR_VENDOR_MAGIC_1;
		ret[2] = BR_VENDOR_MAGIC_2;
		ret[3] = BR_VENDOR_MAGIC_3;
		ret[4] = BR_VS_GET_SCO_DIAG;
		memcpy(&ret[5], &e->sco.diag, sizeof(br_sco_diag_t));
		send_cmd_complete(e, BR_HCI_OP_VENDOR_BRC6, 0x00u, ret, (uint8_t)sizeof(ret));
		break;
	}
#endif
	default:
		send_cmd_complete(e, BR_HCI_OP_VENDOR_BRC6, 0x11u, NULL, 0u);
		break;
	}
}

bool br_engine_hci_from_host(br_engine_t *e, const uint8_t *h4, uint16_t len)
{
	if (!e || !h4 || len < 1u) {
		return false;
	}

	/* Local change, voice: synchronous data on BR_SCO_HANDLE */
	if (h4[0] == BR_H4_SCO) {
		if (len < 4u || ((uint16_t)((uint16_t)h4[1] | ((uint16_t)h4[2] << 8)) & 0x0FFFu) != BR_SCO_HANDLE) {
			return false;
		}
#if SOFTBR_WITH_VOICE
		br_sco_host_data(e, h4, len);
#endif
		return true;
	}

	/* ACL H4 packet (0x02): intercept ONLY if handle == BR_ACL_HANDLE_BASE (0x0B00)! */
	if (h4[0] == BR_H4_ACL) {
		if (len < 5u) {
			return false;
		}
		uint16_t raw_h  = (uint16_t)((uint16_t)h4[1] | ((uint16_t)h4[2] << 8));
		uint16_t handle = (uint16_t)(raw_h & 0x0FFFu);
		if (handle != BR_ACL_HANDLE_BASE) {
			return false; /* Pass BLE ACL handles straight through to C6 BLE controller! */
		}
		uint16_t dlen = (uint16_t)((uint16_t)h4[3] | ((uint16_t)h4[4] << 8));
		if (e->state != BR_STATE_CONNECTED || (uint32_t)(5u + dlen) > len ||
		    dlen == 0u || dlen > BR_ACL_SDU_MAX) {
			return true;
		}
		if (e->acl_count >= BR_ACL_TX_CREDITS) {
			/* Return credit defensively if host overflowed so host never wedges */
			send_num_completed_pkts(e, 1u);
			return true;
		}
		acl_sdu_slot_t *slot = &e->acl_q[e->acl_tail];
		slot->in_use = true;
		slot->len    = dlen;
		slot->offset = 0u;
		memcpy(slot->data, &h4[5], dlen);
		e->acl_tail = (uint8_t)((e->acl_tail + 1u) % BR_ACL_TX_CREDITS);
		e->acl_count++;
		br_i_schedule_next_step(e);
		return true;
	}

	if (h4[0] != BR_H4_CMD || len < 4u) {
		return false;
	}

	uint16_t opcode = (uint16_t)((uint16_t)h4[1] | ((uint16_t)h4[2] << 8));
	uint8_t plen    = h4[3];
	if ((uint16_t)(4u + plen) > len) {
		return false;
	}
	const uint8_t *param = &h4[4];

	/* HCI_Reset (0x0C03): reset Soft-BR AND return false so stock BLE + CIS also reset! */
	if (opcode == BR_HCI_OP_RESET) {
		br_engine_reset(e);
		return false;
	}

	/* HCI_Disconnect (0x0406): consume ONLY if handle == BR_ACL_HANDLE_BASE! */
	if (opcode == BR_HCI_OP_DISCONNECT) {
		if (plen < 3u) {
			return false;
		}
		uint16_t handle = (uint16_t)((uint16_t)param[0] | ((uint16_t)param[1] << 8));
		if ((handle & 0x0FFFu) != BR_ACL_HANDLE_BASE) {
			return false; /* Let stock BLE / CIS handle BLE/CIS disconnects! */
		}
		send_cmd_status(e, opcode, 0x00u);
		if (e->state == BR_STATE_CONNECTED) {
			if (BR_RS_PHASE(e) == RS_NONE && (!BR_PERIPH(e) || BR_SL_ST(e) == SL_LINK)) {
				start_detach(e, param[2]); /* local change */
				br_i_schedule_next_step(e);
			} else {
				br_i_teardown_to_idle(e, 0x16u, true); /* Connection Terminated by Local Host */
			}
		} else {
			send_disconn_complete(e, 0x02u);
		}
		return true;
	}

	/* Vendor Soft-BR opcode (0xFC31 'BRC6') */
	if (opcode == BR_HCI_OP_VENDOR_BRC6) {
		if (plen < 5u || param[0] != BR_VENDOR_MAGIC_0 || param[1] != BR_VENDOR_MAGIC_1 ||
		    param[2] != BR_VENDOR_MAGIC_2 || param[3] != BR_VENDOR_MAGIC_3) {
			return false;
		}
		handle_vendor_brc6(e, param, plen);
		return true;
	}

	switch (opcode) {
#if SOFTBR_WITH_SCAN
	case BR_HCI_OP_INQUIRY: {
		/* Params: LAP[3], Inquiry_Length (1.28s units, 1..0x30), Num_Responses */
		if (plen < 5u) {
			send_cmd_status(e, opcode, 0x12u);
			return true;
		}
		if (e->state != BR_STATE_IDLE) {
			send_cmd_status(e, opcode, 0x0Cu);
			return true;
		}
		if (BR_SL_ST(e) != SL_OFF) {
			/* scanning pauses while we inquire, and comes back when the inquiry ends */
			if (e->ops.cancel_all) {
				e->ops.cancel_all(e->ops.ctx);
			}
			br_slave_stop(e);
		}
		uint32_t lap = (uint32_t)param[0] | ((uint32_t)param[1] << 8) | ((uint32_t)param[2] << 16);
		uint8_t inq_len = param[3];
		if (inq_len == 0u) {
			inq_len = 4u;
		}
		uint32_t now = e->ops.now_us ? e->ops.now_us(e->ops.ctx) : e->clk_ref_us;
		sync_clk_to_now(e, now);

		e->inq_lap                = lap;
		e->inq_ulap               = br_ulap(lap, BR_DCI_UAP);
		e->inq_sw                 = br_syncword_from_lap(lap);
		e->inq_end_us             = now + (uint32_t)inq_len * 1280000u;
		e->inq_max_rsp            = param[4];
		e->inq_rsp_cnt            = 0u;
		e->inq_ids                = 0u;
		e->next_sched_clk         = 0u;
		memset(e->inq_seen, 0, sizeof(e->inq_seen));
#if SOFTBR_WITH_EIR
		br_radio_caps_t caps;
		memset(&caps, 0, sizeof(caps));
		if (e->ops.radio_caps) {
			e->ops.radio_caps(e->ops.ctx, &caps);
		}
		e->eir_wait   = false;
		e->eir_missed = false;
		e->eir_queued = 0u;
		e->eir_ahead  = e->inq_mode == 2u && caps.sched_lead_us > BR_EIR_LEAD_US;
#endif

		e->state = BR_STATE_INQUIRY;
		if (e->ops.set_gauss_bt05) {
			e->ops.set_gauss_bt05(e->ops.ctx, e->knobs.gauss_bt05);
		}
		send_cmd_status(e, opcode, 0x00u);
		br_i_schedule_next_step(e);
		return true;
	}
#endif
	case BR_HCI_OP_INQUIRY_CANCEL: {
		if (e->state == BR_STATE_INQUIRY) {
			br_i_teardown_to_idle(e, 0u, false);
		}
		send_cmd_complete(e, opcode, 0x00u, NULL, 0u);
		return true;
	}
	case BR_HCI_OP_CREATE_CONN: {
		/* Params: BD_ADDR[6], Packet_Type[2], Page_Scan_Rep_Mode[1], Reserved[1], Clock_Offset[2], Allow_Role_Switch[1] */
		if (plen < 13u) {
			send_cmd_status(e, opcode, 0x12u);
			return true;
		}
		if (e->state != BR_STATE_IDLE) {
			send_cmd_status(e, opcode, 0x0Cu);
			return true;
		}
		if (BR_SL_ST(e) != SL_OFF) {
			if (e->ops.cancel_all) {
				e->ops.cancel_all(e->ops.ctx); /* as for an inquiry */
			}
			br_slave_stop(e);
		}
		uint32_t now = e->ops.now_us ? e->ops.now_us(e->ops.ctx) : e->clk_ref_us;
		sync_clk_to_now(e, now);

		/* Local change: what spec_adaptive learned about this device (N=1 only, and the train position that reaches
		 * it) holds for the host's next attempt on the same device; the clock offset it pages with is the same */
		const bool same_learned = e->learned_valid && memcmp(e->learned_bdaddr, &param[0], 6) == 0;
		memcpy(e->peer_bdaddr, &param[0], 6);
		br_bdaddr_to_parts(e->peer_bdaddr, &e->peer_lap, &e->peer_uap, &e->peer_nap);
		e->peer_ulap               = br_ulap(e->peer_lap, e->peer_uap);
		e->peer_dac_sw             = br_syncword_from_lap(e->peer_lap);
		e->peer_clk_off            = (uint16_t)((uint16_t)param[10] | ((uint16_t)param[11] << 8));
		e->lt_addr                 = 1u;
		/* Local change: an R2 device opens its page scan window only every 2.56 s, so 1.28 s on a subtrain can pass
		 * without one window: stay 2.56 s per subtrain for R2 (param[8] = Page_Scan_Rep_Mode). R0/R1 unchanged. */
		e->page_dwell_us           = (param[8] >= 2u) ? 2560000u : 1280000u;
		e->page_deadline_us        = now + 4u * e->page_dwell_us + 380000u; /* all 4 subtrains: R1 5.5 s, R2 10.6 s */
		e->page_subtrain           = 0u;
		e->page_idx8               = 0u;
		e->page_subtrain_switch_us = now + e->page_dwell_us;
		e->name_req_only           = false;
		e->blind_active            = false;
		e->shadow_active           = false;
		e->ahead_active            = false;
		e->blind_unconfirmed       = false;
		e->spec_suspended          = false;
		e->spec_learned            = same_learned && e->knobs.spec_adaptive;
		e->spec_alias_rounds       = 0u;
		e->next_sched_clk          = 0u;

		e->state = BR_STATE_PAGE;
		if (e->ops.set_gauss_bt05) {
			e->ops.set_gauss_bt05(e->ops.ctx, e->knobs.gauss_bt05);
		}
		send_cmd_status(e, opcode, 0x00u);
		br_i_schedule_next_step(e);
		return true;
	}
	case BR_HCI_OP_CREATE_CONN_CANCEL: {
		if (e->state == BR_STATE_PAGE || e->state == BR_STATE_PAGE_MASTER_RSP ||
		    e->state == BR_STATE_NEW_CONN_POLL) {
			uint8_t peer[6];
			memcpy(peer, e->peer_bdaddr, 6);
			br_i_teardown_to_idle(e, 0u, false);
			send_cmd_complete(e, opcode, 0x00u, peer, 6u);
			memcpy(e->peer_bdaddr, peer, 6);
			br_i_send_conn_complete(e, 0x02u); /* Unknown Connection Identifier / Cancelled */
		} else {
			uint8_t dummy[6] = {0};
			send_cmd_complete(e, opcode, 0x02u, dummy, 6u);
		}
		return true;
	}
	case BR_HCI_OP_WRITE_SCAN_ENABLE: {
		/* bit 0 inquiry scan, bit 1 page scan: discoverable and connectable as the peripheral (br_slave.c) */
		send_cmd_complete(e, opcode, (plen >= 1u) ? br_slave_set_scan(e, param[0]) : 0x12u, NULL, 0u);
		return true;
	}
	case BR_HCI_OP_WRITE_COD: {
		if (plen >= 3u) {
			e->cod = (uint32_t)param[0] | ((uint32_t)param[1] << 8) | ((uint32_t)param[2] << 16);
		}
		send_cmd_complete(e, opcode, (plen >= 3u) ? 0x00u : 0x12u, NULL, 0u);
		return true;
	}
#if SOFTBR_WITH_EIR && SOFTBR_WITH_SCAN
	case BR_HCI_OP_WRITE_INQUIRY_MODE: {
		const bool ok = plen >= 1u && param[0] <= 2u;
		if (ok) {
			e->inq_mode = param[0];
		}
		send_cmd_complete(e, opcode, ok ? 0x00u : 0x12u, NULL, 0u);
		return true;
	}
#endif
#if SOFTBR_WITH_EIR && SOFTBR_WITH_INCOMING
	case BR_HCI_OP_WRITE_EIR:
		send_cmd_complete(e, opcode, br_slave_set_eir(e, param, plen), NULL, 0u);
		return true;
#endif
	default:
		return false;
	}
}

br_state_t br_engine_get_state(const br_engine_t *e)
{
	return e ? e->state : BR_STATE_IDLE;
}

void br_engine_get_bdaddr(const br_engine_t *e, uint8_t out_bdaddr[6])
{
	if (e && out_bdaddr) {
		memcpy(out_bdaddr, e->local_bdaddr, 6);
	}
}

uint32_t br_engine_get_clk(const br_engine_t *e)
{
	return e ? e->clk_ref : 0u;
}

void br_engine_get_link_diag(const br_engine_t *e, br_link_diag_t *out)
{
	if (e && out) {
		out->tx_max_slots   = e->tx_max_slots;
		out->tx_size_level  = e->tx_size_level;
		out->tx_flushes     = e->tx_flushes;
		out->size_strikes   = e->size_strikes_total;
		out->probes         = e->probes;
		out->pairs_refused  = e->pairs_refused;
		out->silent_run_max = e->silent_run_max;
	}
}

uint8_t br_engine_take_gaps(br_engine_t *e, br_gap_t out[BR_GAP_LOG], uint16_t *missed)
{
	if (!e || !out) {
		return 0u;
	}
	const uint8_t n = e->gap_count;
	memcpy(out, e->gaps, (size_t)n * sizeof(e->gaps[0]));
	if (missed) {
		*missed = e->gap_missed;
	}
	e->gap_count  = 0u;
	e->gap_missed = 0u;
	return n;
}

void br_engine_get_chan_stats(const br_engine_t *e, uint8_t tried[BR_NUM_CHANNELS], uint8_t heard[BR_NUM_CHANNELS])
{
	if (e && tried && heard) {
		memcpy(tried, e->chan_tried, BR_NUM_CHANNELS);
		memcpy(heard, e->chan_heard, BR_NUM_CHANNELS);
	}
}

void br_engine_get_build_times(const br_engine_t *e, br_build_times_t *out)
{
	if (e != NULL && out != NULL) {
		*out = e->build_times;
	}
}

void br_engine_get_page_progress(const br_engine_t *e, br_page_progress_t *out)
{
	if (e != NULL && out != NULL) {
		*out = e->page_progress;
	}
}

void br_engine_reset_page_timing(br_engine_t *e)
{
	if (e != NULL) {
		e->page_progress.t_id_n  = 0u;
		e->page_progress.t_ack_n = 0u;
		e->page_progress.t_id_sum = 0;
		e->page_progress.t_ack_sum = 0;
		e->page_progress.t_id_min = e->page_progress.t_id_max = 0;
		e->page_progress.t_ack_min = e->page_progress.t_ack_max = 0;
	}
}

bool br_engine_set_tx_knobs(br_engine_t *e, br_tx_mode_t tx_mode, bool gauss_bt05, bool id_ends_with_sync,
		bool blind_poll)
{
	if (e == NULL || e->state != BR_STATE_IDLE) {
		return false;
	}
	e->knobs.tx_mode           = tx_mode;
	e->knobs.gauss_bt05        = gauss_bt05;
	e->knobs.id_ends_with_sync = id_ends_with_sync;
	e->knobs.blind_poll        = blind_poll;
	return true;
}

bool br_engine_set_fast_fhs(br_engine_t *e, bool on)
{
	if (e == NULL || e->state != BR_STATE_IDLE) {
		return false;
	}
	e->knobs.fast_fhs = on;
	return true;
}

bool br_engine_set_spec_fhs(br_engine_t *e, bool on)
{
	if (e == NULL || e->state != BR_STATE_IDLE) {
		return false;
	}
	e->knobs.spec_fhs = on;
	return true;
}

bool br_engine_set_page_ahead(br_engine_t *e, bool on)
{
	if (e == NULL || e->state != BR_STATE_IDLE) {
		return false;
	}
	e->knobs.page_ahead = on;
	return true;
}

void br_engine_set_ks_ahead(br_engine_t *e, bool on)
{
	if (e != NULL) {
		e->knobs.ks_ahead = on;
		e->ks_valid       = false;
	}
}

void br_engine_set_fast_pick(br_engine_t *e, bool on)
{
	if (e != NULL) {
		e->knobs.fast_pick = on;
	}
}

void br_engine_get_turnaround(const br_engine_t *e, br_turnaround_t *out)
{
	if (e != NULL && out != NULL) {
		*out = e->turnaround;
	}
}

bool br_engine_set_spec_adaptive(br_engine_t *e, bool on)
{
	if (e == NULL || e->state != BR_STATE_IDLE) {
		return false;
	}
	e->knobs.spec_adaptive = on;
	return true;
}

bool br_engine_set_fast_win(br_engine_t *e, uint16_t win_us)
{
	if (e == NULL || e->state != BR_STATE_IDLE || win_us < 60u || win_us > 499u) {
		return false;
	}
	e->knobs.fast_win_us = win_us;
	return true;
}

void br_engine_get_knobs(const br_engine_t *e, br_knobs_t *out)
{
	if (e != NULL && out != NULL) {
		*out = e->knobs;
	}
}

void br_engine_get_stats(const br_engine_t *e, br_diag_stats_t *out)
{
	if (e && out) {
		*out = e->stats;
	}
}

void br_engine_get_slave_diag(const br_engine_t *e, br_slave_diag_t *out)
{
	if (e != NULL && out != NULL) {
#if SOFTBR_WITH_INCOMING
		*out = e->sl.diag;
		out->build_us = e->sl.build_us;
#else
		memset(out, 0, sizeof(*out));
#endif
	}
}

void br_engine_get_sco_diag(const br_engine_t *e, br_sco_diag_t *out)
{
	if (e && out) {
#if SOFTBR_WITH_VOICE
		*out = e->sco.diag;
#else
		memset(out, 0, sizeof(*out));
#endif
	}
}

void br_engine_get_switch_diag(const br_engine_t *e, br_switch_diag_t *out)
{
	if (e && out) {
		*out = e->rs.diag;
	}
}

void br_engine_set_cod(br_engine_t *e, uint32_t cod)
{
	if (e != NULL) {
		e->cod = cod & 0xFFFFFFu;
	}
}
