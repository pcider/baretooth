/* SPDX-License-Identifier: AGPL-3.0-or-later AND MIT */
/* Additional permission under AGPL section 7: see ADDITIONAL-PERMISSION.md */
/*
 * Soft-BR Master Link Controller Engine (br_engine).
 *
 * Drives Inquiry, Page, Master Page Response, New Connection Poll, and Active ACL (DM1/DH1/DH3 + ARQ + E0 + AFH),
 * bridging HCI Classic + Vendor 0xFC31 ('BRC6') to the ESP32-P4 host.
 */
#pragma once

#include "br_air.h"
#include "br_crypto.h"
#include "br_hop.h"
#include "br_platform.h"
#include "br_proto.h"
#include "softbr_features.h" /* and with it softbr_memory.h: BR_ACL_TX_CREDITS */

#ifdef __cplusplus
extern "C" {
#endif

#define BR_MAX_INQ_CACHE    24u
#define BR_LMP_TX_QUEUE     8u
#ifndef BR_ACL_TX_CREDITS
#define BR_ACL_TX_CREDITS   12u /* packets the engine holds for the link, 678 bytes each */
#endif
#define BR_ACL_SDU_MAX      672u
#define BR_ACL_RX_REASM_MAX 1024u

typedef enum {
	BR_STATE_IDLE = 0,
	BR_STATE_INQUIRY,
	BR_STATE_PAGE,
	BR_STATE_PAGE_MASTER_RSP,
	BR_STATE_NEW_CONN_POLL,
	BR_STATE_CONNECTED,
} br_state_t;

typedef struct {
	uint32_t slots_tx;
	uint32_t slots_rx;
	uint32_t slots_skipped;
	uint32_t rx_sync_ok;
	uint32_t rx_hec_ok;
	uint32_t rx_hec_err;
	uint32_t rx_crc_ok;
	uint32_t rx_crc_err;
	uint32_t tx_acks;
	uint32_t tx_naks;
	uint32_t tx_retrans;
	uint32_t lmp_tx_cnt;
	uint32_t lmp_rx_cnt;
	uint32_t acl_sdu_tx;
	uint32_t acl_sdu_rx;
	uint32_t pairs_lost;        /* TX+RX pairs whose RX report never came and the timer gave them up */
} br_diag_stats_t;

typedef struct {
	br_tx_mode_t tx_mode;
	bool         gauss_bt05;
	uint8_t      dh3_max_bytes;     /* 27..183 (default BR_DEFAULT_DH3_CAP; <=27 forces DH1-only) */
	uint8_t      poll_interval_slots; /* Keepalive POLL spacing in slots (default 24 = 15 ms) */
	bool         prefer_fec_dm;     /* Force DM1/DM3 2/3-FEC when link has high NAK rate */
	bool         id_ends_with_sync; /* ID packets end with the sync word (br_air_build_id_tx); bench comparison */
	bool         blind_poll;        /* Local change: after one FHS without an ack, POLL the new connection anyway */
	bool         fast_fhs;          /* Local change: short page-answer RX windows so the first FHS can go at N=1 */
	uint16_t     fast_win_us;       /* Local change: their length after the slot boundary (default 250) */
	bool         spec_fhs;          /* Local change: queue the N=1 FHS (and its ack window) with every page ID */
	bool         page_ahead;        /* Local change (M2): queue the next page ID before this one's report is back */
	bool         spec_adaptive;     /* Local change: with spec_fhs off, turn it on for the rest of a page attempt once
	                                 * the device answered an ID but took no FHS at N >= 2 (an N=1-only device) */
	bool         ks_ahead;          /* Local change (M1): compute the next packet's E0 keystream while the pair before
	                                 * is on the air (default on) */
	bool         fast_pick;         /* Local change (M3): with ks_ahead, send at the earliest slot a build with its
	                                 * keystream ready can make, and compute the next keystream for that distance
	                                 * (default on) */
} br_knobs_t;

typedef struct br_engine br_engine_t;

/* What the peripheral role met on the way. */
typedef struct {
	uint32_t ids_heard;       /* page IDs heard in page scan */
	uint32_t ids_answered;
	uint32_t answers_late;    /* an ID heard whose answer the radio could not send in time */
	uint32_t inq_heard;
	uint32_t inq_answered;
	uint32_t fhs_heard;
	uint32_t links;
	uint32_t exchanges;       /* RX slots of the connection */
	uint32_t heard;           /* packets of the central for us */
	uint32_t replies;
	uint32_t replies_data;
	uint32_t replies_late;    /* a packet for us whose answer slot could not be used */
	uint32_t replies_skipped; /* the radio did not send an answer it was given */
	uint32_t reports_lost;
	uint32_t mode_switches;   /* between RX slots for 1-slot and for 3-slot packets */
	uint32_t slot_steps[2];   /* local change: the slot listened in after a 1-slot [0] or 3-slot [1] answer of ours, moved */
	uint32_t heard_3slot;     /* of heard: 3-slot packets, with a good CRC */
	uint32_t replies_3slot;   /* answers after them */
	uint32_t build_us;        /* time it takes to build a slot's answers, now */
	int32_t  t_min_us;        /* arrival of the central's packets against the expected time */
	int32_t  t_max_us;
	/* local change: exchanges and packets heard by the central slot's place in a pair of them (clock bit 2), and the
	 * longest run of exchanges without a packet of the central; phase steps taken after an empty window */
	uint32_t win_half[2];
	uint32_t heard_half[2];
	uint32_t miss_run_max;
	uint32_t phase_steps;
	/* local change: central slots from one exchange to the next, after one that heard a packet and after one that did
	 * not, and between two packets heard in a row (1 to 7, 8 = 8 or more) */
	uint32_t gap_heard[8];
	uint32_t gap_miss[8];
	uint32_t gap_pkts[8];
	/* local change: extended inquiry responses queued behind an FHS, and those the radio refused */
	uint32_t eir_sent;
	uint32_t eir_refused;
	/* key streams made once the header had said that a payload comes: by the task while the packet came in, and by the
	 * interrupt at its end because the task had not got to it */
	uint32_t more_task;
	uint32_t more_isr;
	uint32_t presumed; /* local change: packets of ours that count as delivered without an acknowledgement (br_slave.c) */
} br_slave_diag_t;

/* Allocate/initialize inside caller-provided storage (zero heap inside engine). */
size_t br_engine_storage_size(void);
br_engine_t *br_engine_init(void *storage, size_t storage_bytes,
		const br_platform_ops_t *ops, const uint8_t seed_mac[6]);
void br_engine_reset(br_engine_t *eng);

/* Radio callbacks (invoked from LL task / simulator event loop when scheduled slots finish). */
void br_engine_on_tx_done(br_engine_t *eng, uint32_t slot_tag, bool skipped);
void br_engine_on_rx_done(br_engine_t *eng, uint32_t slot_tag, const br_radio_rx_ind_t *ind);
void br_engine_on_timer(br_engine_t *eng);

/* Peripheral role: called by the platform at the end of an RX slot queued with schedule_rx_reply, from the radio
 * interrupt. Returns the packet to send at its anchor_us, or NULL for none. Touches nothing the task uses meanwhile;
 * the platform reports the slot with br_engine_on_rx_done afterwards as usual (and the answer with
 * br_engine_on_tx_done, its slot_tag set). */
const br_radio_tx_req_t *br_engine_pick_reply(br_engine_t *eng, uint32_t rx_tag, const br_radio_rx_ind_t *ind);
/* Peripheral role: from the radio interrupt, after br_engine_peek or br_engine_reply_guess: the packet that is coming in
 * needs a key stream. Then br_engine_rx_more is to be called soon from the radio's task and makes it. Otherwise
 * br_engine_pick_reply does, which takes up to 200 us in the interrupt. */
bool br_engine_rx_wants(const br_engine_t *eng);
void br_engine_rx_more(br_engine_t *eng);
/* Local change: from the radio interrupt, before br_engine_pick_reply or instead of it: what the bytes received so far
 * say about a packet of the central. 0: nothing for us (yet). Else its length in slots (1, 3, 5), with
 * BR_PEEK_ANSWER when br_engine_pick_reply will return an answer, one slot after the packet's last. Needs the header
 * only and changes nothing. */
#define BR_PEEK_ANSWER 0x80u
uint8_t br_engine_peek(br_engine_t *eng, uint32_t rx_tag, const br_radio_rx_ind_t *ind);
/* Local change, ESP32-C3 port: the answer to a packet whose header has come, as far as it is known then: its channel,
 * its time (one slot after the packet's last, from the packet's own start), and the packet br_engine_pick_reply will
 * pick (the data, the next one or a NULL, from the header's ARQN and FLOW), so its length too. A radio that has to
 * queue the answer before the packet is in uses it as a stand-in; br_engine_pick_reply sets the ARQN once the CRC is
 * known (and can still pick another packet when the radio reported the last answer in between). Also for the central's
 * FHS. NULL: no answer. Changes nothing but the header of the packet returned, which carries ARQN NAK until the pick. */
const br_radio_tx_req_t *br_engine_reply_guess(br_engine_t *eng, uint32_t rx_tag, const br_radio_rx_ind_t *ind,
                                               uint8_t *slots);
void br_engine_get_slave_diag(const br_engine_t *eng, br_slave_diag_t *out);

/* Local change: role switch (BR_VS_SLOT_OFFSET, BR_VS_SWITCH_REQ, BR_VS_ROLE_SWITCH). */
typedef struct {
	uint16_t armed;      /* switches agreed */
	uint16_t done;       /* finished, roles exchanged */
	uint16_t failed;     /* back to the old piconet */
	uint16_t fhs_tx;     /* FHS packets of the new central queued */
	uint16_t fhs_rx;     /* FHS packets heard by the new peripheral */
	uint16_t polls;      /* POLLs of the new central on the new piconet */
	uint8_t  last_k;     /* the FHS slot the last switch got through in */
	uint8_t  last_role;  /* after the last switch or fallback: 0 central, 1 peripheral */
} br_switch_diag_t;
void br_engine_get_switch_diag(const br_engine_t *eng, br_switch_diag_t *out);
/* Local change, voice: the synchronous link (BR_VS_SCO_ADD), both roles. An instance is one period of Tsco slots. */
typedef struct {
	uint8_t  on;          /* reserved slots in use */
	uint8_t  esco;
	uint8_t  t_slots;
	uint8_t  w_slots;
	uint32_t instances;   /* instances whose packet went to the host (one each, good or lost) */
	uint32_t rx_ok;       /* of them with a good packet of the peer */
	uint32_t rx_window;   /* of rx_ok: got in the retransmission window only */
	uint32_t rx_bad;      /* a packet heard, but its CRC failed (eSCO) */
	uint32_t rx_none;     /* nothing heard */
	uint32_t tx;          /* our packets on the air, retransmissions included */
	uint32_t tx_retx;     /* retransmissions in the window */
	uint32_t tx_acked;    /* eSCO: instances whose packet the peer acknowledged */
	uint32_t win_skipped; /* windows not used, to leave the radio's pool to an ACL pair */
	uint32_t missed;      /* instances whose slots could not be queued in time */
	uint32_t underruns;   /* packets sent with the idle byte: the host had given nothing */
	uint32_t overruns;    /* bytes of the host dropped: the queue was full */
	uint32_t dup;         /* packets of the peer taken again in the window and dropped */
	uint32_t yielded;     /* central, a radio with rx_holds_next_slot: instances given to the ACL (their packets lost) */
	uint32_t miss_late;   /* of missed: its first slot was nearer than the radio's lead when it was its turn */
	uint32_t miss_busy;   /* of missed: an ACL pair or exchange already queued sat on it */
	uint32_t miss_refused; /* of missed: built too late, or the radio refused the items */
	uint32_t lead_us;     /* peripheral: the lead its last instance was queued with (radio, margin, build) */
	uint32_t refusals;    /* peripheral: an instance's items refused by the radio, tried again later */
	/* local change (voice2): where the ACL goes next to voice. Central: pairs queued in the first and the second free
	 * central slot of an instance; peripheral: exchanges armed there and packets of the central heard there */
	uint32_t acl_first;
	uint32_t acl_second;
	uint32_t acl_heard_first;
	uint32_t acl_heard_second;
	uint8_t  test_acl_second; /* BR_SCO_FLAG_ACL_SECOND is on */
	uint32_t yield_tx;    /* of yielded: our packet still went out in it (only the peer's is lost) */
} br_sco_diag_t;
void br_engine_get_sco_diag(const br_engine_t *eng, br_sco_diag_t *out);

/* Class of device in our FHS packets (HCI_Write_Class_of_Device does the same). */
void br_engine_set_cod(br_engine_t *eng, uint32_t cod);

/* Host-to-Controller H4 filter:
 * Returns true if `h4[0..len-1]` belongs to Soft-BR (consumed by br_engine),
 * or false if it belongs to stock BLE / CIS and must be passed through! */
bool br_engine_hci_from_host(br_engine_t *eng, const uint8_t *h4, uint16_t len);

/* Inspection helpers for tests/diagnostics. */
br_state_t br_engine_get_state(const br_engine_t *eng);
void br_engine_get_bdaddr(const br_engine_t *eng, uint8_t out_bdaddr[6]);
uint32_t br_engine_get_clk(const br_engine_t *eng);
void br_engine_get_stats(const br_engine_t *eng, br_diag_stats_t *out);

/* How far the page handshakes got since the engine was created (bench trace; not part of br_diag_stats_t, whose
 * layout the host reads). */
typedef struct {
	uint16_t id_answers; /* ID answers to a page that started the master response */
	uint16_t fhs_tx;     /* FHS packets queued in the master response */
	uint16_t fhs_acks;   /* second ID answers: the device took the FHS */
	uint16_t polls_tx;   /* first POLL packets queued on the new connection */
	/* Local change: when the answers arrived against the RX anchor we asked for (rx_timestamp_us - anchor, us), since
	 * br_engine_reset_page_timing. Both are ID packets the device sends 625 us after ours, so a difference between
	 * the two means our FHS goes on air offset from our page ID. */
	uint16_t t_id_n, t_ack_n;
	int16_t  t_id_min, t_id_max, t_ack_min, t_ack_max;
	int32_t  t_id_sum, t_ack_sum;
	/* Local change: FHS-ack windows where the radio matched a sync word but no valid ID decoded; blind POLL rounds
	 * (knob blind_poll) and those the device answered, i.e. it had taken an FHS whose ack we did not hear. */
	uint16_t rsp_sync_bad, blind_tries, blind_hits;
	/* Local change: first FHS after each answer: how many, sum of their N (frames after the answered ID), how many at
	 * N=1 (the next master slot, where the spec puts it; with the 500 us RX floor it was always later). */
	uint16_t fhs_first_cnt, fhs_first_nsum, fhs_first_n1;
	/* Local change, speculative FHS: N=1 FHS queued with a page ID, refused by the scheduler, reported skipped by the
	 * radio (never went on air), and acked (connection set up through it). */
	uint16_t spec_tx, spec_refused, spec_tx_skipped, spec_hits;
	/* Local change: speculative hits with no ID answer heard before them, those whose blind POLL round went
	 * unanswered (a page-scanning device took the FHS for an ID), and page attempts that went on without the
	 * speculative FHS after BR_SPEC_ALIAS_LIMIT such rounds. */
	uint16_t spec_unconfirmed, spec_alias_fails, spec_suspended;
	/* Local change (M2): page IDs queued a frame ahead, refused by the radio, and answered */
	uint16_t ahead_tx, ahead_refused, ahead_answers;
	/* Local change: page attempts that turned the speculative FHS on (spec_adaptive) */
	uint16_t spec_learned;
} br_page_progress_t;
void br_engine_reset_page_timing(br_engine_t *eng);
void br_engine_get_page_progress(const br_engine_t *eng, br_page_progress_t *out);

/* Local change: the radio knobs from the console, for comparing devices on the bench. Refused (false) unless the
 * engine is idle; the Gaussian scale is applied at the next page (HCI_Create_Connection), as with BR_VS_SET_KNOBS. */
bool br_engine_set_tx_knobs(br_engine_t *eng, br_tx_mode_t tx_mode, bool gauss_bt05, bool id_ends_with_sync,
		bool blind_poll);
void br_engine_get_knobs(const br_engine_t *eng, br_knobs_t *out);
/* Local change: the fast FHS knob alone (refused unless idle). */
bool br_engine_set_fast_fhs(br_engine_t *eng, bool on);
/* Local change: page-answer window length with fast FHS, 60..499 us after the slot boundary (refused unless idle). */
bool br_engine_set_fast_win(br_engine_t *eng, uint16_t win_us);
/* Local change: speculative FHS (refused unless idle). With it on, page-answer windows use fast_win_us, at least 250. */
bool br_engine_set_spec_fhs(br_engine_t *eng, bool on);
/* Local change (M2): queue the next page ID one frame ahead when the current one has no speculative FHS after it,
 * so the ID rate doesn't wait for each report (default on). Idle only. */
bool br_engine_set_page_ahead(br_engine_t *eng, bool on);
/* Local change: start each page attempt without the speculative FHS and turn it on once the device shows it takes an
 * FHS only at N=1 (default off; meaningful with br_engine_set_spec_fhs(eng, false)). Idle only. */
bool br_engine_set_spec_adaptive(br_engine_t *eng, bool on);
/* Local change (M1): E0 keystream of the next ACL packet computed ahead (default on). Any state. */
void br_engine_set_ks_ahead(br_engine_t *eng, bool on);
/* Local change (M3): see br_knobs_t.fast_pick (default on). Any state. */
void br_engine_set_fast_pick(br_engine_t *eng, bool on);

/* Local change (M3): ACL pairs with something to send, by the slots between the answer before and their packet (1,
 * 3, 5, 7, 9 or more; a 3-slot packet sent 5 slots after the answer makes an 8-slot exchange), and the build allowance
 * and number of picks made with the keystream ready. Counts stop at 65535. BR_VS_GET_DIAG returns them after
 * br_link_diag_t, 16-bit values low byte first. */
typedef struct {
	uint16_t gap_slots[5];
	uint16_t fast_allowance_us;
	uint16_t fast_picks;
} br_turnaround_t;
void br_engine_get_turnaround(const br_engine_t *eng, br_turnaround_t *out);

/* How long the engine's packets take to build on this platform, from picking the slot to handing the pair over
 * (bench trace; not part of br_diag_stats_t). */
typedef struct {
	uint16_t late_pairs;  /* pairs that were ready too late for their slot and were not handed over */
	uint16_t longest_us;  /* longest build so far */
	uint16_t allowance_us; /* what the engine currently allows for a build when it picks a slot */
	/* Local change (M1, knob ks_ahead): encrypted packets that went out with the E0 keystream computed while the pair
	 * before was on the air, and those whose slot was not the one predicted (keystream computed in the build) */
	uint16_t ks_hits;
	uint16_t ks_misses;
} br_build_times_t;
void br_engine_get_build_times(const br_engine_t *eng, br_build_times_t *out);

/* How the engine sends data on the link, and what it has seen on the way there (not part of br_diag_stats_t).
 * BR_VS_GET_DIAG returns the same values after the build times, in this order, 16-bit values low byte first. */
typedef struct {
	uint8_t  tx_max_slots;   /* longest ACL packet the peer allows, in slots */
	uint8_t  tx_size_level;  /* 0 what the peer allows, 1 one slot, 2 one short slot */
	uint8_t  tx_flushes;     /* frames started again in smaller packets */
	uint8_t  size_strikes;   /* times a packet size went unanswered twice while the peer was there */
	uint16_t probes;         /* POLLs sent to find out whether the peer is there at all */
	uint16_t pairs_refused;  /* pairs the platform did not take */
	uint16_t silent_run_max; /* longest run of pairs on the air with no answer (BR_VS_GET_DIAG starts it again) */
} br_link_diag_t;
void br_engine_get_link_diag(const br_engine_t *eng, br_link_diag_t *out);

/* A stretch in which the peer answered nothing: BR_GAP_MIN_PAIRS or more pairs on the air in a row. Sound trial 11
 * had one of 9 to 20 pairs in every second; when they start and how long they last says where they come from. */
#define BR_GAP_MIN_PAIRS 3u
#define BR_GAP_LOG       16u
typedef struct {
	uint32_t start_us; /* the last answer before the gap, on the platform's clock */
	uint16_t len_100us; /* from that answer to the next one, in units of 100 us */
	uint16_t pairs;    /* pairs on the air in between that got no answer */
} br_gap_t;
/* Copies out the gaps recorded since the last call (at most BR_GAP_LOG), forgets them, and returns their number;
 * *missed is the number of further gaps there was no room for. */
uint8_t br_engine_take_gaps(br_engine_t *eng, br_gap_t out[BR_GAP_LOG], uint16_t *missed);

/* Pairs on the air and pairs answered, per RF channel (0..78), since the connection began. Both counts of a
 * channel are halved when one reaches 255, so their ratio stays. */
#define BR_NUM_CHANNELS 79u
void br_engine_get_chan_stats(const br_engine_t *eng, uint8_t tried[BR_NUM_CHANNELS], uint8_t heard[BR_NUM_CHANNELS]);

#ifdef __cplusplus
}
#endif
