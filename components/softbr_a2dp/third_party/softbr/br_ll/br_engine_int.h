/* SPDX-License-Identifier: AGPL-3.0-or-later AND MIT */
/* Additional permission under AGPL section 7: see ADDITIONAL-PERMISSION.md */
/*
 * Private to br_engine.c (link controller, central role) and br_slave.c (peripheral role): the engine's state.
 */
#pragma once

#include "br_aes.h"
#include "br_air.h"
#include "br_crypto.h"
#include "br_engine.h"
#include "br_fast.h"
#include "br_hop.h"
#include "br_proto.h"
#include "softbr_features.h"

/* Opaque slot_tag encoding: [31:28] = phase, [27:0] = master clk at slot start */
#define TAG_MAKE(phase, clk28) ((((uint32_t)(phase) & 0x0Fu) << 28) | ((uint32_t)(clk28) & 0x0FFFFFFFu))
#define TAG_PHASE(tag)         (((uint32_t)(tag) >> 28) & 0x0Fu)
#define TAG_CLK(tag)           ((uint32_t)(tag) & 0x0FFFFFFFu)

enum {
	PHASE_INQ          = 1,
	PHASE_PAGE         = 2,
	PHASE_PAGE_RSP     = 3,
	PHASE_NEW_CONN     = 4,
	PHASE_ACL          = 5,
	PHASE_INQ_EIR      = 6,
	PHASE_SCAN         = 8,  /* peripheral role: a scan window; the rest of the tag is a counter */
	PHASE_XCHG         = 9,  /* peripheral role: the receive slot of an exchange */
	PHASE_REPLY        = 10, /* peripheral role: its answer */
	PHASE_EIR          = 11,
	PHASE_RS           = 12, /* local change: the new central's pairs of a role switch (FHS, then POLL) */
	PHASE_SCO          = 13, /* local change, voice: the reserved slots of an instance (both roles) */
	PHASE_SCO_WIN      = 14, /* local change, voice: its eSCO retransmission window */
};

typedef struct {
	bool    used;
	bool    eir;        /* local change: its extended inquiry response is in */
	uint8_t bd_addr[6];
} inq_seen_t;

/* Local change: extended inquiry response (Vol 2 Part B 8.4.3): one ACL packet 1250 us after the start of the FHS, on
 * its channel. HCI has 240 bytes of data; ours go out in up to 3 slots, so a DH3's 183 at most (a DM3's 121). */
#define BR_EIR_DATA     240u
#define BR_EIR_TX_MAX   183u
#define BR_EIR_AFTER_US 1250u
#define BR_EIR_WIN_US   1800u
#define BR_EIR_LEAD_US  600u /* from the report of an FHS to a window for the packet behind it, about; a radio that
                              * needs more gets the window with each ID (eir_ahead) */

typedef struct {
	uint8_t len;
	uint8_t data[BR_MAX_DM1_BYTES];
} lmp_pdu_t;

typedef struct {
	bool     in_use;
	uint16_t len;
	uint16_t offset;
	uint8_t  data[BR_ACL_SDU_MAX];
} acl_sdu_slot_t;

typedef struct {
	const uint8_t *kc_prime;
	const uint8_t *master_bdaddr;
	uint32_t       clk;
	const uint8_t *ks;     /* Local change (M1): keystream for clk computed beforehand, or NULL */
	size_t         ks_len;
} e0_cb_ctx_t;

/* Local change (M1): payload header + DH3 payload (183) + CRC, rounded up */
#define BR_KS_BYTES 192u

/* ==== Peripheral role (br_slave.c) ==== */

enum {
	SL_OFF = 0,
	SL_SCAN,       /* page scan and inquiry scan by turns */
	SL_WAIT_FHS,   /* a page ID was answered: the central's FHS comes in one of the next central slots */
	SL_NEW_CONN,   /* the FHS was acknowledged: waiting for the first packet of the connection */
	SL_LINK,       /* connected */
};

enum {
	PK_NONE = 0,
	PK_PAGE,
	PK_INQ,
	PK_FHS,
	PK_LINK,
};

enum {
	XK_SCAN = 0,
	XK_FHS,
	XK_LINK,
};

/* The packet after the one in flight, built before that one is acknowledged (br_i_peek_next_acl) so that the
 * answer to the acknowledgement can carry it. */
typedef struct {
	bool     valid;
	bool     is_lmp;
	bool     is_l2cap;
	bool     is_enc_req;
	bool     encrypt;
	uint8_t  type;
	uint8_t  seqn;
	uint8_t  sdu_idx;     /* L2CAP: the acl_q slot the chunk comes from, and where in it */
	uint16_t sdu_offset;
	uint16_t chunk;
	uint16_t body_len;
	uint8_t  body[240];
} br_next_pkt_t;

/* The packet of the central that one RX slot waits for, the answers built for it beforehand, and what the radio
 * interrupt (br_engine_pick_reply) found. The task fills it in before the slot and reads it after; in between it
 * belongs to the interrupt. */
typedef struct {
	volatile bool armed;
	volatile bool picked;
	bool     rx_enc;          /* local change: XK_LINK, prepared for an encrypted packet (`fast`); the host may turn
	                           * encryption on or off while it is armed */
	uint8_t  kind;            /* XK_* */
	bool     scan_inquiry;    /* XK_SCAN: an inquiry scan window (else page scan) */
	uint32_t rx_tag;
	uint32_t clk;             /* XK_LINK: central clock of the RX slot */
	uint32_t expect_us;
	uint32_t deadline_us;     /* past this the report is taken as lost */
	uint32_t sw_hi;           /* upper half of the access code listened for */
	bool     has_data;        /* reply[n][0] holds a data packet */
	bool     light;           /* local change: ... that was not built this time: the answer is a NULL (sl_link_arm) */
	bool     after;           /* local change: a window placed by slot_after: */
	uint8_t  after_step;      /* the central slots it is after the first one ... */
	uint8_t  after_soonest;   /* ... and the least it could have been */
	bool     presume;         /* local change: our packet counts as delivered whatever ARQN says (sl_link_arm) */
	bool     after_retry;     /* ... an earlier slot, or the usual rule, tried again */
	bool     data_is_l2cap;
	bool     reply_ok[2];     /* the answers after a 1-slot and after a 3-slot packet are built */
	uint32_t reply_white[2];  /* whitening of their headers */
	br_pkt_hdr_t data_hdr;
	br_radio_tx_req_t reply[2][3]; /* [after 1 slot, after 3 slots][data, NULL, next]; scanning and FHS use [0][0] */
	bool     has_next;        /* reply[n][2] holds the packet after the data packet, for when the central acks it */
	br_next_pkt_t next;
	br_pkt_hdr_t next_hdr;
	br_fast_rx_t fast;
	br_fast_rx_t fast_plain;  /* while encryption is starting: the central may still send in clear */
	bool     try_plain;
	uint8_t  mask_first;      /* the bytes that fast's mask covered from the start: 0, or SL_KS_FIRST and key_state is the */
	uint8_t  mask_to;         /* state after them. What it has to cover for a 3-slot packet, 0: no more. The key stream for
	                           * that is made once the header says that a payload comes (sl_mask_more) */
	br_e0_t  key_state;
	uint8_t  kc_prime[16];
	/* written from the interrupt */
	volatile uint8_t want;    /* ... and it does: this many bytes */
	volatile bool replied;
	volatile bool replied_data;
	volatile bool first_tx;   /* the data packet went out for the first time */
	volatile bool acked;      /* the central acknowledged our data packet */
	volatile bool late;       /* a packet for us whose answer slot could not be used */
	volatile bool nak;        /* the central refused our data packet, which it had had */
	volatile bool sent_next;  /* the answer carried the next packet: the data packet was acknowledged */
	volatile bool plain;      /* the central's packet was in clear although we decrypt */
	volatile uint8_t replied_type;
	uint32_t reply_tag;
	br_fast_res_t res;
	uint8_t  body[BR_FAST_BODY_MAX];
} br_xchg_t;

/* Longest packet a slot takes, in bytes after the modem's length byte (C6 framing: the first byte after the access
 * address is sync word bits 32..39, then its length byte, then the rest of the sync word, trailer, header and
 * payload): a DH1/DM1 is 32 + 4 + 54 + 240 bits = 42 bytes, a DH3 32 + 4 + 54 + 1496 and a DM3 1500 = 199. */
#define BR_RX_LEN_1SLOT 40u
#define BR_RX_LEN_3SLOT 197u
/* Local change, Secure Connections: a DM1 and a DM3 with a MIC, up to the last bit of the payload (br_fast.c) */
#define BR_RX_LEN_1SLOT_MIC 46u
#define BR_RX_LEN_3SLOT_MIC 203u
/* Local change: how long the central keeps its windows for 3-slot packets after the peripheral's last multi-slot packet
 * (or after it allowed them). A radio whose reception lasts as long as the sync word's length byte says (the ESP32-C3
 * with the correlator one byte on) holds such a window to the end of a 3-slot packet whatever comes, and so loses a
 * slot after every 1-slot answer: a link whose peripheral sends nothing long goes back to short windows. */
#define BR_RX_LONG_HOLD_US 100000u
/* Local change: a central that has a queue of its own (music) waits less long, as every such window costs it time: until
 * this many 1-slot answers after a long packet that came, or after one that is still owed (the first of them finds a
 * short window: only its header is heard). One request of a headset longer than 27 bytes stopped the music for 0.1 s. */
#define BR_RX_LONG_CAME 1u
#define BR_RX_LONG_OWED 8u
/* Local change: how long the central goes on asking a peripheral that has sent data, at once instead of once in a POLL
 * interval. A peripheral that streams audio has a media packet every 17 to 41 ms (bitpool 35 to 10). With 10 ms here
 * each of them waited in it for the next POLL; its rate control took the wait for a full link and went down to bitpool
 * 10 (ESP32-C6 into ESP32-C3, 2026-12-18). */
#define BR_PEER_DATA_HOLD_US 50000u
/* Local change: LMP_detach (Core Spec Vol 2 Part C 4.1.2, with the usual Tpoll of 40 slots, 25 ms). Ours waits for its
 * acknowledgement, 6 Tpoll and some room; a peer's keeps the link up for our acknowledgement of it: 6 Tpoll as the
 * central, 3 Tpoll as the peripheral. */
#define BR_LMP_OP_DETACH      7u
#define BR_DETACH_NONE        0u
#define BR_DETACH_SENT        1u
#define BR_DETACH_ENDING      2u /* ours is acknowledged, or the peer's is in */
#define BR_LSTO_DEFAULT_US    5000000u /* local change: of a new link, until BR_VS_SET_LSTO */
#define BR_DETACH_ACK_US      200000u
#define BR_DETACH_CENTRAL_US  150000u
#define BR_DETACH_PERIPH_US   75000u

/* Local change: where the central's packet after one that we answered is looked for (sl_link_arm). */
typedef struct {
	uint8_t step;             /* central slots after the first one it could use; SL_AFTER_USUAL: the usual rule */
	uint8_t usual_step;       /* what that rule had when it was left */
	uint8_t score;            /* up with every packet heard there, down with every miss: at 0 the next slot is tried */
	uint8_t hits;             /* packets heard there since an earlier one was last tried again, */
	uint8_t every;            /* ... which is done after so many */
	uint8_t retry;            /* and that one, or SL_AFTER_USUAL */
} br_slot_after_t;

typedef struct {
	uint8_t  st;
	uint8_t  scan_enable;     /* HCI_Write_Scan_Enable: bit 0 inquiry scan, bit 1 page scan */
	uint32_t scan_swap_us;
	bool     scan_inquiry;    /* what the current turn is spent on */
	uint16_t scan_seq;
	uint8_t  scan_x;          /* X of the scan channel of the window in flight */
	bool     grid;            /* the central's slot grid is known from an ID whose answer could not go out */
	uint32_t grid_us;
	uint32_t grid_end_us;
	bool     grid_inquiry;
	uint8_t  inq_n;           /* N of the inquiry scan and response hops */
	bool     inq_waiting;     /* a random time after our last answer to an inquiry */
	uint32_t inq_wait_us;

	uint8_t  resp_x;          /* X of the scan channel the answered ID came on */
	uint32_t resp_us;         /* when that ID started */
	uint8_t  resp_n;          /* central slots since then */

	uint32_t pclk;            /* central clock at pclk_us, kept in step with what is received */
	uint32_t pclk_us;
#if SOFTBR_WITH_SNIFF
	int32_t  rate;            /* local change: how much slower the central's clock runs, 2^-24 (sl_rate) */
#endif
	uint32_t sync_us;         /* last packet of the central heard */
	uint32_t next_clk;
	uint32_t new_conn_end_us;
	bool     expect_long;     /* RX slots take 3-slot packets (and miss the answer slot of 1-slot ones) */
	uint8_t  arqn;            /* ARQN of our next answer; written from the interrupt */
	volatile bool data_sent;  /* the data packet in flight has been on the air */
	uint16_t build_us;        /* time from the start of an arm to the hand-over to the radio: the answers are built
	                           * in between, on top of the radio's lead (0 in the simulator without --p-build) */
	uint16_t light_us;        /* local change: the same for an exchange without its data packet (br_xchg_t.light) */
	bool     last_x_data;     /* local change: the last exchange sent it */
	bool     enc_tentative;   /* encryption started, but no encrypted payload of the central decoded yet */
	bool     enc_stop_tentative; /* local change: encryption stopped, but no clear payload of the central decoded yet */
	/* the answer the interrupt handed to the radio last, until the radio reports it */
	volatile uint32_t pend_tag;
	volatile bool pend_first;  /* it carried the data packet for the first time */
	volatile uint8_t pend_kind;  /* PK_*: what it answered */
	volatile uint32_t pend_id_us; /* scanning: when the ID it answered started */
	volatile uint32_t busy_until_us; /* that answer is on the air until then: no window before */
#if SOFTBR_WITH_EIR
	bool     eir_out;         /* ... and our extended inquiry response behind it */
#endif
	uint32_t miss_run;        /* local change: exchanges since the last packet of the central heard */
	uint32_t last_x_clk;      /* local change: the last exchange's clock, and whether it heard a packet */
	bool     last_x_heard;
	bool     last_x_valid;
	uint8_t  blind_n;         /* local change: times our packet went out and its acknowledgement could not be heard */
	bool     last_x_long;     /* local change: the last exchange sent a packet of ours of 3 slots */
	bool     skips;           /* local change: after an empty window it was too late for the next central slot */
	bool     refused;         /* local change: the radio refused the last window */
	uint32_t after_clk;       /* local change: the first central slot after the last exchange that heard a packet */
	uint32_t again_clk;       /* local change: where the central's packet comes again if it did not (sl_link_arm), */
	uint8_t  again_d;         /* ... clock ticks from one to the next, */
	uint8_t  again_n;         /* ... and so many still to wait for */
	br_slot_after_t slot_after[2]; /* local change: after a 1-slot [0] or 3-slot [1] answer of ours */
	uint8_t  tx_idle;         /* exchanges since we last had something to send, up to SL_TX_IDLE */
	uint8_t  short_idle;      /* ... since the last 1-slot packet with a payload, up to SL_SHORT_IDLE */
	uint8_t  ks_d[2];         /* local change: clock ticks from an exchange that heard nothing [0], or a packet [1], to
	                           * the one after it, as last time (sl_ks_ahead; 0: not known) */
	uint16_t load_n;          /* local change: BR_VS_GET_LOAD */
	uint16_t load_spare;
	uint8_t  coin;            /* local change: random bits for the phase step (sl_coin) */
	uint8_t  coin_n;

	br_slave_diag_t diag;
	br_xchg_t x;
} br_slave_t;

/* ==== Voice: SCO and eSCO in reserved slots (local change, br_sco.c) ==== */

/* An EV3 of 30 bytes in bytes after the modem's length byte: 16 + 4 + 54 + 240 + 16 bits. An HV3 is 40 like a DH1. */
#define BR_RX_LEN_EV3 42u
/* What the host gave and we have not sent yet. The host is paced by what it gets: one packet to the host for each
 * instance, good or lost, and the host answers each with one (softbr_voice). Four instances of the longest Tsco we
 * take (18 slots, 11.25 ms) of slack on top of that is 45 ms. */
#define BR_SCO_TXQ (4u * BR_SCO_PKT_BYTES)
/* Voice pairs (central) or exchanges (peripheral) queued at once: the reserved slots of an instance and its window,
 * or a window and the next instance. */
#define BR_SCO_FLIGHT 2u

typedef struct {
	bool     used;
	bool     window;      /* the retransmission window of an instance (else its reserved slots) */
	uint32_t clk;         /* central clock of the central's slot */
	uint32_t inst_clk;    /* the instance's reserved slot */
	uint32_t rx_tag;
	uint8_t  chan;        /* central: the RF channel of the pair, for the channel statistics */
	bool     tx_only;     /* central: our packet alone in an instance given to the ACL (no reception); tx_tag */
	uint32_t tx_tag;
	uint32_t deadline_us; /* past this its report is taken as lost */
	uint8_t  seqn;        /* of our packet in it */
	/* peripheral: the exchange, as br_xchg_t, for a voice slot of the central */
	volatile bool armed;
	volatile bool picked;
	volatile bool replied;
	volatile bool heard;     /* a packet of the central on the link's LT_ADDR */
	volatile bool got;       /* ... with a good payload (an HV3 always) */
	volatile bool acked;     /* eSCO: the central acknowledged our packet of the instance */
	uint32_t expect_us;
	br_fast_rx_t fast;
	uint32_t reply_white;
	br_radio_tx_req_t reply[2]; /* [our voice packet, NULL] */
	br_fast_res_t res;
	uint8_t  body[48];
} br_sco_item_t;

typedef struct {
	bool     on;
	bool     stop;           /* removed: nothing new is queued, what is queued runs out first */
	bool     acl_wants;      /* what the last fill was told, for the one after the ACL's turn */
	bool     esco;
	bool     init2;          /* timing control: initialization 2 (CLK27 inverted) */
	uint8_t  lt_addr;
	uint8_t  t_ticks;        /* Tsco, Dsco, Wesco in clock ticks (two a slot) */
	uint8_t  d_ticks;
	uint8_t  w_ticks;
	uint8_t  len;
	uint8_t  idle;
	/* the host's bytes */
	uint8_t  txq[BR_SCO_TXQ];
	uint16_t tx_head;
	uint16_t tx_count;
	/* queued slots */
	br_sco_item_t it[BR_SCO_FLIGHT];
	bool     last_valid;     /* last_clk: the central slot of the last item queued, last_win whether a window */
	uint32_t last_clk;
	bool     last_win;
	/* the instance being sent: its payload goes again in its window */
	uint32_t tx_inst;
	bool     tx_have;        /* tx_pay holds the host's packet for instance tx_inst */
	uint8_t  tx_pay[BR_SCO_PKT_BYTES];
	uint8_t  tx_seqn;
	bool     tx_acked;
	bool     tx_win_queued;  /* its window was queued (else it never will be) */
	/* the instance being received, until it goes to the host */
	bool     rx_open;
	uint32_t rx_inst;
	bool     rx_got;
	bool     rx_heard;
	bool     rx_bad;
	bool     rx_in_win;
	uint8_t  rx_pay[BR_SCO_PKT_BYTES];
	/* instances never queued (missed, or given to the ACL), to the host after those before them still in flight */
	uint8_t  lost_n;
	uint32_t lost_clk[BR_SCO_FLIGHT];
	/* central, a radio with rx_holds_next_slot (br_radio_caps_t): the instance given to the ACL, and the instances
	 * since the last one given */
	bool     yield_on;
	uint32_t yield_clk;
	uint32_t yield_last;     /* the last instance given with it (yield_clk, or the next one with acl_second) */
	uint16_t since_yield;
	uint16_t quiet;          /* local change: instances in a row in which the voice link was not heard (SCO_QUIET) */
	bool     acl_second;     /* BR_SCO_FLAG_ACL_SECOND (a test): the ACL in the second free central slot */
	/* peripheral, written from the interrupt: whether the reserved slot of instance isr_inst brought a good packet */
	volatile uint32_t isr_inst;
	volatile bool     isr_got;
	/* peripheral: how long after the end of an exchange's answer slot its report comes (fades), for the choice of an
	 * ACL slot that ends in time for the next voice slot */
	uint16_t turn_us;
	br_sco_diag_t diag;
} br_sco_t;

/* ==== Role switch (Core Spec Vol 2 Part B 8.6.5, Part C 4.4.2; local change) ==== */

enum {
	RS_NONE = 0,
	RS_ARMED,  /* agreed: the old piconet goes on until the instant */
	RS_TDD,    /* past the instant: the new central sends its FHS on the old piconet's channel and timing of its own */
	RS_NEW,    /* the FHS was acknowledged: the new central polls on the new piconet until the new peripheral answers */
};

/* A role switch is over after newconnectionTO (32 slots) in each of its two phases without progress; both sides
 * then go back to the old piconet. */
#define BR_RS_TIMEOUT_US   (32u * BR_SLOT_US)
/* Old traffic stops this many clock ticks before the instant: a 3-slot packet and a 3-slot answer. */
#define BR_RS_QUIET_TICKS  12u
/* LMP_switch_req: the instant this far ahead (320 slots, 200 ms), as for LMP_set_afh. */
#ifndef BR_RS_INSTANT_TICKS /* local change: with SL_BLIND_SENDS (br_slave.c) each PDU takes several sends: 4800 (1.5 s) then */
#define BR_RS_INSTANT_TICKS 640u
#endif

typedef struct {
	uint8_t  phase;          /* RS_* */
	bool     to_central;     /* this side was the peripheral and becomes the central */
	bool     offset_ok;      /* offset_us is ours, sent in LMP_slot_offset (as the peripheral) */
	bool     req_pending;    /* our LMP_switch_req went out with req_instant */
	uint32_t req_instant;
	uint32_t instant;        /* old piconet clock of the TDD switch (a central slot) */
	uint16_t offset_us;      /* from the start of the old central's TX slot to the new central's (0..1249) */
	uint32_t t0_us;          /* local time of the new central's first slot at or after the instant */
	uint32_t end_us;         /* newconnectionTO of the phase in flight */
	uint8_t  k;              /* the FHS slot in flight: k slots of the new central after t0_us */
	uint32_t c0;             /* the new central's clock at t0_us (new central only) */
	uint8_t  old_lt_addr;
	uint8_t  new_lt_addr;
	bool     old_afh_pending;
	uint32_t old_afh_instant;
	bool     old_afh_enable;
	uint8_t  old_afh_map[10];
	br_afh_state_t old_afh;
	br_switch_diag_t diag;
} br_rs_t;

/* Local change: Sniff mode (Core Spec Vol 2 Part B 8.7). The two devices meet at anchor points; from there the
 * peripheral listens to `attempt` slots of the central, and to `timeout` more after each packet with data. */
enum { SNIFF_OFF = 0, SNIFF_TRANSITION, SNIFF_ON };
#if SOFTBR_WITH_SNIFF
typedef struct {
	uint8_t  mode;       /* SNIFF_* */
	uint8_t  next;       /* due: the mode once everything in the LMP queue is acknowledged */
	bool     due;
	bool     met;        /* this window's packet was answered, without data */
	uint32_t t;          /* clock ticks from one anchor point to the next */
	uint32_t attempt;    /* clock ticks, 4 for a slot of the central */
	uint32_t timeout;
	uint32_t anchor;     /* where the window in hand began, or the first one will */
	uint32_t until;      /* where it ends */
} br_sniff_t;
#endif

/* Local change, Secure Connections: AES-CCM on the link (Core Spec Vol 2 Part H 9). Which key is in use and whether is with
 * enc_rx_on and enc_tx_on, as for E0; `on` says that it is one for AES. */
#if SOFTBR_WITH_SECURE_CONNECTIONS
#define BR_CCM_MIC_FAILS 3u /* "The third authentication failure shall initiate an encryption key refresh", the next ends the link */
typedef struct {
	bool     on;
	bool     sealed;      /* the ACL packet in flight has been sent encrypted: its acknowledgement counts */
	bool     day_on;
	uint8_t  mic_fails;   /* with this key */
	uint8_t  missed;      /* the peripheral: packets acknowledged by their CRC whose MIC was wrong, since the last good one */
	br_aes_t key;
	uint8_t  iv[8];
	uint64_t tx_count;    /* payloads of ours acknowledged, and of the peer accepted, since encryption is on */
	uint64_t rx_count;
	uint16_t day;         /* voice: how often the central's clock has come round, as of clock day_clk */
	uint32_t day_clk;
	uint32_t heard_us;    /* the last payload with a good MIC */
} br_ccm_t;
#endif

struct br_engine {
	br_platform_ops_t ops;
	br_state_t        state;
	bool              is_slave;         /* CONNECTED as the peripheral of the piconet */
	uint32_t          cod;              /* class of device in our FHS packets */
	uint8_t           rx_slots_allowed; /* longest packet a peripheral may send us, in slots (we told it with LMP_max_slot) */
	uint32_t          rx_long_us;       /* Local change: the peripheral's last multi-slot packet (BR_RX_LONG_HOLD_US) */
	uint8_t           rx_long_left;     /* Local change: 1-slot answers until the windows are short again (BR_RX_LONG_CAME) */

	/* Local Master identity */
	uint8_t  local_bdaddr[6];
	uint32_t local_lap;
	uint8_t  local_uap;
	uint16_t local_nap;
	uint32_t local_ulap;
	uint64_t local_cac_sw;

	/* Master 28-bit piconet clock (steps by 4 every 1250 us) */
	uint32_t clk_ref;
	uint32_t clk_ref_us;
	uint32_t next_sched_clk;
	bool     pair_in_flight;
	uint32_t pair_rx_tag;       /* slot_tag of the RX slot that ends the pair in flight */
	uint32_t pair_deadline_us;  /* past this the pair is given up (br_engine_on_timer) */

	/* Runtime knobs & diagnostics */
	br_knobs_t      knobs;
	br_diag_stats_t stats;

	/* Inquiry state */
	uint32_t   inq_lap;
	uint32_t   inq_ulap;
	uint64_t   inq_sw;
	uint32_t   inq_end_us;
	uint8_t    inq_max_rsp;
	uint8_t    inq_rsp_cnt;
	uint16_t   inq_ids;           /* IDs sent in this inquiry: the frequency of the next (inq_place) */
	uint8_t    inq_last_x;
#if SOFTBR_WITH_EIR && SOFTBR_WITH_SCAN
	/* Local change: extended inquiry responses; what the FHS before the one we wait for said */
	uint8_t    inq_mode;          /* HCI_Write_Inquiry_Mode */
	bool       eir_wait;
	bool       eir_ahead;         /* the radio needs its window queued with the ID, before the FHS is heard */
	bool       eir_missed;        /* the last window asked for after an FHS was refused */
	uint32_t   eir_queued;        /* slot_tag of the window queued that way last, 0: none */
	uint8_t    eir_seed;
	int8_t     eir_rssi;
	uint32_t   eir_clk;
	br_fhs_t   eir_fhs;
#endif
#if SOFTBR_WITH_EIR && SOFTBR_WITH_INCOMING
	uint8_t    eir_len;           /* ours, HCI_Write_Extended_Inquiry_Response; 0: none */
	uint8_t    eir_type;
	uint8_t    eir_data[BR_EIR_TX_MAX];
#endif
	inq_seen_t inq_seen[BR_MAX_INQ_CACHE];

	/* Page / Connection setup state */
	uint8_t    peer_bdaddr[6];
	uint32_t   peer_lap;
	uint8_t    peer_uap;
	uint16_t   peer_nap;
	uint32_t   peer_ulap;
	uint64_t   peer_dac_sw;
	uint16_t   peer_clk_off;      /* bit 15 = valid, bits 14:0 = (CLKN[16:2] - CLK[16:2]) */
	uint32_t   page_deadline_us;
	uint8_t    page_subtrain;
	uint8_t    page_idx8;
	uint32_t   page_subtrain_switch_us;
	uint32_t   page_dwell_us;     /* Local change: time on each 8-frequency subtrain, from Page_Scan_Rep_Mode */
	uint8_t    page_last_xp;
	uint8_t    page_last_pos;     /* Local change: train position of the last page ID, (train << 4) | idx16 */
	uint8_t    page_ans_pos;      /* Local change: train position of the last answered page ID */
	uint8_t    focus_pos;         /* Local change: spec_adaptive pages only this position once learned */
	br_page_progress_t page_progress;
	/* Time from picking a slot to handing its pair over (see queue_pair): what the choice allows for it, for
	 * pairs without and with payload work, and with payload work whose keystream is ready (knob fast_pick); and the
	 * choice the pair being built was made with. */
	uint16_t   build_allow_us[3];
	uint8_t    build_class;
	uint32_t   pick_now_us;
	uint32_t   pick_lead_us;
	br_build_times_t build_times;
	br_turnaround_t  turnaround;
	uint8_t    page_frozen_xp;
	uint32_t   page_frozen_clk;
	uint8_t    page_n_prm;
	uint8_t    page_rsp_retries;
	uint8_t    new_conn_retries;
	bool       blind_active;      /* Local change: NEW_CONN_POLL entered without an FHS ack (knobs.blind_poll) */
	bool       shadow_active;     /* Local change: a speculative N=1 FHS pair is queued (knobs.spec_fhs) */
	bool       blind_unconfirmed; /* Local change: the blind round comes from a speculative hit without an ID answer */
	bool       spec_suspended;    /* Local change: this page attempt goes on without the speculative FHS */
	uint8_t    spec_alias_rounds; /* Local change: unanswered blind rounds after unconfirmed hits, this attempt */
	bool       ks_valid;          /* Local change (M1): ks_buf holds the E0 keystream for master slot ks_clk (as the
	                               * peripheral: for our answer slot ks_clk, and ks_rx_buf for the slot listened in) */
	uint32_t   ks_clk;
	uint32_t   ks_prev_rx_clk;    /* RX slot of the last ACL pair, and how far after it the next packet went */
	uint8_t    ks_delta;
	bool       ks_waited;         /* since then there was nothing to send for a while */
	uint8_t    rx_idle;           /* the central: answers without a payload since the last one with, up to BR_RX_IDLE */
	uint8_t    ks_buf[BR_KS_BYTES] __attribute__((aligned(4)));
	/* Local change: the same for the peripheral's answer: ks_rx_buf holds ks_rx_len bytes of the E0 keystream for the
	 * slot ks_rx_clk of the pair in flight (0: none), made while the pair is on the air. A DH3 of the peripheral then
	 * is only XORed and checked before the next master slot is chosen. */
	uint32_t   ks_rx_clk;
	uint16_t   ks_rx_len;
	uint8_t    ks_rx_buf[BR_KS_BYTES] __attribute__((aligned(4)));
	br_e0_t    ks_rx_state;       /* the peripheral: after those bytes */
	bool       spec_learned;      /* Local change: spec_adaptive turned the speculative FHS on for this page attempt */
	bool       learned_valid;     /* Local change: learned_bdaddr is an N=1-only device, reached at focus_pos */
	uint8_t    learned_bdaddr[6];
	bool       ahead_active;      /* Local change (M2): a page ID pair queued ahead of the pair in flight */
	uint8_t    ahead_xp;
	uint8_t    ahead_pos;
	uint32_t   ahead_tx_tag;
	uint32_t   ahead_rx_tag;
	uint32_t   ahead_deadline_us;
	uint32_t   shadow_tx_tag;
	uint32_t   shadow_rx_tag;
	bool       name_req_only;

	/* Active ACL link state (single active speaker/headphone link on handle 0x0B00) */
	uint8_t    lt_addr;           /* 1 */
	uint8_t    tx_seqn;           /* Current Master TX SEQN (toggled before each new data packet) */
	uint8_t    rx_expected_seqn;  /* Expected next Slave SEQN (starts at 1; init last_rx_seqn = 0xFF) */
	uint8_t    last_rx_seqn;
	uint8_t    peer_arqn_to_send; /* ARQN sent in our next TX header (1=ACK if last Slave CRC pkt was good, else 0) */
	bool       peer_flow_go;      /* FLOW bit from Slave baseband header */
	uint32_t   last_peer_rx_us;
	uint32_t   peer_data_us;      /* the peer's last packet with a payload: poll it at once for a while after */
	bool       peer_data_recent;
	uint32_t   lsto_us;           /* Supervision timeout: 5 s on a new link, then BR_VS_SET_LSTO */
	uint32_t   last_poll_clk;

	/* Current unacknowledged baseband packet for ARQ retransmission */
	bool       arq_waiting_ack;
	bool       arq_is_l2cap_frag;
	bool       arq_is_enc_start_lmp;
	uint8_t    arq_pkt_type;
	uint16_t   arq_body_len;
	uint8_t    arq_body[240];
	uint8_t    arq_naks_in_row;
	/* Giving up a packet size the peer does not take (see size_evidence): what the pair in flight carries and
	 * whether its TX slot ran, the transmissions of the data packet in flight that went unanswered in this round,
	 * whether the peer has just shown that it is there (the next round is the short one that decides), the rounds
	 * counted against each size class, the size level of this connection (0 what the peer allows, 1 one slot,
	 * 2 one short slot), when a lowered level ends and how often it was lowered since a multi-slot packet last got
	 * through. */
	uint8_t    pair_kind;
	bool       pair_tx_skipped;
	uint8_t    pair_chan;
	uint8_t    arq_unanswered;
	bool       arq_probe_due;
	bool       size_suspect;
	uint8_t    size_strikes[2];
	uint8_t    tx_size_level;
	uint8_t    size_hold_exp;
	uint32_t   size_retry_us;
	/* What happened on the way, for BR_VS_GET_DIAG and br_engine_get_link_diag. */
	uint8_t    tx_flushes;
	uint8_t    size_strikes_total;
	uint16_t   probes;
	uint16_t   pairs_refused;
	uint16_t   silent_run;
	uint16_t   silent_run_max;
	uint8_t    chan_tried[BR_NUM_CHANNELS];
	uint8_t    chan_heard[BR_NUM_CHANNELS];
	uint8_t    win_tried[BR_NUM_CHANNELS]; /* the same since the last BR_VS_GET_CHAN_WINDOW */
	uint8_t    win_heard[BR_NUM_CHANNELS];
	br_gap_t   gaps[BR_GAP_LOG];
	uint8_t    gap_count;
	uint16_t   gap_missed;

	/* LMP TX FIFO (LLID=3, priority over L2CAP) */
	lmp_pdu_t  lmp_q[BR_LMP_TX_QUEUE];
	uint8_t    lmp_head;
	uint8_t    lmp_tail;
	uint8_t    lmp_count;

	/* L2CAP ACL TX SDU ring (segmented into DH3/DH1 fragments) */
	acl_sdu_slot_t acl_q[BR_ACL_TX_CREDITS];
	uint8_t        acl_head;
	uint8_t        acl_tail;
	uint8_t        acl_count;

	/* L2CAP ACL RX reassembly buffer */
	bool     rx_reasm_active;
	uint16_t rx_reasm_expected;
	uint16_t rx_reasm_len;
	uint8_t  rx_reasm_buf[BR_ACL_RX_REASM_MAX];

	/* Baseband E0 Encryption state */
	bool     l2cap_paused_for_enc;
	/* Local change: encryption is about to pause or stop, or has: no ACL-U data goes out before it is on again (Core Spec
	 * Vol 2 Part C 4.2.5.1, 4.2.5.5), so what was sent encrypted once never goes in clear; voice is silent in clear. */
	bool     enc_hold;
	uint8_t  enc_asks;         /* whose requests for that are open: bit 0 the central's, bit 1 the peripheral's */
	/* Longest ACL packet the peer allows us, in slots. "After a new connection ... the value shall be 1 slot"
	 * (Core Spec Vol 2 Part C 4.1.10); the host raises it with BR_VS_SET_TX_SLOTS when the peer has sent
	 * LMP_max_slot or accepted LMP_max_slot_req. */
	uint8_t  tx_max_slots;
	bool     enc_rx_on;
	bool     enc_tx_on;
	uint8_t  kc_prime[16];
#if SOFTBR_WITH_SECURE_CONNECTIONS
	br_ccm_t ccm;              /* local change */
#endif

	/* Adaptive Frequency Hopping (AFH). Local change: the map waiting for its instant is ready in afh_next, and the
	 * hop of a slot takes the one in force at that slot's clock (br_i_afh_at): items are not queued in time order
	 * (voice, the peripheral's exchange), so a switch at the first item past the instant moved the ones before it. */
	br_afh_state_t afh;
	bool           afh_pending;
	uint32_t       afh_instant_clk;
	uint8_t        afh_pending_map[10];
	bool           afh_pending_enable;
	br_afh_state_t afh_next;

#if SOFTBR_WITH_INCOMING
	br_slave_t sl;
#endif
	br_rs_t    rs;             /* local change: role switch */
	uint8_t    enc_tid;          /* local change: who asked for encryption to stop or go on: the TID of our stop and start (0: us) */
	bool       enc_stop_pending; /* local change: our LMP_stop_encryption_req is out; its acknowledgement ends E0 */
	uint8_t    detach;         /* local change: BR_DETACH_*, the link is ending in an orderly way */
	uint8_t    detach_reason;  /* local change: for our host's HCI_Disconnection_Complete */
	uint32_t   detach_end_us;  /* local change: at the latest */
	uint32_t   acl_end_clk;    /* local change, voice: the central clock at the end of the ACL pair (or exchange) queued */
#if SOFTBR_WITH_SNIFF
	br_sniff_t sniff;          /* local change */
#endif
#if SOFTBR_WITH_VOICE
	uint8_t    acl_slot_cap;   /* local change, voice: the longest ACL packet that fits before the next voice slot */
	br_sco_t   sco;            /* local change, voice */
#endif
};

/* Local change: what a feature that is not built in (softbr_features.h) always is */
#if SOFTBR_WITH_INCOMING
#define BR_SL_ST(e)  ((e)->sl.st)
#define BR_PERIPH(e) ((e)->is_slave)
#define BR_ENC_TENTATIVE(e) ((e)->is_slave && (e)->sl.enc_tentative) /* started, and the central has not shown the key */
#else
#define BR_SL_ST(e)  SL_OFF
#define BR_PERIPH(e) false
#define BR_ENC_TENTATIVE(e) false
#endif
#if SOFTBR_WITH_ROLE_SWITCH
#define BR_RS_PHASE(e) ((e)->rs.phase)
#else
#define BR_RS_PHASE(e) RS_NONE
#endif
#if SOFTBR_WITH_VOICE
#define BR_SCO_ON(e) ((e)->sco.on)
#define BR_ACL_SLOT_CAP(e) ((e)->acl_slot_cap)
#else
#define BR_SCO_ON(e) false
#define BR_ACL_SLOT_CAP(e) 3u
#endif

#if SOFTBR_WITH_SECURE_CONNECTIONS
#define BR_CCM(e) ((e)->ccm.on)
#else
#define BR_CCM(e) false
#endif
/* E0's keystream can be made before its packet is known; AES-CCM has none that depends on the slot */
/* After so many answers without a payload the key stream of a 1-slot answer is made when one comes that has it */
#define BR_RX_IDLE 32u
#define BR_KS_AHEAD(e) ((e)->knobs.ks_ahead && !BR_CCM(e))

#if SOFTBR_WITH_SNIFF
#define BR_SNIFF_MODE(e) ((e)->sniff.mode)
#else
#define BR_SNIFF_MODE(e) SNIFF_OFF
#endif

/* Local change: Sniff mode (br_engine.c). Clocks are the central's. */
void br_i_sniff_due(br_engine_t *e);                                /* a change that waited for the LMP queue */
uint32_t br_i_sniff_slot(const br_engine_t *e, uint32_t clk);       /* the first slot from clk on that is listened in */
uint32_t br_i_sniff_anchor(const br_engine_t *e, uint32_t clk);     /* the first anchor point from clk on */
void br_i_sniff_at(br_engine_t *e, uint32_t clk);                   /* a packet of the central at clk */
void br_i_sniff_data(br_engine_t *e, uint32_t clk);                 /* ACL data went over; clk: its last central slot */
#define BR_SNIFF_NAP_US 50000u /* the longest sleep, so that timeouts are looked at in time */

void br_i_schedule_next_step(br_engine_t *e);
void br_i_teardown_to_idle(br_engine_t *e, uint8_t disconn_reason, bool emit_disconn);
bool br_i_detach_step(br_engine_t *e, uint32_t now); /* local change: true = the link has just ended */
void br_i_send_hci_evt(br_engine_t *e, uint8_t evt_code, const uint8_t *params, uint8_t plen);
void br_i_send_enc_state(br_engine_t *e, uint8_t status, bool enc_on); /* local change: BR_VSEVT_ENC_STATE */
void br_i_send_conn_complete(br_engine_t *e, uint8_t status);
void br_i_prepare_next_acl_tx(br_engine_t *e, uint32_t tx_clk, br_pkt_hdr_t *out_hdr, uint8_t *out_body,
		uint16_t *out_body_len, bool *out_encrypt);
void br_i_process_acl_ack(br_engine_t *e);
bool br_i_peek_next_acl(const br_engine_t *e, br_next_pkt_t *nx);
void br_i_commit_next(br_engine_t *e, const br_next_pkt_t *nx);
/* The hop state in force at central clock clk: the map waiting for its instant from the instant on (local change). */
br_afh_state_t *br_i_afh_at(br_engine_t *e, uint32_t clk);
/* A map for the instant (LMP_set_afh, sent or received); one still waiting takes over first (local change). */
void br_i_afh_pend(br_engine_t *e, uint32_t instant_clk, bool enable, const uint8_t map[10]);
/* Voice slots of the central count in the channel statistics as ACL pairs do (local change). */
void br_i_chan_count(br_engine_t *e, uint8_t ch, bool heard);
void br_i_accept_payload(br_engine_t *e, bool multislot, const uint8_t *body, uint16_t body_len); /* SEQN checked by the caller */
void br_i_link_fields_init(br_engine_t *e);

/* Local change: the host's ACL data may go out now */
static inline bool br_i_acl_open(const br_engine_t *e)
{
	return !e->l2cap_paused_for_enc && !e->enc_hold && e->peer_flow_go;
}
void br_i_e0_cipher(void *ctx_ptr, uint8_t *buf, size_t len);
/* Local change: the BR_SCO_KS_BYTES to put over a voice packet of len bytes and its CRC, sent in slot clk */
#define BR_SCO_KS_BYTES 32u
void br_i_voice_ks(br_engine_t *e, uint32_t clk, uint8_t len, uint8_t *ks);
#if SOFTBR_WITH_SECURE_CONNECTIONS
/* Local change: an ACL payload of ours (payload header and body) encrypted in place, with its MIC behind it; next: the packet
 * after the one in flight. Returns the new length. */
uint16_t br_i_seal(br_engine_t *e, const br_pkt_hdr_t *hdr, uint8_t *body, uint16_t len, bool next);
/* On a link that has begun to use AES-CCM the user's frames come encrypted or not at all: also while it pauses "ACL-U data
 * traffic" waits (Vol 2 Part C 4.2.5.5), and what comes in clear is from somebody else. */
#define BR_CLEAR_DATA(e, body, len) (BR_CCM(e) && (len) > 0u && ((body)[0] & 3u) != BR_LLID_LMP)
/* The peer's: decrypted in place, *len without the MIC. False: not from the peer (br_i_mic_failed), or, with `again` for
 * the SEQN of the last one, only a repetition. */
bool br_i_open(br_engine_t *e, const br_pkt_hdr_t *hdr, uint8_t *body, uint16_t *len, bool again);
void br_i_mic_failed(br_engine_t *e);
uint16_t br_i_ccm_day(br_engine_t *e, uint32_t clk);
#else
static inline uint16_t br_i_seal(br_engine_t *e, const br_pkt_hdr_t *hdr, uint8_t *body, uint16_t len, bool next)
{
	(void)e; (void)hdr; (void)body; (void)next;
	return len;
}
static inline bool br_i_open(br_engine_t *e, const br_pkt_hdr_t *hdr, uint8_t *body, uint16_t *len, bool again)
{
	(void)e; (void)hdr; (void)body; (void)len;
	return !again;
}
static inline void br_i_mic_failed(br_engine_t *e) { (void)e; }
#define BR_CLEAR_DATA(e, body, len) false
#endif
uint32_t br_i_now(const br_engine_t *e);

#if SOFTBR_WITH_INCOMING
/* br_slave.c */
void br_slave_step(br_engine_t *e);                 /* scanning, answering or connected as peripheral */
void br_slave_stop(br_engine_t *e);                 /* forget everything in flight (the radio is cancelled by the caller) */
bool br_slave_on_rx(br_engine_t *e, uint32_t slot_tag, const br_radio_rx_ind_t *ind); /* true: it was ours */
bool br_slave_on_tx(br_engine_t *e, uint32_t slot_tag, bool skipped);
bool br_slave_on_timer(br_engine_t *e);
void br_slave_give_up(br_engine_t *e);
uint8_t br_slave_set_scan(br_engine_t *e, uint8_t scan_enable); /* HCI status */
#if SOFTBR_WITH_EIR
uint8_t br_slave_set_eir(br_engine_t *e, const uint8_t *param, uint8_t plen); /* HCI status */
#endif
void br_slave_resume(br_engine_t *e);               /* back to scanning if it is on (the engine is idle) */
/* local change, role switch: */
uint32_t br_slave_central_clk_now(const br_engine_t *e); /* the central's clock now, as we follow it */
uint32_t br_slave_us_of(const br_engine_t *e, uint32_t clk); /* local time of central clock clk */
bool br_slave_rs_due(br_engine_t *e, uint32_t clk);  /* a window at central slot clk would reach the instant */
/* local change, voice: the first central slot a window can still be queued for, and that window's opening before
 * the slot (early) and search past it (m) */
uint32_t br_slave_voice_window(br_engine_t *e, uint32_t *early, uint32_t *m);
#else
static inline void br_slave_step(br_engine_t *e) { (void)e; }
static inline void br_slave_stop(br_engine_t *e) { (void)e; }
static inline void br_slave_resume(br_engine_t *e) { (void)e; }
static inline bool br_slave_on_timer(br_engine_t *e) { (void)e; return false; }
static inline void br_slave_give_up(br_engine_t *e) { (void)e; }
static inline bool br_slave_on_rx(br_engine_t *e, uint32_t slot_tag, const br_radio_rx_ind_t *ind)
{
	(void)e; (void)slot_tag; (void)ind;
	return false;
}
static inline bool br_slave_on_tx(br_engine_t *e, uint32_t slot_tag, bool skipped)
{
	(void)e; (void)slot_tag; (void)skipped;
	return false;
}
static inline uint8_t br_slave_set_scan(br_engine_t *e, uint8_t scan_enable)
{
	(void)e;
	return scan_enable == 0u ? 0x00u : 0x11u; /* Unsupported Feature */
}
#endif

#if SOFTBR_WITH_VOICE
/* br_sco.c (local change, voice) */
void    br_sco_reset(br_engine_t *e);                    /* off, nothing queued */
uint8_t br_sco_add(br_engine_t *e, const uint8_t *p, uint8_t len); /* BR_VS_SCO_ADD; HCI status */
void    br_sco_remove(br_engine_t *e);
void    br_sco_host_data(br_engine_t *e, const uint8_t *h4, uint16_t len); /* H4 0x03 */
void    br_sco_forget(br_engine_t *e);                   /* the radio was cancelled: nothing of ours is queued */
bool    br_sco_busy(const br_engine_t *e);               /* something of ours is queued */
/* Queue voice slots (either role). The next instance waits while the ACL room before it can still be reached and
 * the ACL has nothing queued: the ACL goes first (time order), then br_sco_fill_after_acl queues the instance. */
void    br_sco_fill(br_engine_t *e, bool acl_wants);
void    br_sco_fill_after_acl(br_engine_t *e);
/* The central's ACL room between voice slots: an ACL pair must start at or after *from_clk and end by *to_clk
 * (central clock ticks); false when the voice queue leaves none now. */
bool    br_sco_acl_room(br_engine_t *e, uint32_t *from_clk, uint32_t *to_clk);
/* The peripheral's: the first room at or after clk, from the reservation alone (not from what is queued, so that
 * it is the same room the central picks). */
bool    br_sco_periph_acl_room(br_engine_t *e, uint32_t clk, uint32_t *from_clk, uint32_t *to_clk);
bool    br_sco_pool_free(br_engine_t *e);                /* room in the radio's pool for an ACL pair */
/* Where a central slot of the ACL sits in its instance: 1 the first free central slot, 2 the second, 0 neither or no
 * voice (local change, for the diagnostics) */
uint8_t br_sco_room_pos(const br_engine_t *e, uint32_t clk);
void    br_sco_acl_count(br_engine_t *e, uint32_t clk, bool heard); /* an ACL pair or exchange there (diagnostics) */
bool    br_sco_on_rx(br_engine_t *e, uint32_t slot_tag, const br_radio_rx_ind_t *ind); /* true: ours */
bool    br_sco_on_tx(br_engine_t *e, uint32_t slot_tag, bool skipped);
bool    br_sco_overdue(br_engine_t *e, uint32_t now);    /* a report of ours is past its deadline */
uint32_t br_sco_next_deadline(const br_engine_t *e, bool *any);
/* the radio interrupt, peripheral */
const br_radio_tx_req_t *br_sco_pick_reply(br_engine_t *e, uint32_t rx_tag, const br_radio_rx_ind_t *ind, bool *ours);
uint8_t br_sco_peek(br_engine_t *e, uint32_t rx_tag, const br_radio_rx_ind_t *ind, bool *ours);
#else
static inline void br_sco_reset(br_engine_t *e) { (void)e; }
static inline void br_sco_forget(br_engine_t *e) { (void)e; }
static inline void br_sco_fill(br_engine_t *e, bool acl_wants) { (void)e; (void)acl_wants; }
static inline void br_sco_fill_after_acl(br_engine_t *e) { (void)e; }
static inline void br_sco_acl_count(br_engine_t *e, uint32_t clk, bool heard) { (void)e; (void)clk; (void)heard; }
static inline bool br_sco_on_rx(br_engine_t *e, uint32_t slot_tag, const br_radio_rx_ind_t *ind)
{
	(void)e; (void)slot_tag; (void)ind;
	return false;
}
static inline bool br_sco_on_tx(br_engine_t *e, uint32_t slot_tag, bool skipped)
{
	(void)e; (void)slot_tag; (void)skipped;
	return false;
}
static inline bool br_sco_overdue(br_engine_t *e, uint32_t now) { (void)e; (void)now; return false; }
static inline bool br_sco_pool_free(br_engine_t *e) { (void)e; return true; }
static inline bool br_sco_periph_acl_room(br_engine_t *e, uint32_t clk, uint32_t *from_clk, uint32_t *to_clk)
{
	(void)e;
	*from_clk = *to_clk = clk;
	return false;
}
static inline uint32_t br_sco_next_deadline(const br_engine_t *e, bool *any)
{
	(void)e;
	*any = false;
	return 0u;
}
static inline const br_radio_tx_req_t *br_sco_pick_reply(br_engine_t *e, uint32_t rx_tag,
		const br_radio_rx_ind_t *ind, bool *ours)
{
	(void)e; (void)rx_tag; (void)ind;
	*ours = false;
	return NULL;
}
static inline uint8_t br_sco_peek(br_engine_t *e, uint32_t rx_tag, const br_radio_rx_ind_t *ind, bool *ours)
{
	(void)e; (void)rx_tag; (void)ind;
	*ours = false;
	return 0u;
}
#endif

/* br_engine.c, shared with br_sco.c */
uint32_t br_i_clk_to_us(const br_engine_t *e, uint32_t clk);
uint32_t br_i_pick_clk(br_engine_t *e, uint32_t min_clk, uint32_t extra_us); /* earliest central slot to queue */
bool     br_i_acl_work(const br_engine_t *e); /* local change, voice: the ACL has something to send or to fetch */

void     br_slave_fresh(br_engine_t *e); /* br_slave.c, local change: a peripheral of a new central */

#if SOFTBR_WITH_ROLE_SWITCH
/* br_engine.c, role switch (local change) */
void br_rs_begin(br_engine_t *e);                   /* the instant: TDD switch */
void br_rs_fail(br_engine_t *e);                    /* newconnectionTO: back to the old piconet */
void br_rs_peripheral_up(br_engine_t *e);           /* the new peripheral heard the new central */
#else
static inline void br_rs_begin(br_engine_t *e) { (void)e; }
static inline void br_rs_fail(br_engine_t *e) { (void)e; }
static inline void br_rs_peripheral_up(br_engine_t *e) { (void)e; }
#endif
