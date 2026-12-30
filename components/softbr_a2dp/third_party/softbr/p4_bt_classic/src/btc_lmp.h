/* SPDX-License-Identifier: AGPL-3.0-or-later AND MIT */
/* Additional permission under AGPL section 7: see ADDITIONAL-PERMISSION.md */
/*
 * Bluetooth Classic Link Manager Protocol (LMP) & Security Engine (Core Spec v5.4 Vol 2 Part C & H).
 *
 * Implements:
 *  - Link setup (version, features/ext-features, remote name, host connection, supervision timeout)
 *  - Strict Soft-BR radio guards: role switch only where the controller can do it (local change; else refused with
 *    0x21), EDR 2M/3M disabled, Slave->Master 1-slot (LMP_max_slot=1),
 *    Master->Slave 3-slot DH3 (LMP_max_slot_req=3)
 *  - Saved Link Key authentication (SAFER+ E1) with automatic fallback to pairing on 0x06 (Key Missing)
 *  - Secure Simple Pairing (SSP) P-192 ECDH "Just Works" / Numeric Comparison (Initiator & Responder)
 *  - Legacy PIN ("0000" / "1234") pairing (SAFER+ E22 + E21 Combination Key)
 *  - E0 Encryption negotiation & key derivation (SAFER+ E3 using latest E1 ACO + Kc' reduction)
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "btc_oob.h"
#include "softbr_features.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    BTC_LMP_GOAL_CONNECT   = 0,
    BTC_LMP_GOAL_NAME_ONLY = 1,
} btc_lmp_goal_t;

/* Local change, voice: a synchronous link (Core Spec Vol 2 Part C 4.6.1 SCO, 4.6.2 eSCO) as asked for or agreed. Our
 * controller takes HV3 on SCO (Tsco 6) and EV3 on eSCO (Tesco 6 to 18, Wesco 0 or 2, the same length both ways, 30
 * bytes at most), with CVSD or transparent air mode: no HV1 or HV2, no EV4 or EV5, no EDR packets. */
typedef struct {
    bool    esco;
    uint8_t handle;   /* the LMP's SCO or eSCO handle (0 in a peripheral's request) */
    uint8_t lt_addr;  /* eSCO: its LT_ADDR (0 in a peripheral's request) */
    bool    init2;    /* timing control flags bit 1: initialization 2 */
    uint8_t t_slots;  /* Tsco or Tesco */
    uint8_t d_slots;  /* Dsco or Desco */
    uint8_t w_slots;  /* Wesco (0 for SCO) */
    uint8_t len;      /* bytes per packet, both ways (30 for HV3) */
    uint8_t air_mode; /* 0 u-law, 1 A-law, 2 CVSD, 3 transparent */
} btc_lmp_sync_t;

/* Local change, Sniff mode (Core Spec Vol 2 Part B 8.7, Part C 4.5.3): the parameters of LMP_sniff_req, in slots: the
 * devices meet every `t`, `d` after the slots that `t` divides, for `attempt` slots of the central and `timeout` more
 * after each packet with data. what: the values of BR_VS_SNIFF (br_proto.h). */
typedef struct {
    uint8_t  flags;
    uint16_t d;
    uint16_t t;
    uint16_t attempt;
    uint16_t timeout;
} btc_lmp_sniff_t;
enum { BTC_SNIFF_ACTIVE = 0, BTC_SNIFF_TRANSITION, BTC_SNIFF_ASK, BTC_SNIFF_ON_WHEN_SENT, BTC_SNIFF_ACTIVE_WHEN_SENT };

typedef struct {
    void *ctx;
    void (*send_lmp)(void *ctx, const uint8_t *pdu, uint8_t len);
    void (*start_encryption)(void *ctx, const uint8_t en_rand[16], const uint8_t kc_prime[16]);
    void (*random_bytes)(void *ctx, uint8_t *out, size_t len);
    void (*on_remote_name)(void *ctx, const char *name_utf8);
    void (*on_link_key)(void *ctx, const uint8_t peer_bdaddr[6], const uint8_t link_key[16]);
    void (*on_setup_done)(void *ctx, bool ok, uint8_t err_reason);
    /* How many slots the peer lets our ACL packets take (Core Spec Vol 2 Part C 4.1.10: 1 after a new connection).
     * why: 0 the peer sent LMP_max_slot, 1 it accepted our LMP_max_slot_req, 2 it refused it (slots unchanged,
     * err = its reason). */
    void (*on_peer_max_slots)(void *ctx, uint8_t slots, uint8_t why, uint8_t err);
    /* Local change: on a link the peer opened (we are the peripheral), the controller's side of encryption start
     * and stop, called before our LMP_accepted goes out (Core Spec Vol 2 Part C 4.2.5.3: "the Peripheral ... shall
     * start encryption" when it accepts; its LMP_accepted is the first encrypted PDU). kc_prime is NULL for stop. */
    void (*peripheral_encryption)(void *ctx, bool on, const uint8_t kc_prime[16]);
    /* Local change: as the central, the longest packet the peripheral may send us from now on (1 or 3), called before
     * the LMP PDU that tells it so goes out, so that the controller's windows are ready for them. May be NULL. */
    void (*on_rx_slots)(void *ctx, uint8_t slots);
    /* Local change, role switch (Core Spec Vol 2 Part C 4.4; the controller builds the PDUs that need its clock):
     * queue LMP_slot_offset (as the peripheral); queue LMP_switch_req (as the peripheral after LMP_slot_offset);
     * arm the switch at instant27 (CLK[27:1], 0xFFFFFFFF: our own request's) with the peer's slot offset;
     * as the central, LMP_stop_encryption_req (encryption goes off when it is acknowledged). All may be NULL. */
    void (*send_slot_offset)(void *ctx, uint8_t tid);
    void (*request_switch)(void *ctx, uint8_t tid);
    void (*role_switch)(void *ctx, uint32_t instant27, uint16_t slot_offset);
    void (*stop_encryption)(void *ctx);
    /* Local change, voice (btc_lmp_set_voice). sync_request: the peer asks for a link; false refuses it (NULL takes
     * it). sync_add: agreed, the controller reserves the slots from now on (BR_VS_SCO_ADD); false when it cannot, and
     * the link is refused. sync_remove: it is gone (BR_VS_SCO_REMOVE). on_sync: the outcome of a request of either
     * side, 0 or the error, as HCI_Synchronous_Connection_Complete; on_sync_removed: as HCI_Disconnection_Complete
     * of the link. All may be NULL. */
    bool (*sync_request)(void *ctx, const btc_lmp_sync_t *p);
    bool (*sync_add)(void *ctx, const btc_lmp_sync_t *p);
    void (*sync_remove)(void *ctx);
    void (*on_sync)(void *ctx, uint8_t status, const btc_lmp_sync_t *p);
    void (*on_sync_removed)(void *ctx, uint8_t reason);
    /* Local change: the link's supervision timeout in slots, 0 for none: how long the controller waits for a silent peer
     * (BR_VS_SET_LSTO). As the peripheral what the central said, or the default of 20 s once the setup is done; as the
     * central our own after a role switch. May be NULL. */
    void (*on_supervision_timeout)(void *ctx, uint16_t slots);
    /* Local change (btc_lmp_set_confirm): the user is wanted for a pairing. what: BTC_PAIR_COMPARE (number: both devices
     * show it, is it the same?), BTC_PAIR_ASK (no number: may this device pair?), BTC_PAIR_SHOW (number: to be typed on
     * the other device) or BTC_PAIR_DONE (what was asked last is settled, `ok`: paired). The answer comes with
     * btc_lmp_confirm. May be NULL. */
    void (*on_pairing)(void *ctx, uint8_t what, uint32_t number, bool ok);
    /* Local change, Sniff mode (btc_lmp_set_sniff). sniff: BR_VS_SNIFF for the controller; p NULL: with the parameters
     * it has. on_sniff: the devices meet every t_slots from now on; 0: Active mode again. Both may be NULL. */
    void (*sniff)(void *ctx, uint8_t what, uint8_t tid, const btc_lmp_sniff_t *p);
    void (*on_sniff)(void *ctx, uint16_t t_slots);
#if SOFTBR_WITH_SECURE_CONNECTIONS
    /* Local change, Secure Connections (btc_lmp_set_secure): start_encryption and peripheral_encryption for a link with
     * AES-CCM: the key with its most significant octet first, and the IV. */
    void (*start_encryption_aes)(void *ctx, const uint8_t en_rand[16], const uint8_t key[16], const uint8_t iv[8]);
    void (*peripheral_encryption_aes)(void *ctx, const uint8_t key[16], const uint8_t iv[8]);
#endif
} btc_lmp_ops_t;

/* Local change: a pairing can be checked in this build (btc_lmp_set_level). */
#define BTC_LMP_LEVELS (SOFTBR_WITH_PAIRING_CONFIRM || SOFTBR_WITH_OOB)

/* The last PDUs of the link, both ways. With a device nobody has tried the setup can stop with silence on both
 * sides (Sony WH-1000XM3, 2026-11-15: after about eleven PDUs each way) and the counters do not say at which. */
#if !SOFTBR_WITH_DIAG
#undef BTC_LMP_TRACE
#define BTC_LMP_TRACE 1u /* Local change: none kept */
#elif !defined(BTC_LMP_TRACE)
#define BTC_LMP_TRACE 64u
#endif
typedef struct {
    uint8_t dir;  /* 0 sent, 1 received */
    uint8_t len;  /* length of the PDU */
    uint8_t tick; /* btc_lmp_on_tick calls since btc_lmp_start, about two a second; stops at 255 */
    uint8_t d[5]; /* its first bytes: opcode << 1 | TID, then the extended opcode or the first parameters */
} btc_lmp_rec_t;

/* Local change: octets of a coordinate of the pairing's public keys at most (P-192; P-256 with Secure Connections) */
#if SOFTBR_WITH_SECURE_CONNECTIONS
#define BTC_LMP_PK_W 32u
#else
#define BTC_LMP_PK_W 24u
#endif

typedef struct btc_lmp {
    btc_lmp_ops_t  ops;
    btc_lmp_goal_t goal;
    bool           is_slave_sim; /* true: we are the peripheral of the link (upstream: only in unit tests; local change:
                                  * btc_lmp_start_peripheral sets it for a link the peer opened) */

    /* local change: the longest packet (1 or 3 slots) our radio can take as the peripheral: more is refused when the
     * central asks for it (btc_lmp_set_peripheral_rx_slots). Kept from one start to the next; 3 after init. */
    uint8_t        peripheral_rx_slots;
    /* local change: the same as the central (btc_lmp_set_central_rx_slots): 3 lets the peripheral send 3-slot packets
     * (LMP_max_slot 3 after the setup, its LMP_max_slot_req accepted). Kept from one start to the next; 1 after init. */
    uint8_t        central_rx_slots;

    uint8_t local_bdaddr[6];
    uint8_t peer_bdaddr[6];
    char    local_name[64];
    char    pin_code[16];
    uint8_t pin_len;

    bool    has_link_key;
    uint8_t link_key[16];
    bool    has_aco;
    uint8_t latest_aco[12];

    /* Peer capabilities */
    bool    peer_feat_rcvd;
    bool    peer_ext_feat_rcvd;
    bool    peer_ssp_ctrl;
    bool    peer_ssp_host;
    bool    peer_afh_slave;
    uint8_t peer_max_slots_allowed; /* 1 or 3 */
    /* The peer's LMP_max_slot_req for more than one slot waits for btc_lmp_on_tick (see there). */
    bool    peer_slot_req_waiting;
    uint8_t peer_slot_req_tid;

    /* Remote name assembly */
    char    remote_name[64];
    uint8_t remote_name_total;
    bool    remote_name_done;
    bool    name_asked;           /* local change: our LMP_name_req is out, for the part from name_off on */
    uint8_t name_off;

    /* Connection & Auth state */
    bool    host_conn_sent;
    bool    host_conn_accepted;
    bool    host_conn_rejected_auth;
    bool    auth_started;
    bool    authenticated;
    bool    enc_started;
    bool    encrypted;
    bool    setup_finished;
    bool    link_over;           /* local change: ended; no encryption starts until btc_lmp_start */
    bool    peer_setup_complete; /* local change: the peer's LMP_setup_complete came */
    bool    setup_complete_sent; /* local change: LMP_setup_complete goes out once, sent first or as the answer */
    uint8_t enc_key_size;
    uint8_t pending_au_rand[16];
    uint8_t expected_sres[4];
    uint8_t pending_aco[12];
    bool    waiting_sres;
    bool    tried_fallback_pin;

    /* Legacy PIN pairing state */
    bool    legacy_active;
    bool    legacy_we_initiated;
    uint8_t k_init[16];
    uint8_t lk_rand_local[16];
    uint8_t comb_ka_local[16];
    bool    comb_sent;

    /* SSP P-192 ECDH state */
    bool    ssp_active;
    bool    ssp_we_initiated;
    uint8_t local_iocap[3]; /* [io_cap, oob, auth_req] in LMP wire order (LSO..MSO) */
    uint8_t peer_iocap[3];
    uint8_t priv_d_le[BTC_LMP_PK_W];
    uint8_t local_pk_le[2u * BTC_LMP_PK_W]; /* X || Y in LMP little-endian, 24 octets each or (local change, ssp_p256) 32 */
    uint8_t peer_pk_le[2u * BTC_LMP_PK_W];
    uint8_t dhkey_le[BTC_LMP_PK_W];
    bool    dhkey_ready;
    uint8_t tx_encap_idx;    /* 0..3, or 0..4 with P-256 */
    bool    tx_encap_hdr_sent;
    bool    local_pk_sent;
    bool    rx_encap_hdr;    /* local change: the peer has announced its key, which is on its way */
    uint8_t rx_encap_bytes;
    bool    peer_pk_rcvd;

    uint8_t local_nonce_le[16];
    uint8_t peer_nonce_le[16];
    /* Our LMP_io_capability_req was refused with "LMP PDU not allowed": it goes out again when this reaches zero
     * (btc_lmp_on_tick), BTC_LMP_IOCAP_RETRIES times at most. */
    uint8_t iocap_retry_in;
    uint8_t au_retries, au_retry_in; /* local change: the same for LMP_au_rand (au_refused) */
    uint8_t iocap_retries;
    /* Local change: our LMP_encryption_mode_req refused (a headset, 2026-11-27: 0x25 while it was still
     * authenticating us): sent again after BTC_LMP_ENC_RETRY_TICKS, BTC_LMP_ENC_RETRIES times at most. */
    uint8_t enc_retry_in;
    uint8_t enc_retries;
    uint8_t enc_tid; /* local change: the transaction ID of the LMP_encryption_mode_req, for all of its start (4.2.5) */
    /* Local change, the order of a setup as the central (host_connected, encrypt_next): ticks left to wait for the peer's
     * LMP_setup_complete, and for its half of the authentication after a new pairing */
    uint8_t setup_wait;
    uint8_t enc_wait;
    bool    key_is_new;  /* made on this link */
    bool    peer_asked;  /* the peer has authenticated us with it */

    uint8_t peer_confirm_le[16];
    bool    peer_confirm_rcvd;
    bool    local_nonce_sent;
    bool    peer_nonce_rcvd;
    bool    dhkey_check_sent;

    /* Last derived Kc' for inspection/verification */
    uint8_t last_kc_prime[16];

    /* Local change, role switch: whether our controller can do it (the feature bits say so; else LMP_switch_req is
     * refused with 0x21 as before), whether we ask for it as the peripheral once the setup is done, and how far it got.
     * role_switch_ok and switch_ask are kept from one start to the next. */
    bool    role_switch_ok;
    bool    switch_ask;
    bool    peer_role_switch;     /* the peer's features: role switch */
    bool    setup_ok;
    uint8_t sw_state;             /* BTC_SW_* */
    uint8_t sw_tries;             /* our requests on this link */
    bool    enc_before_switch;    /* encryption was on: started again after the switch (or after a failed one) */
    /* Local change, pausing encryption for a switch or a new key (Core Spec Vol 2 Part C 4.2.5.5 to 4.2.5.8) */
    bool     peer_pause;          /* the peer's features: pause encryption; without it, it is stopped and started */
    uint8_t  ep_state;            /* BTC_EP_* */
    bool     ep_ours;             /* we asked for it, so we also end it */
    bool     ep_off_asked;        /* our LMP_encryption_mode_req for no encryption has no answer yet */
    bool     ep_paused;           /* by LMP_pause_encryption_req: the key keeps its size (4.2.5.6) */
    uint8_t  ep_ticks;            /* btc_lmp_on_tick calls in this state */
    bool     enc_settled;         /* LMP_start_encryption_req is out, or in: one at a time, with the size agreed on */
    bool     kc_again;            /* ... and it made the key there was before: that one's age goes on */
    uint32_t key_ticks;           /* ... since encryption was started: the age of its key */
    uint32_t key_next;            /* the age at which we ask for a new one again after a refusal; 0: not refused */
    uint16_t peer_slot_offset;
    uint8_t sw_last_status;       /* of the last HCI_Role_Change: 0 done, else the error (0xFF none yet) */
    bool    no_pairing;           /* local change: btc_lmp_set_pairable(false); kept from one start to the next */
    /* Local change, pairing with the user (btc_lmp_set_confirm; confirm is kept from one start to the next) */
#if SOFTBR_WITH_OOB
    btc_oob_t *oob;               /* btc_lmp_set_oob; kept from one start to the next */
    bool    oob_on;               /* this pairing goes by it */
    uint8_t oob_r_own[16];        /* the secret of what we gave out, and of what we got; zeros where nothing was used */
    uint8_t oob_r_peer[16];
#endif
    uint8_t confirm;              /* BTC_CONFIRM_* */
    uint8_t pair_prompt;          /* what the user was asked last, BTC_PAIR_* + 1; 0: nothing, or it is settled */
    uint8_t pair_answer;          /* BTC_ANSWER_* */
    uint8_t pair_ticks;           /* btc_lmp_on_tick calls since the question or the last sign of an answer */
    bool    pair_asked;           /* the user was asked on this link */
    bool    dhkey_held;           /* the peer's LMP_DHKEY_check is right and waits for the user's answer */
    uint8_t dhkey_tid;
    bool    pin_held;             /* the peer's LMP_in_rand waits for it */
    uint8_t pin_tid;
    bool    confirm_held;         /* the peer's commitment waits until the number is typed here */
    uint8_t confirm_tid;
    uint8_t passkey_digits;       /* typed so far */
    uint32_t passkey;             /* the number typed on the peer, or here */
    uint8_t passkey_round;        /* of its 20 */
#if BTC_LMP_LEVELS
    uint8_t level;                /* btc_lmp_set_level; kept from one start to the next */
    bool    key_checked;          /* the key made on this link: btc_lmp_key_checked */
    bool    checked_here;         /* a pairing on this link was checked: no other without a check */
#endif
    bool    lsto_told;            /* local change: the central has said its supervision timeout */
    bool    peer_opened;          /* local change: the peer opened this link, whichever role it has now */
    uint8_t clear_ticks;          /* local change: btc_lmp_on_tick calls in a row without encryption */
    /* Local change, voice: one synchronous link at a time. voice_ok is kept from one start to the next. */
    bool    voice_ok;             /* btc_lmp_set_voice: the features say SCO, HV3, EV3, CVSD, transparent */
    bool    peer_feat_sco;        /* the peer's features: SCO link and HV3 */
    bool    peer_feat_esco;       /* the peer's features: EV3 */
    uint8_t sync_state;           /* BTC_SYNC_* */
    uint8_t sync_tid;             /* the TID of the transaction under way */
    uint8_t sync_counters;        /* our counter proposals in it */
    btc_lmp_sync_t sync;          /* the last proposal sent, or the link agreed */
    bool    voice_hold;           /* btc_lmp_set_voice_radio (kept from one start to the next) */
    bool    sync_host;            /* our host waits for the outcome of a request (btc_lmp_sync_open2) */
    bool    sync_then_sco;        /* ... and SCO is to be tried when eSCO fails */
    uint8_t sync_fallbacks;       /* SCO tried after eSCO failed, on this link */
    uint8_t sync_add_fails;       /* the controller refused a link LMP agreed on (btc_lmp_sync_add_failed) */
    uint8_t sync_retry_in;        /* our request refused as a collision (0x23, 0x2A): asked again in this many ticks */
    uint8_t sync_retries;         /* ... this many times so far in our host's request */
    bool    sync_retry_esco;      /* ... with this type and air mode */
    uint8_t sync_retry_air;
    /* Local change, Sniff mode. The first three are kept from one start to the next. */
    bool     sniff_ok;            /* the controller can: the features say so */
    uint16_t sniff_after;         /* ask for it after this many ticks without traffic; 0: only take the peer's */
    uint16_t sniff_t;             /* ... with this interval, slots */
    bool     peer_sniff;          /* the peer's features: Sniff mode */
    uint8_t  sn_state;            /* BTC_SN_* */
    uint8_t  sn_tid;              /* the TID of the transaction under way */
    uint8_t  sn_counters;         /* our counter proposals in it */
    uint8_t  sn_ticks;            /* btc_lmp_on_tick calls in this state */
    uint8_t  sn_refusals;         /* of our requests on this link; 0xFF: never again */
    bool     sn_busy;             /* btc_lmp_sniff_work */
    uint8_t  sn_sent;             /* L2CAP frames of ours in the last second */
    uint16_t sn_idle;             /* ticks since the last L2CAP frame */
    uint16_t sn_pause;            /* ticks until we may ask again */
    btc_lmp_sniff_t sn;           /* the last proposal sent, or what is agreed */
    uint16_t lsto_slots;          /* the link's supervision timeout, 0 for none */
    uint8_t  sn_held[17];         /* a request of the peer that waits for Active mode */
    uint8_t  sn_held_len;
    uint8_t  sn_sync_types;       /* ... and our host's own for a synchronous link (btc_lmp_sync_open2) */
    uint8_t  sn_sync_air;
#if SOFTBR_WITH_SECURE_CONNECTIONS
    /* Local change, Secure Connections. The first four are kept from one start to the next, sc_key_p256 with the key. */
    bool     sc_can;              /* btc_lmp_set_secure: the features say so */
    uint8_t  sc_central_slots;    /* central_rx_slots and peripheral_rx_slots for packets with a MIC */
    uint8_t  sc_periph_slots;
    bool     sc_key_p256;         /* the link key was made with P-256: never used without Secure Connections */
    bool     peer_sc_host;        /* the peer's features, page 1 */
    bool     peer_sc_ctrl;        /* ... and page 2 */
    bool     peer_ping;
    bool     sc_settled;          /* the peer's features have been acted on: they do not change any more */
    bool     sc_asked;            /* page 2 was asked for */
    uint8_t  sc_pages;            /* asked for and not answered yet: bit 0 page 1, bit 1 page 2 */
    bool     sc_page_1;           /* page 1 of the peer is known */
    bool     sc_known;            /* our questions about the pages have their answers */
    bool     au_held, iocap_held; /* LMP_au_rand and LMP_IO_capability_req, until then: see pages_wait */
    uint8_t  au_rand[16], iocap_req[3];
    uint8_t  au_tid, iocap_tid;
    bool     ssp_p256;            /* the pairing under way */
    uint8_t  sa_state;            /* BTC_SA_*: a secure authentication (4.2.1.4) */
    uint8_t  sa_tid;
    uint8_t  sa_expected[4];      /* the peer's answer in it */
    uint8_t  sa_ours[4];          /* and ours */
    uint8_t  sa_aco[8];           /* what comes of it */
    bool     sc_aco_ok;
    uint8_t  sc_aco[8];           /* of the last one that was right */
    bool     sc_aco_central;      /* our role in it: the key is made with the addresses in that order */
    bool     sc_enc_agreed;       /* LMP_encryption_mode_req was accepted, encryption is not on yet */
    uint8_t  sc_pause_rand[8];    /* of the EN_RAND in the last LMP_pause_encryption_aes_req */
    uint8_t  sc_iv[8];            /* in use */
    uint8_t  sc_quiet;            /* btc_lmp_on_tick calls since the last LMP PDU of an encrypted link */
#endif
    btc_lmp_rec_t trace[BTC_LMP_TRACE]; /* a ring: record i is trace[i % BTC_LMP_TRACE] */
    uint16_t      trace_n;              /* PDUs since btc_lmp_start */
    uint8_t       trace_tick;
} btc_lmp_t;

void btc_lmp_init(btc_lmp_t *lmp, const btc_lmp_ops_t *ops,
                  const uint8_t local_bdaddr[6], const char *local_name, const char *pin_code);

void btc_lmp_set_link_key(btc_lmp_t *lmp, const uint8_t link_key[16]);
void btc_lmp_clear_link_key(btc_lmp_t *lmp);

/* Starts LMP setup on a newly established ACL link (`0x0B00`). */
void btc_lmp_start(btc_lmp_t *lmp, const uint8_t peer_bdaddr[6], btc_lmp_goal_t goal);

/* Local change: starts LMP on a link the peer opened, as the peripheral: answers the central's requests and asks for
 * its version and features. btc_lmp_set_peripheral(lmp, false) before btc_lmp_start for a link we open (the role is
 * kept from one start to the next). */
void btc_lmp_start_peripheral(btc_lmp_t *lmp, const uint8_t peer_bdaddr[6]);
void btc_lmp_set_peripheral(btc_lmp_t *lmp, bool peripheral);
/* Local change: whether a central that opens a link to us may pair (Core Spec Vol 3 Part C 4.3, bondable mode). When
 * not, its pairing requests get 0x18 and only a central whose link key we have gets further. A link we open pairs
 * either way. Kept from one start to the next; on after init. */
void btc_lmp_set_pairable(btc_lmp_t *lmp, bool on);

/* Local change: whether the user has a say in a pairing (Core Spec Vol 3 Part C 5.2.2.4 to 5.2.2.6). BTC_CONFIRM_NONE:
 * no, a device that may pair does (Just Works), as upstream. BTC_CONFIRM_ASK: we have a button but no display: a device
 * that opened the link pairs only after a yes; one we connect to was picked by the user already. BTC_CONFIRM_DISPLAY: both
 * devices show a six-digit number to compare (numeric comparison), or we show it and it is typed on the peer (passkey
 * entry, a peer with keys only); with a peer that has neither, as BTC_CONFIRM_ASK. BTC_CONFIRM_KEYBOARD: we have keys and
 * no display: the number that the peer shows is typed here (btc_lmp_pair_key), or the same one on both; with a peer that
 * has neither, as BTC_CONFIRM_ASK. Kept from one start to the next, for pairings that start from now on; BTC_CONFIRM_NONE
 * after init. */
enum { BTC_CONFIRM_NONE = 0, BTC_CONFIRM_ASK, BTC_CONFIRM_DISPLAY, BTC_CONFIRM_KEYBOARD };
enum { BTC_PAIR_COMPARE = 0, BTC_PAIR_ASK, BTC_PAIR_SHOW, BTC_PAIR_TYPE, BTC_PAIR_DONE };
enum { BTC_ANSWER_NONE = 0, BTC_ANSWER_WAIT, BTC_ANSWER_YES, BTC_ANSWER_NO };
void btc_lmp_set_confirm(btc_lmp_t *lmp, uint8_t confirm);
#if SOFTBR_WITH_OOB
/* Local change: pairing with data passed another way (btc_oob.h), which `oob` holds: it stays the caller's, and is changed
 * between two calls only. A device that has our data, or whose data we have, pairs without a question, also when btc_lmp_set_pairable
 * is false; the second pairs with it or not at all. Used up by a pairing, whether it succeeds or fails. NULL: none. */
void btc_lmp_set_oob(btc_lmp_t *lmp, btc_oob_t *oob);
/* A pairing goes by it right now: what it holds must stay as it is. */
bool btc_lmp_oob_busy(const btc_lmp_t *lmp);
/* A pairing with that device is under way, by it or not: what comes for it now is too late, and has to wait. */
bool btc_lmp_pairs_with(const btc_lmp_t *lmp, const uint8_t addr[6]);
#endif
/* The user's answer to the last question. A no to BTC_PAIR_SHOW or _TYPE calls the pairing off, a yes says nothing. No answer in
 * BTC_LMP_PAIR_TICKS ticks (25 to 30 s; the peer waits 30 s for our next message) is a no. After a no BTC_PAIR_DONE
 * comes at once, whenever the peer hears of it. False: nothing was asked. */
#define BTC_LMP_PAIR_TICKS 50u
bool btc_lmp_confirm(btc_lmp_t *lmp, bool yes);
/* A key pressed for BTC_PAIR_TYPE: '0' to '9', up to six; '\b' takes the last one back; '\r' or '\n' is Enter, after at
 * least one digit. Each gives the user BTC_LMP_PAIR_TICKS more, and the peer hears of it (not which digit it is). False: not
 * asked, or not a key that counts now. */
bool btc_lmp_pair_key(btc_lmp_t *lmp, char key);
/* Local change: what a pairing has to prove (Core Spec Vol 3 Part C 5.2.2.8). BTC_LEVEL_CHECKED: that nobody sits between
 * the two devices ("authenticated": a number compared on both or typed on one, or data passed another way). The other
 * device has to have what that takes, and so have we (btc_lmp_set_confirm, btc_lmp_set_oob); else there is no pairing, and
 * no PIN instead. BTC_LEVEL_SECURE: that with Secure Connections on top, so P-256 ("Secure Connections Only"). For pairings
 * from now on: a key that is there already is the caller's to judge, before btc_lmp_set_link_key. Kept from one start to
 * the next; BTC_LEVEL_ANY after init, and always in a build that has none of the checks. */
enum { BTC_LEVEL_ANY = 0, BTC_LEVEL_CHECKED, BTC_LEVEL_SECURE };
void btc_lmp_set_level(btc_lmp_t *lmp, uint8_t level);
/* The link key was made on this link, in a pairing that was checked like that, whatever the level. */
bool btc_lmp_key_checked(const btc_lmp_t *lmp);
/* A pairing is at the point where one of the two users may be thinking it over. */
bool btc_lmp_pairing_waits(const btc_lmp_t *lmp);
void btc_lmp_set_peripheral_rx_slots(btc_lmp_t *lmp, uint8_t slots);
void btc_lmp_set_central_rx_slots(btc_lmp_t *lmp, uint8_t slots); /* local change, see central_rx_slots */

/* Local change, role switch. can: the controller can take either role of a switch; ask: ask for it as the peripheral
 * of a link (once its setup is done, if the peer supports it). Kept from one start to the next; off after init. */
enum { BTC_EP_OFF = 0, BTC_EP_ASKED, BTC_EP_STOPPING, BTC_EP_PAUSED, BTC_EP_RESUMING };
enum { BTC_SW_IDLE = 0, BTC_SW_STOP_ENC, BTC_SW_REQ_SENT, BTC_SW_AGREED };
void btc_lmp_set_role_switch(btc_lmp_t *lmp, bool can, bool ask);
/* HCI_Role_Change from the controller: status 0, the roles are exchanged (central: we are the central now); else the
 * switch failed and the roles are as before. */
void btc_lmp_on_role_change(btc_lmp_t *lmp, uint8_t status, bool central);
/* Ask for a switch now (as the peripheral: to become the central; as the central: to become the peripheral). False
 * when it cannot be asked (no support on either side, or one is under way). */
bool btc_lmp_request_switch(btc_lmp_t *lmp);

/* Local change, voice. on: our controller can do SCO and eSCO (the feature bits say so; else every request is refused
 * with 0x1A as before). Kept from one start to the next; off after init. */
enum { BTC_SYNC_IDLE = 0, BTC_SYNC_ASKED, BTC_SYNC_ON, BTC_SYNC_REMOVING };
void btc_lmp_set_voice(btc_lmp_t *lmp, bool on);
/* Local change, voice: our radio cannot start anything in the slot after a reception (br_radio_caps_t
 * rx_holds_next_slot, the ESP32-C3 and S3): as the central, eSCO without a window only and 1-slot packets of the peer
 * while a link is up. Default BTC_RX_HOLDS_NEXT_SLOT (set by port/rwbt); kept from one start to the next. */
void btc_lmp_set_voice_radio(btc_lmp_t *lmp, bool rx_holds_next_slot);
/* Ask for a link: types BTC_SYNC_EV3 (eSCO with EV3, Tesco 6, Wesco 2 or 0) and/or BTC_SYNC_HV3 (SCO with HV3, CVSD
 * only), air mode 2 (CVSD) or 3 (transparent). With both, eSCO first (when the peer's features have it) and SCO when
 * that fails. False when it cannot be asked (voice off, the peer's features, one under way or up, a role switch). The
 * outcome comes to on_sync (of the last transaction). */
enum { BTC_SYNC_EV3 = 1, BTC_SYNC_HV3 = 2 };
/* A synchronous link is up, on its way up or down, or asked for by our host. */
bool btc_lmp_sync_wanted(const btc_lmp_t *lmp);
bool btc_lmp_sync_open2(btc_lmp_t *lmp, uint8_t types, uint8_t air_mode);
bool btc_lmp_sync_open(btc_lmp_t *lmp, bool esco, uint8_t air_mode); /* one type: EV3 (esco) or HV3 */
/* Remove the link (reason as for HCI_Disconnect, 0x13 for example); on_sync_removed when it is gone. */
bool btc_lmp_sync_close(btc_lmp_t *lmp, uint8_t reason);
/* The controller refused the link LMP agreed on (BR_VS_SCO_ADD answered with `status` after sync_add returned true):
 * removed at LMP level at once (reason 0x0D) and on_sync_removed(0x0D). Nothing when no link is up. */
void btc_lmp_sync_add_failed(btc_lmp_t *lmp, uint8_t status);

/* Local change, Sniff mode: both devices meet only every so often while nothing goes on; the radio is off in between, and
 * what is sent waits for the next meeting. can: the controller has it (the feature bit; else LMP_sniff_req is refused with
 * 0x1A as before). A request of the peer is taken if it fits the supervision timeout (six meetings at least) and nothing
 * plays. after_ticks: ask for it ourselves after so many btc_lmp_on_tick calls without an L2CAP frame, with an interval
 * of t_slots; 0: do not ask. Kept from one start to the next; off after init. */
enum { BTC_SN_OFF = 0, BTC_SN_ASKED, BTC_SN_ON, BTC_SN_LEAVING };
#define BTC_SNIFF_T_MIN    12u
#define BTC_SNIFF_T_MAX    1600u
#define BTC_SNIFF_MEETINGS 6u
/* Slots of the central in which the peripheral listens on after data, when we ask: time for an answer in the same meeting
 * with a peripheral that hears every fourth slot, as ours on the C3 */
#define BTC_SNIFF_TIMEOUT  8u
void btc_lmp_set_sniff(btc_lmp_t *lmp, bool can, uint16_t after_ticks, uint16_t t_slots);
/* What goes on, called often: busy: something plays or is about to (no Sniff mode); the L2CAP frames sent and received
 * since the last call. More than two of ours in about a second end Sniff mode too. */
void btc_lmp_sniff_work(btc_lmp_t *lmp, bool busy, uint32_t sent, uint32_t received);
/* Back to Active mode (LMP_unsniff_req): before the link is ended, for example. False when it is there already. */
bool btc_lmp_sniff_leave(btc_lmp_t *lmp);
/* The interval in slots; 0 in Active mode. */
uint16_t btc_lmp_sniff_slots(const btc_lmp_t *lmp);

/* Local change, Secure Connections (Core Spec Vol 2 Part C 4.2.1.4, 4.2.5, 4.2.7): with a peer that has it too, pairing with
 * P-256, authentication of both sides at once, and AES-CCM, which also proves where each packet comes from. can: it
 * may be offered on the next link (btc_host.cpp lmp_offer_secure: not to every device that connects to us). Off after
 * init. All kept from one start to the next. Without SOFTBR_WITH_SECURE_CONNECTIONS none of these does anything. */
enum { BTC_SA_IDLE = 0, BTC_SA_ASKED, BTC_SA_ANSWERED };
void btc_lmp_set_secure(btc_lmp_t *lmp, bool can);
/* As btc_lmp_set_central_rx_slots and btc_lmp_set_peripheral_rx_slots, for packets with a MIC (4 bytes longer). */
void btc_lmp_set_secure_rx_slots(btc_lmp_t *lmp, uint8_t central, uint8_t peripheral);
/* After btc_lmp_set_link_key: whether that key was made with P-256 (btc_lmp_key_secure when it was saved). Such a key is
 * used with Secure Connections only: a peer that had it and says it has not may be someone else. */
void btc_lmp_set_key_secure(btc_lmp_t *lmp, bool p256);
bool btc_lmp_key_secure(const btc_lmp_t *lmp);
/* Both sides have it: this link is, or will be, encrypted with AES-CCM. */
bool btc_lmp_link_secure(const btc_lmp_t *lmp);
/* BR_VSEVT_MIC_FAILED: the n-th packet with a wrong MIC since this key is in use. */
void btc_lmp_on_mic_failed(btc_lmp_t *lmp, uint8_t n);
/* An encrypted link on which no LMP PDU has come for so many ticks (20 s) is asked for one (LMP_ping_req): "the
 * authenticated payload timeout", 30 s, after which the link counts as useless. */
#define BTC_LMP_PING_TICKS  40u
#define BTC_LMP_QUIET_TICKS 60u

/* Processes an incoming LMP PDU (`BR_VSEVT_LMP_RX`). */
void btc_lmp_on_pdu(btc_lmp_t *lmp, const uint8_t *pdu, uint8_t len);

/* Local change: the link is gone: it is not encrypted any more, whatever comes next. */
void btc_lmp_link_ended(btc_lmp_t *lmp);

/* Notifies LMP engine of controller atomic E0 encryption completion (`BR_VSEVT_ENC_STATE`). */
void btc_lmp_on_encryption_state(btc_lmp_t *lmp, uint8_t status, bool enc_on);

/* Called about twice a second while the link is up, from the context that calls btc_lmp_on_pdu: answers what
 * was left waiting so that it does not run as fast as the link allows. */
void btc_lmp_on_tick(btc_lmp_t *lmp);

/* Local change: nothing will come of this link: its setup failed, or it has been unencrypted for 80 ticks in one go (40
 * to 45 s; an answer in a pairing may take 30 s). For links that others open: the host ends them, since such a link keeps everybody
 * else out. */
#define BTC_LMP_CLEAR_TICKS 80u
/* Local change, the encryption key's age in btc_lmp_on_tick calls (0.5 s). The cipher's clock comes round after 2^28 ticks
 * of the Bluetooth clock, 23.3 h, and "the Link Manager shall refresh the encryption key within" that time (Core Spec Vol 2
 * Part C 4.2.5.8). The central asks for a new key at 20 h; the peripheral at 21 h if it has not; during a call it waits
 * until 22 h. "If the encryption key has not been refreshed ... the link shall be terminated": at 22.5 h. */
#ifndef BTC_LMP_KEY_TICKS
#define BTC_LMP_KEY_TICKS   144000u
#endif
#define BTC_LMP_KEY_PERIPH  (BTC_LMP_KEY_TICKS + BTC_LMP_KEY_TICKS / 20u)
#define BTC_LMP_KEY_LATE    (BTC_LMP_KEY_TICKS + BTC_LMP_KEY_TICKS / 10u)
#define BTC_LMP_KEY_END     (BTC_LMP_KEY_TICKS + BTC_LMP_KEY_TICKS / 8u)
#define BTC_LMP_KEY_RETRY   (BTC_LMP_KEY_TICKS / 240u) /* after a refusal: 5 min */
#define BTC_LMP_EP_TICKS    60u /* a pause that gets no further: the LMP response timeout, 30 s */
bool btc_lmp_link_useless(const btc_lmp_t *lmp);

/* The trace of the link since its btc_lmp_start, oldest record first; returns how many were written to `out`
 * (at most max_out and BTC_LMP_TRACE). */
uint8_t btc_lmp_trace_read(const btc_lmp_t *lmp, btc_lmp_rec_t *out, uint8_t max_out);

/* Portable NIST P-192 (secp192r1) ECDH primitives (exposed for deterministic vector tests).
 * Coordinates `pk_x_le`, `pk_y_le`, `priv_d_le`, `out_dhkey_x_le` are 24-byte Bluetooth little-endian. */
void btc_p192_gen_keypair(const uint8_t rand24_le[24], uint8_t out_priv_d_le[24], uint8_t out_pub_xy_le[48]);
bool btc_p192_compute_dhkey(const uint8_t priv_d_le[24], const uint8_t peer_pub_xy_le[48], uint8_t out_dhkey_x_le[24]);

#ifdef __cplusplus
}
#endif
