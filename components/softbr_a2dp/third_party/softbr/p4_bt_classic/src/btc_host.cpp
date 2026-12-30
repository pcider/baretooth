/* SPDX-License-Identifier: AGPL-3.0-or-later AND MIT */
/* Additional permission under AGPL section 7: see ADDITIONAL-PERMISSION.md */
/*
 * ESP32-P4 Bluetooth Classic host runtime: HCI over the esp_hosted SDIO transport to the ESP32-C6 (Soft-BR in
 * c6_firmware), LMP, L2CAP, SDP, AVDTP and AVRCP, and the SBC stream.
 *  - HCI goes out through esp_hosted_cyberdeck_hci_tx and comes in through a receive callback of esp_hosted, which
 *    the LE Audio host (p4_le_audio) shares: each host takes its own packets and ignores the rest;
 *  - the samples go through a ring that is read once it holds kPcmTargetFrames; a writer that does not wait is
 *    kept there by a small change of the resampling ratio, a writer that waits keeps itself there;
 *  - the controller's counters are kept for bt_classic_get_diag;
 *  - nothing large is static: the runtime, the queues and the task stacks are in PSRAM.
 * Trial records: docs/bt-classic-soft-br.md.
 */
#include "bt_classic.h"

#include <algorithm>
#include <atomic>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <mutex>

#include "br_air.h"
#include "br_engine.h"
#include "br_proto.h"
#include "btc_bonds.h"
#include "btc_eir.h" /* local change */
#include "btc_host_sink.h"
#include "btc_host_voice.h"
#include "btc_l2cap_avdtp.h"
#include "btc_lmp.h"
#include "btc_media_queue.h"
#include "btc_player.h"
#include "btc_afh.h"
#include "btc_lowpass.h"
#include "btc_rate.h"
#include "btc_rx_ring.h"
#include "sbc_enc.h"
#include "softbr_features.h"

#if !SBC_ENC_FIXED
#error "btc_host.cpp needs SBC_ENC_FIXED=1 (stored SBC frames are re-encoded with sbc_transcode_frame)"
#endif

#ifdef ESP_PLATFORM
#include "esp_heap_caps.h"
#include "esp_hosted.h"
#include "esp_hosted_cyberdeck.h"
#include "esp_log.h"
#include "esp_random.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"

namespace {

constexpr const char *kTag     = "bt_classic";
constexpr const char *kBondKey = "bt.classic_bond";

/* The largest H4 packet the controller hands up: an ACL frame whose L2CAP payload fills the MTU this host
 * advertises (H4 type, ACL header, L2CAP header, payload), or an event (H4 type, header, 255 bytes). A frame over
 * the MTU breaks the configuration and is dropped. */
constexpr size_t kRxItemMax = (1u + 4u + 4u + BTC_L2CAP_LOCAL_MTU) > (1u + 2u + 255u)
                                  ? (1u + 4u + 4u + BTC_L2CAP_LOCAL_MTU) : (1u + 2u + 255u);

/* Both are the host's largest buffers (16 KB and 32 KB at these defaults); a host short of RAM can lower them
 * (softbr_memory.h): an audio source receives little (signalling only), and a writer that waits for room keeps the
 * ring near kPcmTargetFrames. */
#ifndef BTC_RX_RING_BYTES
#define BTC_RX_RING_BYTES 16384u
#endif
#ifndef BTC_PCM_RING_FRAMES
#define BTC_PCM_RING_FRAMES 8192u /* ~185 ms stereo PCM @ 44.1 kHz */
#endif
constexpr size_t kRxRingBytes    = BTC_RX_RING_BYTES;
static_assert(kRxRingBytes >= 2u * (kRxItemMax + 2u), "the RX ring must hold two of the longest item");
constexpr size_t   kPcmRingFrames   = BTC_PCM_RING_FRAMES;
constexpr uint32_t kMediaAheadMs    = BTC_MEDIA_AHEAD_MS;
constexpr bool     kAhead           = kMediaAheadMs != 0u;
/* What the ring, with the packets encoded ahead, holds before sound goes out, and what the resampler steers it back to:
 * 50 ms at 44.1 kHz. The writer brings 10 ms at a time on the codec's clock, the reader takes 15 to 23 ms at a time on the
 * system timer's. */
constexpr size_t kPcmTargetFrames = 2205u;
static_assert(kPcmRingFrames >= (kAhead ? 1024u : kPcmTargetFrames + 1024u),
              "the PCM ring must hold the target fill and one write, or 1024 frames with BTC_MEDIA_AHEAD_MS");
constexpr size_t kRingPaceTarget = BTC_MEDIA_RING_PACE(kPcmRingFrames, kPcmTargetFrames, kMediaAheadMs);
static_assert(BTC_MEDIA_PKT_MAX >= BTC_RATE_MAX_DH3 * BR_DEFAULT_DH3_CAP - BTC_RATE_MEDIA_OVERHEAD,
              "the media queue's packets must hold what btc_rate_packing puts into one");
/* What the packets hold at least, at 32 kHz and with 3 frames in each: with less than this the target fill would never
 * be reached, and nothing be heard */
static_assert(!kAhead || (BTC_MEDIA_QUEUE_DEPTH > BTC_MEDIA_DUE_RESERVE &&
                          kRingPaceTarget + kMediaAheadMs * 32u >= kPcmTargetFrames &&
                          kRingPaceTarget + (BTC_MEDIA_QUEUE_DEPTH - BTC_MEDIA_DUE_RESERVE) * 3u * 128u >= kPcmTargetFrames),
              "BTC_MEDIA_AHEAD_MS or BTC_MEDIA_QUEUE_DEPTH is too small for this PCM ring");
/* Stored SBC frames (bt_classic_write_sbc) take the ring's bytes, each after its length in two bytes; one is copied
 * out into the stream task's PCM frame buffer (128 stereo samples) before it is re-encoded, which bounds its size
 * (a 16-block joint stereo frame up to bitpool 249). */
constexpr size_t kRingBytes    = kPcmRingFrames * 2u * sizeof(int16_t);
constexpr size_t kSbcStoredMax = 128u * 2u * sizeof(int16_t);
#ifndef BTC_MAX_SCAN_DEVICES
#define BTC_MAX_SCAN_DEVICES 24
#endif
#ifndef BTC_EVT_STACK
#define BTC_EVT_STACK 12288
#endif
#ifndef BTC_SBC_STACK
#define BTC_SBC_STACK 12288
#endif
constexpr int    kMaxScanDevices = SOFTBR_WITH_SCAN != 0 ? BTC_MAX_SCAN_DEVICES : 1;
constexpr int    kSignalCreds    = 4;     /* local change: of the engine's packets, those media does not get */
constexpr int    kMaxFlightCreds = (int)BR_ACL_TX_CREDITS - kSignalCreds;
static_assert(kMaxFlightCreds >= 4, "BR_ACL_TX_CREDITS: at least 8");
constexpr uint8_t kReqStart   = 1u << 0; /* BtcRuntime::upper_req */
constexpr uint8_t kReqSuspend = 1u << 1;
constexpr uint8_t kReqVolume  = 1u << 2;
constexpr uint8_t kReqSinkKey   = 1u << 3; /* local change: the sink role's (sink_work) */
constexpr uint8_t kReqSinkTrack = 1u << 4;
constexpr uint8_t kReqSinkDelay = 1u << 5;
constexpr uint8_t kReqCodec     = 1u << 6; /* local change: AAC pass-through (BtcRuntime::codec_want) */
constexpr uint8_t kReqPlayer    = 1u << 7; /* local change: a source's player changed; a sink's battery did */
constexpr uint16_t kReqSinkBrowse = 1u << 8; /* local change: s_browse_req */
constexpr uint16_t kReqSinkPicture = 1u << 9; /* local change: s_picture */

struct BtcRuntime {
    /* Local change: `lmp` and `upper` are the event task's; what another task does to them (the stream task's media
     * packets, a link started or ended from the API) it does under proto_mtx (ProtoLock). Order: api_mtx, proto_mtx,
     * state_mtx, pcm_mtx. Never held while waiting for the controller. */
    SemaphoreHandle_t    proto_mtx    = nullptr;
    std::mutex           api_mtx;
    std::mutex           state_mtx;
    std::mutex           pcm_mtx;
    portMUX_TYPE         rx_spin = portMUX_INITIALIZER_UNLOCKED;

    SemaphoreHandle_t    rx_sem       = nullptr;
    SemaphoreHandle_t    cmd_sem      = nullptr;
    SemaphoreHandle_t    inq_sem      = nullptr;
    SemaphoreHandle_t    conn_sem     = nullptr;
    SemaphoreHandle_t    setup_sem    = nullptr;
    TaskHandle_t         evt_task     = nullptr;
    TaskHandle_t         stream_task  = nullptr;

    bt_classic_config_t  cfg          = BT_CLASSIC_CONFIG_DEFAULT();
    char                 dev_name[64] = "Tab5 Classic";
    char                 pin_str[16]  = "0000";

    bool                 initialized      = false;
    bool                 c6_ready         = false;
    uint8_t              local_bdaddr[6]  = {0x36, 0x10, 0x22, 0x33, 0x44, 0x55};

    /* Synchronous HCI Command wait */
    std::atomic<uint16_t> wait_opcode{0};
    uint8_t              cmd_status       = 0xFFu;
    uint8_t              cmd_ret[252]     = {};
    uint8_t              cmd_ret_len      = 0u;

    /* Inquiry & Page wait */
    bool                 scanning_active  = false;
    bt_classic_device_t  scan_devs[kMaxScanDevices] = {};
    int                  scan_count       = 0;

    uint8_t              conn_status      = 0xFFu;
    std::atomic<bool>    acl_up{false};
    bool                 incoming         = false; /* local change: the peer opened the link (we are its peripheral) */
    uint8_t              scan_enable      = 0u;
    bool                 setup_ok         = false;
    uint8_t              setup_err        = 0u;
    /* Where the traces are copied to before they are printed: here, in PSRAM with the rest, and neither on the
     * caller's stack nor in the internal RAM. */
    btc_lmp_rec_t        lmp_trace_copy[BTC_LMP_TRACE]     = {};
    btc_upper_rec_t      l2cap_trace_copy[BTC_UPPER_TRACE] = {};
    std::atomic<bool>    avdtp_ready_flag{false};

    /* ACL TX flow-control credits for handle 0x0B00 */
    std::atomic<int>     acl_credits{kMaxFlightCreds};
    std::atomic<int64_t> last_credit_us{0};

    /* The remembered devices, most recently used first (btc_bonds.h); under state_mtx */
    btc_bonds_t          bonds            = {};

    /* Live status & media command */
    bt_classic_status_t  status           = {};
    std::atomic<uint32_t> media_cmd{0}; /* local change: up to four of them (cmd_push) */
    std::atomic<uint8_t> volume{200}; /* 0..255 (~78%) */
    /* What other tasks want from the upper layer (kReq*): the event task, which runs everything else in that
     * layer, does it. */
    std::atomic<uint16_t> upper_req{0};
    std::atomic<bool>    reset_due{false}; /* local change: see end_if_due */

    /* Protocol engines */
    btc_lmp_t            lmp              = {};
#if SOFTBR_WITH_OOB
    btc_oob_t            oob              = {}; /* local change: pairing data passed another way; under proto_mtx */
    std::atomic<uint32_t> cod             = { 0u }; /* the class of device that was set */
#endif
    btc_upper_t          upper            = {};
    sbc_enc_t            sbc              = {};
    sbc_params_t         sbc_cfg          = {};

    /* RX Queue from SDIO thread -> evt_task */
    uint8_t             *rx_buf           = nullptr; /* kRxRingBytes, allocated apart from the runtime */
    btc_rx_ring_t        rx_ring          = {};

    /* Stereo PCM Ring Buffer + Fractional Linear Resampler */
    int16_t             *pcm_ring = nullptr; /* kPcmRingFrames stereo frames, allocated apart */
    size_t               pcm_r            = 0u;
    size_t               pcm_w            = 0u;
    size_t               pcm_avail        = 0u;
    uint32_t             resamp_phase_q16 = 0u;
    int16_t              resamp_prev_l    = 0;
    int16_t              resamp_prev_r    = 0;
    bool                 resamp_has_prev  = false;
    /* 44.1 or 48 kHz PCM going to a 32 kHz stream passes this low-pass first (btc_lowpass.h); reset with the
     * resampler. lp_pending: the caller's next input frame is already through the filter, as lp_l/lp_r (the ring
     * filled before it was used up; the caller hands it over again, and it must not pass the filter twice). */
    int16_t              lp_hist[BTC_LOWPASS_TAPS][2] = {};
    uint8_t              lp_pos           = 0u;
    bool                 lp_pending       = false;
    int16_t              lp_l             = 0;
    int16_t              lp_r             = 0;
    bool                 pcm_primed       = false; /* the ring reached its target and is being read */
    int64_t              pcm_last_write_us = 0;
    bool                 pcm_paced        = false; /* local change: the last writer waits for room (wait_for_room) */
    /* The ring holds stored SBC frames instead of PCM: then sbc_r, sbc_w and sbc_bytes count its bytes and pcm_avail
     * the samples those frames carry, so that the target fill, the writer's wait and the underruns work as for PCM.
     * A write of the other kind empties the ring. */
    bool                 src_sbc          = false;
    size_t               sbc_r            = 0u;
    size_t               sbc_w            = 0u;
    size_t               sbc_bytes        = 0u;

    /* Media packets waiting for room in the controller (btc_media_queue.h): the stream task's alone. Local change:
     * allocated apart, so that a sink, which sends none, does without its 16 KB. */
    btc_media_queue_t    *media_q          = nullptr;
    /* Coded-ahead SBC samples held in media_q (ahead + open), and ring_clear handshaking with the stream task. */
    std::atomic<uint32_t> ahead_samples{0u};
    std::atomic<uint32_t> ahead_clear_req{0u};
    std::atomic<uint32_t> sbc_cfg_gen{0u};   /* local change: goes up when sbc_cfg is negotiated (under state_mtx) */
    std::atomic<uint32_t> ahead_clear_ack{0u};

#if SOFTBR_WITH_AAC
    /* Local change: AAC pass-through (btc_aac.h). With src_aac the ring holds access units as it holds stored SBC
     * frames (sbc_r, sbc_w, sbc_bytes; pcm_avail counts their samples). aac_on while the stream is AAC; aac_tx numbers
     * its packets (under pcm_mtx). A change of codec asked for, and its result: BTC_SWITCH_*, or kCodecAsked until the
     * event task has taken the request. */
    bool                 src_aac          = false;
    std::atomic<bool>    aac_on{false};
    uint32_t             aac_rate         = 0u;
    btc_aac_tx_t         aac_tx           = {};
    uint8_t              codec_want       = 0u;
    uint8_t              codec_channels   = 0u;
    uint32_t             codec_rate       = 0u;
    uint32_t             codec_bitrate    = 0u;
    std::atomic<uint8_t> codec_result{0u};
#endif

    /* The controller's counters as it last reported them (bt_classic_get_diag); written in the receive thread. */
    portMUX_TYPE         diag_spin        = portMUX_INITIALIZER_UNLOCKED;
    bt_classic_diag_t    c6               = {};

    /* The hop map (btc_afh.h), the stream task's. afh_tried/afh_heard: the last window's channel counts
     * (BR_VS_GET_CHAN_WINDOW), written by the receive thread when the stream task asked for them, then afh_fresh set;
     * read by the stream task, which asks again only ten seconds later. afh_streamed: the stream ran all through that
     * window. afh_on: this link's first map went out and the speaker takes maps. */
    btc_afh_t            afh              = {};
    std::atomic<bool>    afh_on{false};
    std::atomic<bool>    afh_fresh{false};
    bool                 afh_streamed     = false;
    uint8_t              afh_tried[BR_NUM_CHANNELS] = {};
    uint8_t              afh_heard[BR_NUM_CHANNELS] = {};
};
static_assert(BTC_AFH_CHANNELS == BR_NUM_CHANNELS, "btc_afh.h counts the Classic channels");

BtcRuntime *g_rt = nullptr;

/* Local change: `copy` runs under `m`, for the functions that only tell an application how things are. It may ask while
 * it holds a lock of its own. FreeRTOS lifts the holder of a mutex to the priority of a task that waits for it, and
 * lowers it again only when it holds no mutex at all: a program that asked while it drew a page stayed at the stream
 * task's priority until the page was done, and the task that brings the sound did not run. So the scheduler stands
 * still for the copy: on one core nobody can begin to wait meanwhile. `copy` must not block. */
template <typename F> void read_briefly(std::mutex &m, F copy)
{
    for (;;) {
        vTaskSuspendAll();
        const bool got = m.try_lock();
        if (got) {
            copy();
            m.unlock();
        }
        (void)xTaskResumeAll();
        if (got) {
            return;
        }
        vTaskDelay(1);
    }
}

/* Local change: the A2DP sink role (btc_host_sink.h), set before the host starts. Without it (SOFTBR_WITH_SINK 0) the
 * test is constant and the role's code goes. */
static btc_host_sink_cfg_t   s_sink = {};
static bool                  s_sink_role = false;
static std::atomic<uint32_t> s_sink_keys{0}; /* what waits for the event task (cmd_push) */
static std::atomic<uint8_t>  s_sink_battery{0xFFu};
static std::atomic<uint16_t> s_sink_delay{0}; /* what btc_host_sink_set_delay set last: written from any task */
static inline __attribute__((always_inline)) bool is_sink(void)
{
    /* the only role that is built in: always */
    return SOFTBR_WITH_SINK != 0 && ((SOFTBR_WITH_SOURCE == 0 && SOFTBR_WITH_VOICE == 0) || s_sink_role);
}

/* Local change: calls (btc_host_voice.h): the only role, set before the host starts, which then has no stream like the
 * sink; or next to the music of a source or a sink that runs (s_voice_only false). */
static btc_voice_ops_t s_voice = {};
static bool            s_voice_role = false;
static bool            s_voice_only = true;
static std::atomic<bool> s_voice_up{false}; /* the service level connection (btc_host_voice_up) */
static uint16_t        s_voice_recs = 0u;
static std::atomic<bool> s_voice_end{false}; /* the link was ended by another task: the event task tells the role */
static br_sco_diag_t   s_sco_diag = {};      /* the controller's counters of the synchronous link (rx_spin) */
/* Local change, voice2: BR_VS_SCO_ADD refused by the controller after LMP agreed (receive thread to event task) */
static std::atomic<uint8_t> s_sco_add_fail{0u};
/* Local change, voice2: tests of the voice role (btc_host_voice_set_test), the event task's counters */
static btc_voice_test_t s_vtest = {};        /* written by any task, read by the event task: under s_vtest_spin */
static portMUX_TYPE s_vtest_spin = portMUX_INITIALIZER_UNLOCKED;
static std::atomic<bool> s_vtest_new{false};
static btc_voice_test_t vtest_get(void)
{
    portENTER_CRITICAL(&s_vtest_spin);
    const btc_voice_test_t t = s_vtest;
    portEXIT_CRITICAL(&s_vtest_spin);
    return t;
}
static uint32_t s_vtest_maps = 0u;
static inline __attribute__((always_inline)) bool is_voice(void)
{
    return SOFTBR_WITH_VOICE != 0 && ((SOFTBR_WITH_SOURCE == 0 && SOFTBR_WITH_SINK == 0) || s_voice_role);
}
/* Calls and no music: no A2DP on this host */
static inline __attribute__((always_inline)) bool voice_only(void)
{
    return is_voice() && ((SOFTBR_WITH_SOURCE == 0 && SOFTBR_WITH_SINK == 0) || s_voice_only);
}
static inline __attribute__((always_inline)) bool no_stream(void)
{
    return SOFTBR_WITH_SOURCE == 0 || is_sink() || voice_only();
}

/* Local change: a source with calls has one link for both, and the stream gives way: it is suspended as soon as either
 * side asks for the audio of a call, no media goes out from then on (s_call), and it starts again when that audio has
 * been gone for kCallGoneTicks (a second attempt with the other codec, or the next call, may follow at once). */
static std::atomic<bool>  s_call{false};
static std::atomic<bool>  s_call_resume{false}; /* the stream starts again after it */
static uint8_t            s_call_gone = 0u;     /* ticks without it; the event task's */
constexpr uint8_t         kCallGoneTicks = 2u;
static inline __attribute__((always_inline)) bool stream_and_calls(void)
{
    return is_voice() && !no_stream();
}
/* The link is set up as far as it will be: a device with calls and no music (connect_internal). */
static std::atomic<bool>  s_no_music{false};
constexpr int64_t         kMusicWaitUs = 6000000;

/* Local change: the peer opened the link; never without the peripheral role */
static inline __attribute__((always_inline)) bool came_in(const BtcRuntime *rt)
{
    return SOFTBR_WITH_INCOMING != 0 && rt->incoming;
}

/* Local change: page attempts per connect (upstream: a constant 3). */
static unsigned s_page_attempts = 3u;

extern "C" void bt_classic_set_page_attempts(unsigned n)
{
    s_page_attempts = (n < 1u) ? 1u : (n > 20u ? 20u : n);
}

extern "C" unsigned bt_classic_get_page_attempts(void)
{
    return s_page_attempts;
}

static void format_cod_fallback_name(const uint8_t bd[6], uint32_t cod, char *out, size_t cap)
{
    uint8_t major = (uint8_t)((cod >> 8) & 0x1Fu);
    uint8_t minor = (uint8_t)((cod >> 2) & 0x3Fu);
    /* Local change: English placeholders (upstream: Polish). Shown when the device's name could not be read. cod 0: the
     * class is not known either (upstream said headphones, which a sink or a voice device mostly is not talking to). */
    const char *prefix = "BT device";
    if (major == 0x04u) {
        if (minor == 0x01u || minor == 0x02u || minor == 0x06u) {
            prefix = "BT headphones";
        } else if (minor == 0x05u || minor == 0x04u || minor == 0x08u || minor == 0x0Au) {
            prefix = "BT speaker";
        } else {
            prefix = "Audio BT";
        }
    } else if ((cod & 0x040000u) != 0u) {
        prefix = "Audio BT";
    }
    std::snprintf(out, cap, "%s (%02X:%02X:%02X)", prefix, bd[2], bd[1], bd[0]);
}

static bool is_cod_audio_sink(uint32_t cod)
{
    uint8_t major = (uint8_t)((cod >> 8) & 0x1Fu);
    return (major == 0x04u) || ((cod & 0x040000u) != 0u);
}

/* A name from one field of the runtime to another. A record found by its address and the destination are different
 * objects, but the compiler cannot see that, and snprintf's arguments must not overlap: through a buffer. */
static void copy_name(char *dst, size_t cap, const char *src)
{
    char tmp[64];
    std::snprintf(tmp, sizeof(tmp), "%s", src);
    std::snprintf(dst, cap, "%s", tmp);
}

/* Local change: proto_mtx for as long as this lives. The API's tasks and the stream task wait only so long: a callback
 * of the application may keep the event task, and then nobody may hang on it. */
class ProtoLock {
public:
    ProtoLock(BtcRuntime *rt, TickType_t wait)
        : m_(rt->proto_mtx), held_(xSemaphoreTakeRecursive(rt->proto_mtx, wait) == pdTRUE) {}
    ~ProtoLock() { if (held_) xSemaphoreGiveRecursive(m_); }
    ProtoLock(const ProtoLock &) = delete;
    ProtoLock &operator=(const ProtoLock &) = delete;
    bool held() const { return held_; }
private:
    SemaphoreHandle_t m_;
    bool              held_;
};
constexpr uint32_t kProtoWaitMs = 2000u;

/* The record of a remembered device, nullptr when it is not remembered. Under state_mtx. */
static void *runtime_calloc(size_t n, size_t size)
{
#if BTC_SINGLE_CHIP
    /* Single-chip build: no PSRAM, internal RAM only. */
    void *mem = heap_caps_calloc(n, size, MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
#else
    void *mem = heap_caps_calloc(n, size, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
#endif
    return mem ? mem : std::calloc(n, size);
}

static btc_bond_t *bond_of(BtcRuntime *rt, const uint8_t addr[6])
{
    const int at = btc_bonds_find(&rt->bonds, addr);
    return at >= 0 ? &rt->bonds.items[at] : nullptr;
}

static void save_bonds_locked(BtcRuntime *rt)
{
    rt->status.bonded = rt->bonds.count > 0u;
    if (SOFTBR_WITH_BONDS == 0) {
        return;
    }
    if (rt->bonds.count == 0u) {
        if (rt->cfg.kv.erase) {
            rt->cfg.kv.erase(rt->cfg.kv.ctx, kBondKey);
        }
        return;
    }
    uint8_t buf[BTC_BONDS_STORE_MAX];
    const size_t n = btc_bonds_store(&rt->bonds, buf, sizeof(buf));
    if (n > 0u && rt->cfg.kv.set) {
        rt->cfg.kv.set(rt->cfg.kv.ctx, kBondKey, buf, n);
    }
}

static void load_bonds_locked(BtcRuntime *rt)
{
    rt->bonds = {};
    if (SOFTBR_WITH_BONDS == 0 || !rt->cfg.kv.get) {
        return;
    }
    uint8_t buf[BTC_BONDS_STORE_MAX];
    size_t got = 0u;
    if (rt->cfg.kv.get(rt->cfg.kv.ctx, kBondKey, buf, sizeof(buf), &got) == 0 &&
        btc_bonds_load(&rt->bonds, buf, got) && rt->bonds.count > 0u) {
        const btc_bond_t &last = rt->bonds.items[0];
        rt->status.bonded = true;
        memcpy(rt->status.peer_addr, last.addr, 6u);
        std::snprintf(rt->status.peer_name, sizeof(rt->status.peer_name), "%s", last.name);
        ESP_LOGI(kTag, "Classic: %u remembered device(s), last used '%s'", (unsigned)rt->bonds.count,
                 last.name);
    }
}

/* ---- Raw HCI TX Helpers ---- */
static bool send_hci_cmd_sync(BtcRuntime *rt, uint16_t opcode, const uint8_t *params, uint8_t plen,
                              uint32_t timeout_ms, uint8_t *out_status = nullptr,
                              uint8_t *out_ret = nullptr, uint8_t *out_ret_len = nullptr)
{
    uint8_t h4[260];
    h4[0] = BR_H4_CMD;
    h4[1] = (uint8_t)(opcode & 0xFFu);
    h4[2] = (uint8_t)((opcode >> 8) & 0xFFu);
    h4[3] = plen;
    if (plen > 0u && params != nullptr) {
        memcpy(&h4[4], params, plen);
    }

    xSemaphoreTake(rt->cmd_sem, 0); /* Drain stale signal */
    rt->cmd_status  = 0xFFu;
    rt->cmd_ret_len = 0u;
    rt->wait_opcode.store(opcode, std::memory_order_release);

    if (esp_hosted_cyberdeck_hci_tx(h4, (uint16_t)(4u + plen)) != 0) {
        rt->wait_opcode.store(0u, std::memory_order_release);
        return false;
    }

    if (xSemaphoreTake(rt->cmd_sem, pdMS_TO_TICKS(timeout_ms)) != pdTRUE) {
        rt->wait_opcode.store(0u, std::memory_order_release);
        return false;
    }

    if (out_status) *out_status = rt->cmd_status;
    if (out_ret && out_ret_len) {
        *out_ret_len = rt->cmd_ret_len;
        if (rt->cmd_ret_len > 0u) {
            memcpy(out_ret, rt->cmd_ret, rt->cmd_ret_len);
        }
    }
    return rt->cmd_status == 0x00u;
}

static void send_hci_cmd_fire_and_forget(uint16_t opcode, const uint8_t *params, uint8_t plen)
{
    uint8_t h4[64];
    if (4u + plen > sizeof(h4)) {
        return;
    }
    h4[0] = BR_H4_CMD;
    h4[1] = (uint8_t)(opcode & 0xFFu);
    h4[2] = (uint8_t)((opcode >> 8) & 0xFFu);
    h4[3] = plen;
    if (plen > 0u && params != nullptr) {
        memcpy(&h4[4], params, plen);
    }
    (void)esp_hosted_cyberdeck_hci_tx(h4, (uint16_t)(4u + plen));
}

/* What the stream task and the receive thread tell bt_classic_get_diag and each other. */
static std::atomic<uint16_t> s_media_waiting{0};
static std::atomic<uint16_t> s_media_most{0}; /* most waiting at once since the last bt_classic_get_diag */
static std::atomic<uint32_t> s_media_lost{0};
static std::atomic<uint16_t> s_media_mtu{0};  /* the speaker's MTU on the media channel */
static std::atomic<uint8_t>  s_busy_pct{0};   /* the link's load in the last rate window */
static std::atomic<uint8_t>  s_hop_channels{0}; /* channels in the hop map; 0 until the link's first map */
static std::atomic<uint16_t> s_hop_changes{0};  /* maps sent after the first one, this boot */
static std::atomic<uint32_t> s_rate_windows{0};
/* Local change: up by one when the link stops to carry anything (a role switch, encryption that pauses) and when it goes
 * on: odd while it stands still. Written by the event task. */
static std::atomic<uint32_t> s_standstills{0};
static std::atomic<uint32_t> s_bitpool_up{0};
static std::atomic<uint32_t> s_bitpool_down{0};
static std::atomic<uint32_t> s_l2cap_rx{0};
static std::atomic<uint32_t> s_pcm_underruns{0};
static std::atomic<uint32_t> s_pcm_silent{0}; /* samples of silence sent since the first sound */
static std::atomic<bool>     s_pcm_heard{false};
static std::atomic<uint32_t> s_pcm_dropped{0};
static std::atomic<uint32_t> s_stops{0}; /* bt_classic_stop: a write that waited meanwhile is not taken */
static std::atomic<uint16_t> s_soft_gain_q15{32767}; /* for a speaker that does not set the level itself */
static std::atomic<uint8_t>  s_rate_up_pct{BTC_RATE_UP_PCT};   /* bt_classic_set_link_limits */
static std::atomic<uint8_t>  s_rate_down_pct{BTC_RATE_DOWN_PCT};
static std::atomic<bool>     s_prefer_32k{false}; /* bt_classic_set_prefer_32k; the upper layer takes it per link */

/* The upper layer, for a link that ended or one about to start, with the sample rate preference of the moment. */
static void upper_reset(BtcRuntime *rt)
{
    btc_upper_reset(&rt->upper);
#if SOFTBR_WITH_TRACK_INFO
    btc_player_streaming(false); /* the stream went without on_stream_state */
#endif
#if SOFTBR_WITH_AAC
    rt->aac_on.store(false, std::memory_order_release); /* the next link starts with SBC */
#endif
    btc_upper_set_prefer_32k(&rt->upper, s_prefer_32k.load(std::memory_order_relaxed));
}

/* The link's load for btc_rate.h: the time in which the controller held data that had not gone out yet. It
 * starts when a frame is handed over while nothing was on its way, and ends when the controller has given every
 * credit back; s_link_busy_us collects it for the stream task's window. */
static std::atomic<int64_t>  s_link_busy_since_us{0};
static std::atomic<uint32_t> s_link_busy_us{0};
/* Local change: BR_VS_GET_LOAD's answer, answers in the low half, spare ones in the high half; 0: none. Written by the
 * receive thread. */
static std::atomic<uint32_t> s_load{0};
#if SOFTBR_WITH_ERTM
static std::atomic<bool>     s_gap_waits{false}; /* for the radio to have nothing to send */
static std::atomic<bool>     s_link_emptied{false}; /* it had nothing, and no music waited, since the last frame (btc_gap_idle) */
#endif

/* The controller's counters for the link, as BR_VS_GET_DIAG returns them: what goes out, what comes back and how
 * the peer answers. Receive thread. */
static void keep_c6_diag(BtcRuntime *rt, const uint8_t *ret, size_t len)
{
    br_diag_stats_t d;
    memcpy(&d, ret, sizeof(d));
    const uint8_t *b = ret + sizeof(d);
    portENTER_CRITICAL(&rt->diag_spin);
    bt_classic_diag_t &o = rt->c6;
    o.slots_tx = d.slots_tx;
    o.slots_rx = d.slots_rx;
    o.slots_skipped = d.slots_skipped;
    o.pairs_lost = d.pairs_lost;
    o.rx_sync_ok = d.rx_sync_ok;
    o.rx_hec_ok = d.rx_hec_ok;
    o.rx_hec_err = d.rx_hec_err;
    o.rx_crc_ok = d.rx_crc_ok;
    o.rx_crc_err = d.rx_crc_err;
    o.tx_acks = d.tx_acks;
    o.tx_naks = d.tx_naks;
    o.tx_retrans = d.tx_retrans;
    o.acl_sdu_tx = d.acl_sdu_tx;
    o.lmp_tx = d.lmp_tx_cnt;
    o.lmp_rx = d.lmp_rx_cnt;
    /* Then the build times: 6 bytes from an engine without the keystream counters, 10 with them (local change M1);
     * then the link's 10 bytes; then, from local change M3 on, 14 bytes of turnaround. */
    const size_t   extra = len > sizeof(d) ? len - sizeof(d) : 0u;
    const size_t   bt    = extra >= 20u ? 10u : 6u;
    const uint8_t *l     = b + bt;
    if (extra >= 6u) {
        o.pairs_late         = (uint16_t)(b[0] | (b[1] << 8));
        o.build_longest_us   = (uint16_t)(b[2] | (b[3] << 8));
        o.build_allowance_us = (uint16_t)(b[4] | (b[5] << 8));
    }
    if (bt == 10u) {
        o.ks_hits   = (uint16_t)(b[6] | (b[7] << 8));
        o.ks_misses = (uint16_t)(b[8] | (b[9] << 8));
    }
    if (extra >= bt + 3u) {
        o.tx_max_slots  = l[0];
        o.tx_size_level = l[1];
        o.tx_flushes    = l[2];
    }
    if (extra >= bt + 10u) {
        o.size_strikes  = l[3];
        o.probes        = (uint16_t)(l[4] | (l[5] << 8));
        o.pairs_refused = (uint16_t)(l[6] | (l[7] << 8));
        /* The controller starts this one again with every answer: keep the longest since the link came up. */
        o.silent_run_max = std::max<uint16_t>(o.silent_run_max, (uint16_t)(l[8] | (l[9] << 8)));
    }
    if (bt == 10u && extra >= bt + 10u + 14u) {
        const uint8_t *t = l + 10;
        for (int i = 0; i < 5; i++) {
            o.gap_slots[i] = (uint16_t)(t[i * 2] | (t[i * 2 + 1] << 8));
        }
        o.fast_allowance_us = (uint16_t)(t[10] | (t[11] << 8));
        o.fast_picks        = (uint16_t)(t[12] | (t[13] << 8));
    }
    o.c6_reports++;
    portEXIT_CRITICAL(&rt->diag_spin);
}

/* The gaps in the speaker's answers, as BR_VS_GET_GAPS returns (and forgets) them: summed up. Receive thread. */
static void keep_c6_gaps(BtcRuntime *rt, const uint8_t *ret, size_t len)
{
    const unsigned n      = ret[0];
    const unsigned missed = (unsigned)ret[1] | ((unsigned)ret[2] << 8);
    if (len < 3u + 8u * n) {
        return;
    }
    portENTER_CRITICAL(&rt->diag_spin);
    bt_classic_diag_t &o = rt->c6;
    o.gaps_unrecorded += missed;
    for (unsigned i = 0; i < n; i++) {
        const uint8_t *g = &ret[3u + 8u * i];
        const unsigned len_100us = (unsigned)g[4] | ((unsigned)g[5] << 8);
        const unsigned pairs     = (unsigned)g[6] | ((unsigned)g[7] << 8);
        o.gaps++;
        o.gap_pairs += pairs;
        o.gap_total_100us += len_100us;
        o.gap_longest_100us = std::max<uint16_t>(o.gap_longest_100us, (uint16_t)len_100us);
    }
    portEXIT_CRITICAL(&rt->diag_spin);
}

/* Pairs answered per RF channel, as BR_VS_GET_CHAN_STATS returns them: one character per channel 0..78, '0'..'9'
 * for the tenth of its pairs that got an answer, '-' for a channel with fewer than four pairs. Receive thread. */
static void keep_c6_chan(BtcRuntime *rt, const uint8_t *tried, const uint8_t *heard)
{
    char row[BR_NUM_CHANNELS + 1u];
    for (size_t ch = 0; ch < BR_NUM_CHANNELS; ch++) {
        const unsigned tenth = tried[ch] ? (unsigned)heard[ch] * 10u / tried[ch] : 0u;
        row[ch] = (tried[ch] < 4u) ? '-' : (char)('0' + (tenth > 9u ? 9u : tenth));
    }
    row[BR_NUM_CHANNELS] = '\0';
    portENTER_CRITICAL(&rt->diag_spin);
    memcpy(rt->c6.chan_row, row, sizeof(row));
    portEXIT_CRITICAL(&rt->diag_spin);
}

/* The counts of one window (BR_VS_GET_CHAN_WINDOW), for the stream task's hop map. Receive thread. */
static void keep_chan_window(BtcRuntime *rt, const uint8_t *tried, const uint8_t *heard)
{
    memcpy(rt->afh_tried, tried, BR_NUM_CHANNELS);
    memcpy(rt->afh_heard, heard, BR_NUM_CHANNELS);
    rt->afh_fresh.store(true, std::memory_order_release);
}

/* LMP_set_AFH with `map` (bit n: channel n), through the controller, which picks the instant. */
static void send_afh_map(const uint8_t map[10])
{
    uint8_t afh[18];
    afh[0] = BR_VENDOR_MAGIC_0;
    afh[1] = BR_VENDOR_MAGIC_1;
    afh[2] = BR_VENDOR_MAGIC_2;
    afh[3] = BR_VENDOR_MAGIC_3;
    afh[4] = BR_VS_SET_AFH;
    afh[5] = (uint8_t)(BR_ACL_HANDLE_BASE & 0xFFu);
    afh[6] = (uint8_t)((BR_ACL_HANDLE_BASE >> 8) & 0xFFu);
    afh[7] = 1u; /* AFH on */
    memcpy(&afh[8], map, 10u);
    send_hci_cmd_fire_and_forget(BR_HCI_OP_VENDOR_BRC6, afh, sizeof(afh));
}

/* A new channel window: the hop map follows it (btc_afh.h). Stream task; nothing is printed here, the diagnostics
 * show the map (bt_classic_get_diag). */
static void __attribute__((noinline)) afh_update(BtcRuntime *rt)
{
    if (SOFTBR_WITH_HOP_MAP == 0 || !rt->acl_up || !rt->afh_on.load(std::memory_order_acquire) ||
        !btc_afh_window(&rt->afh, rt->afh_tried, rt->afh_heard, rt->afh_streamed)) {
        return;
    }
    send_afh_map(rt->afh.map);
    s_hop_channels.store(btc_afh_used(&rt->afh), std::memory_order_relaxed);
    s_hop_changes.fetch_add(1u, std::memory_order_relaxed);
}

/* ---- LMP & Upper Layer Callbacks (invoked on evt_task / stream_task) ---- */
static void cb_send_lmp(void *ctx, const uint8_t *pdu, uint8_t len)
{
    (void)ctx;
    if (!pdu || len == 0u || len > BR_MAX_DM1_BYTES) {
        return;
    }
    uint8_t p[8 + BR_MAX_DM1_BYTES];
    p[0] = BR_VENDOR_MAGIC_0;
    p[1] = BR_VENDOR_MAGIC_1;
    p[2] = BR_VENDOR_MAGIC_2;
    p[3] = BR_VENDOR_MAGIC_3;
    p[4] = BR_VS_SEND_LMP;
    p[5] = (uint8_t)(BR_ACL_HANDLE_BASE & 0xFFu);
    p[6] = (uint8_t)((BR_ACL_HANDLE_BASE >> 8) & 0xFFu);
    p[7] = len;
    memcpy(&p[8], pdu, len);
    send_hci_cmd_fire_and_forget(BR_HCI_OP_VENDOR_BRC6, p, (uint8_t)(8u + len));
}

/* The peer's word on multi-slot packets goes to the controller, which sends 1-slot packets until then. */
static void cb_on_peer_max_slots(void *ctx, uint8_t slots, uint8_t why, uint8_t err)
{
    (void)ctx;
    static const char *const kWhy[] = { "the speaker sent LMP_max_slot", "the speaker accepted our LMP_max_slot_req",
                                        "the speaker refused our LMP_max_slot_req" };
    ESP_LOGD(kTag, "ACL packets to the speaker: up to %u slot(s) (%s%s%02X)", (unsigned)slots,
             why < 3u ? kWhy[why] : "?", why == 2u ? ", reason 0x" : ", ", (unsigned)err);
    const uint8_t p[6] = { BR_VENDOR_MAGIC_0, BR_VENDOR_MAGIC_1, BR_VENDOR_MAGIC_2, BR_VENDOR_MAGIC_3,
                           BR_VS_SET_TX_SLOTS, slots };
    send_hci_cmd_fire_and_forget(BR_HCI_OP_VENDOR_BRC6, p, sizeof(p));
}

/* Local change: as the central, the longest packet the peripheral may send us (we tell it next with LMP). */
static void cb_on_rx_slots(void *ctx, uint8_t slots)
{
    (void)ctx;
    ESP_LOGI(kTag, "ACL packets from the peer: up to %u slot(s)", (unsigned)slots);
    const uint8_t p[6] = { BR_VENDOR_MAGIC_0, BR_VENDOR_MAGIC_1, BR_VENDOR_MAGIC_2, BR_VENDOR_MAGIC_3,
                           BR_VS_SET_RX_SLOTS, slots };
    send_hci_cmd_fire_and_forget(BR_HCI_OP_VENDOR_BRC6, p, sizeof(p));
}

/* Local change: BR_VS_SET_LSTO */
static void cb_on_supervision_timeout(void *ctx, uint16_t slots)
{
    (void)ctx;
    ESP_LOGD(kTag, "Supervision timeout: %u slots", (unsigned)slots);
    const uint8_t p[7] = { BR_VENDOR_MAGIC_0, BR_VENDOR_MAGIC_1, BR_VENDOR_MAGIC_2, BR_VENDOR_MAGIC_3,
                           BR_VS_SET_LSTO, (uint8_t)(slots & 0xFFu), (uint8_t)(slots >> 8) };
    send_hci_cmd_fire_and_forget(BR_HCI_OP_VENDOR_BRC6, p, sizeof(p));
}

#if SOFTBR_WITH_PAIRING_CONFIRM
/* Local change: the application's say in a pairing. The answer comes from any task and is taken by the event task, which
 * also makes all the calls. */
static struct {
    std::atomic<uint8_t>    confirm{BTC_CONFIRM_NONE};
    std::mutex              mtx; /* a leaf: the ones below */
    bt_classic_pairing_cb_t cb  = nullptr;
    void                   *ctx = nullptr;
    uint32_t                id = 0u;        /* of the last question */
    uint8_t                 asking = 0u;    /* it wants: 0 nothing, 1 an answer, 2 only a no, 3 keys or a no */
    char                    keys[16] = {};  /* pressed, and not looked at yet */
    uint8_t                 key_n = 0u;
    bool                    end_due = false; /* another task has ended the link in the middle of it */
    uint8_t                 addr[6] = {};
    std::atomic<uint8_t>    answer{BTC_ANSWER_NONE};
} s_pairing;

static void pairing_tell(uint8_t what, const uint8_t *addr, uint32_t number, bool ok)
{
    bt_classic_pairing_cb_t cb = nullptr;
    void *cb_ctx = nullptr;
    bt_classic_pairing_t q = {};
    {
        std::lock_guard<std::mutex> l(s_pairing.mtx);
        cb     = s_pairing.cb;
        cb_ctx = s_pairing.ctx;
        if (what != BTC_PAIR_DONE) {
            s_pairing.id++;
            memcpy(s_pairing.addr, addr, sizeof(s_pairing.addr));
        }
        s_pairing.asking  = what == BTC_PAIR_DONE ? 0u : what == BTC_PAIR_SHOW ? 2u : what == BTC_PAIR_TYPE ? 3u : 1u;
        s_pairing.key_n   = 0u;
        s_pairing.end_due = false;
        s_pairing.answer.store(BTC_ANSWER_NONE, std::memory_order_release); /* one meant for the question before */
        q.what   = what;
        q.id     = s_pairing.id;
        q.number = number;
        q.ok     = ok;
        memcpy(q.addr, s_pairing.addr, sizeof(q.addr));
    }
    if (cb) {
        cb(cb_ctx, &q);
    } else if (what != BTC_PAIR_DONE) {
        s_pairing.answer.store(BTC_ANSWER_NO, std::memory_order_release); /* nobody to ask */
    }
}

/* Event task: the end of a question whose link another task has ended. */
static void pairing_end_due(void)
{
    bool due;
    {
        std::lock_guard<std::mutex> l(s_pairing.mtx);
        due = s_pairing.end_due;
    }
    if (due) {
        pairing_tell(BTC_PAIR_DONE, nullptr, 0u, false);
    }
}

/* Event task: the next key pressed for BTC_PAIR_TYPE. One at a time: each is an LMP PDU, and the controller has room for 8. */
static void pairing_key_due(BtcRuntime *rt)
{
    static int64_t last_us = 0;
    char key = 0;
    {
        std::lock_guard<std::mutex> l(s_pairing.mtx);
        if (s_pairing.key_n == 0u || esp_timer_get_time() - last_us < 20000) {
            return;
        }
        key = s_pairing.keys[0];
        memmove(&s_pairing.keys[0], &s_pairing.keys[1], --s_pairing.key_n);
    }
    last_us = esp_timer_get_time();
    (void)btc_lmp_pair_key(&rt->lmp, key);
}

static void cb_on_pairing(void *ctx, uint8_t what, uint32_t number, bool ok)
{
    auto *rt = static_cast<BtcRuntime *>(ctx);
    if (xTaskGetCurrentTaskHandle() != rt->evt_task) { /* link_reset; the callback could wait for what this task holds */
        std::lock_guard<std::mutex> l(s_pairing.mtx);
        s_pairing.asking  = 0u;
        s_pairing.end_due = true;
        s_pairing.answer.store(BTC_ANSWER_NONE, std::memory_order_release);
        xSemaphoreGive(rt->rx_sem);
        return;
    }
    if (what != BTC_PAIR_DONE) {
        pairing_end_due();
    }
    pairing_tell(what, rt->lmp.peer_bdaddr, number, ok);
}
#endif

#if SOFTBR_WITH_SNIFF
/* Local change, Sniff mode: the application's setting (btc_lmp_set_sniff), the L2CAP frames since the event task's last
 * look, and the interval in slots, 0 in Active mode */
constexpr int64_t kSniffTickMs = 500; /* btc_lmp_on_tick */
static std::atomic<uint16_t> s_sniff_after{0}, s_sniff_t{800}, s_sniff_now{0};
static std::atomic<uint32_t> s_sniff_sent{0}, s_sniff_received{0};

static void cb_sniff(void *ctx, uint8_t what, uint8_t tid, const btc_lmp_sniff_t *p)
{
    (void)ctx;
    const btc_lmp_sniff_t none = {};
    const btc_lmp_sniff_t &q = p ? *p : none; /* an interval of 0: the parameters the controller has */
    const uint8_t a[18] = { BR_VENDOR_MAGIC_0, BR_VENDOR_MAGIC_1, BR_VENDOR_MAGIC_2, BR_VENDOR_MAGIC_3, BR_VS_SNIFF,
                            (uint8_t)(BR_ACL_HANDLE_BASE & 0xFFu), (uint8_t)(BR_ACL_HANDLE_BASE >> 8), what, tid, q.flags,
                            (uint8_t)(q.d & 0xFFu), (uint8_t)(q.d >> 8), (uint8_t)(q.t & 0xFFu), (uint8_t)(q.t >> 8),
                            (uint8_t)(q.attempt & 0xFFu), (uint8_t)(q.attempt >> 8),
                            (uint8_t)(q.timeout & 0xFFu), (uint8_t)(q.timeout >> 8) };
    send_hci_cmd_fire_and_forget(BR_HCI_OP_VENDOR_BRC6, a, sizeof(a));
}

static void cb_on_sniff(void *ctx, uint16_t t_slots)
{
    (void)ctx;
    s_sniff_now.store(t_slots, std::memory_order_relaxed);
    if (t_slots != 0u) {
        ESP_LOGI(kTag, "Classic: Sniff mode, every %u ms", (unsigned)(t_slots * 5u / 8u));
    } else {
        ESP_LOGI(kTag, "Classic: Active mode");
    }
}

/* Event task, every time around (proto_mtx held). */
static void sniff_work(BtcRuntime *rt, bool starting)
{
    const bool setting_up = rt->status.state == BT_CLASSIC_CONFIGURING && !came_in(rt) && !voice_only() &&
                            !s_no_music.load(std::memory_order_relaxed);
    btc_lmp_sniff_work(&rt->lmp, starting || setting_up || rt->status.state == BT_CLASSIC_STREAMING,
                       s_sniff_sent.exchange(0u, std::memory_order_relaxed),
                       s_sniff_received.exchange(0u, std::memory_order_relaxed));
}

/* Before the link is ended: "if the link is in Sniff mode" it leaves that first (Core Spec Vol 2 Part C 4.5.3); without
 * the peer's answer within three seconds the link ends anyway. Not on the event task. */
static void sniff_end_sync(BtcRuntime *rt)
{
    for (int i = 0; i < 60 && rt->acl_up; i++) {
        {
            const ProtoLock pl(rt, pdMS_TO_TICKS(kProtoWaitMs));
            if (!pl.held() || !btc_lmp_sniff_leave(&rt->lmp)) {
                return;
            }
        }
        vTaskDelay(pdMS_TO_TICKS(50));
    }
}
#endif

static inline void lmp_sniff_setting(BtcRuntime *rt)
{
#if SOFTBR_WITH_SNIFF
    btc_lmp_set_sniff(&rt->lmp, true, s_sniff_after.load(std::memory_order_relaxed),
                      s_sniff_t.load(std::memory_order_relaxed));
#else
    (void)rt;
#endif
}

static inline void lmp_confirm_setting(BtcRuntime *rt)
{
#if SOFTBR_WITH_PAIRING_CONFIRM
    btc_lmp_set_confirm(&rt->lmp, s_pairing.confirm.load(std::memory_order_acquire));
#else
    (void)rt;
#endif
}

/* Local change, role switch (btc_lmp.h; Core Spec Vol 2 Part B 8.6.5): with SOFTBR_WITH_ROLE_SWITCH; BTC_ROLE_SWITCH 0
 * leaves it built in but refuses LMP_switch_req as before. BTC_ROLE_SWITCH_ASK: 0
 * never ask, 1 ask as the peripheral of a link the peer opened when our radio receives better as the central (it takes
 * 3-slot packets as the central, BTC_CENTRAL_RX_BY_LAP, and the central's sync word gives them only through the cut or
 * not at all, br_pick_offsets), 2 always ask. */
#ifndef BTC_ROLE_SWITCH
#define BTC_ROLE_SWITCH SOFTBR_WITH_ROLE_SWITCH
#endif
#if BTC_ROLE_SWITCH && !SOFTBR_WITH_ROLE_SWITCH
#error "BTC_ROLE_SWITCH needs SOFTBR_WITH_ROLE_SWITCH"
#endif
#ifndef BTC_ROLE_SWITCH_ASK
#define BTC_ROLE_SWITCH_ASK 1
#endif

static void cb_send_slot_offset(void *ctx, uint8_t tid)
{
    (void)ctx;
    const uint8_t p[8] = { BR_VENDOR_MAGIC_0, BR_VENDOR_MAGIC_1, BR_VENDOR_MAGIC_2, BR_VENDOR_MAGIC_3, BR_VS_SLOT_OFFSET,
                           (uint8_t)(BR_ACL_HANDLE_BASE & 0xFFu), (uint8_t)((BR_ACL_HANDLE_BASE >> 8) & 0xFFu), tid };
    send_hci_cmd_fire_and_forget(BR_HCI_OP_VENDOR_BRC6, p, sizeof(p));
}

static void cb_request_switch(void *ctx, uint8_t tid)
{
    (void)ctx;
    ESP_LOGI(kTag, "Classic: asking for a role switch");
    const uint8_t p[8] = { BR_VENDOR_MAGIC_0, BR_VENDOR_MAGIC_1, BR_VENDOR_MAGIC_2, BR_VENDOR_MAGIC_3, BR_VS_SWITCH_REQ,
                           (uint8_t)(BR_ACL_HANDLE_BASE & 0xFFu), (uint8_t)((BR_ACL_HANDLE_BASE >> 8) & 0xFFu), tid };
    send_hci_cmd_fire_and_forget(BR_HCI_OP_VENDOR_BRC6, p, sizeof(p));
}

static void cb_role_switch(void *ctx, uint32_t instant27, uint16_t slot_offset)
{
    (void)ctx;
    const uint8_t p[13] = { BR_VENDOR_MAGIC_0, BR_VENDOR_MAGIC_1, BR_VENDOR_MAGIC_2, BR_VENDOR_MAGIC_3, BR_VS_ROLE_SWITCH,
                            (uint8_t)(BR_ACL_HANDLE_BASE & 0xFFu), (uint8_t)((BR_ACL_HANDLE_BASE >> 8) & 0xFFu),
                            (uint8_t)instant27, (uint8_t)(instant27 >> 8), (uint8_t)(instant27 >> 16),
                            (uint8_t)(instant27 >> 24), (uint8_t)slot_offset, (uint8_t)(slot_offset >> 8) };
    send_hci_cmd_fire_and_forget(BR_HCI_OP_VENDOR_BRC6, p, sizeof(p));
}

static void cb_stop_encryption(void *ctx)
{
    (void)ctx;
    const uint8_t p[7] = { BR_VENDOR_MAGIC_0, BR_VENDOR_MAGIC_1, BR_VENDOR_MAGIC_2, BR_VENDOR_MAGIC_3, BR_VS_STOP_ENC_LMP,
                           (uint8_t)(BR_ACL_HANDLE_BASE & 0xFFu), (uint8_t)((BR_ACL_HANDLE_BASE >> 8) & 0xFFu) };
    send_hci_cmd_fire_and_forget(BR_HCI_OP_VENDOR_BRC6, p, sizeof(p));
}

static void cb_start_encryption(void *ctx, const uint8_t en_rand[16], const uint8_t kc_prime[16])
{
    BtcRuntime *rt = static_cast<BtcRuntime *>(ctx);
    {
        std::lock_guard<std::mutex> sl(rt->state_mtx);
        rt->status.phase = BTC_PHASE_ENCRYPTING;
    }
    uint8_t p[39];
    p[0] = BR_VENDOR_MAGIC_0;
    p[1] = BR_VENDOR_MAGIC_1;
    p[2] = BR_VENDOR_MAGIC_2;
    p[3] = BR_VENDOR_MAGIC_3;
    p[4] = BR_VS_START_ENC;
    p[5] = (uint8_t)(BR_ACL_HANDLE_BASE & 0xFFu);
    p[6] = (uint8_t)(((BR_ACL_HANDLE_BASE >> 8) & 0x0Fu) | (rt->lmp.enc_tid << 7)); /* local change: whose transaction */
    memcpy(&p[7], en_rand, 16u);
    memcpy(&p[23], kc_prime, 16u);
    send_hci_cmd_fire_and_forget(BR_HCI_OP_VENDOR_BRC6, p, sizeof(p));
}

/* Local change: the controller's side of encryption on a link the peer opened (BR_VS_SLAVE_ENC). */
static void cb_peripheral_encryption(void *ctx, bool on, const uint8_t kc_prime[16])
{
    BtcRuntime *rt = static_cast<BtcRuntime *>(ctx);
    if (on) {
        std::lock_guard<std::mutex> sl(rt->state_mtx);
        rt->status.phase = BTC_PHASE_ENCRYPTING;
    }
    uint8_t p[24] = { BR_VENDOR_MAGIC_0, BR_VENDOR_MAGIC_1, BR_VENDOR_MAGIC_2, BR_VENDOR_MAGIC_3, BR_VS_SLAVE_ENC,
                      (uint8_t)(BR_ACL_HANDLE_BASE & 0xFFu), (uint8_t)((BR_ACL_HANDLE_BASE >> 8) & 0xFFu),
                      (uint8_t)(on ? 1u : 0u) };
    if (on && kc_prime) {
        memcpy(&p[8], kc_prime, 16u);
    }
    send_hci_cmd_fire_and_forget(BR_HCI_OP_VENDOR_BRC6, p, sizeof(p));
}

#if SOFTBR_WITH_SECURE_CONNECTIONS
/* Local change: the same two for a link with AES-CCM: the key is an AES key, and its IV comes after it. */
static void cb_start_encryption_aes(void *ctx, const uint8_t en_rand[16], const uint8_t key[16], const uint8_t iv[8])
{
    BtcRuntime *rt = static_cast<BtcRuntime *>(ctx);
    {
        std::lock_guard<std::mutex> sl(rt->state_mtx);
        rt->status.phase = BTC_PHASE_ENCRYPTING;
    }
    uint8_t p[47] = { BR_VENDOR_MAGIC_0, BR_VENDOR_MAGIC_1, BR_VENDOR_MAGIC_2, BR_VENDOR_MAGIC_3, BR_VS_START_ENC,
                      (uint8_t)(BR_ACL_HANDLE_BASE & 0xFFu),
                      (uint8_t)(((BR_ACL_HANDLE_BASE >> 8) & 0x0Fu) | (rt->lmp.enc_tid << 7)) };
    memcpy(&p[7], en_rand, 16u);
    memcpy(&p[23], key, 16u);
    memcpy(&p[39], iv, 8u);
    send_hci_cmd_fire_and_forget(BR_HCI_OP_VENDOR_BRC6, p, sizeof(p));
}

#if SOFTBR_WITH_INCOMING
static void cb_peripheral_encryption_aes(void *ctx, const uint8_t key[16], const uint8_t iv[8])
{
    BtcRuntime *rt = static_cast<BtcRuntime *>(ctx);
    {
        std::lock_guard<std::mutex> sl(rt->state_mtx);
        rt->status.phase = BTC_PHASE_ENCRYPTING;
    }
    uint8_t p[32] = { BR_VENDOR_MAGIC_0, BR_VENDOR_MAGIC_1, BR_VENDOR_MAGIC_2, BR_VENDOR_MAGIC_3, BR_VS_SLAVE_ENC,
                      (uint8_t)(BR_ACL_HANDLE_BASE & 0xFFu), (uint8_t)((BR_ACL_HANDLE_BASE >> 8) & 0xFFu), 1u };
    memcpy(&p[8], key, 16u);
    memcpy(&p[24], iv, 8u);
    send_hci_cmd_fire_and_forget(BR_HCI_OP_VENDOR_BRC6, p, sizeof(p));
}
#endif
#endif

#if defined(BTC_CENTRAL_RX_BY_LAP) || defined(BTC_PERIPHERAL_RX_BY_LAP)
/* Local change: whether the radio takes 3-slot packets on a link whose access code comes from this address, the
 * central's (br_pick_offsets), and with a MIC in them */
static uint8_t rx_slots_by(const uint8_t bdaddr[6], bool mic)
{
    const uint64_t sw = br_syncword_from_lap((uint32_t)bdaddr[0] | ((uint32_t)bdaddr[1] << 8) | ((uint32_t)bdaddr[2] << 16));
    br_offsets_t of;
    if (mic) {
        br_pick_offsets_mic(sw, &of);
    } else {
        br_pick_offsets(sw, &of);
    }
    return of.has_long ? 3u : 1u;
}

static void lmp_rx_slots(BtcRuntime *rt, bool central, const uint8_t bdaddr[6])
{
    if (central) {
        btc_lmp_set_central_rx_slots(&rt->lmp, rx_slots_by(bdaddr, false));
    } else {
        btc_lmp_set_peripheral_rx_slots(&rt->lmp, rx_slots_by(bdaddr, false));
    }
#if SOFTBR_WITH_SECURE_CONNECTIONS
    const uint8_t mic = rx_slots_by(bdaddr, true);
    btc_lmp_set_secure_rx_slots(&rt->lmp, mic, mic);
#endif
}
#endif

/* Local change: the key of a remembered device, and what it was made with */
#define BTC_BOND_P256    0x0001u /* btc_bond_t flags */
#define BTC_BOND_CHECKED 0x0002u /* btc_lmp_key_checked */
#if BTC_LMP_LEVELS
static std::atomic<uint8_t> s_level{BTC_LEVEL_ANY}; /* bt_classic_set_level */
#endif

/* For the link that begins, right before it does (a device that connects meanwhile has a key of its own): the key, when
 * there is one and it proves as much as the application asks for; else the two devices pair anew. And what that has to
 * prove: when we connect to a device that was checked, and what answers says that it has lost the key, no less than another
 * check will do: it may be somebody else with its address. A device that connects to us can pair only while we are
 * discoverable, and then as any other. */
static void lmp_take_key(BtcRuntime *rt, const btc_bond_t *bond, bool we_connect)
{
    bool use = bond != nullptr;
#if BTC_LMP_LEVELS
    const uint8_t level   = s_level.load(std::memory_order_acquire);
    const bool    checked = use && (bond->flags & BTC_BOND_CHECKED) != 0u;
    use = use && (level == BTC_LEVEL_ANY || (checked && (level != BTC_LEVEL_SECURE || (bond->flags & BTC_BOND_P256) != 0u)));
    btc_lmp_set_level(&rt->lmp, level == BTC_LEVEL_ANY && checked && we_connect ? (uint8_t)BTC_LEVEL_CHECKED : level);
#else
    (void)we_connect;
#endif
    if (!use) {
        btc_lmp_clear_link_key(&rt->lmp);
        return;
    }
    btc_lmp_set_link_key(&rt->lmp, bond->link_key);
    btc_lmp_set_key_secure(&rt->lmp, (bond->flags & BTC_BOND_P256) != 0u);
}

/* Local change: 0x05 from a device that was checked when it paired is no matter of trying again */
static void say_why_refused(BtcRuntime *rt, const uint8_t addr[6])
{
#if BTC_LMP_LEVELS
    bool checked = false;
    {
        std::lock_guard<std::mutex> sl(rt->state_mtx);
        const btc_bond_t *bond = bond_of(rt, addr);
        checked = bond != nullptr && (bond->flags & BTC_BOND_CHECKED) != 0u;
    }
    if (checked && rt->setup_err == 0x05u) {
        ESP_LOGW(kTag, "Classic: this device was checked when it paired, and pairs again only with a check "
                       "(softbr_a2dp_set_pairing), or after softbr_a2dp_forget");
    }
#else
    (void)rt;
    (void)addr;
#endif
}

#if SOFTBR_WITH_SECURE_CONNECTIONS && SOFTBR_WITH_INCOMING && defined(BTC_PERIPHERAL_SECURE_DIRECT)
/* An ESP32-C3 or S3 as the peripheral cannot take a full packet with a MIC from a central whose address makes its answers
 * start early (br_answers_direct). */
static bool secure_as_peripheral(const uint8_t dev[6])
{
    return br_answers_direct(br_syncword_from_lap((uint32_t)dev[0] | ((uint32_t)dev[1] << 8) | ((uint32_t)dev[2] << 16)));
}
#else
static inline bool secure_as_peripheral(const uint8_t *) { return true; }
#endif

/* Whether the link that begins may have Secure Connections (after lmp_take_key). With a MIC, packets are longer. From one
 * central in sixteen only 1-slot packets then fit what our radio takes, too slow for good music: such a device is told
 * that we have none, unless the application insists on them or the key was made with them. With a device that
 * secure_as_peripheral rules out there are none in either role: a pairing made with them while we were the central would be
 * of no use when the device calls. Only an application that insists has them when we call. */
static void lmp_offer_secure(BtcRuntime *rt, const uint8_t dev[6], bool they_called, const btc_bond_t *bond)
{
#if SOFTBR_WITH_SECURE_CONNECTIONS && defined(BTC_PERIPHERAL_RX_BY_LAP)
    bool insist = bond != nullptr && (bond->flags & BTC_BOND_P256) != 0u;
#if BTC_LMP_LEVELS
    insist = insist || s_level.load(std::memory_order_acquire) == BTC_LEVEL_SECURE;
#endif
    const bool offer = secure_as_peripheral(dev) ? !they_called || insist || rx_slots_by(dev, true) >= rx_slots_by(dev, false)
                                                 : !they_called && insist;
    btc_lmp_set_secure(&rt->lmp, offer);
    if (!offer) {
        ESP_LOGI(kTag, "Classic: no Secure Connections with this device: with its address there is no room for them in our slots");
    }
#else
    (void)rt;
    (void)dev;
    (void)they_called;
    (void)bond;
#endif
}

static void cb_random_bytes(void *ctx, uint8_t *out, size_t len)
{
    (void)ctx;
    esp_fill_random(out, len);
}

/* Local change: the name a remembered device has now. Only from a link that is encrypted (any device can use its
 * address), and written only when it is another one (the flash). state_mtx held. */
static void remember_name_locked(BtcRuntime *rt, const char *name)
{
    btc_bond_t *bond = bond_of(rt, rt->status.peer_addr);
    if (bond == nullptr || name[0] == '\0' || std::strncmp(bond->name, name, sizeof(bond->name) - 1u) == 0) {
        return;
    }
    copy_name(bond->name, sizeof(bond->name), name);
    save_bonds_locked(rt);
}

static void cb_on_remote_name(void *ctx, const char *name_utf8)
{
    BtcRuntime *rt = static_cast<BtcRuntime *>(ctx);
    if (!name_utf8 || !name_utf8[0]) {
        return;
    }
    if (rt->lmp.goal == BTC_LMP_GOAL_NAME_ONLY) {
        return; /* local change: a scan asks devices that are not status.peer_addr; bt_classic_scan takes the name */
    }
    std::lock_guard<std::mutex> sl(rt->state_mtx);
    std::snprintf(rt->status.peer_name, sizeof(rt->status.peer_name), "%s", name_utf8);
    if (rt->lmp.encrypted) {
        remember_name_locked(rt, name_utf8);
    }
}

static void cb_on_link_key(void *ctx, const uint8_t peer_bdaddr[6], const uint8_t link_key[16])
{
    BtcRuntime *rt = static_cast<BtcRuntime *>(ctx);
    std::lock_guard<std::mutex> sl(rt->state_mtx);
    /* A new device goes to the front of the list; with the list full the one used longest ago is forgotten. */
    btc_bond_t *bond = btc_bonds_touch(&rt->bonds, peer_bdaddr);
    memcpy(bond->link_key, link_key, 16u);
    bond->flags = (uint16_t)((bond->flags & ~(BTC_BOND_P256 | BTC_BOND_CHECKED)) |
                             (btc_lmp_key_secure(&rt->lmp) ? BTC_BOND_P256 : 0u) |
                             (btc_lmp_key_checked(&rt->lmp) ? BTC_BOND_CHECKED : 0u));
    if (rt->status.peer_name[0] != '\0') {
        copy_name(bond->name, sizeof(bond->name), rt->status.peer_name);
    } else if (bond->name[0] == '\0') {
        format_cod_fallback_name(peer_bdaddr, 0u, bond->name, sizeof(bond->name));
    }
    save_bonds_locked(rt);
    ESP_LOGI(kTag, "Classic: pairing key saved for '%s'", bond->name);
}

static void cb_on_setup_done(void *ctx, bool ok, uint8_t err_reason)
{
    BtcRuntime *rt = static_cast<BtcRuntime *>(ctx);
    {
        std::lock_guard<std::mutex> sl(rt->state_mtx);
        rt->setup_ok  = ok;
        rt->setup_err = err_reason;
        if (ok && rt->lmp.goal == BTC_LMP_GOAL_CONNECT) {
            rt->status.encrypted = rt->lmp.encrypted;
            rt->status.state     = BT_CLASSIC_CONFIGURING;
            rt->status.phase     = BTC_PHASE_SDP;
            if (rt->lmp.encrypted && rt->lmp.remote_name_done) {
                remember_name_locked(rt, rt->lmp.remote_name); /* local change: learnt before encryption was on */
            }
        }
    }
#if SOFTBR_WITH_SECURE_CONNECTIONS
    if (ok && rt->lmp.goal == BTC_LMP_GOAL_CONNECT) { /* local change */
        ESP_LOGI(kTag, "Classic: %s", btc_lmp_link_secure(&rt->lmp) ? "Secure Connections (AES-CCM)" : "no Secure Connections (E0)");
    }
#endif
    if (ok && rt->lmp.goal == BTC_LMP_GOAL_CONNECT && !came_in(rt) && !voice_only()) {
        btc_upper_start_initiator(&rt->upper);
    }
    /* local change: on a link the peer opened, the peer opens L2CAP, SDP and AVDTP and btc_upper answers */
    if (ok && rt->lmp.goal == BTC_LMP_GOAL_CONNECT && is_voice() && s_voice.on_link) {
        /* local change: the voice link starts from here (softbr_voice.c); not from a scan's question for a name */
        s_voice.on_link(s_voice.ctx, true, !came_in(rt));
    }
    xSemaphoreGive(rt->setup_sem);
}

static bool cb_link_encrypted(void *ctx)
{
    return static_cast<BtcRuntime *>(ctx)->lmp.encrypted;
}

/* Local change: encryption was on and went off less than 3 s ago, for a key refresh or a role switch */
static bool cb_link_paused(void *ctx)
{
    const BtcRuntime *rt = static_cast<BtcRuntime *>(ctx);
    return !rt->lmp.encrypted && rt->lmp.setup_ok && rt->lmp.clear_ticks < 6u;
}

static bool cb_send_l2cap_pdu(void *ctx, const uint8_t *l2cap_sdu, uint16_t sdu_len)
{
    BtcRuntime *rt = static_cast<BtcRuntime *>(ctx);
    if (!rt->acl_up || !l2cap_sdu || sdu_len == 0u || sdu_len > BR_ACL_SDU_MAX) {
        return false;
    }

    /* Check/consume ACL credit (with 600 ms stall-recovery guard). Local change: a stream keeps the queue full, and
     * what is not media goes into the engine's other slots instead of being lost. */
    const bool media = btc_upper_is_media(&rt->upper, (uint16_t)(l2cap_sdu[2] | (l2cap_sdu[3] << 8)));
    int creds = rt->acl_credits.load(std::memory_order_acquire);
    if (creds <= (media ? 0 : -kSignalCreds)) {
        int64_t now_us = esp_timer_get_time();
        int64_t prev_us = rt->last_credit_us.load(std::memory_order_acquire);
#if SOFTBR_WITH_SNIFF
        const int64_t meetings_us = 4 * 625 * (int64_t)s_sniff_now.load(std::memory_order_relaxed); /* local change */
#else
        const int64_t meetings_us = 0;
#endif
        if (rt->lmp.ep_state != BTC_EP_OFF) {
            /* local change: encryption pauses and the engine keeps everything back; no credit is lost */
            rt->last_credit_us.store(now_us, std::memory_order_release);
            return false;
        }
        if (now_us - prev_us > 600000 + meetings_us) {
            rt->acl_credits.store(2, std::memory_order_release);
            rt->last_credit_us.store(now_us, std::memory_order_release);
        } else {
            return false;
        }
    }
    if (rt->acl_credits.fetch_sub(1, std::memory_order_acq_rel) >= kMaxFlightCreds) {
        s_link_busy_since_us.store(esp_timer_get_time(), std::memory_order_relaxed);
    }
    rt->last_credit_us.store(esp_timer_get_time(), std::memory_order_release);

    uint8_t h4[5 + BR_ACL_SDU_MAX];
    uint16_t hdr = (uint16_t)(BR_ACL_HANDLE_BASE | (0x02u << 12)); /* PB = 10 (first auto-flush) */
    h4[0] = BR_H4_ACL;
    h4[1] = (uint8_t)(hdr & 0xFFu);
    h4[2] = (uint8_t)((hdr >> 8) & 0xFFu);
    h4[3] = (uint8_t)(sdu_len & 0xFFu);
    h4[4] = (uint8_t)((sdu_len >> 8) & 0xFFu);
    memcpy(&h4[5], l2cap_sdu, sdu_len);

    if (esp_hosted_cyberdeck_hci_tx(h4, (uint16_t)(5u + sdu_len)) != 0) {
        rt->acl_credits.fetch_add(1, std::memory_order_acq_rel);
        return false;
    }
#if SOFTBR_WITH_SNIFF
    s_sniff_sent.fetch_add(1u, std::memory_order_relaxed); /* local change */
#endif
    return true;
}

#if SOFTBR_WITH_AAC
static bool aac_on_ready(BtcRuntime *rt, uint16_t media_mtu);
#endif

static void cb_on_avdtp_ready(void *ctx, const sbc_params_t *negotiated_sbc, uint16_t media_mtu)
{
    BtcRuntime *rt = static_cast<BtcRuntime *>(ctx);
    s_media_mtu.store(media_mtu, std::memory_order_relaxed);
#if SOFTBR_WITH_AAC
    if (aac_on_ready(rt, media_mtu)) { /* local change: the stream is AAC */
        xSemaphoreGive(rt->setup_sem);
        return;
    }
#endif
    {
        std::lock_guard<std::mutex> sl(rt->state_mtx);
        rt->sbc_cfg = *negotiated_sbc;
        rt->sbc_cfg_gen.fetch_add(1u, std::memory_order_release); /* local change: the stream task sets its encoder up */
        rt->status.sample_rate     = sbc_sample_rate_hz(rt->sbc_cfg.freq);
        rt->status.sbc_bitpool     = rt->sbc_cfg.bitpool;
        rt->status.sbc_frame_bytes = sbc_frame_length(&rt->sbc_cfg);
        rt->status.state           = BT_CLASSIC_READY;
        rt->status.phase           = BTC_PHASE_AVDTP_OPEN;
        rt->avdtp_ready_flag       = true;
    }
    ESP_LOGI(kTag, "Classic: stream ready, %lu Hz, mode %u, bitpool %u (%u B a frame)",
             (unsigned long)rt->status.sample_rate, (unsigned)rt->sbc_cfg.mode,
             (unsigned)rt->status.sbc_bitpool, (unsigned)rt->status.sbc_frame_bytes);
    xSemaphoreGive(rt->setup_sem);
}

/* Local change: bt_classic_stop was called and the stream still runs, or will for a moment: a start after it has to go
 * to the event task, whatever the state says. Under state_mtx. */
static bool s_stopping;

static bool stream_stands(BtcRuntime *rt)
{
    std::lock_guard<std::mutex> sl(rt->state_mtx);
    return rt->status.state == BT_CLASSIC_STREAMING && !s_stopping;
}

static void cb_on_stream_state(void *ctx, bool streaming)
{
    BtcRuntime *rt = static_cast<BtcRuntime *>(ctx);
#if SOFTBR_WITH_TRACK_INFO
    btc_player_streaming(streaming); /* local change */
#endif
    {
        std::lock_guard<std::mutex> sl(rt->state_mtx);
        if (streaming) {
            rt->status.state = BT_CLASSIC_STREAMING;
            rt->status.phase = BTC_PHASE_STREAMING;
        } else if (rt->acl_up) {
            rt->status.state = rt->avdtp_ready_flag ? BT_CLASSIC_READY : BT_CLASSIC_CONFIGURING;
            rt->status.phase = rt->avdtp_ready_flag ? BTC_PHASE_AVDTP_OPEN : BTC_PHASE_AVDTP_CFG;
        }
        if ((rt->upper_req.load(std::memory_order_acquire) & kReqSuspend) == 0u) {
            s_stopping = !btc_upper_stream_wanted(&rt->upper); /* local change */
        }
    }
    if (SOFTBR_WITH_SOURCE != 0 && streaming && !is_sink() && stream_and_calls() &&
        s_call.load(std::memory_order_acquire) && btc_upper_stream_wanted(&rt->upper)) {
        /* local change: the headset started it in the middle of a call. A phone may: a sink leaves that to it. */
        s_call_resume.store(true, std::memory_order_release);
        (void)btc_upper_request_suspend(&rt->upper);
    }
    if (is_sink() && s_sink.ops.on_streaming) { /* local change */
        s_sink.ops.on_streaming(s_sink.ops.ctx, streaming);
    }
    xSemaphoreGive(rt->setup_sem);
}

static void cb_on_avrcp_state(void *ctx, bool connected)
{
    BtcRuntime *rt = static_cast<BtcRuntime *>(ctx);
    {
        std::lock_guard<std::mutex> sl(rt->state_mtx);
        rt->status.avrcp_connected = connected;
    }
    if (connected) {
        btc_upper_set_volume(&rt->upper, rt->volume.load());
    }
    if (is_sink() && s_sink.ops.on_avrcp) { /* local change */
        s_sink.ops.on_avrcp(s_sink.ops.ctx, connected);
    }
}

/* Local change: up to four commands in one word, the oldest in the low byte. */
static bool cmd_push(std::atomic<uint32_t> &q, bt_classic_media_cmd_t cmd)
{
    uint32_t cur = q.load(std::memory_order_relaxed), next = 0u;
    do {
        unsigned n = 0u;
        while (n < 4u && ((cur >> (8u * n)) & 0xFFu) != 0u) {
            n++;
        }
        if (n == 4u) {
            return false;
        }
        next = cur | (((uint32_t)cmd & 0xFFu) << (8u * n));
    } while (!q.compare_exchange_weak(cur, next, std::memory_order_acq_rel));
    return true;
}

static bt_classic_media_cmd_t cmd_pop(std::atomic<uint32_t> &q)
{
    uint32_t cur = q.load(std::memory_order_acquire);
    while (cur != 0u && !q.compare_exchange_weak(cur, cur >> 8, std::memory_order_acq_rel)) {
    }
    return (bt_classic_media_cmd_t)(cur & 0xFFu);
}

static void cb_on_media_cmd(void *ctx, bt_classic_media_cmd_t cmd)
{
    BtcRuntime *rt = static_cast<BtcRuntime *>(ctx);
    if (is_sink()) { /* local change: the source's volume keys, for the sink's own volume */
        if (s_sink.ops.on_key) {
            s_sink.ops.on_key(s_sink.ops.ctx, cmd);
        }
        return;
    }
    (void)cmd_push(rt->media_cmd, cmd);
}

static void cb_on_peer_volume(void *ctx, uint8_t vol_0_255)
{
    BtcRuntime *rt = static_cast<BtcRuntime *>(ctx);
    rt->volume.store(vol_0_255, std::memory_order_release);
    if (is_sink() && s_sink.ops.on_volume) { /* local change: in AVRCP's 0..127 */
        s_sink.ops.on_volume(s_sink.ops.ctx, (uint8_t)(((uint32_t)vol_0_255 * 127u + 127u) / 255u));
    }
}

/* ---- Local change: the A2DP sink role (btc_host_sink.h). The link, LMP, the upper layer, the credits, the bonds and
 * the status are the source's. What differs: there is no PCM ring, no encoder and no stream task; the stream's
 * configuration, its media packets and the player's events go to the sink's callbacks. ---- */
static void cb_sink_stream_config(void *ctx, const btc_stream_cfg_t *cfg)
{
    (void)ctx;
    if (s_sink.ops.on_stream) {
        s_sink.ops.on_stream(s_sink.ops.ctx, cfg);
    }
}

static void cb_sink_media(void *ctx, const uint8_t *pkt, uint16_t len)
{
    (void)ctx;
    if (s_sink.ops.on_media) {
        s_sink.ops.on_media(s_sink.ops.ctx, pkt, len);
    }
}

static void cb_sink_avrcp_event(void *ctx, const btc_avrcp_event_t *ev)
{
    (void)ctx;
    if (s_sink.ops.on_avrcp_event) {
        s_sink.ops.on_avrcp_event(s_sink.ops.ctx, ev);
    }
}

#if SOFTBR_WITH_BROWSING
static btc_library_t        s_library    = {}; /* a source's; under proto_mtx once the host runs */
static btc_browse_request_t s_browse_req = {}; /* a sink's, whoever has set s_browse_busy writes it */
static char                 s_browse_text[BTC_ITEM_TEXT]; /* ... and what it searches for */
static std::atomic<bool>    s_browse_busy{false};
#endif
#if SOFTBR_WITH_COVER_ART
static btc_cover_t          s_cover = {}; /* a source's; under proto_mtx once the host runs */
#endif
#if SOFTBR_WITH_BROWSING && SOFTBR_WITH_COVER_ART
static std::atomic<uint32_t> s_picture{0u}; /* the item (btc_item_t.picture) whose picture a sink has asked for; 0: none */
#endif
#if SOFTBR_WITH_ERTM
static btc_gap_t            s_gap = {}; /* the event task's */
static std::atomic<bool>    s_gap_sent{false}; /* in this window of the bitrate (the stream task) */

/* A source's answers about its library and its pictures go in the gaps of its music. */
static bool cb_gap_may_send(void *ctx)
{
    BtcRuntime *rt = static_cast<BtcRuntime *>(ctx);
    {
        std::lock_guard<std::mutex> sl(rt->state_mtx);
        if (rt->status.state != BT_CLASSIC_STREAMING) {
            return true;
        }
    }
    const bool idle = btc_gap_idle(s_link_emptied.load(std::memory_order_relaxed),
                                   kMaxFlightCreds - rt->acl_credits.load(std::memory_order_acquire),
                                   s_media_waiting.load(std::memory_order_relaxed));
    if (!btc_gap_may_send(&s_gap, esp_timer_get_time(), idle)) {
        s_gap_waits.store(true, std::memory_order_release);
        return false;
    }
    return true;
}

static void cb_gap_sent(void *ctx)
{
    (void)ctx;
    btc_gap_sent(&s_gap);
    s_link_emptied.store(false, std::memory_order_relaxed);
    s_gap_sent.store(true, std::memory_order_relaxed);
}

#endif

#if SOFTBR_WITH_BROWSING
static void cb_sink_browse(void *ctx, const btc_browse_event_t *ev)
{
    (void)ctx;
    if (ev->id != BTC_BROWSE_EVT_ITEM && ev->id != BTC_BROWSE_EVT_CHANGED) {
        s_browse_busy.store(false, std::memory_order_release);
    }
    if (s_sink.ops.on_browse) {
        s_sink.ops.on_browse(s_sink.ops.ctx, ev);
    }
}
#endif
#if SOFTBR_WITH_COVER_ART
static void cb_sink_cover(void *ctx, const btc_cover_event_t *ev)
{
    (void)ctx;
#if SOFTBR_WITH_BROWSING
    if (ev->item != 0u && (ev->id == BTC_COVER_EVT_END || ev->id == BTC_COVER_EVT_NONE)) {
        s_picture.store(0u, std::memory_order_release); /* the next one may be asked for in the callback */
    }
#endif
    s_sink.ops.on_cover(s_sink.ops.ctx, ev);
}
#endif

static void cb_sink_avdtp_result(void *ctx, uint8_t sig_id, uint8_t error)
{
    (void)ctx;
    if (error != 0u) {
        ESP_LOGW(kTag, "Classic: the source answered AVDTP command 0x%02X with error 0x%02X", (unsigned)sig_id,
                 (unsigned)error);
    }
}

/* The stream went with its link. From the event task, or from the task that ended the link. */
static void sink_link_end(void)
{
    if (!is_sink()) {
        return;
    }
    if (s_sink.ops.on_streaming) {
        s_sink.ops.on_streaming(s_sink.ops.ctx, false);
    }
    if (s_sink.ops.on_stream) {
        s_sink.ops.on_stream(s_sink.ops.ctx, nullptr);
    }
    if (s_sink.ops.on_avrcp) {
        s_sink.ops.on_avrcp(s_sink.ops.ctx, false);
    }
}

/* ---- Local change: the voice role's callbacks (btc_host_voice.h) ---- */
static void cb_voice_rfcomm_chan(void *ctx, bool open, bool ours, uint16_t mtu)
{
    (void)ctx;
    if (s_voice.on_rfcomm_chan) {
        s_voice.on_rfcomm_chan(s_voice.ctx, open, ours, mtu);
    }
}

static void cb_voice_rfcomm_pdu(void *ctx, const uint8_t *p, uint16_t len)
{
    (void)ctx;
    if (s_voice.on_rfcomm_pdu) {
        s_voice.on_rfcomm_pdu(s_voice.ctx, p, len);
    }
}

static void cb_voice_sdp_result(void *ctx, uint16_t uuid, const uint8_t *lists, uint16_t len)
{
    (void)ctx;
    if (s_voice.on_sdp_result) {
        s_voice.on_sdp_result(s_voice.ctx, uuid, lists, len);
    }
}

/* The audio of a call is asked for, by us or by the peer. Event task. */
static void call_begins(BtcRuntime *rt)
{
    if (!stream_and_calls()) {
        return;
    }
    s_call_gone = 0u;
    if (s_call.exchange(true, std::memory_order_acq_rel)) {
        return;
    }
    if (btc_upper_stream_wanted(&rt->upper)) { /* not when it is about to stop because the application said so */
        s_call_resume.store(true, std::memory_order_release);
    }
    (void)btc_upper_request_suspend(&rt->upper);
}

/* Every 500 ms (event task): the stream starts again once the audio of the call has been gone long enough. */
static void call_tick(BtcRuntime *rt)
{
    if (!stream_and_calls()) {
        return;
    }
    if (btc_lmp_sync_wanted(&rt->lmp)) {
        s_call_gone = 0u;
        return;
    }
    if (s_call.load(std::memory_order_acquire)) {
        if (++s_call_gone < kCallGoneTicks) {
            return;
        }
        s_call.store(false, std::memory_order_release);
    }
    if (rt->upper.cmd_sig != 0u || rt->upper.cmd_n != 0u) {
        return; /* the answer to the suspend first */
    }
    if (s_call_resume.exchange(false, std::memory_order_acq_rel)) {
        (void)btc_upper_request_start(&rt->upper);
    }
}

static bool cb_sync_request(void *ctx, const btc_lmp_sync_t *p)
{
    const bool yes = s_voice.sync_request ? s_voice.sync_request(s_voice.ctx, p) : true;
    if (yes) {
        call_begins(static_cast<BtcRuntime *>(ctx));
    }
    return yes;
}

/* The engine reserves the slots (BR_VS_SCO_ADD). Not waited for: the event task must not block on a command whose
 * answer shares the wait with the API's commands. LMP agrees only on what the engine takes (btc_lmp.cpp, sync_check);
 * a refusal all the same (the link's state changed meanwhile) comes back on the receive thread, and the event task
 * then removes the link at LMP level (btc_lmp_sync_add_failed, local change voice2). */
static bool cb_sync_add(void *ctx, const btc_lmp_sync_t *p)
{
    (void)ctx;
    /* the test of a central of another make that sends its ACL in the second free slot only (voice2) */
    const bool second = vtest_get().acl_second && g_rt && !g_rt->lmp.is_slave_sim;
    const uint8_t a[15] = { BR_VENDOR_MAGIC_0, BR_VENDOR_MAGIC_1, BR_VENDOR_MAGIC_2, BR_VENDOR_MAGIC_3, BR_VS_SCO_ADD,
                            (uint8_t)(BR_ACL_HANDLE_BASE & 0xFFu), (uint8_t)(BR_ACL_HANDLE_BASE >> 8),
                            (uint8_t)(p->esco ? 1u : 0u), p->lt_addr, p->t_slots, p->d_slots, p->w_slots,
                            (uint8_t)((p->init2 ? 0x02u : 0x00u) | (second ? BR_SCO_FLAG_ACL_SECOND : 0u)),
                            (uint8_t)(p->len ? p->len : 30u), (uint8_t)(p->air_mode == 2u ? 0x55u : 0x00u) };
    send_hci_cmd_fire_and_forget(BR_HCI_OP_VENDOR_BRC6, a, sizeof(a));
    ESP_LOGI(kTag, "Classic: %s link, T %u D %u W %u, %u bytes, LT_ADDR %u, air mode %u", p->esco ? "eSCO" : "SCO",
             p->t_slots, p->d_slots, p->w_slots, p->len, p->lt_addr, p->air_mode);
    return true;
}

static void cb_sync_remove(void *ctx)
{
    (void)ctx;
    const uint8_t a[7] = { BR_VENDOR_MAGIC_0, BR_VENDOR_MAGIC_1, BR_VENDOR_MAGIC_2, BR_VENDOR_MAGIC_3, BR_VS_SCO_REMOVE,
                           (uint8_t)(BR_ACL_HANDLE_BASE & 0xFFu), (uint8_t)(BR_ACL_HANDLE_BASE >> 8) };
    send_hci_cmd_fire_and_forget(BR_HCI_OP_VENDOR_BRC6, a, sizeof(a));
}

static void cb_on_sync(void *ctx, uint8_t status, const btc_lmp_sync_t *p)
{
    (void)ctx;
    if (s_voice.on_sync) {
        s_voice.on_sync(s_voice.ctx, status, p);
    }
}

static void cb_on_sync_removed(void *ctx, uint8_t reason)
{
    (void)ctx;
    if (s_voice.on_sync_removed) {
        s_voice.on_sync_removed(s_voice.ctx, reason);
    }
}

/* Local change, voice2: the event task's share of the voice role besides the callbacks.
 * - A link LMP agreed on that the controller refused: removed at LMP level, the voice role told (on_sync_removed).
 * - The hop map while a call is up: the stream task of a source does this (afh_update), and a host without one had the
 *   map stay as it was for the whole call. The controller counts the central's voice pairs per channel
 *   too (br_sco.c), a window is judged when the audio link was up all through it, and the map goes out with an instant
 *   (LMP_set_AFH) that the reserved slots of both sides take from the instant on (br_engine.c, br_i_afh_at).
 * - Tests (btc_host_voice_set_test): L2CAP echo requests kept in flight, a new hop map every few seconds. */
static void voice_work(BtcRuntime *rt, int64_t *last_chan_us, bool *window_ok, int64_t *last_flip_us)
{
    const uint8_t fail = s_sco_add_fail.exchange(0u, std::memory_order_acq_rel);
    if (fail != 0u) {
        ESP_LOGW(kTag, "Classic: the controller refused the audio link (0x%02X): removed", fail);
        btc_lmp_sync_add_failed(&rt->lmp, fail);
    }
    if (s_vtest_new.exchange(false, std::memory_order_acq_rel)) {
        *last_flip_us = esp_timer_get_time();
    }
    const btc_voice_test_t vt = vtest_get();
    const int64_t now = esp_timer_get_time();
    const bool audio = rt->acl_up && rt->lmp.sync_state == BTC_SYNC_ON;
    if (!audio) {
        *window_ok = false;
    }
    const bool flipping = vt.hop_flip_s != 0u;
    if (SOFTBR_WITH_HOP_MAP != 0 && no_stream() && rt->acl_up && now - *last_chan_us >= 10000000) {
        *last_chan_us = now;
        rt->afh_streamed = *window_ok; /* the window that ends here */
        *window_ok       = audio;
        const uint8_t ask[5] = { BR_VENDOR_MAGIC_0, BR_VENDOR_MAGIC_1, BR_VENDOR_MAGIC_2, BR_VENDOR_MAGIC_3,
                                 BR_VS_GET_CHAN_WINDOW };
        send_hci_cmd_fire_and_forget(BR_HCI_OP_VENDOR_BRC6, ask, sizeof(ask));
    }
    if (no_stream() && rt->afh_fresh.exchange(false, std::memory_order_acq_rel) && !flipping) {
        afh_update(rt);
    }
    if (flipping && audio && rt->afh_on.load(std::memory_order_acquire) &&
        now - *last_flip_us >= (int64_t)vt.hop_flip_s * 1000000) {
        *last_flip_us = now;
        /* every channel; a Wi-Fi network on 20..58 left out; the 40 even channels */
        uint8_t map[10];
        const uint32_t k = s_vtest_maps % 3u;
        for (uint8_t ch = 0; ch < 80u; ch++) {
            const bool in = ch < 79u && (k == 0u || (k == 1u && (ch < 20u || ch > 58u)) || (k == 2u && !(ch & 1u)));
            if ((ch & 7u) == 0u) {
                map[ch >> 3] = 0u;
            }
            map[ch >> 3] = (uint8_t)(map[ch >> 3] | (in ? (1u << (ch & 7u)) : 0u));
        }
        send_afh_map(map);
        s_vtest_maps++;
        s_hop_channels.store(k == 0u ? 79u : 40u, std::memory_order_relaxed);
    }
    if (rt->acl_up && vt.echo_bytes != 0u) {
        btc_upper_t *u = &rt->upper;
        for (uint8_t i = 0; i < 4u && u->echo_tx - u->echo_rx < vt.echo_in_flight; i++) {
            (void)btc_upper_echo(u, vt.echo_bytes);
        }
    }
}

/* The link went. Event task (another task that ends the link sets s_voice_end). */
static void voice_link_end(void)
{
    s_voice_end.store(false, std::memory_order_relaxed);
    s_voice_up.store(false, std::memory_order_release);
    s_call.store(false, std::memory_order_release);
    s_call_resume.store(false, std::memory_order_release);
    s_call_gone = 0u;
    if (is_voice() && s_voice.on_link) {
        s_voice.on_link(s_voice.ctx, false, false);
    }
}

/* What other tasks asked for (kReqSink*), and the controller's counters once a second, which the source's stream
 * task asks for. Event task. */
static void sink_work(BtcRuntime *rt, uint16_t req)
{
    static int64_t last_diag_us = 0;
    if (SOFTBR_WITH_TRACK_INFO != 0 && (req & kReqPlayer)) {
        (void)btc_upper_avrcp_battery(&rt->upper, s_sink_battery.load(std::memory_order_acquire));
    }
    if (req & kReqSinkDelay) {
        (void)btc_upper_send_delay_report(&rt->upper, s_sink_delay.load(std::memory_order_acquire));
    }
#if SOFTBR_WITH_BROWSING
    if (req & kReqSinkBrowse) { /* without a link it is answered at once */
        const btc_browse_request_t r = s_browse_req;
        if (!btc_upper_browse(&rt->upper, &r)) {
            s_browse_busy.store(false, std::memory_order_release);
        }
    }
#endif
#if SOFTBR_WITH_BROWSING && SOFTBR_WITH_COVER_ART
    if (req & kReqSinkPicture) {
        const uint32_t item = s_picture.load(std::memory_order_acquire);
        if (item != 0u && !btc_cover_item(&rt->upper, item)) {
            const btc_cover_event_t ev = { BTC_COVER_EVT_NONE, BTC_COVER_ERR_NO_CHANNEL, 0u, nullptr, 0u, item };
            cb_sink_cover(rt, &ev);
        }
    }
#endif
    if (!rt->acl_up) {
        s_sink_keys.store(0u, std::memory_order_relaxed);
        return;
    }
    if (SOFTBR_WITH_AVRCP != 0 && (req & kReqSinkKey)) {
        for (bt_classic_media_cmd_t c; (c = cmd_pop(s_sink_keys)) != BTC_MEDIA_CMD_NONE;) {
            if (BTC_MEDIA_CMD_IS_MODE(c)) {
                (void)btc_upper_avrcp_set_mode(&rt->upper, (uint8_t)((((unsigned)c >> 3) & 3u) + 1u),
                                               (uint8_t)((unsigned)c & 7u));
            } else {
                (void)btc_upper_avrcp_key(&rt->upper, c);
            }
        }
    }
    if (SOFTBR_WITH_AVRCP != 0 && (req & kReqSinkTrack)) {
        (void)btc_upper_avrcp_get_track(&rt->upper);
    }
    const int64_t now = esp_timer_get_time();
    if (now - last_diag_us >= 1000000) {
        last_diag_us = now;
        for (const uint8_t what : { (uint8_t)BR_VS_GET_DIAG, (uint8_t)BR_VS_GET_GAPS }) {
            if (SOFTBR_WITH_DIAG == 0) {
                break;
            }
            const uint8_t ask[5] = { BR_VENDOR_MAGIC_0, BR_VENDOR_MAGIC_1, BR_VENDOR_MAGIC_2, BR_VENDOR_MAGIC_3,
                                     what };
            send_hci_cmd_fire_and_forget(BR_HCI_OP_VENDOR_BRC6, ask, sizeof(ask));
        }
    }
}

#if SOFTBR_WITH_AAC
/* ---- Local change: AAC pass-through (btc_aac.h): the sink's codecs, a change of codec ---- */
constexpr uint8_t kCodecAsked = 0xFFu; /* BtcRuntime::codec_result before the event task has taken the request */

static void cb_on_peer_codec(void *ctx, uint8_t seid, uint8_t codec_type, const uint8_t *ie, uint8_t ie_len)
{
    (void)ctx;
    if (codec_type == BTC_CODEC_AAC && ie_len >= BTC_AAC_IE_LEN) {
        ESP_LOGI(kTag, "Classic: sink end point %u has AAC: objects 0x%02X, rates 0x%03X, channels 0x%X, %s, %lu bit/s",
                 (unsigned)seid, (unsigned)ie[0], (unsigned)btc_aac_ie_rates(ie), (unsigned)(ie[2] & 0x0Fu),
                 (ie[3] & BTC_AAC_VBR) ? "VBR" : "no VBR", (unsigned long)btc_aac_ie_bitrate(ie));
        return;
    }
    /* SBC, or another codec: its first bytes (a vendor codec's are its vendor and codec IDs). */
    char hex[3u * 8u + 1u] = "";
    for (uint8_t i = 0u; i < ie_len && i < 8u; i++) {
        std::snprintf(&hex[3u * i], sizeof(hex) - 3u * i, " %02X", ie[i]);
    }
    ESP_LOGI(kTag, "Classic: sink end point %u has codec 0x%02X:%s", (unsigned)seid, (unsigned)codec_type, hex);
}

static void cb_on_codec_switch(void *ctx, uint8_t result)
{
    BtcRuntime *rt = static_cast<BtcRuntime *>(ctx);
    const btc_sep_state_t st = btc_upper_sep_state(&rt->upper);
    if (result == BTC_SWITCH_FAILED && st != BTC_SEP_OPEN && st != BTC_SEP_STREAMING) {
        std::lock_guard<std::mutex> sl(rt->state_mtx); /* until the next cb_on_avdtp_ready */
        rt->avdtp_ready_flag = false;
        rt->status.state     = BT_CLASSIC_CONFIGURING;
        rt->status.phase     = BTC_PHASE_AVDTP_CFG;
        rt->aac_on.store(false, std::memory_order_release); /* no unit is taken for a stream that is gone */
    }
    rt->codec_result.store(result, std::memory_order_release);
    xSemaphoreGive(rt->setup_sem);
}

/* In the event task: the change bt_classic_set_codec asked for. */
static void aac_request_codec(BtcRuntime *rt)
{
    rt->codec_result.store(BTC_SWITCH_PENDING, std::memory_order_release);
    const uint8_t res = btc_upper_request_codec(&rt->upper, rt->codec_want, rt->codec_rate, rt->codec_channels,
                                                rt->codec_bitrate);
    if (res != BTC_SWITCH_PENDING) {
        rt->codec_result.store(res, std::memory_order_release);
        xSemaphoreGive(rt->setup_sem);
    }
}
#endif /* SOFTBR_WITH_AAC */

/* Commands only Classic sends: their Command Complete and Command Status are not shown to the LE host. */
static bool classic_only_opcode(uint16_t op)
{
    return op == BR_HCI_OP_VENDOR_BRC6 || op == BR_HCI_OP_INQUIRY || op == BR_HCI_OP_INQUIRY_CANCEL ||
           op == BR_HCI_OP_CREATE_CONN || op == BR_HCI_OP_CREATE_CONN_CANCEL || op == BR_HCI_OP_REMOTE_NAME_REQ ||
           op == BR_HCI_OP_WRITE_INQUIRY_MODE || op == BR_HCI_OP_WRITE_EIR; /* local change */
}

/* ---- HCI receive: every packet from the controller, in the transport's receive thread (4 kB stack). True: the
 * packet is Classic's (its ACL handle, its events, the answers to its commands). The LE host gets the same packets
 * through its own callback and ignores these. Short: counters are copied here, everything else is queued for the
 * event task. ---- */
static bool on_hci_rx(const uint8_t *data, uint32_t len)
{
    BtcRuntime *rt = g_rt;
    if (!rt || !rt->initialized || !data || len < 3u) {
        return false;
    }

    if (SOFTBR_WITH_VOICE != 0 && data[0] == BR_H4_SCO) {
        /* Local change, voice: one packet per instance, straight to the voice role. */
        if (len < 4u || 4u + data[3] > len) return false;
        const uint16_t h = (uint16_t)(((uint16_t)data[1] | ((uint16_t)data[2] << 8)) & 0x0FFFu);
        if (h != BR_SCO_HANDLE) return false;
        if (is_voice() && s_voice.on_sco) {
            s_voice.on_sco(s_voice.ctx, &data[4], data[3], (uint8_t)((data[2] >> 4) & 0x03u));
        }
        return true;
    }
    if (data[0] == BR_H4_ACL) {
        if (len < 5u) return false;
        uint16_t h = (uint16_t)(((uint16_t)data[1] | ((uint16_t)data[2] << 8)) & 0x0FFFu);
        if (h != BR_ACL_HANDLE_BASE) return false;
    } else if (data[0] == BR_H4_EVT) {
        uint8_t evt = data[1];
        uint8_t plen = data[2];
        if (3u + plen > len) return false;
        const uint8_t *p = &data[3];

        /* Synchronous Command_Complete / Command_Status wakeup */
        uint16_t wop = rt->wait_opcode.load(std::memory_order_acquire);
        if (evt == BR_HCI_EVT_CMD_COMPLETE && plen >= 4u) {
            uint16_t op = (uint16_t)((uint16_t)p[1] | ((uint16_t)p[2] << 8));
            if (SOFTBR_WITH_DIAG != 0 && op == BR_HCI_OP_VENDOR_BRC6 &&
                plen >= 4u + 5u + sizeof(br_diag_stats_t) && p[8] == BR_VS_GET_DIAG) {
                keep_c6_diag(rt, &p[9], (size_t)plen - 9u);
                return true; /* asked for by the stream task once a second: nobody waits for it */
            }
            if (SOFTBR_WITH_VOICE != 0 && op == BR_HCI_OP_VENDOR_BRC6 && plen >= 4u + 5u + sizeof(br_sco_diag_t) &&
                p[8] == BR_VS_GET_SCO_DIAG) { /* local change, voice: asked for by the event task once a second */
                portENTER_CRITICAL(&rt->rx_spin);
                memcpy(&s_sco_diag, &p[9], sizeof(s_sco_diag));
                portEXIT_CRITICAL(&rt->rx_spin);
                return true;
            }
            if (SOFTBR_WITH_VOICE != 0 && op == BR_HCI_OP_VENDOR_BRC6 && plen == 4u + 5u && p[8] == BR_VS_SCO_ADD) {
                /* local change, voice2: nobody waits for it; a refusal goes to LMP on the event task */
                if (p[3] != 0u) {
                    s_sco_add_fail.store(p[3], std::memory_order_release);
                    xSemaphoreGive(rt->rx_sem);
                }
                return true;
            }
            if (SOFTBR_WITH_DIAG != 0 && op == BR_HCI_OP_VENDOR_BRC6 &&
                plen >= 4u + 5u + 3u && p[8] == BR_VS_GET_GAPS) {
                keep_c6_gaps(rt, &p[9], (size_t)plen - 9u);
                return true; /* the same */
            }
            if (SOFTBR_WITH_DIAG != 0 && op == BR_HCI_OP_VENDOR_BRC6 &&
                plen >= 4u + 5u + 2u * BR_NUM_CHANNELS && p[8] == BR_VS_GET_CHAN_STATS) {
                keep_c6_chan(rt, &p[9], &p[9 + BR_NUM_CHANNELS]);
                return true; /* the same, every ten seconds */
            }
            if (SOFTBR_WITH_SOURCE != 0 && SOFTBR_WITH_INCOMING != 0 && op == BR_HCI_OP_VENDOR_BRC6 &&
                plen >= 4u + 5u + 4u && p[8] == BR_VS_GET_LOAD) { /* local change */
                s_load.store((uint32_t)p[9] | (uint32_t)p[10] << 8 | (uint32_t)p[11] << 16 | (uint32_t)p[12] << 24,
                             std::memory_order_relaxed);
                return true;
            }
            if (SOFTBR_WITH_HOP_MAP != 0 && op == BR_HCI_OP_VENDOR_BRC6 &&
                plen >= 4u + 5u + 2u * BR_NUM_CHANNELS && p[8] == BR_VS_GET_CHAN_WINDOW) {
                keep_chan_window(rt, &p[9], &p[9 + BR_NUM_CHANNELS]);
                return true; /* the same */
            }
            if (wop != 0u && op == wop) {
                rt->cmd_status  = p[3];
                rt->cmd_ret_len = (uint8_t)std::min<size_t>(plen - 4u, sizeof(rt->cmd_ret));
                if (rt->cmd_ret_len > 0u) {
                    memcpy(rt->cmd_ret, &p[4], rt->cmd_ret_len);
                }
                rt->wait_opcode.store(0u, std::memory_order_release);
                xSemaphoreGive(rt->cmd_sem);
            }
            /* HCI_Disconnect is sent by both hosts and its answer names no handle: the LE host looks at it too. */
            return classic_only_opcode(op);
        }
        if (evt == BR_HCI_EVT_CMD_STATUS && plen >= 4u) {
            uint16_t op = (uint16_t)((uint16_t)p[2] | ((uint16_t)p[3] << 8));
            if (wop != 0u && op == wop) {
                rt->cmd_status  = p[0];
                rt->cmd_ret_len = 0u;
                rt->wait_opcode.store(0u, std::memory_order_release);
                xSemaphoreGive(rt->cmd_sem);
            }
            return classic_only_opcode(op);
        }
        if (evt == BR_HCI_EVT_NUM_COMP_PKTS && plen >= 5u) {
            uint16_t h = (uint16_t)(((uint16_t)p[1] | ((uint16_t)p[2] << 8)) & 0x0FFFu);
            if (h != BR_ACL_HANDLE_BASE) {
                return false;
            }
            uint16_t cnt = (uint16_t)((uint16_t)p[3] | ((uint16_t)p[4] << 8));
            int cur = rt->acl_credits.fetch_add((int)cnt, std::memory_order_acq_rel) + (int)cnt;
            if (cur > kMaxFlightCreds) {
                rt->acl_credits.store(kMaxFlightCreds, std::memory_order_release);
            }
            if (cur >= kMaxFlightCreds) {
                const int64_t since = s_link_busy_since_us.exchange(0, std::memory_order_relaxed);
                if (since != 0) {
                    s_link_busy_us.fetch_add((uint32_t)(esp_timer_get_time() - since), std::memory_order_relaxed);
                }
#if SOFTBR_WITH_ERTM
                if (s_media_waiting.load(std::memory_order_relaxed) == 0u) {
                    s_link_emptied.store(true, std::memory_order_relaxed);
                }
                if (s_gap_waits.exchange(false, std::memory_order_acq_rel)) {
                    xSemaphoreGive(rt->rx_sem);
                }
#endif
            }
            rt->last_credit_us.store(esp_timer_get_time(), std::memory_order_release);
            return true;
        }
        if (evt == BR_HCI_EVT_DISCONN_COMPLETE && plen >= 4u) {
            uint16_t h = (uint16_t)(((uint16_t)p[1] | ((uint16_t)p[2] << 8)) & 0x0FFFu);
            if (h != BR_ACL_HANDLE_BASE) return false;
        } else if (evt == BR_HCI_EVT_VENDOR) {
            if (plen < 5u || p[0] != BR_VENDOR_MAGIC_0 || p[1] != BR_VENDOR_MAGIC_1 ||
                p[2] != BR_VENDOR_MAGIC_2 || p[3] != BR_VENDOR_MAGIC_3) {
                return false;
            }
        } else if (evt != BR_HCI_EVT_INQUIRY_COMPLETE &&
                   evt != BR_HCI_EVT_INQUIRY_RESULT_RSSI &&
                   evt != BR_HCI_EVT_EXT_INQUIRY_RESULT && /* local change */
                   evt != BR_HCI_EVT_CONN_COMPLETE &&
                   evt != BR_HCI_EVT_CONN_REQUEST &&
                   evt != BR_HCI_EVT_ROLE_CHANGE) { /* local change: role switch */
            return false;
        }
    } else {
        return false;
    }

    if (len > kRxItemMax) {
        return true;
    }

    portENTER_CRITICAL(&rt->rx_spin);
    const bool queued = btc_rx_ring_put(&rt->rx_ring, data, (uint16_t)len);
    portEXIT_CRITICAL(&rt->rx_spin);

    if (queued) {
        xSemaphoreGive(rt->rx_sem);
    }
    return true;
}

/* Local change: the link is gone, whether the controller has said so or not (proto_mtx held). */
static void link_reset(BtcRuntime *rt)
{
    {
        std::lock_guard<std::mutex> sl(rt->state_mtx);
        if (rt->acl_up) {
            rt->incoming = false; /* its DISCONN_COMPLETE did not come */
        }
        rt->acl_up = false;
        rt->setup_ok = false;
        rt->avdtp_ready_flag = false;
        rt->status.encrypted = false;
        rt->status.avrcp_connected = false;
        rt->status.state = BT_CLASSIC_IDLE;
        rt->status.phase = BTC_PHASE_NONE;
    }
    btc_lmp_link_ended(&rt->lmp); /* its callbacks: not with state_mtx */
    upper_reset(rt);
    sink_link_end();
}

/* Local change: event task, before anything of the next link: the end of the last one. */
static void end_if_due(BtcRuntime *rt)
{
    if (rt->reset_due.exchange(false, std::memory_order_acq_rel)) {
        link_reset(rt);
    }
    if (is_voice() && s_voice_end.load(std::memory_order_acquire)) {
        voice_link_end();
    }
}

/* Local change: a callback on the event task that connects, disconnects or scans would wait for what only this task
 * brings, and hold proto_mtx against the order of the locks. */
static bool on_event_task(const BtcRuntime *rt)
{
    if (xTaskGetCurrentTaskHandle() != rt->evt_task) {
        return false;
    }
    ESP_LOGE(kTag, "Classic: not from a callback: connect, disconnect, scan or change the library from a task of your own");
    return true;
}

/* Local change: s_standstills, after everything that may have changed the link's state (proto_mtx held). */
static void note_standstill(BtcRuntime *rt)
{
    static int64_t since_us;
    const bool     still = rt->acl_up && (rt->lmp.sw_state != BTC_SW_IDLE || rt->lmp.ep_state != BTC_EP_OFF);
    const uint32_t n     = s_standstills.load(std::memory_order_relaxed);
    if (still == ((n & 1u) != 0u)) {
        return;
    }
    s_standstills.store(n + 1u, std::memory_order_release);
    if (still) {
        since_us = esp_timer_get_time();
    } else {
        ESP_LOGI(kTag, "Classic: the link stood still for %d ms (role switch or new key)",
                 (int)((esp_timer_get_time() - since_us) / 1000));
    }
}

/* ---- Protocol Event Worker Task (12 KB PSRAM stack) ---- */
static void evt_worker_task(void *arg)
{
    BtcRuntime *rt = static_cast<BtcRuntime *>(arg);
    uint8_t rx_item[kRxItemMax];
    int64_t last_lmp_tick_us = 0;
    int64_t last_voice_diag_us = 0; /* local change */
    int64_t last_voice_chan_us = 0; /* local change, voice2: the hop map's window */
    bool    voice_window_ok = false; /* ... the audio link was up all through it */
    int64_t last_flip_us = 0;       /* local change, voice2: the test's hop maps */

    for (;;) {
#if SOFTBR_WITH_ERTM
        bool due = rt->acl_up; /* a frame of browsing or cover art that waits */
        if (due && xSemaphoreTakeRecursive(rt->proto_mtx, 0) == pdTRUE) { /* taken: another task ends the link */
            due = false;
#if SOFTBR_WITH_BROWSING
            due = due || btc_browse_due(&rt->upper);
#endif
#if SOFTBR_WITH_COVER_ART
            due = due || btc_cover_due(&rt->upper);
#endif
            xSemaphoreGiveRecursive(rt->proto_mtx);
        }
#else
        const bool due = false;
#endif
        xSemaphoreTake(rt->rx_sem, pdMS_TO_TICKS(due ? 10 : 100));
        xSemaphoreTakeRecursive(rt->proto_mtx, portMAX_DELAY); /* local change: given back before the packets */
        end_if_due(rt);
        const uint16_t req = rt->upper_req.exchange(0u, std::memory_order_acq_rel);
#if SOFTBR_WITH_PAIRING_CONFIRM
        pairing_end_due();
        const uint8_t answer = s_pairing.answer.exchange(BTC_ANSWER_NONE, std::memory_order_acq_rel);
        if (answer != BTC_ANSWER_NONE && rt->acl_up) {
            (void)btc_lmp_confirm(&rt->lmp, answer == BTC_ANSWER_YES);
        }
        if (rt->acl_up) {
            pairing_key_due(rt);
        }
#endif
        if (rt->acl_up) {
            if (req & kReqVolume) {
                btc_upper_set_volume(&rt->upper, rt->volume.load(std::memory_order_acquire));
            }
            if (SOFTBR_WITH_TRACK_INFO != 0 && (req & kReqPlayer) && !is_sink()) { /* local change */
                btc_upper_player_changed(&rt->upper);
            }
            if (req & kReqSuspend) {
                s_call_resume.store(false, std::memory_order_release); /* local change: also one noted since the stop */
                btc_upper_request_suspend(&rt->upper);
            }
#if SOFTBR_WITH_AAC
            if (req & kReqCodec) {
                aac_request_codec(rt);
            }
#endif
            if (req & kReqStart) {
                if (s_call.load(std::memory_order_acquire)) { /* local change: after the call */
                    s_call_resume.store(true, std::memory_order_release);
                } else {
                    btc_upper_request_start(&rt->upper);
                    {
                        std::lock_guard<std::mutex> sl(rt->state_mtx); /* local change: a SUSPEND that had not gone out */
                        s_stopping = s_stopping && rt->upper.cmd_sig == BTC_AVDTP_SUSPEND;
                    }
                    xSemaphoreGive(rt->setup_sem);
                }
            }
        }
#if SOFTBR_WITH_SNIFF
        if (rt->acl_up) {
            sniff_work(rt, (req & kReqStart) != 0u);
        }
#endif
#if SOFTBR_WITH_BROWSING
        if (rt->acl_up) {
            btc_browse_resume(&rt->upper);
        }
#endif
#if SOFTBR_WITH_COVER_ART
        if (rt->acl_up) {
            btc_cover_resume(&rt->upper);
        }
#endif
        if (is_sink()) { /* local change */
            sink_work(rt, req);
        }
        if (is_voice()) { /* local change */
            if (s_voice.work) {
                s_voice.work(s_voice.ctx);
            }
            if (rt->acl_up && esp_timer_get_time() - last_voice_diag_us >= 1000000) {
                last_voice_diag_us = esp_timer_get_time(); /* the controller's counters, as sink_work asks for them */
                for (const uint8_t what : { (uint8_t)BR_VS_GET_DIAG, (uint8_t)BR_VS_GET_GAPS,
                                            (uint8_t)BR_VS_GET_SCO_DIAG }) {
                    if ((SOFTBR_WITH_DIAG == 0 || !voice_only()) && what != BR_VS_GET_SCO_DIAG) {
                        continue; /* next to music the sink or the stream task asks for the others */
                    }
                    const uint8_t ask[5] = { BR_VENDOR_MAGIC_0, BR_VENDOR_MAGIC_1, BR_VENDOR_MAGIC_2,
                                             BR_VENDOR_MAGIC_3, what };
                    send_hci_cmd_fire_and_forget(BR_HCI_OP_VENDOR_BRC6, ask, sizeof(ask));
                }
            }
            voice_work(rt, &last_voice_chan_us, &voice_window_ok, &last_flip_us); /* local change, voice2 */
        }
        if (!rt->acl_up) {
            last_lmp_tick_us = esp_timer_get_time();
        } else if (esp_timer_get_time() - last_lmp_tick_us >= 500000) {
            /* Local change: 500 ms after when the last one was due, not after when this task came to it: it looks every
             * 100 ms at times, and the key's age is counted in these (BTC_LMP_KEY_END: 0.8 h before the clock comes round) */
            last_lmp_tick_us += 500000;
            lmp_confirm_setting(rt);
            lmp_sniff_setting(rt);
            btc_lmp_on_tick(&rt->lmp);
            if (rt->setup_ok && !rt->lmp.encrypted) { /* local change: off, and not only for a moment */
                std::lock_guard<std::mutex> sl(rt->state_mtx);
                rt->status.encrypted = cb_link_paused(rt);
            }
            if ((came_in(rt) || rt->setup_ok) && btc_lmp_link_useless(&rt->lmp)) {
                /* local change: a device connected to us and nothing comes of it, or a link's encryption went off and
                 * stayed off: free the board's only link */
                const uint8_t disc[3] = { (uint8_t)(BR_ACL_HANDLE_BASE & 0xFFu),
                                          (uint8_t)((BR_ACL_HANDLE_BASE >> 8) & 0xFFu), 0x13u };
                ESP_LOGW(kTag, "Classic: the link is not encrypted, its key is too old, or nothing shows that the device is there: ending it");
                send_hci_cmd_fire_and_forget(BR_HCI_OP_DISCONNECT, disc, sizeof(disc));
            }
            btc_upper_on_tick(&rt->upper);
            if (is_voice() && s_voice.tick) { /* local change */
                s_voice.tick(s_voice.ctx);
            }
            call_tick(rt); /* local change */
        }
        note_standstill(rt);
        xSemaphoreGiveRecursive(rt->proto_mtx);

        for (;;) {
            portENTER_CRITICAL(&rt->rx_spin);
            const uint16_t item_len = btc_rx_ring_get(&rt->rx_ring, rx_item, (uint16_t)sizeof(rx_item));
            portEXIT_CRITICAL(&rt->rx_spin);

            if (item_len == 0u) {
                break;
            }
            const ProtoLock pl(rt, portMAX_DELAY); /* local change: a packet at a time */
            end_if_due(rt);

            if (rx_item[0] == BR_H4_ACL && item_len >= 5u) {
                if (!rt->acl_up) {
                    continue; /* local change: of a link that has ended */
                }
                uint16_t dlen = (uint16_t)((uint16_t)rx_item[3] | ((uint16_t)rx_item[4] << 8));
                if (5u + dlen <= item_len) {
                    s_l2cap_rx.fetch_add(1u, std::memory_order_relaxed);
#if SOFTBR_WITH_SNIFF
                    s_sniff_received.fetch_add(1u, std::memory_order_relaxed); /* local change */
#endif
                    btc_upper_on_l2cap_pdu(&rt->upper, &rx_item[5], dlen);
                }
                continue;
            }

            if (rx_item[0] != BR_H4_EVT || item_len < 3u) {
                continue;
            }
            uint8_t evt = rx_item[1];
            uint8_t plen = rx_item[2];
            const uint8_t *p = &rx_item[3];

            if (SOFTBR_WITH_SCAN != 0 && plen >= 15u &&
                (evt == BR_HCI_EVT_INQUIRY_RESULT_RSSI || evt == BR_HCI_EVT_EXT_INQUIRY_RESULT)) {
                std::lock_guard<std::mutex> sl(rt->state_mtx);
                if (!rt->scanning_active) continue;
                const uint8_t *bd = &p[1];
                uint8_t sr = p[7];
                uint32_t cod = (uint32_t)p[9] | ((uint32_t)p[10] << 8) | ((uint32_t)p[11] << 16);
                uint16_t clk_off = (uint16_t)((uint16_t)p[12] | ((uint16_t)p[13] << 8));
                int8_t rssi = (int8_t)p[14];

                int idx = -1;
                for (int i = 0; i < rt->scan_count; i++) {
                    if (memcmp(rt->scan_devs[i].addr, bd, 6u) == 0) {
                        idx = i;
                        break;
                    }
                }
                if (idx < 0 && rt->scan_count < kMaxScanDevices) {
                    idx = rt->scan_count++;
                    memset(&rt->scan_devs[idx], 0, sizeof(bt_classic_device_t));
                    memcpy(rt->scan_devs[idx].addr, bd, 6u);
                }
                if (idx >= 0) {
                    bt_classic_device_t &d = rt->scan_devs[idx];
                    d.class_of_device = cod;
                    d.clock_offset    = clk_off;
                    d.page_scan_rep   = sr;
                    d.rssi            = rssi;
#if SOFTBR_WITH_EIR
                    /* Local change: the name and the services from the extended inquiry response (after the same first
                     * 15 bytes; zeros when the device sent none). A device can be reported again: what is known of it
                     * stays. */
                    btc_eir_t eir;
                    btc_eir_parse(&p[15], evt == BR_HCI_EVT_EXT_INQUIRY_RESULT ? plen - 15u : 0u, &eir);
                    d.services |= eir.services;
                    if (eir.name_full || (eir.name[0] != '\0' && !d.name_full)) {
                        copy_name(d.name, sizeof(d.name), eir.name);
                        d.name_full = eir.name_full;
                    }
#endif
                    d.is_audio_sink   = is_cod_audio_sink(cod) || (d.services & BTC_EIR_SVC_AUDIO_SINK) != 0u;
                    const btc_bond_t *bond = bond_of(rt, bd);
                    if (d.name_full) {
                        /* the name it has now, not the one it had when it was paired */
                    } else if (bond != nullptr && bond->name[0] != '\0') {
                        copy_name(d.name, sizeof(d.name), bond->name);
                    } else if (d.name[0] == '\0') {
                        format_cod_fallback_name(bd, cod, d.name, sizeof(d.name));
                    }
                }
            } else if (SOFTBR_WITH_SCAN != 0 && evt == BR_HCI_EVT_INQUIRY_COMPLETE) {
                {
                    std::lock_guard<std::mutex> sl(rt->state_mtx);
                    rt->scanning_active = false;
                }
                xSemaphoreGive(rt->inq_sem);
            } else if (SOFTBR_WITH_INCOMING != 0 && evt == BR_HCI_EVT_CONN_REQUEST && plen >= 10u) {
                /* local change: a central is opening a link to us; the controller accepts it by itself and
                 * Connection_Complete follows */
                std::lock_guard<std::mutex> sl(rt->state_mtx);
                rt->incoming = true;
                memcpy(rt->status.peer_addr, p, 6u);
            } else if (evt == BR_HCI_EVT_CONN_COMPLETE && plen >= 11u) {
                uint8_t st = p[0];
                bool incoming_up = false;
                if (st == 0x00u) {
                    btc_lmp_link_ended(&rt->lmp); /* local change: nothing of the link before this one counts */
                }
                {
                    std::lock_guard<std::mutex> sl(rt->state_mtx);
                    rt->conn_status = st;
                    rt->acl_up      = (st == 0x00u);
                    rt->afh_on.store(false, std::memory_order_release); /* the new link's first map comes later */
                    rt->acl_credits.store(kMaxFlightCreds, std::memory_order_release);
                    rt->last_credit_us.store(esp_timer_get_time(), std::memory_order_release);
                    if (came_in(rt) && st == 0x00u) {
                        incoming_up = true;
                        memcpy(rt->status.peer_addr, &p[3], 6u);
                        /* local change: its name, not that of the device before it (which a new bond would then keep) */
                        const btc_bond_t *known = bond_of(rt, &p[3]);
                        if (known != nullptr && known->name[0] != '\0') {
                            copy_name(rt->status.peer_name, sizeof(rt->status.peer_name), known->name);
                        } else {
                            format_cod_fallback_name(&p[3], 0u, rt->status.peer_name, sizeof(rt->status.peer_name));
                        }
                        rt->setup_ok         = false;
                        rt->avdtp_ready_flag = false;
                        rt->status.state     = BT_CLASSIC_CONNECTING;
                        rt->status.phase     = BTC_PHASE_LMP_SETUP;
                    } else if (st != 0x00u) {
                        rt->incoming = false;
                    }
                }
                if (incoming_up) {
                    ESP_LOGI(kTag, "Classic: link opened by %02X:%02X:%02X:%02X:%02X:%02X (we are its peripheral)",
                             p[8], p[7], p[6], p[5], p[4], p[3]);
                    upper_reset(rt);
                    btc_upper_trace_clear(&rt->upper);
                    {
                        std::lock_guard<std::mutex> sl(rt->state_mtx); /* the bonds */
                        const btc_bond_t *bond = bond_of(rt, &p[3]);
                        lmp_take_key(rt, bond, false);
                        lmp_offer_secure(rt, &p[3], true, bond);
                    }
                    /* local change: a stranger may pair only while we can be discovered */
                    btc_lmp_set_pairable(&rt->lmp, (rt->scan_enable & 0x01u) != 0u);
#ifdef BTC_PERIPHERAL_RX_BY_LAP
                    /* local change: the radio takes 3-slot packets from a central whose sync word has a long enough
                     * length byte at one of the offsets it can put the access address at (br_pick_offsets; port.cmake,
                     * PORT_DEFS): most centrals, our own boards always */
                    lmp_rx_slots(rt, false, &p[3]);
#endif
                    {
                        /* local change: ask to become the central when our radio receives better so: 3-slot packets
                         * as the central (our own sync word), but only through the cut or not at all from this one */
                        br_offsets_t rof;
                        br_pick_offsets(br_syncword_from_lap((uint32_t)p[3] | ((uint32_t)p[4] << 8) |
                                                             ((uint32_t)p[5] << 16)), &rof);
                        bool periph3 = true; /* as btc_lmp_init has it */
#ifdef BTC_PERIPHERAL_RX_BY_LAP
                        periph3 = rof.has_long && !rof.cut_long;
#endif
                        bool central3 = false; /* the radio's own: 1-slot packets as the central (btc_lmp.cpp) */
#ifdef BTC_CENTRAL_RX_BY_LAP
                        br_offsets_t own;
                        br_pick_offsets(br_syncword_from_lap((uint32_t)rt->local_bdaddr[0] |
                                                             ((uint32_t)rt->local_bdaddr[1] << 8) |
                                                             ((uint32_t)rt->local_bdaddr[2] << 16)), &own);
                        central3 = own.has_long && !own.cut_long;
#endif
                        const bool ask = BTC_ROLE_SWITCH_ASK == 2 ||
                                         (BTC_ROLE_SWITCH_ASK == 1 && central3 && !periph3);
                        btc_lmp_set_role_switch(&rt->lmp, BTC_ROLE_SWITCH != 0, ask);
                    }
                    lmp_confirm_setting(rt);
                    btc_lmp_start_peripheral(&rt->lmp, &p[3]);
                } else {
                    xSemaphoreGive(rt->conn_sem); /* local change: only for the page connect_internal waits on */
                }
            } else if (evt == BR_HCI_EVT_DISCONN_COMPLETE && plen >= 4u) {
                uint8_t reason = p[3];
                ESP_LOGI(kTag, "Classic: connection ended (reason 0x%02X)", reason);
                {
                    std::lock_guard<std::mutex> sl(rt->state_mtx);
                    rt->acl_up                   = false;
                    rt->setup_ok                 = false; /* local change */
                    rt->incoming                 = false;
                    rt->afh_on.store(false, std::memory_order_release);
                    rt->avdtp_ready_flag         = false;
                    rt->status.encrypted         = false;
                    rt->status.avrcp_connected   = false;
                    rt->status.last_disconnect_reason = reason;
                    if (rt->status.state != BT_CLASSIC_SCANNING) {
                        rt->status.state = BT_CLASSIC_IDLE;
                        rt->status.phase = BTC_PHASE_NONE;
                    }
                }
                btc_lmp_link_ended(&rt->lmp); /* local change; its callbacks: not with state_mtx */
                upper_reset(rt);
                sink_link_end(); /* local change */
                voice_link_end(); /* local change */
                xSemaphoreGive(rt->conn_sem);
                xSemaphoreGive(rt->setup_sem);
            } else if (SOFTBR_WITH_ROLE_SWITCH != 0 && evt == BR_HCI_EVT_ROLE_CHANGE && plen >= 8u) {
                /* local change: the controller's report of a role switch (done, or failed and back as before) */
                const uint8_t st      = p[0];
                const bool    central = (p[7] == 0u);
                ESP_LOGI(kTag, "Classic: role switch %s (0x%02X), we are the %s", st == 0u ? "done" : "failed", st,
                         central ? "central" : "peripheral");
                if (st == 0u && central) {
#ifdef BTC_CENTRAL_RX_BY_LAP
                    lmp_rx_slots(rt, true, rt->local_bdaddr);
#endif
                } else if (st == 0u) {
                    rt->afh_on.store(false, std::memory_order_release); /* the new central's maps */
#ifdef BTC_PERIPHERAL_RX_BY_LAP
                    lmp_rx_slots(rt, false, rt->status.peer_addr);
#endif
                }
                btc_lmp_on_role_change(&rt->lmp, st, central);
                note_standstill(rt);
                if (st == 0u && central && rt->lmp.peer_afh_slave) {
                    /* AFH is off on the new piconet: our map, over every channel at first (btc_afh.h) */
                    btc_afh_reset(&rt->afh);
                    send_afh_map(rt->afh.map);
                    s_hop_channels.store(BTC_AFH_CHANNELS, std::memory_order_relaxed);
                    rt->afh_on.store(true, std::memory_order_release);
                }
            } else if (evt == BR_HCI_EVT_VENDOR && plen >= 8u) {
                uint8_t sub = p[4];
                if (!rt->acl_up) {
                    continue; /* local change: of a link that has ended */
                }
                if (sub == BR_VSEVT_LMP_RX && plen >= 8u + p[7]) {
                    btc_lmp_on_pdu(&rt->lmp, &p[8], p[7]);
                    note_standstill(rt);
                } else if (sub == BR_VSEVT_ENC_STATE && plen >= 9u) {
                    btc_lmp_on_encryption_state(&rt->lmp, p[7], p[8] != 0u);
                    if (rt->setup_ok) { /* local change: off or on again later */
                        std::lock_guard<std::mutex> sl(rt->state_mtx);
                        rt->status.encrypted = cb_link_encrypted(rt) || cb_link_paused(rt);
                    }
                    note_standstill(rt);
                }
#if SOFTBR_WITH_SECURE_CONNECTIONS
                else if (sub == BR_VSEVT_MIC_FAILED && plen >= 8u) { /* local change */
                    ESP_LOGW(kTag, "Classic: a packet that is not the device's, or damaged unseen (%u with this key)", p[7]);
                    btc_lmp_on_mic_failed(&rt->lmp, p[7]);
                    note_standstill(rt);
                }
#endif
            }
        }
    }
}

#ifdef BTC_PROFILE
/* Time the stream task spends encoding and handing packets on, for finding its CPU use. */
static std::atomic<uint32_t> s_prof_enc_us{0}, s_prof_send_us{0}, s_prof_frames{0};
extern "C" void bt_classic_get_profile(uint32_t *enc_us, uint32_t *send_us, uint32_t *frames)
{
    *enc_us = s_prof_enc_us.load(std::memory_order_relaxed);
    *send_us = s_prof_send_us.load(std::memory_order_relaxed);
    *frames = s_prof_frames.load(std::memory_order_relaxed);
}
#define BTC_PROF_START() const int64_t prof_t0 = esp_timer_get_time()
#define BTC_PROF_ADD(counter) (counter).fetch_add((uint32_t)(esp_timer_get_time() - prof_t0), std::memory_order_relaxed)
#else
#define BTC_PROF_START() do {} while (0)
#define BTC_PROF_ADD(counter) do {} while (0)
#endif

/* Local change: how long the stream task waits for the event task; a packet waits in its queue meanwhile. */
constexpr TickType_t kStreamProtoWait = pdMS_TO_TICKS(20) > 0 ? pdMS_TO_TICKS(20) : 1;

/* Hands the waiting media packets on for as long as there is room for them. */
static void send_waiting_media(BtcRuntime *rt, uint16_t spf, btc_rate_t *rate)
{
    BTC_PROF_START();
    for (const btc_media_pkt_t *p = btc_media_queue_front(rt->media_q); p != nullptr;
         p = btc_media_queue_front(rt->media_q)) {
        const ProtoLock pl(rt, kStreamProtoWait); /* local change */
        if (!pl.held() || !btc_upper_send_media_packet(&rt->upper, p->data, p->len, p->frames, spf)) {
            break;
        }
        rt->status.tx_frames++;
        btc_rate_sent(rate, p->len); /* local change */
        btc_media_queue_pop(rt->media_q);
    }
    s_media_waiting.store(btc_media_queue_due(rt->media_q), std::memory_order_relaxed);
    BTC_PROF_ADD(s_prof_send_us);
}

/* Samples held in ahead and open packets of media_q; 0 when ahead encoding is off or a ring_clear is pending. */
static inline uint32_t ahead_samples_now(const BtcRuntime *rt)
{
    if (!kAhead) {
        return 0u;
    }
    const uint32_t req = rt->ahead_clear_req.load(std::memory_order_acquire);
    const uint32_t ack = rt->ahead_clear_ack.load(std::memory_order_acquire);
    if (req != ack) {
        return 0u;
    }
    const uint32_t s = rt->ahead_samples.load(std::memory_order_acquire);
    if (rt->ahead_clear_req.load(std::memory_order_acquire) != ack) {
        return 0u;
    }
    return s;
}

/* Drops ahead and open packets if ring_clear ran in another task. Stream task only. */
static inline bool stream_sync_clear(BtcRuntime *rt)
{
    if (!kAhead) {
        return false;
    }
    const uint32_t req = rt->ahead_clear_req.load(std::memory_order_acquire);
    if (req == rt->ahead_clear_ack.load(std::memory_order_relaxed)) {
        return false;
    }
    btc_media_queue_drop_ahead(rt->media_q);
    /* the sound encoded last is not what the peer hears last: what comes next starts afresh */
    memset(rt->sbc.x, 0, sizeof(rt->sbc.x));
    rt->sbc.x1_from_x0 = false;
    rt->ahead_samples.store(0u, std::memory_order_release);
    rt->ahead_clear_ack.store(req, std::memory_order_release);
    return true;
}

/* The ring holds stored SBC (pcm_mtx held). */
static inline __attribute__((always_inline)) bool ring_is_sbc(const BtcRuntime *rt)
{
    return SOFTBR_WITH_SBC_INPUT != 0 && rt->src_sbc;
}

/* The ring's contents, either kind (pcm_mtx held). */
static void ring_clear(BtcRuntime *rt)
{
    rt->pcm_r = rt->pcm_w = rt->pcm_avail = 0u;
    rt->sbc_r = rt->sbc_w = rt->sbc_bytes = 0u;
    rt->resamp_has_prev = false;
    rt->pcm_primed = false;
    if (kAhead) {
        rt->ahead_clear_req.fetch_add(1u, std::memory_order_acq_rel);
    }
}

/* Drops the oldest due packet to make room, counting it and telling the upper layer its frame count. Stream task only. */
static bool drop_oldest_due_for_room(BtcRuntime *rt, uint16_t spf)
{
    uint8_t dropped_f = 0u;
    if (!btc_media_queue_drop_due(rt->media_q, &dropped_f)) {
        return false;
    }
    rt->status.tx_drops++;
    s_media_lost.fetch_add(1u, std::memory_order_relaxed);
    const ProtoLock pl(rt, kStreamProtoWait); /* local change; not held: the timestamp runs on late */
    if (pl.held()) {
        btc_upper_skip_media_packet(&rt->upper, dropped_f, spf);
    }
    return true;
}

static inline uint8_t *ring_bytes(BtcRuntime *rt)
{
    return reinterpret_cast<uint8_t *>(rt->pcm_ring);
}

/* The samples a stored frame carries: blocks * 8 subbands, from its header. */
static inline size_t sbc_frame_samples(const uint8_t *frame)
{
    return ((((size_t)frame[1] >> 4) & 0x03u) + 1u) * 4u * 8u;
}

/* Takes the oldest stored frame out of the ring into `out` (kSbcStoredMax bytes): its length, 0 if none (pcm_mtx
 * held). */
static uint16_t sbc_ring_take(BtcRuntime *rt, uint8_t *out)
{
    if (rt->sbc_bytes < 2u) {
        return 0u;
    }
    uint8_t *ring = ring_bytes(rt);
    const uint16_t len = (uint16_t)(ring[rt->sbc_r] | (ring[(rt->sbc_r + 1u) % kRingBytes] << 8));
    rt->sbc_r = (rt->sbc_r + 2u) % kRingBytes;
    const size_t first = std::min((size_t)len, kRingBytes - rt->sbc_r);
    memcpy(out, &ring[rt->sbc_r], first);
    memcpy(&out[first], ring, len - first);
    rt->sbc_r = (rt->sbc_r + len) % kRingBytes;
    rt->sbc_bytes -= 2u + (size_t)len;
    const size_t n = sbc_frame_samples(out);
    rt->pcm_avail = rt->pcm_avail > n ? rt->pcm_avail - n : 0u;
    return len;
}

/* Drops the oldest samples down to `keep` (pcm_mtx held): whole frames when the ring holds SBC. */
static void ring_drop_to(BtcRuntime *rt, size_t keep, uint8_t *scratch)
{
    if (!ring_is_sbc(rt)) {
        if (rt->pcm_avail > keep) {
            rt->pcm_r = (rt->pcm_r + (rt->pcm_avail - keep)) % kPcmRingFrames;
            rt->pcm_avail = keep;
        }
        return;
    }
    while (rt->pcm_avail > keep && sbc_ring_take(rt, scratch) != 0u) {
    }
}

static uint16_t rate_frame_bytes(void *ctx, uint8_t bitpool)
{
    sbc_params_t p = *static_cast<const sbc_params_t *>(ctx);
    p.bitpool = bitpool;
    return sbc_frame_length(&p);
}

/* The share of the last window, in percent, in which the controller held data; starts the next window. */
static uint32_t take_link_held_pct(int64_t window_start_us, int64_t now_us)
{
    uint32_t busy_us = s_link_busy_us.exchange(0u, std::memory_order_relaxed);
    int64_t since = s_link_busy_since_us.load(std::memory_order_relaxed);
    /* Still busy: count up to now and let the rest fall into the next window (unless it has just ended). */
    if (since != 0 && s_link_busy_since_us.compare_exchange_strong(since, now_us, std::memory_order_relaxed)) {
        busy_us += (uint32_t)(now_us - since);
    }
    const int64_t window_us = now_us - window_start_us;
    if (window_us <= 0) {
        return 0u;
    }
    const uint64_t pct = (uint64_t)busy_us * 100u / (uint64_t)window_us;
    return pct > 100u ? 100u : (uint32_t)pct;
}

/* Local change: asks for s_load at the start of a window, to start counting, and shortly before its end. */
static void ask_load(void)
{
    const uint8_t ask[5] = { BR_VENDOR_MAGIC_0, BR_VENDOR_MAGIC_1, BR_VENDOR_MAGIC_2, BR_VENDOR_MAGIC_3, BR_VS_GET_LOAD };
    s_load.store(0u, std::memory_order_relaxed);
    send_hci_cmd_fire_and_forget(BR_HCI_OP_VENDOR_BRC6, ask, sizeof(ask));
}

#if SOFTBR_WITH_AAC
/* ---- Local change: AAC pass-through (btc_aac.h): access units from the ring into media packets ---- */

/* Units the ring holds before it is read (about 370 ms at 44.1 kHz), or as many as fit: a pause of the link or of the
 * file's storage is covered from the start. The writer then keeps the ring full: 13 KB are 1.6 s at 64 kbit/s. */
#ifndef BTC_AAC_PRIME_UNITS
#define BTC_AAC_PRIME_UNITS 16u
#endif
/* How late a unit may still go out while the queue has no room; a later one is dropped, so that the stream catches
 * up. The sink's own buffer has to cover the lateness. */
#ifndef BTC_AAC_LAG_MAX_MS
#define BTC_AAC_LAG_MAX_MS 250
#endif
static_assert(kRingBytes >= 8u * (2u + BTC_AAC_UNIT_MAX), "the ring must hold 8 access units of the largest size");

struct AacClock {
    int64_t  next_us; /* when the next access unit is due; 0 while the ring is not read */
    uint32_t frac;    /* what is left of 1024 samples' time, in 1/rate us */
};

/* Always a real sleep: at this priority a loop that only looks at the clock would keep everything else from running. */
static void sleep_ms(uint32_t ms)
{
    const TickType_t t = pdMS_TO_TICKS(ms);
    vTaskDelay(t > 0u ? t : 1u);
}

/* The oldest stored unit where it lies in the ring (one or two parts): its length, 0 if none (pcm_mtx held). */
static uint16_t aac_ring_peek(BtcRuntime *rt, const uint8_t **a, uint16_t *a_len, const uint8_t **b, uint16_t *b_len)
{
    if (rt->sbc_bytes < 2u) {
        return 0u;
    }
    const uint8_t *ring  = ring_bytes(rt);
    const uint16_t len   = (uint16_t)(ring[rt->sbc_r] | (ring[(rt->sbc_r + 1u) % kRingBytes] << 8));
    const size_t   at    = (rt->sbc_r + 2u) % kRingBytes;
    const size_t   first = std::min((size_t)len, kRingBytes - at);
    *a     = &ring[at];
    *a_len = (uint16_t)first;
    *b     = ring;
    *b_len = (uint16_t)(len - first);
    return len;
}

static void aac_ring_pop(BtcRuntime *rt, uint16_t len)
{
    rt->sbc_r = (rt->sbc_r + 2u + len) % kRingBytes;
    rt->sbc_bytes -= 2u + (size_t)len;
    rt->pcm_avail = rt->pcm_avail > BTC_AAC_UNIT_SAMPLES ? rt->pcm_avail - BTC_AAC_UNIT_SAMPLES : 0u;
}

static void send_waiting_aac(BtcRuntime *rt)
{
    for (const btc_media_pkt_t *p = btc_media_queue_front(rt->media_q); p != nullptr;
         p = btc_media_queue_front(rt->media_q)) {
        const ProtoLock pl(rt, kStreamProtoWait);
        if (!pl.held() || !btc_upper_send_rtp(&rt->upper, p->data, p->len)) {
            break;
        }
        rt->status.tx_frames++;
        btc_media_queue_pop(rt->media_q);
    }
    s_media_waiting.store(rt->media_q->count, std::memory_order_relaxed);
}

/* One turn of the stream task while the stream is AAC: the waiting packets go out, then the unit that is due is cut
 * into packets straight from the ring. While the queue has no room the unit waits, up to BTC_AAC_LAG_MAX_MS late. */
static void aac_stream_step(BtcRuntime *rt, AacClock *clk)
{
    send_waiting_aac(rt);
    const int64_t now_us = esp_timer_get_time();
    if (clk->next_us != 0 && now_us < clk->next_us) {
        const int64_t wait_us = clk->next_us - now_us;
        sleep_ms(rt->media_q->count > 0u && wait_us > 2000 ? 2u : (uint32_t)(wait_us / 1000));
        return;
    }
    bool     waiting = false, queued = false, dropped = false;
    uint32_t srate   = 44100u;
    {
        std::lock_guard<std::mutex> pl(rt->pcm_mtx);
        if (rt->aac_rate != 0u) {
            srate = rt->aac_rate;
        }
        const bool     writer_gone = now_us - rt->pcm_last_write_us > 60000;
        const uint8_t *a = nullptr, *b = nullptr;
        uint16_t       a_len = 0u, b_len = 0u;
        const uint16_t len = rt->src_aac ? aac_ring_peek(rt, &a, &a_len, &b, &b_len) : 0u;
        if (!rt->pcm_primed) {
            const bool full = rt->sbc_bytes + 2u + BTC_AAC_UNIT_MAX > kRingBytes;
            if (len != 0u && (rt->pcm_avail >= BTC_AAC_PRIME_UNITS * BTC_AAC_UNIT_SAMPLES || full || writer_gone)) {
                rt->pcm_primed = true;
                clk->next_us   = 0;
            } else {
                waiting = true;
            }
        }
        if (rt->pcm_primed) {
            if (clk->next_us == 0) { /* the ring starts to be read, or the stream after a pause on a ring that was kept */
                clk->next_us = now_us;
                clk->frac    = 0u;
            }
            if (len == 0u) {
                if (!writer_gone) {
                    s_pcm_underruns.fetch_add(1u, std::memory_order_relaxed);
                }
                rt->pcm_primed = false;
                clk->next_us   = 0;
                waiting        = true;
            } else if (btc_aac_tx_queue(&rt->aac_tx, rt->media_q, a, a_len, b, b_len)) {
                s_media_waiting.store(rt->media_q->count, std::memory_order_relaxed); /* first: bt_classic_aac_drain */
                aac_ring_pop(rt, len);
                queued = true;
            } else if (now_us - clk->next_us > (int64_t)BTC_AAC_LAG_MAX_MS * 1000) {
                aac_ring_pop(rt, len);
                btc_aac_tx_skip(&rt->aac_tx);
                dropped = true;
            }
        }
    }
    if (!queued && !dropped) {
        sleep_ms(waiting ? 5u : 2u); /* for units, or for room in the queue */
        return;
    }
    if (dropped) {
        rt->status.tx_drops++;
        s_media_lost.fetch_add(1u, std::memory_order_relaxed);
    }
    if (rt->media_q->count > s_media_most.load(std::memory_order_relaxed)) {
        s_media_most.store(rt->media_q->count, std::memory_order_relaxed);
    }
    const uint64_t t = (uint64_t)BTC_AAC_UNIT_SAMPLES * 1000000u + clk->frac;
    clk->next_us += (int64_t)(t / srate);
    clk->frac = (uint32_t)(t % srate);
    send_waiting_aac(rt);
}

/* The media channel is open on a new configuration. AAC (true): the sender is set up and the ring emptied for the
 * units to come. SBC (false): a ring that held units is emptied. */
static bool aac_on_ready(BtcRuntime *rt, uint16_t media_mtu)
{
    btc_stream_cfg_t cfg = {};
    const bool     aac   = btc_upper_stream_config(&rt->upper, &cfg) && cfg.codec == BTC_CODEC_AAC;
    const uint32_t srate = btc_aac_ie_rate(cfg.aac_ie);
    const uint8_t  ch    = btc_aac_ie_channels(cfg.aac_ie);
    {
        std::lock_guard<std::mutex> pl(rt->pcm_mtx);
        if (!aac) {
            rt->aac_on.store(false, std::memory_order_release);
            rt->aac_tx = {};
            if (rt->src_aac) {
                ring_clear(rt);
                rt->src_aac = false;
            }
            return false;
        }
        ring_clear(rt);
        rt->src_aac  = true;
        rt->src_sbc  = false;
        rt->aac_rate = srate;
        /* Never fails: the MTU was looked at before (sw_mtu_too_short), the rate and channels came from btc_aac_pick. */
        (void)btc_aac_tx_init(&rt->aac_tx, srate, ch, media_mtu ? media_mtu : (uint16_t)BTC_L2CAP_LOCAL_MTU,
                              BTC_L2CAP_LOCAL_MTU);
        rt->aac_on.store(true, std::memory_order_release);
    }
    {
        std::lock_guard<std::mutex> sl(rt->state_mtx);
        rt->status.sample_rate     = srate;
        rt->status.sbc_bitpool     = 0u;
        rt->status.sbc_frame_bytes = 0u;
        rt->status.state           = BT_CLASSIC_READY;
        rt->status.phase           = BTC_PHASE_AVDTP_OPEN;
        rt->avdtp_ready_flag       = true;
    }
    ESP_LOGI(kTag, "Classic: stream ready, AAC-LC %lu Hz, %u channel(s), %lu bit/s, %u B a packet", (unsigned long)srate,
             (unsigned)ch, (unsigned long)btc_aac_ie_bitrate(cfg.aac_ie),
             (unsigned)(rt->aac_tx.frag_max + BTC_AAC_RTP_HDR));
    return true;
}
#endif /* SOFTBR_WITH_AAC */

/* Takes one SBC frame from the ring (up to *take samples; 0 means silence) and encodes it into `out`.
 * With `for_ahead`, returns 0 without reading the ring if less than one full frame waits. When `kAhead` and
 * `*take > 0`, syncs any pending ring_clear under pcm_mtx first (returning 0 with `*cleared = true`) and writes
 * the generation seen to `*gen_taken`. */
static size_t encode_one_frame(BtcRuntime *rt, int16_t *frame_pcm, uint16_t spf, int32_t gain_q15,
                               size_t *take, bool *last_from_sbc, uint8_t *out, size_t out_cap,
                               bool for_ahead, uint32_t *gen_taken, bool *cleared)
{
    uint8_t *stored     = reinterpret_cast<uint8_t *>(frame_pcm);
    uint16_t stored_len = 0u;
    bool     from_sbc   = false;
    if (cleared) {
        *cleared = false;
    }
    if (*take > 0u) {
        std::lock_guard<std::mutex> pl(rt->pcm_mtx);
        if (kAhead) {
            if (stream_sync_clear(rt)) {
                if (cleared) {
                    *cleared = true;
                }
                if (gen_taken) {
                    *gen_taken = rt->ahead_clear_ack.load(std::memory_order_relaxed);
                }
                return 0u;
            }
            if (gen_taken) {
                *gen_taken = rt->ahead_clear_ack.load(std::memory_order_relaxed);
            }
        }
        from_sbc = ring_is_sbc(rt);
        if (for_ahead) {
            const bool have_one = (SOFTBR_WITH_SBC_INPUT != 0 && from_sbc)
                                      ? (rt->sbc_bytes >= 2u)
                                      : (rt->pcm_avail >= spf);
            if (!have_one) {
                return 0u;
            }
        }
        if (SOFTBR_WITH_SBC_INPUT != 0 && from_sbc) {
            if (*take >= spf) {
                stored_len = sbc_ring_take(rt, stored);
                if (stored_len != 0u) {
                    *take -= spf;
                } else {
                    *take = 0u;
                }
            }
        } else {
            size_t s = 0u;
            while (s < spf && *take > 0u && rt->pcm_avail > 0u) {
                const size_t n = std::min({ (size_t)spf - s, *take, (size_t)rt->pcm_avail, kPcmRingFrames - rt->pcm_r });
                const int16_t *const from = &rt->pcm_ring[rt->pcm_r * 2u];
                int16_t *const to = &frame_pcm[s * 2u];
                if (gain_q15 < 32767) {
                    for (size_t k = 0u; k < 2u * n; k++) {
                        to[k] = (int16_t)(((int32_t)from[k] * gain_q15) >> 15);
                    }
                } else {
                    memcpy(to, from, n * 2u * sizeof(int16_t));
                }
                rt->pcm_r = rt->pcm_r + n == kPcmRingFrames ? 0u : rt->pcm_r + n;
                rt->pcm_avail -= n;
                *take -= n;
                s += n;
            }
            memset(&frame_pcm[s * 2u], 0, (spf - s) * 2u * sizeof(int16_t));
        }
        if (kAhead && for_ahead) {
            rt->ahead_samples.store(btc_media_queue_coded_frames(rt->media_q) * (uint32_t)spf + (uint32_t)spf,
                                    std::memory_order_release);
        }
    } else {
        memset(frame_pcm, 0, (size_t)spf * 2u * sizeof(int16_t));
    }

    if (SOFTBR_WITH_SBC_INPUT != 0 && from_sbc != *last_from_sbc) {
        /* The filter's history is of the other kind of sound: what is encoded from PCM next starts afresh. */
        memset(rt->sbc.x, 0, sizeof(rt->sbc.x));
        rt->sbc.x1_from_x0 = false;
        *last_from_sbc = from_sbc;
    }

    size_t enc_b = 0u;
    if (SOFTBR_WITH_SBC_INPUT != 0 && from_sbc) {
        if (stored_len != 0u) {
            BTC_PROF_START();
            enc_b = sbc_transcode_frame(&rt->sbc, stored, stored_len, gain_q15, out, out_cap);
            BTC_PROF_ADD(s_prof_enc_us);
            if (enc_b == 0u) {
                s_pcm_dropped.fetch_add(spf, std::memory_order_relaxed);
            }
        }
        if (enc_b == 0u) {
            memset(frame_pcm, 0, (size_t)spf * 2u * sizeof(int16_t));
        }
    }
    if (enc_b == 0u) {
        BTC_PROF_START();
        enc_b = sbc_encode_frame(&rt->sbc, frame_pcm, 2, out, out_cap);
        BTC_PROF_ADD(s_prof_enc_us);
    }
#ifdef BTC_PROFILE
    s_prof_frames.fetch_add(1u, std::memory_order_relaxed);
#endif
    return enc_b;
}

/* Fills `dst` with silence that has nothing to do with the sound encoded last; returns its length. */
static uint16_t silent_packet(BtcRuntime *rt, btc_media_pkt_t *dst, uint8_t frames)
{
    const size_t one = sbc_encode_silence(&rt->sbc, dst->data, BTC_MEDIA_PKT_MAX);
    if (one == 0u || one * frames > BTC_MEDIA_PKT_MAX) {
        return 0u;
    }
    for (uint8_t f = 1u; f < frames; f++) {
        memcpy(&dst->data[f * one], dst->data, one);
    }
    return (uint16_t)(one * frames);
}

/* ---- Real-Time A2DP RTP+SBC Streamer Task (12 KB PSRAM stack) ---- */
static void stream_worker_task(void *arg)
{
    BtcRuntime *rt = static_cast<BtcRuntime *>(arg);
    int64_t next_deadline_us = 0;
    uint32_t frac_rem_ns     = 0u;
    int16_t  frame_pcm[128 * 2];
    /* The bitpool follows the link (btc_rate.h): judged every kRateWindowUs while the stream runs. */
    static constexpr int64_t kRateWindowUs = 2000000;
    static constexpr int64_t kLoadAskUs    = 150000; /* local change: the answer is there by the window's end */
    enum { LOAD_START, LOAD_COUNTS, LOAD_ASKED } load_state = LOAD_ASKED; /* local change: ask_load; */
    /* ... in either role, which a role switch can change: the central's counts are 0, and 0 is no count */
    static constexpr bool kLoadCounted = SOFTBR_WITH_INCOMING != 0 && SOFTBR_WITH_SOURCE != 0;
    btc_rate_t rate           = {};
    /* Local change: what it found holds for a while, on the same link and for a stream of the same kind. */
    static constexpr int64_t kRateHoldsUs = 60000000;
    bool       rate_known     = false;
    int64_t    rate_seen_us   = 0;
    uint32_t   rate_kind      = 0u;
    bool       rate_running   = false;
    int64_t    rate_window_us = 0;
    uint32_t   rate_lost_seen = 0;
    uint32_t   rate_stills    = 0; /* local change: s_standstills at the last packet */

#if SOFTBR_WITH_AAC
    AacClock aac_clk     = {};
    bool     aac_running = false; /* the waiting packets are AAC */
#endif
    int64_t last_diag_us = 0;
    int64_t last_chan_us = 0;
    bool    was_streaming = false;
    bool    window_streamed = false; /* the stream has run all through the channel window being counted */
    bool    last_from_sbc = false;
    uint32_t cfg_gen      = rt->sbc_cfg_gen.load(std::memory_order_acquire) - 1u;
    for (;;) {
        if (kAhead) {
            (void)stream_sync_clear(rt);
        }
        if (SOFTBR_WITH_DIAG != 0 && rt->acl_up && esp_timer_get_time() - last_diag_us >= 1000000) {
            last_diag_us = esp_timer_get_time();
            const uint8_t ask[5] = { BR_VENDOR_MAGIC_0, BR_VENDOR_MAGIC_1, BR_VENDOR_MAGIC_2, BR_VENDOR_MAGIC_3,
                                     BR_VS_GET_DIAG };
            send_hci_cmd_fire_and_forget(BR_HCI_OP_VENDOR_BRC6, ask, sizeof(ask));
            const uint8_t ask_gaps[5] = { BR_VENDOR_MAGIC_0, BR_VENDOR_MAGIC_1, BR_VENDOR_MAGIC_2,
                                          BR_VENDOR_MAGIC_3, BR_VS_GET_GAPS };
            send_hci_cmd_fire_and_forget(BR_HCI_OP_VENDOR_BRC6, ask_gaps, sizeof(ask_gaps));
        }
        if ((SOFTBR_WITH_DIAG != 0 || SOFTBR_WITH_HOP_MAP != 0) && rt->acl_up &&
            esp_timer_get_time() - last_chan_us >= 10000000) {
            last_chan_us = esp_timer_get_time();
            const uint8_t ask[5] = { BR_VENDOR_MAGIC_0, BR_VENDOR_MAGIC_1, BR_VENDOR_MAGIC_2, BR_VENDOR_MAGIC_3,
                                     BR_VS_GET_CHAN_STATS };
            if (SOFTBR_WITH_DIAG != 0) {
                send_hci_cmd_fire_and_forget(BR_HCI_OP_VENDOR_BRC6, ask, sizeof(ask));
            }
            /* The window ends here: its counts come back to afh_update with whether the stream ran all through it,
             * and the next one starts streamed if the stream runs now (the loop below clears it when it stops). */
            rt->afh_streamed = window_streamed;
            window_streamed  = true;
            const uint8_t ask_window[5] = { BR_VENDOR_MAGIC_0, BR_VENDOR_MAGIC_1, BR_VENDOR_MAGIC_2,
                                            BR_VENDOR_MAGIC_3, BR_VS_GET_CHAN_WINDOW };
            if (SOFTBR_WITH_HOP_MAP != 0) {
                send_hci_cmd_fire_and_forget(BR_HCI_OP_VENDOR_BRC6, ask_window, sizeof(ask_window));
            }
        }
        if (rt->afh_fresh.exchange(false, std::memory_order_acq_rel)) {
            afh_update(rt);
        }
        bool can_send = false, call = false;
        rate_known = rate_known && rt->acl_up;
        if (rt->acl_up) {
            const ProtoLock pl(rt, kStreamProtoWait); /* local change */
            if (!pl.held()) {
                continue; /* the stream is as it was */
            }
            can_send = btc_upper_can_send_media(&rt->upper) && !s_call.load(std::memory_order_acquire);
            call     = stream_and_calls() && rt->lmp.sync_state == BTC_SYNC_ON;
        }
        if (rt->sbc_cfg_gen.load(std::memory_order_acquire) != cfg_gen) {
            /* Local change: set up anew, perhaps since the last look only: what was made for the stream before does not go
             * out on this one. */
            std::lock_guard<std::mutex> sl(rt->state_mtx);
            cfg_gen = rt->sbc_cfg_gen.load(std::memory_order_relaxed);
            sbc_enc_init(&rt->sbc, &rt->sbc_cfg);
            can_send = false;
        }
        if (!can_send) {
            next_deadline_us = 0;
            frac_rem_ns = 0u;
            rate_running = false;
            was_streaming = false;
            window_streamed = window_streamed && call; /* a call's packets show the channels as well (br_sco.c) */
#if SOFTBR_WITH_AAC
            aac_running = false;
#endif
            btc_media_queue_reset(rt->media_q);
            if (kAhead) {
                rt->ahead_samples.store(0u, std::memory_order_release);
                rt->ahead_clear_ack.store(rt->ahead_clear_req.load(std::memory_order_acquire),
                                          std::memory_order_release);
            }
            s_media_waiting.store(0u, std::memory_order_relaxed);
            vTaskDelay(pdMS_TO_TICKS(10));
            continue;
        }

#if SOFTBR_WITH_AAC
        const bool aac = rt->aac_on.load(std::memory_order_acquire);
        if (aac != aac_running) { /* packets of the other codec do not go out on this stream */
            aac_running      = aac;
            aac_clk          = {};
            next_deadline_us = 0;
            rate_running     = false;
            was_streaming    = false;
            btc_media_queue_reset(rt->media_q);
            if (kAhead) {
                rt->ahead_samples.store(0u, std::memory_order_release);
                rt->ahead_clear_ack.store(rt->ahead_clear_req.load(std::memory_order_acquire),
                                          std::memory_order_release);
            }
        }
        if (aac) {
            aac_stream_step(rt, &aac_clk); /* units, not samples */
            continue;
        }
#endif

        if (!was_streaming) {
            /* What was written while the stream was being started is old by now: the newest target's worth
             * stays, so that the sound is not later than it has to be. Local change: not of a writer that waits for room: it
             * was told that they are taken, and stopped at one write above the target. */
            was_streaming = true;
            std::lock_guard<std::mutex> pl(rt->pcm_mtx);
            if (kAhead) {
                (void)stream_sync_clear(rt);
            }
            if (!rt->pcm_paced) {
                ring_drop_to(rt, kPcmTargetFrames, reinterpret_cast<uint8_t *>(frame_pcm));
            }
            rt->pcm_primed = false;
        }

        uint32_t srate  = rt->status.sample_rate ? rt->status.sample_rate : 44100u;
        uint16_t spf    = sbc_pcm_samples_per_frame(&rt->sbc_cfg);
        if (rt->status.sbc_frame_bytes == 0u || spf == 0u) {
            vTaskDelay(pdMS_TO_TICKS(10));
            continue;
        }

        uint16_t mtu = s_media_mtu.load(std::memory_order_relaxed);
        if (mtu == 0u || mtu > BTC_L2CAP_LOCAL_MTU) {
            mtu = BTC_L2CAP_LOCAL_MTU;
        }
        const uint32_t stills = s_standstills.load(std::memory_order_acquire); /* local change */
        const bool     stood  = stills != rate_stills || (stills & 1u) != 0u;
        rate_stills           = stills;
        if (!rate_running) {
            /* A new stream starts where the configuration says, and may go as low and as high as the speaker
             * allows. Local change: one that goes on after a pause or a call, where it was. */
            uint8_t bp_min = 0, bp_max = 0;
            btc_upper_bitpool_range(&rt->upper, &bp_min, &bp_max);
            bp_min = bp_min < 10u ? 10u : bp_min;
            const sbc_params_t &c = rt->sbc_cfg;
            const uint32_t kind = srate << 12 | (uint32_t)c.blocks << 7 | (uint32_t)c.subbands << 3 | (uint32_t)c.mode;
            if (rate_known && esp_timer_get_time() - rate_seen_us < kRateHoldsUs && kind == rate_kind &&
                rate.min_bitpool == bp_min && rate.max_bitpool == bp_max && rate.mtu == mtu) {
                btc_rate_resume(&rate);
            } else {
                btc_rate_init(&rate, rt->cfg.sbc_bitpool, bp_min, bp_max, BR_DEFAULT_DH3_CAP, mtu, rate_frame_bytes,
                              &rt->sbc_cfg);
            }
            rate_known     = true;
            rate_kind      = kind;
            rate_running   = true;
            rate_window_us = esp_timer_get_time();
            rate_lost_seen = s_media_lost.load(std::memory_order_relaxed);
            (void)take_link_held_pct(rate_window_us, rate_window_us);
            load_state = kLoadCounted ? LOAD_START : LOAD_ASKED;
        } else if (stood) {
            rate_window_us = esp_timer_get_time();
            rate_lost_seen = s_media_lost.load(std::memory_order_relaxed);
            (void)take_link_held_pct(rate_window_us, rate_window_us);
            load_state = kLoadCounted ? LOAD_START : LOAD_ASKED;
        } else if (esp_timer_get_time() - rate_window_us >= kRateWindowUs) {
            btc_rate_set_limits(&rate, s_rate_up_pct.load(std::memory_order_relaxed),
                                s_rate_down_pct.load(std::memory_order_relaxed));
            const int64_t  now      = esp_timer_get_time();
            const uint32_t load     = s_load.exchange(0u, std::memory_order_relaxed); /* local change */
            const uint32_t busy_pct = btc_rate_busy(take_link_held_pct(rate_window_us, now), (uint16_t)load,
                                                    (uint16_t)(load >> 16));
            load_state = kLoadCounted ? LOAD_COUNTS : LOAD_ASKED;
            const uint32_t lost_now = s_media_lost.load(std::memory_order_relaxed);
#if SOFTBR_WITH_ERTM
            if (s_gap_sent.exchange(false, std::memory_order_relaxed)) {
                (void)btc_rate_end_shared_window(&rate, lost_now - rate_lost_seen);
            } else
#endif
            {
                (void)btc_rate_end_window(&rate, busy_pct, lost_now - rate_lost_seen);
            }
            s_busy_pct.store((uint8_t)busy_pct, std::memory_order_relaxed);
            s_rate_windows.fetch_add(1u, std::memory_order_relaxed);
            rate_window_us = now;
            rate_lost_seen = lost_now;
        }
        if (load_state == LOAD_START || (load_state == LOAD_COUNTS &&
                                         esp_timer_get_time() - rate_window_us >= kRateWindowUs - kLoadAskUs)) {
            ask_load(); /* local change */
            load_state = load_state == LOAD_START ? LOAD_COUNTS : LOAD_ASKED;
        }
        if ((!kAhead || !btc_media_queue_has_open(rt->media_q)) && rate.bitpool != rt->sbc_cfg.bitpool) {
            std::lock_guard<std::mutex> sl(rt->state_mtx);
            (rate.bitpool > rt->sbc_cfg.bitpool ? s_bitpool_up : s_bitpool_down)
                .fetch_add(1u, std::memory_order_relaxed);
            rt->sbc_cfg.bitpool        = rate.bitpool;
            rt->sbc.params.bitpool     = rate.bitpool;
            rt->status.sbc_bitpool     = rate.bitpool;
            rt->status.sbc_frame_bytes = sbc_frame_length(&rt->sbc_cfg);
        }

        /* As many frames to a media packet as fill its 3-slot packets best (btc_rate.h). */
        const uint16_t fbytes = rt->status.sbc_frame_bytes;
        uint8_t frames_per_pkt = 1u, dh3_per_pkt = 1u;
        if (!btc_rate_packing(fbytes, BR_DEFAULT_DH3_CAP, mtu, &frames_per_pkt, &dh3_per_pkt)) {
            vTaskDelay(pdMS_TO_TICKS(10));
            continue;
        }

        send_waiting_media(rt, spf, &rate);

        /* A speaker that took SetAbsoluteVolume sets the level itself and gets the samples at full scale; for any
         * other the samples are scaled here. */
        const int32_t gain_q15 = btc_upper_peer_sets_volume(&rt->upper)
                                     ? 32767 : (int32_t)s_soft_gain_q15.load(std::memory_order_relaxed);
        const uint32_t ahead_limit = kAhead ? btc_media_ahead_limit_samples(kMediaAheadMs, srate) : 0u;
        const size_t   prime_at    = kAhead ? btc_media_prime_target(kPcmTargetFrames, kRingPaceTarget, ahead_limit,
                                                                     (size_t)frames_per_pkt * spf)
                                            : kPcmTargetFrames;

        int64_t now_us = esp_timer_get_time();
        rate_seen_us = now_us;
        if (next_deadline_us == 0 || now_us - next_deadline_us > 60000) {
            next_deadline_us = now_us;
            frac_rem_ns = 0u;
        } else if (now_us < next_deadline_us) {
            if (kAhead && btc_media_queue_can_encode_ahead(rt->media_q, spf, ahead_limit)) {
                uint16_t out_cap = 0u;
                uint8_t *out     = btc_media_queue_open_buf(rt->media_q, &out_cap);
                size_t   take    = spf;
                uint32_t gen     = 0u;
                bool     cleared = false;
                const size_t enc_b = encode_one_frame(rt, frame_pcm, spf, gain_q15, &take, &last_from_sbc,
                                                      out, out_cap, true, &gen, &cleared);
                if (cleared) {
                    continue;
                }
                if (enc_b > 0u) {
                    if (rt->ahead_clear_req.load(std::memory_order_acquire) != gen) {
                        (void)stream_sync_clear(rt);
                    } else {
                        if (!btc_media_queue_has_open(rt->media_q)) {
                            (void)btc_media_queue_open_begin(rt->media_q, frames_per_pkt, rt->sbc_cfg.bitpool);
                        }
                        if (btc_media_queue_open_add(rt->media_q, (uint16_t)enc_b) &&
                            btc_media_queue_open_full(rt->media_q)) {
                            btc_media_queue_commit_ahead(rt->media_q);
                        }
                        rt->ahead_samples.store(btc_media_queue_coded_frames(rt->media_q) * (uint32_t)spf,
                                                std::memory_order_release);
                    }
                    continue;
                }
                if (take < spf) {
                    rt->ahead_samples.store(btc_media_queue_coded_frames(rt->media_q) * (uint32_t)spf,
                                            std::memory_order_release);
                }
            }
            int64_t sleep_us = next_deadline_us - now_us;
            /* With due packets waiting the controller is asked again every 2 ms: after a gap the link takes them
             * faster than the stream makes them. With ahead room free, wake promptly to drain the small PCM ring. */
            if ((btc_media_queue_due(rt->media_q) > 0u ||
                 (kAhead && btc_media_queue_can_encode_ahead(rt->media_q, spf, ahead_limit))) &&
                sleep_us > 2000) {
                sleep_us = 2000;
            }
            /* Always a real sleep: at this priority a loop that only looks at the clock would keep core 1 from
             * everything below it. Up to 1 ms late is nothing to a deadline counted from the one before. */
            vTaskDelay(pdMS_TO_TICKS(sleep_us >= 1000 ? (uint32_t)(sleep_us / 1000) : 1u));
            continue;
        }

        /* The ring (plus coded-ahead packets) is read only once it holds its target. A packet it cannot fill goes
         * out as silence and the level fills up again first; what is left when the writer has stopped goes out
         * followed by silence. */
        btc_media_deadline_action_t action = BTC_MEDIA_DEADLINE_BUILD_TAIL;
        uint8_t  pkt_frames = frames_per_pkt;
        uint8_t  already    = 0u;
        uint16_t open_len   = 0u;
        size_t   take       = 0u;
        uint32_t gen_start  = 0u;
        bool     made_pkt   = false;
        {
            std::lock_guard<std::mutex> pl(rt->pcm_mtx);
            if (kAhead) {
                (void)stream_sync_clear(rt);
                gen_start = rt->ahead_clear_ack.load(std::memory_order_relaxed);
            }
            const bool writer_gone = now_us - rt->pcm_last_write_us > 60000;
            bool underrun = false;
            action = btc_media_deadline_decide(rt->media_q, rt->pcm_avail, spf, frames_per_pkt,
                                               prime_at, writer_gone, &rt->pcm_primed, &underrun,
                                               &take, &pkt_frames);
            if (underrun) {
                s_pcm_underruns.fetch_add(1u, std::memory_order_relaxed);
            }
            if (kAhead && action == BTC_MEDIA_DEADLINE_RELEASE) {
                const btc_media_pkt_t *rel = btc_media_queue_release(rt->media_q);
                if (rel) {
                    pkt_frames = rel->frames;
                    made_pkt   = true;
                }
                rt->ahead_samples.store(btc_media_queue_coded_frames(rt->media_q) * (uint32_t)spf,
                                        std::memory_order_release);
            } else if (kAhead && action == BTC_MEDIA_DEADLINE_BUILD_TAIL && btc_media_queue_has_open(rt->media_q)) {
                already  = rt->media_q->open_frames;
                open_len = rt->media_q->open_len;
                rt->ahead_samples.store(0u, std::memory_order_release);
            }
        }

        /* Advance exact fractional deadline (zero cumulative drift at 44100 Hz!) */
        const size_t step_pcm_frames = (size_t)pkt_frames * (size_t)spf;
        const bool   silent          = action == BTC_MEDIA_DEADLINE_INSERT_SILENCE ||
                            (action == BTC_MEDIA_DEADLINE_BUILD_TAIL && take == 0u && already == 0u);
        if (!silent) {
            s_pcm_heard.store(true, std::memory_order_relaxed);
        } else if (s_pcm_heard.load(std::memory_order_relaxed)) {
            s_pcm_silent.fetch_add((uint32_t)step_pcm_frames, std::memory_order_relaxed);
        }
        uint64_t total_ns = (uint64_t)step_pcm_frames * 1000000000ULL + (uint64_t)frac_rem_ns;
        uint64_t step_ns  = total_ns / (uint64_t)srate;
        frac_rem_ns       = (uint32_t)(total_ns % (uint64_t)srate);
        next_deadline_us += (int64_t)(step_ns / 1000ULL);
        if (frac_rem_ns + (uint32_t)(step_ns % 1000ULL) * srate >= 1000u * srate) {
            /* Sub-microsecond residual is < 0.01% */
        }

        if (kAhead && action == BTC_MEDIA_DEADLINE_INSERT_SILENCE) {
            const uint16_t need = (uint16_t)(1u + (btc_media_queue_has_open(rt->media_q) ? 1u : 0u));
            if (btc_media_queue_room(rt->media_q) < need) {
                (void)drop_oldest_due_for_room(rt, spf);
            }
            btc_media_pkt_t *dst = btc_media_queue_insert_due(rt->media_q);
            if (dst) {
                const uint16_t len = silent_packet(rt, dst, pkt_frames);
                dst->len    = len;
                dst->frames = pkt_frames;
                made_pkt    = len > 0u;
            }
        } else if (action == BTC_MEDIA_DEADLINE_BUILD_TAIL) {
            if (btc_media_queue_room(rt->media_q) == 0u) {
                (void)drop_oldest_due_for_room(rt, spf);
            }
            if (btc_media_queue_room(rt->media_q) > 0u) {
                btc_media_pkt_t *dst        = btc_media_queue_tail(rt->media_q);
                uint16_t         len        = open_len;
                const bool       took_audio = (take > 0u) || (already > 0u);
                bool             clear_abort = false;
                for (uint8_t f = already; f < pkt_frames; f++) {
                    bool cleared = false;
                    const size_t enc_b = encode_one_frame(rt, frame_pcm, spf, gain_q15, &take, &last_from_sbc,
                                                          &dst->data[len], BTC_MEDIA_PKT_MAX - len,
                                                          false, nullptr, &cleared);
                    if (kAhead && (cleared || (took_audio &&
                                               rt->ahead_clear_req.load(std::memory_order_acquire) != gen_start))) {
                        clear_abort = true;
                        break;
                    }
                    len = (uint16_t)(len + enc_b);
                }
                if (kAhead && !clear_abort && took_audio &&
                    rt->ahead_clear_req.load(std::memory_order_acquire) != gen_start) {
                    clear_abort = true;
                }
                if (kAhead && clear_abort) {
                    (void)stream_sync_clear(rt);
                    len = silent_packet(rt, dst, pkt_frames);
                }
                if (len > 0u) {
                    dst->len    = len;
                    dst->frames = pkt_frames;
                    btc_media_queue_commit(rt->media_q);
                    made_pkt    = true;
                } else if (already > 0u) {
                    btc_media_queue_open_discard(rt->media_q);
                }
            }
        }

        if (made_pkt) {
            const uint16_t due_before = btc_media_queue_due(rt->media_q);
            if (due_before > s_media_most.load(std::memory_order_relaxed)) {
                s_media_most.store(due_before, std::memory_order_relaxed);
            }
            send_waiting_media(rt, spf, &rate);
            /* Local change: a link that falls behind takes the bitpool down before the queue overflows, and at the start
             * before the speaker has played what it holds. */
            const uint16_t due_now  = btc_media_queue_due(rt->media_q);
            const int held          = kMaxFlightCreds - std::clamp(rt->acl_credits.load(std::memory_order_relaxed), 0, kMaxFlightCreds);
            const int made          = (int)due_now + held;
            const uint16_t waiting  = (uint16_t)(made > 0 ? made - 1 : 0);
            const uint32_t frame_us = (uint32_t)spf * 1000000u / srate;
            if (stood) {
                btc_rate_stood_still(&rate, esp_timer_get_time(), waiting, due_now, pkt_frames, frame_us);
            } else {
                (void)btc_rate_start_watch(&rate, esp_timer_get_time(), waiting, pkt_frames, frame_us);
                (void)btc_rate_queue(&rate, esp_timer_get_time(), due_now, BTC_MEDIA_QUEUE_DEPTH,
                                     pkt_frames, frame_us);
            }
        }
    }
}

static bool probe_c6_soft_br(BtcRuntime *rt)
{
    if (!esp_hosted_cyberdeck_transport_up()) {
        if (esp_hosted_cyberdeck_connect(12000) != ESP_OK) {
            ESP_LOGW(kTag, "ESP-Hosted SDIO transport not up yet");
            return false;
        }
    }

    uint8_t ping[5] = {
        BR_VENDOR_MAGIC_0, BR_VENDOR_MAGIC_1, BR_VENDOR_MAGIC_2, BR_VENDOR_MAGIC_3, BR_VS_PING
    };
    uint8_t st = 0xFFu;
    uint8_t ret[32] = {};
    uint8_t rlen = 0u;

    if (send_hci_cmd_sync(rt, BR_HCI_OP_VENDOR_BRC6, ping, sizeof(ping), 800u, &st, ret, &rlen) &&
        rlen >= 12u && ret[0] == 'B' && ret[1] == 'R' && ret[2] == 'C' && ret[3] == '6') {
        std::lock_guard<std::mutex> sl(rt->state_mtx);
        memcpy(rt->local_bdaddr, &ret[6], 6u);
        memcpy(rt->lmp.local_bdaddr, &ret[6], 6u);
        rt->c6_ready = true;
        rt->status.c6_soft_br_ready = true;
        ESP_LOGI(kTag, "Classic: the C6 coprocessor has Soft-BR");
        return true;
    }

    std::lock_guard<std::mutex> sl(rt->state_mtx);
    rt->c6_ready = false;
    rt->status.c6_soft_br_ready = false;
    ESP_LOGW(kTag, "Classic: the C6 coprocessor has no Soft-BR (status 0x%02X) - it needs firmware 1.5.x", st);
    return false;
}

/* Local change: link_reset by the event task, where the application's callbacks are called from: here they could wait for
 * a lock that the caller holds, or call what takes api_mtx. False: a callback keeps the event task that long, and it does
 * it after that. */
static bool reset_by_event_task(BtcRuntime *rt)
{
    rt->reset_due.store(true, std::memory_order_release);
    const int64_t until = esp_timer_get_time() + (int64_t)kProtoWaitMs * 1000;
    while (esp_timer_get_time() < until) {
        xSemaphoreGive(rt->rx_sem);
        if (!rt->reset_due.load(std::memory_order_acquire)) {
            const ProtoLock pl(rt, pdMS_TO_TICKS(kProtoWaitMs)); /* it holds this until it is through */
            return pl.held();
        }
        vTaskDelay(1);
    }
    return false;
}

static void abort_and_disconnect_sync(BtcRuntime *rt)
{
    /* local change: no scan until the state is reset: a device that connects as soon as the link is gone would have its
     * new link reset with it */
    const uint8_t scan = rt->scan_enable, no_scan = 0u;
    if (scan != 0u) {
        send_hci_cmd_sync(rt, BR_HCI_OP_WRITE_SCAN_ENABLE, &no_scan, 1u, 500u);
    }
    if (rt->acl_up) {
        uint8_t disc[3] = {
            (uint8_t)(BR_ACL_HANDLE_BASE & 0xFFu),
            (uint8_t)((BR_ACL_HANDLE_BASE >> 8) & 0xFFu),
            0x13u /* Remote User Terminated Connection */
        };
#if SOFTBR_WITH_SNIFF
        sniff_end_sync(rt); /* local change */
#endif
        xSemaphoreTake(rt->conn_sem, 0);
        send_hci_cmd_sync(rt, BR_HCI_OP_DISCONNECT, disc, sizeof(disc), 500u);
        xSemaphoreTake(rt->conn_sem, pdMS_TO_TICKS(600));
    }
    uint8_t ab[5] = { BR_VENDOR_MAGIC_0, BR_VENDOR_MAGIC_1, BR_VENDOR_MAGIC_2, BR_VENDOR_MAGIC_3, BR_VS_ABORT_ALL };
    send_hci_cmd_sync(rt, BR_HCI_OP_VENDOR_BRC6, ab, sizeof(ab), 500u);
    if (is_voice()) { /* local change: the voice link is the event task's; it ends it there */
        s_voice_end.store(true, std::memory_order_release);
        xSemaphoreGive(rt->rx_sem);
    }

    (void)reset_by_event_task(rt); /* local change */
    if (scan != 0u && !send_hci_cmd_sync(rt, BR_HCI_OP_WRITE_SCAN_ENABLE, &scan, 1u, 500u) &&
        !send_hci_cmd_sync(rt, BR_HCI_OP_WRITE_SCAN_ENABLE, &scan, 1u, 500u)) {
        ESP_LOGW(kTag, "Classic: could not turn scanning on again");
    }
}

/* Local change, fix-voice: a link a device opened to us (we are its peripheral) is up. An outgoing connect neither
 * starts over it nor closes it: such a link ends the attempt (it may come in between two pages), and stays. */
static bool inbound_up(BtcRuntime *rt)
{
    std::lock_guard<std::mutex> sl(rt->state_mtx);
    return rt->acl_up && came_in(rt);
}

/* Between two pages the controller scans again (when connectable): this long, so that a device that pages us at the
 * same time (a phone after a sink's own page of its last source) can come in, and that ends the attempt. 5.2 s: the
 * four subtrains of our own engine's pager at R1 (1.28 s each), twice both trains of a pager of the Core Spec. With
 * 1.6 s our pager's ID was answered at the window's end twice and the next page cut its FHS (bench, 2026-12-22); in
 * sim_duplex it got in 1.6 to 2.6 s and more into the window, as its subtrains came round. */
static constexpr uint32_t kInboundWindowMs = 5200u;

/* bt_classic_cancel: s_cancellable while a connect or a search runs, s_cancel once it is told to end. */
static std::atomic<bool> s_cancellable{false};
static std::atomic<bool> s_cancel{false};

struct CancelScope {
    CancelScope()
    {
        s_cancel.store(false, std::memory_order_relaxed);
        s_cancellable.store(true, std::memory_order_release);
    }
    ~CancelScope() { s_cancellable.store(false, std::memory_order_release); }
};

static bool cancelled(void)
{
    return s_cancel.load(std::memory_order_acquire);
}

static esp_err_t connect_internal(BtcRuntime *rt, const uint8_t addr[6], uint16_t clk_off,
                                  uint8_t sr, const char *known_name)
{
    if (on_event_task(rt)) {
        return ESP_ERR_INVALID_STATE;
    }
    std::lock_guard<std::mutex> al(rt->api_mtx);
    const CancelScope cancel_scope; /* local change */
    if (!rt->c6_ready && !probe_c6_soft_br(rt)) {
        return ESP_ERR_NOT_SUPPORTED;
    }
    if (inbound_up(rt)) {
        ESP_LOGI(kTag, "Classic: a device has connected to us: that link stays, no page");
        return ESP_ERR_INVALID_STATE;
    }

    abort_and_disconnect_sync(rt);

    {
        const ProtoLock pl(rt, pdMS_TO_TICKS(kProtoWaitMs)); /* local change */
        if (!pl.held() || rt->reset_due.load(std::memory_order_acquire)) {
            return ESP_ERR_TIMEOUT; /* a callback keeps the event task */
        }
        if (rt->acl_up && came_in(rt)) {
            ESP_LOGI(kTag, "Classic: a device has connected to us: that link stays, no page");
            return ESP_ERR_INVALID_STATE;
        }
        std::lock_guard<std::mutex> sl(rt->state_mtx);
        rt->status.state = BT_CLASSIC_CONNECTING;
        rt->status.phase = BTC_PHASE_PAGING;
        memcpy(rt->status.peer_addr, addr, 6u);
        if (known_name && known_name[0] != '\0') {
            std::snprintf(rt->status.peer_name, sizeof(rt->status.peer_name), "%s", known_name);
        } else if (bond_of(rt, addr) != nullptr && bond_of(rt, addr)->name[0] != '\0') {
            copy_name(rt->status.peer_name, sizeof(rt->status.peer_name), bond_of(rt, addr)->name);
        } else {
            format_cod_fallback_name(addr, 0u, rt->status.peer_name, sizeof(rt->status.peer_name));
        }

        if (btc_bond_t *bond = bond_of(rt, addr)) {
            if (clk_off == 0u) {
                /* Called by address alone (a remembered device picked from the list): what the last page of it
                 * needed is the best guess for this one. */
                clk_off = bond->clock_offset;
                sr      = bond->page_scan_rep;
            } else {
                bond->clock_offset  = clk_off;
                bond->page_scan_rep = sr;
            }
        }
    }

    /* 1. Baseband Page (HCI_Create_Connection) */
    uint8_t cc[13];
    memcpy(&cc[0], addr, 6u);
    cc[6]  = 0x18u; /* DM1 | DH1 | DM3 | DH3 */
    cc[7]  = 0xCCu;
    cc[8]  = (sr <= 2u) ? sr : 1u;
    cc[9]  = 0x00u;
    uint16_t coff_valid = (clk_off != 0u) ? (uint16_t)(clk_off | 0x8000u) : 0x0000u;
    cc[10] = (uint8_t)(coff_valid & 0xFFu);
    cc[11] = (uint8_t)((coff_valid >> 8) & 0xFFu);
    cc[12] = 0x00u; /* Allow_Role_Switch = 0 (we remain Master) */

    /* One page lasts 5.5 s and meets a speaker that scans every 1.28 s about four times; with a third of the
     * exchanges lost on this radio that is not always enough (sound trial 9: two timeouts in a row). */
    /* Local change: adjustable (bt_classic_set_page_attempts; bt pair <n> [attempts], bt sweep uses 1). */
    const unsigned kPageAttempts = s_page_attempts;
    for (unsigned attempt = 1u;; attempt++) {
        xSemaphoreTake(rt->conn_sem, 0);
        xSemaphoreTake(rt->setup_sem, 0);
        if (cancelled()) { /* local change: asked after the semaphores are empty, so that its give is not lost */
            abort_and_disconnect_sync(rt);
            return ESP_ERR_NOT_FINISHED;
        }

        if (!send_hci_cmd_sync(rt, BR_HCI_OP_CREATE_CONN, cc, sizeof(cc), 1000u)) {
            if (inbound_up(rt)) { /* local change: refused because a device has just connected to us */
                ESP_LOGI(kTag, "Classic: a device connected to us before page %u: that link stays", attempt);
                return ESP_ERR_INVALID_STATE;
            }
            abort_and_disconnect_sync(rt);
            return ESP_FAIL;
        }
        /* Local change: the engine pages an R2 device for 10.6 s (2.56 s per subtrain), an R0/R1 one for 5.5 s. */
        const uint32_t page_wait_ms = (cc[8] >= 2u) ? 11600u : 6500u;
        if (xSemaphoreTake(rt->conn_sem, pdMS_TO_TICKS(page_wait_ms)) == pdTRUE && rt->acl_up && !came_in(rt)) {
            break;
        }
        if (inbound_up(rt)) {
            ESP_LOGI(kTag, "Classic: a device connected to us during page %u: that link stays", attempt);
            return ESP_ERR_INVALID_STATE;
        }
        if (cancelled()) { /* local change */
            abort_and_disconnect_sync(rt);
            return ESP_ERR_NOT_FINISHED;
        }
        ESP_LOGW(kTag, "Classic: page %u of %u unanswered (status 0x%02X)", attempt, kPageAttempts,
                 rt->conn_status);
        abort_and_disconnect_sync(rt);
        if (attempt == kPageAttempts) {
            return ESP_ERR_TIMEOUT;
        }
        if (rt->scan_enable & 0x02u) {
            /* local change: connectable: a window for a device that pages us meanwhile (kInboundWindowMs) */
            const int64_t until = esp_timer_get_time() + (int64_t)kInboundWindowMs * 1000;
            while (esp_timer_get_time() < until && !inbound_up(rt) && !cancelled()) {
                xSemaphoreTake(rt->conn_sem, pdMS_TO_TICKS(100));
            }
            if (inbound_up(rt)) {
                ESP_LOGI(kTag, "Classic: a device connected to us after page %u: that link stays", attempt);
                return ESP_ERR_INVALID_STATE;
            }
        }
        std::lock_guard<std::mutex> sl(rt->state_mtx);
        rt->status.state = BT_CLASSIC_CONNECTING;
        rt->status.phase = BTC_PHASE_PAGING;
    }

    portENTER_CRITICAL(&rt->diag_spin);
    rt->c6 = {};
    portEXIT_CRITICAL(&rt->diag_spin);
    s_media_lost.store(0u, std::memory_order_relaxed);
    s_media_most.store(0u, std::memory_order_relaxed);
    s_rate_windows.store(0u, std::memory_order_relaxed);
    s_bitpool_up.store(0u, std::memory_order_relaxed);
    s_bitpool_down.store(0u, std::memory_order_relaxed);
    s_l2cap_rx.store(0u, std::memory_order_relaxed);
    s_pcm_underruns.store(0u, std::memory_order_relaxed);
    s_pcm_silent.store(0u, std::memory_order_relaxed);
    s_pcm_heard.store(false, std::memory_order_relaxed);
    s_pcm_dropped.store(0u, std::memory_order_relaxed);

    /* 2. LMP Setup + Authentication/Pairing + E0 Encryption + SDP + AVDTP OPEN */
    bool started = false;
    {
        const ProtoLock pl(rt, pdMS_TO_TICKS(kProtoWaitMs)); /* local change */
        /* local change: still the link we paged: it may be gone, and another device in its place */
        started = pl.held() && rt->acl_up && !came_in(rt);
        if (started) {
            {
                std::lock_guard<std::mutex> sl(rt->state_mtx);
                rt->status.tx_frames = 0u;
                rt->status.tx_drops  = 0u;
                rt->setup_ok = false;
                rt->avdtp_ready_flag = false;
                const btc_bond_t *bond = bond_of(rt, addr);
                lmp_take_key(rt, bond, true);
                lmp_offer_secure(rt, addr, false, bond);
                rt->status.state = rt->lmp.has_link_key ? BT_CLASSIC_CONNECTING : BT_CLASSIC_PAIRING;
                rt->status.phase = BTC_PHASE_LMP_SETUP;
            }
            upper_reset(rt);
            btc_upper_trace_clear(&rt->upper);
            rt->incoming = false;
            btc_lmp_set_peripheral(&rt->lmp, false);
            /* local change: as the central we do not ask */
            btc_lmp_set_role_switch(&rt->lmp, BTC_ROLE_SWITCH != 0 && secure_as_peripheral(addr), false);
#ifdef BTC_CENTRAL_RX_BY_LAP
            /* local change: the access code of the link is ours, so a radio that receives as far as a length byte of
             * the sync word says takes 3-slot packets of any peripheral when our own LAP has a long one (port.cmake,
             * PORT_DEFS) */
            lmp_rx_slots(rt, true, rt->local_bdaddr);
#endif
            lmp_confirm_setting(rt);
            btc_lmp_start(&rt->lmp, addr, BTC_LMP_GOAL_CONNECT);
        }
    }
    if (!started) {
        if (inbound_up(rt)) {
            ESP_LOGI(kTag, "Classic: the link was lost and a device has connected to us: that link stays");
            return ESP_ERR_INVALID_STATE;
        }
        abort_and_disconnect_sync(rt);
        return ESP_FAIL;
    }

    /* Wait up to 12 seconds for LMP + SSP/PIN + E0 + SDP + AVDTP OPEN */
    int64_t deadline = esp_timer_get_time() + 12000000LL;
    /* local change: longer while a user, ours or the device's, may be thinking a pairing over (30 s each at most) */
    const int64_t latest = deadline + 60000000LL;
    int64_t       setup_us = 0; /* local change: when the link was set up */
    s_no_music.store(false, std::memory_order_relaxed);
    while (esp_timer_get_time() < deadline) {
        if (!rt->acl_up) {
            return ESP_FAIL;
        }
        if (inbound_up(rt)) {
            /* local change: ours was lost and the device (or another) has connected to us at once: that link stays */
            ESP_LOGI(kTag, "Classic: the link was lost and a device has connected to us: that link stays");
            return ESP_ERR_INVALID_STATE;
        }
        if (cancelled()) { /* local change */
            abort_and_disconnect_sync(rt);
            return ESP_ERR_NOT_FINISHED;
        }
        if (setup_us == 0 && rt->setup_ok) {
            setup_us = esp_timer_get_time();
        }
        /* local change: a device with calls and no music is one too, once the music had its time */
        const bool no_music = is_voice() && !voice_only() && setup_us != 0 && !rt->avdtp_ready_flag &&
                              s_voice_up.load(std::memory_order_acquire) &&
                              esp_timer_get_time() - setup_us >= kMusicWaitUs;
        if (rt->avdtp_ready_flag || no_music || (voice_only() && rt->setup_ok)) { /* local change: voice opens no AVDTP */
            s_no_music.store(no_music, std::memory_order_relaxed);
            /* AFH on, over every channel at first, if the speaker takes it; the stream task then leaves out the
             * channels that answer poorly (btc_afh.h). */
            if (rt->lmp.peer_afh_slave) {
                btc_afh_reset(&rt->afh);
                send_afh_map(rt->afh.map);
                s_hop_channels.store(BTC_AFH_CHANNELS, std::memory_order_relaxed);
                rt->afh_on.store(true, std::memory_order_release);
            }
            {
                std::lock_guard<std::mutex> sl(rt->state_mtx);
                if (btc_bonds_find(&rt->bonds, addr) > 0) {
                    (void)btc_bonds_touch(&rt->bonds, addr); /* now the most recently used */
                    save_bonds_locked(rt);
                }
            }
            return ESP_OK;
        }
        bool failed = false;
        {
            /* local change: not between the event task's setting of the one and of the other */
            const ProtoLock pl(rt, pdMS_TO_TICKS(kProtoWaitMs));
            failed = pl.held() && rt->acl_up && !came_in(rt) && rt->lmp.setup_finished && !rt->setup_ok;
            if (pl.held() && !failed && btc_lmp_pairing_waits(&rt->lmp)) {
                deadline = std::min<int64_t>(latest, esp_timer_get_time() + 12000000LL);
            }
        }
        if (failed) {
            ESP_LOGW(kTag, "Classic: pairing or authentication failed (code 0x%02X)", rt->setup_err);
            say_why_refused(rt, addr); /* local change */
            abort_and_disconnect_sync(rt);
            return ESP_FAIL;
        }
        xSemaphoreTake(rt->setup_sem, pdMS_TO_TICKS(250));
    }

    /* Read next to the event task that writes it: one 16-bit value, and the link is about to be closed anyway. */
    const uint16_t refusal = btc_upper_audio_refusal(&rt->upper);
    if (refusal != 0u) {
        ESP_LOGW(kTag, "Classic: the device refused the audio channel (L2CAP result 0x%04X)", (unsigned)refusal);
        abort_and_disconnect_sync(rt);
        return ESP_ERR_NOT_ALLOWED;
    }
    ESP_LOGW(kTag, "Classic: the device did not open the audio channel within 12 s");
    abort_and_disconnect_sync(rt);
    return ESP_ERR_TIMEOUT;
}

/* esp_hosted hands every HCI packet to every registered callback; what on_hci_rx says about ownership is for a
 * transport with one receiver and is not needed here. */
static void on_hci_rx_cb(const uint8_t *data, uint32_t len)
{
    (void)on_hci_rx(data, len);
}

} /* namespace */

/* =========================================================================
 * Public C API (`bt_classic.h`)
 * ========================================================================= */
extern "C" esp_err_t bt_classic_init(const bt_classic_config_t *cfg)
{
    if (g_rt && g_rt->initialized) {
        return ESP_OK;
    }

    if (!g_rt) {
        void *mem = runtime_calloc(1, sizeof(BtcRuntime));
        if (!mem) {
            return ESP_ERR_NO_MEM;
        }
        g_rt = new (mem) BtcRuntime();
    }
    /* The two largest buffers live apart from the runtime: three blocks fit a fragmented heap where one would not. */
    if (!g_rt->rx_buf) {
        g_rt->rx_buf = static_cast<uint8_t *>(runtime_calloc(1, kRxRingBytes));
    }
    if (!g_rt->pcm_ring && !no_stream()) { /* local change: a sink has its own buffer (btc_host_sink.h), voice none */
        g_rt->pcm_ring = static_cast<int16_t *>(runtime_calloc(kPcmRingFrames * 2u, sizeof(int16_t)));
    }
    if (!g_rt->media_q && !no_stream()) { /* local change: likewise */
        g_rt->media_q = static_cast<btc_media_queue_t *>(runtime_calloc(1, sizeof(btc_media_queue_t)));
    }
    if (!g_rt->rx_buf || ((!g_rt->pcm_ring || !g_rt->media_q) && !no_stream())) {
        return ESP_ERR_NO_MEM;
    }
    btc_rx_ring_init(&g_rt->rx_ring, g_rt->rx_buf, (uint32_t)kRxRingBytes);

    BtcRuntime *rt = g_rt;
    if (cfg) {
        rt->cfg = *cfg;
    }
    if (rt->cfg.device_name && rt->cfg.device_name[0]) {
        std::snprintf(rt->dev_name, sizeof(rt->dev_name), "%s", rt->cfg.device_name);
    }
    if (rt->cfg.legacy_pin && rt->cfg.legacy_pin[0]) {
        std::snprintf(rt->pin_str, sizeof(rt->pin_str), "%s", rt->cfg.legacy_pin);
    }
    /* Where a stream starts; the rate control (btc_rate.h) goes no lower than 10. */
    if (rt->cfg.sbc_bitpool < 10u || rt->cfg.sbc_bitpool > 53u) {
        rt->cfg.sbc_bitpool = 35u;
    }

    rt->proto_mtx = xSemaphoreCreateRecursiveMutex(); /* local change */
    rt->rx_sem    = xSemaphoreCreateBinary();
    rt->cmd_sem   = xSemaphoreCreateBinary();
    rt->inq_sem   = xSemaphoreCreateBinary();
    rt->conn_sem  = xSemaphoreCreateBinary();
    rt->setup_sem = xSemaphoreCreateBinary();

    btc_lmp_ops_t lmp_ops = {
        .ctx              = rt,
        .send_lmp         = cb_send_lmp,
        .start_encryption = cb_start_encryption,
        .random_bytes     = cb_random_bytes,
        .on_remote_name   = cb_on_remote_name,
        .on_link_key      = cb_on_link_key,
        .on_setup_done    = cb_on_setup_done,
        .on_peer_max_slots = cb_on_peer_max_slots,
        .peripheral_encryption = SOFTBR_WITH_INCOMING != 0 ? cb_peripheral_encryption : nullptr,
        .on_rx_slots    = cb_on_rx_slots,
        .send_slot_offset = SOFTBR_WITH_ROLE_SWITCH != 0 ? cb_send_slot_offset : nullptr,
        .request_switch   = SOFTBR_WITH_ROLE_SWITCH != 0 ? cb_request_switch : nullptr,
        .role_switch      = SOFTBR_WITH_ROLE_SWITCH != 0 ? cb_role_switch : nullptr,
        .stop_encryption  = cb_stop_encryption,
        /* local change, voice (btc_host_voice.h): used when btc_lmp_set_voice is on */
        .sync_request     = SOFTBR_WITH_VOICE != 0 ? cb_sync_request : nullptr,
        .sync_add         = SOFTBR_WITH_VOICE != 0 ? cb_sync_add : nullptr,
        .sync_remove      = SOFTBR_WITH_VOICE != 0 ? cb_sync_remove : nullptr,
        .on_sync          = SOFTBR_WITH_VOICE != 0 ? cb_on_sync : nullptr,
        .on_sync_removed  = SOFTBR_WITH_VOICE != 0 ? cb_on_sync_removed : nullptr,
        .on_supervision_timeout = cb_on_supervision_timeout,
#if SOFTBR_WITH_PAIRING_CONFIRM
        .on_pairing       = cb_on_pairing,
#else
        .on_pairing       = nullptr,
#endif
#if SOFTBR_WITH_SNIFF
        .sniff            = cb_sniff,
        .on_sniff         = cb_on_sniff,
#else
        .sniff            = nullptr,
        .on_sniff         = nullptr,
#endif
#if SOFTBR_WITH_SECURE_CONNECTIONS
        .start_encryption_aes = cb_start_encryption_aes,
#if SOFTBR_WITH_INCOMING
        .peripheral_encryption_aes = cb_peripheral_encryption_aes,
#else
        .peripheral_encryption_aes = nullptr,
#endif
#endif
    };
    btc_lmp_init(&rt->lmp, &lmp_ops, rt->local_bdaddr, rt->dev_name, rt->pin_str);
    btc_lmp_set_voice(&rt->lmp, is_voice()); /* local change */
    btc_lmp_set_secure(&rt->lmp, SOFTBR_WITH_SECURE_CONNECTIONS != 0); /* local change */
#if SOFTBR_WITH_OOB
    btc_lmp_set_oob(&rt->lmp, &rt->oob);
#endif
    lmp_sniff_setting(rt);
    btc_lmp_set_role_switch(&rt->lmp, BTC_ROLE_SWITCH != 0, false); /* local change */

    btc_upper_ops_t up_ops = {
        .ctx            = rt,
        .send_l2cap_pdu = cb_send_l2cap_pdu,
        .on_avdtp_ready = cb_on_avdtp_ready,
        .on_stream_state = cb_on_stream_state,
        .on_avrcp_state = cb_on_avrcp_state,
        .on_media_cmd   = cb_on_media_cmd,
        .on_peer_volume = cb_on_peer_volume,
        /* the sink role's callbacks (btc_upper_set_role): not used by the source runtime */
        .on_stream_config = nullptr,
        .on_media_rx      = nullptr,
        .on_delay_report  = nullptr,
        .on_avdtp_result  = nullptr,
        .on_avrcp_event   = nullptr,
#if SOFTBR_WITH_TRACK_INFO
        .player_take      = btc_player_take,
        .player_give      = btc_player_give,
#else
        .player_take      = nullptr,
        .player_give      = nullptr,
#endif
        /* local change, voice: set below for the voice role */
        .on_rfcomm_chan   = nullptr,
        .on_rfcomm_pdu    = nullptr,
        .on_sdp_result    = nullptr,
        .link_encrypted   = cb_link_encrypted, /* local change */
        .link_paused      = cb_link_paused,    /* local change */
#if SOFTBR_WITH_AAC
        .on_peer_codec    = cb_on_peer_codec,
        .on_codec_switch  = cb_on_codec_switch,
#endif
#if SOFTBR_WITH_BROWSING
        .library          = &s_library,
        .on_browse        = nullptr,
#endif
#if SOFTBR_WITH_COVER_ART
        .cover            = &s_cover,
        .on_cover         = nullptr,
#endif
#if SOFTBR_WITH_ERTM
        .gap_may_send     = cb_gap_may_send,
        .gap_sent         = cb_gap_sent,
#endif
    };
    if (is_sink()) { /* local change */
        up_ops.on_stream_config = cb_sink_stream_config;
        up_ops.on_media_rx      = cb_sink_media;
        up_ops.on_avdtp_result  = cb_sink_avdtp_result;
        up_ops.on_avrcp_event   = cb_sink_avrcp_event;
#if SOFTBR_WITH_BROWSING
        up_ops.library          = nullptr;
        up_ops.on_browse        = cb_sink_browse;
#endif
#if SOFTBR_WITH_COVER_ART
        up_ops.cover            = nullptr;
        up_ops.on_cover         = s_sink.ops.on_cover ? cb_sink_cover : nullptr;
#endif
#if SOFTBR_WITH_ERTM
        up_ops.gap_may_send     = nullptr;
        up_ops.gap_sent         = nullptr;
#endif
    }
    if (SOFTBR_WITH_VOICE != 0) { /* local change: calls may join later (btc_host_voice_setup) */
        up_ops.on_rfcomm_chan = cb_voice_rfcomm_chan;
        up_ops.on_rfcomm_pdu  = cb_voice_rfcomm_pdu;
        up_ops.on_sdp_result  = cb_voice_sdp_result;
    }
    btc_upper_init(&rt->upper, &up_ops, rt->cfg.sbc_bitpool, rt->cfg.prefer_44k1);
    if (is_voice()) { /* local change: kept by upper_reset */
        btc_upper_set_voice(&rt->upper, s_voice_recs, true);
    }
    if (is_sink()) { /* local change: kept by upper_reset */
        btc_upper_set_role(&rt->upper, BTC_UPPER_SINK);
        btc_upper_set_sink_bitpool_max(&rt->upper, s_sink.max_bitpool);
        btc_upper_set_scms_t(&rt->upper, s_sink.scms_t);
        (void)btc_upper_send_delay_report(&rt->upper, s_sink_delay.load(std::memory_order_acquire));
    }
    btc_upper_set_prefer_32k(&rt->upper, s_prefer_32k.load(std::memory_order_relaxed));
    if (!no_stream()) {
        sbc_enc_init(&rt->sbc, nullptr);
    }

    {
        std::lock_guard<std::mutex> sl(rt->state_mtx);
        load_bonds_locked(rt);
    }

    /* The stream task has a packet to hand over every 15 to 23 ms: the priority and the core of the LE Audio
     * stream thread (19, core 1; le_stream.cpp), above whatever produces the samples. The event task answers the
     * peer's LMP and signalling, where tenths of a second do not matter but seconds do. */
#if BTC_SINGLE_CHIP
    /* Single-chip build (one core, no PSRAM): both stacks in internal RAM, no core pinning.
     * Sizes from BTC_EVT_STACK / BTC_SBC_STACK (softbr_memory.h, or the defaults above). */
    if (xTaskCreate(evt_worker_task, "btc_evt", BTC_EVT_STACK, rt, 10, &rt->evt_task) != pdPASS ||
        (!no_stream() && /* local change: a sink sends no stream, nor does voice */
         xTaskCreate(stream_worker_task, "btc_sbc", BTC_SBC_STACK, rt, 19, &rt->stream_task) != pdPASS)) {
        ESP_LOGE(kTag, "Classic: no memory for the host tasks");
        return ESP_ERR_NO_MEM;
    }
#else
    xTaskCreatePinnedToCoreWithCaps(evt_worker_task, "btc_evt", 12288, rt, 10,
                                    &rt->evt_task, tskNO_AFFINITY, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if (!no_stream()) { /* local change */
        xTaskCreatePinnedToCoreWithCaps(stream_worker_task, "btc_sbc", 12288, rt, 19,
                                        &rt->stream_task, 1, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    }
#endif

    esp_hosted_cyberdeck_add_hci_rx_cb(on_hci_rx_cb);
    rt->initialized = true;

    probe_c6_soft_br(rt);
    return ESP_OK;
}

#if BTC_LMP_LEVELS
extern "C" esp_err_t bt_classic_set_level(uint8_t level)
{
    if (level > BTC_LEVEL_SECURE) {
        return ESP_ERR_INVALID_ARG;
    }
    if (level == BTC_LEVEL_SECURE && SOFTBR_WITH_SECURE_CONNECTIONS == 0) {
        return ESP_ERR_NOT_SUPPORTED;
    }
    s_level.store(level, std::memory_order_release);
    return ESP_OK;
}
#endif

#if SOFTBR_WITH_PAIRING_CONFIRM
extern "C" void bt_classic_set_pairing(uint8_t confirm, bt_classic_pairing_cb_t cb, void *ctx)
{
    std::lock_guard<std::mutex> l(s_pairing.mtx);
    s_pairing.cb  = cb;
    s_pairing.ctx = ctx;
    s_pairing.confirm.store(confirm, std::memory_order_release);
}

extern "C" esp_err_t bt_classic_answer_pairing(uint32_t id, bool yes)
{
    BtcRuntime *rt = g_rt;
    std::lock_guard<std::mutex> l(s_pairing.mtx);
    if (!rt || s_pairing.asking == 0u || id != s_pairing.id) {
        return ESP_ERR_INVALID_STATE;
    }
    if (yes && s_pairing.asking >= 2u) {
        return ESP_OK; /* the keys pressed, on the other device or here, are the answer */
    }
    s_pairing.asking = 0u; /* one answer a question */
    s_pairing.answer.store(yes ? BTC_ANSWER_YES : BTC_ANSWER_NO, std::memory_order_release);
    xSemaphoreGive(rt->rx_sem);
    return ESP_OK;
}

extern "C" esp_err_t bt_classic_pairing_key(uint32_t id, char key)
{
    if ((key < '0' || key > '9') && key != '\b' && key != '\r' && key != '\n') {
        return ESP_ERR_INVALID_ARG;
    }
    BtcRuntime *rt = g_rt;
    std::lock_guard<std::mutex> l(s_pairing.mtx);
    if (!rt || s_pairing.asking != 3u || id != s_pairing.id) {
        return ESP_ERR_INVALID_STATE;
    }
    if (s_pairing.key_n >= sizeof(s_pairing.keys)) {
        return ESP_ERR_NO_MEM;
    }
    s_pairing.keys[s_pairing.key_n++] = key;
    xSemaphoreGive(rt->rx_sem);
    return ESP_OK;
}
#endif

#if SOFTBR_WITH_OOB
extern "C" esp_err_t bt_classic_oob_create(uint8_t *block, size_t size, size_t *len)
{
    BtcRuntime *rt = g_rt;
    *len = 0u;
    if (!rt || !rt->initialized) {
        return ESP_ERR_INVALID_STATE;
    }
    btc_oob_t      made = {};
    btc_oob_data_t d;
    btc_oob_create(&made, SOFTBR_WITH_SECURE_CONNECTIONS != 0,
                   [](void *, uint8_t *out, size_t n) { esp_fill_random(out, n); }, nullptr, &d); /* outside the lock: slow */
    memcpy(d.addr, rt->local_bdaddr, 6u);
    d.cod = rt->cod.load(std::memory_order_relaxed);
    snprintf(d.name, sizeof(d.name), "%.*s", (int)sizeof(d.name) - 1, rt->dev_name);
    const size_t n = btc_oob_write(&d, block, size);
    esp_err_t    e = n != 0u ? ESP_OK : ESP_ERR_INVALID_SIZE;
    if (e == ESP_OK) {
        const ProtoLock pl(rt, pdMS_TO_TICKS(kProtoWaitMs));
        if (pl.held() && !btc_lmp_oob_busy(&rt->lmp)) {
            btc_oob_put(&rt->oob, &made);
            *len = n;
        } else {
            e = ESP_ERR_INVALID_STATE;
        }
    }
    memset(&made, 0, sizeof(made));
    memset(&d, 0, sizeof(d));
    return e;
}

extern "C" esp_err_t bt_classic_oob_accept(const uint8_t *block, size_t len, uint8_t addr[6])
{
    BtcRuntime *rt = g_rt;
    btc_oob_data_t d = {};
    if (!rt || !rt->initialized) {
        return ESP_ERR_INVALID_STATE;
    }
    if (block && !btc_oob_read(block, len, &d)) {
        return ESP_ERR_INVALID_ARG;
    }
    const ProtoLock pl(rt, pdMS_TO_TICKS(kProtoWaitMs));
    if (!pl.held() || btc_lmp_oob_busy(&rt->lmp) || (block && btc_lmp_pairs_with(&rt->lmp, d.addr))) {
        return ESP_ERR_INVALID_STATE;
    }
    if (SOFTBR_WITH_SECURE_CONNECTIONS == 0 && d.p256.set && !d.p192.set) {
        return ESP_ERR_NOT_SUPPORTED; /* not "nothing to check": there is, and we cannot */
    }
    btc_oob_accept(&rt->oob, &d);
    if (addr) {
        memcpy(addr, d.addr, 6u);
    }
    return !block || rt->oob.peer != 0u ? ESP_OK : ESP_ERR_NOT_FOUND;
}
#endif

#if SOFTBR_WITH_SNIFF
extern "C" esp_err_t bt_classic_set_sniff(uint32_t after_ms, uint16_t interval_ms)
{
    const uint32_t slots = interval_ms * 8u / 5u, ticks = after_ms == 0u ? 0u : (after_ms - 1u) / (uint32_t)kSniffTickMs + 1u;
    if (after_ms != 0u || interval_ms != 0u) { /* off: any interval will do */
        if (slots < BTC_SNIFF_T_MIN || slots > BTC_SNIFF_T_MAX) {
            return ESP_ERR_INVALID_ARG;
        }
        s_sniff_t.store((uint16_t)slots, std::memory_order_relaxed);
    }
    s_sniff_after.store((uint16_t)(ticks > 0xFFFFu ? 0xFFFFu : ticks), std::memory_order_relaxed);
    return ESP_OK;
}

extern "C" uint16_t bt_classic_sniff_ms(void)
{
    return (uint16_t)(s_sniff_now.load(std::memory_order_relaxed) * 5u / 8u);
}
#endif

#if SOFTBR_WITH_INCOMING
#if SOFTBR_WITH_EIR
/* Local change: our name and what we are, for those that search (btc_eir.h) */
static bool write_eir(BtcRuntime *rt)
{
    uint16_t uuids[5];
    size_t   n = 0u;
    if (is_voice()) { /* one side's: two at most */
        static const struct { uint8_t rec; uint16_t uuid; } kRecs[] = {
            { BTC_VOICE_REC_HFP_HF, 0x111Eu }, { BTC_VOICE_REC_HSP_HS, 0x1108u },
            { BTC_VOICE_REC_HFP_AG, 0x111Fu }, { BTC_VOICE_REC_HSP_AG, 0x1112u },
        };
        for (const auto &r : kRecs) {
            if ((s_voice_recs & r.rec) != 0u && n < 2u) {
                uuids[n++] = r.uuid;
            }
        }
    }
    if (!voice_only()) {
        uuids[n++] = is_sink() ? 0x110Bu : 0x110Au;
        if (SOFTBR_WITH_AVRCP != 0) {
            uuids[n++] = 0x110Eu;
            uuids[n++] = 0x110Cu;
        }
    }
    uint8_t p[1u + BTC_EIR_MAX];
    p[0] = 0u; /* FEC not required */
    (void)btc_eir_build(&p[1], rt->dev_name, uuids, n);
    return send_hci_cmd_sync(rt, BR_HCI_OP_WRITE_EIR, p, sizeof(p), 500u);
}
#endif

extern "C" esp_err_t bt_classic_set_scan(bool discoverable, bool connectable, uint32_t class_of_device)
{
    BtcRuntime *rt = g_rt;
    if (!rt || !rt->initialized) {
        return ESP_ERR_INVALID_STATE;
    }
    if (on_event_task(rt)) {
        return ESP_ERR_INVALID_STATE;
    }
    std::lock_guard<std::mutex> al(rt->api_mtx);
    if (class_of_device != 0u) {
        const uint8_t cod[3] = { (uint8_t)class_of_device, (uint8_t)(class_of_device >> 8),
                                 (uint8_t)(class_of_device >> 16) };
        if (!send_hci_cmd_sync(rt, BR_HCI_OP_WRITE_COD, cod, sizeof(cod), 500u)) {
            return ESP_FAIL;
        }
#if SOFTBR_WITH_OOB
        rt->cod.store(class_of_device, std::memory_order_relaxed);
#endif
    }
#if SOFTBR_WITH_EIR
    if (discoverable && !write_eir(rt)) {
        ESP_LOGW(kTag, "Classic: no extended inquiry response"); /* found all the same, by its class */
    }
#endif
    const uint8_t se = (uint8_t)((discoverable ? 1u : 0u) | (connectable ? 2u : 0u));
    if (!send_hci_cmd_sync(rt, BR_HCI_OP_WRITE_SCAN_ENABLE, &se, 1u, 500u)) {
        return ESP_FAIL;
    }
    rt->scan_enable = se;
    {
        /* local change: also for a stranger that is connected already */
        const ProtoLock pl(rt, pdMS_TO_TICKS(kProtoWaitMs));
        if (pl.held() && rt->acl_up && came_in(rt)) {
            btc_lmp_set_pairable(&rt->lmp, discoverable);
        }
    }
    return ESP_OK;
}
#endif

extern "C" bool bt_classic_c6_supported(void)
{
    if (!g_rt || !g_rt->initialized) {
        return false;
    }
    if (g_rt->c6_ready) {
        return true;
    }
    return probe_c6_soft_br(g_rt);
}

#if SOFTBR_WITH_SCAN
extern "C" int bt_classic_scan(bt_classic_device_t *out, int max_out, uint32_t duration_ms, bool resolve_names)
{
    BtcRuntime *rt = g_rt;
    if (!rt || !rt->initialized || !out || max_out <= 0) {
        return -1;
    }
    if (on_event_task(rt)) {
        return -1;
    }
    std::lock_guard<std::mutex> al(rt->api_mtx);
    if (!rt->c6_ready && !probe_c6_soft_br(rt)) {
        return -1;
    }

    abort_and_disconnect_sync(rt);

    uint32_t units = (duration_ms + 640u) / 1280u;
    if (units < 2u) units = 2u;
    if (units > 12u) units = 12u;

    {
        std::lock_guard<std::mutex> sl(rt->state_mtx);
        rt->scan_count      = 0;
        rt->scanning_active = true;
        rt->status.state    = BT_CLASSIC_SCANNING;
        rt->status.phase    = BTC_PHASE_INQUIRY;
    }

#if SOFTBR_WITH_EIR
    /* Local change: with the extended inquiry responses. Refused, the search goes without names. */
    const uint8_t mode = 2u;
    (void)send_hci_cmd_sync(rt, BR_HCI_OP_WRITE_INQUIRY_MODE, &mode, 1u, 500u);
#endif
    xSemaphoreTake(rt->inq_sem, 0);
    const CancelScope cancel_scope; /* local change */
    uint8_t inq[5] = { 0x33u, 0x8Bu, 0x9Eu /* GIAC 0x9E8B33 */, (uint8_t)units, 0u };
    if (!send_hci_cmd_sync(rt, BR_HCI_OP_INQUIRY, inq, sizeof(inq), 1000u)) {
        std::lock_guard<std::mutex> sl(rt->state_mtx);
        rt->scanning_active = false;
        rt->status.state    = BT_CLASSIC_IDLE;
        rt->status.phase    = BTC_PHASE_NONE;
        return -1;
    }

    xSemaphoreTake(rt->inq_sem, pdMS_TO_TICKS(units * 1280u + 1500u));
    if (rt->scanning_active) {
        send_hci_cmd_sync(rt, BR_HCI_OP_INQUIRY_CANCEL, nullptr, 0u, 500u);
    }

    /* Sort Audio Sinks first, then strongest RSSI */
    int count = 0;
    {
        std::lock_guard<std::mutex> sl(rt->state_mtx);
        rt->scanning_active = false;
        std::sort(rt->scan_devs, rt->scan_devs + rt->scan_count,
                  [](const bt_classic_device_t &a, const bt_classic_device_t &b) {
                      if (a.is_audio_sink != b.is_audio_sink) return a.is_audio_sink > b.is_audio_sink;
                      return a.rssi > b.rssi;
                  });
        count = rt->scan_count;
    }

    /* Optional fast Page + LMP_name_req for top Audio Sink candidates without cached names */
    if (resolve_names && count > 0) {
        {
            std::lock_guard<std::mutex> sl(rt->state_mtx);
            rt->status.phase = BTC_PHASE_NAME_RESOLVE;
        }
        int resolved = 0;
        for (int i = 0; i < count && resolved < 4 && !cancelled(); i++) {
            bt_classic_device_t dev = rt->scan_devs[i];
            if (!dev.is_audio_sink || dev.name_full) continue; /* local change: name_full */
            {
                std::lock_guard<std::mutex> sl(rt->state_mtx);
                const btc_bond_t *bond = bond_of(rt, dev.addr);
                if (bond != nullptr && bond->name[0] != '\0') continue;
            }

            uint8_t cc[13];
            memcpy(&cc[0], dev.addr, 6u);
            cc[6] = 0x18u; cc[7] = 0xCCu;
            cc[8] = (dev.page_scan_rep <= 2u) ? dev.page_scan_rep : 1u;
            cc[9] = 0u;
            uint16_t coff = (uint16_t)(dev.clock_offset | 0x8000u);
            cc[10] = (uint8_t)(coff & 0xFFu);
            cc[11] = (uint8_t)((coff >> 8) & 0xFFu);
            cc[12] = 0u;

            xSemaphoreTake(rt->conn_sem, 0);
            xSemaphoreTake(rt->setup_sem, 0);
            if (send_hci_cmd_sync(rt, BR_HCI_OP_CREATE_CONN, cc, sizeof(cc), 600u) &&
                xSemaphoreTake(rt->conn_sem, pdMS_TO_TICKS(1800)) == pdTRUE && rt->acl_up) {
                bool asked = false;
                {
                    const ProtoLock pl(rt, pdMS_TO_TICKS(kProtoWaitMs)); /* local change */
                    asked = pl.held() && rt->acl_up && !came_in(rt);
                    if (asked) {
                        btc_lmp_set_peripheral(&rt->lmp, false); /* the link before may have been theirs */
                        btc_lmp_set_secure(&rt->lmp, true); /* the link before may have been without */
                        btc_lmp_start(&rt->lmp, dev.addr, BTC_LMP_GOAL_NAME_ONLY);
                    }
                }
                if (asked) {
                    xSemaphoreTake(rt->setup_sem, pdMS_TO_TICKS(900));
                }
                const ProtoLock pl(rt, pdMS_TO_TICKS(kProtoWaitMs));
                if (asked && pl.held() && rt->lmp.remote_name[0] != '\0') {
                    std::lock_guard<std::mutex> sl(rt->state_mtx);
                    std::snprintf(rt->scan_devs[i].name, sizeof(rt->scan_devs[i].name), "%.63s", rt->lmp.remote_name);
                }
            }
            abort_and_disconnect_sync(rt);
            resolved++;
        }
    }

    int n = std::min(count, max_out);
    {
        std::lock_guard<std::mutex> sl(rt->state_mtx);
        for (int i = 0; i < n; i++) {
            out[i] = rt->scan_devs[i];
        }
        rt->status.state = BT_CLASSIC_IDLE;
        rt->status.phase = BTC_PHASE_NONE;
    }
    return n;
}
#endif

extern "C" esp_err_t bt_classic_connect_device(const bt_classic_device_t *dev)
{
    if (!g_rt || !g_rt->initialized || !dev) {
        return ESP_ERR_INVALID_ARG;
    }
    return connect_internal(g_rt, dev->addr, dev->clock_offset, dev->page_scan_rep, dev->name);
}

extern "C" esp_err_t bt_classic_connect_addr(const uint8_t addr[6], uint16_t clock_offset, uint8_t page_scan_rep)
{
    if (!g_rt || !g_rt->initialized || !addr) {
        return ESP_ERR_INVALID_ARG;
    }
    return connect_internal(g_rt, addr, clock_offset, page_scan_rep, nullptr);
}

extern "C" esp_err_t bt_classic_connect_bonded(void)
{
    BtcRuntime *rt = g_rt;
    if (!rt || !rt->initialized) {
        return ESP_ERR_INVALID_STATE;
    }
    btc_bond_t rec;
    {
        std::lock_guard<std::mutex> sl(rt->state_mtx);
        if (rt->bonds.count == 0u) {
            return ESP_ERR_NOT_FOUND;
        }
        rec = rt->bonds.items[0];
    }
    return connect_internal(rt, rec.addr, rec.clock_offset, rec.page_scan_rep, rec.name);
}

extern "C" esp_err_t bt_classic_start(void)
{
    BtcRuntime *rt = g_rt;
    if (!rt || !rt->initialized || !rt->acl_up || !rt->avdtp_ready_flag) {
        return ESP_ERR_INVALID_STATE;
    }
    if (stream_stands(rt)) {
        return ESP_OK;
    }
    if (s_call.load(std::memory_order_acquire)) { /* local change: it starts after the call. By way of the event task, */
        rt->upper_req.fetch_or(kReqStart, std::memory_order_acq_rel); /* where a stop before it has its turn first */
        xSemaphoreGive(rt->rx_sem);
        return ESP_OK;
    }
    if (on_event_task(rt)) {
        return ESP_ERR_INVALID_STATE; /* local change: it would wait for itself */
    }
    xSemaphoreTake(rt->setup_sem, 0);
    rt->upper_req.fetch_or(kReqStart, std::memory_order_acq_rel);
    xSemaphoreGive(rt->rx_sem);
    int64_t deadline = esp_timer_get_time() + 3000000LL;
    while (esp_timer_get_time() < deadline) {
        if (stream_stands(rt)) {
            return ESP_OK;
        }
        if (s_call.load(std::memory_order_acquire)) { /* local change: a call came first; the event task notes our wish */
            return ESP_OK;
        }
        if (!rt->acl_up) {
            return ESP_FAIL;
        }
        xSemaphoreTake(rt->setup_sem, pdMS_TO_TICKS(100));
    }
    return stream_stands(rt) ? ESP_OK : ESP_ERR_TIMEOUT;
}

extern "C" esp_err_t bt_classic_stop(void)
{
    BtcRuntime *rt = g_rt;
    if (!rt || !rt->initialized) {
        return ESP_ERR_INVALID_STATE;
    }
    {
        std::lock_guard<std::mutex> pl(rt->pcm_mtx);
#if SOFTBR_WITH_AAC
        if (!rt->src_aac) /* local change: seconds of AAC, kept for the resume (bt_classic_aac_flush drops them) */
#endif
        ring_clear(rt);
        s_stops.fetch_add(1u, std::memory_order_relaxed);
    }
    s_call_resume.store(false, std::memory_order_release); /* local change */
    if (rt->acl_up) { /* local change: also while a start is on its way */
        {
            std::lock_guard<std::mutex> sl(rt->state_mtx);
            s_stopping = true;
            rt->upper_req.fetch_and((uint16_t)~kReqStart, std::memory_order_acq_rel);
            rt->upper_req.fetch_or(kReqSuspend, std::memory_order_acq_rel);
        }
        xSemaphoreGive(rt->rx_sem);
    }
    return ESP_OK;
}

extern "C" esp_err_t bt_classic_disconnect(void)
{
    BtcRuntime *rt = g_rt;
    if (!rt || !rt->initialized) {
        return ESP_ERR_INVALID_STATE;
    }
    if (on_event_task(rt)) {
        return ESP_ERR_INVALID_STATE;
    }
    std::lock_guard<std::mutex> al(rt->api_mtx);
    abort_and_disconnect_sync(rt);
    return ESP_OK;
}

/* Local change: ends a running connect (ESP_ERR_NOT_FINISHED) or search (what it has found so far) of another task.
 * Takes no lock: they hold api_mtx. */
extern "C" esp_err_t bt_classic_cancel(void)
{
    BtcRuntime *rt = g_rt;
    if (!rt || !rt->initialized || !s_cancellable.load(std::memory_order_acquire)) {
        return ESP_ERR_INVALID_STATE;
    }
    s_cancel.store(true, std::memory_order_release);
    xSemaphoreGive(rt->inq_sem);
    xSemaphoreGive(rt->conn_sem);
    xSemaphoreGive(rt->setup_sem);
    return ESP_OK;
}

/* Local change: whether the last connect or search was told to end. */
extern "C" bool bt_classic_cancelled(void)
{
    return cancelled();
}

extern "C" esp_err_t bt_classic_forget_bonds(void)
{
    BtcRuntime *rt = g_rt;
    if (!rt || !rt->initialized) {
        return ESP_ERR_INVALID_STATE;
    }
    const ProtoLock pl(rt, pdMS_TO_TICKS(kProtoWaitMs)); /* local change */
    if (!pl.held()) {
        return ESP_ERR_TIMEOUT;
    }
    std::lock_guard<std::mutex> sl(rt->state_mtx);
    rt->bonds = {};
    btc_lmp_clear_link_key(&rt->lmp);
    save_bonds_locked(rt);
    return ESP_OK;
}

extern "C" esp_err_t bt_classic_forget(const uint8_t addr[6])
{
    BtcRuntime *rt = g_rt;
    if (!rt || !rt->initialized || !addr) {
        return ESP_ERR_INVALID_STATE;
    }
    const ProtoLock pl(rt, pdMS_TO_TICKS(kProtoWaitMs)); /* local change */
    if (!pl.held()) {
        return ESP_ERR_TIMEOUT;
    }
    std::lock_guard<std::mutex> sl(rt->state_mtx);
    if (!btc_bonds_remove(&rt->bonds, addr)) {
        return ESP_ERR_NOT_FOUND;
    }
    if (memcmp(rt->status.peer_addr, addr, 6u) == 0) {
        btc_lmp_clear_link_key(&rt->lmp);
    }
    save_bonds_locked(rt);
    return ESP_OK;
}

extern "C" int bt_classic_saved(bt_classic_saved_t *out, int max_out)
{
    BtcRuntime *rt = g_rt;
    if (!rt || !rt->initialized || !out || max_out <= 0) {
        return 0;
    }
    int n = 0;
    read_briefly(rt->state_mtx, [&] {
        for (; n < (int)rt->bonds.count && n < max_out; n++) {
            memcpy(out[n].addr, rt->bonds.items[n].addr, 6u);
            strlcpy(out[n].name, rt->bonds.items[n].name, sizeof(out[n].name));
            out[n].checked = (rt->bonds.items[n].flags & BTC_BOND_CHECKED) != 0u;
            out[n].secure  = (rt->bonds.items[n].flags & BTC_BOND_P256) != 0u;
        }
    });
    return n;
}

extern "C" bool bt_classic_ready(void)
{
    BtcRuntime *rt = g_rt;
    if (!rt || !rt->initialized) {
        return false;
    }
    return rt->acl_up && (rt->status.state == BT_CLASSIC_READY || rt->status.state == BT_CLASSIC_STREAMING);
}

/* Local change: PCM or SBC is written (pcm_mtx held). False while the stream is AAC: it takes only units
 * (bt_classic_set_codec goes back). Units left from a stream that has ended make room. */
static inline __attribute__((always_inline)) bool aac_leave_ring(BtcRuntime *rt)
{
#if SOFTBR_WITH_AAC
    if (rt->aac_on.load(std::memory_order_acquire)) {
        return false;
    }
    if (rt->src_aac) {
        ring_clear(rt);
        rt->src_aac = false;
    }
#else
    (void)rt;
#endif
    return true;
}

/* A producer that can run ahead waits here until the stream task has read the ring down to its working level: the
 * ring then stays where the reader wants it and nothing is dropped. Local change: also while no stream reads it (not
 * started, suspended, a call), so that a loop that only writes is paced then too; what found no room in that time is
 * not taken (false), and the music goes on where it stopped. `stops`: s_stops before it, compared again with the ring
 * locked: a block of another task's that came into the ring after a stop had emptied it was heard at the next start. */
static bool wait_for_room(BtcRuntime *rt, int timeout_ms, uint32_t *stops)
{
    *stops = s_stops.load(std::memory_order_relaxed);
    if (timeout_ms <= 0) {
        std::lock_guard<std::mutex> wl(rt->pcm_mtx);
        rt->pcm_paced = false;
        return true;
    }
    const int64_t wait_until = esp_timer_get_time() + (int64_t)timeout_ms * 1000;
    for (;;) {
        const int64_t now_us = esp_timer_get_time();
        bool          streaming;
        {
            std::lock_guard<std::mutex> sl(rt->state_mtx);
            streaming = rt->acl_up && rt->status.state == BT_CLASSIC_STREAMING &&
                        !s_call.load(std::memory_order_acquire); /* a call: the ring is not read any more */
        }
        {
            std::lock_guard<std::mutex> wl(rt->pcm_mtx);
            rt->pcm_paced         = true;
            rt->pcm_last_write_us = now_us; /* the writer is there */
            if (rt->pcm_avail <= kRingPaceTarget) {
                return true;
            }
#if SOFTBR_WITH_AAC
            if (rt->aac_on.load(std::memory_order_acquire)) {
                return true; /* the write is refused: aac_leave_ring */
            }
#endif
        }
        if (now_us >= wait_until) {
            return streaming;
        }
        vTaskDelay(pdMS_TO_TICKS(streaming ? 2 : 10));
    }
}

#if SOFTBR_WITH_SBC_INPUT
extern "C" size_t bt_classic_write_sbc(const uint8_t *sbc, size_t len, int timeout_ms)
{
    BtcRuntime *rt = g_rt;
    if (!rt || !rt->initialized || !sbc || len == 0u || !rt->pcm_ring) { /* local change: a sink has no ring */
        return 0u;
    }
    uint32_t stops = 0u;
    if (!wait_for_room(rt, timeout_ms, &stops)) {
        return 0u;
    }

    std::lock_guard<std::mutex> pl(rt->pcm_mtx);
    if (stops != s_stops.load(std::memory_order_relaxed) || !aac_leave_ring(rt)) {
        return 0u;
    }
    rt->pcm_last_write_us = esp_timer_get_time();
    if (!rt->src_sbc) {
        ring_clear(rt);
        rt->src_sbc = true;
    }
    uint8_t *ring = ring_bytes(rt);
    size_t pos = 0u;
    while (len - pos >= 4u) {
        /* The header gives the length; only the header is read until the whole frame is here. */
        sbc_params_t fp;
        const uint16_t fl = sbc_parse_header(&sbc[pos], SIZE_MAX, &fp);
        if (fl == 0u || fl > kSbcStoredMax) {
            pos++; /* not a frame (or one too large to re-encode): the next one is looked for byte by byte */
            continue;
        }
        if (len - pos < fl || rt->sbc_bytes + 2u + fl > kRingBytes) {
            break; /* the rest of the frame comes with the next write, or there is no room */
        }
        ring[rt->sbc_w] = (uint8_t)(fl & 0xFFu);
        ring[(rt->sbc_w + 1u) % kRingBytes] = (uint8_t)(fl >> 8);
        rt->sbc_w = (rt->sbc_w + 2u) % kRingBytes;
        const size_t first = std::min((size_t)fl, kRingBytes - rt->sbc_w);
        memcpy(&ring[rt->sbc_w], &sbc[pos], first);
        memcpy(ring, &sbc[pos + first], fl - first);
        rt->sbc_w = (rt->sbc_w + fl) % kRingBytes;
        rt->sbc_bytes += 2u + (size_t)fl;
        rt->pcm_avail += (size_t)fp.blocks * fp.subbands;
        pos += fl;
    }
    return pos;
}
#endif

/* bt_classic_write_pcm's way from 44.1 or 48 kHz down to a 32 kHz stream (pcm_mtx held): every input frame passes
 * the low-pass, then the same linear steps and ring steering as below. */
static size_t write_pcm_lowpass(BtcRuntime *rt, const int16_t *pcm, size_t frames, uint32_t input_sample_rate,
                                uint32_t out_rate, int channels)
{
    uint32_t step_q16 = (uint32_t)(((uint64_t)input_sample_rate << 16) / (uint64_t)out_rate);
    if (rt->pcm_primed) {
        const size_t level = rt->pcm_avail + (size_t)ahead_samples_now(rt);
        const int32_t off  = ((int32_t)level - (int32_t)kPcmTargetFrames) / 64;
        const int32_t lim  = (int32_t)(step_q16 / 1000u);
        step_q16 = (uint32_t)((int32_t)step_q16 + std::clamp(off, -lim, lim));
    }
    if (!rt->resamp_has_prev) {
        btc_lowpass_reset(rt->lp_hist, &rt->lp_pos);
        rt->lp_pending       = false;
        rt->resamp_prev_l    = 0; /* the filter starts from silence too */
        rt->resamp_prev_r    = 0;
        rt->resamp_has_prev  = true;
        rt->resamp_phase_q16 = 0u;
    }
    size_t in_idx = 0u;
    while (in_idx < frames && rt->pcm_avail < kPcmRingFrames) {
        if (!rt->lp_pending) {
            rt->lp_l = (channels == 1) ? pcm[in_idx] : pcm[in_idx * 2u];
            rt->lp_r = (channels == 1) ? pcm[in_idx] : pcm[in_idx * 2u + 1u];
            btc_lowpass_step(rt->lp_hist, &rt->lp_pos, &rt->lp_l, &rt->lp_r);
            rt->lp_pending = true;
        }
        while (rt->resamp_phase_q16 < 65536u && rt->pcm_avail < kPcmRingFrames) {
            const int32_t frac = (int32_t)(rt->resamp_phase_q16 & 0xFFFFu);
            rt->pcm_ring[rt->pcm_w * 2u] =
                (int16_t)(rt->resamp_prev_l + (((int32_t)(rt->lp_l - rt->resamp_prev_l) * frac) >> 16));
            rt->pcm_ring[rt->pcm_w * 2u + 1u] =
                (int16_t)(rt->resamp_prev_r + (((int32_t)(rt->lp_r - rt->resamp_prev_r) * frac) >> 16));
            rt->pcm_w = (rt->pcm_w + 1u) % kPcmRingFrames;
            rt->pcm_avail++;
            rt->resamp_phase_q16 += step_q16;
        }
        if (rt->resamp_phase_q16 < 65536u) {
            break; /* the ring is full: this frame waits in lp_l/lp_r */
        }
        rt->resamp_prev_l = rt->lp_l;
        rt->resamp_prev_r = rt->lp_r;
        rt->resamp_phase_q16 -= 65536u;
        rt->lp_pending = false;
        in_idx++;
    }
    s_pcm_dropped.fetch_add((uint32_t)(frames - in_idx), std::memory_order_relaxed);
    return in_idx;
}

extern "C" size_t bt_classic_write_pcm(const int16_t *pcm, size_t frames, uint32_t input_sample_rate, int channels,
                                       int timeout_ms)
{
    BtcRuntime *rt = g_rt;
    if (!rt || !rt->initialized || !pcm || frames == 0u || channels < 1 || !rt->pcm_ring) { /* local change */
        return 0u;
    }
    uint32_t out_rate = rt->status.sample_rate ? rt->status.sample_rate : 44100u;
    if (input_sample_rate == 0u) {
        input_sample_rate = out_rate;
    }

    uint32_t stops = 0u;
    if (!wait_for_room(rt, timeout_ms, &stops)) {
        return 0u;
    }

    std::lock_guard<std::mutex> pl(rt->pcm_mtx);
    if (stops != s_stops.load(std::memory_order_relaxed) || !aac_leave_ring(rt)) {
        return 0u;
    }
    rt->pcm_last_write_us = esp_timer_get_time();
    if (ring_is_sbc(rt)) {
        ring_clear(rt);
        rt->src_sbc = false;
    }
    if (SOFTBR_WITH_32K != 0 && out_rate == 32000u && input_sample_rate > out_rate) {
        return write_pcm_lowpass(rt, pcm, frames, input_sample_rate, out_rate, channels);
    }
    if (input_sample_rate == out_rate) {
        size_t i = 0u;
        while (i < frames && rt->pcm_avail < kPcmRingFrames) {
            const size_t n = std::min({ frames - i, kPcmRingFrames - rt->pcm_avail, kPcmRingFrames - rt->pcm_w });
            int16_t *const to = &rt->pcm_ring[rt->pcm_w * 2u];
            if (channels == 1) {
                for (size_t k = 0u; k < n; k++) {
                    to[2u * k] = to[2u * k + 1u] = pcm[i + k];
                }
            } else {
                memcpy(to, &pcm[i * 2u], n * 2u * sizeof(int16_t));
            }
            rt->pcm_w = rt->pcm_w + n == kPcmRingFrames ? 0u : rt->pcm_w + n;
            rt->pcm_avail += n;
            i += n;
        }
        s_pcm_dropped.fetch_add((uint32_t)(frames - i), std::memory_order_relaxed);
        return i;
    }

    /* Stateful Q16.16 fractional linear resampler (e.g. 48000 Hz -> 44100 Hz) */
    /* The writer runs on the codec's clock and the reader on the system timer's. While the ring is being read
     * it is steered to its target by reading the input up to 0.1 % faster or slower: far below what can be heard,
     * far above what two clocks differ by. */
    uint32_t step_q16 = (uint32_t)(((uint64_t)input_sample_rate << 16) / (uint64_t)out_rate);
    if (rt->pcm_primed) {
        const size_t level = rt->pcm_avail + (size_t)ahead_samples_now(rt);
        const int32_t off  = ((int32_t)level - (int32_t)kPcmTargetFrames) / 64;
        const int32_t lim  = (int32_t)(step_q16 / 1000u);
        step_q16 = (uint32_t)((int32_t)step_q16 + std::clamp(off, -lim, lim));
    }
    size_t in_idx = 0u;

    if (!rt->resamp_has_prev) {
        rt->resamp_prev_l = (channels == 1) ? pcm[0] : pcm[0];
        rt->resamp_prev_r = (channels == 1) ? pcm[0] : pcm[1];
        rt->resamp_has_prev = true;
        rt->resamp_phase_q16 = 0u;
    }

    while (in_idx < frames && rt->pcm_avail < kPcmRingFrames) {
        int16_t cur_l = (channels == 1) ? pcm[in_idx] : pcm[in_idx * 2u];
        int16_t cur_r = (channels == 1) ? pcm[in_idx] : pcm[in_idx * 2u + 1u];

        while (rt->resamp_phase_q16 < 65536u && rt->pcm_avail < kPcmRingFrames) {
            int32_t frac = (int32_t)(rt->resamp_phase_q16 & 0xFFFFu);
            int32_t out_l = rt->resamp_prev_l + (((int32_t)(cur_l - rt->resamp_prev_l) * frac) >> 16);
            int32_t out_r = rt->resamp_prev_r + (((int32_t)(cur_r - rt->resamp_prev_r) * frac) >> 16);
            rt->pcm_ring[rt->pcm_w * 2u]     = (int16_t)out_l;
            rt->pcm_ring[rt->pcm_w * 2u + 1u] = (int16_t)out_r;
            rt->pcm_w = (rt->pcm_w + 1u) % kPcmRingFrames;
            rt->pcm_avail++;
            rt->resamp_phase_q16 += step_q16;
        }

        while (rt->resamp_phase_q16 >= 65536u && in_idx < frames) {
            rt->resamp_prev_l = (channels == 1) ? pcm[in_idx] : pcm[in_idx * 2u];
            rt->resamp_prev_r = (channels == 1) ? pcm[in_idx] : pcm[in_idx * 2u + 1u];
            rt->resamp_phase_q16 -= 65536u;
            in_idx++;
        }
    }
    s_pcm_dropped.fetch_add((uint32_t)(frames - in_idx), std::memory_order_relaxed);
    return in_idx;
}

/* AVRCP is there; for any task. */
static bool avrcp_up(void)
{
    BtcRuntime *rt = g_rt;
    if (!rt) {
        return false;
    }
    std::lock_guard<std::mutex> sl(rt->state_mtx);
    return rt->status.avrcp_connected;
}

extern "C" esp_err_t bt_classic_set_volume(uint8_t volume)
{
    BtcRuntime *rt = g_rt;
    if (!rt || !rt->initialized) {
        return ESP_ERR_INVALID_STATE;
    }
    rt->volume.store(volume, std::memory_order_release);
    /* 40 dB over the range, silence at 0. */
    const float pct = (float)volume * 100.0f / 255.0f;
    const float gain = volume == 0u ? 0.0f : std::pow(10.0f, (pct - 100.0f) * 0.4f / 20.0f);
    s_soft_gain_q15.store((uint16_t)std::lround(gain * 32767.0f), std::memory_order_relaxed);
    if (rt->acl_up && avrcp_up()) {
        rt->upper_req.fetch_or(kReqVolume, std::memory_order_acq_rel);
        xSemaphoreGive(rt->rx_sem);
    }
    return ESP_OK;
}

extern "C" uint8_t bt_classic_get_volume(void)
{
    return g_rt ? g_rt->volume.load(std::memory_order_acquire) : 200u;
}

extern "C" void bt_classic_get_status(bt_classic_status_t *out)
{
    if (!out) {
        return;
    }
    memset(out, 0, sizeof(*out));
    BtcRuntime *rt = g_rt;
    if (!rt || !rt->initialized) {
        return;
    }
    read_briefly(rt->state_mtx, [&] {
        *out = rt->status;
        out->secure = out->encrypted && btc_lmp_link_secure(&rt->lmp); /* local change */
        if (rt->bonds.count > 0u) {
            strlcpy(out->bond_name, rt->bonds.items[0].name, sizeof(out->bond_name));
        }
    });
}

extern "C" bt_classic_media_cmd_t bt_classic_take_media_command(void)
{
    if (!g_rt) {
        return BTC_MEDIA_CMD_NONE;
    }
    return cmd_pop(g_rt->media_cmd);
}

/* Local change: what btc_player.h's functions set has changed. */
extern "C" void btc_host_player_changed(void)
{
    BtcRuntime *rt = g_rt;
    if (rt && rt->initialized) {
        rt->upper_req.fetch_or(kReqPlayer, std::memory_order_acq_rel);
        xSemaphoreGive(rt->rx_sem);
    }
}

#if SOFTBR_WITH_BROWSING
/* Local change: a source's library (btc_browse.h). f changes it while nobody reads it, and the numbers in it. */
static std::mutex s_library_mtx; /* before the host runs; then proto_mtx keeps the readers away as well */

template <typename F> static esp_err_t library_change(F f)
{
    BtcRuntime *rt = g_rt;
    auto set = [&]() {
        std::lock_guard<std::mutex> l(s_library_mtx);
        f();
    };
    if (!rt || !rt->initialized) {
        set();
        return ESP_OK;
    }
    {
        const ProtoLock pl(rt, pdMS_TO_TICKS(kProtoWaitMs));
        if (!pl.held()) {
            return ESP_ERR_TIMEOUT;
        }
        set();
    }
    btc_host_player_changed();
    return ESP_OK;
}

extern "C" esp_err_t btc_host_library(const btc_library_t *l, void (*keep)(const void *arg), const void *arg)
{
    BtcRuntime *rt = g_rt;
    if (rt && rt->initialized && on_event_task(rt)) {
        return ESP_ERR_INVALID_STATE; /* the caller may be a callback of the library itself, in the middle of a list */
    }
    return library_change([=]() {
        if (keep) {
            keep(arg);
        }
        const uint16_t serial = (uint16_t)(s_library.serial + 1u);
        s_library        = l ? *l : btc_library_t{};
        s_library.serial = serial;
    });
}

extern "C" esp_err_t btc_host_library_changed(void)
{
    return library_change([]() { s_library.serial = (uint16_t)(s_library.serial + 1u); });
}

extern "C" esp_err_t btc_host_list_changed(void)
{
    return library_change([]() { s_library.list = (uint16_t)(s_library.list + 1u); });
}
#endif

#if SOFTBR_WITH_COVER_ART
extern "C" esp_err_t btc_host_cover(const uint8_t *jpeg, uint32_t len, uint16_t width, uint16_t height)
{
    static std::mutex mtx; /* before the host runs; then proto_mtx keeps the reader away as well */
    BtcRuntime *rt = g_rt;
    auto set = [&]() {
        std::lock_guard<std::mutex> l(mtx);
        const uint32_t serial = s_cover.serial % BTC_COVER_SERIALS + 1u; /* a handle that the last ones did not have */
        s_cover = btc_cover_t{ jpeg, len, width, height, serial };
    };
    if (!rt || !rt->initialized) {
        set();
    } else {
        const ProtoLock pl(rt, pdMS_TO_TICKS(kProtoWaitMs));
        if (!pl.held()) {
            return ESP_ERR_TIMEOUT;
        }
        set();
    }
    btc_player_track_again(); /* told at the next tick, or before with the track that comes after it */
    return ESP_OK;
}
#endif

#if SOFTBR_WITH_DIAG
extern "C" size_t bt_classic_lmp_trace_text(char *out, size_t size)
{
    BtcRuntime *rt = g_rt;
    if (!out || size == 0u) {
        return 0u;
    }
    out[0] = '\0';
    if (!rt || !rt->initialized) {
        return 0u;
    }
    /* Read while the event task may be writing: a record can come out half new. Good enough for a diagnosis, and
     * a lock here would be held across the peer's messages. */
    btc_lmp_rec_t *rec = rt->lmp_trace_copy;
    static_assert(BTC_LMP_TRACE <= 255u, "the count is a byte");
    const uint8_t  n   = btc_lmp_trace_read(&rt->lmp, rec, BTC_LMP_TRACE);
    size_t at = 0u;
    for (uint8_t i = 0; i < n && at + 20u < size; i++) {
        at += (size_t)std::snprintf(out + at, size - at, "%c%u:%02x%02x%02x%02x%02x/%u ", rec[i].dir ? 'R' : 'S',
                                    (unsigned)rec[i].tick, rec[i].d[0], rec[i].d[1], rec[i].d[2], rec[i].d[3],
                                    rec[i].d[4], (unsigned)rec[i].len);
    }
    return at;
}
#endif

#if SOFTBR_WITH_DIAG
extern "C" size_t bt_classic_l2cap_trace_text(char *out, size_t size)
{
    BtcRuntime *rt = g_rt;
    if (!out || size == 0u) {
        return 0u;
    }
    out[0] = '\0';
    if (!rt || !rt->initialized) {
        return 0u;
    }
    /* Read while the event task may be writing, as in bt_classic_lmp_trace_text. */
    btc_upper_rec_t *rec = rt->l2cap_trace_copy;
    static_assert(BTC_UPPER_TRACE <= 255u, "the count is a byte");
    const uint8_t    n   = btc_upper_trace_read(&rt->upper, rec, BTC_UPPER_TRACE);
    size_t at = 0u;
    for (uint8_t i = 0; i < n && at + 72u < size; i++) { /* an item is 65 characters at most */
        const btc_upper_rec_t &r = rec[i];
        at += (size_t)std::snprintf(out + at, size - at, "%c%u:%04x:", r.dir == 0u ? 'S' : (r.dir == 1u ? 'R' : 'X'),
                                    (unsigned)r.tick, (unsigned)r.cid);
        const size_t shown = r.len < sizeof(r.d) ? r.len : sizeof(r.d);
        for (size_t b = 0; b < shown; b++) {
            at += (size_t)std::snprintf(out + at, size - at, "%02x", r.d[b]);
        }
        at += (size_t)std::snprintf(out + at, size - at, "/%u ", (unsigned)r.len);
    }
    return at;
}
#endif

extern "C" void bt_classic_get_diag(bt_classic_diag_t *out)
{
    if (!out) {
        return;
    }
    memset(out, 0, sizeof(*out));
    BtcRuntime *rt = g_rt;
    if (!rt || !rt->initialized) {
        return;
    }
    portENTER_CRITICAL(&rt->diag_spin);
    *out = rt->c6;
    portEXIT_CRITICAL(&rt->diag_spin);
    out->media_sent    = rt->status.tx_frames;
    out->media_lost    = s_media_lost.load(std::memory_order_relaxed);
    out->media_waiting = s_media_waiting.load(std::memory_order_relaxed);
    out->media_most    = s_media_most.exchange(0u, std::memory_order_relaxed);
    out->link_busy_pct = s_busy_pct.load(std::memory_order_relaxed);
    out->bitpool       = rt->status.sbc_bitpool;
    out->rate_windows  = s_rate_windows.load(std::memory_order_relaxed);
    out->bitpool_up    = s_bitpool_up.load(std::memory_order_relaxed);
    out->bitpool_down  = s_bitpool_down.load(std::memory_order_relaxed);
    out->l2cap_rx      = s_l2cap_rx.load(std::memory_order_relaxed);
    out->pcm_underruns = s_pcm_underruns.load(std::memory_order_relaxed);
    out->pcm_dropped_frames = s_pcm_dropped.load(std::memory_order_relaxed);
    out->pcm_silence_ms     = (uint32_t)((uint64_t)s_pcm_silent.load(std::memory_order_relaxed) * 1000u /
                                     (rt->status.sample_rate ? rt->status.sample_rate : 44100u));
    out->peer_sets_volume   = btc_upper_peer_sets_volume(&rt->upper);
    out->rate_up_pct        = s_rate_up_pct.load(std::memory_order_relaxed);
    out->rate_down_pct      = s_rate_down_pct.load(std::memory_order_relaxed);
    out->hop_channels       = s_hop_channels.load(std::memory_order_relaxed);
    out->hop_changes        = s_hop_changes.load(std::memory_order_relaxed);
    read_briefly(rt->pcm_mtx, [&] {
        out->pcm_fill_frames = (uint16_t)std::min(rt->pcm_avail + (size_t)ahead_samples_now(rt), (size_t)UINT16_MAX);
    });
}

extern "C" void bt_classic_set_prefer_32k(bool on)
{
    s_prefer_32k.store(on, std::memory_order_relaxed);
}

extern "C" void bt_classic_set_link_limits(uint8_t up_pct, uint8_t down_pct)
{
    btc_rate_t r = {};
    btc_rate_set_limits(&r, up_pct, down_pct); /* brings them into range */
    s_rate_up_pct.store(r.up_pct, std::memory_order_relaxed);
    s_rate_down_pct.store(r.down_pct, std::memory_order_relaxed);
}

#if SOFTBR_WITH_AAC
/* ---- Local change: AAC pass-through (btc_aac.h) ---- */

extern "C" void bt_classic_aac_info(bt_classic_aac_info_t *out)
{
    if (!out) {
        return;
    }
    memset(out, 0, sizeof(*out));
    BtcRuntime *rt = g_rt;
    if (!rt || !rt->initialized || no_stream()) {
        return;
    }
    {
        const ProtoLock pl(rt, pdMS_TO_TICKS(kProtoWaitMs));
        btc_stream_cfg_t cfg;
        if (pl.held()) {
            out->sink_aac = btc_upper_aac_caps(&rt->upper, out->caps, &out->asked);
            if (btc_upper_stream_config(&rt->upper, &cfg) && cfg.codec == BTC_CODEC_AAC) {
                out->active      = true;
                out->sample_rate = btc_aac_ie_rate(cfg.aac_ie);
                out->channels    = btc_aac_ie_channels(cfg.aac_ie);
                memcpy(out->cfg, cfg.aac_ie, sizeof(out->cfg));
            }
        }
    }
    std::lock_guard<std::mutex> pl(rt->pcm_mtx);
    out->units_sent   = rt->aac_tx.units_sent;
    out->units_lost   = rt->aac_tx.units_lost;
    out->units_split  = rt->aac_tx.units_split;
    out->largest_unit = rt->aac_tx.largest;
    out->fill_units   = rt->src_aac ? (uint16_t)(rt->pcm_avail / BTC_AAC_UNIT_SAMPLES) : 0u;
}

extern "C" esp_err_t bt_classic_set_codec(uint8_t codec, uint32_t sample_rate, uint8_t channels, uint32_t peak_bitrate)
{
    BtcRuntime *rt = g_rt;
    if (!rt || !rt->initialized || no_stream() || on_event_task(rt)) {
        return ESP_ERR_INVALID_STATE;
    }
    std::lock_guard<std::mutex> al(rt->api_mtx);
    if (!rt->acl_up || !rt->avdtp_ready_flag) {
        return ESP_ERR_INVALID_STATE;
    }
    rt->codec_want     = codec;
    rt->codec_rate     = sample_rate;
    rt->codec_channels = channels;
    rt->codec_bitrate  = peak_bitrate;
    rt->codec_result.store(kCodecAsked, std::memory_order_release);
    xSemaphoreTake(rt->setup_sem, 0);
    rt->upper_req.fetch_or(kReqCodec, std::memory_order_acq_rel);
    xSemaphoreGive(rt->rx_sem);
    /* The upper layer gives up by itself: BTC_SWITCH_TICKS half seconds for its questions, and as many for the change. */
    const int64_t deadline = esp_timer_get_time() + ((int64_t)BTC_SWITCH_TICKS * 2 * 500 + 2000) * 1000;
    while (esp_timer_get_time() < deadline) {
        switch (rt->codec_result.load(std::memory_order_acquire)) {
        case BTC_SWITCH_OK:
            return ESP_OK;
        case BTC_SWITCH_REFUSED:
            return ESP_ERR_NOT_SUPPORTED;
        case BTC_SWITCH_FAILED:
            return ESP_FAIL;
        default:
            break;
        }
        if (!rt->acl_up) {
            return ESP_FAIL;
        }
        xSemaphoreTake(rt->setup_sem, pdMS_TO_TICKS(100));
    }
    return ESP_ERR_TIMEOUT;
}

extern "C" bool bt_classic_write_aac(const uint8_t *unit, size_t len, int timeout_ms)
{
    BtcRuntime *rt = g_rt;
    if (!rt || !rt->initialized || !rt->pcm_ring || !unit || len == 0u || len > BTC_AAC_UNIT_MAX) {
        return false;
    }
    const int64_t until = esp_timer_get_time() + (int64_t)(timeout_ms > 0 ? timeout_ms : 0) * 1000;
    for (;;) {
        {
            std::lock_guard<std::mutex> pl(rt->pcm_mtx);
            if (!rt->aac_on.load(std::memory_order_acquire) || !rt->src_aac) {
                return false;
            }
            rt->pcm_last_write_us = esp_timer_get_time();
            if (rt->sbc_bytes + 2u + len <= kRingBytes) {
                uint8_t *ring = ring_bytes(rt);
                ring[rt->sbc_w] = (uint8_t)(len & 0xFFu);
                ring[(rt->sbc_w + 1u) % kRingBytes] = (uint8_t)(len >> 8);
                rt->sbc_w = (rt->sbc_w + 2u) % kRingBytes;
                const size_t first = std::min(len, kRingBytes - rt->sbc_w);
                memcpy(&ring[rt->sbc_w], unit, first);
                memcpy(ring, &unit[first], len - first);
                rt->sbc_w = (rt->sbc_w + len) % kRingBytes;
                rt->sbc_bytes += 2u + len;
                rt->pcm_avail += BTC_AAC_UNIT_SAMPLES;
                return true;
            }
        }
        if (esp_timer_get_time() >= until || !rt->acl_up) {
            return false;
        }
        sleep_ms(2u);
    }
}

extern "C" void bt_classic_aac_flush(void)
{
    BtcRuntime *rt = g_rt;
    if (!rt || !rt->initialized) {
        return;
    }
    std::lock_guard<std::mutex> pl(rt->pcm_mtx);
    if (rt->src_aac) {
        ring_clear(rt);
    }
}

extern "C" bool bt_classic_aac_drain(int timeout_ms)
{
    BtcRuntime *rt = g_rt;
    if (!rt || !rt->initialized) {
        return false;
    }
    const int64_t until = esp_timer_get_time() + (int64_t)(timeout_ms > 0 ? timeout_ms : 0) * 1000;
    for (;;) {
        bool empty = false;
        {
            std::lock_guard<std::mutex> pl(rt->pcm_mtx);
            empty = !rt->src_aac || rt->sbc_bytes == 0u;
        }
        if (!rt->acl_up) {
            return false;
        }
        if (empty && s_media_waiting.load(std::memory_order_relaxed) == 0u) {
            return true;
        }
        if (esp_timer_get_time() >= until || rt->status.state != BT_CLASSIC_STREAMING) {
            return false;
        }
        sleep_ms(5u);
    }
}

extern "C" uint32_t bt_classic_aac_link_load_x10(uint32_t avg_bitrate, uint32_t sample_rate)
{
    return btc_aac_link_load_x10(avg_bitrate, sample_rate, BR_DEFAULT_DH3_CAP);
}
#endif /* SOFTBR_WITH_AAC */

/* ---- Local change: the A2DP sink role (btc_host_sink.h) ---- */
extern "C" esp_err_t btc_host_sink_setup(const btc_host_sink_cfg_t *cfg)
{
#if SOFTBR_WITH_SINK
    if (!cfg) {
        return ESP_ERR_INVALID_ARG;
    }
    if (g_rt && g_rt->initialized) {
        return ESP_ERR_INVALID_STATE;
    }
    s_sink      = *cfg;
    s_sink_role = true;
    s_sink_delay.store(cfg->delay_100us, std::memory_order_release);
    return ESP_OK;
#else
    (void)cfg;
    return ESP_ERR_NOT_SUPPORTED;
#endif
}

extern "C" bool btc_host_is_sink(void)
{
    return is_sink();
}

static esp_err_t sink_request(uint16_t req)
{
    BtcRuntime *rt = g_rt;
    if (!is_sink() || !rt || !rt->initialized) {
        return ESP_ERR_INVALID_STATE;
    }
    rt->upper_req.fetch_or(req, std::memory_order_acq_rel);
    xSemaphoreGive(rt->rx_sem);
    return ESP_OK;
}

extern "C" esp_err_t btc_host_sink_key(bt_classic_media_cmd_t key)
{
    if (!is_sink() || !avrcp_up()) {
        return ESP_ERR_INVALID_STATE;
    }
    return cmd_push(s_sink_keys, key) ? sink_request(kReqSinkKey) : ESP_ERR_NO_MEM; /* four wait already */
}

extern "C" esp_err_t btc_host_sink_battery(unsigned level)
{
    if (level > BTC_BATTERY_MAX) {
        return ESP_ERR_INVALID_ARG;
    }
    s_sink_battery.store((uint8_t)level, std::memory_order_release);
    return sink_request(kReqPlayer);
}

extern "C" esp_err_t btc_host_sink_get_track(void)
{
    if (!is_sink() || !avrcp_up()) {
        return ESP_ERR_INVALID_STATE;
    }
    return sink_request(kReqSinkTrack);
}

#if SOFTBR_WITH_BROWSING
extern "C" esp_err_t btc_host_sink_browse(const btc_browse_request_t *r)
{
    const size_t text = r && r->op == BTC_BROWSE_SEARCH && r->text ? strnlen(r->text, BTC_ITEM_TEXT) : 0u;
    if (!r || r->op == BTC_BROWSE_NONE || r->op > BTC_BROWSE_ADD ||
        (r->op == BTC_BROWSE_LIST && (r->count == 0u || r->count - 1u > ~r->first)) ||
        (r->op == BTC_BROWSE_SEARCH && (text == 0u || text == BTC_ITEM_TEXT))) {
        return ESP_ERR_INVALID_ARG;
    }
    if (!is_sink() || !avrcp_up() || s_browse_busy.exchange(true, std::memory_order_acq_rel)) {
        return ESP_ERR_INVALID_STATE;
    }
    s_browse_req = *r;
    if (r->op == BTC_BROWSE_SEARCH) {
        memcpy(s_browse_text, r->text, text + 1u);
        s_browse_req.text = s_browse_text;
    }
    return sink_request(kReqSinkBrowse);
}
#endif

#if SOFTBR_WITH_BROWSING && SOFTBR_WITH_COVER_ART
extern "C" esp_err_t btc_host_sink_picture(uint32_t picture)
{
    if (picture == 0u || picture > BTC_COVER_HANDLES) {
        return ESP_ERR_INVALID_ARG;
    }
    uint32_t none = 0u;
    if (!is_sink() || !s_sink.ops.on_cover || !avrcp_up() || !s_picture.compare_exchange_strong(none, picture)) {
        return ESP_ERR_INVALID_STATE;
    }
    return sink_request(kReqSinkPicture);
}
#endif

extern "C" esp_err_t btc_host_sink_set_delay(uint16_t delay_100us)
{
    const bool changed = s_sink_delay.exchange(delay_100us, std::memory_order_acq_rel) != delay_100us;
    if (is_sink() && g_rt && xTaskGetCurrentTaskHandle() == g_rt->evt_task) {
        /* From on_stream: the upper layer reports this value right after it, once it has the configuration, so it
         * is not asked to report it a second time. */
        g_rt->upper.sink_delay = delay_100us;
        return ESP_OK;
    }
    return changed ? sink_request(kReqSinkDelay) : ESP_OK;
}

#if SOFTBR_WITH_VOICE
/* ---- Local change: the voice role (btc_host_voice.h) ---- */
extern "C" esp_err_t btc_host_voice_setup(const btc_voice_ops_t *ops, uint16_t records)
{
    if (!ops) {
        return ESP_ERR_INVALID_ARG;
    }
    BtcRuntime *rt = g_rt;
    if (s_voice_role) {
        return ESP_ERR_INVALID_STATE;
    }
    if (!rt || !rt->initialized) {
        if (is_sink()) {
            return ESP_ERR_INVALID_STATE; /* its host has not started */
        }
        s_voice      = *ops;
        s_voice_recs = records;
        s_voice_only = true;
        s_voice_role = true;
        return ESP_OK;
    }
    /* next to the music that runs: before a link, whose records and LMP features are what they were at its start */
    if (on_event_task(rt)) {
        return ESP_ERR_INVALID_STATE;
    }
    std::lock_guard<std::mutex> al(rt->api_mtx);
    {
        const ProtoLock pl(rt, pdMS_TO_TICKS(kProtoWaitMs));
        if (!pl.held()) {
            return ESP_ERR_TIMEOUT;
        }
        if (rt->acl_up || s_voice_role) { /* (another task was first) */
            return ESP_ERR_INVALID_STATE;
        }
        s_voice      = *ops;
        s_voice_recs = records;
        s_voice_only = false;
        s_voice_role = true;
        btc_upper_set_voice(&rt->upper, records, false);
        btc_lmp_set_voice(&rt->lmp, true);
    }
#if SOFTBR_WITH_INCOMING && SOFTBR_WITH_EIR
    if ((rt->scan_enable & 1u) != 0u) {
        (void)write_eir(rt); /* found already: now with the calls */
    }
#endif
    return ESP_OK;
}

extern "C" bool btc_host_voice_next_to_music(void)
{
    return is_voice() && !voice_only();
}

extern "C" bool btc_host_voice_music_ready(void)
{
    return voice_only() || (g_rt && g_rt->avdtp_ready_flag);
}

extern "C" void btc_host_voice_up(bool up)
{
    s_voice_up.store(up, std::memory_order_release);
    if (g_rt) {
        xSemaphoreGive(g_rt->setup_sem);
    }
}

extern "C" bool btc_host_is_voice(void)
{
    return is_voice();
}

extern "C" void btc_host_voice_wake(void)
{
    if (is_voice() && g_rt && g_rt->initialized) {
        xSemaphoreGive(g_rt->rx_sem);
    }
}

static bool voice_evt_task(void)
{
    return is_voice() && g_rt && g_rt->initialized && xTaskGetCurrentTaskHandle() == g_rt->evt_task;
}

extern "C" bool btc_host_voice_sdp_query(uint16_t uuid)
{
    return voice_evt_task() && g_rt->acl_up && btc_upper_sdp_query(&g_rt->upper, uuid);
}

extern "C" bool btc_host_voice_rfcomm_open(void)
{
    return voice_evt_task() && g_rt->acl_up && btc_upper_rfcomm_open(&g_rt->upper);
}

extern "C" bool btc_host_voice_rfcomm_send(const uint8_t *p, uint16_t len)
{
    return voice_evt_task() && g_rt->acl_up && btc_upper_rfcomm_send(&g_rt->upper, p, len);
}

extern "C" void btc_host_voice_rfcomm_close(void)
{
    if (voice_evt_task()) {
        btc_upper_rfcomm_close(&g_rt->upper);
    }
}

extern "C" bool btc_host_voice_sync_open(bool esco, uint8_t air_mode)
{
    return btc_host_voice_sync_open2(esco ? BTC_SYNC_EV3 : BTC_SYNC_HV3, air_mode);
}

extern "C" bool btc_host_voice_sync_open2(uint8_t types, uint8_t air_mode)
{
    if (!voice_evt_task() || !g_rt->acl_up || !btc_lmp_sync_open2(&g_rt->lmp, types, air_mode)) {
        return false;
    }
    call_begins(g_rt);
    return true;
}

extern "C" bool btc_host_voice_peer_esco(void)
{
    return !g_rt || !g_rt->lmp.peer_feat_rcvd || g_rt->lmp.peer_feat_esco;
}

extern "C" void btc_host_voice_set_test(const btc_voice_test_t *t)
{
    btc_voice_test_t v = t ? *t : btc_voice_test_t{};
    if (v.echo_bytes > 120u) {
        v.echo_bytes = 120u;
    }
    portENTER_CRITICAL(&s_vtest_spin); /* the event task reads it whole (vtest_get) */
    s_vtest = v;
    portEXIT_CRITICAL(&s_vtest_spin);
    s_vtest_new.store(true, std::memory_order_release);
    btc_host_voice_wake();
}

extern "C" void btc_host_voice_test_counts(btc_voice_test_counts_t *out)
{
    memset(out, 0, sizeof(*out));
    if (!g_rt || !g_rt->initialized) {
        return;
    }
    out->echo_tx    = g_rt->upper.echo_tx;
    out->echo_rx    = g_rt->upper.echo_rx;
    out->echo_bytes = g_rt->upper.echo_rx_bytes;
    out->hop_maps   = s_vtest_maps;
    out->lmp_sco_fallbacks = g_rt->lmp.sync_fallbacks;
    out->lmp_add_fails     = g_rt->lmp.sync_add_fails;
}

extern "C" bool btc_host_voice_sync_close(uint8_t reason)
{
    return voice_evt_task() && btc_lmp_sync_close(&g_rt->lmp, reason);
}

extern "C" bool btc_host_voice_link_up(void)
{
    return g_rt && g_rt->acl_up;
}

extern "C" void btc_host_voice_local_addr(uint8_t out[6])
{
    if (!g_rt || !g_rt->initialized) {
        memset(out, 0, 6u);
        return;
    }
    std::lock_guard<std::mutex> sl(g_rt->state_mtx);
    memcpy(out, g_rt->local_bdaddr, 6u);
}

extern "C" void btc_host_voice_sco_diag(br_sco_diag_t *out)
{
    if (!out) {
        return;
    }
    if (!g_rt || !g_rt->initialized) {
        memset(out, 0, sizeof(*out));
        return;
    }
    portENTER_CRITICAL(&g_rt->rx_spin);
    *out = s_sco_diag;
    portEXIT_CRITICAL(&g_rt->rx_spin);
}

extern "C" bool btc_host_voice_sco_send(const uint8_t *p, uint8_t len)
{
    if (!is_voice() || !g_rt || !g_rt->acl_up || !p || len == 0u || len > 60u) {
        return false;
    }
    uint8_t h4[4 + 60];
    h4[0] = BR_H4_SCO;
    h4[1] = (uint8_t)(BR_SCO_HANDLE & 0xFFu);
    h4[2] = (uint8_t)(BR_SCO_HANDLE >> 8);
    h4[3] = len;
    memcpy(&h4[4], p, len);
    return esp_hosted_cyberdeck_hci_tx(h4, (uint16_t)(4u + len)) == 0;
}
#endif /* SOFTBR_WITH_VOICE */

#endif /* ESP_PLATFORM */
