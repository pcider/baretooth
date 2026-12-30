# Hardware Hacks and Workarounds

BareTooth runs Bluetooth Classic Basic Rate (BR) audio in software ("Soft-BR") on BLE-only ESP32-C3, ESP32-S3, and ESP32-C6 chips. These are the chip, radio, controller, protocol, and memory workarounds it needs for that.

Upstream credit: the vendored Soft-BR link-layer engine (`components/softbr_a2dp/third_party/softbr/br_ll/`), the ESP32-C6 adapter (`components/softbr_a2dp/third_party/softbr/c6/`), and the Classic host (`components/softbr_a2dp/third_party/softbr/p4_bt_classic/`) come from `esp32-p4-c6-le-audio` v0.2.1 (MIT). Each entry states whether it comes from upstream, from local changes in this repository, or from static analysis of controller binaries.

Measures that save CPU time, air time, memory or latency are recorded separately in
[optimisations.md](optimisations.md).

Evidence tags used throughout:
- **hardware measured**: observed directly on real boards or SDR captures.
- **simulator only**: tested in the host-side simulators (`host/sim_c3.c`, `sim_br.c`, `sim_duplex.c`).
- **static analysis only**: read from ROM or static library disassembly (`docs/re/`); needs a hardware probe to confirm.

## Index

- [Radio TX](#radio-tx)
  - [1. In-payload BLE framing with access address 0x55555555](#1-in-payload-ble-framing-with-access-address-0x55555555)
  - [2. Direct-AA TX mode fallback](#2-direct-aa-tx-mode-fallback)
  - [3. Steered BLE CRC-24 preset so ID packets end with the sync word](#3-steered-ble-crc-24-preset-so-id-packets-end-with-the-sync-word)
  - [4. C3/S3 TX uses BLE master connection format 2 instead of DTM format 28](#4-c3s3-tx-uses-ble-master-connection-format-2-instead-of-dtm-format-28)
  - [5. C3/S3 odd 1 MHz channels via live EM frequency-table overwrite](#5-c3s3-odd-1-mhz-channels-via-live-em-frequency-table-overwrite)
  - [6. C3/S3 hardware whitening disabled without re-latching RFTEST_ABORT](#6-c3s3-hardware-whitening-disabled-without-re-latching-rftest_abort)
  - [7. C6 hardware whitening disabled and coexistence priority forced to PTI 15](#7-c6-hardware-whitening-disabled-and-coexistence-priority-forced-to-pti-15)
  - [8. C6 Gaussian filter scaling tried and left off](#8-c6-gaussian-filter-scaling-tried-and-left-off)
  - [9. C6 Classic modulation index trim register pair](#9-c6-classic-modulation-index-trim-register-pair)
  - [10. Factory BLE GFSK deviation accepted by Classic headsets](#10-factory-ble-gfsk-deviation-accepted-by-classic-headsets)
  - [11. C6 TX air time and the RX stamp, measured on air](#11-c6-tx-air-time-and-the-rx-stamp-measured-on-air)
- [Radio RX](#radio-rx)
  - [12. Derived BD_ADDR: two length bytes in the LAP, and BLE access address rules in two windows](#12-derived-bd_addr-two-length-bytes-in-the-lap-and-ble-access-address-rules-in-two-windows)
  - [13. C6 RX packet detection uses zeroed payload bytes instead of RXD_STATUS](#13-c6-rx-packet-detection-uses-zeroed-payload-bytes-instead-of-rxd_status)
  - [14. C6 RX sync search covers full window plus lead with 100 us early open](#14-c6-rx-sync-search-covers-full-window-plus-lead-with-100-us-early-open)
  - [15. C6 RX minimum window floor of 500 us to stop silent TX drops](#15-c6-rx-minimum-window-floor-of-500-us-to-stop-silent-tx-drops)
  - [16. C6 RX length limit gives up at the length byte; used for the peripheral's ID windows](#16-c6-rx-length-limit-gives-up-at-the-length-byte-used-for-the-peripherals-id-windows)
  - [17. RX bit-slip search, sync-word Hamming tolerance, and 64-seed inquiry FHS search](#17-rx-bit-slip-search-sync-word-hamming-tolerance-and-64-seed-inquiry-fhs-search)
  - [18. C3/S3 RX descriptor ring drained via undocumented p_lld_env[216]](#18-c3s3-rx-descriptor-ring-drained-via-undocumented-p_lld_env216)
  - [19. C6 non-stock RX recipes set sch[7] = 255, which is ~16 us not 255 us (open)](#19-c6-non-stock-rx-recipes-set-sch7--255-which-is-16-us-not-255-us-open)
- [Scheduling](#scheduling)
  - [20. C6 single link-time hook on r_ble_lll_sched_pop_executed_sch](#20-c6-single-link-time-hook-on-r_ble_lll_sched_pop_executed_sch)
  - [21. C6 raw type-5 RX items never report completion: timer collection, overrun disable, and slot retirement](#21-c6-raw-type-5-rx-items-never-report-completion-timer-collection-overrun-disable-and-slot-retirement)
  - [22. C6 scheduler queue-walk guard and round-robin slot allocation](#22-c6-scheduler-queue-walk-guard-and-round-robin-slot-allocation)
  - [23. C6 cancel never deletes queued items from the controller](#23-c6-cancel-never-deletes-queued-items-from-the-controller)
  - [24. C6 late-insertion hang guard in radio adapter and engine](#24-c6-late-insertion-hang-guard-in-radio-adapter-and-engine)
  - [25. C6 LE scan and connect exclusion guard while Soft-BR is live](#25-c6-le-scan-and-connect-exclusion-guard-while-soft-br-is-live)
  - [26. C6 BR_INSERT_MIN_US raised to 110 us above the controller's 100 us refusal limit](#26-c6-br_insert_min_us-raised-to-110-us-above-the-controllers-100-us-refusal-limit)
  - [27. C6 scheduler-lead fallback 91 us](#27-c6-scheduler-lead-fallback-91-us)
  - [28. C6 overrun r_ble_phy_disable leaves the scheduler timeline stopped (open)](#28-c6-overrun-r_ble_phy_disable-leaves-the-scheduler-timeline-stopped-open)
  - [29. C3/S3 scheduling through the ROM arbiter instead of direct ET pushes](#29-c3s3-scheduling-through-the-rom-arbiter-instead-of-direct-et-pushes)
  - [30. C3/S3 shared 1 MHz gptimer end-abort, 150 us re-abort loop, and 190 us prefetch gap](#30-c3s3-shared-1-mhz-gptimer-end-abort-150-us-re-abort-loop-and-190-us-prefetch-gap)
  - [31. C3/S3 baseband error filter replaces fatal r_rwble_isr_hw_fixed](#31-c3s3-baseband-error-filter-replaces-fatal-r_rwble_isr_hw_fixed)
  - [32. C3/S3 controller sleep prevention and forced AGC off](#32-c3s3-controller-sleep-prevention-and-forced-agc-off)
  - [33. C3/S3 requires CONFIG_FREERTOS_HZ=1000](#33-c3s3-requires-config_freertos_hz1000)
  - [34. S3 dual-core pinning of engine task and gptimer ISR to the BT controller core](#34-s3-dual-core-pinning-of-engine-task-and-gptimer-isr-to-the-bt-controller-core)
  - [35. C3/S3 28-bit baseband half-slot wrap-safe arithmetic](#35-c3s3-28-bit-baseband-half-slot-wrap-safe-arithmetic)
  - [36. C3/S3 shared ROM dispatch table, EM offsets, and HCI_Reset buffer invalidation](#36-c3s3-shared-rom-dispatch-table-em-offsets-and-hci_reset-buffer-invalidation)
  - [37. Engine pair guard timeout and C3/S3 slot reaper for lost radio reports](#37-engine-pair-guard-timeout-and-c3s3-slot-reaper-for-lost-radio-reports)
  - [118. C3/S3 cancel: wait for waiting scan windows to leave the ROM ring](#118-c3s3-cancel-wait-for-waiting-scan-windows-to-leave-the-rom-ring)
  - [119. C3/S3 late interrupts: a soft reset of the baseband when its scheduler stands still](#119-c3s3-late-interrupts-a-soft-reset-of-the-baseband-when-its-scheduler-stands-still)
- [Paging and inquiry](#paging-and-inquiry)
  - [38. C6 self-test aborts active inquiry on first host command](#38-c6-self-test-aborts-active-inquiry-on-first-host-command)
  - [108. The order of the inquiry frequencies](#108-the-order-of-the-inquiry-frequencies)
  - [109. The window for an extended inquiry response queued with each ID (slow radios)](#109-the-window-for-an-extended-inquiry-response-queued-with-each-id-slow-radios)
- [Connection and ARQ](#connection-and-arq)
  - [39. AFH keeps the same channel for the slave reply after a 3-slot packet](#39-afh-keeps-the-same-channel-for-the-slave-reply-after-a-3-slot-packet)
  - [40. Peer forced to 1-slot replies with rate-limited LMP_max_slot_req rejection](#40-peer-forced-to-1-slot-replies-with-rate-limited-lmp_max_slot_req-rejection)
  - [41. Deferred LMP_max_slot_req 3 and proactive LMP_setup_complete](#41-deferred-lmp_max_slot_req-3-and-proactive-lmp_setup_complete)
  - [42. Retries on refused SSP I/O capability and encryption mode requests](#42-retries-on-refused-ssp-io-capability-and-encryption-mode-requests)
  - [43. Automatic fresh pairing on missing link key and legacy PIN fallback 0000 to 1234](#43-automatic-fresh-pairing-on-missing-link-key-and-legacy-pin-fallback-0000-to-1234)
  - [44. SDP attribute chunking and continuation state for small remote MTUs](#44-sdp-attribute-chunking-and-continuation-state-for-small-remote-mtus)
  - [45. L2CAP AVDTP NO_RESOURCES retry and ERTM rejection to Basic mode](#45-l2cap-avdtp-no_resources-retry-and-ertm-rejection-to-basic-mode)
  - [46. Rejection of unsupported EDR, Role Switch, and Sniff; fixed TX power replies](#46-rejection-of-unsupported-edr-role-switch-and-sniff-fixed-tx-power-replies)
  - [47. Deferred NOCP credit delivery and host 600 ms credit stall recovery](#47-deferred-nocp-credit-delivery-and-host-600-ms-credit-stall-recovery)
- [Encryption](#encryption)
  - [48. Unencrypted fallback decode during E0 encryption start](#48-unencrypted-fallback-decode-during-e0-encryption-start)
- [Peripheral role](#peripheral-role)
  - [49. C3/S3 arbiter cannot meet 625 us peripheral turnaround; direct ET push and modem sync IRQ needed](#49-c3s3-arbiter-cannot-meet-625-us-peripheral-turnaround-direct-et-push-and-modem-sync-irq-needed)
  - [50. C3/S3 CS+0x1a bit 15 is 625 us slots, and the earlier 2.5 ms RX assert was a software abort overwrite (open)](#50-c3s3-cs0x1a-bit-15-is-625-us-slots-and-the-earlier-25-ms-rx-assert-was-a-software-abort-overwrite-open)
  - [51. C3/S3 format 3 T_IFS is fixed at 150 us and unsuitable for Classic peripheral replies (open)](#51-c3s3-format-3-t_ifs-is-fixed-at-150-us-and-unsuitable-for-classic-peripheral-replies-open)
  - [52. Hardware RX length cap behaviour for 1-slot vs 3-slot peripheral windows](#52-hardware-rx-length-cap-behaviour-for-1-slot-vs-3-slot-peripheral-windows)
  - [65. C6 END interrupt from the first hook of the controller's radio interrupt](#65-c6-end-interrupt-from-the-first-hook-of-the-controllers-radio-interrupt)
  - [66. C6 answer items queued without the TX-ready bit and armed from the END interrupt](#66-c6-answer-items-queued-without-the-tx-ready-bit-and-armed-from-the-end-interrupt)
  - [67. C6 answers at another time than queued: the timeline is restarted at the TX item](#67-c6-answers-at-another-time-than-queued-the-timeline-is-restarted-at-the-tx-item)
  - [68. C6 peripheral ID windows end at the length byte; the engine checks 40 sync word bits](#68-c6-peripheral-id-windows-end-at-the-length-byte-the-engine-checks-40-sync-word-bits)
  - [69. C6 peripheral RX items start at their time (word 0 bit 22 clear)](#69-c6-peripheral-rx-items-start-at-their-time-word-0-bit-22-clear)
  - [70. C6 insert limit lowered for the one call of a reply item](#70-c6-insert-limit-lowered-for-the-one-call-of-a-reply-item)
  - [71. C6 pop hook decides with interrupts masked (a queue loop in the controller)](#71-c6-pop-hook-decides-with-interrupts-masked-a-queue-loop-in-the-controller)
  - [72. C6 radio interrupt path kept in RAM](#72-c6-radio-interrupt-path-kept-in-ram)
  - [73. Peripheral lead allows for the time to build the answers](#73-peripheral-lead-allows-for-the-time-to-build-the-answers)
  - [74. C6 peripheral: 3-slot packets through a window one byte on](#74-c6-peripheral-3-slot-packets-through-a-window-one-byte-on)
  - [75. C6 peripheral: the TX-ready bit set from the header, the packet written later](#75-c6-peripheral-the-tx-ready-bit-set-from-the-header-the-packet-written-later)
  - [76. C6 peripheral: the early look, for 1-slot packets in a 3-slot window](#76-c6-peripheral-the-early-look-for-1-slot-packets-in-a-3-slot-window)
  - [77. C6 peripheral: an answer item that is not needed is retired at once](#77-c6-peripheral-an-answer-item-that-is-not-needed-is-retired-at-once)
  - [78. E0 key stream at 1.2 us a byte on the ESP32-C6](#78-e0-key-stream-at-12-us-a-byte-on-the-esp32-c6)
  - [79. C3/S3 central: 3-slot packets through a window one byte on](#79-c3s3-central-3-slot-packets-through-a-window-one-byte-on)
  - [80. C3/S3 receptions aborted when the packet is in, short searches](#80-c3s3-receptions-aborted-when-the-packet-is-in-short-searches)
  - [81. C3/S3 arbiter lead 872 us instead of 1587 (`rwip_prog_delay` = 1)](#81-c3s3-arbiter-lead-872-us-instead-of-1587-rwip_prog_delay--1)
  - [82. Peripheral: the access address at an offset chosen for each central, and the cut](#82-peripheral-the-access-address-at-an-offset-chosen-for-each-central-and-the-cut)
  - [83. Bench builds: a test LAP, and offsets forced on the C6](#83-bench-builds-a-test-lap-and-offsets-forced-on-the-c6)
  - [94. C3/S3 peripheral: answers pushed into the ROM ring at priority 31, from the central's header](#94-c3s3-peripheral-answers-pushed-into-the-rom-ring-at-priority-31-from-the-centrals-header)
  - [95. C3/S3 answers with the access address on sync word bits 0..31, padded to the length byte](#95-c3s3-answers-with-the-access-address-on-sync-word-bits-031-padded-to-the-length-byte)
  - [96. C3/S3 answer items: a receive phase that takes nothing (RXMAXBUF 0, a one-slot event)](#96-c3s3-answer-items-a-receive-phase-that-takes-nothing-rxmaxbuf-0-a-one-slot-event)
  - [97. C3/S3 peripheral windows: receptions outside the window not taken, and the TX path delay](#97-c3s3-peripheral-windows-receptions-outside-the-window-not-taken-and-the-tx-path-delay)
  - [98. C3/S3 ID windows end at the length byte (`RXMAXBUF` 0)](#98-c3s3-id-windows-end-at-the-length-byte-rxmaxbuf-0)
  - [99. Peripheral: the listening grid moved at random after empty windows (radios that skip central slots)](#99-peripheral-the-listening-grid-moved-at-random-after-empty-windows-radios-that-skip-central-slots)
  - [100. C3/S3 answers cancelled through their payload bytes after the pre-fetch](#100-c3s3-answers-cancelled-through-their-payload-bytes-after-the-pre-fetch)
  - [101. C3/S3 the answer item's slot kept out of the pool (3 pairs at most)](#101-c3s3-the-answer-items-slot-kept-out-of-the-pool-3-pairs-at-most)
  - [102. C6 central: the search for an answer counts from the end of the packet before it](#102-c6-central-the-search-for-an-answer-counts-from-the-end-of-the-packet-before-it)
  - [103. C3/S3 peripheral: the per-packet tables stay in RAM](#103-c3s3-peripheral-the-per-packet-tables-stay-in-ram)
  - [104. C3/S3 no constant of an interrupt in flash, checked in the image](#104-c3s3-no-constant-of-an-interrupt-in-flash-checked-in-the-image)
  - [105. C3/S3 peripheral: a NULL alone in the window after our data](#105-c3s3-peripheral-a-null-alone-in-the-window-after-our-data)
  - [110. Peripheral in Sniff mode: the central's clock is learned between meetings](#110-peripheral-in-sniff-mode-the-centrals-clock-is-learned-between-meetings)
  - [111. C6 central: 3-slot answers through a window one byte on, looked at early when it stays empty](#111-c6-central-3-slot-answers-through-a-window-one-byte-on-looked-at-early-when-it-stays-empty)
  - [112. C3/S3 peripheral: no window while an answer of ours can still be on the air at its fetch](#112-c3s3-peripheral-no-window-while-an-answer-of-ours-can-still-be-on-the-air-at-its-fetch)
  - [113. Peripheral: the slot in which the central answers is learned (radios that skip central slots)](#113-peripheral-the-slot-in-which-the-central-answers-is-learned-radios-that-skip-central-slots)
  - [114. C3/S3 peripheral: windows pushed straight into the ROM ring when the scheduler wants more notice](#114-c3s3-peripheral-windows-pushed-straight-into-the-rom-ring-when-the-scheduler-wants-more-notice)
  - [121. C3/S3 central: packets straight into the ROM ring when the scheduler wants more notice](#121-c3s3-central-packets-straight-into-the-rom-ring-when-the-scheduler-wants-more-notice)
  - [115. C3/S3 central: long 1-slot packets, cut off by the baseband itself (Secure Connections)](#115-c3s3-central-long-1-slot-packets-cut-off-by-the-baseband-itself-secure-connections)
  - [116. C6 peripheral: the answer goes out while the packet is still being checked (Secure Connections)](#116-c6-peripheral-the-answer-goes-out-while-the-packet-is-still-being-checked-secure-connections)
  - [117. C3/S3 peripheral: 3-slot packets, derived address and the 165 us abort instant (Secure Connections)](#117-c3s3-peripheral-3-slot-packets-derived-address-and-the-165-us-abort-instant-secure-connections)
  - [125. Peripheral in Sniff mode: every slot of a meeting is listened in](#125-peripheral-in-sniff-mode-every-slot-of-a-meeting-is-listened-in)
- [Voice](#voice)
  - [84. Voice slots first, the ACL in the slot after them (small, time-ordered radio pools)](#84-voice-slots-first-the-acl-in-the-slot-after-them-small-time-ordered-radio-pools)
  - [85. eSCO retransmission in the window without waiting for the report](#85-esco-retransmission-in-the-window-without-waiting-for-the-report)
  - [86. LMP offers HV3 and EV3 only, and counters other eSCO requests](#86-lmp-offers-hv3-and-ev3-only-and-counters-other-esco-requests)
  - [87. EV3 receptions at an offset whose length byte holds 42 bytes](#87-ev3-receptions-at-an-offset-whose-length-byte-holds-42-bytes)
  - [88. C3/S3 central: nothing in the slot after a reception; voice instances given to the ACL](#88-c3s3-central-nothing-in-the-slot-after-a-reception-voice-instances-given-to-the-acl)
  - [89. C6 peripheral: a voice instance the radio has no slot for yet is tried again](#89-c6-peripheral-a-voice-instance-the-radio-has-no-slot-for-yet-is-tried-again)
  - [90. LMP negotiates SCO and eSCO within what the engine takes, SCO after eSCO, a refused link removed](#90-lmp-negotiates-sco-and-esco-within-what-the-engine-takes-sco-after-esco-a-refused-link-removed)
  - [91. Each slot hops on the map in force at its own clock (map changes during a call)](#91-each-slot-hops-on-the-map-in-force-at-its-own-clock-map-changes-during-a-call)
  - [92. The peripheral's second free central slot, and a central that sends its ACL only there (test)](#92-the-peripherals-second-free-central-slot-and-a-central-that-sends-its-acl-only-there-test)
  - [93. C3/S3 central: our voice packet still goes out in an instance given to the ACL](#93-c3s3-central-our-voice-packet-still-goes-out-in-an-instance-given-to-the-acl)
  - [106. eSCO peripheral: silent voice slots shared with the ACL until the central is heard](#106-esco-peripheral-silent-voice-slots-shared-with-the-acl-until-the-central-is-heard)
- [Audio](#audio)
  - [53. Software 40 dB volume attenuation when peer rejects AVRCP SetAbsoluteVolume](#53-software-40-db-volume-attenuation-when-peer-rejects-avrcp-setabsolutevolume)
  - [54. RTP sequence and timestamp advance only when a media packet is accepted](#54-rtp-sequence-and-timestamp-advance-only-when-a-media-packet-is-accepted)
  - [55. Credit-paced USB-Serial-JTAG intake in a2dp_wav](#55-credit-paced-usb-serial-jtag-intake-in-a2dp_wav)
  - [107. Signalling keeps four transmit slots that music does not get](#107-signalling-keeps-four-transmit-slots-that-music-does-not-get)
  - [120. A question about the state must not lift the task that asks](#120-a-question-about-the-state-must-not-lift-the-task-that-asks)
- [Memory](#memory)
  - [56. C6 HP-SRAM allocation from controller global pool with user_blk[20] = 0x02](#56-c6-hp-sram-allocation-from-controller-global-pool-with-user_blk20--0x02)
  - [57. C6 two-crash RTC/NVS safety fuse with 180 s forgiveness](#57-c6-two-crash-rtcnvs-safety-fuse-with-180-s-forgiveness)
  - [58. C6 panic black box with --wrap=esp_panic_handler and ROM printf capture](#58-c6-panic-black-box-with---wrapesp_panic_handler-and-rom-printf-capture)
  - [59. RAM-cached asynchronous NVS bond store](#59-ram-cached-asynchronous-nvs-bond-store)
  - [60. C3/S3 gptimer functions and ISR forced into IRAM](#60-c3s3-gptimer-functions-and-isr-forced-into-iram)
- [Build](#build)
  - [61. C6 build-time libble_app.a symbol weakening and verification](#61-c6-build-time-libble_appa-symbol-weakening-and-verification)
  - [62. ESP-IDF v5.5.5 version guard for binary offsets and hooks](#62-esp-idf-v555-version-guard-for-binary-offsets-and-hooks)
  - [63. C6 controller task stack size, LE sleep, and br_host priority Kconfig requirements](#63-c6-controller-task-stack-size-le-sleep-and-br_host-priority-kconfig-requirements)
  - [64. C3/S3 RAM copy of r_plf_funcs_p for assert-time schedule tracing](#64-c3s3-ram-copy-of-r_plf_funcs_p-for-assert-time-schedule-tracing)
- [Flashing and the USB port](#flashing-and-the-usb-port)
  - [122. Restarting the board from the browser after flashing](#122-restarting-the-board-from-the-browser-after-flashing)
  - [123. Opening the USB port from a browser without restarting the board](#123-opening-the-usb-port-from-a-browser-without-restarting-the-board)
  - [124. Chromium on Linux loses a port that Python has used](#124-chromium-on-linux-loses-a-port-that-python-has-used)

---

## Radio TX

### 1. In-payload BLE framing with access address 0x55555555
- **Chips**: all
- **Origin**: upstream (`esp32-p4-c6-le-audio` v0.2.1, MIT)
- **Problem**: A BLE radio always transmits an 8-bit BLE preamble, a 32-bit access address, an 8-bit header byte, an 8-bit payload length byte, the payload, and a 24-bit BLE CRC. Putting the Classic sync word into the BLE access address fails whenever the byte that falls in `TXD_LEN` (`sw_air[47:40]`) does not equal the remaining packet length.
- **What was done**: `BR_TX_MODE_IN_PAYLOAD` sends an alternating BLE access address (`0x55555555`), `TXD_HDR = 0x55`, `TXD_LEN` = actual payload length, and `TXD_PAYLOAD[0]` = `0x55` (if sync bit 0 is 1) or `0xAA` (if sync bit 0 is 0) so its last 4 bits form the Classic 4-bit preamble. The entire 64-bit Classic sync word, 4-bit trailer, 54-bit FEC1/3 header, and whitened payload sit inside the BLE payload. Transmission starts 60 us early (`lead_us = 60`, plus 4 us Classic preamble = 64 us before sync bit 0) so the Classic access code lands on the target slot anchor.
- **Evidence**: **hardware measured**; streams A2DP audio to commercial devices on C6 (upstream v0.2.1: a speaker and a pair of headphones; here 2026-12-05), C3 (2026-12-09), and S3 (2026-12-09). The runs here were on earlier versions of this code.
- **Where**: `components/softbr_a2dp/third_party/softbr/br_ll/br_air.c` `build()`, `components/softbr_a2dp/third_party/softbr/br_ll/br_platform.h` `br_tx_mode_t`, `br_radio_tx_req_t`
- **Status**: in use (default TX mode)

### 2. Direct-AA TX mode fallback
- **Chips**: all
- **Origin**: upstream (`esp32-p4-c6-le-audio` v0.2.1, MIT)
- **Problem**: Putting the low 32 bits of the Classic sync word into the BLE access address (`BR_TX_MODE_DIRECT_AA`) saves 56 us of BLE overhead, but the radio interprets `sw_air[47:40]` as `TXD_LEN`. If the remaining Classic packet bytes do not equal that fixed byte, the packet is truncated or padded with garbage.
- **What was done**: `build()` checks whether the remaining bytes are as many as that byte says when `BR_TX_MODE_DIRECT_AA` is selected, and falls back to `BR_TX_MODE_IN_PAYLOAD` otherwise (always falling back for 68-bit ID packets).
- **Evidence**: **simulator only** and host unit tests (`test_fast_paths.c`, `test_air.c`). Not used by default on hardware.
- **Where**: `components/softbr_a2dp/third_party/softbr/br_ll/br_air.c` `build()`
- **Status**: off by default (selected only via `BR_VS_SET_KNOBS` or `br_engine_set_tx_knobs`)

### 3. Steered BLE CRC-24 preset so ID packets end with the sync word
- **Chips**: all
- **Origin**: upstream (`esp32-p4-c6-le-audio` v0.2.1, MIT)
- **Problem**: A BLE radio appends a 24-bit CRC after the payload. For a 68-bit Classic ID packet, those 24 extra bits trail the sync word on air. In hardware runs 8 to 12 (2026-11-10), devices in inquiry scan accepted the 24 trailing bits, while page scan tests questioned whether peers rejected them.
- **What was done**: `br_air_build_id_tx(..., ends_with_sync=true)` places only sync word bits 0..39 in `TXD_PAYLOAD[1..5]` (`tx_len = 6`) and runs the BLE CRC-24 shift register (`0x00065B`) backwards (`br_air_ble_crc24_preset`) to find the 24-bit `crc_preset` that forces the modem's appended CRC to equal sync word bits 40..63. Nothing follows the sync word. Both C6 (`ls[9]` low 24 bits) and C3/S3 (`CS` CRC init) load `crc_preset` when `crc_preset_set` is true.
- **Evidence**: **hardware measured**; C6 self-test hardware run 13 (2026-11-10) toggled `ends_with_sync` every two rounds and found it made no difference for the tested speaker (`br_c6_core.c` `st_tick()`). On C3, `docs/c3-baseband-re.md` (2026-12-09) reports decoding all 64 bits of the headphones' sync word at Hamming distance 0 on an SDR, including the 24 steered CRC bits. In the current code, `br_engine_init()` leaves `id_ends_with_sync = false` by default (`br_engine.c` `br_engine_init()`).
- **Where**: `components/softbr_a2dp/third_party/softbr/br_ll/br_air.c` `br_air_build_id_tx()`, `br_air_ble_crc24_preset()`, `br_air_ble_crc24()`, `BLE_CRC24_POLY`, `components/softbr_a2dp/third_party/softbr/c6/main/br_c6_radio.c` `insert_tx_slot()`, `components/softbr_a2dp/port/rwbt/br_c3_radio.c` `setup_tx_slot_locked()`
- **Status**: off by default (enabled only via `BR_VS_SET_KNOBS`, `br_engine_set_tx_knobs`, or C6 self-test rounds)

### 4. C3/S3 TX uses BLE master connection format 2 instead of DTM format 28
- **Chips**: C3, S3
- **Origin**: local change
- **Problem**: With RivieraWaves DTM TX format 28 (`0x1C`), the C3 baseband ignored the Exchange Memory (EM) TX payload buffer. Instead, it transmitted a hardware-generated pattern selected by the low bits of the PDU header byte (`0x00` = PRBS9, `0x05` = all zeros, `0x08` / `0xAA` = `0xAA`), regardless of `RFTESTCNTL.TXPLDSRC` (bit 12) or `INFINITETX`. Page IDs went out with zeros instead of the sync word, and no headset answered. Format 3 put nothing decodable on air.
- **What was done**: `setup_tx_slot_locked()` programs TX items as format 2 (BLE master connection event, `C3_TX_FMT = 2u`), which sends the EM TX buffer byte-for-byte with header and length unchanged. Format 2 automatically enters an RX phase after TX (`irq_type == 2`); the adapter discards any RX descriptors from that phase (`tx_rx_discarded`) and terminates it with the end-abort timer (`duration - 24 + 20 us`). RX items remain DTM format 29.
- **Evidence**: **hardware measured**; a C3 captured on an S3 SDR (2026-12-09) confirmed format 28 hardware patterns and verified format 2 decoded the 16-byte beacon and the headphones' sync word at Hamming distance 0. Immediately enabled both the C3 and an S3 board to page, pair, and stream 30 s audio to commercial headphones with 0 baseband errors (2026-12-09).
- **Where**: `components/softbr_a2dp/port/rwbt/br_c3_radio.c` `C3_TX_FMT`, `c3_frm_cbk()`, `setup_tx_slot_locked()`, `docs/c3-baseband-re.md`
- **Status**: in use

### 5. C3/S3 odd 1 MHz channels via live EM frequency-table overwrite
- **Chips**: C3, S3
- **Origin**: local change
- **Problem**: BLE uses 40 channels spaced every 2 MHz (even MHz offsets 0, 2, ..., 78 from 2402 MHz). At controller startup, `r_rf_em_init` populates the Exchange Memory frequency table `EM_FT` (`EM + 0x0100`) with only even offsets. Bluetooth Classic requires all 79 channels at 1 MHz spacing, including odd MHz offsets.
- **What was done**: Each TX or RX slot in the pool owns a dedicated logical channel index `CH_IDX` in `0..7` (mapping to `EM_FT[1..8]`). Before scheduling, `stage_chan_locked()` writes the raw 1 MHz offset (`0..78`) directly into `EM_FT[ch_idx + 1]` and programs `CS_W_CHMAP2` with `ch_idx`.
- **Evidence**: **hardware measured**; C3 (2026-12-05) transmitted on odd channel 2403 MHz (verified on S3 SDR) and received inquiry packets from C6 Soft-BR on 10 odd frequencies at -33 to -42 dBm RSSI. S3 verified streaming across all 79 channels on 2026-12-09.
- **Where**: `components/softbr_a2dp/port/rwbt/br_c3_radio.c` `set_chan_1mhz()`, `docs/c3-baseband-re.md`
- **Status**: in use

### 6. C3/S3 hardware whitening disabled without re-latching RFTEST_ABORT
- **Chips**: C3, S3
- **Origin**: local change
- **Problem**: BLE hardware whitening uses a different LFSR polynomial and initial state than Classic whitening, so it corrupts Soft-BR packets. On RivieraWaves, writing `BLE_RWBLECNTL` (`0x60031000`) by read-modify-write can accidentally re-write `RFTEST_ABORT` (bit 26) or other write-1-to-trigger bits.
- **What was done**: Before every TX/RX setup, `prepare_ble_regs_locked()` sets bit 14 (`WHIT_DSB`) in `BLE_RWBLECNTL` while masking out bit 26 (`~BLE_RWBLECNTL_ABORT`), and clears `BLE_RFTESTCNTL = 0` (`0x60031140`).
- **Evidence**: **hardware measured**; verified on C3 (2026-12-05, 2026-12-09) and S3 (2026-12-09) during SDR TX captures and live A2DP streaming.
- **Where**: `components/softbr_a2dp/port/rwbt/br_c3_radio.c` `BLE_RWBLECNTL`, `BLE_RWBLECNTL_WHIT_DSB`, `BLE_RWBLECNTL_ABORT`, `prep_baseband_mode_locked()`
- **Status**: in use

### 7. C6 hardware whitening disabled and coexistence priority forced to PTI 15
- **Chips**: C6
- **Origin**: upstream (`esp32-p4-c6-le-audio` v0.2.1, MIT)
- **Problem**: The C6 BLE link state enables hardware BLE whitening by default, which corrupts Soft-BR packets, and low coexistence priority allows Wi-Fi to preempt time-critical Classic slots.
- **What was done**: `setup_common_ls()` leaves bit 28 of `ls[0]` (`whiten_en`) cleared (0) and writes `ls[10] = 0xFF` to set maximum coexistence PTI (15) on every Soft-BR item.
- **Evidence**: **hardware measured**; active on all C6 hardware runs since 2026-11-10.
- **Where**: `components/softbr_a2dp/third_party/softbr/c6/main/br_c6_radio.c` `prep_common_ls()`
- **Status**: in use

### 8. C6 Gaussian filter scaling tried and left off
- **Chips**: C6
- **Origin**: upstream (`esp32-p4-c6-le-audio` v0.2.1, MIT) with local percentage knob
- **Problem**: BLE 1M GFSK uses modulation index `h ~ 0.5` (+-250 kHz deviation), while Classic BR specifies `h = 0.28..0.35` (nominal 0.32, +-160 kHz). Upstream tried scaling the 16 Gaussian TX filter coefficients at `0x600A20E0..EC` by 0.64 (`164/256`) via `br_c6_set_gauss_bt05()`.
- **What was done**: Implemented coefficient scaling (with a local `br_c6_set_gauss_pct` 10..100% knob for sweeps), tested it on hardware, and left it disabled by default (`gauss_bt05 = false`).
- **Evidence**: **hardware measured**; hardware run 22 (2026-11-11) enabled it in alternating 4-round blocks: the paged computer gave 0 ID answers in 12 rounds with scaling on, compared with 10 connections in 11 rounds without it.
- **Where**: `components/softbr_a2dp/third_party/softbr/c6/main/br_c6_radio.c` `BB_GAUSS_1M_BASE`, `s_gauss_orig`, `gauss_save_orig()`, `br_c6_set_gauss_pct()`, `br_c6_get_gauss_pct()`, `br_c6_gauss_regs()`, `br_c6_set_gauss_bt05()`, `components/softbr_a2dp/third_party/softbr/c6/main/br_c6_core.c` `st_tick()`
- **Status**: off by default

### 9. C6 Classic modulation index trim register pair
- **Chips**: C6
- **Origin**: local change (register values from an external ESP32-C6 A2DP project's HackRF measurements, values and idea only)
- **Problem**: The C6 transmits at BLE's modulation index (h about 0.5, about 250 kHz deviation); Classic's is 0.32 (140 to 175 kHz). Scaling the Gaussian taps broke paging (item 8), and the DCO gain (`0x600A043C`) detunes two-point modulation and scales the receiver too.
- **What was done**: `br_c6_set_br_mod(on, filt, trim)` writes two BT baseband TX fields: a signed 4-bit trim in `0x600A200C[11:8]` and a filter byte in `0x600A20EC[31:24]`. Trim -8 with byte `0x40` gives h about 0.33 without touching the receiver. It is written again at every page or inquiry and, since 2026-12-16, before every Classic TX item, because the controller's own TX setup (`bt_bb_v2_tx_set`) writes the trim back to its factory value. `br_c6_br_mod_suspend()` restores the factory values while BLE or LE Audio uses the radio. `examples/a2dp_tone` turns it on with `-DA2DP_TONE_BR_MOD=1`.
- **Evidence**: **hardware measured** with ESP-SDR on a second C6 and `tools/br_sniff.py` (2026-12-16, inquiry IDs of the tone example, 150 captures at 2441 MHz each). Factory h was 0.493 (n 20, sd 0.013). With the trim applied once per page or inquiry, 8 of 19 IDs were at h 0.32 to 0.37 and the rest at 0.47 to 0.50. With the trim written before every TX item as well, 10 of 15 were at 0.32 to 0.37 and the rest were still about 0.49. Carrier offsets (+30 to +47 kHz) are the same in both groups, so it is one transmitter: the controller still rewrites the field between our write and some transmissions. A second run with both boards on another host and closer together gave 31 of 38 at h 0.31 to 0.36 and 7 at 0.49 to 0.51. Not the cause (static reading of the C6 libraries): `bt_bb_v2_tx_set` runs only from `bt_bb_v2_init_cmplx` at PHY init, `phy_reg_check` only prints, `bt_track_tx_power` only tracks power, and modem sleep is off in these builds (`CONFIG_PM_ENABLE` unset). Next: count on the device when the fields differ from ours at each TX insert and at the link-time hook.
- **Where**: `components/softbr_a2dp/third_party/softbr/c6/main/br_c6_radio.c` (`mod_write`, `mod_reapply`, `br_c6_set_br_mod`), `examples/a2dp_tone/main/main.c`
- **Status**: off by default; open: write the fields at the start of each TX item (the link-time hook) so that every packet carries the Classic index, then compare headset PER at 1, 5 and 10 m (docs/related-work.md, item 2)

### 10. Factory BLE GFSK deviation accepted by Classic headsets
- **Chips**: all
- **Origin**: upstream (`esp32-p4-c6-le-audio` v0.2.1, MIT) and local verification on C3/S3
- **Problem**: All three chips run their BLE modems at roughly `h ~ 0.5` (+-250 to +-260 kHz deviation), outside Classic's nominal `h = 0.32` (+-160 kHz).
- **What was done**: Left factory BLE modulation untouched on C6, C3, and S3.
- **Evidence**: **hardware measured**; C3 SDR capture (2026-12-05) measured ~+-260 kHz deviation. Commercial Classic devices accepted factory BLE deviation: on the C6, upstream's speaker, upstream's headphones, and four devices here (one of those also on the C3 and S3).
- **Where**: `docs/c3-baseband-re.md`, `docs/br-sniff.md`
- **Status**: in use

### 11. C6 TX air time and the RX stamp, measured on air
- **Chips**: C6
- **Origin**: static analysis (`docs/re/c6-slave-timing.md`), then hardware probes
- **Problem**: Static analysis put the first TX bit at `sch[11] + 95 us`, 4 us after the adapter's `sch[11] + 91`.
- **What was done**: Probe P1 (2026-12-16): the END latch of every TX item is `sch[12] + 1` with `sch[12] = sch[11] + 91 +
  frame`, for frames of 6 and 39 bytes. On the air (ESP-SDR sniffer, 72 exchanges of a peripheral link), the answers
  started 3.1 us late (sd 0.8 us) when packet start was taken as the RX stamp - 40. The peripheral role instead takes it
  as stamp - 43, which brought the offset to +0.28 us (sd 0.74, -1.2 to +1.7, 136 exchanges). The central role's TX
  times are unchanged.
- **Evidence**: **hardware measured** (`docs/re/c6-slave-timing.md` section 12, P1; `docs/peripheral-role.md`).
- **Where**: `components/softbr_a2dp/third_party/softbr/c6/main/br_c6_radio.c` (`BR_STAMP_US`, `build_tx_item`)
- **Status**: in use

---

## Radio RX

### 12. Derived BD_ADDR: two length bytes in the LAP, and BLE access address rules in two windows
- **Chips**: all (the C6 relies on it)
- **Origin**: upstream (`esp32-p4-c6-le-audio` v0.2.1, MIT); local change 2026-12-16 (the second length byte)
- **Problem**: When receiving a Classic packet on a BLE modem configured with `AA = sw_air[31:0]`, the hardware
  interprets the next two received bytes (`sw_air[39:32]` and `sw_air[47:40]`) as BLE `RXD_HDR` and `RXD_LEN`. With an
  arbitrary BD_ADDR, `sw_air[47:40]` can be too small (truncating 1-slot packets) or too large (holding the receiver
  open for up to 255 bytes = 2040 us), and the low 32 sync bits can fail BLE access-address correlator rules. The C6 as
  peripheral receives the central's packets the same way and needs room for 3-slot ones.
- **What was done**: `br_derive_c6_bdaddr()` sets `LAP[13:6]` (`sw_air[47:40]`) to `46`, enough for a full 1-slot packet.
  Since 2026-12-16 it also sets `LAP[21:14]` (`sw_air[55:48]`, the length byte when the correlator takes sync word bits
  8..39) to 196..203, enough for a full DH3 or DM3 (196 bytes after it) with the answer still in time. Both 32-bit
  windows must pass the access address rules (10..22 bit transitions, runs of at most 6, two transitions in the top 6
  bits). The other 11 LAP bits come from a hash of the whole MAC, so boards of one maker no longer share a LAP (in the
  test, 4000 MACs that differ in the last three bytes give more than 1000 LAPs). The inquiry block `0x9E8B00..3F` has
  another `LAP[21:14]` and is never taken. The addresses of all boards change with this, so bonds made before are
  void; pair again.
- **Evidence**: **hardware measured**: used on all C6, C3, and S3 hardware runs; the second length byte in the C3 to C6
  audio runs of 2026-12-16 (entry 74). Host test: `test_air.c` (both windows, 4000 MACs).
- **Where**: `components/softbr_a2dp/third_party/softbr/br_ll/br_hop.c` (`br_derive_c6_bdaddr`, `br_lap_takes_3slot`), `components/softbr_a2dp/third_party/softbr/br_ll/br_engine.c` `br_engine_init()`
- **2026-12-19**: no longer needed for a peripheral to take 3-slot packets: entry 82 finds a length byte at some
  offset of any central's sync word; our own addresses still give offsets 8 and 0 without a cut.
- **2026-12-26**: in builds with `SOFTBR_WITH_SECURE_CONNECTIONS`, `DERIVED_LONG_MIN` raises the lower end of
  `LAP[21:14]` from 196 to 202 (entry 117), so switching the feature on or off changes the board's Classic address and
  devices paired before must pair again.
- **Status**: in use

### 13. C6 RX packet detection uses zeroed payload bytes instead of RXD_STATUS
- **Chips**: C6
- **Origin**: upstream (`esp32-p4-c6-le-audio` v0.2.1, MIT)
- **Problem**: On C6, the baseband writes `RXD_STATUS` (offset +12) at the end of every RX window even when no packet arrived, leaving a non-zero status and repeating the previous RSSI byte.
- **What was done**: Before scheduling each RX, the adapter zeroes bytes `+16..+35` of the RX descriptor/buffer. On collection, it detects an actual reception by checking `*(uint32_t *)(rx_buf + 28) != 0` (four bytes after the access address).
- **Evidence**: **hardware measured**; hardware run 3 (2026-11-10) observed `RXD_STATUS` rewritten in 6494 of 6494 empty RX windows with the same RSSI byte.
- **Where**: `components/softbr_a2dp/third_party/softbr/c6/main/br_c6_radio.c` `RXD_STATUS`, `RXD_CLEARED_BYTES`, `RXD_HDR`, `RX_STATUS_EMPTY`, `insert_rx_item()`, `br_c6_recycle_cb()`
- **Status**: in use

### 14. C6 RX sync search covers full window plus lead with 100 us early open
- **Chips**: C6
- **Origin**: upstream (`esp32-p4-c6-le-audio` v0.2.1, MIT)
- **Problem**: Two C6 RX timing bugs caused missed answers. First, a narrow 112 us sync search (`sch[7]`) missed packets inside wider windows. Second, `sch[7]` starts counting from `start_tick` (`sch[11]`), not from air-open time, so setting `sch[7] = window_us` lost the scheduler lead (192 us) and truncated 220 us page-answer windows before the peer's reply arrived (~43 us after the slot boundary).
- **What was done**: `br_c6_radio_schedule_rx()` opens RX `BR_RX_EARLY_US = 100 us` before the anchor and sets `sch[7] = 0x000F0000 | ((end_tick - start_tick) + 32)` so the sync search spans the scheduler lead, early open, full window, and 32 us margin.
- **Evidence**: **hardware measured**; hardware run 4 (2026-11-10) heard 0 of 5 60 ms windows with a 112 us search and 48 of 48 with a full-window search. Hardware runs 8 and 9 (2026-11-10) got 0 answers in 44 pages with short search windows while 500 us inquiry windows succeeded.
- **Where**: `components/softbr_a2dp/third_party/softbr/c6/main/br_c6_radio.c` `BR_RX_EARLY_US`, `insert_rx_item()`
- **Status**: in use

### 15. C6 RX minimum window floor of 500 us to stop silent TX drops
- **Chips**: C6
- **Origin**: upstream (`esp32-p4-c6-le-audio` v0.2.1, MIT), with local `allow_short` bypass
- **Problem**: With 220 us page-answer RX windows (1.25 ms pairs, ~0.2 ms gap from RX end to next TX), paging failed completely while inquiry with 500 us RX windows succeeded. Upstream comments note that an external project measured the modem silently dropping a TX set up too soon after an RX window. Static analysis (`docs/re/c6-slave-timing.md`) attributes this to a synced RX running past the next TX trigger and causing the hardware to skip TX (`sch[10]` bit 30).
- **What was done**: `br_c6_radio.c` enforces `BR_RX_MIN_US = 500 us` by default. A local change adds `req->allow_short` so `fast_fhs` / `spec_fhs` can use 250 us page-answer windows (bench 2026-11-27 found windows under 250 us lose answers on C6).
- **Evidence**: **hardware measured** (runs 8 to 13, 2026-11-10: 190 pages with 220 us RX got 0 answers; 500 us floor fixed paging; bench 2026-11-27 confirmed 250 us minimum for `fast_win_us`); root-cause mechanism is **static analysis only** (`docs/re/c6-slave-timing.md`).
- **Where**: `components/softbr_a2dp/third_party/softbr/c6/main/br_c6_radio.c` `BR_RX_MIN_US`, `insert_rx_item()`, `components/softbr_a2dp/third_party/softbr/br_ll/br_engine.c` `br_engine_init()`
- **Status**: in use

### 16. C6 RX length limit gives up at the length byte; used for the peripheral's ID windows
- **Chips**: C6
- **Origin**: upstream (`esp32-p4-c6-le-audio` v0.2.1, MIT); explained by a hardware probe (2026-12-16)
- **Problem**: A paged peer's ID reply uses a sync word whose byte `sw[47:40]` (the modem's length byte) can ask for up to
  255 bytes, which keeps the receiver on long after the ID. Capping `ls[2][27:20]` at 4 was tried and gave "1 byte".
- **What was done**: Probe P13: when the length byte is above the limit, the modem gives up right after it (END = stamp
  + 17, the first byte kept, the length reads 0); it never cuts a packet off. The limit therefore stays off for the
  central's windows (`s_id_rx_limit = false`, 2300 us overrun limit), while the peripheral's ID windows use a limit of 1
  on purpose. The ID is then known 57 us after its start, and the engine checks 40 sync word bits (`br_slave.c`,
  `sl_sync_ok`).
- **Evidence**: **hardware measured**: run 6 and 15 (2026-11-10); probe P13 (2026-12-16), limits 1 to 40 against IDs
  whose length byte is 44, 6 of 6 each.
- **Where**: `components/softbr_a2dp/third_party/softbr/c6/main/br_c6_radio.c` (`BR_RX_ID_MAX_LEN`, `BR_RX_REPLY_ID_LEN`), `docs/re/c6-slave-timing.md` section 12
- **Status**: cap off for the central; limit 1 in use for peripheral ID windows

### 17. RX bit-slip search, sync-word Hamming tolerance, and 64-seed inquiry FHS search
- **Chips**: all
- **Origin**: upstream (`esp32-p4-c6-le-audio` v0.2.1, MIT)
- **Problem**: BLE radios correlate only the low 32 bits of the Classic sync word and can slip by 1 to 3 bits relative to the expected byte boundary. During inquiry, the remote peer's clock is unknown, so its FHS whitening seed (`CLK[6:1]`, 64 possibilities) is unknown.
- **What was done**: `br_air_extract_rx()` searches bit offsets `-3..+3`, checks the upper 32 bits of the sync word with Hamming tolerance `<= 3` bit errors for packets (`<= 2` for ID packets), and for inquiry FHS tries all 64 whitening seeds until both HEC and CRC-16 pass.
- **Evidence**: **hardware measured** (active on every C6, C3, and S3 connection and inquiry) and verified in host unit tests (`test_air.c`, `test_fast_paths.c`).
- **Where**: `components/softbr_a2dp/third_party/softbr/br_ll/br_air.c` `extract()`, `take_packet()`, `take_fhs()`
- **Status**: in use

### 18. C3/S3 RX descriptor ring drained via undocumented p_lld_env[216]
- **Chips**: C3, S3
- **Origin**: local change
- **Problem**: RivieraWaves ROM does not expose a public API to retrieve raw received BLE payloads from DTM format 29 RX windows without running the full BLE HCI test layer.
- **What was done**: On RX end-of-frame (`eof_cb`), `drain_rx_descs_locked()` calls `r_lld_rxdesc_check(0)` in a loop and reads the current RX descriptor index from `((uint8_t *)r_lld_env)[216]` (`rxdesc_index`). For each descriptor, it maps the EM RX descriptor (`EM + 0x052C + idx * 16`) and buffer (`EM + rxdataptr`), extracts `rx_hdr`, `rx_len`, payload bytes, and RSSI (converted via `r_rf_rssi_convert`), and frees the descriptor via `r_lld_rxdesc_free()`.
- **Evidence**: **hardware measured**; verified on C3 (2026-12-05, 2026-12-09) and S3 (2026-12-09). Offset `216` confirmed identical in ESP-IDF v5.5.5 ROM for C3 and S3 (`docs/s3-rwbt-map.md`).
- **Where**: `components/softbr_a2dp/port/rwbt/br_c3_radio.c` `drain_rx_descs_isr()`, `docs/c3-baseband-re.md`, `docs/s3-rwbt-map.md`
- **Status**: in use

### 19. C6 non-stock RX recipes set sch[7] = 255, which is ~16 us not 255 us (open)
- **Chips**: C6
- **Origin**: static analysis (`docs/re/c6-slave-timing.md`)
- **Problem**: In `br_c6_radio.c` `insert_rx_item()`, experimental RX recipes 1 to 3 write `s->sch[7] = 255u` assuming microseconds. Disassembly shows the upper half-word of `sch[7]` is a 16 MHz divider: `0x000F0000 | N` means `N` us (16 cycles per count), so `255` with upper half-word 0 is only 255 cycles at 16 MHz (~16 us).
- **What was done**: Documented in `docs/re/c6-slave-timing.md`; recipes 1 to 3 are not used by default (`BR_RX_RECIPE_STOCK = 0` uses `0x000F0000 | win`).
- **Evidence**: **static analysis only** (`docs/re/c6-slave-timing.md`).
- **Where**: `components/softbr_a2dp/third_party/softbr/c6/main/br_c6_radio.c` `insert_rx_item()`, `docs/re/c6-slave-timing.md`
- **Measured 2026-12-16**: `0x000F0000 | N` is N us: empty RX windows of the stock recipe ended N us after their search started (36 of 36, probe P8). The non-stock recipes were not probed.
- **Status**: open / needs a probe (non-default recipes only)

---

## Scheduling

### 20. C6 single link-time hook on r_ble_lll_sched_pop_executed_sch
- **Chips**: C6
- **Origin**: upstream (`esp32-p4-c6-le-audio` v0.2.1, MIT); locally reduced from 9 hooks (8 CIS + 1 Soft-BR) to 1
- **Problem**: When the C6 BLE baseband finishes a Soft-BR item (block type 5) while its state register still points to it, `r_ble_lll_sched_pop_executed_sch()` tries to copy it into a spare block (type 0), hitting a fatal closed-source assert: `BLE assert: line 912 in function r_ble_lll_mmgmt_block_copy, param: 0x0, 0x5` (captured in black box, 2026-11-12).
- **What was done**: `r_ble_lll_sched_pop_executed_sch` is weakened in a build-time copy of `libble_app.a` and wrapped in `br_c6_radio.c`. When the active item belongs to Soft-BR (`own_sch()`), the wrapper clears `BR_HW_SCH_STATE`, marks the slot `parked`, and skips calling the original pop function. That flag lets `br_c6_radio_service()` collect RX immediately instead of waiting for a pop and missing page answers, as happened in v1.5.3.
- **Evidence**: **hardware measured**; black-box panic record (2026-11-12) identified the assert; v1.5.3 trace (`0xCD`) counted ~120 passes/s during paging before the `parked` fix. All C6 streaming runs since depend on this hook.
- **Where**: `components/softbr_a2dp/third_party/softbr/c6/main/br_c6_radio.c` `r_ble_lll_sched_pop_executed_sch()`, `br_c6_radio_pop_held()`, `components/softbr_a2dp/port/esp32c6/cmake/ble_hooks.txt`
- **Status**: in use

### 21. C6 raw type-5 RX items never report completion: timer collection, overrun disable, and slot retirement
- **Chips**: C6
- **Origin**: upstream (`esp32-p4-c6-le-audio` v0.2.1, MIT)
- **Problem**: On the first C6 hardware run (2026-11-10), TX slots recycled cleanly via callback, but raw type-5 RX slots never reported completion. Static analysis (`docs/re/c6-slave-timing.md`) explains why: bit 22 open-ended RX stays the hardware's current item, and `sch[6] |= 0x18000000` masks `rxcnt`/`txcnt` interrupts.
- **What was done**: `br_c6_radio_schedule_rx()` arms an `esp_timer` (`s_rx_timer`) for `end_tick + 40 us` to kick `br_c6_radio_service()` in the LL task (also called on every LL kick). `collect_rx_slot()` checks `BR_HW_SCH_STATE` (`0x600A1900`): if the hardware still holds the slot past its end time plus grace (600 us normal, 2300 us ID), it calls `r_ble_phy_disable()`; if still held, it permanently retires that slot (`allocated = false`) rather than corrupting the queue.
- **Evidence**: **hardware measured** (first run 2026-11-10, and all subsequent C6 runs); register-level cause is **static analysis only** (`docs/re/c6-slave-timing.md`).
- **Where**: `components/softbr_a2dp/third_party/softbr/c6/main/br_c6_radio.c` `br_c6_radio_service()`, `rearm_rx_timer()`, `collect_rx_slot()`, `br_c6_st_stuck()`, `components/softbr_a2dp/third_party/softbr/c6/main/br_c6_core.c` `s_rx_timer`, `rx_timer_cb()`, `br_c6_rx_timer_arm()`
- **Measured 2026-12-16**: an RX item with word 0 bit 22 (as these are built) listens as soon as it is loaded, not at its word 2, and its search counts from there. The peripheral role's items clear the bit and report their end through the END interrupt (entries 65 and 69).
- **Status**: in use (see item 28 for open restart issue after `r_ble_phy_disable`)

### 22. C6 scheduler queue-walk guard and round-robin slot allocation
- **Chips**: C6
- **Origin**: upstream (`esp32-p4-c6-le-audio` v0.2.1, MIT)
- **Problem**: Reusing a Soft-BR slot while its `sch` node is still linked in the controller's scheduler queue creates a linked-list cycle. In the fifth hardware run (2026-11-10), this caused three interrupt watchdog resets inside `r_ble_lll_sched_check_remaining_entries`.
- **What was done**: `controller_links()` walks the controller's intrusive list at `ble_lll_sched_env_p + 4` (bounded by `BR_QUEUE_MAX = 24`) under interrupt mask before reusing or collecting any slot. `alloc_slot()` advances round-robin through the 8 slots instead of always picking slot 0.
- **Evidence**: **hardware measured**; hardware run 5 (2026-11-10), 3 interrupt WDT resets eliminated.
- **Where**: `components/softbr_a2dp/third_party/softbr/c6/main/br_c6_radio.c` `controller_links()`, `acquire_free_slot()`, `br_c6_radio_service()`
- **Status**: in use

### 23. C6 cancel never deletes queued items from the controller
- **Chips**: C6
- **Origin**: upstream (`esp32-p4-c6-le-audio` v0.2.1, MIT)
- **Problem**: Calling `r_ble_lll_sched_delete_by_sm_num_and_type()` on in-flight Soft-BR items hung the LL task in an infinite queue walk until the task watchdog tripped.
- **What was done**: `br_c6_radio_cancel_all()` marks all active slots `cancelled = true` and leaves them to drain naturally through the hardware; their callbacks and collected RX data are ignored.
- **Evidence**: **hardware measured**; regular image on upstream's board (2026-11-12), hang record `0xFC30/0x09` (`cancel_slot <- br_c6_cancel_all <- teardown_link_to_idle`).
- **Where**: `components/softbr_a2dp/third_party/softbr/c6/main/br_c6_radio.c` `br_c6_cancel_all()`
- **Status**: in use

### 24. C6 late-insertion hang guard in radio adapter and engine
- **Chips**: C6 (engine guard runs on all)
- **Origin**: upstream (`esp32-p4-c6-le-audio` v0.2.1, MIT)
- **Problem**: Handing the C6 scheduler an item whose `start_tick` is already in the past hangs the chip in `r_ble_lll_sched_check_remaining_entries`. In the second sound trial (2026-11-10), building the first encrypted 3-slot packet took ~1.5 ms, causing it to miss its slot and hang the C6.
- **What was done**: `br_c6_radio.c` refuses to insert any item with less than `BR_INSERT_MIN_US` margin before `start_tick`. In `br_engine.c`, `pair_built_in_time()` checks the clock right after building a pair, drops late pairs before calling the radio, and raises the adaptive `build_allow_us` margin so the next pair targets a later slot.
- **Evidence**: **hardware measured**; sound trial 2 (2026-11-10) and dedicated reproducer in hardware run 20 (2026-11-11): 100 us late and 500 us late survived, while 1000 us late hung the C6 within ~8 s. Also covered by host test `test_engine.c` `test_a_pair_built_too_late_is_not_handed_over()`.
- **Where**: `components/softbr_a2dp/third_party/softbr/br_ll/br_engine.c` `pair_built_in_time()`, `components/softbr_a2dp/third_party/softbr/c6/main/br_c6_radio.c` `BR_INSERT_MIN_US`, `starts_too_soon()`, `insert_tx_slot()`, `insert_rx_item()`
- **Status**: in use (see item 26 for open threshold mismatch)

### 25. C6 LE scan and connect exclusion guard while Soft-BR is live
- **Chips**: C6
- **Origin**: upstream (`esp32-p4-c6-le-audio` v0.2.1, MIT)
- **Problem**: Running BLE scanning or BLE connection initiation at the same time as Soft-BR inquiry or probes repeatedly caused interrupt watchdog resets inside the C6 scheduler queue walk.
- **What was done**: `le_guard_h2c()` intercepts host LE scan and LE create-connection commands while Soft-BR is active (`!br_engine_is_idle()`) and rejects them immediately with `Command Disallowed (0x0C)`.
- **Evidence**: **hardware measured**; hardware runs 3 to 6 and 9 (2026-11-10), 6+ interrupt watchdog resets whenever LE scan/reconnect overlapped Soft-BR.
- **Where**: `components/softbr_a2dp/third_party/softbr/c6/main/br_c6_core.c` `le_guard_h2c()`, `le_guard_c2h()`
- **Status**: in use

### 26. C6 BR_INSERT_MIN_US raised to 110 us above the controller's 100 us refusal limit
- **Chips**: C6
- **Origin**: static analysis (`docs/re/c6-slave-timing.md`), then hardware probe P1
- **Problem**: `br_c6_radio.c` checked `BR_INSERT_MIN_US = 40 us`, but the controller refuses an item whose start is
  `priv_config_opts+44` (100 us) ahead or less.
- **What was done**: Probe P1 (2026-12-16): 0 of 24 items 20 to 80 us ahead taken, 24 of 24 from 120 us on. The limit is
  now 110 us. The peripheral role's own items lower the controller's limit for the one call instead (entry 70).
- **Evidence**: **hardware measured** (`docs/re/c6-slave-timing.md` section 12, P1).
- **Where**: `components/softbr_a2dp/third_party/softbr/c6/main/br_c6_radio.c` (`BR_INSERT_MIN_US`)
- **Status**: in use

### 27. C6 scheduler-lead fallback 91 us
- **Chips**: C6
- **Origin**: static analysis (`docs/re/c6-slave-timing.md`)
- **Problem**: When `ble_lll_sched_env_p` is not yet readable, `sched_lead_us()` fell back to 192 us; the controller's
  lead is 91 us (41 us TX ramp + 50 us padding).
- **What was done**: The fallback is 91. The environment byte reads 91 on hardware (probe, 2026-12-16).
- **Evidence**: **hardware measured** (probe stats command).
- **Where**: `components/softbr_a2dp/third_party/softbr/c6/main/br_c6_radio.c` (`sched_lead_us`)
- **Status**: in use

### 28. C6 overrun r_ble_phy_disable leaves the scheduler timeline stopped (open)
- **Chips**: C6
- **Origin**: static analysis (`docs/re/c6-slave-timing.md`)
- **Problem**: When an RX slot overruns, `collect_rx_slot()` calls `r_ble_phy_disable()` to stop the radio, but never reloads `0x600A18FC` with the next item or calls `r_ble_lll_sched_run()`. Static analysis indicates the hardware timeline and INT0/INT1 remain stalled until another event kicks the scheduler.
- **What was done**: Documented for verification in probe P12; not yet changed in `br_c6_radio.c`.
- **Evidence**: **static analysis only** (`docs/re/c6-slave-timing.md`).
- **Where**: `components/softbr_a2dp/third_party/softbr/c6/main/br_c6_radio.c` `collect_rx_slot()`, `docs/re/c6-slave-timing.md`
- **Measured 2026-12-16**: probe P12: `r_ble_phy_disable()` and a restart (`0x600A18FC`, `r_ble_lll_sched_run()`) from the radio interrupt run the next item in time. The peripheral role restarts the queue after its own disable (`reply_service`); the central's `collect_rx_slot()` still does not.
- **Status**: open for the central role

### 29. C3/S3 scheduling through the ROM arbiter instead of direct ET pushes
- **Chips**: C3, S3
- **Origin**: local change
- **Problem**: Pushing Exchange Table (ET) entries directly from a task (`r_sch_prog_push`) caused the baseband to skip nearly every live item after the first 1 or 2, regardless of lead time or `hus`. Moving to the ROM arbiter (`r_sch_arb_insert` / `r_sch_arb_remove`) exposed four strict ROM asserts:
  1. Earliest accepted start is `now + rwip_prog_delay hs + 500 us` (1437.5 us at default `rwip_prog_delay = 3`).
  2. `duration_hus < 625` trips `sch_arb.c:517` (C3 crash-looped on a 304 hus TX, 2026-12-05).
  3. `time_hus > 624` trips `sch_arb.c:518`.
  4. Inserting an already-listed element trips `sch_arb.c:602` (C3 crash-looped, 2026-12-05).
  5. Two consecutive pushes with identical `time_hs` trip `sch_prog.c:555`.
- **What was done**: `br_c3_radio.c` schedules every Soft-BR TX and RX through `r_sch_arb_insert()` with minimum lead `1437 + 150 = 1587 us`, clamps `duration_hus >= 625` and `time_hus <= 624`, unconditionally calls `r_sch_arb_remove(elt, false)` before every insert, and bumps `time_hs` by 1 if it matches the previous push.
- **Evidence**: **hardware measured**; C3 (2026-12-05) hit and resolved each assert on hardware, reaching 20/20 TX and 20/20 RX with 0 errors. The skipped direct pushes ran at priority 0, which the baseband always skips; at priority 31 a direct push 220 us or more ahead runs (2026-12-22, `docs/re/c3-slave-timing.md` 11). The peripheral uses this for its answers (entry 94) and for windows that are short of time (entry 114).
- **Where**: `components/softbr_a2dp/port/rwbt/br_c3_radio.c` `c3_arb_elt_t`, `push_et()`, `arb_start_cb()`, `arb_cancel_cb()`, `arb_done()`, `arb_insert()`, `docs/c3-baseband-re.md`
- **Status**: in use

### 30. C3/S3 shared 1 MHz gptimer end-abort, 150 us re-abort loop, and 190 us prefetch gap
- **Chips**: C3, S3
- **Origin**: local change
- **Problem**: RivieraWaves format 29 (RX) and format 2's trailing RX phase stay on air indefinitely until `BLE_RWBLECNTL` bit 26 (`RFTEST_ABORT`) is set. Four failure modes appeared on hardware:
  1. Setting bit 26 while idle aborts the *next* scheduled item.
  2. With >= 2 pairs in flight, an item that started late missed its one-shot abort and stalled the ROM `sch_prog_env` ring until `sch_prog.c:563` or `560` asserted (C3, 2026-12-05, 3 pairs).
  3. Clearing the abort timer on cancel/reap left an already-pushed RX on air forever, causing `EVT_SCHDL_ENTRY_ERROR` (C3, 2026-12-09).
  4. The baseband prefetches the next ET ~150 us before its start; aborting a 456 us speculative FHS only 104 us before the following RX raised `ERRORTYPESTAT` bit 4 (`EVT_SCHDL_APFM_ERROR`) (C3, 2026-12-09).
- **What was done**: A single 1 MHz `gptimer` drives all end-aborts. `end_tmr_cb()` inspects the ROM ring (`et_status_of()`), only sets `RFTEST_ABORT` when the item's ET status is active (`1`, `2`, or `7`), and re-arms every 150 us (up to 30 ms) until it clears. Cancel/reap calls `drop_slot_keep_abort()` so the timer stays armed and the slot stays locked until it leaves the ROM ring. To protect prefetch, `c3_tx_end_off_us()` aborts non-steered TX right after the last Classic bit (`duration - 24 + 20 us`), and `rx_prefetch_shift()` delays the following RX start by up to 50 us (`C3_RX_EARLY_US = 80` down to `C3_RX_EARLY_MIN_US = 30`) to maintain `C3_PREFETCH_GAP_US = 190 us`.
- **Evidence**: **hardware measured**; C3 (2026-12-05 and 2026-12-09) and S3 (2026-12-09): 2 pairs ran with 0 baseband errors during paging and 30 s A2DP streaming.
- **Where**: `components/softbr_a2dp/port/rwbt/br_c3_radio.c` `C3_RX_EARLY_US`, `C3_TX_END_MARGIN_US`, `C3_PREFETCH_GAP_US`, `C3_RX_EARLY_MIN_US`, `end_tmr_cb()`, `et_status_of()`, `drop_slot_keep_abort()`, `c3_tx_end_off_us()`, `rx_prefetch_shift()`, `c3_sched_tx_rx()`, `docs/c3-baseband-re.md`
- **Status**: in use

### 31. C3/S3 baseband error filter replaces fatal r_rwble_isr_hw_fixed
- **Chips**: C3, S3
- **Origin**: local change
- **Problem**: The ROM's `r_rwble_isr_hw_fixed` asserts `rwble.c:513` and reboots on any `BLE_ERRORTYPESTAT` bit other than `0x20000` or `0x400001` (such as `0x400020`, `EVT_SCHDL_ENTRY_ERROR`).
- **What was done**: `br_c3_radio_init()` replaces `r_ip_funcs_p[0x90c / 4]` with `err_filter()`, which clears `BLE_ERRORTYPESTAT`, records the ORed error bits and error count in diagnostics, and returns without asserting.
- **Evidence**: **hardware measured**; verified on C3 (2026-12-05, 2026-12-09) and S3 (2026-12-09).
- **Where**: `components/softbr_a2dp/port/rwbt/br_c3_radio.c` `IP_SLOT_ISR_HW_FIXED`, `err_filter()`, `br_c3_radio_init()`, `docs/c3-baseband-re.md`
- **Status**: in use

### 32. C3/S3 controller sleep prevention and forced AGC off
- **Chips**: C3, S3
- **Origin**: local change
- **Problem**: Allowing the RivieraWaves controller to enter baseband sleep stops the 312.5 us baseband clock and breaks scheduled Soft-BR slots; automatic gain control changes during raw RX windows can disturb reception (reason for AGC off not further recorded beyond matching ROM DTM setup).
- **What was done**: `br_c3_radio_init()` calls the ROM dispatch slots `MOD_SLOT_PREVENT_SLEEP(0x0200)` and `MOD_SLOT_FORCE_AGC(false)`.
- **Evidence**: **hardware measured**; active on all C3 and S3 runs.
- **Where**: `components/softbr_a2dp/port/rwbt/br_c3_radio.c` `br_c3_radio_init()`
- **Status**: in use

### 33. C3/S3 requires CONFIG_FREERTOS_HZ=1000
- **Chips**: C3, S3
- **Origin**: local change
- **Problem**: At the ESP-IDF default `CONFIG_FREERTOS_HZ=100` (10 ms tick), `pdMS_TO_TICKS(2..4)` evaluated to `0`, causing immediate element reuse and abort races in the C3/S3 radio port.
- **What was done**: Set `CONFIG_FREERTOS_HZ=1000` in all example `sdkconfig.defaults` and documented it as a requirement in `components/softbr_a2dp/docs/integration.md`.
- **Evidence**: **hardware measured**; C3 (2026-12-05) moved from immediate reuse/abort failures at 100 Hz to 20/20 TX and 20/20 RX with 0 errors at 1000 Hz.
- **Where**: `examples/a2dp_tone/sdkconfig.defaults`, `examples/a2dp_wav/sdkconfig.defaults`, `docs/c3-baseband-re.md`, `components/softbr_a2dp/docs/integration.md`
- **Status**: in use

### 34. S3 dual-core pinning of engine task and gptimer ISR to the BT controller core
- **Chips**: S3
- **Origin**: local change
- **Problem**: Unlike single-core C3, ESP32-S3 has two CPU cores. Running the `softbr_rw` task or the `gptimer` end-abort ISR on the other core from the BT controller creates ISR-vs-task races on `s_pool`, `s_item_running`, and Exchange Memory, and risks AB-BA deadlocks with the controller's `global_int_mux` because `portENTER_CRITICAL` only masks interrupts on the local core.
- **What was done**: `softbr_port_rw.c` pins `softbr_rw` to `CONFIG_BT_CTRL_PINNED_TO_CORE` and runs `br_c3_radio_init()` (which registers the `gptimer` ISR) inside that task so the timer interrupt is bound to the same core.
- **Evidence**: **hardware measured**; an S3 board streamed 30 s audio to commercial headphones with 0 baseband errors (2026-12-09).
- **Where**: `components/softbr_a2dp/port/rwbt/softbr_port_rw.c` `eng_task()`, `softbr_port_start()`, `docs/s3-rwbt-map.md`
- **Status**: in use

### 35. C3/S3 28-bit baseband half-slot wrap-safe arithmetic
- **Chips**: C3, S3
- **Origin**: local change
- **Problem**: The RivieraWaves baseband half-slot counter `hs` wraps every `2^28` half-slots (~23.3 hours at 312.5 us per half-slot). Converting `(hs, hus)` to a truncated 32-bit microsecond value breaks subtraction across the wrap boundary.
- **What was done**: `br_bb_time.h` provides `br_bb_diff_us()` (signed 28-bit wrap-safe difference) and `br_bb_add_us()` (modulo `2^28` half-slot addition with `hus` in `0..624`).
- **Evidence**: **host test only** (`host/test_bb_time.c`, run with ASan/UBSan across boundary and wrap cases) plus active use on C3 and S3 hardware.
- **Where**: `components/softbr_a2dp/port/rwbt/br_bb_time.h` `br_bb_diff_us()`, `br_bb_add_us()`, `host/test_bb_time.c` `check_diff()`, `main()`
- **Status**: in use

### 36. C3/S3 shared ROM dispatch table, EM offsets, and HCI_Reset buffer invalidation
- **Chips**: C3, S3
- **Origin**: local change
- **Problem**: `br_c3_radio.c` calls 13 internal ROM dispatch slots (`r_ip_funcs_p`, `r_modules_funcs_p`), reads baseband registers at `0x60031000`, and accesses undocumented RAM/EM offsets (`p_lld_env[216]`, `sch_prog_env[256..258]`, `sch_arb_env[0,2,3]`, `EM_FT`, `EM_CS`, `EM_TXDESC`, `EM_RXDESC`). In addition, sending `HCI_Reset` to the BLE controller frees or invalidates the EM TX buffers allocated by `r_ble_util_buf_acl_tx_alloc()`.
- **What was done**: Verified all 13 ROM dispatch slots, register addresses, and struct offsets match identically between C3 and S3 in ESP-IDF v5.5.5 (`docs/s3-rwbt-map.md`), and kept the BLE controller free of `HCI_Reset` after `br_c3_radio_init()` allocates EM buffers.
- **Evidence**: **static analysis only** for the full map (`docs/s3-rwbt-map.md`), followed by **hardware measured** streaming on both C3 and S3 (2026-12-09).
- **Where**: `docs/s3-rwbt-map.md`, `components/softbr_a2dp/port/rwbt/br_c3_radio.c` `br_c3_radio_tx_diag()`
- **Status**: in use (ESP-IDF v5.5.5 only)

### 37. Engine pair guard timeout and C3/S3 slot reaper for lost radio reports
- **Chips**: all (guard); C3, S3 (slot reaper)
- **Origin**: upstream (`esp32-p4-c6-le-audio` v0.2.1, MIT) for engine guard; local change for C3/S3 reaper
- **Problem**: If the radio layer never reports completion of a TX/RX pair (as happened on the first C6 run, 2026-11-10, or if a RivieraWaves event is dropped), `br_engine` stalls permanently waiting for the in-flight pair.
- **What was done**: `br_engine.c` arms a guard timer (`BR_PAIR_GUARD_US = 2500 us` after the pair's RX end) that tears down the stuck pair and resumes scheduling. On C3/S3, `br_c3_radio_poll()` also reaps any active pool slot whose `deadline` (`rx_end + 3000 us`) has passed, calling `drop_slot_keep_abort()` and synthesizing a no-RX completion to the engine.
- **Evidence**: **hardware measured** (C6 first run, 2026-11-10) and **host test** (`test_engine.c` `main()`).
- **Where**: `components/softbr_a2dp/third_party/softbr/br_ll/br_engine.c` `BR_PAIR_GUARD_US`, `queue_pair()`, `br_engine_on_timer()`, `components/softbr_a2dp/port/rwbt/br_c3_radio.c` `reap_expired_slots_locked()`
- **Status**: in use

### 118. C3/S3 cancel: wait for waiting scan windows to leave the ROM ring
- **Chips**: C3, S3 (measured on the C3)
- **Origin**: local change (2026-12-26; the bug is in all versions since 0.2.0)
- **Problem**: A C3 or S3 that is discoverable or connectable and calls a device (connect, search or name request)
  stopped with `BLE assert sch_prog.c 563` and restarted when the call began in the 0.3 ms between the queueing of a
  scan window and its start. A board that only calls had the same stop when its second call began right after a first
  one that nobody had answered. An abort (`RFTEST_ABORT`) ends only what is on the air, so the waiting window still ran
  afterwards for up to 2.9 ms. The baseband read the first packet of the call 150 us before its start while that window
  was on the air, so the new entry never started, the controller's ring stood still and overflowed.
- **What was done**: `c3_cancel_all` checks whether an entry in the ROM ring still waits to start (`ring_waits`, ET
  status below 2). `find_free_slot_locked` then refuses new items until the ring is empty (`left_in_ring_locked`,
  `sch_prog_env[258] == 0`, 10 ms at most via `C3_LEFT_MAX_US`), and the engine asks again 1.25 ms later (`queue_pair`).
  Under `CONFIG_SOFTBR_RW_PROG_TRACE`, `end_tmr_cb` now also dumps the ring trace when an item has had to be aborted
  6 times.
- **Evidence**: **hardware measured** on the C3, with calls started and cancelled at random moments while scanning:
  before, a stop after 200 to 400 calls every time, with the ring trace of `CONFIG_SOFTBR_RW_PROG_TRACE` showing this
  order in 4 of 4; after, 4,800 calls without one. A C3 that only calls,
  with its headphones switched off: before, a stop when the second call began; after, none.
- **Where**: `components/softbr_a2dp/port/rwbt/br_c3_radio.c` (`c3_cancel_all`, `ring_waits`, `left_in_ring_locked`,
  `find_free_slot_locked`, `C3_LEFT_MAX_US`, `end_tmr_cb`), `components/softbr_a2dp/third_party/softbr/br_ll/br_engine.c`
  (`queue_pair`)
- **Status**: in use

### 119. C3/S3 late interrupts: a soft reset of the baseband when its scheduler stands still
- **Chips**: C3, S3 (measured on the C3)
- **Origin**: local change (2026-12-26; the bug is in all versions since 0.2.0)
- **Problem**: An application that keeps interrupts off for some 200 us, or one with slow interrupts of its own, could stop
  the board with `BLE assert sch_prog.c 563` or `560`. Every item on the air is ended by a timer interrupt (entry 30).
  When that comes late, the item is still on the air 150 us before the next one starts, which is when the baseband reads
  the next entry. That entry then never starts, or the baseband reports an entry error (`ERRORTYPESTAT` bit 5, seen as
  `0x00400020`). Either way its scheduler stands still, nothing more ends, and the controller asserts when its ring of 16
  entries is full. Most often it happened while a call was going out to a device that did not answer.
- **What was done**: `ring_unstick` repeats the controller's own recovery from other scheduler errors
  (`r_sch_prog_hw_reset_try`). First it soft-resets the baseband core (`RWBLECNTL` bit 31), which keeps the registers
  and the clock. Then it runs the controller's pass over the ring (`r_ip_funcs_p[0x900]`, with the flag behind `[0x920]`
  set), which reports every remaining entry as skipped or ended. The engine takes it as packets without an answer. It
  runs at the end of the end timer's interrupt in three cases: the entry at the head has not started and its half slot is
  over; the baseband
  has reported bit 4 or 5; or an item is still on the air after 20 aborts (`C3_ABORT_TRIES`, 3 ms). Reporting the stuck
  entry as skipped without the reset was not enough: the asserts went away and the radio stayed silent.
- **Evidence**: **hardware measured** on the C3 with a build that keeps interrupts off at random moments, about 300 times
  a second (`-DSOFTBR_TEST_STALL_US=<n>`):

  | interrupts off for up to | doing | time | before | after |
  |---|---|---|---|---|
  | 200 us | calling, nobody answers | 40 s | 125 asserts, 82 restarts | not run again |
  | 200 us | music to a C6 | 60 s | not run | 43 resets, no packet lost, no gap |
  | 600 us | calling, nobody answers | 60 s | not run | no assert |
  | 600 us | music to a C6 | 60 s | not run | 57 resets, no packet lost, no gap |
  | 3 ms | music to a C6 | 45 s | not run | no assert, 338 packets lost, 12 gaps |
  | 3 ms | calling, nobody answers | 40 s | not run | 5 asserts (`sch_prog.c` 208 and 201), 5 restarts |

  The last row is open: 3 ms is longer than several items together. `softbr_a2dp_diag_text` counts the resets ("stuck").
- **Where**: `components/softbr_a2dp/port/rwbt/br_c3_radio.c` (`ring_unstick`, `end_tmr_cb`, `err_filter`, `C3_ABORT_TRIES`),
  `components/softbr_a2dp/port/rwbt/softbr_port_rw.c` (`stall_task`)
- **Status**: in use

---

## Paging and inquiry

### 38. C6 self-test aborts active inquiry on first host command
- **Chips**: C6
- **Origin**: upstream (`esp32-p4-c6-le-audio` v0.2.1, MIT)
- **Problem**: When the C6 self-test image runs standalone inquiry rounds and a real host later takes over, the host's first Soft-BR command would receive `Command Disallowed` if the self-test inquiry were still running.
- **What was done**: `st_host_takes_over()` injects an internal `BR_VS_ABORT_ALL` (`0xFC31` sub-command) on the first host command or ACL packet so the engine returns cleanly to `IDLE` before handling the host request.
- **Evidence**: **hardware measured** (upstream C6 firmware).
- **Where**: `components/softbr_a2dp/third_party/softbr/c6/main/br_c6_core.c` `st_tick()`, `st_host_takes_over()`
- **Status**: in use (C6 self-test builds)

### 108. The order of the inquiry frequencies
- **Chips**: all (engine)
- **Origin**: local change (2026-12-24)
- **Problem**: These radios send one ID in 2.5 ms, a Bluetooth Classic radio four. So the specification's order (16
  frequencies in 10 ms, for 2.56 s, then the other 16) cannot be sent, and upstream sent 8 frequencies in 20 ms, for
  0.64 s, then the next 8. The other device moves on by one frequency every 1.28 s, and so does the searching one. From
  the searcher's point of view, the device stays at the same place in the list, so only one group in four ever reaches
  it. That group came every 2.56 s, a whole multiple of the device's scan interval: a device that listened for 11.25 ms
  every 1.28 s and missed the first pass missed every later pass too. A longer search did not help.
- **What was done**: `inq_place`: all 32 in turn (80 ms), one left out after every 38 IDs, so that the pattern repeats in
  step with neither 1.28 s nor 2.56 s nor 0.64 s. Picked from 8,448 orders of this form by the share of devices reached.
- **Evidence**: **model** (every phase of the device's window, every frequency; share of devices reached in 5.12, 10.24 and
  15.36 s):

  | The device listens for 11.25 ms | before | now |
  |---|---|---|
  | every 1.28 s | 28, 28, 28 % | 55, 92, 99 % |
  | every 1.28 s, interlaced | 50, 50, 50 % | 84, 100, 100 % |
  | every 2.56 s | 14, 14, 14 % | 28, 56, 83 % |
  | every 2.56 s, interlaced | 28, 28, 28 % | 56, 89, 97 % |
  | every 0.64 s | 56, 56, 56 % | 85, 100, 100 % |

  **simulator** (our own peripheral, which listens most of the time; 100 searches with each of three seeds): found after
  0.07 s on average instead of 0.97 s with the C6's receiver, and after 0.33 s instead of 1.0 s with the C3 as the
  searched one. Before, one full run in 50 to 75 ended with a search that found nothing; now none in 300. **hardware
  measured** (2026-12-24, 25 searches of 2.56 s each way between a C3 and a C6): 25 and 25 found, with the old order 24
  and 25. Our boards listen most of the time, so this shows only that the new order does no harm; a device with short
  windows has not been tried.
- **Where**: `components/softbr_a2dp/third_party/softbr/br_ll/br_engine.c` (`inq_place`, `schedule_step`)
- **Status**: in use

### 109. The window for an extended inquiry response queued with each ID (slow radios)
- **Chips**: all (engine); it matters on the C3 and S3
- **Origin**: local change (2026-12-24)
- **Problem**: A device's name and services come 1.25 ms after the start of its FHS. The FHS is 366 us long and reported
  after it; the C3's arbiter wants its items 872 us ahead, so the window for the second packet came too late: 0 of 80
  heard in the simulator, though all were sent.
- **What was done**: When the radio's lead is over 600 us and names are asked for, a window for the response goes into the
  queue with every ID, before anyone has answered (`eir_ahead`). It opens 1.875 ms after the ID and closes before the
  next one when nothing comes; the engine waits for its result only after an FHS that announces a response. 3-slot
  responses are received like 3-slot packets of a link: with the access address at an offset into the inquiry access code
  whose length byte is long (207 for the general inquiry code); a 5-slot response cannot be.
- **Evidence**: **simulator** (`sim_duplex --search`: 960 of 960 responses). **hardware measured** (2026-12-24): the C3
  read the C6's name in 25 of 25 searches of 2.56 s, the C6 the C3's in 25 of 25.
- **Where**: `components/softbr_a2dp/third_party/softbr/br_ll/br_engine.c` (`eir_window`, `eir_listen`),
  `components/softbr_a2dp/third_party/softbr/c6/main/br_c6_radio.c` (receptions with a `sync_word`)
- **Status**: in use

---

## Connection and ARQ

### 39. AFH keeps the same channel for the slave reply after a 3-slot packet
- **Chips**: all
- **Origin**: upstream (`esp32-p4-c6-le-audio` v0.2.1, MIT)
- **Problem**: Under AFH (Core Spec Vol 2 Part B 2.6), the slave's reply uses the same channel as the start of the master's packet. Calling `br_hop_connection(rx_clk)` computed the channel from `rx_clk & ~3` (slot 2 of a 3-slot packet instead of slot 0). Once AFH turned on, no reply to any 3-slot packet was ever heard.
- **What was done**: Changed `br_engine.c` to set `ch_rx = e->afh.enabled ? ch_tx : br_hop_connection(...)`.
- **Evidence**: **hardware measured**; sound trials 3 to 6 (2026-11-11) lost every 3-slot answer once AFH turned on; fixed immediately after this change. Also verified in `sim_br.c` and `sim_c3.c` `step_air_pair()`.
- **Where**: `components/softbr_a2dp/third_party/softbr/br_ll/br_engine.c` `br_i_schedule_next_step()`
- **Status**: in use

### 40. Peer forced to 1-slot replies with rate-limited LMP_max_slot_req rejection
- **Chips**: all
- **Origin**: upstream (`esp32-p4-c6-le-audio` v0.2.1, MIT)
- **Problem**: Because `br_derive_c6_bdaddr()` fixes RX capture to 46 bytes (item 12), any 3-slot packet sent by the peer is truncated and fails CRC. Replying to every peer `LMP_max_slot_req` caused a 50/s request/reject loop consuming half the link (sound trial 8), while sending only `LMP_not_accepted` let the speaker still send 3-slot packets with bad CRCs (sound trial 10).
- **What was done**: The host sends `LMP_max_slot(1)` at setup and again after the peer accepts our `LMP_max_slot_req(3)`. Incoming peer `LMP_max_slot_req` (> 1) is answered with `LMP_not_accepted` plus `LMP_max_slot(1)`, rate-limited to the 500 ms `btc_lmp_on_tick()` cadence.
- **Evidence**: **hardware measured**; sound trials 8 and 10 (2026-11-11).
- **Where**: `components/softbr_a2dp/third_party/softbr/p4_bt_classic/src/btc_lmp.cpp` `tx_max_slot_1()`, `btc_lmp_start()`, `btc_lmp_on_tick()`, `btc_lmp_on_pdu()`
- **2026-12-18**: on the C3 and S3 (`BTC_CENTRAL_RX_BY_LAP`) a central whose own LAP has the second length byte sends
  `LMP_max_slot(3)` after the setup instead and accepts the peer's request for 3 (entry 79); a request for 5 is still
  refused this way.
- **2026-12-25**: the C6 as well (entry 111).
- **Status**: in use

### 41. Deferred LMP_max_slot_req 3 and proactive LMP_setup_complete
- **Chips**: all
- **Origin**: upstream (`esp32-p4-c6-le-audio` v0.2.1, MIT)
- **Problem**: Asking for 3-slot TX packets (`LMP_max_slot_req(3)`) at the start of connection setup violated Core Spec Vol 2 Part C 4.1.10 and caused speakers to ignore or reject 3-slot packets (before sound trial 3). Some peers also stalled waiting for `LMP_setup_complete`.
- **What was done**: The host sends `LMP_setup_complete` without waiting for the peer's, and requests `LMP_max_slot_req(3)` only when the link is encrypted and the setup finished.
- **Changed on 2026-12-30** (local change): `LMP_setup_complete` used to follow encryption, which is the order of security mode 3. It now goes out as soon as the peer accepts `LMP_host_connection_req`, as a security mode 4 device does it (Vol 3 Part C 5.2.2). Pairing, authentication and encryption start when the peer's `LMP_setup_complete` has arrived, or after 0.5 to 1 s without it. Channels other than SDP still wait for encryption. A peer that refuses the host connection for security reasons (`0x05`, `0x06`) is authenticated first, as before.
- **Evidence**: **hardware measured** for the slots and the unasked `LMP_setup_complete`; resolved after sound trials 3 to 6 (2026-11-11). The order of 2026-12-30 has passed host tests (`test_lmp_setup_comes_before_security`) and was reported from a real speaker: with the old one it paired and then sent nothing but packets with CRC errors (4 connections), with the new one it played after 6 of 6 new pairings (ESP32-S3, pull request 2).
- **Where**: `components/softbr_a2dp/third_party/softbr/p4_bt_classic/src/btc_lmp.cpp` `send_setup_complete()`, `host_connected()`, `finish_setup()`
- **Status**: in use

### 42. Retries on refused SSP I/O capability and encryption mode requests
- **Chips**: all
- **Origin**: upstream (`esp32-p4-c6-le-audio` v0.2.1, MIT) for SSP retry; local change for encryption retry
- **Problem**: Some headsets refuse `LMP_io_capability_req` with `LMP_EXT_NOT_ACCEPTED(0x24)` (LMP PDU Not Allowed / collision) or refuse `LMP_encryption_mode_req` with `0x25` while their own authentication of us is still running. Previously, ignoring the encryption refusal caused setup to hang until the host timed out.
- **What was done**: Both refusals now arm a retry timer on `btc_lmp_on_tick()` (`BTC_LMP_ENC_RETRIES` / `BTC_LMP_ENC_RETRY_TICKS`) and re-send the request after a short pause.
- **Changed on 2026-12-30** (local change): the `0x25` fits a request that comes too early. After a new pairing the peer authenticates us in turn (Vol 2 Part C 4.2.7.4), and the E0 key is made from the ciphering offset of the last authentication, so a request in the middle of it can leave the two sides with different keys. `LMP_encryption_mode_req` now follows our answer to the peer's `LMP_au_rand`, or 0.5 to 1 s without one. An `LMP_au_rand` that crosses ours is refused with `0x23`, and one between the request for encryption and its start with `0x24`. The retry stays for peers that still refuse.
- **Evidence**: **hardware measured**; a pair of headphones (upstream, 2026-11-15) refused `LMP_io_capability_req` with `0x24`; a headset (2026-11-27) refused `LMP_encryption_mode_req` with `0x25`. Both connected after adding retries. The change of 2026-12-30 has passed host tests (`test_lmp_both_have_the_same_key`, `test_lmp_speaker_asks_for_encryption`) and the same runs with a real speaker as the order of setup (pull request 2).
- **Where**: `components/softbr_a2dp/third_party/softbr/p4_bt_classic/src/btc_lmp.cpp` `BTC_LMP_IOCAP_RETRY_TICKS`, `BTC_LMP_IOCAP_RETRIES`, `BTC_LMP_ENC_RETRY_TICKS`, `BTC_LMP_ENC_RETRIES`, `BTC_LMP_PART_TICKS`, `encrypt_next()`, `on_au_rand()`, `enc_refusal()`, `btc_lmp_on_tick()`, `btc_lmp_on_pdu()`
- **Status**: in use

### 43. Automatic fresh pairing on missing link key and legacy PIN fallback 0000 to 1234
- **Chips**: all
- **Origin**: upstream (`esp32-p4-c6-le-audio` v0.2.1, MIT)
- **Problem**: If a headset forgets our stored link key (returns `LMP_NOT_ACCEPTED` to `LMP_AU_RAND` with `0x06`), authentication fails permanently unless the bond is cleared. Older BT 2.0 speakers that do not support SSP sometimes require PIN `1234` instead of `0000`.
- **What was done**: On `LMP_AU_RAND` refusal, the host clears the stored link key and automatically starts SSP or legacy PIN pairing. On `LMP_IN_RAND` / `LMP_SRES` refusal with PIN `"0000"`, it retries once with `"1234"`.
- **Evidence**: **hardware measured** (upstream interoperability behaviour; specific date not recorded).
- **Where**: `components/softbr_a2dp/third_party/softbr/p4_bt_classic/src/btc_lmp.cpp` `btc_lmp_on_pdu()`
- **Status**: in use

### 44. SDP attribute chunking and continuation state for small remote MTUs
- **Chips**: all
- **Origin**: upstream (`esp32-p4-c6-le-audio` v0.2.1, MIT)
- **Problem**: Sending a 68-byte SDP `ServiceSearchAttributeResponse` in one L2CAP frame failed on headsets that advertise a 48-byte L2CAP MTU and ask for `MaximumAttributeByteCount = 32`; the headset dropped the oversized response.
- **What was done**: The SDP server respects both `MaximumAttributeByteCount` and `remote_mtu`, slices responses to fit, and emits a 2-byte continuation state offset for subsequent requests.
- **Evidence**: **hardware measured**; a pair of headphones (upstream, 2026-11-15) requested 32 bytes on a 48-byte MTU and connected after chunking was added.
- **Where**: `components/softbr_a2dp/third_party/softbr/p4_bt_classic/src/btc_l2cap_avdtp.cpp` `sdp_send_attr_part()`
- **Status**: in use

### 45. L2CAP AVDTP NO_RESOURCES retry and ERTM rejection to Basic mode
- **Chips**: all
- **Origin**: upstream (`esp32-p4-c6-le-audio` v0.2.1, MIT)
- **Problem**: Headsets can reject an AVDTP L2CAP connection request with `NO_RESOURCES (0x0004)` after `PENDING` while busy, or request Enhanced Retransmission Mode (ERTM) in L2CAP configuration, which the host has for AVRCP's browsing channel only (`btc_ertm.cpp`).
- **What was done**: On `0x0004`, the host retries opening the AVDTP signalling channel on tick. On an incoming ERTM configuration request for any other channel, it replies `Unacceptable Parameters` proposing Basic mode (`mode = 0`).
- **Evidence**: **hardware measured**; a pair of headphones (upstream, 2026-11-15) returned `0x0004` while busy and connected on retry.
- **Where**: `components/softbr_a2dp/third_party/softbr/p4_bt_classic/src/btc_l2cap_avdtp.cpp` `handle_l2cap_signaling()`
- **Status**: in use

### 46. Rejection of unsupported EDR, Role Switch, and Sniff; fixed TX power replies
- **Chips**: all
- **Origin**: upstream (`esp32-p4-c6-le-audio` v0.2.1, MIT)
- **Problem**: BLE-only hardware cannot modulate Classic EDR (pi/4-DQPSK, 8DPSK), the central engine does not implement live role switch or sniff mode, and the adapter does not support dynamic per-link Classic power control.
- **What was done**: `btc_lmp.cpp` rejects `LMP_EXT_PACKET_TYPE_TABLE_REQ` (non-zero table), rejects `LMP_switch_req` (`0x21` Role Change Not Allowed) unless role switches are built in, rejects `LMP_sniff_req` (`0x1A` Unsupported Remote Feature) when built without `SOFTBR_SNIFF`, and replies `LMP_max_power` / `LMP_min_power` to power-adjust requests.
- **Evidence**: **hardware measured** across all connected headsets.
- **Where**: `components/softbr_a2dp/third_party/softbr/p4_bt_classic/src/btc_lmp.cpp` `btc_lmp_on_pdu()`
- **Status**: in use

### 47. Deferred NOCP credit delivery and host 600 ms credit stall recovery
- **Chips**: C6 (deferred NOCP); all (host recovery)
- **Origin**: upstream (`esp32-p4-c6-le-audio` v0.2.1, MIT)
- **Problem**: If a `Number_Of_Completed_Packets` (NOCP) event is dropped when the controller-to-host queue is full, the host runs out of ACL TX credits and audio stalls permanently.
- **What was done**: `br_c6_core.c` tracks pending NOCP credits (`s_pending_nocp`) and retries delivering them on subsequent ticks whenever the host queue was full. In `btc_host.cpp`, if ACL credits stay at 0 for more than 600 ms while connected, the host recovers 2 credits so streaming resumes.
- **Evidence**: **hardware measured** (upstream C6/P4 stability fix; specific date not recorded).
- **Where**: `components/softbr_a2dp/third_party/softbr/c6/main/br_c6_core.c` `flush_deferred_nocp()`, `op_hci_to_host()`, `components/softbr_a2dp/third_party/softbr/p4_bt_classic/src/btc_host.cpp` `cb_send_l2cap_pdu()`, `components/softbr_a2dp/third_party/softbr/br_ll/br_engine.c` `br_engine_hci_from_host()`
- **Status**: in use

---

## Encryption

### 48. Unencrypted fallback decode during E0 encryption start
- **Chips**: all
- **Origin**: upstream (`esp32-p4-c6-le-audio` v0.2.1, MIT)
- **Problem**: During the `LMP_start_encryption_req` handshake, the master turns on RX E0 decryption (`enc_rx_on`) before TX encryption (`enc_tx_on`). If the peer refuses or sends one more plaintext LMP PDU (such as `LMP_not_accepted`), decrypting it with E0 yields garbage and a CRC failure.
- **What was done**: While `enc_rx_on && !enc_tx_on`, if an encrypted RX decode fails CRC, `br_engine.c` retries decoding the same raw capture without E0. An `LMP_accepted` for the start of encryption is not taken this way (local change, 2026-12-23): in clear it does not show that the peer has the key.
- **Evidence**: **hardware measured** (upstream interoperability fix; specific date not recorded) and exercised in host tests; `sim_duplex.c` `run_impostor` for the exception.
- **Where**: `components/softbr_a2dp/third_party/softbr/br_ll/br_engine.c` `handle_connected_rx()`, `accepts_enc_in_clear()`
- **Status**: in use

---

## Peripheral role

### 49. C3/S3 arbiter cannot meet 625 us peripheral turnaround; direct ET push and modem sync IRQ needed
- **Chips**: C3, S3
- **Origin**: static analysis (`docs/re/c3-slave-timing.md`)
- **Problem**: A Classic peripheral must reply in the next 625 us slot (as little as ~253 us after an FHS ends, or ~259 us after a 1-slot packet). Disassembly of ESP-IDF v5.5.5 ROM shows the C3/S3 arbiter enforces a minimum lead of `812.5..1437.5 us` (`rwip_prog_delay hs + 500 us`), which is slower than one 625 us slot. Hardware prefetch (`TIMGENCNTL 0x600310E0 = 0x0190012C`) is 150 us (abort 200 us), and software push lead (`r_sch_prog_ble_push_hack`) is 175 us.
- **What was done**: An interrupt-time peripheral engine (`br_slave.c` + `br_fast.c`). On the C3 and S3, its answers go straight into the ROM ring from the receive interrupt, timed from the packet's own arrival (entries 94 to 97). Since 2026-12-25, its windows also go straight in when they start in less than the arbiter's lead (114).
- **Evidence**: **hardware measured** with an SDR sniffer: 189 of 189 answers within 10 us of their time, 1.2 us early on average (`docs/peripheral-role.md`, "Results, ESP32-C6 central to ESP32-C3 peripheral").
- **Where**: `docs/re/c3-slave-timing.md`, `docs/peripheral-role.md`
- **Status**: solved

### 50. C3/S3 CS+0x1a bit 15 is 625 us slots, and the earlier 2.5 ms RX assert was a software abort overwrite (open)
- **Chips**: C3, S3
- **Origin**: static analysis (`docs/re/c3-slave-timing.md`)
- **Problem**: Earlier notes (`docs/c3-baseband-re.md`) assumed `CS+0x1a` bit 15 selected 312.5 us half-slots and blamed a 2.5 ms RX window assert (`sch_prog.c:563/560`) on a hardware window limit.
- **What was done**: ROM disassembly showed `CS+0x1a` bit 15 = 1 selects 625 us slots (not half-slots), and diagnosed the 2.5 ms assert as a software bug where a second item overwrote the single end-abort timer record before the first RX finished.
- **Evidence**: **static analysis only** (`docs/re/c3-slave-timing.md`).
- **Where**: `docs/re/c3-slave-timing.md`, `docs/c3-baseband-re.md`, `components/softbr_a2dp/port/rwbt/br_c3_radio.c` `run_rx_selftest()`
- **Status**: open / needs a probe

### 51. C3/S3 format 3 T_IFS is fixed at 150 us and unsuitable for Classic peripheral replies (open)
- **Chips**: C3, S3
- **Origin**: static analysis (`docs/re/c3-slave-timing.md`) and earlier hardware observation
- **Problem**: BLE slave connection format 3 automatically answers an RX with a TX, which looked attractive for the peripheral role.
- **What was done**: Disassembly confirmed format 3 uses a hardware-fixed 150 us T_IFS (too short for Classic's 625 us slot boundary) and shares a single channel and access address across RX and TX. That rules it out for Classic peripheral replies; earlier hardware runs also saw no decodable TX from format 3 without a received packet.
- **Evidence**: **static analysis only** (`docs/re/c3-slave-timing.md`) plus earlier **hardware measured** non-decodable TX check (`docs/c3-baseband-re.md`).
- **Where**: `docs/re/c3-slave-timing.md`, `docs/c3-baseband-re.md`
- **Status**: open / needs a probe (ruled out as a peripheral mechanism)

### 52. Hardware RX length cap behaviour for 1-slot vs 3-slot peripheral windows
- **Chips**: C3, S3, C6
- **Origin**: local change (`br_slave.c`, `docs/peripheral-role.md`) and static analysis (`docs/re/`)
- **Problem**: A peripheral receives packets addressed with the *central's* CAC, whose `sw[47:40]` byte is arbitrary (up to 255). To avoid capturing 2040 us of noise after a 1-slot packet while still capturing 3-slot packets, `br_slave.c` requests `max_len` = `BR_RX_LEN_1SLOT (40)` or `BR_RX_LEN_3SLOT (197)`. How C3/S3 `RXMAXBUF` and C6 `ls[2]` behave when truncating raw packets (especially after C6 run 15 delivered 1 byte with a 4-byte cap) is unverified on hardware.
- **What was done**: Defined `max_len` in `br_platform.h` and `br_slave.c`, and specified C3 probe P8 and C6 probe P13 to test hardware truncation.
- **Evidence**: **simulator only** (`sim_duplex.c`); hardware behaviour is **static analysis only** (`docs/re/c3-slave-timing.md`, `docs/re/c6-slave-timing.md`).
- **Where**: `components/softbr_a2dp/third_party/softbr/br_ll/br_platform.h` `br_radio_rx_req_t`, `components/softbr_a2dp/third_party/softbr/br_ll/br_slave.c` `sl_link_arm()`, `sl_link_done()`, `docs/peripheral-role.md`
- **Measured 2026-12-16 (C6)**: the limit is a give-up rule, not a cut (entry 16). The C6 peripheral therefore takes every packet to its length byte's end (P + 81 + 8 L) and ignores `max_len` for data windows; with the derived addresses (L = 46) that is P + 449, which leaves no room for a 3-slot packet of the central (see `docs/peripheral-role.md`).
- **2026-12-16 (C6)**: 3-slot packets come in through a second window, one byte on, whose length byte our addresses set (entries 12, 74). A central with another LAP is still held to 1-slot packets (`BTC_PERIPHERAL_RX_BY_LAP`).
- **2026-12-18 (C3)**: as the central the C3 receives to the length byte's end (RXMAXBUF 255; whether a lower one
  cuts is probe P8, not run) and takes 3-slot packets through the window one byte on (entry 79). P8 and P11 (a set length whatever the length
  byte) are still to be probed for the C3 as peripheral.
- **Status**: C6 measured; C3 as central measured; C3/S3 as peripheral open


### 65. C6 END interrupt from the first hook of the controller's radio interrupt
- **Chips**: C6
- **Origin**: local change, from static analysis (`docs/re/c6-slave-timing.md` section 4) and probes P6, P7
- **Problem**: The controller reports raw type-5 items late or never, and a peripheral has to decide its answer within
  about 100 us of the end of the central's packet.
- **What was done**: `r_ble_phy_isr` calls the function stored at `ble_phy_module_env_p + 64` first. The adapter puts
  `phy_hook` there and unmasks INT0 bit 3 (END) for its own reply items only (`sch[6]` bit 3), takes and clears that
  bit and leaves every other bit to the controller. `r_ble_phy_disable` drops the enable bit, so the hook and every
  reply insert set it again. `ble_status_check_phy_info_enable`, the controller's own way to the same hook, is not
  used: its handler clears the bits before its callback and never reads the status.
- **Evidence**: **hardware measured** (2026-12-16): END comes for RX (packet or empty window) and TX items, 1 to 2 us
  after the END latch; in a peripheral link the longest time from END to an answer on its way was 18 us.
- **Where**: `components/softbr_a2dp/third_party/softbr/c6/main/br_c6_radio.c` (`phy_hook`, `hook_install`, `reply_on_end`)
- **Status**: in use

### 66. C6 answer items queued without the TX-ready bit and armed from the END interrupt
- **Chips**: C6
- **Origin**: local change, from probes P3, P14 and P-e (2026-12-16)
- **Problem**: The answer to a central's packet goes 625 us after its start, about 175 us after the reception ends, and
  whether it goes at all, and which packet, is known only at that end. Deleting an item about to start has hung the
  controller before (entry 23).
- **What was done**: `br_c6_schedule_rx_reply` queues the RX item and, behind it, a TX item for the expected answer with
  `ls[5]` bit 26 (TX ready) clear: the baseband passes such an item by and sends nothing. The END interrupt asks the
  engine (`br_engine_pick_reply`), writes the chosen packet into the item and sets the bit. The baseband reads the bit at
  word 2 (41 us before the frame) and the length and bytes while it sends, so 64 us are left after a full 1-slot packet.
  A missed or late interrupt costs an answer and never sends a wrong one.
- **Evidence**: **hardware measured**: set from the interrupt 119 of 119 answers in time; left clear 120 of 120 sent
  nothing and the queue went on; another packet written 40 us after the frame started still went out whole.
- **Where**: `components/softbr_a2dp/third_party/softbr/c6/main/br_c6_radio.c` (`br_c6_schedule_rx_reply`, `reply_on_end`, `load_tx_packet`)
- **Status**: in use

### 67. C6 answers at another time than queued: the timeline is restarted at the TX item
- **Chips**: C6
- **Origin**: local change, the controller's own `ble_single_tx_rx_transition` (`docs/re/c6-slave-timing.md` 3.5, 8c)
- **Problem**: A scan window hears its ID at any time in 1.25 ms, and the answer is due 625 us after it. A queued item's
  times are read with the item before it and cannot be changed later (probe: no effect, or the item was lost).
- **What was done**: When the answer belongs elsewhere than the item was queued for, the END interrupt gives the item new
  times and channel, calls `r_ble_phy_disable()`, writes it to `0x600A18FC` and calls `r_ble_lll_sched_run()`, if at
  least 62 us are left before its word 2 (the controller's own minimum is 58).
- **Evidence**: **hardware measured**: 120 of 120 in time in the probe; inquiry answers found by the ESP32-C3 in every
  inquiry round; FHS acknowledgements of 7 of 7 pages.
- **Where**: `components/softbr_a2dp/third_party/softbr/c6/main/br_c6_radio.c` (`reply_on_end`)
- **Status**: in use

### 68. C6 peripheral ID windows end at the length byte; the engine checks 40 sync word bits
- **Chips**: C6 (engine change for all)
- **Origin**: local change, from probe P13
- **Problem**: With the sync word's length byte (44 for GIAC, 46 for the derived addresses) the reception of an ID ends
  P + 433 to P + 449, too late to queue its answer.
- **What was done**: ID windows of the peripheral take a length limit of 1 (entry 16), so the reception ends P + 57 with
  the access address and one more sync word byte. `br_platform.h` allows a radio to report such an ID with `raw_len` 0,
  and `sl_sync_ok` then checks that byte (40 of 64 bits) instead of 32 more bits.
- **Evidence**: **hardware measured** (inquiry and page answers above).
- **Where**: `components/softbr_a2dp/third_party/softbr/c6/main/br_c6_radio.c` (`BR_RX_REPLY_ID_LEN`), `components/softbr_a2dp/third_party/softbr/br_ll/br_slave.c` (`sl_sync_ok`),
  `br_platform.h`
- **Status**: in use

### 69. C6 peripheral RX items start at their time (word 0 bit 22 clear)
- **Chips**: C6
- **Origin**: local change, from probe P8 (2026-12-16)
- **Problem**: The adapter's RX items (word 0 bit 22) listen as soon as they are loaded and count their search from
  there, so a window queued early ends early and misses the central's packet.
- **What was done**: Reply RX items leave bit 22 clear, as the controller's own items do. They then start their search
  139 us after `sch[11]`, and the search is sized to end with the last packet start the engine waits for (+48 us).
- **Evidence**: **hardware measured**: 36 of 36 empty windows ended at `sch[11] + 139 + search`, for leads of 200 to
  2800 us.
- **Where**: `components/softbr_a2dp/third_party/softbr/c6/main/br_c6_radio.c` (`insert_rx_item`, `BR_TIMED_SEARCH`)
- **Status**: in use

### 70. C6 insert limit lowered for the one call of a reply item
- **Chips**: C6
- **Origin**: local change, from probe P1
- **Problem**: A peripheral's next window is often due within a few hundred us of the report that queues it, inside the
  controller's 100 us insert limit plus the adapter's margin.
- **What was done**: `insert_close()` sets `r_priv_sdk_config_insert_proc_time_set(30)` for the reply RX insert and
  back to 100 after it, so the controller's own items keep their limit. The adapter refuses such items itself below
  40 us.
- **Evidence**: **hardware measured**: with the limit at 10, 48 of 48 TX items queued 20 to 400 us ahead went out in time.
- **Where**: `components/softbr_a2dp/third_party/softbr/c6/main/br_c6_radio.c` (`insert_close`, `BR_REPLY_INSERT_US`)
- **Status**: in use

### 71. C6 pop hook decides with interrupts masked (a queue loop in the controller)
- **Chips**: C6 (central and peripheral)
- **Origin**: local change to entry 20
- **Problem**: The hook of entry 20 decided whether to hold an item back, then called the original, which decides again
  on `env + 8` / `env + 12`; the radio interrupt can renew those in between. The original then took its spare-block swap
  for an adapter item, kept the adapter's block as its spare and later wrote into the item built there. The queue then
  linked back to itself, and `r_ble_lll_sched_check_remaining_entries` walked it for ever from the interrupt.
- **What was done**: Decision and original call run with interrupts masked. `SOFTBR_C6_QCHECK` (debug build) walks the
  queue after every insert and pop and prints the last operations at the first loop.
- **Evidence**: **hardware measured** (2026-12-16): interrupt watchdog in 3 of 3 peripheral runs within 5 s at 800
  windows a second, the loop caught by the check; none in 3 runs of 75 to 280 s since (27 links).
- **Where**: `components/softbr_a2dp/third_party/softbr/c6/main/br_c6_radio.c` (`r_ble_lll_sched_pop_executed_sch`, `qc_check`)
- **Status**: in use

### 72. C6 radio interrupt path kept in RAM
- **Chips**: C6
- **Origin**: local change
- **Problem**: The interrupt runs while the flash cache may be off (a bond being written). `br_pkt_has_crc`,
  `br_pkt_slot_count` and the controller's `r_ble_ll_event_send` were in flash: the first bond saved during a link ended
  in a cache error.
- **What was done**: `br_pkt_has_crc` / `br_pkt_slot_count` are in line now (`br_proto.h`); the
  wake of the link layer task calls the queue function through `r_npl_funcs` directly, as the controller's own
  interrupt does. Everything reachable from `phy_hook` was checked to be in RAM or ROM.
- **Evidence**: **hardware measured**: cache error at the first bond write (2026-12-16), none since.
- **Where**: `components/softbr_a2dp/third_party/softbr/c6/main/br_c6_radio.c`, `components/softbr_a2dp/third_party/softbr/c6/main/br_c6_core.c` (`br_c6_reply_kick_isr`),
  `components/softbr_a2dp/third_party/softbr/br_ll/br_fast.h`
- **Status**: in use

### 73. Peripheral lead allows for the time to build the answers
- **Chips**: all (engine)
- **Origin**: local change
- **Problem**: The engine builds every answer of a slot (data, NULL, next, after 1 and 3 slots, with E0) before handing
  the window to the radio; on the C6 that took longer than the margin, and every window came too late (inquiry heard 0).
- **What was done**: `sl_built` measures the time from the start of an arm to the hand-over and adds the longest recent
  one (fading by a sixteenth a slot, at most `SL_BUILD_MAX_US`: 600 us when measured below, 1600 us
  now) to the lead.
- **Evidence**: **hardware measured**: inquiry heard 0 of 0 before, 52 heard and 51 answered in 45 s after (2026-12-16).
- **Where**: `components/softbr_a2dp/third_party/softbr/br_ll/br_slave.c` (`sl_built`, `sl_lead`)
- **Status**: in use


### 74. C6 peripheral: 3-slot packets through a window one byte on
- **Chips**: C6
- **Origin**: local change (2026-12-16)
- **Problem**: The C6 receives to the end of the length byte that follows the first byte after the correlated 32 bits.
  With the derived addresses that is 46 bytes: no room for a 3-slot packet, so the C6 had to refuse them and a stream
  into it ran at 57 kbit/s.
- **What was done**: For a window that waits for 3-slot packets (the engine's `max_len` above a 1-slot packet), the
  port takes sync word bits 8..39 as the access address (`br_radio_rx_req_t.sync_word`, a new field the other ports
  ignore). The length byte is then `LAP[21:14]`, 196..203 for our addresses (entry 12): the reception ends at P + 1657
  to P + 1713, and the answer's item starts at P + 1774. The port puts the bytes back into the framing of bits 0..31
  (`br_long_window_frame`: the byte the correlator took is known). The time stamp comes 8 us later and is corrected.
  The host lets a central send 3-slot packets only when its LAP has such a length (`BTC_PERIPHERAL_RX_BY_LAP`,
  `br_lap_takes_3slot`); any other central is refused them as before.
- **Evidence**: **hardware measured**: 10 minutes of audio from an ESP32-C3 central (2026-12-16): 106 940 3-slot packets
  heard and answered of 107 114 packets, 0 media packets dropped, 0 lost. Host tests: `test_fast_paths.c`
  (`test_long_window`, every packet type), `sim_duplex --c6`.
- **Where**: `components/softbr_a2dp/third_party/softbr/c6/main/br_c6_radio.c` (`br_c6_schedule_rx_reply`, `reply_ind`), `components/softbr_a2dp/third_party/softbr/br_ll/br_hop.h`,
  `btc_host.cpp`, `components/softbr_a2dp/port/esp32c6/port.cmake`
- **Status**: in use

### 75. C6 peripheral: the TX-ready bit set from the header, the packet written later
- **Chips**: C6
- **Origin**: local change, from probe P3 (entry 66)
- **Problem**: After a 3-slot packet the TX-ready bit of the answer is due 61 to 117 us after the reception ends, and
  checking a whole DH3 (header, 2/3 FEC for a DM3, E0, CRC) took up to 50 us.
- **What was done**: `br_engine_peek` reads only the header: whether an answer goes out and after how many slots. The
  END interrupt sets the bit from that (4 to 10 us) and then lets `br_engine_pick_reply` decide which packet and its
  ARQN; the bytes may still change 40 us after the frame has started. A peek that promised an answer the full check
  did not give takes the bit back.
- **Evidence**: **hardware measured**: in the 10 minute run 107 112 answers armed in time, 1 late.
- **Where**: `components/softbr_a2dp/third_party/softbr/c6/main/br_c6_radio.c` (`reply_on_end`), `components/softbr_a2dp/third_party/softbr/br_ll/br_slave.c` (`br_engine_peek`)
- **Status**: in use

### 76. C6 peripheral: the early look, for 1-slot packets in a 3-slot window
- **Chips**: C6
- **Origin**: local change
- **Problem**: A window for 3-slot packets keeps the receiver on to P + 1700 whatever comes. A 1-slot packet in it
  wants its answer at P + 625, and the engine could not switch back to short windows without losing a 3-slot packet
  each time.
- **What was done**: A hardware timer (`gptimer`, at the radio interrupt's priority) fires 385 us after the expected
  packet start and looks into the buffer, whose bytes land while the packet is on the air (probe P11). The time stamp
  is only written at the end, so the packet's start is read off the bytes as they land. For a 1-slot packet the engine
  picks the answer there and the timeline is restarted at it (entry 67), which ends the reception. The engine keeps long
  windows while the radio says it can do this (`br_radio_caps_t.answers_early`). Needs `CONFIG_GPTIMER_ISR_IRAM_SAFE`,
  else 3-slot windows stay off.
- **Evidence**: **hardware measured**: 2 1-slot packets of the central answered this way in 10 minutes of streaming
  (all others were 3-slot), early look at most 32 us; simulator: `sim_duplex --c6`, every stream case.
- **Where**: `components/softbr_a2dp/third_party/softbr/c6/main/br_c6_radio.c` (`early_look`, `early_arm`)
- **Status**: in use

### 77. C6 peripheral: an answer item that is not needed is retired at once
- **Chips**: C6
- **Origin**: local change
- **Problem**: After a long window without an answer (a NULL, nothing heard, or a packet not for us), the TX item without
  its TX-ready bit waited for its scheduled time, 1875 us after the packet, and sat in the middle of the next window.
  That made the controller assert (`r_ble_lll_sched_check_remaining_entries` line 1714: an item pending while its
  timeline is idle).
- **What was done**: The END interrupt restarts the timeline at the item, 20 us ahead, as an empty one that ends at once.
- **Evidence**: **hardware measured**: two asserts within 25 s before, none in 15 minutes of streaming since.
- **Where**: `components/softbr_a2dp/third_party/softbr/c6/main/br_c6_radio.c` (`reply_on_end`, `reply_move`)
- **2026-12-18**: the same happened after a 1-slot window when the item was built for a 3-slot answer (the peripheral has
  data in DH3 packets) and no answer went out. Left waiting, it held the next central slot, so that window was refused.
  The C6 then heard only every second central slot and stalled for half a second or more while streaming to an ESP32-C3
  central. Since then: 60 176 packets of the central heard in 5 minutes, all answered, 0 late.
- **Status**: in use

### 78. E0 key stream at 1.2 us a byte on the ESP32-C6
- **Chips**: all (engine)
- **Origin**: local change
- **Problem**: Before every window, a peripheral computes the key stream for the largest packet the central may send:
  192 bytes for a 3-slot packet, which took 445 us at 2 us a byte. With a packet of its own to build as well, it missed
  the next central slot.
- **What was done**: The key stream loop keeps the registers in local variables and looks the bit spread up in a table
  (`e0_run`); the test vectors and the 400-key comparison with the earlier version still pass.
- **Evidence**: **hardware measured**: 237 us for the same work (2026-12-16); `test_crypto`, `test_fast_paths`.
- **Where**: `components/softbr_a2dp/third_party/softbr/br_ll/br_crypto.c` (`e0_run`)
- **2026-12-18**: the peripheral's answers for a slot (the packet in flight, the next one) are ciphered with one key
  stream made once (`br_slave.c`, `sl_link_arm`); each made its own before. Build time 634 us before, 419 to 451 us
  after, and the C6 heard 8 in 10 of the central's packets instead of 6 in 10 (all of them once entry 77's fix of the same
  day was in).
- **Status**: in use

### 79. C3/S3 central: 3-slot packets through a window one byte on
- **Chips**: C3, S3 (run on the C3 only)
- **Origin**: local change (2026-12-16), the address trick of entries 12 and 74
- **Problem**: The baseband receives as many bytes as the length byte after the access address says. With our addresses
  that is 46, a 1-slot packet, so the C3 as central held every peripheral to 1-slot packets: too slow for audio (57
  kbit/s in the other direction, `docs/peripheral-role.md`).
- **What was done**: For an answer that may be 3 slots long (`max_len`, `sync_word`) the receive item correlates sync
  word bits 8..39; the length byte is then `LAP[21:14]`, 196..203 for our addresses. The bytes go back into the framing
  of bits 0..31 and the stamp is 8 us earlier. The engine asks for such windows only while the peripheral sends
  multi-slot packets (100 ms after the last one, `BR_RX_LONG_HOLD_US`, but only until the next short answer while it has
  packets of its own to send): they cost a slot pair after every short answer.
  The host tells the controller first (`BR_VS_SET_RX_SLOTS`) and then the peripheral (`LMP_max_slot` 3), and accepts its
  `LMP_max_slot_req`.
- **Any peripheral**: in a connection both directions use the central's access code, which is our own address. Nothing
  here looks at the peripheral's address or asks for one of our boards. A port whose own address has no such length
  (`br_lap_takes_3slot`) stays at one slot.
- **Evidence**: see `docs/peripheral-role.md`, "3-slot packets into the C3"; `sim_duplex --c3`; the LMP part in
  `test_bt_classic.cpp`.
- **Where**: `components/softbr_a2dp/port/rwbt/br_c3_radio.c` (`setup_rx_slot_locked`, `drain_rx_descs_isr`),
  `port/rwbt/port.cmake` (`BTC_CENTRAL_RX_BY_LAP`), `br_engine.c`, `btc_lmp.cpp` (`central_rx_slots`)
- **Status**: in use

### 80. C3/S3 receptions aborted when the packet is in, short searches
- **Chips**: C3, S3 (run on the C3 only)
- **Origin**: local change (2026-12-17)
- **Problem**: A format-29 item does not end with its packet, nor at its window: it was aborted 40 us after the planned
  end of the window, and without a packet that abort took effect only when the running search (RXWINSZ long) ended, up
  to 1.9 ms later. The next packet waited for that.
- **What was done**: The receive interrupt gives the packet to the engine and ends the item at once (34 us later it is
  over). For answers on a connection RXWINSZ covers only the time around their slot (119 us); a packet once matched is
  received to its end all the same.
- **Evidence**: **hardware measured**: `docs/re/c3-slave-timing.md` section 9.
- **Where**: `components/softbr_a2dp/port/rwbt/br_c3_radio.c` (`c3_frm_cbk`, `end_tmr_now`, `setup_rx_slot_locked`)
- **Status**: in use

### 81. C3/S3 arbiter lead 872 us instead of 1587 (`rwip_prog_delay` = 1)
- **Chips**: C3, S3 (run on the C3 only)
- **Origin**: local change (2026-12-17)
- **Problem**: The arbiter refuses an item less than `rwip_prog_delay` half-slots + 500 us ahead (entry 29). With the
  default of 3 and 150 us of margin the next packet had to be queued 1587 us ahead, and an exchange with a 3-slot answer
  took 12 to 14 slots.
- **What was done**: The port sets `rwip_prog_delay` to 1 (its other users are LE events, which do not run) and the
  margin to 60 us. The start callback still has 312 us to push the item, which needs 175. Where even that is too much, the
  peripheral's windows (entry 114) and a central's packets (entry 121) go past the arbiter.
- **Evidence**: **hardware measured**: exchanges with 3-slot answers every 8 slots; no refused or skipped item and no
  baseband error in 59 420 pairs over 5 minutes (2026-12-18).
- **Where**: `components/softbr_a2dp/port/rwbt/br_c3_radio.c` (`br_c3_radio_init`, `C3_ARB_MARGIN_US`)
- **Status**: in use

### 82. Peripheral: the access address at an offset chosen for each central, and the cut
- **Chips**: C6 (the engine's choice in `br_hop.c` serves every port; the C3 central uses it too)
- **Origin**: local change (2026-12-19), extends entries 12 and 74
- **Problem**: The C6 receives to the end of the length byte that follows the first byte after the access address.
  Our addresses put a full 3-slot length at offset 8 (entry 12), so only our own centrals could send 3-slot packets
  to a C6 peripheral, and a phone's or a computer's 1-slot windows could even run past the answer.
- **What was done**: When a link is set up, `br_pick_offsets` picks offsets in the central's sync word. For 3-slot
  windows, it picks an offset in 0..20 whose length byte is at least 196 (offset 8 first, then any up to 203, then the
  shortest longer one). For 1-slot windows, it picks one with 40 to 50 (offset 0 first, then any, then the shortest
  longer one). The bytes go back into the engine's framing byte by byte (`br_frame_from_offset`, two shifts a byte;
  offsets above 16 take the trailer bits too, `br_offset_len`). The early look ends a 1-slot window that is too long. A
  3-slot window that is too long gets its TX-ready bit from the header at the early look, a timer lets the engine pick
  the packet once it is over, and the baseband ends the reception at the answer item (the cut). The host allows 3 slots
  in LMP whenever there is such an offset. Our own addresses keep offsets 8 and 0 exactly as before.
- **Share**: over all 2^24 LAPs, 95.44 % of centrals get 3-slot packets (45.66 % through the cut); every LAP has a
  1-slot offset for a whole DH1 (61.03 % with the early look). `make lap-share` in `host/`.
- **Evidence**: **hardware measured**: every offset tried locks and decodes, 2 051 of 2 051 3-slot packets answered by
  the cut (`docs/re/c6-slave-timing.md` "Offsets"); a stream from a central with a foreign-looking address, see
  `docs/peripheral-role.md`. Host tests: `test_air.c` (`test_offsets_for_any_central`); `sim_duplex --c6
  --foreign` with random LAPs.
- **Where**: `components/softbr_a2dp/third_party/softbr/br_ll/br_hop.c` (`br_pick_offsets`, `br_frame_from_offset`),
  `c6/main/br_c6_radio.c` (`offsets_of`, `reply_ind`, `early_look`, `cut_arm`, `cut_now`), `btc_host.cpp`
- **Status**: in use

### 83. Bench builds: a test LAP, and offsets forced on the C6
- **Chips**: all (test LAP), C6 (offset probe)
- **Origin**: local change (2026-12-19)
- **Problem**: All our boards have the address trick in their LAP, so nothing on the bench looks like a phone.
- **What was done**: `-DSOFTBR_TEST_LAP=0x...` replaces the board's LAP after it is derived (`br_engine.c`, `BR_TEST_LAP`).
  Tests can use a LAP with 46 at offset 0 (so that our own receiver as central still hears 1-slot answers) and none of
  our long bytes at offset 8, for example one whose best long offset needs the cut. `-DSOFTBR_C6_OFFSET_PROBE` forces
  the offset of the C6's windows for 3-slot packets and counts per offset (`examples/a2dp_sink`).
- **Where**: `components/softbr_a2dp/CMakeLists.txt`, `br_engine.c`, `port/esp32c6/port.cmake`, `c6/main/br_c6_radio.c`
- **Status**: bench only

---

### 94. C3/S3 peripheral: answers pushed into the ROM ring at priority 31, from the central's header
- **Chips**: C3, S3 (run on the C3 only)
- **Origin**: local change (2026-12-22)
- **Problem**: A peripheral answers 625 us after the central's packet started. On the C3, a reception runs to the end of
  its length byte's bytes (P + 125 + k + 8 L, or P + 493 for our addresses' 1-slot windows). The arbiter wants items
  872 us ahead, a direct push wants 220 us, and an item's control structure and length are read at its pre-fetch 150 us
  before it. Waiting for the packet's end leaves no time, and the window is still on the air at the answer's pre-fetch.
  Direct pushes had been tried on 2026-12-05 and were "skipped whatever the lead": they ran at priority 0.
- **What was done**: A timer looks into the receive buffer while the packet lands. Once the header is in, the port pushes
  the answer item with `r_sch_prog_push` at priority 31 (the arbiter's items run at 5), at least 230 us ahead, with a
  stand-in packet of the right channel, slot and length (`br_engine_reply_guess`). When the central's packet is in,
  `br_engine_pick_reply`'s packet overwrites it (bytes only, up to 30 us before the start; length, channel and access
  address only before the pre-fetch). The guess takes the packet the pick will (data, next or NULL, from the header's
  ARQN and FLOW) since a review found it could queue one of another length (entry 100). An answer not wanted after all
  gets a broken access address (after the pre-fetch, broken payload bytes: entry 100). While an answer is queued, the
  pre-fetch abort (`TIMGENCNTL[25:16]`) is 165 us instead of 200. That is when the answer ends a reception still running
  before it; at 200, an ID answer (60 us before its slot) cut the central's FHS 10 us before its end (27 of 27 FHS
  failed their CRC).
- **Evidence**: **hardware measured**: probe stages 1 to 3 (`docs/re/c3-slave-timing.md` 11); a C6 central streams to a
  C3 sink for 10 minutes; answers 625 - 1.2 us after the POLL (sd 0.5 us, 189 sniffed pairs), `docs/peripheral-role.md`.
- **Where**: `components/softbr_a2dp/port/rwbt/br_c3_radio.c` (`c3_sched_rx_reply`, `look_cb`, `rep_header`, `rep_push`,
  `rep_final`), `br_ll/br_slave.c` (`br_engine_reply_guess`)
- **Status**: in use

### 95. C3/S3 answers with the access address on sync word bits 0..31, padded to the length byte
- **Chips**: C3, S3 (run on the C3 only)
- **Origin**: local change (2026-12-22)
- **Problem**: The C3's TX items carried the whole sync word in the payload behind a 0x55555555 access address and
  started 60 us early, which moves an answer's pre-fetch and push deadline 56 us earlier. Every packet of a slot also
  has its own length, which the hardware reads at the pre-fetch.
- **What was done**: Answers use the sync word's first 32 bits as the access address; the modem's length byte is then
  sync word bits 40..47 (46 for our addresses), so the packet is padded to that many bytes (`c3_tx_direct`). Every 1-slot
  answer then has one length and only its bytes change. The modem sets the PDU header's SN and NESN bits, sync word bits
  34 and 35 here: two sync word bit errors in every answer (the engine allows three in bits 32..63).
  IDs (page responses, FHS acknowledgements) keep the sync word in the payload: a central checks an ID's sync word with
  two errors allowed, and the FHS acknowledgements of most pages were lost before (14 IDs answered, 7 FHS, 1 link).
- **Evidence**: **hardware measured**: pushed and arbiter items 625.00 us apart on the air (23 pairs); 2 sync word errors
  in every such packet the sniffer decoded.
- **Where**: `components/softbr_a2dp/port/rwbt/br_c3_radio.c` (`c3_tx_direct`, `rep_push`)
- **Status**: in use (answers of a central whose byte there is 40..66, IDs excepted; others go with the sync word in the
  payload)

### 96. C3/S3 answer items: a receive phase that takes nothing (RXMAXBUF 0, a one-slot event)
- **Chips**: C3, S3 (run on the C3 only)
- **Origin**: local change (2026-12-22)
- **Problem**: A format-2 TX item is an LE central's connection event: after its packet it listens (IFS 150 us and a
  search; the item was over 240 us after its packet whatever its CS `+0x1a`, probe stage 5, and still 229 us with
  `RWBLECNTL[3:0]` at 1 instead of 15). After an answer padded to our length byte (448 us), that search falls on the
  central's next slot. While a C6 streamed, it took the central's next packet after 1 277 of 1 283 answers, so the LE
  event went on (TX again, RX again) at priority 31. The windows behind it were skipped, and links went deaf until
  their supervision timeout or streamed at bitpool 10.
- **What was done**: The answer item's CS has `RXMAXBUF` 0 (its reception stops at the length byte) and a maximum event
  time of one slot (CS `+0x20` = 1); `RWBLECNTL[3:0]` = 1 as well. The item is over 682 us after its start (max 764), just
  after the central's access address.
- **Evidence**: **hardware measured**: before, 5 of 13 links of a C6 central lost by supervision timeout in their first
  seconds (runs c3, t1) and a 10-minute run at bitpool 10 with 403 packets lost (rc2); after, one link for the whole 10-minute row C run (rc3).
- **Where**: `components/softbr_a2dp/port/rwbt/br_c3_radio.c` (`rep_load`, `rep_init`)
- **Status**: in use

### 97. C3/S3 peripheral windows: receptions outside the window not taken, and the TX path delay
- **Chips**: C3, S3 (run on the C3 only)
- **Origin**: local change (2026-12-22)
- **Problem**: An empty format-29 item searches again until its abort takes effect, and caught the central's packet of a
  later slot; taken as this slot's, its time stamp moved the engine's clock by a slot pair and the link went deaf. And an
  item goes on the air 9 us after its start (`0x60031090[6:0]` = 8): answers came 8.4 us late.
- **What was done**: A reception whose start is more than 25 us outside the window is dropped; the answer's item starts
  `C3_TX_PATH_US` (9) earlier. The engine follows the central's clock with the RX descriptor's stamp (`C3_STAMP_US` 40
  before it), the answer is timed from the landing bytes (`C3_LAND_US` 64), which agree with it within 3 us.
- **Evidence**: **hardware measured**: answer timing +8.36 us (24 pairs) before, +1.15 us (218 pairs) with 8 us, -1.20 us
  (189 pairs, sd 0.54) with 9 and the pre-fetch abort of entry 94.
- **Where**: `components/softbr_a2dp/port/rwbt/br_c3_radio.c` (`rep_rx_irq`, `look_cb`, `C3_TX_PATH_US`)
- **Status**: in use

### 98. C3/S3 ID windows end at the length byte (`RXMAXBUF` 0)
- **Chips**: C3, S3 (run on the C3 only)
- **Origin**: local change (2026-12-22), from probe P8 (`docs/re/c3-slave-timing.md` 10)
- **Problem**: An ID has nothing after its sync word, but the modem receives the length byte's bytes after it
  (46 for our addresses, 44 for GIAC): the window was on the air until 493 us after the ID.
- **What was done**: Scan windows (`id_only`) set `RXMAXBUF` to 0: the modem stops at the length byte with LEN_ERR, the RX
  interrupt comes 117 us after the ID with its time stamp, and the answer (an ID, or the FHS for an inquiry) is pushed
  from there, about 400 us ahead. 40 of the ID's 64 bits are checked (`sl_sync_ok`).
- **Evidence**: **hardware measured**: page scan, page response and inquiry scan against a C6 central (runs c2 to rc2).
- **Where**: `components/softbr_a2dp/port/rwbt/br_c3_radio.c` (`c3_sched_rx_reply`, `rep_rx_irq`)
- **Status**: in use

### 99. Peripheral: the listening grid moved at random after empty windows (radios that skip central slots)
- **Chips**: all (engine); needed on the C3/S3, whose exchanges go one at a time
- **Origin**: local change (2026-12-22)
- **Problem**: The C3 peripheral queues one exchange at a time, 872 us ahead through the arbiter (then; 300 us since entry
  114), with its answers built first (about 700 us). After an empty window, the next one lands at the central slot but
  one, so it listens on every second central slot on a grid that stays put while nothing is heard. A central that sends
  every second slot itself (our C6 with work to do: LMP, the new connection's POLLs) or polls every 24 slots on the
  other half of the pairs is never heard. Links heard 1 to 32 packets and then nothing until the supervision timeout
  (rows C and D, runs m2, rc4, rd4), and page responses had their FHS acknowledged with no link (newconnectionTO, 32
  slots).
- **What was done**: `sl_link_arm` adds one central slot at random (using the platform's random source) when the
  earliest slot it can reach is not the central's next one and the window before was empty. It does this after three
  empty windows in a row on a link, and after one while a new connection waits for the central's first POLL. After every
  single empty window it moved the grid off a streaming central's own rhythm too (run ph1: 38 % of windows heard,
  bitpool 15).
  Since 2026-12-25, it also does this in the window after such a late one, even when that window can reach the next
  central slot. A radio that is late for every second slot only (the C6 with an answer to build) stepped by 8 clock
  ticks and 4, or 12 with the random slot; both sums are 12, the length of a voice instance. It never looked in one
  place of three. A central that still has the slots of a call sends at the same place of every instance, so a headset
  whose call had ended could neither hear its gateway nor tell it (bench, C3 gateway and C6 headset, the fourth call
  audio of a run: the gateway's side stayed up for the 68 s until the run ended, and no command got through).
- **Evidence**: **hardware measured** and **simulator**: before, a link's windows stayed on one half of the pairs
  (1 057 of 1 154) while every central packet the S3 sniffer saw in those 5.3 s (18, an LMP PDU sent repeatedly) was on
  the other, leaving 1 134 empty windows in a row. Six new connections in a row heard no POLL (run ns1). After, the
  first page made the link and the longest run of empty windows was 22 and 28 (runs ph3 and f1c1:
  `docs/peripheral-role.md`). Two later 600 s runs (i3, i4) were not as clean: one lost its first link (0x08 at 14 s),
  the other 41 packets in its first minute, both at bitpool 28; the start is better, not solved.
  `sim_duplex --c3-periph` (peripheral lead 1300 us, central 1000 us): before, no frame of a 1-slot stream in 5 s, or no
  LMP PDU after the page; after, 75 kbit/s each way and an idle link of 8 s kept. `--voice-end --p-build 634`: the
  headset's answer came after 3.2 s on average, at times not within 6 s; after, 0.2 s, 0.7 s at most.
- **Where**: `br_ll/br_slave.c` (`sl_link_arm`, `sl_coin`, `SL_STEP_AFTER`)
- **Status**: in use

### 100. C3/S3 answers cancelled through their payload bytes after the pre-fetch
- **Chips**: C3, S3 (run on the C3 only)
- **Origin**: local change (2026-12-22), from a review of entry 94
- **Problem**: An answer item's access address, length and channel are read at its pre-fetch (150 us before it), while
  the final pick sometimes comes later. For example, an FHS arrives at P + 388 + k, and its acknowledgement (an ID with
  the sync word in the payload) starts at P + 556 and was pre-fetched at P + 406. An FHS that failed its CRC was
  therefore acknowledged all the same (the central then enters the connection while the peripheral waits for the FHS
  again). The same holds for a stand-in that the pick replaces with a packet of another length.
- **What was done**: The payload bytes are read while the packet goes out (probe P3), so up to 30 us before the answer
  the port can cancel it after pre-fetch by flipping half the bits in the first nine bytes. With the sync word in the
  payload, that corrupts the sync word; with the access address on sync word bits 0..31, it corrupts sync word bits
  48..63, the trailer and the header (16 sync word errors, no HEC). Such an answer (and any that goes out as queued
  because even that is too late) is reported skipped to the engine. Meanwhile, `br_engine_reply_guess` provides the
  packet the pick will take (from ARQN and FLOW) with ARQN NAK until the pick, so a stand-in sent unchanged asks for the
  central's packet again.
- **Evidence**: **simulator** (`sim_duplex`: guess and pick of other lengths 7 times in the default script before, 0
  after); on hardware the path did not come up in the runs of `docs/peripheral-role.md` (no FHS with a failed CRC was
  acknowledged; counter `broken late`).
- **Where**: `components/softbr_a2dp/port/rwbt/br_c3_radio.c` (`rep_final`, `rep_break`, `rep_unsent`),
  `br_ll/br_slave.c` (`br_engine_reply_guess`, `sl_which`)
- **Status**: in use

### 101. C3/S3 the answer item's slot kept out of the pool (3 pairs at most)
- **Chips**: C3, S3 (run on the C3 only)
- **Origin**: local change (2026-12-22), from a review of entry 94
- **Problem**: The answer item uses the TX slot of the fourth pair (CS 6, its own TX buffer). With
  `CONFIG_SOFTBR_RW_POOL_PAIRS` at 4 the pool handed that slot out as well, and every frame callback of it went to the
  answer's handler with the answer's tag; with fewer than four TX buffers from the controller its buffer was EM offset 0
  (the exchange table).
- **What was done**: The pool takes 3 pairs at most (Kconfig range 1 to 3); without the fourth buffer the peripheral role
  is off (`schedule_rx_reply` NULL). An answer item that never reports is reaped with a skipped report and the pre-fetch
  abort instant back at 200 us.
- **Evidence**: code path (default 2 pairs never met it on hardware).
- **Where**: `components/softbr_a2dp/port/rwbt/br_c3_radio.c` (`br_c3_radio_init`, `br_c3_radio_set_pool_pairs`,
  `rep_tx_reaped`), `components/softbr_a2dp/Kconfig`
- **Status**: in use

### 102. C6 central: the search for an answer counts from the end of the packet before it
- **Chips**: C6
- **Origin**: local change (2026-12-24)
- **Problem**: An RX item with bit 22 of word 0 set starts to look for the access code as soon as the item before it is
  over, and word 7 counts from there, not from the item's own start. The search was as long as the item (723 us), so it
  had to begin within about 0.77 ms of the answer. A full 3-slot packet ends 0.35 ms before the answer's slot, while a
  60-byte packet ends 1.2 ms before. As a result, the answer to a 3-slot packet shorter than about 120 bytes was never
  heard, and the packet went out repeatedly until the engine gave up on 3-slot packets for a while. SBC packets are cut
  to fill 3-slot packets, which hid it; AAC frames are of any length.
- **What was done**: The search lasts at least until 250 us after the answer's slot begins, counted from the end of the
  packet (`br_c6_search_us`). Page and inquiry windows are as they were.
- **Evidence**: **hardware measured**, C6 to C3 with a chosen packet length: before, 0 answers to 3,700 packets of 112 to
  119 bytes, while full ones were answered; after, every length from 40 to 175 bytes is answered, 97 % of the time at 40
  bytes and 54 to 63 % at 168. An inquiry window lasts 799 us instead of 723, which changes nothing else. `c6/test/test_br_c6_timing.c` goes through all lengths.
- **Where**: `components/softbr_a2dp/third_party/softbr/c6/main/br_c6_timing.h`, `br_c6_radio.c` `insert_rx_item()`
- **Status**: in use; not yet run with headphones

### 103. C3/S3 peripheral: the per-packet tables stay in RAM
- **Chips**: C3, S3 (measured on the C3)
- **Origin**: local change (2026-12-24)
- **Problem**: With the CRC, whitening and cipher tables in flash (`BR_CONST_TABLES=1`, 5.9 KB of RAM saved then, 1.5 KB
  since the E0 tables shrank on 2026-12-26) the C3 takes 970 to 1,330 us to build an answer instead of 720 to 810.
  Together with the 872 us an item needed ahead of time then (entry 99; less since entry 114) that is too long for the
  next central slot but one, so it hears less of what the central sends.
- **What was done**: The low memory setting takes the tables from flash only on a C6, or on a C3 or S3 that nobody can
  connect to (`SOFTBR_INCOMING` off). As the central a C3 with the tables in flash streams as it does without.
- **Evidence**: **hardware measured**, C6 source to C3 sink with entry 105 in both: tables in flash, 377 packets sent and
  229 dropped in 35 s, bitpool 10; tables in RAM, 2,323 sent in 60 s and none dropped. C3 source to C6 sink with the
  tables in flash, 50 s without a packet lost.
- **Where**: `components/softbr_a2dp/third_party/softbr/br_ll/softbr_memory.h`, `components/softbr_a2dp/Kconfig`
- **Status**: gone since 2026-12-28: these tables no longer exist (`docs/optimisations.md` 77), with either memory setting

### 104. C3/S3 no constant of an interrupt in flash, checked in the image
- **Chips**: C3, S3 (seen on the C3)
- **Origin**: local change (2026-12-24)
- **Problem**: Interrupts go on while the flash is written, and one that reads flash then stops the chip ("Cache error").
  The answer of a peripheral is pushed from a timer interrupt, and the item's priorities were a `static const` array
  inside that function: the function was in IRAM, its constant in flash. A C3 that saved a new pairing while it answered
  crashed. In 0.2.0 as well.
- **What was done**: The array is `DRAM_ATTR`. `tools/check_iram.py` goes through the finished image and lists what the
  library's IRAM code takes from flash; CI runs it on every example. It names this array in the old images and nothing
  else.
- **Where**: `components/softbr_a2dp/port/rwbt/br_c3_radio.c` `rep_push()`, `tools/check_iram.py`
- **Status**: in use

### 105. C3/S3 peripheral: a NULL alone in the window after our data
- **Chips**: C3, S3 (measured on the C3); the engine does it on any radio whose lead asks for it
- **Origin**: local change (2026-12-24)
- **Problem**: A central acknowledges a packet once, in the next packet it sends, and a C6 with work to do sends every
  second central slot. A C3 builds the answers of a window before it opens it: the packet that waits, a NULL and the
  packet after it, each for the end of a 1-slot and of a 3-slot packet. That took it past the slot with the
  acknowledgement, so it sent the same packet again and missed the acknowledgement again, for ever. The link stayed up
  while no L2CAP channel opened, or the sound stopped. In 0.2.0 as well.
- **What was done**: The window right after a packet of ours has a NULL for its only answer when the full set would be too
  late for the acknowledgement and the NULL alone is not (`sl_link_arm`, `br_xchg_t.light`). The packet goes again in the
  window after that if it has to. The two kinds of window have their own estimate of the time to build. After a 1-slot
  packet a window that cannot make the central's next slot but one goes to the one after it, on the same half of the
  slots.
- **Evidence**: **simulator** (`sim_duplex --c3-periph --p-lead 1000 --p-build N`, 12 seeds each): with 1.1 and 1.4 ms to
  build, no stream got through before, every one after. **Hardware measured**, C6 source to C3 sink: before, runs with
  none to 128 packets lost in a minute, and with the tables in flash no channel at all; after, 1,195, 2,251 (low memory
  setting) and 2,323 packets without a loss.
- **Where**: `components/softbr_a2dp/third_party/softbr/br_ll/br_slave.c` (`sl_link_arm`, `sl_built`, `sl_which`)
- **Status**: in use

### 110. Peripheral in Sniff mode: the central's clock is learned between meetings
- **Chips**: all
- **Origin**: local change (2026-12-24)
- **Problem**: In Active mode a packet every few milliseconds keeps the peripheral on the central's clock. In Sniff mode
  there is one every 500 ms or so, each side's clock may be off by 250 ppm then (Vol 2 Part B 1.1), and a few meetings in
  a row can be lost. After two meetings a second apart, the central can be 1 ms away from where it was expected. A
  window that is wide enough for that would be longer than the slot it is for.
- **What was done**: Where each packet arrives against where it was expected gives the difference of the two clocks
  (`sl_rate`, up to 600 ppm, three quarters of each error), and the next windows move with it. Until it is known, and for
  what is left of it, the window grows with the time since the last packet by 270 us a second, up to 750 us (40 us and
  300 us in Active mode). While a mode change waits for its acknowledgement the peripheral counts with both: the central may be in Sniff
  mode already, with the acknowledgement at the anchor points only, so a window that would begin shortly before one is
  moved onto it (`SL_SNIFF_NEAR`).
- **Evidence**: **simulator**: after five lost meetings in a row all of 1,200 links go on (clocks up to 250 ppm apart, up
  to 10 % loss, 12 to 1344 slots between meetings); without the learned difference 71 never meet again. **Hardware measured** between the C3
  and the C6 (`docs/peripheral-role.md` "Sniff mode"), whose crystals are a few ppm apart.
- **Where**: `components/softbr_a2dp/third_party/softbr/br_ll/br_slave.c` (`sl_rate`, `sl_us_of`, `sl_win`, `sl_link_arm`)
- **Status**: in use

### 125. Peripheral in Sniff mode: every slot of a meeting is listened in
- **Chips**: all (engine)
- **Origin**: local change (2026-12-28)
- **Problem**: Since 2026-12-25 the peripheral learns in which slot after an exchange its central sends (entry 113). In
  Sniff mode a meeting can be over before that slot. With meetings of 4 slots and a timeout of 1, the values of Android's
  Bluedroid, the central acknowledged our packet in the third and fourth slot of the meeting. The peripheral listened in
  the first slot only, never heard the acknowledgement and sent the same packet in every meeting. In 0.3.0 a key or a
  volume of the peripheral then arrived, and nothing after it until Sniff mode ended.
- **What was done**: In Sniff mode the learned slot is left out. Every slot of the meeting that the radio can reach is
  listened in, as the specification asks for.
- **Evidence**: **hardware measured** (2026-12-28, C3 and C6, each as the peripheral of the other, timeout 1). With a
  meeting every 20 ms the volume never got its answer and none of 5 keys arrived. Now all do, at 20, 250 and 500 ms (20
  of 20 keys each way). In the simulator packets of the peripheral got stuck in 97 of 474 runs with different meetings,
  timeouts, radios and losses, now in none. `sim/run.sh` had not built `sim_duplex` since Secure Connections came (a
  missing `-D`), so nobody saw it.
- **Where**: `components/softbr_a2dp/third_party/softbr/br_ll/br_slave.c` (`sl_link_arm`), `br_ll/sim/run.sh`
- **Status**: in use

### 111. C6 central: 3-slot answers through a window one byte on, looked at early when it stays empty
- **Chips**: C6
- **Origin**: local change (2026-12-25), the address trick of entries 12, 74 and 79
- **Problem**: The baseband receives as many bytes as the length byte after the access address says, 46 with our addresses:
  the C6 as the central held every peripheral to 1-slot packets, too few for music from it.
- **What was done**: For an answer that may be 3 slots long the receive item correlates sync word bits 8..39, whose
  length byte is 196 to 203 for our addresses (`br_pick_offsets`); the bytes go back into the framing of bits 0..31 and
  the time stamp is 8 us earlier. The item lasts as long as a 3-slot packet, the search for the sync word only as long as
  the answer may be late (`br_c6_search_long_us`): a sync word found in noise later on would be received for as long as a
  real packet. Most windows of a stream the other way stay empty or bring a short packet. The baseband reports an empty
  one at the end of the item, 1.1 ms after it stopped searching; so the slot is looked at 60 us after the search, and if
  the baseband does not hold it any more the next packet goes 2 slots sooner. If it holds it, a packet is coming in and
  it is looked at again at the end.
- **Any peripheral**: as in entry 79, both directions use the central's access code, our own address.
- **Evidence**: **hardware measured**, C3 as the peripheral source to the C6: bitpool 42 for 7 s, then 34, 2,655 packets in 50 s, none dropped. With 1-slot packets the same pair ran at
  bitpool 10 and dropped 935 packets in a minute; without the early look at bitpool 10 to 15.
- **Where**: `components/softbr_a2dp/third_party/softbr/c6/main/br_c6_radio.c` (`insert_rx_item`, `br_c6_radio_service`),
  `br_c6_timing.h`, `port/esp32c6/port.cmake` (`BTC_CENTRAL_RX_BY_LAP`)
- **Status**: in use

### 112. C3/S3 peripheral: no window while an answer of ours can still be on the air at its fetch
- **Chips**: C3, S3 (measured on the C3)
- **Origin**: local change (2026-12-25)
- **Problem**: The baseband reads an entry of its ring 150 us before the entry starts. If the item before it is still on the
  air at that moment, the new one never starts, the ROM's ring waits for it, and the controller asserts (`sch_prog.c` 563
  and 560, then the interrupt watchdog). An answer of 3 slots is over 1,717 us after its start; the window for the
  central's next packet, opened 80 us early, was read 5 us too soon. Every central that allows 3-slot packets to a C3 that
  is its peripheral ran into it with the first long answer. It was not seen before, because no central on this bench
  allowed them; a phone would.
- **What was done**: The port keeps the time at which its last answer is over. A window that follows it by less than 165 us
  opens up to 50 us later than usual (`rep_window_shift`), with its search shorter by as much; one that would need more is
  refused, and the engine takes the next slot.
- **Evidence**: **hardware measured**: four runs in a row asserted within a second of the first 3-slot answer, with the
  entry's state in the trace of `CONFIG_SOFTBR_RW_PROG_TRACE`; none has in 18 runs of 50 to 60 s since, 9 of them with a role switch.
- **Where**: `components/softbr_a2dp/port/rwbt/br_c3_radio.c` (`rep_window_shift`, `C3_FETCH_GAP_US`)
- **Status**: in use

### 113. Peripheral: the slot in which the central answers is learned (radios that skip central slots)
- **Chips**: all (engine); needed on the C3/S3, whose exchanges go one at a time
- **Origin**: local change (2026-12-25)
- **Problem**: The acknowledgement of a packet comes in the central's next packet and in no other: whatever it sends after an
  answer slot that stayed empty says NAK. Which slot that is depends on the central's radio: the one after our answer, or
  one to three central slots later when it queues its next packet first. A peripheral that cannot listen in all of them
  picks one, and if it always picks the wrong slot it sends the same packet for ever while the link looks healthy. In
  one case, the C6 as central took 3,131 good 3-slot packets from the C3 and no stream started.
- **What was done**: After each packet heard the engine listens in the slot of its usual rule (entries 99 and 105) until that
  has missed twice, then in the next of four central slots, starting with the first it can reach, and so on. A slot that
  works builds up credit, two for a hit and one off for a miss: it is kept if it works in more than one window of three. A
  packet that does not acknowledge our data counts as a miss. Answers of 1 and of 3 slots are learned separately. A
  central that sends in every slot is heard in a late one too, only less often, so the earlier slots and the usual rule
  are tried again, one at a time, after 4 hits and then ever less often, up to 128. The rule applies only where the radio
  skips slots, which the engine sees from the windows it can place after an empty one. A new link and a role switch start
  afresh: kept over a switch, the slot of the old central cost the first second and a half of the link to the new one.
- **What a miss does not tell**: three things looked like a wrong slot and were not, and each took the C3 as the sink of a
  C6 to a late slot for good, at half the speed (bitpool 10 to 20 instead of 28 to 34):
  1. *We were late ourselves.* When an answer took longer to build than the last ones, the radio refused the window, and
     the one after it lay between two packets of the central. Neither is judged now.
  2. *The central sends again.* When nothing came in the learned slot (a lost packet, a refused window), the packet comes
     again as long after that slot as the slot is after the last packet. The next two windows go there, unless another
     one fits in before.
  3. *One slow NULL.* The estimate of the time a NULL alone takes to build (entry 105) kept its largest value, so one
     interrupt in the middle of one switched that window off until the link ended. The estimate comes back down now.
- **Evidence**: **simulator** (`sim_duplex --c3-periph --c-lead`, centrals that need 0.1 to 2.6 ms, a peripheral that needs
  0.3 to 1.4 ms): 182 of 183 links carried all their streams, the one other failed to connect; with the rule before it 45
  of 111. With a stream in real time and the build times measured on the C3 (`--paced`, `--p-slow`) 54 of 54, with the first
  form of the rule 48. **Hardware measured**, with both radios' records laid side by side: C6 source to C3 sink at bitpool
  28 to 42 in eight runs of 25 s, no packet lost, where most runs fell to 10 to 20 before (with entry 114).
- **Where**: `components/softbr_a2dp/third_party/softbr/br_ll/br_slave.c` (`sl_link_arm`, `sl_slot_judge`, `br_slave_fresh`)
- **Status**: in use

### 114. C3/S3 peripheral: windows pushed straight into the ROM ring when the scheduler wants more notice
- **Chips**: C3, S3 (measured on the C3)
- **Origin**: local change (2026-12-25)
- **Problem**: The ROM's scheduler (arbiter) refuses an item that starts in less than 872 us (entry 81). With 0.5 to 1.1 ms to
  build the answers that is more than there is before the central's next slot in many exchanges: the window was
  refused, or never asked for, and the central's packet came to nobody.
- **What was done**: A window with less time than that skips the scheduler: its entry is filled and pushed into the ring
  that the scheduler itself feeds, at priority 31, as the answers are (entry 94). That needs 230 us, so the engine now
  plans windows 300 us ahead (`reply_lead_us` in `br_radio_caps_t`) instead of 872. The scheduler does not know about such
  an entry, so it is done only when nothing else of ours is queued or on the air (`rep_others_locked`); otherwise the
  window goes the usual way. No LE event runs next to Soft-BR, so there is nobody else to ask. A window within 150 us of
  the scheduler's limit is pushed too, since the time runs on while it is being set up: 175 of 8,072 windows were refused
  there before.
- **Evidence**: **hardware measured**: with entry 113 the C3 sink of a C6 holds bitpool 28 to 42; no assert, no packet lost.
- **Where**: `components/softbr_a2dp/port/rwbt/br_c3_radio.c` (`c3_sched_rx_reply`, `arb_fill`, `arb_start`,
  `C3_PUSH_LEAD_US`, `C3_WIN_LEAD_US`, `C3_WIN_SETUP_US`); the count of such windows is "past the scheduler" in the
  diagnostics
- **Status**: in use

### 121. C3/S3 central: packets straight into the ROM ring when the scheduler wants more notice
- **Chips**: C3, S3 (measured on the C3)
- **Origin**: local change (2026-12-26)
- **Problem**: The central picks the slot of its next packet when the answer to the last one is in. The ROM's scheduler
  wants 872 us of notice (entry 81), and with the time to build the packet that was one or two slot pairs later than the
  radio itself needs. A stream paid for it with every packet.
- **What was done**: As for the peripheral's windows (entry 114): a packet and its receive window with less notice than
  that are filled in and pushed into the ring that the scheduler feeds, which needs 230 us. The engine plans with 290 us
  (`pair_lead_us` in `br_radio_caps_t`), of which 60 are for setting the pair up. The scheduler does not know about such
  items, so this is for a connection with nothing else of ours queued or on the air (`others_locked`): not while paging,
  not with voice slots, not with two pairs in flight. Otherwise the pair is refused and the engine picks a later slot.
  Pairs with up to 260 us more notice than the scheduler wants (`C3_PAIR_ARB_US`) take the same way. Setting a pair up
  takes up to 208 us when none of the code is in the cache, and with 932 to 985 us of notice at the start the scheduler
  found 782 to 835 left and refused it.
- **Evidence**: **hardware measured**, a C3 playing 44.1 kHz music to a C6: bitpool 31 at 77 to 84 % of the air time
  before, 37 at 87 % after; no packet lost and no baseband error in either. Refused by the scheduler: 110 of about 7,700
  packets without the 260 us, 1 of about 8,200 with 200 us more, switched every 10 s in one connection.
- **Where**: `components/softbr_a2dp/port/rwbt/br_c3_radio.c` (`c3_sched_tx_rx`, `C3_PUSH_LEAD_US`, `C3_PAIR_SETUP_US`,
  `C3_PAIR_ARB_US`),
  `components/softbr_a2dp/third_party/softbr/br_ll/br_engine.c` (`br_i_pick_clk`); "direct" in the diagnostics counts
  such pairs
- **Status**: in use

### 115. C3/S3 central: long 1-slot packets, cut off by the baseband itself (Secure Connections)
- **Chips**: C3, S3 (measured on the C3)
- **Origin**: local change (2026-12-25)
- **Problem**: With the four bytes of a message integrity code a full DM1 lasts to 426 us after its slot's start instead of
  366. The baseband ends an item that is still on the air some time before the next one (`TIMGENCNTL` [25:16], 200 us
  after init). Here the next item is the answer window, which opened at 595 us, so every such packet lost its last 25
  bits. The first one of a link is the answer to a name request, sent again for ever; the headers were all right, so the
  link looked healthy. Two repairs did not work:
  1. *165 us instead of 200*, as for the peripheral's answers (entry 94): a transmission goes on for about 5 us after that
     instant and its item is over after 20, which was 5 us after the next one's pre-fetch. The window then never started,
     its entry stayed in the ring, and 250 ms later the ring came round to it: `sch_prog.c` 563, 560 and a restart.
  2. *A higher priority for the window*: no difference. Probe stage 1 (`docs/re/c3-slave-timing.md` 11) had seemed to show
     that such an item starts on time over one that is still on the air, but the same instant had already ended that one.
- **What was done**: For a packet that needs it the instant is 175 us, and the window for its answer opens 20 us before its
  slot instead of 30. That leaves about 5 us at both ends: the packet may last to 435 us, and its item is over before the
  pre-fetch. The baseband ends such an item, not the end timer, whose abort takes 95 us. The value stays until an ID goes
  out again. A DM3 with the code is held to 120 bytes, one less than would fit it.
- **Evidence**: **hardware measured**, with the port's own trace (`SOFTBR_RW_PROG_TRACE`): C3 source to C6 sink with
  AES-CCM, before no stream at all, now 10,592 media packets in 230 s with none lost and no baseband error. The
  simulator stops when a packet of the C3 as the central is longer than that (`op_tx_rx`).
- **Where**: `components/softbr_a2dp/port/rwbt/br_c3_radio.c` (`c3_long_tx`, `c3_sched_tx_rx`, `C3_ABORT_LONG`,
  `C3_RX_EARLY_LONG_US`), `br_ll/br_engine.c` (`l2cap_body`)
- **Status**: in use with `SOFTBR_SECURE_CONNECTIONS`

### 116. C6 peripheral: the answer goes out while the packet is still being checked (Secure Connections)
- **Chips**: C6
- **Origin**: local change (2026-12-25)
- **Problem**: A 1-slot packet in a window for 3-slot packets is answered by the early look (entry 76), which restarts the
  timeline at the answer. The last moment for that is about 462 us after the packet's start. With an integrity code the
  packet arrives at 433, and checking it (AES-CCM) and picking the answer takes longer than the 29 us remaining. As a
  result, 1,231 of 1,236 answers came too late, the C3 sent the same packet for ever, and the link ended with 0x08.
- **What was done**: The look comes 24 us sooner and takes from the header which answer it will be
  (`br_engine_reply_guess`, made for the C3's answers). When the packet is in, the timeline is restarted at that one at
  once; then the packet is checked and the real answer, of the same length and channel, is written over it. Its bytes have
  until after the frame's start. The answer that waits says NAK until then. The answer acknowledges by the CRC; what the
  peripheral does when the MIC turns out wrong after that is in `docs/peripheral-role.md`, "Secure Connections".
- **Evidence**: **hardware measured**: 0 late answers in 7,686, music without a loss (entry 115), at most 60 us in the
  interrupt.
- **Where**: `components/softbr_a2dp/third_party/softbr/c6/main/br_c6_radio.c` (`early_look`, `early_arm`)
- **Status**: in use with `SOFTBR_SECURE_CONNECTIONS`

### 117. C3/S3 peripheral: 3-slot packets, derived address and the 165 us abort instant (Secure Connections)
- **Chips**: C3, S3 (measured on the C3)
- **Origin**: local change (2026-12-26)
- **Problem**: Three timing and length limits apply when Secure Connections (a 4-byte MIC on ACL data) runs with the
  peripheral role on the C3 and S3:
  1. *Abort instant*: the baseband ends an item that is still on the air some time before the next one
     (`TIMGENCNTL[25:16]`), set to 165 us as the peripheral (entry 94). Lowering it to make room for longer answers does
     not work: at 150 us and less the C3's controller always stops (`sch_prog.c` 563 and 560), in both framings, because
     150 us is the baseband's own pre-fetch.
  2. *3-slot answer length*: on a radio that holds the next slot (`rx_holds_next_slot`, entry 112), a 3-slot answer that
     lasts longer because of its 4-byte MIC leaves no time before the next window.
  3. *Derived address*: a 3-slot packet with a MIC needs 4 more bytes of room in the modem's length byte, which comes
     from the central's address (`LAP[21:14]`, entry 12). The non-Secure Connections range of 196..203 (`BR_LONG_LEN_MIN`)
     is too short for a DM3 with a MIC.
- **What was done**:
  - The peripheral abort instant stays at 165 us (`C3_ABORT_ANSWER`).
  - As the peripheral on a radio with `rx_holds_next_slot` (C3 and S3), a 3-slot packet with a MIC carries 4 bytes less
    than without (`with_mic` in `br_engine.c`: up to 179 bytes for DH3 and 117 for DM3 instead of 183 and 121), so that
    it lasts no longer on the air.
  - Builds with `SOFTBR_WITH_SECURE_CONNECTIONS` derive their Classic address with `LAP[21:14]` of 202 or more
    (`DERIVED_LONG_MIN` in `br_hop.c`, 202..203 instead of 196..203). Switching the feature on or off therefore changes
    the board's Classic address, and devices paired before must pair again.
  - The interrupt still acknowledges by the CRC and the task checks the MIC afterwards (`br_slave.c`,
    `docs/peripheral-role.md` "Secure Connections").
- **Evidence**: **hardware measured** on the C3: at 165 us, 5,070 answers pushed, 5,069 sent, 0 late, 0 lost; at 150 us
  and less the controller always stopped with `sch_prog.c` 563 and 560, in both framings. The 4-byte cap and derived
  addresses are also checked in host tests (`test_ccm.c`) and the simulator (`sim_duplex --aes --c3-periph`).
- **Where**: `components/softbr_a2dp/port/rwbt/br_c3_radio.c` (`C3_ABORT_ANSWER`, `C3_FETCH_US`, `rep_push`),
  `components/softbr_a2dp/third_party/softbr/br_ll/br_engine.c` (`with_mic`, `l2cap_body`),
  `components/softbr_a2dp/third_party/softbr/br_ll/br_hop.c` (`DERIVED_LONG_MIN`, `br_derive_c6_bdaddr`)
- **Status**: in use with `SOFTBR_SECURE_CONNECTIONS`

## Voice

### 84. Voice slots first, the ACL in the slot after them (small, time-ordered radio pools)
- **Chips**: all (engine); C3/S3 (2 pairs by default, items in time order), C6 (4 pairs, any order)
- **Origin**: local change (voice, 2026-12-19)
- **Problem**: A SCO or eSCO link reserves 2 of every 6 slots (HV3, EV3 at T 6), and 2 more for an eSCO window. The
  radios hold 2 to 4 pairs at a time and the C3/S3 ring takes them in time order only, so voice queued one instance
  ahead filled the pool and left the ACL at most one pair per instance. Meanwhile, a peripheral that listened after what
  it had queued itself was one instance off from the central, so with eSCO windows no ACL packet got through.
- **What was done**: The central queues an instance's voice items, then one ACL pair in the first free central slot
  after them (after the window for eSCO), then the next instance. To keep that order, `br_sco_fill` holds the next
  instance while that slot can still be reached and the ACL has something to do, and `br_sco_fill_after_acl` queues it
  after the ACL's turn. ACL packets are capped to what fits before the next reserved slot (`acl_slot_cap`: 3 slots where
  8 ticks are left, else 1; a cap below 3 counts as the spec's flush for the L2CAP rule). The 3-slot RX window opens
  only where it fits, and the window's slots are never used for ACL. A window is queued only when the pool has room for
  it and an ACL pair besides, when the ACL wants one. The peripheral listens in the first free central slot at or after
  its earliest, worked out from the reservation alone (`br_sco_periph_acl_room`), keeps one pair of its pool for answers
  still on the air (`pool_pairs`), and skips a voice slot that an exchange armed before voice began sits on.
- **Evidence**: **simulator only**: `sim_duplex --voice` with the radio pool enforced (an RX with its answer counts
  two): ACL 98 to 104 kbit/s each way at once next to HV3 or EV3 with a 4-item central (51 kbit/s before the hold;
  0 with eSCO windows before the peripheral's room came from the reservation), no overlap and no refusal of a voice
  item in 40 seeded runs. Numbers in `docs/voice.md`.
- **Where**: `br_ll/br_sco.c` (`central_fill`, `periph_fill`, `br_sco_acl_room`, `br_sco_periph_acl_room`,
  `pool_pairs`), `br_ll/br_engine.c` (`br_i_schedule_next_step`, the voice room in `schedule_step`),
  `br_ll/br_slave.c` (`sl_link_arm`), `br_ll/sim/sim_duplex.c` (`pool_full`)
- **Status**: in use (simulator); hardware next

### 85. eSCO retransmission in the window without waiting for the report
- **Chips**: all
- **Origin**: local change (voice, 2026-12-19)
- **Problem**: The central's packet in the window has to be queued before the peripheral's answer in the reserved
  slot has ended, and the radios report later than that, so the central cannot know whether a retransmission is
  needed.
- **What was done**: The central sends its packet again in every window it queues, with ARQN NAK, and the peripheral
  sends again unless the central's packet in the window acknowledges its own. SEQN toggles per instance; within an
  instance, the first good packet counts and later ones are dropped. One packet goes to the host per instance, with the
  packet status flag (0 good, 1 CRC failed, 2 nothing), so the host is paced by what arrives. Cost: a peer retransmits
  in every window even when we had its packet, in slots that are reserved anyway.
- **Evidence**: **simulator only**: with an 8-item central 99.4 to 99.8 % good at 1 % loss and 98.0 % at 5 % loss
  (87.6 % without a window); about 1 800 retransmissions each way per run, 44 to 76 packets recovered in the window.
- **Where**: `br_ll/br_sco.c` (`central_queue`, `periph_queue`, `central_rx`, `periph_rx`, `instance_rx`, `deliver`)
- **Status**: in use (simulator)

### 86. LMP offers HV3 and EV3 only, and counters other eSCO requests
- **Chips**: all
- **Origin**: local change (voice, 2026-12-19)
- **Problem**: The radios send GFSK only (no EDR eSCO such as 2-EV3), and the engine reserves 2 slots in 6 with at
  most a 2-slot window; HV1 (every slot pair) or a 4-slot window would leave the ACL nothing. Phones ask for S4 or T2
  (2-EV3) first when the features allow it.
- **What was done**: With `btc_lmp_set_voice` the feature page says SCO, HV3, EV3, CVSD and transparent data, and
  nothing of HV2, u-law, A-law, EV4, EV5 or EDR eSCO, so a peer's controller picks HV3 or EV3 (S1, T1). A request for
  anything else is refused (HV1, HV2: 0x20; Tsco other than 6: 0x1C; an odd or too large D: 0x1B; u-law, A-law: 0x1D).
  An eSCO request is first answered with our one set (EV3 both ways, Tesco 6, 30 bytes, the window asked for if 0 or 2;
  negotiation state 4 for unsupported packet types), three times at most, and then refused. A counter proposal of the
  peer that we can take is accepted as it is (Tesco 6 with 30 bytes each way, the only EV3 set that carries 64 kbit/s;
  Wesco 0 or 2; voice2 narrowed this from any even Tesco 6 to 18, entry 90). As the central we always ask for
  initialization 1 (the host does not see the clock).
- **Evidence**: host tests (`test_lmp_voice_links`: either side asks, a request for 2-EV3 Tesco 12 Wesco 4 answered
  with EV3 Tesco 6 Wesco 2 and then taken, HV1 and u-law refused, three counter proposals then 0x20, voice off
  refused with 0x1A as before, a collision, a host or a controller that says no). Not yet against a phone.
- **Where**: `p4_bt_classic/src/btc_lmp.cpp` (`local_features0`, `sync_check`, `sync_on_req`, `sync_ours_esco`)
- **Status**: in use (host tests)

### 87. EV3 receptions at an offset whose length byte holds 42 bytes
- **Chips**: C3, S3 (central), C6 (peripheral)
- **Origin**: local change (voice, 2026-12-19)
- **Problem**: The radios take as many bytes after the access address as a length byte inside our view of the sync
  word says. An EV3 with 30 bytes is 42 bytes from there (header, payload, CRC), 2 more than a DH1, so an offset
  chosen for 1-slot packets (at least 40) may cut its CRC off.
- **What was done**: `br_pick_offsets` also picks `k_ev3`, the 1-slot choice again with a minimum of 42
  (`BR_EV3_LEN_MIN`), and the C6 port opens voice windows (`max_len` `BR_RX_LEN_EV3`) at it, with the early look
  waiting for 42 bytes (about 404 us) where the length is longer than the answer allows. The C3/S3 port's limit for a
  1-slot window (`C3_RX_LEN_1SLOT`) is 42: as the central it receives at offset 0, whose length byte is our own LAP's
  46.
- **Evidence**: **simulator** (`sim_duplex --voice` with the C6 and C3 receiver models, random LAPs) and **hardware
  measured**: EV3 good packets both ways between the C6 and the C3 (item 88, 89).
- **Gap**: none for peers (a link's access code is the central's, our own); the C3/S3 central depends on the
  derived address's LAP (length byte 46), and a set BD_ADDR whose length bytes are all below 42 would leave it
  without EV3. The C6 peripheral picks offsets for any central.
- **Where**: `br_ll/br_hop.c` (`br_pick_offsets`), `br_ll/br_hop.h`, `c6/main/br_c6_radio.c`
  (`br_c6_schedule_rx_reply`), `port/rwbt/br_c3_radio.c` (`C3_RX_LEN_1SLOT`)
- **Status**: in use

### 88. C3/S3 central: nothing in the slot after a reception; voice instances given to the ACL
- **Chips**: C3, S3 (central)
- **Origin**: local change (voice, 2026-12-19)
- **Problem**: A reception that takes a packet keeps the C3's item busy to the end of the length byte's bytes and
  some 80 us more (`docs/re/c3-slave-timing.md`), about 530 us into a 1-slot slot, and the baseband pre-fetches the
  next entry about 150 us before it starts. An entry queued in the slot right after a voice reception (the next
  central slot) is pre-fetched while that reception is on the air and never starts; the ROM ring then stalls,
  `sch_prog.c` asserts 563 and 560 follow and the interrupt watchdog ends it. The ACL never hit this: its next pair
  is queued after the report. Voice pipelines its pairs, and with Tesco 6 every free central slot of an instance is
  either the one after the voice reception or the one before the next instance's.
- **What was done**: `br_radio_caps_t` `rx_holds_next_slot`, set by the C3/S3 port. A central with it queues no eSCO
  window and refuses `BR_VS_SCO_ADD` with one (or with a T other than 6); the ACL gets no room in a normal instance.
  Instead, `central_yield` gives the ACL a whole instance now and then. That instance's voice slots stay empty (the host
  gets a lost packet and the payload for it is dropped), the ACL pair goes in its slot 2 (1-slot packets, a 1-slot
  window), and slot 4 stays free before the next instance. This happens at most once in 4 instances while the ACL has
  work, once in 128 for its polls otherwise, and every second instance when the peripheral has not been heard on the
  voice link for 32 instances (2026-12-24: at the end of a call it leaves that first, and its answer needs our poll;
  `docs/voice.md`).
  After a removal the ACL waits a free central slot after what is still queued. The port defines
  `BTC_RX_HOLDS_NEXT_SLOT`, so LMP offers and keeps eSCO without a window and holds the peer to 1-slot packets
  (LMP_max_slot 1) while the link is up.
- **Evidence**: **hardware measured** (2026-12-19, C6 AG and C3 HF, mSBC over eSCO EV3 T 6 W 0): before, the C3
  asserted within 100 ms of every audio start (eSCO with a window, and SCO); after, no crash; the C3 received every
  instance it did not give away (0.8 % given to the idle polls), mSBC tone SNR 47 dB over each 5 s. **simulator**:
  `sim_duplex --c3` models the busy radio and fails a run on any item that would stall; with L2CAP frames both ways
  20 % of the instances go to the ACL.
- **Gap**: voice loses a packet for every ACL pair (an mSBC frame for each; since voice2 only the peer's, entry 93),
  so a C3/S3 central has lower voice quality while the ACL is busy (an AT command, LMP) than a C6; T other than 6 is not
  used (LMP no longer agrees to it, entry 90).
- **Where**: `br_ll/br_platform.h`, `br_ll/br_sco.c` (`gap_after_rx`, `central_yield`, `central_fill`,
  `br_sco_acl_room`, `br_sco_add`), `br_ll/br_engine.c` (`br_i_acl_work`, the voice room in `schedule_step`),
  `port/rwbt/br_c3_radio.c` (`c3_radio_caps`), `port/rwbt/port.cmake`, `p4_bt_classic/src/btc_lmp.cpp`
  (`BTC_RX_HOLDS_NEXT_SLOT`), `br_ll/sim/sim_duplex.c` (`busy_until`, `gap_hits`)
- **Status**: in use

### 89. C6 peripheral: a voice instance the radio has no slot for yet is tried again
- **Chips**: C6 (peripheral)
- **Origin**: local change (voice, 2026-12-19)
- **Problem**: The C6 port has 8 radio slots, and a slot whose item the controller still has in its queue after it
  ended is passed over. With an instance's two items, the ACL exchange's two and those of the items just ended, the
  next instance found no slot when it was queued right after the one before, and was counted as missed: every other
  instance (50 % lost, mSBC silent).
- **What was done**: An instance whose items the radio refuses while it can still be reached is tried again at the
  next report (`periph_fill`), and missed only once it is too late. Each instance takes the host's packet once
  (`inst_payload`), whether sent, retried, missed or given away, and the next instance is found from the last one
  queued. The C6 port counts the refusals (`no_slot`).
- **Evidence**: **hardware measured** (2026-12-19): missed instances of the C6 peripheral from 50 % to 1 in 7 000
  (about 1 500 refusals in 5 s, all taken at the next try); good packets 98 to 99 % both ways.
- **Where**: `br_ll/br_sco.c` (`periph_fill`, `inst_payload`, `next_cand`), `c6/main/br_c6_radio.c`
  (`acquire_free_slot`), `c6/main/br_c6_core.c` (`br_c6_peripheral_text`)
- **Status**: in use

### 90. LMP negotiates SCO and eSCO within what the engine takes, SCO after eSCO, a refused link removed
- **Chips**: all (the host); the window rule for C3, S3 (central)
- **Origin**: local change (voice2, 2026-12-22)
- **Problem**: LMP offered only what the port allows but took a peer's counter proposal that `BR_VS_SCO_ADD` then
  refused (a window or a Tesco other than 6 on a C3/S3 central: 0x12), and never learned of the refusal: the peer had
  a link and we had no audio. It also took Tesco 8 to 18 with 30-byte EV3s, which carry less than the 64 kbit/s of
  CVSD and mSBC. A peer that refused eSCO left CVSD to the voice layer's retry and mSBC with nothing.
- **What was done**: `sync_check` holds both roles to what the engine takes (EV3 with 30 bytes at Tesco 6, a window of
  0 or 2, and none as a central that holds the slot after a reception: `voice_hold`, `btc_lmp_set_voice_radio`). Counter
  proposals keep the peer's values where they can (its window, its D as the peripheral, and the air mode), using
  negotiation state 4 up to three times in a transaction before giving the rejection code for the value we could not
  take (0x20, 0x1C, 0x1B; air mode at once, 0x1D). A central answers a peripheral's request with its own (state 0, 1 or
  4; the peripheral's D and timing control flags are the central's to fill in and are not checked). `btc_lmp_sync_open2`
  asks for eSCO and then SCO HV3 for CVSD when eSCO fails, the host told once; the voice layer runs codec negotiation
  again with CVSD when mSBC fails (`hfp_ag_codec_failed`). `BR_VS_SCO_ADD` now answers with its sub-opcode, and a
  refusal after LMP agreed removes the link at LMP level (`btc_lmp_sync_add_failed`, reason 0x0D, the host told).
  LMP_accepted(_ext) must carry the transaction's TID; no request is taken or made during a role switch (0x2A).
  After a review (fix-voice), five more rules were added. The three counter proposals are now per transaction (they were
  counted over the whole link on the peripheral, so a phone that asks 2-EV3 first had its fourth call refused at once).
  SCO with transparent data is refused (0x1D: mSBC without a CRC, which our own requests never ask for). LMP_accepted_ext
  is taken only for an eSCO request and LMP_accepted only for an SCO one (an SCO request after eSCO has the same TID). A
  request of ours refused as a collision (0x23, 0x2A) is retried twice, a second apart, and the host is told only of the
  final outcome (previously it fell back to SCO into the same collision). Finally, no SCO request is sent after our
  controller refuses an agreed eSCO link.
- **Evidence**: **host tests** (`test_lmp_voice_negotiation`, `test_lmp_voice_review`, both builds) and **simulator** (`sim_duplex --lmp-peer`:
  our LMP through the engines and the air against scripted peers that insist on a window, ask 2-EV3 and EV5 at Tesco
  12 first, refuse eSCO, or ask at the same moment; our node in either role and as the C3 central; mSBC refused goes
  to CVSD with the tones checked). **hardware measured**: two boards of ours negotiate as before (eSCO EV3 T 6 W 0
  with mSBC and CVSD, five 5-minute calls, `docs/voice.md`).
- **Gap**: no phone, headset or computer has been tried; the scripted peers follow the Core Spec as read here, and a
  stack that behaves otherwise (one that refuses ours with 0x23 and never sends its own, say) fails that attempt after
  two more tries. Renegotiating the parameters of a link that is up is refused (0x20).
- **Where**: `p4_bt_classic/src/btc_lmp.cpp` (`sync_check`, `sync_ours_esco`, `sync_neg`, `sync_on_req`,
  `sync_outcome`, `btc_lmp_sync_open2`, `btc_lmp_sync_add_failed`), `btc_host.cpp` (`cb_sync_add`, the SCO_ADD answer,
  `voice_work`), `br_ll/br_engine.c` (`BR_VS_SCO_ADD`), `src/softbr_voice.c` (`open_sync`, `sync_failed`), `src/hfp.c`
  (`hfp_ag_codec_failed`), `br_ll/sim/sim_duplex.c` (`lmp_negotiate`, `pe_on_lmp`)
- **Status**: in use

### 91. Each slot hops on the map in force at its own clock (map changes during a call)
- **Chips**: all
- **Origin**: local change (voice2, 2026-12-22); upstream switched maps in `br_i_afh_at`
- **Problem**: Upstream put the new map in force at the first item queued at or past the instant. Voice queues items
  out of time order (the C6 peripheral's exchange is armed after the next instance's voice item, and an ACL pair goes in
  before an instance queued ahead). As a result, an item for a slot before the instant could hop on the new map, or one
  after it on the old, while the peer switched at the instant; that lost a packet at every map change. And no map
  changed during a call at all: the adaptive map is the A2DP stream task's, which a voice host does not run, and the
  controller's channel counts came from ACL pairs only, which a call has few of.
- **What was done**: `br_i_afh_at(e, clk)` returns the hop state in force at `clk` (using the map waiting for its
  instant in `afh_next` from the instant on) and makes it the only one once an item well past the instant is queued.
  `br_i_afh_pend` takes a map for an instant, sent or received (one still waiting takes over first; an instant already
  past takes effect at once, Core Spec Vol 2 Part C 4.1.4). `BR_VS_SET_AFH` is refused (0x0C) before the last map's
  instant (Part C 4.1). The central's voice pairs count in the channel statistics; the voice host's event task reads the
  window every 10 s and updates the map (`btc_afh.h`) when the audio link was up all through it.
- **Evidence**: **simulator** (`sim_duplex --afh-change`: six map changes during SCO, eSCO with a window, a C3 central
  and the C6 receiver model, both roles: no packet lost beyond the phase without changes, none sent off the map).
  **hardware measured** (2026-12-22): the C3 central changed the map every 20 s (every channel, 20 to 58 left out, the
  even ones) during 5-minute calls: 15 changes a call, good packets and SNR as without changes (`docs/voice.md`).
- **Gap**: the central sends a new map once the last one's instant has passed; it does not wait for the baseband
  acknowledgement of the last LMP_set_AFH as well (maps come 10 s apart at the least). Not run against a phone's
  central (whose maps the C6 peripheral would follow).
- **Where**: `br_ll/br_engine.c` (`br_i_afh_at`, `br_i_afh_pend`, `br_i_chan_count`, `BR_VS_SET_AFH`), `br_slave.c`
  (`sl_sniff_lmp`, `sl_link_arm`), `br_sco.c` (`central_queue`, `periph_queue`, `central_rx`), `btc_host.cpp`
  (`voice_work`), `br_ll/sim/sim_duplex.c` (`afh_phase`, `afh_check_tx`)
- **Status**: in use

### 92. The peripheral's second free central slot, and a central that sends its ACL only there (test)
- **Chips**: C6 (peripheral); the test on any central
- **Origin**: local change (voice2, 2026-12-22)
- **Problem**: Our central sends its ACL in the first free central slot after the voice slots, and the peripheral was
  only known to listen there; a central of another make may send in the second (slot 4 at Tsco 6) instead.
- **What was done**: Measured, not changed: the peripheral arms its exchange from the reservation, and when the first
  free slot's window closes empty its report comes early enough to arm the second as well. After it answers a packet in
  the first, its report comes about 200 us before the second, short of its lead (about 700 us on the C6). Hearing both
  on every instance would require arming the second exchange before the first's outcome and picking its answer in the
  radio interrupt (two exchanges at once, taking three of the C6's four pairs along with the voice item), which is not
  done.
  `BR_SCO_FLAG_ACL_SECOND` (a test, default off) makes our central send its ACL in the second free slot only; a C3/S3
  central then gives up the next instance too. Taken only where there is a second free slot (no window, or a C3/S3
  central): at Tsco 6 with a window the slot after it is the only one, and with the test on the ACL never had room
  (fix-voice; `sim_duplex --voice esco-w --acl-second` lost its L2CAP frames, LMP included). The central's wait for
  the ACL's room before the next instance looks at the slot the ACL goes in (it looked at the first).
- **Evidence**: **simulator** (`sim_duplex --acl-second`, C6 receiver model: 847 of 851 pairs heard in the second
  slot, checked since fix-voice; with a window: declined, the first slot used, 854 of 865 heard). **hardware measured** (2026-12-22, C3 central with an L2CAP echo load, C6 peripheral): with the test on, the
  C6 armed an exchange in the second free slot in 94 % of the instances and heard 98.8 % of the C3's 4 848 pairs there
  (96.7 % of 5 438 in the first slot without it); echo answers at 90 % of the first slot's rate (`docs/voice.md`).
- **Gap**: a central that sends ACL in both free slots of one instance has its second packet answered an instance
  later (half the ACL rate it could have next to voice; nothing is lost).
- **Where**: `br_ll/br_sco.c` (`br_sco_acl_room`, `br_sco_periph_acl_room`, `central_yield`, `br_sco_room_pos`,
  `br_sco_acl_count`), `br_slave.c` (`sl_link_arm`, `sl_link_done`), `br_proto.h` (`BR_SCO_FLAG_ACL_SECOND`)
- **Status**: test option; the counters in use

### 93. C3/S3 central: our voice packet still goes out in an instance given to the ACL
- **Chips**: C3, S3 (central)
- **Origin**: local change (voice2, 2026-12-22)
- **Problem**: An instance given to the ACL (entry 88) was empty both ways: a lost packet for each side, an mSBC frame
  each, 0.8 % of instances while the ACL is idle and up to one in 4 while it is busy.
- **What was done**: Only the reception is left out: our packet goes in the reserved slot as a transmission alone
  (`schedule_tx`, no reception in the slot after it), so the ACL pair can still start two slots later; the item is
  freed by its TX report. Where the radio has no room for it the instance is given up whole as before.
- **Evidence**: **simulator** (`sim_duplex --c3`: with L2CAP frames both ways the peripheral's good share went from
  about 76 % to 97 %, the central's unchanged; no item lost to the busy radio). **hardware measured** (2026-12-22,
  four 5-minute calls, C3 central, C6 peripheral): the C6's good packets from 99.19 to 99.20 % to 99.99 % (3 to 6
  lost in 82 000), its mSBC tone from 47 to 51 dB to 73.5 to 74.5 dB; with an echo load (one instance in 6 given to
  the ACL) 99.96 % at the C6; no assert of the C3's schedule.
- **Gap**: the peer's packet of such an instance is still lost (an mSBC frame for the C3's speaker).
- **Where**: `br_ll/br_sco.c` (`central_queue_tx_only`, `central_yield`, `br_sco_on_tx`)
- **Status**: in use

---

### 106. eSCO peripheral: silent voice slots shared with the ACL until the central is heard
- **Chips**: all (engine); seen with a C3 as the central and a C6 as the peripheral
- **Origin**: local change (2026-12-24)
- **Problem**: The peripheral reserves the voice slots when it sends its LMP_accepted_ext, the central when it hears it. An
  idle central polls every 24 slots, which is four instances of Tesco 6: always at the same place in an instance, and in
  one of three cases that is the reserved slot. The peripheral listened for voice only there, never heard the central
  again, the acceptance never got out, and the link ended after 5 s by supervision timeout. In 0.2.0 as well.
- **What was done**: As long as the central has not been heard on the voice link, and again after 32 instances in a row
  without it (120 ms), the peripheral gives half of the instances to the ACL, picked by a hash of their number so that no
  poll rhythm fits (`sco_given`). The first voice packet heard ends it. The host still gets one packet per instance.
- **Evidence**: **simulator** (`sim_duplex --voice-late 6000`: the peripheral 6 s ahead of an idle central, at each of the
  three offsets): the link was lost in 48 of 48 runs before and held in 48 of 48 after. **Hardware** (C3 gateway, C6
  hands-free, mSBC, both restarted before each call, 2026-12-24): before, 8 calls, 3 with the link lost (0x08) and 2 with
  the C3's controller stopped by its own assert (`sch_prog.c` 563) as voice started; after, 24 calls on three pairs of
  builds, among them the old C6 firmware against the new C3, without a lost link or an assert.
- **Where**: `components/softbr_a2dp/third_party/softbr/br_ll/br_sco.c` (`sco_given`, `periph_fill`,
  `br_sco_periph_acl_room`)
- **Status**: in use

## Audio

### 53. Software 40 dB volume attenuation when peer rejects AVRCP SetAbsoluteVolume
- **Chips**: all
- **Origin**: upstream (`esp32-p4-c6-le-audio` v0.2.1, MIT)
- **Problem**: Some Bluetooth sinks do not support AVRCP `SetAbsoluteVolume`, leaving the user with no volume control if the host relies solely on AVRCP.
- **What was done**: When the peer accepts AVRCP `SetAbsoluteVolume`, the host sends full-scale audio (`peer_sets_volume = true`) and lets the sink's DAC control volume. If the peer rejects it, `btc_host.cpp` applies a 40 dB software gain curve (`vol_to_gain_q15`) to PCM (or to SBC subband samples in stored-SBC mode).
- **Evidence**: **hardware measured** across tested headsets.
- **Where**: `components/softbr_a2dp/third_party/softbr/p4_bt_classic/src/btc_l2cap_avdtp.cpp` `handle_avctp_pdu()`, `components/softbr_a2dp/third_party/softbr/p4_bt_classic/src/btc_host.cpp` `stream_worker_task()`, `bt_classic_set_volume()`
- **Status**: in use

### 54. RTP sequence and timestamp advance only when a media packet is accepted
- **Chips**: all
- **Origin**: upstream (`esp32-p4-c6-le-audio` v0.2.1, MIT)
- **Problem**: If `btc_upper_send_media()` incremented RTP sequence and timestamp before checking whether the lower layer accepted the packet, retrying the same queued packet on backpressure would look like multiple lost packets to the sink.
- **What was done**: `u->rtp_seq` and `u->rtp_timestamp` advance only after `send_l2cap_untraced()` returns true; explicit drops call `btc_upper_skip_media_packet()` instead.
- **Evidence**: **hardware measured** (upstream A2DP streaming); verified in `btc_media_queue.h` tests.
- **Where**: `components/softbr_a2dp/third_party/softbr/p4_bt_classic/src/btc_l2cap_avdtp.cpp` `btc_upper_send_media_packet()`, `btc_upper_skip_media_packet()`
- **Status**: in use

### 55. Credit-paced USB-Serial-JTAG intake in a2dp_wav
- **Chips**: all (example app)
- **Origin**: local change
- **Problem**: ESP-IDF's `usb_serial_jtag` driver provides no USB backpressure and silently drops incoming audio bytes that overflow its 8 KB RX ring. `printf` can also split or drop lines when the console TX ring is full.
- **What was done**: `examples/a2dp_wav` and `tools/play_wav.py` implement a credit protocol: the board sends atomic `"SBRK <bytes>"` lines via `usb_serial_jtag_write_bytes()` every 2048 bytes (and every 20 ms while idle so a lost credit cannot stall the transfer), and the host keeps at most 6144 bytes ahead of the last credit.
- **Evidence**: **hardware measured**; used to stream 30 s WAV tracks over USB to C6, C3, and S3 boards (2026-12-09).
- **Where**: `examples/a2dp_wav/main/main.c` `send_credit()`, `play_track()`, `tools/play_wav.py` `WINDOW`, `reader()`, `send()`
- **Status**: in use (example app)

---

### 107. Signalling keeps four transmit slots that music does not get
- **Chips**: all (host)
- **Origin**: local change (2026-12-24)
- **Problem**: The engine holds 12 frames to send. The host counted on eight of them, "leaving four for signalling", but
  media and signalling both took from the eight, and a frame that finds none free is dropped by the sender. While music
  plays, the eight are usually taken. Lost that way: AVRCP notifications (each registration is good for one, so the
  event never came again), questions of the controller, volume changes. In 0.2.0 as well.
- **What was done**: Only the media channel stops at eight; every other frame may take the last four
  (`kSignalCreds`). AVRCP keeps what it still could not send, or was not answered, for a later tick (`ct_tick`,
  `tg_poll`), and a volume that did not go out is sent again (`vol_due`).
- **Evidence**: **hardware measured** (C3 to C6 and back, a new track every 5 s): one play position in 45 s before, 58 in
  40 s after; repeat and shuffle changes missing on the C3 before, all there after. **Host tests** with 5, 10 and 20 % of
  the AVRCP frames lost on both sides (`test_avrcp.cpp:test_lost_frames`).
- **Where**: `components/softbr_a2dp/third_party/softbr/p4_bt_classic/src/btc_host.cpp` (`cb_send_l2cap_pdu`),
  `btc_avrcp.cpp`
- **Status**: in use

### 120. A question about the state must not lift the task that asks
- **Chips**: all (host)
- **Origin**: local change (2026-12-26)
- **Problem**: `softbr_a2dp_get_status` took two locks that the stream task (priority 19) also takes. FreeRTOS lifts the
  holder of a mutex to the priority of the task that waits for it, and lowers it again only once it holds no mutex
  at all. An application that asked while it held a lock of its own, as a user interface does while it draws, could stay at
  19 until it let go of that lock. A task below 19 that brings the sound did not run meanwhile. In an application that
  drew a page in 0.7 to 1 s on an ESP32-C3 the music stopped for 806 ms, once in 50 to 60 pages. In 0.2.0 as well.
  No counter showed it: a writer that stays away for more than 60 ms counts as one that has stopped.
- **What was done**: The functions that only tell the state copy with the scheduler suspended and only if the lock is free (`read_briefly`);
  otherwise they try again one tick later. On one core nobody can begin to wait for the lock meanwhile. On a chip with
  two cores (ESP32-S3) the other core still can. The silence that was sent is counted (`pcm_silence_ms`, "silence" in
  `softbr_a2dp_diag_text`), pauses included.
- **Evidence**: **hardware measured** (C3 to C6, 90 s with 14 pages, the status asked 300 times for each drawing to make
  it likely). Before: stops of 418 and 536 ms, with the drawing task seen at priority 19. After: none, and the drawing
  task never above the application's own ones.
- **Where**: `components/softbr_a2dp/third_party/softbr/p4_bt_classic/src/btc_host.cpp` (`read_briefly`,
  `bt_classic_get_status`, `bt_classic_get_diag`, `bt_classic_saved`)
- **Status**: in use

## Memory

### 56. C6 HP-SRAM allocation from controller global pool with user_blk[20] = 0x02
- **Chips**: C6
- **Origin**: upstream (`esp32-p4-c6-le-audio` v0.2.1, MIT)
- **Problem**: The C6 BLE baseband requires its `sch` (72 B), `ls` (120 B), `user_blk` (36 B), descriptors, and TX/RX buffers (288/304 B) to reside in controller-accessible HP-SRAM blocks, and the controller's precheck normally re-applies RX buffer reuse logic on user blocks.
- **What was done**: `br_c6_radio_init()` allocates 8 slots from the controller's own global block pool via `r_ble_lll_mmgmt_global_block_malloc()` and sets `user_blk[20] = 0x02` (`rxbuffer_reuse_unapply`) so the controller precheck is a no-op. Example `sdkconfig.defaults.esp32c6` sets `CONFIG_BT_LE_MAX_CONNECTIONS=6` so the pool is large enough.
- **Evidence**: **hardware measured**; required on all C6 builds. Whether fewer than 6 connections suffices has not been bench-tested (`PORT.md`).
- **Where**: `components/softbr_a2dp/third_party/softbr/c6/main/br_c6_radio.c` `alloc_one_slot()`, `components/softbr_a2dp/port/esp32c6/PORT.md`, `examples/a2dp_tone/sdkconfig.defaults.esp32c6`
- **Status**: in use

### 57. C6 two-crash RTC/NVS safety fuse with 180 s forgiveness
- **Chips**: C6
- **Origin**: upstream (`esp32-p4-c6-le-audio` v0.2.1, MIT)
- **Problem**: Because Soft-BR runs inside the C6 BLE controller, a crash loop in Soft-BR could brick BLE and Wi-Fi on a board. Conversely, an early fuse without time decay permanently disabled Classic after two crashes 6 minutes apart (upstream's board, 2026-11-11).
- **What was done**: `br_c6_crash.c` counts Soft-BR crashes across resets (in RTC RAM and NVS) and refuses to start Soft-BR after 2 crashes, leaving stock BLE and Wi-Fi running. After 180 s of quiet operation, a separate low-priority task (`br_ok`) clears the crash counter in NVS without blocking the LL or timer tasks on flash writes.
- **Evidence**: **hardware measured**; upstream's board (2026-11-11).
- **Where**: `components/softbr_a2dp/third_party/softbr/c6/main/br_c6_crash.h` `BR_CRASH_LIMIT`, `BR_CRASH_FORGIVE_SECS`, `br_crash_boot()`, `br_crash_forgive()`, `components/softbr_a2dp/third_party/softbr/c6/main/br_c6_crash.c`, `components/softbr_a2dp/third_party/softbr/c6/main/br_c6_core.c` `reset_is_crash()`, `crash_forgive_task()`, `crash_guard_allows()`
- **Status**: in use

### 58. C6 panic black box with --wrap=esp_panic_handler and ROM printf capture
- **Chips**: C6
- **Origin**: upstream (`esp32-p4-c6-le-audio` v0.2.1, MIT)
- **Problem**: When the closed-source C6 BLE controller asserts or panics inside an interrupt or on a headless coprocessor, the console output is lost across reboot, hiding the assertion file and line number.
- **What was done**: `port/esp32c6/port.cmake` links with `-Wl,--wrap=esp_panic_handler`. On panic, `br_c6_core.c` saves PC, RA, SP, mcause, mtval, 24 code-pointing stack words, and a 96-byte ring fed by ROM printf channel 2 (`rom_tail_putc`, which captures `"BLE assert: line N in function F..."`) into `RTC_NOINIT_ATTR`, then persists it to NVS on the next boot.
- **Evidence**: **hardware measured**; captured the `r_ble_lll_mmgmt_block_copy` line 912 assert on 2026-11-12 (item 20).
- **Where**: `components/softbr_a2dp/third_party/softbr/c6/main/br_c6_core.c` `__wrap_esp_panic_handler()`, `rom_tail_putc()`, `crash_dump_save()`, `box_start()`, `box_trace()`, `components/softbr_a2dp/port/esp32c6/port.cmake`
- **Status**: in use

### 59. RAM-cached asynchronous NVS bond store
- **Chips**: all
- **Origin**: upstream rule (`bt_classic.h` `bt_classic_kv_t`); local implementation (`sbr_store.c`, `kv_cache.c`)
- **Problem**: NVS flash erases and writes disable flash cache and stall the CPU, and cannot be called from PSRAM-stacked threads or real-time audio/radio paths.
- **What was done**: `kv_cache.c` serves all `bt_classic_kv_t` `get`/`set`/`erase` calls from a 4-slot RAM cache under a spinlock, tracking a per-slot generation counter. A dedicated priority-2 task (`sbr_store` in `sbr_store.c`) flushes dirty slots to NVS outside the lock and zeroes the temporary static copy of link keys afterwards.
- **Evidence**: **hardware measured**; saved and reloaded the bonds of commercial headphones across reboots on C6, C3, and S3 (2026-12-09).
- **Where**: `components/softbr_a2dp/src/sbr_store.c` `sbr_store_init()`, `sbr_store_sync()`, `sbr_store_kv()`, `flush_task()`, `components/softbr_a2dp/src/kv_cache.c` `kv_cache_init()`, `kv_cache_set()`, `kv_cache_get()`, `kv_cache_erase()`, `kv_cache_flushed()`, `kv_cache_next_dirty()`, `components/softbr_a2dp/third_party/softbr/p4_bt_classic/include/bt_classic.h` `bt_classic_kv_t`
- **Status**: in use

### 60. C3/S3 gptimer functions and ISR forced into IRAM
- **Chips**: C3, S3
- **Origin**: local change
- **Problem**: The C3/S3 end-abort `gptimer` ISR must fire reliably even while flash cache is disabled (for example during NVS bond flushes); running the timer control functions or ISR from flash causes cache-disabled crashes or missed aborts.
- **What was done**: `br_c3_radio.c` enforces `CONFIG_GPTIMER_CTRL_FUNC_IN_IRAM=y` and `CONFIG_GPTIMER_ISR_IRAM_SAFE=y` at compile time with `#error` checks, and example `sdkconfig.defaults` enable both.
- **Evidence**: **hardware measured**; required on C3 and S3 builds (compile-time enforced).
- **Where**: `components/softbr_a2dp/port/rwbt/br_c3_radio.c` `CONFIG_GPTIMER_CTRL_FUNC_IN_IRAM`, `CONFIG_GPTIMER_ISR_IRAM_SAFE`, `examples/a2dp_tone/sdkconfig.defaults.esp32c3`, `examples/a2dp_tone/sdkconfig.defaults.esp32s3`
- **Status**: in use

---

## Build

### 61. C6 build-time libble_app.a symbol weakening and verification
- **Chips**: C6
- **Origin**: upstream (`esp32-p4-c6-le-audio` v0.2.1, MIT); locally trimmed to 1 symbol and packaged via `project_include.cmake`
- **Problem**: Hooking `r_ble_lll_sched_pop_executed_sch` inside Espressif's prebuilt `libble_app.a` without modifying ESP-IDF requires overriding a strong symbol while still being able to call the original function.
- **What was done**: `project_include.cmake` runs before component processing, copies `libble_app.a` into the build directory, uses `objcopy --weaken-symbol` to weaken `r_ble_lll_sched_pop_executed_sch` and add an `orig_` alias, overrides the prebuilt library target via `add_prebuilt_library`, and runs `verify_hooks.py` on the final ELF to confirm the hook took effect.
- **Evidence**: **hardware measured**; used by every C6 build.
- **Where**: `components/softbr_a2dp/project_include.cmake`, `components/softbr_a2dp/port/esp32c6/cmake/ble_hooks.cmake`, `components/softbr_a2dp/port/esp32c6/cmake/patch_ble_lib.cmake`, `components/softbr_a2dp/port/esp32c6/cmake/verify_hooks.py`
- **Status**: in use

### 62. ESP-IDF v5.5.5 version guard for binary offsets and hooks
- **Chips**: all
- **Origin**: local change
- **Problem**: Both the C6 `libble_app.a` hook/struct offsets and the C3/S3 ROM/EM offsets (`p_lld_env[216]`, `sch_prog_env`, `r_ip_funcs_p`) depend on exact ESP-IDF v5.5.5 binaries and can break silently on another IDF release.
- **What was done**: `components/softbr_a2dp/CMakeLists.txt` checks `IDF_VERSION_MAJOR/MINOR/PATCH` and emits a configure-time warning if it is not `5.5.5`.
- **Evidence**: **static analysis only** (offsets verified against ESP-IDF v5.5.5 binaries).
- **Where**: `components/softbr_a2dp/CMakeLists.txt`
- **Status**: in use

### 63. C6 controller task stack size, LE sleep, and br_host priority Kconfig requirements
- **Chips**: C6
- **Origin**: upstream (`esp32-p4-c6-le-audio` v0.2.1, MIT) with local Kconfig glue
- **Problem**: Soft-BR's engine runs directly inside the C6 BLE controller LL task, which overflows its default stack when running E0/framing/HCI logic. `br_c6_core.c` also requires `CONFIG_ESP_DEFAULT_TASK_PRIO` (set to 22 by `esp_hosted` upstream, absent in standalone builds) and `CONFIG_BT_LE_SLEEP_ENABLE=y` / `CONFIG_BT_LE_HCI_INTERFACE_USE_RAM=y` (reason for `CONFIG_BT_LE_SLEEP_ENABLE=y` not recorded in the repo).
- **What was done**: `Kconfig` defines `ESP_DEFAULT_TASK_PRIO` (default 22) for C6, and `sdkconfig.defaults.esp32c6` sets `CONFIG_BT_LE_CONTROLLER_TASK_STACK_SIZE=8192`, `CONFIG_BT_LE_HCI_INTERFACE_USE_RAM=y`, and `CONFIG_BT_LE_SLEEP_ENABLE=y`.
- **Evidence**: **hardware measured**; required on all C6 builds (`examples/a2dp_tone/sdkconfig.defaults.esp32c6`). Why `CONFIG_BT_LE_SLEEP_ENABLE=y` is needed is not recorded.
- **Where**: `components/softbr_a2dp/Kconfig`, `examples/a2dp_tone/sdkconfig.defaults.esp32c6`, `components/softbr_a2dp/port/esp32c6/PORT.md`
- **Status**: in use

### 64. C3/S3 RAM copy of r_plf_funcs_p for assert-time schedule tracing
- **Chips**: C3, S3
- **Origin**: local change
- **Problem**: When debugging `sch_prog.c` 555/560/563 asserts on C3/S3, the ROM assert handler aborts before task code can inspect the ET ring. The platform function table `r_plf_funcs_p` lives in flash/ROM and cannot be patched in place.
- **What was done**: Under `CONFIG_SOFTBR_RW_PROG_TRACE`, `br_c3_radio.c` copies the platform function table to RAM (`s_plf_copy`), replaces its assert callbacks (`assert_err`, `assert_param`, `assert_warn`) to dump a 64-entry schedule ring buffer and every ET status before forwarding to the ROM assert, and points `r_plf_funcs_p` at the RAM copy. Since 2026-12-26 `end_tmr_cb` also dumps the trace when an item has had to be aborted 6 times (entry 118).
- **Evidence**: **hardware measured**; built and used on C3 (2026-12-05 to 2026-12-09) to diagnose `sch_prog.c` 560/563 asserts.
- **Where**: `components/softbr_a2dp/port/rwbt/br_c3_radio.c` `CONFIG_SOFTBR_RW_PROG_TRACE`, `tr()`, `s_plf_copy`, `br_c3_radio_dump_prog()`, `hook_controller_asserts()`, `hook_assert_err()`, `hook_assert_param()`, `components/softbr_a2dp/Kconfig`
- **Status**: off by default (`CONFIG_SOFTBR_RW_PROG_TRACE=n`)

---

## Flashing and the USB port

### 122. Restarting the board from the browser after flashing
- **Chips**: all (web page)
- **Origin**: local change (2026-12-28)
- **Problem**: On the ESP32-C6, a restart through `LP_AON_SYS_CFG_REG` (bit 31 of `0x600B1034`, which restarts only the
  HP system) goes back to the ROM loader when the loader was entered over the USB port, probably because the chip does
  not read the boot mode again. The page used that write at first, and a new installation did not start.
- **What was done**: The page leaves the restart to esptool-js: DTR off, then a pulse on RTS, which resets the whole chip.
  Before that it clears the flag with which a program can ask for the loader, since the flag outlives a restart: bit 30 of
  `0x600B1034` on the C6, bit 0 of `RTC_CNTL_OPTION1_REG` (`0x6000812C`) on the S3.
- **Evidence**: **hardware measured** (Chromium 151). C6: the register alone never started the program (0 of 6), a pulse
  on RTS with DTR off always did (3 of 3). With the final page 5 of 5 installations started on the C6 and 3 of 3 on the
  C3. The S3 part has not run on hardware.
- **Where**: `web/src/flash.js` (`STAY`, `install`)
- **Status**: in use

### 123. Opening the USB port from a browser without restarting the board
- **Chips**: all (USB-Serial-JTAG, web page)
- **Origin**: local change (2026-12-28)
- **Problem**: The USB port restarts the chip when RTS is on and DTR is off. The operating system turns both on when a
  program opens the port. Turning both off in one `setSignals` call restarted an ESP32-C3 each time (reset reason
  `0x15`, `USB_UART_CHIP_RESET`), so every reload of the page cut the music and the Bluetooth connection.
- **What was done**: The page turns RTS off first and DTR in a second call.
- **Evidence**: **hardware measured** (C3, Chromium 151 on Linux, each way twice): both at once and DTR first restarted
  the board both times. RTS first, both left on, and only opening the port never did.
- **Where**: `web/src/board.js` (`open`)
- **Status**: in use

### 124. Chromium on Linux loses a port that Python has used
- **Chips**: all (web page)
- **Origin**: local change (2026-12-28)
- **Problem**: pyserial, which esptool and `idf.py monitor` use, sets `VMIN` to 0, and Linux keeps that for the next
  program. A read with nothing to read then gives 0 bytes at once. Chromium takes 0 bytes for an unplugged device and ends
  the port with "The device has been lost", a few milliseconds after it was opened. A page can't change `VMIN`.
- **What was done**: The page notices that the port went away while it was being opened, and on Linux tells the user to run
  `stty -F /dev/ttyACM0 min 1`.
- **Evidence**: **hardware measured** (C3, Chromium 151): lost every time with `min = 0`, never with `min = 1`.
- **Where**: `web/src/board.js` (`PortLost`), `web/src/main.js` (`LOST`)
- **Status**: in use
