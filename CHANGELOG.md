# Changelog

Notable changes to BareTooth, called softbr-a2dp up to 0.2.0. The format follows [Keep a
Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses semantic versioning (`library.json`,
`idf_component.yml`).

## [Unreleased]

### Added
- **A music player in the browser**: a [web page](https://pcider.github.io/baretooth/) installs a player on an ESP32-C3, S3
  or C6 and plays music files from your computer on Bluetooth headphones ([how to use it](web/README.md)).
- **A profiler** for the ESP32-C3 and C6 (`CONFIG_SOFTBR_PROFILER`, `tools/profile.py`). It shows which parts of the
  library, which functions and which source lines take the processor's time, and compares two builds
  ([docs/testing.md](docs/testing.md#profiling-a-board)).

### Changed
- **Less work for the processor**, so more of it is free for your program:

  | | Load before | now |
  |---|---|---|
  | ESP32-C6 receives music | 58 % | 33 % |
  | ESP32-C3 receives music | 58 % | 46 % |
  | ESP32-C3 sends music | 35 % | 30 % |
  | ESP32-C6 sends music | 30 % | 23 % |
  | ESP32-C6 in a call | 68 % | 57 % |

  Measured between a C3 and a C6. [docs/optimisations.md](docs/optimisations.md) has the details in entries 70 and 78 to 80.
- With the standard memory setting the library takes 6.5 KB more RAM on an ESP32-C6 than 0.3.0 and 1.6 KB more on a C3.
  With the low setting it is 1.2 KB more on a C6 and as much as before on a C3.
- **Packet coding, hopping, encryption and saved pairings are written anew** from the Bluetooth specification. Other
  devices notice no difference, and saved pairings stay valid. The files are listed in
  [UPSTREAM.txt](components/softbr_a2dp/third_party/softbr/UPSTREAM.txt).
- **The documents are shorter and plainer.** Technical detail moved from the READMEs to [docs](docs/README.md).

### Removed
- `BR_CONST_TABLES`: the tables it moved to flash no longer exist. A build that still sets it works as without it.

### Fixed
- **Better sound from an ESP32-C6 to a C3 or S3**: 289 kbit/s instead of 240 with the standard memory setting. The receiving
  board missed some packets right after its own answers, and they had to be sent again.
- Encryption with a key shorter than 16 bytes used a wrong key, so a link to a device that insists on one failed.
- **Connecting follows the order phones use**: the connection is completed first, and pairing and encryption come after it.
  A speaker that checked the key at the same moment as this board could end up with a different one, and nothing sent after
  that arrived. A speaker that asked for encryption on a link that already had it could wait for a start that never came.
  With a speaker that got no sound before, a new pairing played in 6 of 6 tries on an ESP32-S3 (reported and tested by
  gerontec, pull request 2). Pairing takes up to a second longer with a device that leaves out its own check of the new key.
- In Sniff mode with short meetings, as Android asks for them, everything this board sent after its first packet (keys,
  volume) got stuck until Sniff mode ended. New in 0.3.0.

## [0.3.0] - 2026-12-27

### Added
- **Features can be left out to save flash**: options under "BareTooth" > "Features", or `SOFTBR_WITH_...` macros
  with PlatformIO. What each one saves is in [options.md](components/softbr_a2dp/docs/options.md#features).
- **Memory sizes** standard, low or custom, with what each one trades.
- **Buffered sound can be kept encoded**, which takes a sixth of the memory (`BTC_MEDIA_AHEAD_MS`, off by default). The
  application can then go longer between two writes with a smaller buffer. The low memory setting uses it: 7 KB less
  heap, and 100 ms instead of 75.
- **AAC files can be sent without re-encoding** (`softbr_a2dp_use_aac`, `softbr_a2dp_write_aac`, `examples/a2dp_aac`) to
  headphones that support AAC. Off by default.
- **A running connect or search can be cancelled** from another task: `softbr_a2dp_cancel`, `softbr_a2dp_sink_cancel`,
  `softbr_voice_cancel`.
- `softbr_a2dp_diag_text` shows how many frames the other side has confirmed.
- **Track information from a source**: title, artist, album, genre, length and position, repeat and shuffle, play status
  and battery, for car radios and speakers that show them, with the names of repeat, shuffle and the other modes for
  their menus (`softbr_a2dp_set_track`, `softbr_a2dp_set_play_status`, `softbr_a2dp_set_player_mode`,
  `softbr_a2dp_set_battery`). A source now also notices the volume buttons on headphones that only report them as a
  notification.
- **More from the source on a sink**: titles of up to 127 bytes (63 before), also from players that send them in parts,
  the genre, repeat and shuffle (`softbr_a2dp_sink_set_player_mode`), the source's battery and ours.
- New keys: fast forward and rewind (held down), and mute.
- **More call features, as on phones**: a second call that waits, is held, swapped or joined (`softbr_voice_calls`),
  touch tones (`softbr_voice_tones`), the phone's voice recognition (`softbr_voice_assistant`), a ring tone from the
  gateway, the headset's battery at the phone and the phone's signal, battery and roaming at the headset. On by default,
  `SOFTBR_VOICE_CALL_OPTIONS` leaves it out.
- A hands-free unit can dial: `softbr_voice_dial_number`. It knows the numbers of all calls, including those already
  running when it connected, sees when the phone joins two of them, and can end or hold one of the two.
- The name of the phone's network (`network`, `SOFTBR_VOICE_EVT_NETWORK`). Applications that cancel echo themselves can
  ask the other side to turn its own cancelling off (`echo_cancelling`, `SOFTBR_VOICE_EVT_ECHO`).
- **Music and calls on the same connection**, as on headphones and phones: call `softbr_voice_init` after
  `softbr_a2dp_sink_init` or `softbr_a2dp_init`. A call interrupts the music, which resumes by itself afterwards. The
  call can come out of the sink's I2S output. Before, a board could only be one of the three (source, sink or voice)
  until it restarted.
- **What the phone's assistant is doing**, for headsets with lights or a display, both ways: whether it listens, thinks
  or speaks, and what it heard and says as text (`assistant_status`, `SOFTBR_VOICE_EVT_ASSISTANT_STATE`, `_TEXT`). A
  helmet or a car can tell the phone that its safety mode is on (`softbr_voice_set_safety`).
- **An incoming call can be put on hold instead of answered** (response and hold), both ways:
  `softbr_voice_hold_ringing`, and `value` 5 of `SOFTBR_VOICE_EVT_CALL`. A headset with voice dialling of its own can
  ask the phone for the number that goes with a new voice tag (`softbr_voice_ask_tag_number`, and `voice_tags` as the
  phone).
- **Names and services while searching** (extended inquiry response), both ways: `softbr_a2dp_scan` knows most devices'
  names without connecting to each, `softbr_a2dp_device_t` says in `services` what a device can do, and phones that
  search see the board's name at once. On by default, `SOFTBR_EIR` leaves it out.
- **Pairing that a person confirms** (`softbr_a2dp_set_pairing`): a button on the board, a display on which the same six
  digits appear as on the phone, or keys to type what the phone shows (`softbr_a2dp_pairing_key`). It works for sources,
  sinks and calls. If the application does not use this function, a device pairs by itself, as before.
- **Pairing with a block of data** that the devices exchange over NFC, a cable or another radio (Out of Band):
  `softbr_a2dp_oob_create` and `softbr_a2dp_oob_accept`. Each side then knows it is pairing with the right device,
  without a display or a question. Off by default, `SOFTBR_OOB` (3.0 KB).
- **What a device has to prove** (`softbr_a2dp_set_security`): the application can insist on a pairing that was checked,
  or on Secure Connections, and devices that cannot do it are refused. `softbr_a2dp_bonds` says for each device how its
  pairing was checked. Even without any setting, when the board connects to a device whose pairing was checked and that
  device says it has lost the key, only another checked pairing is accepted. Somebody else with the same address gets no
  further.
- **Folders and tracks** (AVRCP browsing), both ways: a source shows its library to a car radio, which picks what plays
  (`softbr_a2dp_set_library`), and a sink with a display goes through the phone's (`softbr_a2dp_sink_browse_open`),
  looks for a name in it and puts tracks into the list that plays. The music goes first: browsing uses the gaps it
  leaves. Off by default, `SOFTBR_BROWSING` (18.4 KB).
- **Pictures of the tracks** (AVRCP cover art), both ways: a source gives the JPEG of the track that plays to a car
  radio (`softbr_a2dp_set_cover`), and a sink with a display gets the phone's (`softbr_a2dp_sink_set_cover_cb`). With
  browsing on as well, also those of the tracks in the lists (`picture` of the library,
  `softbr_a2dp_sink_browse_picture`). Off by default, `SOFTBR_COVER_ART` (12 KB).
- **Sniff mode**: while nothing plays, the two devices talk every half a second or so instead of all the time, if a
  phone or headphones ask for it or after `softbr_a2dp_set_sniff`. The library ends it by itself for music and calls. On
  by default, `SOFTBR_SNIFF` leaves it out.
- **A new encryption key before the old one repeats**: the cipher's clock wraps around after 23.3 hours, and from then
  on it repeats what it has used. A link that stays up for 20 hours now gets a new key. Encryption pauses for a moment
  for that (LMP pause and resume): music goes on without a gap, and a call loses up to 0.1 s of sound. The board also
  answers when a phone asks for it. With a device that cannot pause, a call that is still on after 22.5 hours ends with
  the link.
- **Secure Connections** (`SOFTBR_SECURE_CONNECTIONS`, off by default): pairing with the P-256 curve, both sides checked
  at once, and encryption with AES-CCM, with devices that have it too; `secure` in the status says so. Works in both
  roles on the ESP32-C6, ESP32-C3 and ESP32-S3. A board that only connects to others has them with every device. For one
  that others connect to (`SOFTBR_INCOMING`), the other device's address decides whether there is room for the longer
  packets. An ESP32-C6 does without them for about one device in sixteen; an ESP32-C3 or S3 has them only for about one
  in ten, and encrypts as before with the rest. So far it has only run between our own boards.

### Changed
- **The project is now called BareTooth** (before: softbr-a2dp). Your code does not have to change: the component is
  still `softbr_a2dp`, and functions, settings and the place where pairings are saved keep their names. What does
  change: the repository's address (GitHub forwards the old one), the library name in PlatformIO (`BareTooth`, before
  `SoftbrA2dp`), the title of the menuconfig menu, and the Bluetooth name of a board that sets none ("BareTooth",
  "BareTooth sink", "BareTooth voice").
- **ESP32-C3 and S3: about 24 KB more free memory.** The parts of Espressif's Bluetooth controller that only BLE needs
  run from flash (`SOFTBR_BLE_CODE_IN_FLASH`, on by default; with PlatformIO `tools/pio_ble_to_flash.py`), and the
  controller gets room for one BLE activity instead of six, and none for BLE 5 and mesh.
- **The SBC encoder takes a third of the time**: 47,000 instead of 129,000 cycles for a stereo frame on an ESP32-C3,
  37,000 instead of 97,000 on a C6, for the same bytes.
- **Better sound from an ESP32-C3 or S3 as the source**: 44.1 kHz music goes to an ESP32-C6 at bitpool 37 instead of 28
  (240 instead of 190 kbit/s). Packets are filled to the last byte (from a C6 too), the next one goes out up to 1.25 ms
  sooner after an answer, and the code for it is in RAM (`BR_HOT_IN_IRAM`, 5.1 KB, off with the low memory setting). A
  player that keeps about 400 ms of encoded sound in reserve can let it rise to bitpool 46 (290 kbit/s):
  `BTC_RATE_UP_PCT=88`.
- **The cipher takes half the time** on a chip that does other work next to the music, with 3.7 KB less of tables.
- **A stream reaches its bitpool sooner**: after the first six seconds it jumps to what the link has room for instead of
  climbing a step at a time. It also recovers sooner: one bad second on the air used to leave it at the lowest quality
  for a minute or more.
- The packets that the radio part holds for the link are a memory setting (`BR_ACL_TX_CREDITS`); 8 instead of 12 in the
  low setting, 2.7 KB less.
- **What the radio receives waits in a ring of bytes instead of a queue of whole packets** (`BTC_RX_RING_BYTES` instead
  of `BTC_RX_QUEUE_DEPTH`): less memory for the same packets.
- The task that writes pairings to flash exists only while there is something to write.
- **Builds with `SOFTBR_SECURE_CONNECTIONS` derive a different Classic address** so that 3-slot packets with a MIC fit
  the modem's length byte. Switching `SOFTBR_SECURE_CONNECTIONS` on or off changes the board's Classic address, and
  devices paired before must pair again.
- **An ESP32-C6 that connects to another device now receives 3-slot packets**, three times as much data as before in
  that direction. An ESP32-C3 that a C6 connected to plays to it at bitpool 34 with nothing lost. Before, it was 10,
  with most of it lost.
- **`softbr_a2dp_write` with a timeout now also waits while no stream is running**, and then takes nothing. A loop that
  only writes keeps its pace that way while the music is stopped or a call is on. Before, it filled the buffer and
  returned at once, which kept the CPU busy and threw away the oldest part at the next start. With `timeout_ms <= 0`
  nothing has changed.
- `softbr_a2dp_sink_track_t` has grown from 212 to 440 bytes: keep it off small stacks.
- **How long a silent link is kept** follows the specification: the side that connected tells the other one 5 s.
  Otherwise the other side would hold on to a dead link for 20 s and take no new connection until then. The side that
  was connected to now keeps to that time (before, it always gave up after 5 s).

### Fixed

Entries marked (0.2.0) fix a bug that version 0.2.0 has too.

- **Music could stop for up to a second when the application asked for the status while it held a lock of its own**, for
  instance while it drew a page. The drawing then ran at the priority of the stream task until it was done, and the task
  that brings the sound did not run. (0.2.0) `softbr_a2dp_diag_text` now shows how much silence was sent.
- **ESP32-C3 and S3: an application that kept interrupts off for some 200 us could stop the board** (`BLE assert
  sch_prog.c 563`), most often while it called a device that did not answer. The library now gets the radio going again
  when it stalls. (0.2.0)
- **A search could miss a device however long it lasted.** The 32 frequencies went out in groups of 8, in step with the
  1.28 s rhythm in which devices listen, so for some the right group was never there at the right time. In a model of
  devices that listen for 11.25 ms every 1.28 s, 72 % were never found; now it is 8 % within 10 s and 1 % within 15 s.
  In the simulator a board is found in 0.07 s to 0.3 s on average instead of 1 s. (0.2.0)
- A board now answers a search the first time it is asked, without a random wait.
- Asking for a call's audio while it was already up negotiated the codec again.
- **A gateway's audio could come up after its call had ended**, and stay up; the audio of a call that began while the
  last one's was being released never came. (0.2.0)
- **ESP32-C3 and S3 as the gateway: a call's audio could take over three seconds to end**, and the next call had none
  until then. (0.2.0)
- A gateway offered the codec twice for every request, and counted as connected before the headset had asked its last
  questions. A headset's set-up lost its order when the volume was set during it. When the link was lost during a call,
  the application was not told that the audio was gone. (0.2.0)
- A gateway or hands-free unit without wide band speech still had it in its service record. (0.2.0)
- **A device could ask for the old PIN pairing (`0000`) although both sides have Secure Simple Pairing**, or in the
  middle of one, and so get past its keys. (0.2.0)
- A pairing's keys and random numbers stayed in memory after it had ended. (0.2.0)
- A pairing that the other device cancels halfway now ends at once; the board used to wait for up to 45 s. Pairing
  messages that come twice or out of order are refused.
- **ESP32-C6: the answer to a 3-slot packet of less than about 120 bytes was never heard**, so the packet was sent again
  and again until the link went back to 1-slot packets. (0.2.0)
- **ESP32-C3 and S3: a crash ("Cache error") when a device that connected to the board was answered while a pairing was
  being saved.** (0.2.0) CI now checks every image for flash accesses from interrupts (`tools/check_iram.py`).
- **ESP32-C3 and S3 as the peripheral: it could go on missing the acknowledgement of its own packet** when a C6 that
  sends every second slot was the central: no channel opened, or the sound stopped. (0.2.0)
- **ESP32-C3 and S3: a crash when a device that connected to the board takes 3-slot packets**, with the first long
  packet the board sent it, so with music to most devices that connect by themselves. (0.2.0)
- **ESP32-C3 and S3 as the peripheral: with a central that takes its time between packets nothing was ever
  acknowledged** and no stream started. The board now learns in which slot that central answers, and can listen in it at
  shorter notice: music from an ESP32-C6 stays at bitpool 28 and more.
- **After a role switch (off by default) the music fell to the lowest bitrate for half a minute**, with gaps. It now
  goes on as before.
- **Music to a device that had connected to the board itself had a lower bitrate than the link carries**: the wait for
  the other side's next packet was taken for load. An ESP32-C6 now keeps bitpool 28 there, where it went down to 17.
  (0.2.0)
- **After a call the connection could stop working**: when one of our headsets released the call's audio first, an
  ESP32-C3 or S3 gateway sometimes stopped hearing it, and the gateway's side of the audio stayed up.
- **ESP32-C3 and S3: a crash (`BLE assert sch_prog.c 563`) when a connect, search or name request began while the board
  was discoverable or connectable, or right after a call that nobody had answered.** What still waited in the
  controller's queue ran after the cancel and stalled it. The port now waits for the queue to empty first. (0.2.0)
- **A connect failed for good when the first packets of a new link were lost**, after the device had already answered
  the call. The board now goes on calling until the page timeout, as the standard says. (0.2.0)
- **A board that was connected to could lose packets, or send some that the other side dropped as repeated**, when a
  report of its radio came late or a call's audio was set up just then. It had confirmed the packet already, but then
  forgot it. With music this is hardly noticeable, but calls lost messages for good. At worst a call's audio did not
  end, or commands no longer came through. (0.2.0)
- **A call could end after five seconds** with voice up on one side only, when the central was idle at the wrong moment.
  (0.2.0)
- **A sink lost the play status or the track of a phone that refuses one of its requests**, for example the battery, or
  whose user takes another music app: the reason for the refusal was read as the number of the event. (0.2.0)
- **A short gap in the music at a high bitrate after a longer message from the headphones**, for example at a track
  change: for 0.1 s after it, the board that had connected listened for long answers, which took time away from the
  music. (0.2.0)
- **The library's own task now always reports the end of a link.** When the other side answered late,
  `softbr_a2dp_disconnect` and `softbr_a2dp_sink_disconnect` ran the application's callbacks in the task that had called
  them. A callback that took a lock held by that task then waited forever. (0.2.0)
- **Button presses, volume and track changes could be lost while music played**, as they competed with it for the same
  transmit slots. (0.2.0)
- The bitrate now reacts at once when a link falls behind, going by the packets that wait and the measured rate, and
  comes down when a short queue keeps losing packets.
- **A gap about 1.5 s after the music started** on a link slower than the bitrate it starts with, and again after every
  pause: the first seconds are now watched more closely, and after a pause the music goes on with the bitrate it had
  found.
- **The encryption of a link that stayed up for more than 23 hours repeated itself**, see the new key above. (0.2.0)
- With the role switch (off by default), waiting music could be sent without encryption during the moment in which the
  switch needs it off. (0.2.0)
- A block of music that was being written while `softbr_a2dp_stop` was called was heard alone at the next start.
- **`softbr_a2dp_stop` followed at once by `softbr_a2dp_start` left the stream suspended**, although start had returned
  `ESP_OK`. (0.2.0)
- `softbr_a2dp_start` in one of the library's callbacks waited for itself for 3 s; it now returns
  `ESP_ERR_INVALID_STATE`.
- `softbr_voice_init` can be called again after it failed.
- The audio of a call was not released when that was asked for before the calls' connection was up again. (0.2.0)
- **Messages about encryption that come at the wrong time are refused.** Between a stop and a start they are not
  encrypted, so anyone could have sent them: another key size, a second start, a stop nobody asked for. None of them
  exposed anything that was not already unencrypted, but they could leave a link that no longer carried anything, or one
  with a shorter key than agreed. (0.2.0, without the pause)
- **A device that connected and left again while the board was calling another one** left its key behind: the board used
  it for the one it had called, and paired again. (0.2.0)
- A device that answers an authentication with "not now" is asked again a little later; before, the board threw the key
  away and paired again. (0.2.0)
- A request to swap the roles is refused while the two pair or authenticate, because those messages depend on the roles,
  and the board as the peripheral takes no encryption before an authentication. (0.2.0)

## [0.2.0] - 2026-12-23

First public release. What runs on which chip, and what has only been simulated, is listed feature by feature in
[docs/spec-coverage.md](docs/spec-coverage.md). Licence: AGPL-3.0-or-later, with an additional permission for
Espressif's binary libraries ([ADDITIONAL-PERMISSION.md](ADDITIONAL-PERMISSION.md)).

### Added
- **Link layer**: Bluetooth Classic Basic Rate in software on the BLE radio of the ESP32-C3, ESP32-S3 and ESP32-C6, as
  central and as peripheral: inquiry, paging, 1-slot and 3-slot packets, ARQ, E0 encryption, adaptive hopping, SCO and
  eSCO slots, and a role switch that is off by default (`-DSOFTBR_ROLE_SWITCH=1`).
- **A2DP source** (`softbr_a2dp.h`, `examples/a2dp_tone`, `examples/a2dp_wav`): any PCM rate in, fixed-point SBC with an
  adaptive bitpool, AVRCP keys and absolute volume, bonds kept in NVS.
- **A2DP sink** (`softbr_a2dp_sink.h`, `examples/a2dp_sink`): SBC decoder, jitter buffer with drift correction, output
  over I2S, USB or a callback, delay reporting, optional SCMS-T, track metadata and absolute volume.
- **Voice** (`softbr_voice.h`, `examples/voice_bench`): HFP 1.8 and HSP 1.2 as gateway and as hands-free or headset,
  CVSD and mSBC with packet-loss concealment.
- **Builds**: ESP-IDF component, and a PlatformIO library for the C3 and S3 (`examples/platformio`).
- **Tests**: host suites with ASan and UBSan, two engines talking over simulated air (`sim_duplex`), libFuzzer targets for
  everything that reads a peer's packets, and a Basic Rate decoder for SDR captures (`tools/br_sniff.py`).

### Security
- Encryption keys shorter than 7 bytes are refused (CVE-2019-9506), and encryption never starts without a link key.
- A device without a bond can pair only while the board is discoverable, and an unencrypted link gets SDP only and is
  ended after about 45 s.
- An independent review before the release found these issues, all fixed and covered by tests. A link another device
  opens counts as encrypted only when that device has sent something encrypted, not when it has asked for encryption,
  and a clear LMP_accepted no longer starts ours (either let a device that only copied the address of a paired one in).
  Open channels carry nothing while encryption is off. A refusal of a pairing request or a name that was not asked for
  changes nothing. A role switch no longer lets a device pair that could not before. A mono or dual-channel SBC
  configuration with a bitpool above 128 no longer hangs the encoder. An L2CAP length near 65535, an SDP answer that
  never ends and a media channel opened too early are refused.
- A second review of those fixes found these issues, fixed too. A clear packet in the slot that was ready when encryption
  was turned on counted as encrypted. A device could pair during a scan that only asks for names. During a role switch
  what came in clear was still taken for up to 3 s. Two tasks could work on the same link's state when a callback took
  more than 2 s, and a stream that ended at the wrong moment could crash a two-core chip. A device that connected in the
  moment the application ended a link or opened one lost its link, or was answered with another device's key.

### Known issues
- One link at a time, and one of source, sink or voice per boot. A2DP is SBC only (voice uses CVSD and mSBC), no EDR,
  no LE Audio, no BLE alongside. Not Bluetooth-qualified. Tied to ESP-IDF v5.5.5.
- This version has run between an ESP32-C3 and an ESP32-C6 only, not yet with a phone, a computer or a commercial
  headset (earlier versions played to commercial headphones). On the ESP32-S3 it is built but has not run.
- ESP32-C3 as a peripheral (the ESP32-S3 shares its port): an early link or the first packets are still lost now and
  then; as a source to a central that takes 1-slot packets only it reaches about 86 kbit/s, too little for audio; it
  sends no voice packets.
- ESP32-C6: about 4.6 % of central addresses hold it to 1-slot packets as a peripheral, and as a central it receives
  1-slot packets only.
- Role switch: a switch that made an ESP32-C3 the peripheral stalled its radio.
