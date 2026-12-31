# BareTooth

Play music from an ESP32-C3, ESP32-S3 or ESP32-C6 on ordinary Bluetooth headphones and speakers.

These chips are made for Bluetooth Low Energy only, while most headphones and speakers get their music over the older
Bluetooth Classic. BareTooth is a library that adds Classic audio in software, so you need no second chip. With it, a
board can:

- play music to Bluetooth headphones or a speaker, and react to their buttons and volume
- be a Bluetooth speaker itself, for a phone or another board
- take part in phone calls, as the headset or in place of the phone

## Try it in your browser

The web player puts a music player on your board and plays music from your computer through it. You need an ESP32-C3, S3
or C6 board, a USB cable, Bluetooth headphones or a speaker, and Chrome, Edge or Firefox (151 or later) on a computer.

1. Open **[pcider.github.io/baretooth](https://pcider.github.io/baretooth/)** in one of these browsers.
2. Connect the board, press "Select board" and select "USB JTAG/serial debug unit" in the list.
3. Press "Install player". This takes about ten seconds and replaces the program on the board.
4. Put the headphones in pairing mode, press "Search", and connect them.
5. Press "Try the demo tune", or add your own music files. They stay on your computer.

If the board is not in the list or something else goes wrong, see the [help page](web/README.md#if-something-doesnt-work).
You can also [download the player as one file](https://github.com/pcider/baretooth/releases/download/player/baretooth-player.html)
and open it without the internet.

## What works so far

| | ESP32-C3 | ESP32-C6 | ESP32-S3 |
|---|---|---|---|
| Play to headphones | yes | yes | an earlier version did; this one has only been built |
| Be a speaker | between two boards | between two boards | only built |
| Calls | between two boards, if the C3 makes the connection | between two boards | only built |

"Between two boards" means that a C3 and a C6 were connected to each other. No phone or computer has played to a board
yet, and no phone or headset has been in a call with one. All the test runs are in [docs/status.md](docs/status.md).

### Tested devices

Headphones, speakers, phones and computers are listed here once somebody has tried them by hand.

| Device | Board | Version | Result |
|---|---|---|---|
| Baseus Bass BH1 Lite (headphones) | ESP32-C3 | 0.2.0 | played two tracks, nothing lost |
| | ESP32-C6 | 0.2.0 | crackled for the first 15 seconds, then clean |
| | ESP32-C3, AAC | before 0.3.0 | played a track of 45 seconds with one short dropout |
| | ESP32-C3, [web player](web) | after 0.3.0 | sounds good, from Firefox on macOS |

### Limits

- A board has one connection at a time. It either plays music or receives it, until it restarts. Calls work with both.
- Music is sent as SBC, the format that all Bluetooth headphones understand. AAC files can go to headphones that take AAC.
  There is no aptX, LDAC or LE Audio.
- Your program cannot use Bluetooth LE while the library runs.
- It needs ESP-IDF v5.5.5, exactly that version.
- It is not a qualified Bluetooth product.

## Use it in your project

With ESP-IDF v5.5.5, add the library to your project's `main/idf_component.yml`:

```yaml
dependencies:
  softbr_a2dp:
    git: https://github.com/pcider/baretooth.git
    path: components/softbr_a2dp
```

Copy the settings from [`examples/a2dp_tone`](examples/a2dp_tone): `sdkconfig.defaults` and the file for your chip. On an
S3 board without octal PSRAM, leave out the two `SPIRAM` lines.

The [integration guide](components/softbr_a2dp/docs/integration.md) explains the settings, other ways to add the library,
and PlatformIO (C3 and S3).

The library was called softbr-a2dp up to version 0.2.0, and the code keeps that name: functions start with `softbr_` and
settings with `SOFTBR_`.

### Play to headphones

```c
#include "softbr_a2dp.h"

softbr_a2dp_config_t cfg = SOFTBR_A2DP_CONFIG_DEFAULT();
ESP_ERROR_CHECK(softbr_a2dp_init(&cfg));
if (softbr_a2dp_connect_last() != ESP_OK) {
    softbr_a2dp_connect_nearest(6000);   /* headphones in pairing mode */
}
softbr_a2dp_start();
for (;;) {
    softbr_a2dp_write(pcm, frames, 44100, 2, 100);   /* 16-bit PCM, any rate, paced by the stream */
}
```

### Be a speaker

```c
#include "softbr_a2dp_sink.h"

softbr_a2dp_sink_config_t cfg = SOFTBR_A2DP_SINK_CONFIG_DEFAULT();
cfg.device_name = "my speaker";
cfg.outputs  = SOFTBR_A2DP_SINK_OUT_I2S;           /* or _OUT_USB, or only a callback: softbr_a2dp_sink_set_pcm_cb */
cfg.i2s.bclk = 4;
cfg.i2s.ws   = 5;
cfg.i2s.dout = 6;
ESP_ERROR_CHECK(softbr_a2dp_sink_init(&cfg));
softbr_a2dp_sink_set_scan(true, true);             /* a phone can find the board, pair and connect */
softbr_a2dp_sink_connect_last();                   /* or the board pages the source it used last */
```

Anyone nearby can pair with the board while it can be found. In a product, turn that on for a short time, for example
after a button press, and then call `softbr_a2dp_sink_set_scan(false, true)`: devices it knows still connect, and new
ones cannot. A board with a button, a display or keys can also ask before it pairs. See [SECURITY.md](SECURITY.md).

The [sink page](components/softbr_a2dp/docs/sink.md) has the rest, including music and calls together, as on a headset.

## Examples

Build one with `examples/<name>/build.sh esp32c3` (or `esp32s3`, `esp32c6`). ESP-IDF v5.5.5 has to be installed under
`~/.espressif`, and the result is in `examples/<name>/build-<chip>/`.
Except for `web_player`, you can add an address (`AA:BB:CC:DD:EE:FF`) at the end of the command, and the board calls
that device first.

- [`a2dp_tone`](examples/a2dp_tone) plays a 440 Hz tone on the headphones used last, or on the nearest ones in pairing
  mode.
- [`a2dp_wav`](examples/a2dp_wav) plays music that [`tools/play_wav.py`](tools/play_wav.py) sends from your computer over
  USB. The script needs `pip install pyserial`, and reads any file that `ffmpeg` or `afconvert` (macOS) can read.
- [`a2dp_aac`](examples/a2dp_aac) plays an AAC file (`.m4a`, `.m4b`, `.aac`) from flash, on headphones that take AAC. Its
  `build.sh` takes the file after the chip: `build.sh esp32c3 track.m4a`.
- [`a2dp_sink`](examples/a2dp_sink) is a Bluetooth speaker.
- [`voice_bench`](examples/voice_bench) makes test calls between two boards.
- [`web_player`](examples/web_player) is the board's part of the [web player](web).

## How is this possible?

Espressif's chip table lists no Bluetooth Classic for the ESP32-C3, S3 and C6 [[1]][idf-table], its audio guide says the
S3 "supports Bluetooth LE only, and does not support Classic Bluetooth" [[2]][adf-audio], and an ESP-IDF maintainer
says the same on the issue tracker [[3]][idf-7783]. The wiki of ESP32-A2DP, a library for the original ESP32, concludes
that on the S3, the C3 and other variants "A2DP is not possible" [[4]][a2dp-wiki].

They are right about what the chips support: nothing in them speaks Bluetooth Classic, and Espressif has no software for
it. But the radio is close enough, and the missing part can be written in software:

- Bluetooth Classic and Bluetooth LE use nearly the same radio signal, at the same speed.
- The radio can also tune to the Classic channels that lie between the LE ones.
- BareTooth puts a complete Classic packet inside an LE packet. The headphones ignore the part around it.
- The processor does what a Classic chip would do: it finds devices, changes channels, keeps the timing, checks for
  errors, pairs, encrypts and encodes the music.

The radio cannot send the faster kinds of Classic signal (EDR), so the link stays at 1 Mbit/s. The library also takes over
the chip's LE controller, and Espressif supports none of this.

Others have done it too. Researchers at the University of Michigan streamed to ordinary headphones from a BLE-only TI
chip driven by a PC [[5]][bbc] ([comparison](docs/related-work.md)), and the engine used here began as
esp32-p4-c6-le-audio, which did it on an ESP32-C6 [[6]][upstream]. [How it works](docs/how-it-works.md) has the technical
side.

Sources (read on 2026-12-23):

1. Espressif, ESP-IDF Programming Guide, [Bluetooth overview, "Chip Bluetooth Capability"][idf-table]
2. Espressif, ESP-ADF guide, [Bluetooth Audio][adf-audio]
3. Espressif, esp-idf issue 7783, ["The ESP32S3 doesn't support Classic Bluetooth"][idf-7783]
4. ESP32-A2DP wiki, [Supported Hardware][a2dp-wiki]
5. H.-W. Cho and K. G. Shin, [BBC: Enabling BLE to Support Bluetooth Classic][bbc], NSDI 2026
6. E. Domaradzki, [esp32-p4-c6-le-audio][upstream]

[idf-table]: https://docs.espressif.com/projects/esp-idf/en/v6.1.1/esp32c3/api-guides/bt-architecture/overview.html
[adf-audio]: https://docs.espressif.com/projects/esp-adf/en/latest/solution-center/bluetooth-audio.html
[idf-7783]: https://github.com/espressif/esp-idf/issues/7783#issuecomment-952838811
[a2dp-wiki]: https://github.com/pschatzmann/ESP32-A2DP/wiki/Supported-Hardware
[bbc]: https://www.usenix.org/conference/nsdi26/presentation/cho
[upstream]: https://github.com/ernimen7/esp32-p4-c6-le-audio

## Documentation

- [Component guide](components/softbr_a2dp/README.md): what is in the library and how to start
- [API reference](components/softbr_a2dp/docs/api.md)
- [Features and memory](components/softbr_a2dp/docs/options.md): leave out what you don't need, or make it use less memory
- [All documents](docs/README.md), with test results, how it works, the profiler and the notes on the chips
- [Changelog](CHANGELOG.md), [contributing](CONTRIBUTING.md) and [security](SECURITY.md)

## Legal notes

This project is not affiliated with or endorsed by the Bluetooth SIG or Espressif Systems. "Bluetooth" is a trademark
of Bluetooth SIG, Inc., and other product and company names belong to their owners.

This library is not a qualified Bluetooth product. Anyone who ships a product with it is responsible for Bluetooth
qualification and radio regulations. It drives the radio in ways the chip vendor does not document or support.

## Licence and credits

Copyright 2026 cider. GNU Affero General Public License, version 3 or later ([LICENSE](LICENSE)), with
an additional permission for Espressif's binary libraries ([ADDITIONAL-PERMISSION.md](ADDITIONAL-PERMISSION.md)).

In short (the licence text is what counts): use it for anything, and what you only use yourself you need not share. A
firmware that includes this library forms one work with it. Whoever passes that firmware on, on a device or as a file,
also provides the complete source of all of it (application and build scripts included) under the AGPL. With a consumer
product comes what its owner needs to install a changed version. If other people use the firmware over a network, for
example through a web page it serves, it has to offer them that source too, even when nobody receives a copy. The binary
libraries in ESP-IDF and the chips' ROM code are excepted. If you publish your project's source with this library in it,
keep the licence files and notices, and give your own files the same
[permission](ADDITIONAL-PERMISSION.md#what-it-is-for), so that others may pass on what they build from it.

Parts from elsewhere keep their own licences ([NOTICE](NOTICE)), and the SPDX line at the top of a source file names the
one that applies: MIT for the files kept from upstream, both for upstream files with larger changes of ours. The SBC
decoder is Apache-2.0.

The Soft-BR engine, the Classic host and the C6 adapter come from
[esp32-p4-c6-le-audio](https://github.com/ernimen7/esp32-p4-c6-le-audio) v0.2.1 by Ernest Domaradzki (MIT License);
[`UPSTREAM.txt`](components/softbr_a2dp/third_party/softbr/UPSTREAM.txt) lists what changed here.
