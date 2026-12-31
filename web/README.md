# Web player

**[Open the player](https://pcider.github.io/baretooth/)**

A web page that turns an ESP32-C3, S3 or C6 into a Bluetooth sender for your computer. It installs a small program on the
board, finds your headphones, and plays your music files on them. The files stay on your computer: the page reads them and
sends the sound to the board over USB.

## Use it

You need a board with the chip's own USB port, a USB cable that carries data, and Chrome, Edge or Opera on a computer, or
Firefox from version 151.

1. Open the page and select the board ("USB JTAG/serial debug unit" in the browser's list). If it doesn't run the player
   yet, install it. That replaces the program on the board, and pairings stay.
2. Put the headphones in pairing mode, search, and connect. Next time the page reconnects them by itself.
3. Add music files, or drop them on the page, and press Play. The buttons on the headphones work too.

It plays MP3, AAC (`.m4a`), FLAC, Ogg, Opus, WAV and WebM files, as far as your browser can read them, without gaps between
the tracks.

To use it without the internet, download the page as
[one file](https://github.com/pcider/baretooth/releases/download/player/baretooth-player.html) and open that. The program
for the boards is inside.

## If something doesn't work

- The board is not in the list: try another cable, and use the socket marked USB if there is also one marked UART. A
  board that only has a USB-to-serial chip won't work. The player uses the ESP32's own USB port, because it has to carry
  uncompressed sound (176 KB/s).
- Installing doesn't start: hold BOOT, press RESET, let go of BOOT, and select the board again.
- Linux, "The browser lost the board as soon as it opened it": esptool, `idf.py monitor` and other programs that use
  Python's serial library leave the port in a mode that Chromium takes for a pulled plug. Run
  `stty -F /dev/ttyACM0 min 1` (with the name of your port) each time you have used one of them.
- Linux, the port can't be opened at all: your user needs access to it, usually through the group `dialout` or `uucp`.

## Build, test or publish it yourself

See [docs/web-player.md](../docs/web-player.md).
