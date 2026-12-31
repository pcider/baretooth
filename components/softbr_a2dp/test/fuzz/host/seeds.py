#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# Additional permission under AGPL section 7: see ADDITIONAL-PERMISSION.md
"""Write the seed corpus for the Classic host libFuzzer targets.

Every seed follows the target's own input format: first byte picks the starting state, then a sequence of
opcode steps. The packet bytes come from the host tests: test_bt_classic.cpp (LMP, L2CAP, AVDTP, AVRCP),
test_sink_host.cpp (SDP, AVRCP, RTP and SBC frames) and test_sbc_dec.c (SBC and mSBC frames). The LMP SSP and PIN
sequences are the peer side of test_lmp_ssp_and_legacy() replayed against the target's deterministic PRNG. The
SBC and mSBC frames were made with sbc_enc.c using the parameters and tones of those tests.

Usage: seeds.py [output-root]    (default: build/seeds next to this script)
"""
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent

SBC_FRAMES = [
    b'\x9c\xbd\x35\xf7\x64\xd9\x76\x56\x55\xd9\x78\x77\x77\x7f\x76\xd6\xbf\xbb\x76\xdc\x03\xb6\xb6\x01\xdb\xb6\xe0\xe1\xb5\xb0\x8c\xd9\xb7\x10\xd4\xd0\x83\x92\xe5\xca\x5e\xd4\xcd\x59\x41\x46\xeb\x9a\xa2\xa6\x62\xc5\x66\x5a\x1b\x5a\x74\xed\x9b\x66\xee\xda\xd7\xa7\x6e\xdb\x2b\x76\xd6\xe2\xbb\x76\xdc\x0b\xb6\xb5\xc5\xdb\xb6\xf5\x5d\xb5\xa7\xae\xdd\xb7\x8a\xed\xad\x9f\x76\xed\xb6\x37\x6d\x6d\xc3\xb7\x6d\x91\x3b\x6b\x53\xdd\xbb\x6d\x35\xdb\x5a\xa6\xed\xdb\x76\x4e\xda\xdb\xb7\x6e\xdb',
    b'\x9c\xbd\x35\x0e\x00\xd1\x00\x00\x00\xd5\x00\x00\x00\xdc\xbf\x46\xb3\x71\x4d\x2c\xd1\xf9\x74\x3c\x22\xd1\x0e\x4b\xdd\xc3\xb9\xed\x0a\x55\x29\x8a\x71\x92\x40\x67\xf7\x0c\x4c\xea\x90\xb6\xea\x79\xb9\x23\xca\xd2\xa7\x1e\x28\xaa\xce\xac\xcb\xcc\xda\x28\xe2\xec\xc2\xa9\x23\x6b\xa1\x0a\x48\x0f\xe2\x5e\x96\x85\x51\x79\x78\x6c\x3e\xe9\x15\xd4\xfa\xe5\xba\x32\x95\x67\x92\x1b\x19\xcc\xd2\xe8\x79\xf5\x94\x1d\x7b\xba\x87\x44\x5a\x14\xa6\x0b\x04\xe3\x21\x84\x4f\x98\x98\x99\xe1\x09\x6d',
    b'\x9c\xbd\x35\x0e\x00\xd1\x00\x00\x00\xd5\x00\x00\x00\xd3\xc8\x76\x47\x7b\xe4\x66\x49\xe1\x65\x9a\x97\x98\x9a\x59\xd3\x25\xe6\x05\x7a\x47\xc3\x3e\x15\x24\x9e\xc4\x9a\x0d\x4a\x9e\x86\xe4\xd7\x57\xd3\x2b\x8e\x96\x3b\x75\x81\x20\xd0\x7b\x37\xb3\xea\xa5\xd0\xf7\xcb\x10\x3c\xcc\x6d\x0e\x2a\x33\xe9\x44\x1d\xf5\xc6\x1d\x0e\x9e\x86\x71\xb3\xda\x02\xdb\xa5\x1a\xf0\x8e\xcc\xc7\x5c\xad\xf2\xeb\x2f\x93\x36\xb6\x00\xa4\x4b\xe3\x4b\x74\x91\xaa\x74\x2b\x7c\x3b\x88\xef\x1a\x55\x34\x95\xb5',
    b'\x9c\xbd\x35\x0e\x00\xd1\x00\x00\x00\xd5\x00\x00\x00\xac\x59\xa4\x56\xe3\x2d\x16\xec\xa2\x71\xa3\x96\x73\x68\x75\x8c\x29\xf8\x45\xe8\x7d\x60\xd2\x1b\x99\x67\x52\x79\x6c\x13\x8b\xaa\x2f\x3b\xb7\xe5\x67\xe4\x25\xb7\x45\x01\xe9\x1d\x52\x8b\x19\x8e\x66\x96\x53\xc6\x76\x6e\x9f\x43\x17\xf1\x97\xa9\x28\x3c\xb8\x59\x72\x74\x11\x57\x33\x2a\x58\xfb\x43\x53\xf5\x48\xad\x4b\xdb\xad\xdb\x54\xc3\x4c\x48\xf0\xd2\x28\x97\x44\x03\xeb\x61\x02\x89\xbc\x35\xc0\xcd\xa4\xd7\x98\x97\x15\xb4\x72',
]
MSBC_FRAMES = [
    b'\xad\x00\x00\xe4\xcc\xbb\x87\x77\x7d\xee\xed\x5f\x7b\xbb\x58\x60\xee\xd5\xe6\xc3\x99\xce\xaa\x82\x90\x25\xc4\x1a\x72\x92\xd5\x62\x51\x35\xa3\x4b\xcd\x57\x23\x83\x59\xf5\x1c\xd5\x72\x28\xb5\x9f\x55\x6d\x57\x22\x33\x59\xb5\x4c\xd4',
    b'\xad\x00\x00\x18\xac\xab\x00\x00\x0c\x40\x6c\x3b\x6e\xc0\x61\x44\x18\xf7\x9e\xe6\xc0\x1a\x42\xde\xb7\xee\x20\xb2\x23\xfb\xa7\x5e\xf0\xa1\x2a\x3f\x94\xb4\x6f\x2f\x63\x03\xea\x0b\x26\xf7\xfe\x38\x3d\x40\xb0\x6f\xcf\x64\x03\xc5\x48',
    b'\xad\x00\x00\x77\x9c\xab\x00\x00\xf5\xbf\xc8\x44\x0f\x0e\x9e\x7b\xf6\x2c\x78\xe4\x7a\xd7\xc2\x30\x0b\x8e\x9b\xdc\x9c\x0e\x18\xf0\xee\x30\xb9\xc0\x26\x53\x0e\xf1\x9a\xbc\x06\xc1\x68\xec\x06\x9b\xc1\x8f\x5a\x8e\x6c\x08\xdc\x2d\xe8',
    b'\xad\x00\x00\x77\x9c\xab\x00\x00\x78\x38\x82\xdf\x70\xee\x98\x83\x82\x85\xbf\x0e\x52\x96\x38\xbd\x97\xf0\xa8\x2a\x63\x9f\xf9\x47\x05\x02\xb4\x3b\x3d\x90\x70\x15\x2c\x43\xbc\x84\xcf\x00\xe9\xd2\x3b\x62\xc8\xf0\x47\xae\x23\xa3\x00',
]

LMP_SSP_ACTS = [
    ('pdu', bytes.fromhex('4c09e5025001')),
    ('pdu', bytes.fromhex('500500004008181880')),
    ('pdu', bytes.fromhex('fe0401010100000000000000')),
    ('pdu', bytes.fromhex('0400045065657200000000000000000000')),
    ('pdu', bytes.fromhex('0633')),
    ('pdu', bytes.fromhex('fe1a030002')),
    ('pdu', bytes.fromhex('063d')),
    ('pdu', bytes.fromhex('063e')),
    ('pdu', bytes.fromhex('063e')),
    ('pdu', bytes.fromhex('063e')),
    ('pdu', bytes.fromhex('7b010130')),
    ('pdu', bytes.fromhex('7d8df5282b6b101e9a2042b33eb56bfe49')),
    ('pdu', bytes.fromhex('7d9cdb55fa206719f52e705b56ff10cfcd')),
    ('pdu', bytes.fromhex('7d870da7d9c68f004ff6534caca65644df')),
    ('pdu', bytes.fromhex('7f78668d7acc37736c4ced68095be330a6')),
    ('pdu', bytes.fromhex('0640')),
    ('pdu', bytes.fromhex('814a6e39d9eb8373ead944cc074b38b032')),
    ('pdu', bytes.fromhex('0641')),
    ('pdu', bytes.fromhex('836740c8378453e290a12ab3690ddc6edb')),
    ('pdu', bytes.fromhex('18bdb08d71')),
    ('pdu', bytes.fromhex('060f')),
    ('pdu', bytes.fromhex('0610')),
    ('op', 9, 0, 1),
    ('pdu', bytes.fromhex('0611')),
    ('pdu', bytes.fromhex('63')),
    ('pdu', bytes.fromhex('062e')),
]
LMP_PIN_ACTS = [
    ('pdu', bytes.fromhex('4c09e5025001')),
    ('pdu', bytes.fromhex('500500004008180000')),
    ('pdu', bytes.fromhex('0400045065657200000000000000000000')),
    ('pdu', bytes.fromhex('0633')),
    ('pdu', bytes.fromhex('0608')),
    ('pdu', bytes.fromhex('1379dc82d318886485d9f66baaffbd8b9b')),
    ('pdu', bytes.fromhex('184a16a3fc')),
    ('pdu', bytes.fromhex('060f')),
    ('pdu', bytes.fromhex('0610')),
    ('op', 9, 0, 1),
    ('pdu', bytes.fromhex('0611')),
    ('pdu', bytes.fromhex('63')),
    ('pdu', bytes.fromhex('062e')),
]

SCO_REQ = bytes([(43 << 1) | 1, 0, 0, 0, 6, 2, 2])        # test_bt_classic.cpp voice C/D: HV3 CVSD
SCO_ACC = bytes([(3 << 1) | 1, 43])                       # test_bt_classic.cpp neg a3: accepted SCO
SW_REQ = bytes([(19 << 1) | 1, 0x10, 0, 0, 0])            # test_bt_classic.cpp: LMP_switch_req
MAX_SLOT_REQ = bytes([(46 << 1) | 1, 5])                  # test_bt_classic.cpp: LMP_max_slot_req
MAX_SLOT_ACC = bytes([(3 << 1) | 0, 46])                  # test_bt_classic.cpp: accepted ours
INCR_POWER = bytes([(31 << 1) | 1, 0])                    # test_bt_classic.cpp: power control
DECR_POWER = bytes([(32 << 1) | 1, 0])
AUTO_RATE = bytes([(35 << 1) | 1])
PREFERRED_RATE = bytes([(36 << 1) | 1, 1])
ESCO_REM = bytes([(127 << 1), 13, 1, 0x13])               # remove the active eSCO (handle 1)
SCO_REM = bytes([(44 << 1), 1, 0x13])                     # remove the active SCO (handle 1)
SNIFF_REQ = bytes([(23 << 1), 0, 0, 0, 0x20, 3, 4, 0, 1, 0])   # Sniff mode: every 800 slots, 4 attempts, timeout 1
SNIFF_LONG = bytes([(23 << 1), 2, 0, 0, 0, 8, 4, 0, 1, 0])     # every 2048 slots: too long for 5 s of supervision
SNIFF_ACC = bytes([(3 << 1), 23])
UNSNIFF_REQ = bytes([(24 << 1)])
UNSNIFF_ACC = bytes([(3 << 1), 24])

# test_bt_classic.cpp feed_xm3_until_pairing_starts() and the two refusals after it.
LATE_PAIRING_START = [
    bytes([38 << 1, 0x07, 0x0A, 0x00, 0x07, 0x00]),
    bytes([40 << 1, 0xFF, 0xFF, 0x8F, 0xFE, 0x9B, 0xFF, 0x59, 0x83]),
    bytes([127 << 1, 4, 1, 2, 0x03, 0, 0, 0, 0, 0, 0, 0]),
    bytes([3 << 1, 51]),
    bytes([(49 << 1) | 1]),
]
NOT_ALLOWED = bytes([127 << 1, 2, 127, 25, 0x24])         # LMP_not_accepted_ext, 0x24
PAIRING_REFUSED = bytes([127 << 1, 2, 127, 25, 0x18])     # 0x18: pairing not allowed


def u16le(n):
    return bytes([n & 0xFF, (n >> 8) & 0xFF])


def lmp_pdu(p):
    assert 1 <= len(p) <= 17
    return bytes([0, len(p)]) + p


def periph(p):
    return bytes([p[0] | 1]) + p[1:]  # the same PDU in a transaction that the peripheral began


def lmp_seed(mode, actions):
    out = bytearray([mode])
    for a in actions:
        if a[0] == "pdu":
            out += lmp_pdu(a[1])
        else:
            out += bytes([a[1], a[2], a[3]])
    return bytes(out)


def l2_chan(sel, p):
    assert len(p) <= 668
    return bytes([8, sel]) + u16le(len(p)) + p


def avrcp_pkt(p):
    assert len(p) <= 668
    return bytes([0]) + u16le(len(p)) + p


def media_pkt(p):
    assert len(p) <= 668
    return bytes([0]) + u16le(len(p)) + p


def media_raw_frame(p):
    assert len(p) <= 540
    return bytes([11]) + u16le(len(p)) + p


def vendor(hdr, ctype, pdu, params=b"", packet=0):
    """test_sink_host.cpp vendor(): AVCTP vendor-dependent frame, company 0x001958."""
    return bytes([hdr & 0xFF, 0x11, 0x0E, ctype, 0x48, 0x00, 0x00, 0x19, 0x58, pdu, packet,
                  len(params) >> 8, len(params) & 0xFF]) + params


def attrs_elements():
    """test_sink_host.cpp test_avrcp_sink(): GetElementAttributes answer for title, artist and playing time."""
    attrs = bytearray([3])
    for attr_id, text in ((1, b"Test Tone"), (2, b"Signal Generator"), (7, b"180000")):
        attrs += bytes([0, 0, 0, attr_id, 0x00, 0x6A, len(text) >> 8, len(text) & 0xFF]) + text
    return bytes(attrs)


def browse_seed(mode, *ops):
    """fuzz_browse: the state, then its operations."""
    return bytes([mode, 9, 40, 3, 200]) + b"abcdefghij" * 10 + u16le(287) + u16le(150) + bytes([7, 10]) + b"".join(ops)


def browse_msg(pdu, params, sar=0):
    """A message of the browsing channel in one frame, its header made by the target."""
    b = bytes([0x10, 0x11, 0x0E, pdu]) + len(params).to_bytes(2, "big") + params
    return bytes([0x08 | sar << 4]) + u16le(len(b)) + b


def browse_item(folder, uid, name, handle=b""):
    n = b"\x00\x6A" + len(name).to_bytes(2, "big") + name
    b = uid.to_bytes(8, "big") + (b"\x00\x01" + n if folder else b"\x00" + n + (b"\x03" if handle else b"\x02") +
                                  bytes([0, 0, 0, 2]) + n + bytes([0, 0, 0, 7, 0, 0x6A, 0, 3]) + b"123" +
                                  (bytes([0, 0, 0, 8, 0, 0x6A, 0, len(handle)]) + handle if handle else b""))
    return bytes([2 if folder else 3]) + len(b).to_bytes(2, "big") + b


def cover_seed(mode, *ops):
    """fuzz_cover: the state, then its operations."""
    return bytes([mode]) + u16le(3000) + u16le(600) + u16le(600) + bytes([7, 10]) + b"".join(ops)


def obex_msg(code, headers):
    """An OBEX packet in one frame, its length made by the target."""
    b = bytes([code, 0, 0]) + headers
    return bytes([0x08]) + u16le(len(b)) + b


def obex_header(which, value):
    return bytes([which]) + (len(value) + 3).to_bytes(2, "big") + value


def rtp_header(seq, ts, first=0x80):
    return bytes([first, 0x60, (seq >> 8) & 0xFF, seq & 0xFF,
                  (ts >> 24) & 0xFF, (ts >> 16) & 0xFF, (ts >> 8) & 0xFF, ts & 0xFF, 1, 2, 3, 4])


def rtp(seq, ts, ph, payload, first=0x80, between=b""):
    """test_sink_host.cpp rtp(): RTP header (version 2), then the SBC payload header and payload."""
    return rtp_header(seq, ts, first) + between + bytes([ph]) + payload


def main():
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else HERE / "build" / "seeds"

    def emit(target, named):
        d = out / target
        d.mkdir(parents=True, exist_ok=True)
        for old in d.iterdir():
            if old.is_file():
                old.unlink()
        for name, data in named:
            assert data
            (d / name).write_bytes(data)

    lmp = [
        ("ssp_setup_complete", lmp_seed(0, LMP_SSP_ACTS)),
        ("pin_setup_complete", lmp_seed(0, LMP_PIN_ACTS)),
        ("ssp_retry_not_allowed",
         bytes([0]) + b"".join(lmp_pdu(p) for p in LATE_PAIRING_START) + lmp_pdu(NOT_ALLOWED) +
         bytes([8]) + bytes([8]) + lmp_pdu(NOT_ALLOWED) + bytes([8]) + bytes([8]) +
         lmp_pdu(PAIRING_REFUSED) + bytes([8]) + bytes([8])),
        ("connected_control",
         lmp_seed(6, [("pdu", MAX_SLOT_REQ), ("op", 8, 0, 0), ("op", 8, 0, 0), ("pdu", MAX_SLOT_ACC),
                      ("pdu", INCR_POWER), ("pdu", DECR_POWER), ("pdu", AUTO_RATE), ("pdu", PREFERRED_RATE),
                      ("pdu", SW_REQ), ("op", 8, 0, 0)])),
        ("sco_from_connected",
         lmp_seed(6, [("pdu", SCO_REQ), ("pdu", SCO_ACC), ("op", 8, 0, 0), ("pdu", SW_REQ)])),
        ("sco_active", lmp_seed(9, [("op", 8, 0, 0), ("pdu", SW_REQ)])),
        ("sco_removed", lmp_seed(9, [("op", 8, 0, 0), ("pdu", SCO_REM)])),
        ("esco_active", lmp_seed(8, [("op", 8, 0, 0), ("pdu", SW_REQ)])),
        ("esco_removed", lmp_seed(8, [("op", 8, 0, 0), ("pdu", ESCO_REM)])),
        # Sniff mode: asked for by the peer (central, peripheral), left; a call and a role switch out of it; ours
        ("sniff_peer_central", lmp_seed(7, [("pdu", SNIFF_REQ), ("op", 8, 0, 0), ("pdu", UNSNIFF_REQ)])),
        ("sniff_peer_periph", lmp_seed(6, [("pdu", periph(SNIFF_REQ)), ("pdu", periph(UNSNIFF_REQ))])),
        ("sniff_then_sco", lmp_seed(6, [("pdu", periph(SNIFF_REQ)), ("pdu", SCO_REQ), ("pdu", UNSNIFF_ACC)])),
        ("sniff_ours", lmp_seed(6, [("op", 15, 8, 0x46), ("op", 8, 0, 0), ("op", 8, 0, 0), ("op", 8, 0, 0),
                                    ("op", 8, 0, 0), ("pdu", SNIFF_ACC), ("op", 15, 9, 1), ("pdu", UNSNIFF_ACC)])),
        ("sniff_counter", lmp_seed(7, [("pdu", SNIFF_LONG), ("pdu", SNIFF_LONG), ("pdu", SNIFF_LONG)])),
    ]
    emit("fuzz_lmp", lmp)
    emit("fuzz_lmp_hold", lmp)
    emit("fuzz_lmp_sc", lmp)

    # L2CAP: streaming AVDTP sessions. Mode 4 is a source (btc_upper_start_initiator) and mode 5 a sink, both
    # driven through SDP, AVDTP OPEN and START by setup_a2dp_pair() in fuzz_l2cap.cpp.
    sbc3 = SBC_FRAMES[0] + SBC_FRAMES[1] + SBC_FRAMES[2]
    source_stream = bytearray([4])
    source_stream += bytes([16])                                  # btc_upper_on_tick
    source_stream += l2_chan(3, bytes.fromhex("800d0405dc"))     # test_source_unchanged.cpp: delay report
    source_stream += l2_chan(5, bytes.fromhex("10110e00487c4b00"))  # test_bt_classic.cpp: NEXT
    source_stream += l2_chan(5, bytes.fromhex("20110e034800001958310000050100000000"))  # register status
    source_stream += bytes([26]) + u16le(1500) + bytes([128])   # delay report and volume on the source
    source_stream += l2_chan(5, bytes.fromhex("02110e094800001958500000000140"))  # SetAbsoluteVolume accepted

    sink_stream = bytearray([5])
    sink_stream += bytes([16])
    sink_stream += l2_chan(4, rtp(100, 5000, 3, sbc3))
    sink_stream += l2_chan(4, rtp(101, 5000 + 3 * 128, 1, SBC_FRAMES[3]))
    sink_stream += l2_chan(5, bytes.fromhex("02110e0c48000019581000000603040102050d"))  # caps: events
    sink_stream += l2_chan(5, vendor(0x60, 0x03, 0x31, bytes([0x0D, 0, 0, 0, 0])))       # volume registration
    sink_stream += l2_chan(5, vendor(0x70, 0x00, 0x50, bytes([0x40])))                    # SetAbsoluteVolume
    sink_stream += l2_chan(5, bytes.fromhex("a0110e00487c4100"))                          # volume up

    l2cap = [
        ("source_streaming", bytes(source_stream)),
        ("sink_streaming", bytes(sink_stream)),
    ]
    emit("fuzz_l2cap", l2cap)

    # AVRCP: sink controller and volume target. Labels follow the deterministic avctp_tx_label sequence of the
    # initial GetCapabilities (label 0) and its three registrations (1, 2, 3).
    attrs = attrs_elements()
    track0 = bytes([0x02]) + (0).to_bytes(8, "big")
    track7 = bytes([0x02]) + (7).to_bytes(8, "big")
    continuation = vendor(0x42, 0x0C, 0x20, attrs, packet=1)   # GET_ELEMENT_ATTRIBUTES start of parts
    metadata = vendor(0x42, 0x0C, 0x20, attrs)                 # one complete GET_ELEMENT_ATTRIBUTES answer

    cont_seed = bytearray([1])
    cont_seed += avrcp_pkt(vendor(0x22, 0x0F, 0x31, track0))
    cont_seed += avrcp_pkt(continuation)
    cont_seed += avrcp_pkt(metadata)

    notify_seed = bytearray([2])
    notify_seed += avrcp_pkt(vendor(0x12, 0x0F, 0x31, bytes([0x01, 0x01])))  # status playing
    notify_seed += avrcp_pkt(vendor(0x32, 0x0F, 0x31, bytes([0x05]) + (1234).to_bytes(4, "big")))
    notify_seed += avrcp_pkt(vendor(0x22, 0x0F, 0x31, track0))               # track, asks attributes (label 4)
    notify_seed += avrcp_pkt(metadata)
    notify_seed += avrcp_pkt(vendor(0x12, 0x0D, 0x31, bytes([0x01, 0x02])))  # status changed to paused
    notify_seed += avrcp_pkt(vendor(0x22, 0x0D, 0x31, track7))               # track changed
    notify_seed += avrcp_pkt(vendor(0x62, 0x0C, 0x20, attrs))                # attributes of label 6
    notify_seed += bytes([15])                                                # sink volume changed
    notify_seed += avrcp_pkt(vendor(0x70, 0x00, 0x50, bytes([0x40])))        # SetAbsoluteVolume
    notify_seed += avrcp_pkt(bytes.fromhex("a0110e00487c4100"))              # volume up
    notify_seed += avrcp_pkt(bytes.fromhex("b0110e00487c4400"))              # play, not implemented
    notify_seed += bytes([11, 128])                                           # btc_upper_set_volume
    notify_seed += bytes([12, 4])                                             # btc_upper_avrcp_key NEXT
    notify_seed += bytes([13])                                                # btc_upper_avrcp_get_track

    avrcp = [
        ("metadata_continuation", bytes(cont_seed)),
        ("notifications", bytes(notify_seed)),
    ]
    emit("fuzz_avrcp", avrcp)

    # The answer to a search: headphones (services, whole name, transmit power), a short name after a cut-off list
    # Two sides pairing: byte 0 who is asked and how, byte 1 the random numbers, byte 2 who has data of the other; 0xD4 and
    # 0xD5 deliver up to four PDUs to the central and the peripheral, 0x0E and 0x0F are their users' yes, 0x10 and 0x11 a no.
    talk = bytes([0xD4, 0xD5]) * 60
    emit("fuzz_pair", [
        # with Secure Connections: the peripheral asks for the pause that a new key takes
        ("the_peripheral_pauses", bytes.fromhex(
            "01000004000000016dfb00010001ff6464fc64da03f2ba9b0f2effd0fffffe5f9af5ffffffff575d"
            "ff9afffe5d9afefffefefffefffeff005dfe5d005d45fefffeff005dfe5d005d4545005d45454445"
            "ffbaff08f005316431fffe5dfe75fffe5dfe75d0")),
        # paired with data, which is used up then, and once more on the same link
        ("data_then_none", bytes.fromhex(
            "0005d505d4d4d5d4d5d4d5d4d5d4d5d42b2b2a2b2a2a2a2bd5d5d4d5d4d5d49f670500570"
            "5d4d5d4d5d41a0700d49f3c92ff617c0000d5b695064ed4d5d4d5d4d5d4d5d40f0a04d4d5"
            "d4d5d4d5d4d5d4d5d4d5d4d5d4d5d4f5d5d4d5d4d5d4d5d4d5d4d5d4d5d42b2b2a2b2a2b2a"
            "2bd5d5d4d5d4d5d49f67573c13b6e25fcfdeb23c")),
        ("two_displays", bytes([0x0A, 1, 0]) + talk + bytes([0x0E, 0x0F]) + talk),
        ("the_other_first", bytes([0x0A, 2, 0]) + talk + bytes([0x0F]) + talk + bytes([0x0E]) + talk),
        ("one_says_no", bytes([0x0A, 3, 0]) + talk + bytes([0x0E, 0x11]) + talk),
        ("no_display", bytes([0x08, 4, 0]) + talk + bytes([0x0F]) + talk),
        ("button_only", bytes([0x05, 5, 0]) + talk + bytes([0x0F]) + talk),
        ("nobody_asked", bytes([0x00, 6, 0]) + talk),
        ("keys_only", bytes([0x1A, 7, 0]) + talk + bytes([0x10]) + talk),
        ("made_up", bytes([0x0A, 8, 0]) + bytes([0xD4, 0xD5]) * 20 + bytes([0x13, 2]) + talk),
        ("data_for_the_caller", bytes([0x00, 9, 0x01]) + talk),
        ("data_for_the_called", bytes([0x0F, 10, 0x04]) + talk),
        ("data_for_both", bytes([0x05, 11, 0x05]) + talk),
        ("wrong_hash", bytes([0x00, 9, 0x22]) + talk),
        ("wrong_secret", bytes([0x00, 9, 0x4C]) + talk),
    ])
    block = bytes([6, 5, 4, 3, 2, 1, 4, 0x0D, 4, 4, 0x24, 17, 0x0E]) + bytes(range(16)) + bytes([17, 0x0F]) + bytes(range(16))
    emit("fuzz_oob", [
        ("one_curve", bytes([len(block) + 2, 0]) + block),
        ("both_and_a_name", bytes([len(block) + 45, 0]) + block + bytes([17, 0x1D]) + bytes(range(16)) + bytes([17, 0x1E]) +
         bytes(range(16)) + bytes([6, 0x09]) + b"Board"),
        ("an_address", bytes([8, 0, 6, 5, 4, 3, 2, 1])),
    ])

    emit("fuzz_eir", [
        ("headphones", bytes.fromhex("0b030b110c110e111e110811") + bytes([12, 0x09]) + b"A headphone" + bytes([2, 0x0A, 4]) +
         bytes(20)),
        ("short_name", bytes.fromhex("04021f110a") + bytes([4, 0x08]) + b"Pho" + bytes(4)),
    ])

    # Browsing: a controller that reads a source's library, and a phone that answers a sink
    def b32(n):
        return n.to_bytes(4, "big")

    ack, tick = bytes([0x04]), bytes([0x07])
    player = bytes([0, 1, 1, 0, 0, 0, 0, 1]) + bytes(7) + b"\x08" + bytes(8) + b"\x00\x6A\x00\x01P"
    listing = browse_item(True, 5, b"Folder") + browse_item(False, 6, b"Track") + browse_item(False, 7, b"Other")
    emit("fuzz_browse", [
        ("source", browse_seed(
            8, browse_msg(0x71, b"\x00" + b32(0) + b32(9) + b"\xFF"), browse_msg(0x70, b"\x00\x01"),
            browse_msg(0x71, b"\x01" + b32(0) + b32(50) + b"\x00"), ack, browse_msg(0x75, b"\x01"),
            browse_msg(0x72, b"\x00\x01\x01" + b32(0) + b32(2)), browse_msg(0x72, b"\x00\x01\x00" + bytes(8)),
            browse_msg(0x73, b"\x01" + b32(0) + b32(3) + b"\x00\x01\x01" + b32(1)), browse_msg(0x80, b"\x00\x6A\x00\x01x"),
            bytes([0x05, 0x00, 0x74, 11]) + b"\x01" + b32(0) + b32(3) + b"\x00\x01", bytes([0x05, 0x03, 0x31, 5, 0x0C]) + bytes(4),
            bytes([0x16, 1, 7]), tick, browse_msg(0x75, b"\x01"))),
        ("source_searched", browse_seed(
            8, browse_msg(0x80, b"\x00\x6A\x00\x03abc"), ack, browse_msg(0x71, b"\x02" + b32(0) + b32(50) + b"\xFF"), ack,
            browse_msg(0x75, b"\x02"), ack, bytes([0x05, 0x00, 0x74, 11]) + b"\x02" + b32(0) + b32(1) + b"\x00\x01",
            bytes([0x05, 0x00, 0x90, 11]) + b"\x02" + b32(0) + b32(5) + b"\x00\x01", bytes([0x05, 0x03, 0x31, 5, 9]) + bytes(4),
            bytes([0x36, 3, 9]), tick, browse_msg(0x72, b"\x00\x01\x01" + b32(0) + b32(2)), ack, browse_msg(0x75, b"\x02"))),
        ("sink", browse_seed(
            1, bytes([0x06, 1, 0, 0, 0]),
            browse_msg(0x71, b"\x04\x00\x01\x00\x01\x01" + len(player).to_bytes(2, "big") + player),
            browse_msg(0x70, b"\x04\x00\x01" + b32(3) + b"\x00\x6A\x00"), ack, bytes([0x06, 2, 0, 3, 0]),
            browse_msg(0x71, b"\x04\x00\x01\x00\x03" + listing), ack, bytes([0x06, 3, 0, 0, 5]),
            browse_msg(0x72, b"\x04" + b32(9)), ack, bytes([0x06, 5, 0, 0, 6]),
            bytes([0x0D, 0x09, 0x74, 1, 4]), tick, bytes([0x06, 2, 0, 9, 0]), browse_msg(0x71, b"\x0B"))),
        ("sink_searches", browse_seed(
            1, bytes([0x06, 1, 0, 0, 0]),
            browse_msg(0x71, b"\x04\x00\x01\x00\x01\x01" + len(player).to_bytes(2, "big") + player),
            browse_msg(0x70, b"\x04\x00\x01" + b32(3) + b"\x00\x6A\x00"), ack, bytes([0x06, 6, 200, 0, 0]),
            browse_msg(0x80, b"\x04\x00\x02" + b32(3)), ack, bytes([0x06, 0x22, 0, 3, 0]),
            browse_msg(0x71, b"\x04\x00\x02\x00\x03" + listing), ack, bytes([0x06, 0x27, 0, 0, 6]),
            bytes([0x0D, 0x09, 0x90, 1, 4]))),
    ])

    # Cover art: a session with a source, its picture in pieces, the properties, another picture in the middle; then a
    # sink that finds the channel, two pictures from it and a track without one.
    service = bytes([0x71, 0x63, 0xDD, 0x54, 0x4A, 0x7E, 0x11, 0xE2, 0xB4, 0x7C, 0x00, 0x50, 0xC2, 0x49, 0x00, 0x48])
    session = b"\xCB" + b32(1)

    def cover_get(what, serial):
        return obex_msg(0x83, session + obex_header(0x42, what + b"\x00") +
                        obex_header(0x30, "".join(f"{serial:07d}").encode("utf-16-be") + b"\x00\x00"))

    more, piece, last_piece = obex_msg(0x83, session), bytes([0x0B, 200]), bytes([0x1B, 90])
    ticks, found = bytes([0x47, 0x47]), bytes([0x06])
    # Found by a run on 2026-12-31: the peer agrees on 488 bytes, then on 2567 while the channel is open, and gets a longer
    # piece of the picture than the first allows.
    new_mtu = bytes.fromhex(
        "1000b8b80100000501ff1004410054640102070a034004031904030104031d0403010403010416dc05032404031904030304430104070a03"
        "40040304030104031d04031d04030104000200bc030b0311042f0003020301")
    emit("fuzz_cover", [
        ("source_new_mtu", new_mtu),
        ("source", cover_seed(
            0, obex_msg(0x80, b"\x15\x00" + (600).to_bytes(2, "big") + obex_header(0x46, service)), ack,
            cover_get(b"x-bt/img-thm", 1), ack, more, ack, more, ack, cover_get(b"x-bt/img-properties", 1), ack,
            cover_get(b"x-bt/img-img", 1), ack, bytes([0x16]) + u16le(900), more, ack, cover_get(b"x-bt/img-img", 2), ack,
            obex_msg(0xFF, session), ack, obex_msg(0x81, session), ack, tick)),
        # The same made by the target: a session; the picture, its handle before the type; another picture in the middle and
        # a request with only a handle, only a type, in two parts; the properties, the old picture, both ends.
        ("source_made", cover_seed(
            0, *(bytes([0x03, how]) + ack for how in (0x40, 0x19, 0x01, 0x1D, 0x01, 0x01)), bytes([0x16]) + u16le(1500),
            *(bytes([0x03, how]) + ack for how in (0x09, 0x01, 0x1D, 0x01)), bytes([0x16]) + u16le(700),
            *(bytes([0x03, how]) + ack for how in (0x11, 0x0B, 0x11, 0x01, 0x59, 0x99, 0x39, 0x03, 0x01, 0x23, 0x19)))),
        ("sink", cover_seed(
            1, ticks, found, bytes([0x03, 0]), bytes([0x0D]), piece, piece, last_piece, bytes([0x15]), piece, bytes([0x1D]), piece,
            obex_msg(0xA0, b""), last_piece, bytes([0x05]), obex_msg(0xC4, b""), tick)),
    ])

    # The items of a library: their pictures 1 and 2 whole, one that is not there, one that changes in the middle, between
    # those of the track; then a sink that asks for one while the track's comes, for the next in the callback, and on its own.
    emit("fuzz_cover_items", [
        ("source", cover_seed(
            0, *(bytes([op, how]) + ack for op, how in (
                (0x03, 0x40), (0x0B, 0x39), *((0x03, 0x01),) * 10, (0x0B, 0x59), (0x0B, 0x79), (0x0B, 0xF9), (0x03, 0x19),
                (0x03, 0x01), (0x0B, 0x39), (0x03, 0x01))),
            bytes([0x36]) + u16le(700), *(bytes([op, how]) + ack for op, how in (
                (0x03, 0x01), (0x0B, 0x39), (0x03, 0x01), (0x0B, 0x79), (0x03, 0x01))))),
        ("sink", cover_seed(
            1, ticks, found, bytes([0x03, 0]), bytes([0x0D]), piece, bytes([0x76, 7, 0]), piece, last_piece, piece,
            last_piece, last_piece, bytes([0x36, 9, 0]), piece, bytes([0x15]), last_piece, last_piece, bytes([0xB6, 9, 9]),
            obex_msg(0xC4, b""), bytes([0x76, 1, 0]), piece, tick)),
    ])
    emit("fuzz_browse_cover", [
        ("source", browse_seed(
            0x48, browse_msg(0x71, b"\x01" + b32(0) + b32(50) + b"\x00"), ack,
            browse_msg(0x71, b"\x01" + b32(0) + b32(3) + b"\x01" + b32(8)), ack,
            browse_msg(0x73, b"\x01" + b32(0) + b32(3) + b"\x00\x01\x01" + b32(8)), ack)),
        ("sink", browse_seed(
            0x49, bytes([0x06, 0, 0, 0, 0]),
            browse_msg(0x71, b"\x04\x00\x01\x00\x01\x01" + len(player).to_bytes(2, "big") + player),
            browse_msg(0x70, b"\x04\x00\x01" + b32(3) + b"\x00\x6A\x00"), ack, bytes([0x06, 2, 0, 3, 0]),
            browse_msg(0x71, b"\x04\x00\x01\x00\x03" + browse_item(True, 5, b"Folder") +
                       browse_item(False, 6, b"Track", b"9999999") + browse_item(False, 7, b"Other", b"00000x1")))),
    ])

    # Media: mode 0 is 44.1 kHz SBC through sink_media_feed (RTP, SBC payload header, 3 frames), mode 1 is the
    # same with SCMS-T, mode 4 feeds btc_media_rx_feed directly and fragments one frame, mode 5 is the mSBC decoder.
    rtp3 = rtp(100, 5000, 3, sbc3)
    rtp1 = rtp(101, 5000 + 3 * 128, 1, SBC_FRAMES[3])
    media_sbc = bytes([0]) + media_pkt(rtp3) + media_pkt(rtp1) + bytes([8, 0]) + bytes([9, 2])

    cp_scms = rtp_header(100, 5000) + bytes([0x00]) + bytes([3]) + sbc3
    media_scms = bytes([1]) + media_pkt(cp_scms) + media_pkt(
        rtp_header(101, 5000 + 3 * 128) + bytes([0x00]) + bytes([1]) + SBC_FRAMES[3])

    frag = bytearray([4])
    frag += media_pkt(rtp(106, 7000, 0xC3, SBC_FRAMES[0][:50]))
    frag += media_pkt(rtp(107, 7000, 0x82, SBC_FRAMES[0][50:100]))
    frag += media_pkt(rtp(108, 7000, 0xA1, SBC_FRAMES[0][100:]))
    frag += media_pkt(rtp(109, 7128, 0xC3, SBC_FRAMES[1][:50]))
    frag += media_pkt(rtp(111, 7128, 0xA1, SBC_FRAMES[1][100:]))
    frag += media_pkt(rtp(112, 7256, 3, SBC_FRAMES[2] + SBC_FRAMES[3]))

    media_msbc = bytearray([5])
    for f in MSBC_FRAMES:
        media_msbc += media_pkt(f)
    media_msbc += media_raw_frame(MSBC_FRAMES[1])
    media_msbc += bytes([8, 1]) + bytes([13])

    media = [
        ("rtp_sbc", media_sbc),
        ("rtp_scms_sbc", media_scms),
        ("rtp_fragment_sbc", bytes(frag)),
        ("msbc_raw", bytes(media_msbc)),
    ]
    emit("fuzz_media", media)
    print(f"seeds written under {out}")


if __name__ == "__main__":
    main()
