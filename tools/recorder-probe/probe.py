#!/usr/bin/env python3
"""
Recorder probe: talks to the BLE voice recorder using the vendor protocol
(录音笔与app端蓝牙协议, 2025-12-05) and records everything it sees, so we can
answer the open questions empirically:

  * audio format (codec / sample rate)      -> `download` and `live`
  * file-list layout, filename length        -> `info`
  * storage units, battery, auth code        -> `info`
  * CRC / length byte order                  -> every received frame
  * whether ACKs are needed                  -> `download` with and without --ack
  * whether any nearby phone can connect     -> if `info` works without pairing, yes

It never deletes anything on the device.

Usage (needs Python 3.9+ and `pip install bleak`):
  python probe.py selftest                      # offline check, no device needed
  python probe.py scan
  python probe.py info      [--address ADDR]
  python probe.py download  --file NAME [--address ADDR] [--ack]
  python probe.py live      [--seconds 20] [--address ADDR]
  python probe.py sniff     [--seconds 60] [--address ADDR]   # press the device buttons

Everything goes into ./probe-output/ (log.jsonl with every raw frame, audio
files, and report.txt). Zip that folder and send it back for analysis.
"""

import argparse
import asyncio
import datetime as dt
import json
import math
import os
import shutil
import struct
import subprocess
import sys
import time
from collections import Counter

SERVICE = "0000ae20-0000-1000-8000-00805f9b34fb"
CH_WRITE = "0000ae21-0000-1000-8000-00805f9b34fb"   # app -> device, write without response
CH_NOTIFY = "0000ae22-0000-1000-8000-00805f9b34fb"  # device -> app
CH_KEYS = "0000ae23-0000-1000-8000-00805f9b34fb"    # device -> app, button events
MAGIC = 0x5A
OUT = os.path.abspath("probe-output")

# data type byte (first byte of the payload)
T_CTRL, T_LIVE, T_FILE, T_KEY = 0, 1, 2, 3   # doc also says ACK = 3; we log what we see
T_ACK = 3


# ---------------------------------------------------------------- framing

def crc16_xmodem(data: bytes) -> int:
    crc = 0
    for b in data:
        crc ^= b << 8
        for _ in range(8):
            crc = ((crc << 1) ^ 0x1021) if crc & 0x8000 else (crc << 1)
            crc &= 0xFFFF
    return crc


def build_frame(seq: int, payload: bytes, endian: str = "<") -> bytes:
    """magic(1) seq(1) crc(2) len(2) data(n); CRC covers len bytes + data."""
    length = struct.pack(endian + "H", len(payload))
    crc = crc16_xmodem(length + payload)
    return bytes([MAGIC, seq & 0xFF]) + struct.pack(endian + "H", crc) + length + payload


class Deframer:
    """Reassembles frames that may be split across (or packed into) BLE notifications.
    Tries little-endian first, then big-endian, and records which one validated."""

    def __init__(self):
        self.buf = bytearray()
        self.endian_hits = Counter()
        self.crc_failures = 0

    def feed(self, chunk: bytes):
        self.buf += chunk
        frames = []
        while True:
            while self.buf and self.buf[0] != MAGIC:
                del self.buf[0]
            if len(self.buf) < 6:
                break
            got = None
            for endian, name in (("<", "little"), (">", "big")):
                (length,) = struct.unpack(endian + "H", self.buf[4:6])
                if len(self.buf) < 6 + length:
                    continue
                (crc,) = struct.unpack(endian + "H", self.buf[2:4])
                body = bytes(self.buf[6:6 + length])
                if crc16_xmodem(bytes(self.buf[4:6]) + body) == crc:
                    got = (name, self.buf[1], body, 6 + length)
                    break
            if got:
                name, seq, body, total = got
                self.endian_hits[name] += 1
                frames.append((seq, body))
                del self.buf[:total]
                continue
            # Not valid in either byte order: wait for more data if a frame could
            # still be incomplete, otherwise drop this magic byte and resync.
            (le_len,) = struct.unpack("<H", self.buf[4:6])
            if len(self.buf) < 6 + le_len and le_len < 4096:
                break
            self.crc_failures += 1
            del self.buf[0]
        return frames


# ---------------------------------------------------------------- helpers

def cstr(b: bytes) -> str:
    return b.split(b"\x00", 1)[0].decode("utf-8", "replace")


def name_field(name: str, size: int = 24) -> bytes:
    raw = name.encode("utf-8")[:size]
    return raw + b"\x00" * (size - len(raw))


FILE_ENTRY = 32  # duration(4) size(4) name(24), as seen on the HR193


def parse_file_list(body: bytes):
    """body = bytes after type+cmd.

    Layout seen on the device (2026-12-16 capture): count(4) then N entries of
    [duration_s(4) size(4) name(24)]. Unlike the frame header, these integers are
    big-endian. A 24-character name fills its field with no NUL after it.
    """
    out = {"raw_len": len(body)}
    if len(body) < 4:
        return out
    (count,) = struct.unpack(">I", body[:4])
    rest = body[4:]
    out["count_field"] = count
    if len(rest) % FILE_ENTRY:
        out["note"] = f"entries are not {FILE_ENTRY} bytes; see raw hex in log"
        return out
    files = []
    for i in range(0, len(rest), FILE_ENTRY):
        duration, size = struct.unpack(">II", rest[i:i + 8])
        files.append({
            "duration_s": duration,
            "size": size,
            "bytes_per_s": round(size / duration) if duration else None,
            "name": cstr(rest[i + 8:i + FILE_ENTRY]),
        })
    out["files"] = files
    if count != len(files):
        out["note"] = f"count field says {count}, packet holds {len(files)} (list may span packets)"
    return out


def sniff_audio(data: bytes, seconds_hint=None):
    """Guess the audio container/codec from magic bytes and byte rate."""
    head = data[:16]
    guess = "unknown"
    if head[:4] == b"RIFF" and data[8:12] == b"WAVE":
        fmt, ch, rate = struct.unpack("<HHI", data[20:28])
        bits = struct.unpack("<H", data[34:36])[0]
        guess = f"WAV (format tag {fmt}{' = PCM' if fmt == 1 else ' = IMA ADPCM' if fmt == 0x11 else ''}, {ch} ch, {rate} Hz, {bits} bit)"
    elif head[:4] == b"OggS":
        guess = "Ogg (probably Opus)" if b"OpusHead" in data[:200] else "Ogg"
    elif head[:3] == b"ID3" or (head[0] == 0xFF and head[1] & 0xE0 == 0xE0 and head[1] & 0x06):
        guess = "MP3"
    elif head[0] == 0xFF and head[1] & 0xF6 == 0xF0:
        guess = "AAC (ADTS)"
    elif head[:5] == b"#!AMR":
        guess = "AMR"
    elif head[:4] == b"fLaC":
        guess = "FLAC"
    elif b"SILK" in head:
        guess = "SILK"

    counts = Counter(data[:65536])
    n = sum(counts.values()) or 1
    entropy = -sum(c / n * math.log2(c / n) for c in counts.values())
    info = {"magic_hex": head.hex(" "), "container_guess": guess,
            "byte_entropy_bits": round(entropy, 2), "size": len(data)}
    if seconds_hint:
        bps = len(data) / seconds_hint
        info["bytes_per_second"] = round(bps)
        info["rate_hints"] = {
            "32000": "16 kHz 16-bit PCM", "16000": "8 kHz 16-bit PCM or 32 kHz 4-bit ADPCM",
            "8000": "16 kHz 4-bit ADPCM", "4000": "8 kHz ADPCM / 32 kbps MP3 or Opus",
            "2000": "16 kbps Opus",
        }
    if guess == "unknown" and entropy < 7.5:
        info["note"] = ("Lowish entropy, no header: could be raw PCM. pcm16k.wav and pcm8k.wav "
                        "were written so you can listen and say which one sounds right.")
    elif guess == "unknown":
        info["note"] = "High entropy, no header: compressed (Opus/ADPCM/etc). Ask vendor for codec."
    return info


# ---------------------------------------------------------------- raw Opus
# The HR193 stores .opus files as bare Opus packets in fixed-size slots
# (40 bytes, 20 ms each, padded with Opus's own padding), no Ogg container.

_OPUS_BW = ["NB", "MB", "WB", "SWB", "FB"]
_OPUS_RATE = {"NB": 8000, "MB": 12000, "WB": 16000, "SWB": 24000, "FB": 48000}


def opus_toc(toc: int):
    """Mode, bandwidth and frame length (in 48 kHz samples) from an Opus TOC byte (RFC 6716 3.1)."""
    cfg = toc >> 3
    if cfg < 12:
        mode, bw, dur = "SILK", _OPUS_BW[cfg // 4], [480, 960, 1920, 2880][cfg % 4]
    elif cfg < 16:
        mode, bw, dur = "Hybrid", "SWB" if cfg < 14 else "FB", [480, 960][cfg % 2]
    else:
        mode, bw, dur = "CELT", ["NB", "WB", "SWB", "FB"][(cfg - 16) // 4], [120, 240, 480, 960][cfg % 4]
    return mode, bw, dur


def opus_packet_samples(pkt: bytes) -> int:
    """Samples (at 48 kHz) one Opus packet decodes to."""
    _, _, dur = opus_toc(pkt[0])
    code = pkt[0] & 3
    frames = 1 if code == 0 else 2 if code in (1, 2) else (pkt[1] & 0x3F if len(pkt) > 1 else 0)
    return dur * frames


def find_opus_slots(data: bytes):
    """Return the slot size if data looks like fixed-size raw Opus packets, else None."""
    for size in range(16, 257):
        n = len(data) // size
        if n < 5 or len(data) % size:
            continue
        slots = [data[i:i + size] for i in range(0, len(data), size)]
        if len({s[0] >> 3 for s in slots}) == 1 and all(opus_packet_samples(s) for s in slots):
            return size
    return None


def _ogg_crc(b: bytes) -> int:
    c = 0
    for x in b:
        c ^= x << 24
        for _ in range(8):
            c = ((c << 1) ^ 0x04C11DB7) & 0xFFFFFFFF if c & 0x80000000 else (c << 1) & 0xFFFFFFFF
    return c


def _ogg_page(payload: bytes, granule: int, seq: int, flags: int, serial: int = 1) -> bytes:
    lacing, n = [], len(payload)
    while n >= 255:
        lacing.append(255)
        n -= 255
    lacing.append(n)
    hdr = b"OggS" + bytes([0, flags]) + struct.pack("<qIII", granule, serial, seq, 0) \
        + bytes([len(lacing)]) + bytes(lacing)
    page = hdr + payload
    return page[:22] + struct.pack("<I", _ogg_crc(page)) + page[26:]


def write_ogg_opus(path, packets, input_rate: int):
    """Wrap bare Opus packets (mono) in an Ogg Opus file (RFC 7845) any player can open."""
    head = b"OpusHead" + bytes([1, 1]) + struct.pack("<HIhB", 312, input_rate, 0, 0)
    tags = b"OpusTags" + struct.pack("<I", 5) + b"probe" + struct.pack("<I", 0)
    pages = [_ogg_page(head, 0, 0, 2), _ogg_page(tags, 0, 1, 0)]
    granule = 0
    for i, p in enumerate(packets):
        granule += opus_packet_samples(p)
        pages.append(_ogg_page(p, granule, i + 2, 4 if i == len(packets) - 1 else 0))
    with open(path, "wb") as f:
        f.write(b"".join(pages))
    return granule / 48000


def save_raw_opus(data: bytes, base: str):
    """If data is bare Opus packets, write base.ogg and (when ffmpeg is installed) base.wav."""
    size = find_opus_slots(data)
    if not size:
        return None
    mode, bw, dur = opus_toc(data[0])
    packets = [data[i:i + size] for i in range(0, len(data), size)]
    rate = _OPUS_RATE[bw]
    info = {"codec": f"raw Opus, {mode} {bw} ({rate} Hz), {dur / 48:g} ms frames, "
                     f"{size}-byte packets, {size * 8 * 48000 // dur / 1000:g} kbps",
            "packets": len(packets)}
    info["seconds"] = round(write_ogg_opus(base + ".ogg", packets, rate), 2)
    info["ogg"] = base + ".ogg"
    ffmpeg = shutil.which("ffmpeg")
    if ffmpeg:
        r = subprocess.run([ffmpeg, "-v", "error", "-y", "-i", base + ".ogg", "-ar", str(rate), base + ".wav"],
                           capture_output=True, text=True)
        if r.returncode == 0:
            info["wav"] = base + ".wav"
        info["ffmpeg_errors"] = r.stderr.strip() or None
    else:
        info["wav"] = "ffmpeg not installed: play the .ogg instead (VLC, or a browser)"
    return info


def write_wav(path, pcm: bytes, rate: int):
    pcm = pcm[: len(pcm) // 2 * 2]
    hdr = b"RIFF" + struct.pack("<I", 36 + len(pcm)) + b"WAVEfmt " + struct.pack(
        "<IHHIIHH", 16, 1, 1, rate, rate * 2, 2, 16) + b"data" + struct.pack("<I", len(pcm))
    with open(path, "wb") as f:
        f.write(hdr + pcm)


# ---------------------------------------------------------------- device session

class Session:
    def __init__(self, client, log, ack=False):
        self.client = client
        self.log = log
        self.ack = ack
        self.seq = 0
        self.deframers = {CH_NOTIFY: Deframer(), CH_KEYS: Deframer()}
        self.queue: asyncio.Queue = asyncio.Queue()

    def _on(self, channel):
        def handler(_, data: bytearray):
            data = bytes(data)
            self.log({"dir": "rx_raw", "ch": channel[4:8], "hex": data.hex()})
            for seq, body in self.deframers[channel].feed(data):
                self.log({"dir": "rx", "ch": channel[4:8], "seq": seq,
                          "type": body[0] if body else None,
                          "cmd": body[1] if len(body) > 1 else None,
                          "len": len(body), "hex": body[:64].hex()})
                self.queue.put_nowait((channel, seq, body))
        return handler

    async def start(self):
        await self.client.start_notify(CH_NOTIFY, self._on(CH_NOTIFY))
        try:
            await self.client.start_notify(CH_KEYS, self._on(CH_KEYS))
        except Exception as e:  # noqa: BLE001
            self.log({"warn": f"could not subscribe to ae23: {e}"})

    async def send(self, dtype: int, cmd: int, params: bytes = b""):
        payload = bytes([dtype, cmd]) + params
        frame = build_frame(self.seq, payload)
        self.seq = (self.seq + 1) & 0xFF
        self.log({"dir": "tx", "type": dtype, "cmd": cmd, "hex": frame.hex()})
        await self.client.write_gatt_char(CH_WRITE, frame, response=False)

    async def send_ack(self):
        frame = build_frame(self.seq, bytes([T_ACK]))
        self.seq = (self.seq + 1) & 0xFF
        await self.client.write_gatt_char(CH_WRITE, frame, response=False)

    async def wait(self, dtype, cmds, timeout=5.0):
        """Wait for a frame of type dtype with cmd in cmds. Other frames are kept in the log."""
        end = time.monotonic() + timeout
        while True:
            left = end - time.monotonic()
            if left <= 0:
                return None
            try:
                _, _, body = await asyncio.wait_for(self.queue.get(), left)
            except asyncio.TimeoutError:
                return None
            if len(body) >= 2 and body[0] == dtype and body[1] in cmds:
                return body


async def connect(address, log):
    from bleak import BleakClient, BleakScanner
    if not address:
        print("Scanning for a device with service ae20 (10 s)...")
        found = await BleakScanner.discover(timeout=10, return_adv=True)
        hits = [(d, a) for d, a in found.values() if SERVICE in [u.lower() for u in a.service_uuids]]
        if not hits:
            sys.exit("No device advertising service ae20. Turn the recorder on, or pass --address "
                     "(run `python probe.py scan` to see everything nearby).")
        address = hits[0][0].address
        print(f"Using {hits[0][0].name} at {address}")
    client = BleakClient(address)
    await client.connect()
    log({"event": "connected", "address": address, "paired_by_us": False,
         "mtu": getattr(client, "mtu_size", None)})
    svcs = []
    for s in client.services:
        svcs.append({"uuid": s.uuid, "chars": [{"uuid": c.uuid, "props": c.properties} for c in s.characteristics]})
    log({"event": "services", "services": svcs})
    return client


# ---------------------------------------------------------------- commands

async def cmd_scan(_args, _log):
    from bleak import BleakScanner
    found = await BleakScanner.discover(timeout=10, return_adv=True)
    for d, a in sorted(found.values(), key=lambda x: -(x[1].rssi or -999)):
        mark = "  <-- has ae20" if SERVICE in [u.lower() for u in a.service_uuids] else ""
        print(f"{d.address}  rssi={a.rssi}  name={d.name!r}{mark}")


async def cmd_info(args, log):
    report = {}
    client = await connect(args.address, log)
    try:
        s = Session(client, log)
        await s.start()
        report["connected_without_pairing"] = True

        await s.send(T_CTRL, 3)
        b = await s.wait(T_CTRL, {4})
        report["battery"] = None if b is None else ("charging" if b[2] == 110 else f"{b[2]}%")

        await s.send(T_CTRL, 1)
        b = await s.wait(T_CTRL, {2})
        if b is not None and len(b) >= 10:
            free, total = struct.unpack("<II", b[2:10])
            report["capacity_raw"] = {"free": free, "total": total,
                                      "if_8KB_units_MB": [round(free * 8 / 1024, 1), round(total * 8 / 1024, 1)],
                                      "if_bytes_MB": [round(free / 1e6, 1), round(total / 1e6, 1)]}

        await s.send(T_CTRL, 12)
        b = await s.wait(T_CTRL, {13})
        report["auth_code_hex"] = None if b is None else b[2:].hex()
        report["auth_code_text"] = None if b is None else cstr(b[2:])

        await s.send(T_KEY, 19)
        b = await s.wait(T_KEY, {20})
        report["recording_now"] = None if b is None else {1: True, 2: False}.get(b[2], b[2])

        if args.sync_time:
            now = dt.datetime.now()
            await s.send(T_CTRL, 0, struct.pack("<HBBBBB", now.year, now.month, now.day,
                                                 now.hour, now.minute, now.second))
            report["time_sent"] = now.isoformat()

        await s.send(T_FILE, 0)
        lists = []
        while True:
            b = await s.wait(T_FILE, {1, 18}, timeout=8)
            if b is None:
                report["file_list_note"] = "timed out waiting for list-complete (2/18)"
                break
            if b[1] == 18:
                break
            lists.append(parse_file_list(b[2:]))
        report["file_list"] = lists
        report["frame_byte_order"] = dict(s.deframers[CH_NOTIFY].endian_hits)
        report["crc_failures"] = s.deframers[CH_NOTIFY].crc_failures
    finally:
        await client.disconnect()
    return report


async def cmd_download(args, log):
    report = {"file": args.file, "ack_mode": args.ack}
    client = await connect(args.address, log)
    data = bytearray()
    try:
        s = Session(client, log, ack=args.ack)
        await s.start()
        # find duration from the list for the byte-rate check
        await s.send(T_FILE, 0)
        duration = None
        while True:
            b = await s.wait(T_FILE, {1, 18}, timeout=8)
            if b is None or b[1] == 18:
                break
            for f in parse_file_list(b[2:]).get("files", []):
                if f["name"] == args.file:
                    duration = f["duration_s"] or None
                    report["listed"] = f

        await s.send(T_FILE, 2, struct.pack("<I", 0) + name_field(args.file))
        t0 = time.monotonic()
        last = t0
        while True:
            b = await s.wait(T_FILE, {3, 4, 5}, timeout=10)
            if b is None:
                report["result"] = f"stalled after {len(data)} bytes" + ("" if args.ack else " - try again with --ack")
                break
            if b[1] == 3:
                report["device_started"] = cstr(b[2:])
            elif b[1] == 4:
                data += b[2:]
                if args.ack:
                    await s.send_ack()
                if time.monotonic() - last > 2:
                    last = time.monotonic()
                    print(f"  {len(data)} bytes, {len(data) / (last - t0) / 1024:.1f} KB/s")
            elif b[1] == 5:
                report["result"] = {0: "complete", 1: "file not found", 2: "offset too large",
                                    3: "stopped (other)"}.get(b[2], b[2])
                break
        report["seconds"] = round(time.monotonic() - t0, 1)
        report["transfer_KBps"] = round(len(data) / max(report["seconds"], 0.1) / 1024, 1)
        report["frame_byte_order"] = dict(s.deframers[CH_NOTIFY].endian_hits)
        report["crc_failures"] = s.deframers[CH_NOTIFY].crc_failures
    finally:
        await client.disconnect()
    save_audio(args.file, bytes(data), duration, report)
    return report


async def cmd_live(args, log):
    report = {}
    client = await connect(args.address, log)
    data = bytearray()
    try:
        s = Session(client, log)
        await s.start()
        await s.send(T_LIVE, 0)
        print(f"Live streaming for {args.seconds} s - talk near the recorder...")
        end = time.monotonic() + args.seconds
        while time.monotonic() < end:
            b = await s.wait(T_LIVE, {0, 1, 4}, timeout=max(0.1, end - time.monotonic()))
            if b is None:
                continue
            if b[1] == 0:
                report["filename"] = cstr(b[2:])
            elif b[1] == 1:
                data += b[2:]
            elif b[1] == 4:
                report.setdefault("device_state_events", []).append(b[2])
        await s.send(T_LIVE, 2)
        await asyncio.sleep(1)
        report["frame_byte_order"] = dict(s.deframers[CH_NOTIFY].endian_hits)
    finally:
        await client.disconnect()
    save_audio("live", bytes(data), args.seconds, report)
    return report


async def cmd_sniff(args, log):
    client = await connect(args.address, log)
    try:
        s = Session(client, log)
        await s.start()
        print(f"Listening {args.seconds} s. Press record / pause / save on the device now.")
        end = time.monotonic() + args.seconds
        seen = []
        while time.monotonic() < end:
            try:
                ch, seq, body = await asyncio.wait_for(s.queue.get(), max(0.1, end - time.monotonic()))
            except asyncio.TimeoutError:
                continue
            seen.append({"ch": ch[4:8], "type": body[0], "cmd": body[1] if len(body) > 1 else None,
                         "hex": body[:16].hex()})
            print("  event:", seen[-1])
    finally:
        await client.disconnect()
    return {"events": seen}


def save_audio(label, data, seconds, report):
    safe = "".join(c if c.isalnum() or c in "-_." else "_" for c in label)
    raw_path = os.path.join(OUT, f"{safe}.bin")
    with open(raw_path, "wb") as f:
        f.write(data)
    report["saved_raw"] = raw_path
    report["bytes"] = len(data)
    if data:
        report["audio"] = sniff_audio(data, seconds)
        opus = save_raw_opus(data, os.path.join(OUT, safe))
        if opus:
            report["audio"]["container_guess"] = "none (bare Opus packets)"
            report["audio"].pop("note", None)
            report["audio"]["opus"] = opus
        elif report["audio"]["container_guess"] == "unknown":
            write_wav(os.path.join(OUT, f"{safe}.pcm16k.wav"), data, 16000)
            write_wav(os.path.join(OUT, f"{safe}.pcm8k.wav"), data, 8000)


# ---------------------------------------------------------------- selftest

def selftest():
    assert crc16_xmodem(b"123456789") == 0x31C3, "CRC-16/XMODEM check value"
    f1 = build_frame(1, bytes([T_CTRL, 3]))
    f2 = build_frame(2, bytes([T_FILE, 4]) + os.urandom(300))
    d = Deframer()
    out = []
    stream = b"\x00\x11" + f1 + f2  # leading junk, then two frames
    for i in range(0, len(stream), 20):  # split like 20-byte BLE notifications
        out += d.feed(stream[i:i + 20])
    assert [s for s, _ in out] == [1, 2] and out[0][1] == bytes([0, 3]) and len(out[1][1]) == 302
    be = build_frame(7, b"\x00\x04\x50", endian=">")
    assert Deframer().feed(be)[0] == (7, b"\x00\x04\x50")
    # file list as the HR193 sends it: big-endian count, 32-byte entries, 24-char name with no NUL
    lst = struct.pack(">I", 2) + struct.pack(">II", 10, 21600) + b"call20261215-230630.opus" \
        + struct.pack(">II", 0, 0) + name_field("REC1.opus")
    files = parse_file_list(lst)["files"]
    assert [(f["name"], f["duration_s"], f["size"]) for f in files] == \
        [("call20261215-230630.opus", 10, 21600), ("REC1.opus", 0, 0)]
    # raw Opus slots: 40-byte SILK WB 20 ms packets, code 3 with padding, like the HR193 writes
    slot = bytes([0x4B, 0x41, 0x1E]) + os.urandom(7) + bytes(30)
    assert opus_toc(0x4B) == ("SILK", "WB", 960) and opus_packet_samples(slot) == 960
    assert find_opus_slots(slot * 50) == 40 and find_opus_slots(os.urandom(2000)) is None
    tmp = os.path.join(OUT, "_selftest.ogg")
    os.makedirs(OUT, exist_ok=True)
    assert write_ogg_opus(tmp, [slot] * 50, 16000) == 1.0
    ogg = open(tmp, "rb").read()
    os.remove(tmp)
    assert ogg[:4] == b"OggS" and ogg.count(b"OggS") == 52 and _ogg_crc(b"OggS") == 0x5FB0A94F
    print("selftest ok: CRC, framing, fragmentation, byte-order detection, file-list parsing, raw Opus to Ogg")


# ---------------------------------------------------------------- main

def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("selftest")
    sub.add_parser("scan")
    for name in ("info", "download", "live", "sniff"):
        sp = sub.add_parser(name)
        sp.add_argument("--address")
        if name == "info":
            sp.add_argument("--sync-time", action="store_true", help="also send the laptop's local time")
        if name == "download":
            sp.add_argument("--file", required=True, help="file name exactly as `info` lists it")
            sp.add_argument("--ack", action="store_true", help="send an ACK after every data packet")
        if name in ("live", "sniff"):
            sp.add_argument("--seconds", type=int, default=20 if name == "live" else 60)
    args = p.parse_args()

    if args.cmd == "selftest":
        return selftest()

    os.makedirs(OUT, exist_ok=True)
    logf = open(os.path.join(OUT, "log.jsonl"), "a", encoding="utf-8")

    def log(entry):
        entry["t"] = round(time.time(), 3)
        entry["run"] = args.cmd
        logf.write(json.dumps(entry) + "\n")
        logf.flush()

    fn = {"scan": cmd_scan, "info": cmd_info, "download": cmd_download,
          "live": cmd_live, "sniff": cmd_sniff}[args.cmd]
    report = asyncio.run(fn(args, log))
    if report is not None:
        text = json.dumps(report, indent=2, ensure_ascii=False)
        print(text)
        with open(os.path.join(OUT, "report.txt"), "a", encoding="utf-8") as f:
            f.write(f"=== {args.cmd} {dt.datetime.now().isoformat()}\n{text}\n")
    print(f"\nOutput in {OUT}")


if __name__ == "__main__":
    main()
