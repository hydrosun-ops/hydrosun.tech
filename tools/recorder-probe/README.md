# Recorder probe

A test script that runs on a laptop and talks to the BLE voice recorder, using the vendor's protocol doc. It records everything the device sends, so we can answer the open questions from real data instead of waiting on the vendor. **It never deletes anything on the device.**

## Setup (once)

You need Python 3.9 or newer and a laptop with Bluetooth (Mac, Windows or Linux).

```bash
pip install bleak
python probe.py selftest
```

## Run these in order

Make one or two short test recordings on the device first: about 30 seconds, with you talking.

| Step | Command | What it answers |
|---|---|---|
| 1 | `python probe.py scan` | Whether the recorder shows up, and its address |
| 2 | `python probe.py info` | Battery, storage units, auth code, file list layout, filename length, CRC byte order, and **whether it connects with no pairing** |
| 3 | `python probe.py download --file <name from step 2>` | **Audio format**, transfer speed, whether resume works |
| 3b | same with `--ack` | Only if step 3 stalls: tells us the device wants an ACK per packet |
| 4 | `python probe.py live --seconds 20` | Format of the live stream (talk while it runs) |
| 5 | `python probe.py sniff --seconds 60` | What the buttons send (press record, pause, save during it) |

If more than one device is nearby, add `--address <addr>` from step 1. On a Mac the address is a long ID, not a MAC address; that's normal.

Make sure the vendor's own app is closed on your phone. Many recorders accept only one connection at a time.

## Send back

Zip the `probe-output/` folder and share it. It holds:

- `report.txt`: the summary of each run
- `log.jsonl`: every raw byte sent and received
- the downloaded audio (`.bin`). The HR193 stores bare Opus packets with no container, so the probe also writes a playable `.ogg`, and a `.wav` if `ffmpeg` is installed (`brew install ffmpeg`). If the data isn't Opus and the format isn't obvious, it writes `.pcm16k.wav` and `.pcm8k.wav` instead. Play both: if one sounds like normal speech, that's the format.
