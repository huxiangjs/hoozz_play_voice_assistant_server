# Hoozz Play Voice Assistant Server (PC side)

English | [简体中文](README_zh.md)

The PC counterpart of the Hoozz Play app's Voice Assistant page. The app
connects here over an **encrypted TCP link** (AES-128-CBC frame protocol,
the app's `core/tcp_crypto.dart`), streams mono 16-bit PCM mic audio at
the **negotiated sample rate** (the app offers 8000–48000 Hz; default
16000), and can receive audio back for playback from its speaker.

The server **records** the received audio to WAV, can loop it back
(`--echo`), and — with `--pipecat` — forwards it to a pipecat bot for
a live voice conversation (STT / LLM / TTS all happen bot-side) and
sends the conversation's text back for display (see
[Pipecat agent](#pipecat-agent---pipecat)).

## Run

Requires **Python 3.10+** (tested on 3.10.11).

```
pip install -r requirements.txt

python server.py [--config config.json] [--port 8888] [--host 0.0.0.0]
                 [--save recordings] [--echo] [--pipecat [URL]]
                 [--text-test]
```

- `--config JSON` — a JSON file holding the shared 16-character key
  (`{"key": "..."}`), so the key never appears on the command line.
  **It must be exactly the same 16 ASCII characters the user enters in
  the app's Voice Assistant settings** (the key bytes are the character
  code units). Without a config file the server uses the **all-zero
  default key** — the app uses the same default when its key field is
  left empty, so the two sides match out of the box.
- `--save DIR` — where to write the received audio. The server opens
  **one WAV file per BEGIN command** (`YYYYmmdd-HHMMSS-host-port.wav`);
  END keeps the file, DROP deletes it, and a disconnected link
  finalizes it. Pass `''` to disable. Note: with VAD enabled (F mode
  only) the app sends speech segments only, so the WAV is a
  concatenation of utterances (silence is not in it).
- `--echo` — loop the received audio back to the app (so you hear your
  voice from the phone/emulator speaker). Useful to verify the whole
  round trip. Off by default.
- `--pipecat [URL]` — forward the audio to a pipecat bot over its RTVI
  WebSocket (default `ws://localhost:7860/ws`), play the bot's speech
  back, and bring the conversation's text to the app's display box: a
  live voice conversation. See
  [Pipecat agent](#pipecat-agent---pipecat).
- `--text-test` — send test TEXT messages to the app every few seconds
  (plus a streaming demo: one message delivered as continuation
  frames), to verify the app's text display end-to-end without a bot.
  Off by default.

## Pipecat agent (`--pipecat`)

With `--pipecat` the app's mic audio is forwarded to a
[pipecat](https://github.com/pipecat-ai/pipecat) bot and the bot's
synthesized speech comes back as DATA PCM at the negotiated rate:

```
python server.py --pipecat                    # ws://localhost:7860/ws
python server.py --pipecat ws://host:port/ws  # a custom bot URL
```

- The bot is a **stock pipecat dev-runner bot** — the bridge speaks its
  RTVI WebSocket wire (the protocol the `pipecat eval` harness uses on
  the `/ws` route), so **the bot needs no changes**.
- **Session mapping**: the bridge connects once the app's TEST passes
  and closes when the link drops — one bot session per app connection,
  so bot-side behavior (greeting, long-term memory, …) follows the
  page's lifecycle, like a browser client.
- **Sample rates**: the uplink is resampled to 16 kHz (what the bot's
  STT side expects); the downlink is resampled from the bot's TTS rate
  to the negotiated rate (the app plays at that rate).
- **Turn end**: END sends a short silence burst to the bot so its VAD
  closes the turn even when the app's own VAD strips the silence (or M
  mode ends the press).
- **Barge-in**: the bot's own interruption handling applies; when it
  interrupts, buffered downlink audio is dropped.
- **Text display**: the conversation's text also reaches the app's
  display box — the user's speech transcription in white, the bot's
  replies in cyan + bold, tool names and errors in light gray. Each
  bot reply is one entry that grows sentence by sentence (the app's
  continuation frames), showing only what was actually spoken — an
  interrupted reply keeps what it said. The bridge raises the
  function-call report level via `eval-configure` at handshake (the
  default exposes only the call id).
- Recording (`--save`) and `--echo` keep working alongside the agent —
  the agent is a side path.
- The bot must be up before the app connects (the bridge retries a few
  times); restarting the bot while the page is open means re-entering
  the page.
- The bot's VAD wants reasonably loud input; a raw device mic can be
  quieter than a browser's gain-controlled one — if the bot seems not
  to hear you, check that first.

## Protocol

All data travels in **encrypted frames** (same as the device's
`tcp_crypto` layer):

```
frame = len(2, little endian: plaintext length)
      + IV(16, random per frame)
      + AES-128-CBC ciphertext   (plaintext zero-padded to 16 bytes)
```

Key: the 16 characters of the shared key, as ASCII bytes (AES-128) —
from the `--config` file, or 16 zero bytes when none is given (the app
uses the same default when its key field is empty).

Every frame's plaintext is one complete message of exactly **1024
bytes**, opened by a 4-byte **visible-character header** that needs no
direction distinction — both sides speak the same message types:

```
CMD frame:  "CMD\0" (4 bytes, the 3rd char zero-padded)
          + type (1 byte)
          + optional payload (RATE only: 4-byte big-endian Hz)
          + zero padding          -> 1024 bytes

DATA frame: "DATA"  (4 bytes)
          + type (1 byte)
          + 1019 payload bytes    -> 1024 bytes
```

Because the header is readable in the clear, a wrong shared key is
detectable: the decrypted frame simply does not start with `CMD\0` or
`DATA` and is dropped (framing never desyncs — the `len` field is not
encrypted, so both sides stay aligned and just stop understanding each
other).

**Commands** (CMD frames, direction-agnostic):

| type | name   | meaning                                                            |
|------|--------|--------------------------------------------------------------------|
| 0x00 | TEST   | key check — the peer answers with the same TEST (a reply proves the shared key) |
| 0x01 | BEGIN  | start recording: the app starts sending mic audio; the server opens a fresh WAV file |
| 0x02 | END    | end the recording (the server keeps the file)                       |
| 0x03 | DROP   | discard everything sent after the BEGIN: the server stops and **deletes** the file (no END is sent after a DROP) |
| 0x04 | RATE   | sample-rate negotiation — payload: 4-byte big-endian Hz. The app sends it once after the TEST reply succeeds (and again on every reconnect). The server applies it to the **next** recording: an open WAV keeps the rate it was opened with (its header is already written). Only the rates the app offers are accepted (8000, 11025, 12000, 16000, 22050, 24000, 32000, 44100, 48000); anything else is rejected (the current rate is kept) |

**Data** (DATA frames, direction-agnostic):

| type | name | meaning                                          |
|------|------|--------------------------------------------------|
| 0x01 | PCM  | mono 16-bit LE PCM at the negotiated sample rate (up: mic audio; down: audio for the app to play) |
| 0x02 | TEXT | UTF-8 text message, server → app — shown in the app's text box above the HUD (format below) |

PCM payloads are at most **1018 bytes** (509 s16le samples — kept even
so sample boundaries stay aligned across packets); the server
truncates any odd payload back to whole samples. The app re-chunks the
mic stream into these payloads; the VAD (F mode + the VAD setting on)
gates the stream so only speech passes.

TEXT payloads carry one message per frame, at most **1018 bytes**
(1024 − 4 header − 1 type − 1 style byte): a **style byte** followed by
the UTF-8 text (the rest of the frame is zero-padded; the app strips
trailing NULs before decoding). Style byte: bit0 = bold; bits1–2 =
color index (0 = light gray, 1 = cyan, 2 = white); bit3 = **append** —
the text continues the previous message instead of starting a new one
(streaming: send a message as several continuation frames and the app
grows a single log entry; the entry keeps the style of its **first**
frame); bits4–7 are reserved. The direction is server → app: the app
shows the messages in a text box above the HUD (max 50 entries,
auto-scroll to the newest).

**Server behavior** (the recording state machine):

| event                        | action                                  |
|------------------------------|-----------------------------------------|
| TEST received                | answer with TEST                         |
| RATE received                | store the rate for the next recording (an open WAV keeps its own rate); a rate outside the offered list is rejected |
| BEGIN                        | open a fresh WAV (a still-open one is finalized and kept first) |
| PCM while a WAV is open      | append to the WAV                        |
| PCM without a BEGIN          | orphan — counted, not saved (protocol violation) |
| END                          | finalize the WAV and keep it             |
| DROP                         | finalize the WAV and **delete** it       |
| connection dropped           | treated as END: the file is kept (a reconnect starts a new BEGIN / file) |

## App side

- Voice Assistant page → gear icon (top right, right of the M/F switch):
  server host / port / key + the VAD toggle + the sample rate dropdown
  (8000–48000 Hz, default 16000). **Save** verifies the key
  with a TEST before leaving the page: a passing TEST pops back to the
  Voice Assistant page; a failure keeps the settings on screen.
- The negotiated rate goes out as **RATE** right after the TEST reply
  succeeds (and again on every reconnect). Changing the rate in the
  settings restarts the mic at the new rate and re-sends RATE before the
  next BEGIN: an open recording is finalized at its original rate, and
  the new rate applies from the next recording on.
- The app auto-connects while the page is open (retrying every 3 s) and
  disconnects when the page is left.
- **M mode** (press & hold): pressing sends BEGIN, the mic streams
  while the finger is down, and releasing sends END — or **DROP** when
  the finger is released on the trash icon (which appears below the
  press point; sliding the finger onto it highlights it).
- **F mode** (switch on): BEGIN goes out when the link is up (a
  reconnect starts a new file), the mic streams continuously, and END
  is sent when the switch is turned off or the page is left (a dropped
  link also means END on the server side).
- The VAD toggle applies to F mode only; M mode always sends the raw
  stream.

## Credits

The server itself is original code (the frame protocol matches the app's
`core/tcp_crypto.dart`). The VAD that gates the uplink on the app side is
built from:

- Silero VAD model — Copyright (c) 2020-present Silero Team, MIT
  (https://github.com/snakers4/silero-vad)
- Reference implementation ported from the "silero" module of
  gkonovalov/android-vad — Copyright (c) 2023-2025 Georgiy Konovalov, MIT
  (https://github.com/gkonovalov/android-vad)
- ONNX Runtime for Android — Copyright (c) Microsoft Corporation, MIT
  (https://github.com/microsoft/onnxruntime)
