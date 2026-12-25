#!/usr/bin/env python3
"""
Hoozz Play Voice Assistant server (PC side).

Speaks the encrypted Voice Assistant protocol with the Hoozz Play app:
every frame's plaintext is a fixed 1024-byte message opened by the
visible characters "CMD\\0" or "DATA" (see README.md for the full
specification). The server records the received PCM into WAV files — one
file per BEGIN command (DROP deletes it) — and can loop the audio back
to the app (--echo) for playback testing.

Every event is logged with a timestamp (HH:MM:SS): who connected, who
passed the key check (TEST), what data is coming in (one PCM progress
line per second of a recording), and who disconnected (plus a per-client
summary when the connection ends).

Usage:
    python server.py [--config CONFIG_JSON] [--port 8888] [--host 0.0.0.0]
                     [--save RECORDINGS_DIR] [--echo]

Requires:  pip install -r requirements.txt
"""

import argparse
import json
import os
import socket
import struct
import sys
import threading
import time
import wave
from pathlib import Path

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

# --- protocol constants (must match the app: lib/pages/voice_assistant.dart) ----

# The 4-byte visible-character headers opening every plaintext packet.
# The direction is NOT part of the protocol: both sides use the same
# message types.
HDR_CMD = b"CMD\x00"   # "CMD" zero-padded
HDR_DATA = b"DATA"

# Command types (CMD packets, direction-agnostic):
CMD_TEST = 0x00   # key check — the peer answers with the same TEST
CMD_BEGIN = 0x01  # start recording (the server opens a fresh file)
CMD_END = 0x02    # end the recording (the file is kept)
CMD_DROP = 0x03   # discard the recording (the file is deleted; no END
                  #            is sent after a DROP)
CMD_RATE = 0x04   # sample-rate negotiation; payload: 4-byte big-endian Hz.
                  #            Applied to the NEXT recording — an open WAV
                  #            keeps the rate it was opened with (its header
                  #            is already written).

# Data types (DATA packets, direction-agnostic):
DATA_PCM = 0x01   # mono 16-bit LE PCM at the negotiated sample rate
DATA_TEXT = 0x02  # UTF-8 text (reserved, unused for now)

# Human-readable type names for the log lines.
CMD_NAMES = {CMD_TEST: "TEST", CMD_BEGIN: "BEGIN",
             CMD_END: "END", CMD_DROP: "DROP", CMD_RATE: "RATE"}
DATA_NAMES = {DATA_PCM: "PCM", DATA_TEXT: "TEXT"}

PACKET_SIZE = 1024  # every plaintext packet is exactly this many bytes

# The sample rates the app offers (and the server accepts). Anything else
# in a RATE command is rejected (the current rate is kept).
SAMPLE_RATES = (8000, 11025, 12000, 16000, 22050, 24000, 32000, 44100,
                48000)
DEFAULT_SAMPLE_RATE = 16000
CHANNELS = 1
SAMPLE_WIDTH = 2    # 16-bit PCM

KEY_LENGTH = 16     # AES-128 key, in bytes (== key characters)
DEFAULT_KEY = b"\x00" * KEY_LENGTH

# Read timeout for the per-client socket: a half-open connection (the
# peer loses power without sending a FIN) must not pin the client thread
# forever.
SOCK_TIMEOUT = 60.0


def log(msg: str) -> None:
    """One timestamped log line, flushed immediately (real-time output
    even when stdout is a pipe or a file, not just a terminal)."""
    print(f"{time.strftime('%H:%M:%S')} {msg}", flush=True)


def load_key(config: str | None) -> bytes:
    """Return the 16-byte AES key.

    Without a config file the default key (16 zero bytes) is used — the
    app uses the same default when its key field is left empty, so the
    two sides match out of the box.

    With a config file, it must contain the JSON object
    {"key": "<16 ASCII characters>"} (the key bytes are the character
    code units — the same convention as the app).
    """
    if config is None:
        return DEFAULT_KEY
    path = Path(config)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        raise SystemExit(f"cannot read config {path}: {e}")
    key = data.get("key") if isinstance(data, dict) else None
    if not isinstance(key, str) or len(key) != KEY_LENGTH:
        raise SystemExit(
            f"the config must be {{\"key\": \"<16 ASCII characters>\"}} "
            f"(got: {key!r})")
    try:
        return key.encode("ascii")
    except UnicodeEncodeError:
        raise SystemExit("the key must be ASCII")


def recv_exact(sock: socket.socket, n: int) -> bytes:
    """Read exactly n bytes from the socket."""
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("connection closed by peer")
        buf += chunk
    return bytes(buf)


def read_frame(sock: socket.socket, key: bytes) -> bytes:
    """Read one encrypted frame and return its plaintext message.

    Frame = len(2, little endian plaintext length)
          + IV (16 random bytes)
          + AES-128-CBC ciphertext (plaintext zero-padded to 16 bytes)
    — the same format as the app's core/tcp_crypto.dart. The plaintext
    is one complete [PACKET_SIZE]-byte message (a CMD or a DATA); a
    larger length field means a corrupt or hostile client, so the
    connection is dropped (raising ConnectionError) instead of blocking
    on a huge read.
    """
    (size,) = struct.unpack("<H", recv_exact(sock, 2))
    if size > PACKET_SIZE:
        raise ConnectionError(
            f"frame length {size} exceeds {PACKET_SIZE}")
    iv = recv_exact(sock, 16)
    ciphertext = recv_exact(sock, (size + 15) & ~15)
    decryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
    plaintext = decryptor.update(ciphertext) + decryptor.finalize()
    return plaintext[:size]


def write_packet(sock: socket.socket, key: bytes, packet: bytes) -> None:
    """Send one encrypted frame carrying a [PACKET_SIZE]-byte message."""
    iv = os.urandom(16)
    padded = packet + b"\x00" * ((16 - len(packet) % 16) % 16)
    encryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    ciphertext = encryptor.update(padded) + encryptor.finalize()
    sock.sendall(struct.pack("<H", len(packet)) + iv + ciphertext)


def cmd_packet(type_: int) -> bytes:
    """A CMD message: "CMD\\0" + type + zero padding (1024 bytes)."""
    return HDR_CMD + bytes([type_]) + b"\x00" * (PACKET_SIZE - 5)


def data_packet(type_: int, payload: bytes) -> bytes:
    """A DATA message: "DATA" + type + payload (zero-padded to 1024)."""
    return HDR_DATA + bytes([type_]) + payload.ljust(PACKET_SIZE - 5, b"\x00")


class Client(threading.Thread):
    """One connected app: a frame reader with the recording state machine
    (one WAV file per BEGIN; DROP deletes the file) and an optional audio
    echo."""

    def __init__(self, sock, addr, key, save_dir, echo):
        super().__init__(daemon=True)
        self.sock = sock
        self.addr = addr
        self.key = key
        self.save_dir = save_dir
        self.echo = echo
        self.wav = None        # the open wave.Wave_write (or None)
        self.wav_path = None   # its path (so DROP can delete it)
        # The negotiated sample rate: RATE commands update this; it is
        # applied when the NEXT recording opens (an open WAV keeps the rate
        # it was opened with — its header is already written).
        self.sample_rate = DEFAULT_SAMPLE_RATE
        # The rate the open WAV was opened at (None when no recording is
        # open) — the per-recording "≈ seconds" math must use this, not the
        # live negotiated rate, so a rate change mid-recording does not
        # corrupt the numbers of the already-open file.
        self.wav_rate = None
        # Saved audio duration accumulated per written chunk (rate-aware:
        # each chunk is converted at the rate its recording was opened at,
        # so mixed-rate sessions total correctly).
        self.audio_seconds = 0.0
        self.begins = 0        # recordings opened (one per BEGIN)
        self.dropped = 0       # recordings deleted by DROP
        self.bytes_in = 0      # PCM bytes written to WAV files
        self.pcm_packets = 0   # DATA PCM packets received this recording
        self.orphan_pcm = 0    # PCM bytes received outside a recording
        self.bad_packets = 0   # packets with an unrecognizable header
        self.test = 0          # TEST commands answered
        # DATA packets between progress lines: 32 x 1018 B ≈ 1 s of audio
        # at the default 16 kHz, so the log gets one "what is coming in"
        # line per second of a recording (per-packet logging would be ~32
        # lines/s). At other rates the cadence scales with the rate
        # (~0.3 s/line at 48 kHz, ~2 s/line at 8 kHz).
        self._pcm_log_every = 32

    def tag(self) -> str:
        return f"[{self.addr[0]}:{self.addr[1]}]"

    def _open_wav(self) -> None:
        if self.save_dir is None:
            return
        name = (time.strftime("%Y%m%d-%H%M%S")
                + f"-{self.addr[0].replace('.', '_')}-{self.addr[1]}")
        path = self.save_dir / f"{name}.wav"
        # A same-second BEGIN (quick retries, reconnects) must not clobber
        # the previous file: number the collisions.
        n = 1
        while path.exists():
            path = self.save_dir / f"{name}-{n}.wav"
            n += 1
        self.wav = wave.open(str(path), "wb")
        self.wav.setnchannels(CHANNELS)
        self.wav.setsampwidth(SAMPLE_WIDTH)
        self.wav.setframerate(self.sample_rate)
        self.wav_path = path
        # Freeze this recording's rate: later RATE commands update
        # self.sample_rate but must not change what this file means.
        self.wav_rate = self.sample_rate
        self.begins += 1
        self.pcm_packets = 0
        log(f"{self.tag()} CMD BEGIN: recording to {path.name} "
            f"({self.sample_rate} Hz)")

    def _close_wav(self, reason: str, delete: bool = False) -> None:
        if self.wav is None:
            return
        path = self.wav_path
        # The file's own rate (frozen at open): the size-to-seconds math
        # must not use a rate negotiated after this recording started.
        rate = self.wav_rate or self.sample_rate
        try:
            self.wav.close()
        finally:
            self.wav = None
            self.wav_path = None
            self.wav_rate = None
            # " (94.7 KB, ≈2.96 s)" on the kept/deleted line: the file
            # size minus the 44-byte RIFF header is the audio itself.
            detail = ""
            try:
                size = path.stat().st_size
                if size > 44:
                    secs = (size - 44) / (rate * SAMPLE_WIDTH)
                    detail = f" ({size / 1024:.1f} KB, ≈{secs:.1f} s)"
            except OSError:
                pass
            if delete:
                try:
                    path.unlink()
                    self.dropped += 1
                    log(f"{self.tag()} CMD DROP: deleted {path.name}{detail}")
                except OSError:
                    pass
            else:
                log(f"{self.tag()} {reason}: kept {path.name}{detail}")

    def _handle_cmd(self, packet: bytes) -> None:
        type_ = packet[4]
        if type_ == CMD_TEST:
            # The peer's key check: this packet only decodes to a clean
            # "CMD\0"+TEST when the peer uses the same key — so receiving
            # it (and answering) is the verification event from both sides'
            # view.
            self.test += 1
            write_packet(self.sock, self.key, cmd_packet(CMD_TEST))
            log(f"{self.tag()} CMD TEST: key check — answered "
                f"(shared key confirmed)")
        elif type_ == CMD_BEGIN:
            # One file per BEGIN: a previous recording without an END is
            # finalized (kept) first.
            self._close_wav("END (implicit)")
            self._open_wav()
        elif type_ == CMD_END:
            self._close_wav("END")
        elif type_ == CMD_DROP:
            if self.wav is None:
                # A DROP must follow an open BEGIN: with no recording
                # open there is nothing to discard — ignore it.
                log(f"{self.tag()} CMD DROP: no open recording — ignored")
            else:
                self._close_wav("DROP", delete=True)
        elif type_ == CMD_RATE:
            # Sample-rate negotiation: the 4-byte big-endian Hz value sits
            # right after the type byte (bytes 5-8). Whitelist: only the
            # rates the app offers are accepted; anything else is rejected
            # (the current rate is kept). The new rate applies to the NEXT
            # recording — an open WAV keeps the rate it was opened with.
            if len(packet) < 9:
                log(f"{self.tag()} CMD RATE: short payload "
                    f"({len(packet)} B) — ignored")
            else:
                (rate,) = struct.unpack(">I", packet[5:9])
                if rate in SAMPLE_RATES:
                    self.sample_rate = rate
                    note = (" (open recording keeps its rate)"
                            if self.wav is not None else "")
                    log(f"{self.tag()} CMD RATE: {rate} Hz — applied to the "
                        f"next recording{note}")
                else:
                    log(f"{self.tag()} CMD RATE: {rate} Hz not offered by "
                        f"the app — rejected (keeping {self.sample_rate} Hz)")
        else:
            log(f"{self.tag()} CMD 0x{type_:02x}: unknown type — ignored")

    def _handle_data(self, type_: int, payload: bytes) -> None:
        if type_ == DATA_PCM:
            # Truncate to whole 16-bit samples (the app zero-pads the
            # last byte of an odd payload).
            pcm = payload[:len(payload) & ~1]
            if self.wav is not None:
                self.bytes_in += len(pcm)
                # Convert at the open file's frozen rate (a RATE command
                # that lands mid-recording only affects the next one).
                self.audio_seconds += (
                    len(pcm) / ((self.wav_rate or self.sample_rate)
                                * SAMPLE_WIDTH))
                self.wav.writeframes(pcm)
                self.pcm_packets += 1
                if self.pcm_packets % self._pcm_log_every == 0:
                    log(f"{self.tag()} DATA PCM: {self.pcm_packets} packets "
                        f"in, {self.bytes_in} B written "
                        f"(≈{self.audio_seconds:.1f} s of audio)")
            else:
                # PCM outside a BEGIN..END window: protocol violation —
                # keep the recording consistent (count it, log once).
                self.orphan_pcm += len(pcm)
                if self.orphan_pcm == len(pcm):
                    log(f"{self.tag()} DATA PCM: {len(pcm)} B without an "
                        f"open recording (orphan) — not saved")
            if self.echo and pcm:
                # Loop the audio back as a DATA PCM packet (the app plays
                # it from the speaker).
                write_packet(self.sock, self.key, data_packet(DATA_PCM, pcm))
        elif type_ == DATA_TEXT:
            log(f"{self.tag()} DATA TEXT ({len(payload)} B): "
                f"{payload.decode('utf-8', 'replace')}")
        else:
            log(f"{self.tag()} DATA 0x{type_:02x}: unknown type "
                f"({len(payload)} B) — ignored")

    def run(self) -> None:
        self.sock.settimeout(SOCK_TIMEOUT)
        packets = 0
        try:
            while True:
                try:
                    packet = read_frame(self.sock, self.key)
                except socket.timeout:
                    continue  # idle: the connection is still up
                packets += 1
                if len(packet) < 5 or packet[:4] not in (HDR_CMD, HDR_DATA):
                    # A decrypted packet whose header is neither "CMD\\0"
                    # nor "DATA" means the shared key differs (the
                    # payload is then garbage) — drop it. Framing itself
                    # stays in sync: the length field is in the clear.
                    self.bad_packets += 1
                    if self.bad_packets == 1:
                        log(f"{self.tag()} packet with unknown header "
                            f"({len(packet)} B) — key mismatch? dropping")
                    continue
                if packet[:4] == HDR_CMD:
                    self._handle_cmd(packet)
                else:
                    self._handle_data(packet[4], packet[5:])
        except (ConnectionError, OSError) as e:
            log(f"{self.tag()} client gone: {e}")
        finally:
            try:
                self.sock.close()
            except OSError:
                pass
            # A dropped connection means END: the file is finalized and
            # kept (a reconnect starts a fresh BEGIN / file).
            self._close_wav("disconnected")
            log(f"{self.tag()} done: {packets} packet(s) in, "
                f"{self.begins} recording(s), {self.dropped} dropped, "
                f"{self.test} TEST ack(s), "
                f"{self.bytes_in} B saved ({self.audio_seconds:.1f} s of "
                f"audio), "
                f"{self.bad_packets} bad packet(s), "
                f"{self.orphan_pcm} B orphan PCM")


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Hoozz Play Voice Assistant server (PC side)")
    parser.add_argument("--config", metavar="JSON",
                        help='path to a JSON file holding the shared key: '
                             '{"key": "<16 ASCII characters>"} '
                             "(default: all-zero key — the app uses the "
                             "same default when its key field is empty)")
    parser.add_argument("--port", type=int, default=8888,
                        help="TCP port to listen on (default: 8888)")
    parser.add_argument("--host", default="0.0.0.0",
                        help="interface to bind (default: 0.0.0.0)")
    parser.add_argument("--save", metavar="DIR", default="recordings",
                        help="directory for the received WAV files "
                             "(default: ./recordings; pass '' to disable)")
    parser.add_argument("--echo", action="store_true",
                        help="loop the received audio back to the app "
                             "(for testing the app's playback)")
    args = parser.parse_args()

    # The log lines contain non-ASCII characters (≈, —). Interactive use
    # keeps the console's own encoding; when stdout is redirected (file /
    # pipe) the locale code page would mangle them on non-GBK Windows, so
    # force UTF-8 there.
    if sys.stdout is not None and not sys.stdout.isatty():
        try:
            sys.stdout.reconfigure(encoding="utf-8")
        except (ValueError, OSError):
            pass

    key = load_key(args.config)

    save_dir = Path(args.save) if args.save else None
    if save_dir is not None:
        save_dir.mkdir(parents=True, exist_ok=True)

    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((args.host, args.port))
    server.listen(4)
    # The accept() timeout is what makes Ctrl+C work on Windows: the main
    # thread is only blocked in accept() for at most 0.5 s, so the
    # KeyboardInterrupt can fire between polls.
    server.settimeout(0.5)
    log(f"listening on {args.host}:{args.port} "
        f"(echo={args.echo}, save={save_dir})")
    try:
        while True:
            try:
                sock, addr = server.accept()
            except socket.timeout:
                continue
            log(f"client connected: {addr[0]}:{addr[1]}")
            Client(sock, addr, key, save_dir, args.echo).start()
    except KeyboardInterrupt:
        print("\nshutting down", flush=True)
    finally:
        server.close()


if __name__ == "__main__":
    main()
