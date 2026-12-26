#!/usr/bin/env python3
"""
Pipecat agent bridge (--pipecat).

Forwards one app client's microphone audio to a pipecat bot over its
RTVI WebSocket interface — the same wire the `pipecat eval` harness
speaks to a dev-runner bot on its /ws route — and forwards the bot's
synthesized speech back as DATA PCM packets at the negotiated sample
rate, and the conversation's text (what the user said, what the bot
answered, tool-call activity, errors) as DATA TEXT packets. The bot
side needs no changes.

Wire protocol (RTVI: every message is JSON text labelled "rtvi-ai"):

    ->  client-message  {"t": "eval-connect",
                         "d": {"skip_tts": false,
                               "capture_bot_audio": true}}
    ->  client-ready    {"version": ..., "about": ...}
    ->  client-message  {"t": "eval-configure",
                         "d": {"function_call_report_level":
                               {"*": "full"}}}
    <-  bot-ready
    ->  raw-audio       {"base64Audio": ..., "sampleRate": 16000,
                         "numChannels": 1}           (per mic packet)
    <-  eval-bot-audio  {"audio": <base64 PCM>, "sampleRate": <rate>}
    <-  bot-interrupted  (the bot's speech was cut off: buffered,
                           not-yet-sent audio is dropped)
    <-  user-input       (the user's speech, as a transcription)
    <-  bot-output       (a sentence of the bot's reply)
    <-  bot-llm-started  (a new bot reply begins)
    <-  llm-function-call-in-progress
    <-  error            (a bot-side failure)

Threads (one set per app client):

    uplink (this thread)   connects, handshakes, then sends the mic
                           audio queued via feed_pcm(). Audio is
                           resampled to STT_SAMPLE_RATE (what the
                           bot's STT side expects). end_utterance()
                           queues a short burst of silence: when the
                           app's own VAD strips silence (or M mode
                           ends the press), the bot's VAD never sees
                           the trailing silence it needs to close the
                           turn — the burst gives it to it.
    downlink               reads the bot's messages; eval-bot-audio is
                           decoded and buffered RAW, tagged with the
                           bot's rate; bot-interrupted clears the
                           buffer. The text messages are forwarded to
                           the app as DATA TEXT packets: the user's
                           words in white (one entry per turn, grown
                           by its speech segments), the bot's replies
                           in cyan (one entry per reply, grown
                           sentence by sentence with continuation
                           frames), tool names and errors in light
                           gray.
    writer                 drains the buffer into DATA PCM packets on
                           the app's socket, resampling each chunk to
                           the CURRENT negotiated rate at send time;
                           the app's playback back-pressure paces it
                           naturally.

Sample rates: the uplink is always resampled to 16 kHz; the downlink
is resampled from whatever rate the bot's TTS produces to the rate the
app negotiated (the app plays at that rate). A RATE command updates
the downlink target; the writer resamples at send time, so audio
already buffered under the old rate is delivered at the new one too.
"""

import base64
import json
import queue
import threading
from array import array
from collections import deque

try:
    import websocket  # websocket-client
except ImportError:  # surfaced with a clear message when --pipecat is used
    websocket = None

# Whether the websocket-client dependency is importable (checked by
# main() so --pipecat fails with a clear message instead of at TEST).
AVAILABLE = websocket is not None

RTVI_LABEL = "rtvi-ai"
RTVI_VERSION = "2.5.0"

# The rate the bot's STT side expects (what the eval harness feeds it).
STT_SAMPLE_RATE = 16000

# Trailing silence sent after END so the bot's VAD closes the turn.
END_SILENCE_SECS = 0.4
END_SILENCE = b"\x00" * int(STT_SAMPLE_RATE * 2 * END_SILENCE_SECS)

# Largest payload of a downlink DATA PCM packet: the 1024-byte packet
# minus the 5-byte "DATA"+type header, kept even (both ends truncate
# odd payloads back to whole samples).
DOWNLINK_PAYLOAD = 1018

# App TEXT message colors (the style byte's bit1-2; bit0 is bold): the
# user's words in white, the bot's in cyan, tool-call and system info
# in light gray.
STYLE_SYSTEM = 0
STYLE_ASSISTANT = 1
STYLE_USER = 2

# Largest text of one app TEXT message: the 1024-byte packet minus the
# 4-byte "DATA" header, the type byte and the style byte.
TEXT_MAX_BYTES = 1018

# Connect attempts before giving up for this client (the bot may be
# mid-restart); recording continues either way.
CONNECT_RETRIES = 3
CONNECT_RETRY_SECS = 1.5


def resample(pcm: bytes, in_rate: int, out_rate: int) -> bytes:
    """Linear-interpolation resample of mono 16-bit LE PCM (no deps).

    The same approach the app's own `_resampleTo16k` uses; good enough
    for speech at these rates and keeps the server dependency-free.
    """
    if in_rate == out_rate or len(pcm) < 4:
        return pcm
    n_in = len(pcm) // 2
    n_out = max(1, round(n_in * out_rate / in_rate))
    src = array("h")
    src.frombytes(pcm[: n_in * 2])
    step = in_rate / out_rate
    last = n_in - 1
    out = array("h", bytes(2 * n_out))
    for i in range(n_out):
        pos = i * step
        j = int(pos)
        if j >= last:
            out[i] = src[last]
            continue
        a = src[j]
        out[i] = a + int((src[j + 1] - a) * (pos - j))
    return out.tobytes()


def clip_utf8(text: str, max_bytes: int) -> str:
    """Clip `text` to at most `max_bytes` UTF-8 bytes, on a character
    boundary, marking a clipped text with an ellipsis."""
    data = text.encode("utf-8")
    if len(data) <= max_bytes:
        return text
    marker = "…".encode("utf-8")
    cut = data[: max_bytes - len(marker)]
    while cut:
        try:
            return cut.decode("utf-8") + "…"
        except UnicodeDecodeError:
            cut = cut[:-1]
    return "…"


class PipecatBridge(threading.Thread):
    """One app client's link to the pipecat bot (see the module
    docstring for the wire and the thread layout).

    The app-side API (called from the client's receive thread) is
    feed_pcm / end_utterance / set_sample_rate / stop; everything else
    happens on this class's own threads.

    Args:
        url: the bot's RTVI WebSocket URL (its /ws route).
        tag: the client's log tag, for the log lines.
        out_rate: the app's negotiated sample rate (the downlink
            target; RATE commands update it).
        log: the server's logger (one timestamped line).
        send_downlink: sends one DATA PCM payload to the app and
            returns False when the link is gone (it owns the socket
            write lock — the TEST reply and the echo share it).
        send_text: sends one DATA TEXT message (text, bold, color
            index, append) to the app, same locking and False-on-dead-
            link contract as send_downlink.
    """

    def __init__(self, url, tag, out_rate, log, send_downlink, send_text):
        super().__init__(daemon=True, name=f"pipecat-{tag}")
        self._url = url
        self._tag = tag
        self._log = log
        self._send_downlink = send_downlink
        self._send_text = send_text
        self._out_rate = out_rate
        self._ws = None
        self._stop_evt = threading.Event()
        # Session state: _failed means no more bot audio is coming
        # (handshake gave up, or the connection died) — feed_pcm()
        # then drops audio instead of queueing it into a dead session.
        # Between __init__ and a successful handshake the queue simply
        # buffers (the handshake is milliseconds on localhost).
        self._failed = threading.Event()
        self._dead_warned = False
        self._up: queue.Queue = queue.Queue()
        self._buf: deque = deque()  # raw (pcm, rate) bot-audio chunks
        self._buf_cond = threading.Condition()
        # segment_ids of the bot-output messages already shown: a
        # segment's progress updates repeat the sentence the first
        # message of the segment carried.
        self._seen_bot_segments: set = set()
        # Whether the current bot reply's display entry is open: its
        # next sentence continues it (append) instead of starting a
        # new one. Closed by the user's next turn, a new reply, or an
        # interruption.
        self._assistant_open = False
        # Whether the current user turn's display entry is open: the
        # next speech segment of the same turn continues it (append)
        # instead of starting a new one — the STT transcribes each VAD
        # segment separately, so one turn's words arrive as several
        # user-input messages. Closed when the bot's reply is actually
        # spoken (its first bot-output): the app's VAD can end a short
        # fragment as its own turn, so bot-llm-started / bot-interrupted
        # can fire while the user is still mid-thought (2026-12-26).
        self._user_open = False
        self._msg_id = 0

    # --- app-side API (client thread) ---------------------------------

    def feed_pcm(self, pcm: bytes, rate: int) -> None:
        """Queue one mic packet (16-bit LE PCM at `rate`) for the bot."""
        if self._failed.is_set():
            if not self._dead_warned:
                self._dead_warned = True
                self._log(f"{self._tag} pipecat: agent offline — "
                          f"audio not forwarded")
            return
        self._up.put((pcm, rate))

    def end_utterance(self) -> None:
        """Signal the end of an utterance (END): the silence burst
        lets the bot's VAD close the turn even when the app stripped
        the silence itself."""
        if not self._failed.is_set():
            self._up.put((END_SILENCE, STT_SAMPLE_RATE))

    def set_sample_rate(self, rate: int) -> None:
        """RATE: the downlink target for ALL buffered audio — the writer
        resamples at send time, so audio queued under the old rate is
        delivered at the new one too."""
        self._out_rate = rate

    def stop(self) -> None:
        """End the session (the app's link went away)."""
        self._stop_evt.set()

    # --- threads -------------------------------------------------------

    def run(self) -> None:
        if websocket is None:  # pragma: no cover - main() blocks this
            self._log(f"{self._tag} pipecat: websocket-client is not "
                      f"installed — agent disabled (pip install "
                      f"websocket-client)")
            return
        if not self._handshake():
            return
        down = threading.Thread(target=self._run_downlink, daemon=True,
                                name=f"pipecat-down-{self._tag}")
        writer = threading.Thread(target=self._run_writer, daemon=True,
                                  name=f"pipecat-writer-{self._tag}")
        down.start()
        writer.start()
        self._run_uplink()
        # Closing the socket unblocks the downlink recv; the writer
        # sees the stop flag and drops what it had not sent.
        try:
            self._ws.close()
        except (OSError, ValueError, websocket.WebSocketException):
            pass
        down.join(timeout=2.0)
        writer.join(timeout=2.0)
        self._log(f"{self._tag} pipecat: session ended")

    def _handshake(self) -> bool:
        """Connect and announce the session; False when the bot is
        unreachable (recording continues without the agent)."""
        for attempt in range(1, CONNECT_RETRIES + 1):
            if self._stop_evt.is_set():
                return False
            try:
                self._ws = websocket.create_connection(self._url,
                                                       timeout=10.0)
                # The connect timeout would otherwise fire on every
                # idle recv; block instead (stop() closes the socket,
                # which unblocks the downlink recv).
                self._ws.settimeout(None)
                break
            except (OSError, ValueError) as e:
                self._log(f"{self._tag} pipecat: connect attempt "
                          f"{attempt}/{CONNECT_RETRIES} failed: {e}")
                if attempt < CONNECT_RETRIES:
                    self._stop_evt.wait(CONNECT_RETRY_SECS)
        else:
            self._log(f"{self._tag} pipecat: giving up on {self._url} — "
                      f"recording continues without the agent")
            self._failed.set()
            return False
        # eval-connect must land before the bot's first synthesized
        # audio (the greeting): the bot only forwards it once
        # capture_bot_audio is on.
        try:
            self._send("client-message",
                       {"t": "eval-connect",
                        "d": {"skip_tts": False, "capture_bot_audio": True,
                              "capture_bot_images": False}})
            self._send("client-ready",
                       {"version": RTVI_VERSION,
                        "about": {"library": "hoozz-voice-assistant-server"}})
            # The function-call events carry only the call id at the
            # bot's default report level; raising it to full is what
            # puts the tool names, arguments and results on the wire
            # (the eval transport intercepts this and applies it to
            # the bot's RTVI observer).
            self._send("client-message",
                       {"t": "eval-configure",
                        "d": {"function_call_report_level": {"*": "full"}}})
        except (OSError, ValueError, websocket.WebSocketException) as e:
            # The bot dropped the connection right after accepting (a
            # restart window): treat it like a failed connect. Marking
            # the session dead is what stops feed_pcm() from queueing
            # audio into it forever.
            self._log(f"{self._tag} pipecat: handshake send failed: {e} — "
                      f"recording continues without the agent")
            self._fail()
            return False
        self._log(f"{self._tag} pipecat: connected to {self._url} "
                  f"(agent session started)")
        return True

    def _send(self, msg_type: str, data) -> None:
        self._msg_id += 1
        message = {"label": RTVI_LABEL, "type": msg_type,
                   "id": str(self._msg_id), "data": data}
        self._ws.send(json.dumps(message))

    def _run_uplink(self) -> None:
        """Send the queued mic audio (and END silence) as raw-audio
        messages; ends the session when the bot side stops accepting."""
        while (not self._stop_evt.is_set() and not self._failed.is_set()):
            try:
                pcm, rate = self._up.get(timeout=0.2)
            except queue.Empty:
                continue
            if rate != STT_SAMPLE_RATE:
                pcm = resample(pcm, rate, STT_SAMPLE_RATE)
            try:
                # raw-audio is a top-level RTVI type (the data is the
                # audio chunk itself) — not a client-message envelope.
                self._send("raw-audio",
                           {"base64Audio":
                            base64.b64encode(pcm).decode("ascii"),
                            "sampleRate": STT_SAMPLE_RATE,
                            "numChannels": 1})
            except (OSError, ValueError, websocket.WebSocketException) as e:
                self._log(f"{self._tag} pipecat: uplink failed: {e} — "
                          f"agent session ending")
                self._fail()
                return

    def _run_downlink(self) -> None:
        """Read the bot's RTVI messages: queue the synthesized audio,
        act on the interruption, forward the conversation's text."""
        while not self._stop_evt.is_set():
            try:
                raw = self._ws.recv()
            except websocket.WebSocketTimeoutException:
                # Idle (settimeout(None) normally prevents this): keep
                # reading.
                continue
            except (OSError, ValueError, websocket.WebSocketException) as e:
                if self._stop_evt.is_set():
                    return  # we closed it on the way out
                self._log(f"{self._tag} pipecat: bot connection lost: {e}")
                self._fail()
                return
            if raw is None:
                # The bot answered the close handshake: session over.
                self._log(f"{self._tag} pipecat: bot closed the session")
                self._fail()
                return
            try:
                message = json.loads(raw)
            except (json.JSONDecodeError, TypeError):
                continue
            if (not isinstance(message, dict)
                    or message.get("label") != RTVI_LABEL):
                continue
            msg_type = message.get("type")
            if msg_type == "eval-bot-audio":
                self._queue_bot_audio(message.get("data") or {})
            elif msg_type == "bot-interrupted":
                self._drop_buffered("interrupted")
                # The reply was cut off: its display entry is over.
                # The user's entry stays open: an interruption can
                # land while the user is mid-thought (the app's VAD
                # ended a short fragment as its own turn and the bot
                # was just starting its reply) — their continued
                # speech must grow the same entry (found 2026-12-26:
                # closing here split one thought into several lines).
                self._assistant_open = False
            elif msg_type == "user-input":
                self._handle_user_input(message.get("data") or {})
            elif msg_type == "bot-output":
                self._handle_bot_output(message.get("data") or {})
            elif msg_type == "bot-llm-started":
                # A new bot reply begins: the previous reply's display
                # entry (if any) closes. The user's entry stays open —
                # the app's VAD can end a short fragment as its own
                # turn, so the bot may start a reply while the user is
                # still mid-thought; the user entry closes when the
                # reply is actually spoken (first bot-output).
                self._assistant_open = False
            elif msg_type == "llm-function-call-in-progress":
                self._handle_function_call(message.get("data") or {})
            elif msg_type == "error":
                self._handle_error(message.get("data") or {})
            elif msg_type == "bot-ready":
                self._log(f"{self._tag} pipecat: bot ready")
            elif msg_type in ("bot-started-speaking",
                              "bot-stopped-speaking"):
                self._log(f"{self._tag} pipecat: {msg_type}")

    def _fail(self) -> None:
        """Mark the session dead: the uplink and writer loops notice
        and end; feed_pcm() drops audio from here on."""
        self._failed.set()
        with self._buf_cond:
            self._buf.clear()
            self._buf_cond.notify_all()

    def _queue_bot_audio(self, data) -> None:
        audio = data.get("audio")
        rate = data.get("sampleRate")
        if not audio or not rate:
            return
        try:
            pcm = base64.b64decode(audio, validate=True)
            rate = int(rate)
        except (ValueError, TypeError):
            return
        if len(pcm) & 1:  # keep whole samples
            pcm = pcm[:-1]
        # Buffer the RAW bot audio, tagged with its rate; the writer
        # resamples at SEND time with the current negotiated rate, so a
        # RATE command applies to already-buffered audio too. Resampling
        # here instead would strand stale-rate bytes in the buffer: they
        # would reach the app after it re-inits its player at the new
        # rate and play on a wrong-rate track (the garble burst on a
        # mid-utterance rate switch, found 2026-12-26).
        with self._buf_cond:
            self._buf.append((pcm, rate))
            self._buf_cond.notify()

    def _drop_buffered(self, reason: str) -> None:
        with self._buf_cond:
            dropped = len(self._buf)
            self._buf.clear()
            self._buf_cond.notify()
        if dropped:
            self._log(f"{self._tag} pipecat: {reason} — dropped "
                      f"{dropped} buffered chunk(s)")

    # --- text forwarding (downlink thread) ------------------------------

    def _send_app_text(self, text: str, bold: bool, color_idx: int,
                       append: bool = False) -> None:
        """One app TEXT message. A failed send means the app's link is
        gone — end the session, like the audio path does.

        Any message that is not the bot's reply closes the reply's
        display entry, so the next sentence starts a new one instead
        of continuing an entry the app already ended."""
        text = clip_utf8(text, TEXT_MAX_BYTES)
        if not text:
            return
        if not self._send_text(text, bold=bold, color_idx=color_idx,
                               append=append):
            self._log(f"{self._tag} pipecat: app link gone — "
                      f"text delivery stopped")
            self._fail()
            return
        self._assistant_open = color_idx == STYLE_ASSISTANT

    def _handle_user_input(self, data) -> None:
        """The user's words (white): one display entry per turn, grown
        by the turn's speech segments — the STT transcribes each VAD
        segment separately, so the first segment opens the entry and
        the later ones continue it (append). Interim updates and
        backchannels stay out. The user's words also close the
        previous reply's display entry. The entry closes when the
        bot's reply is actually spoken, not when its LLM starts (the
        app's VAD can end a short fragment as its own turn, starting
        one while the user is still mid-thought)."""
        if data.get("input_type") != "transcription" or not data.get("final"):
            return
        self._assistant_open = False
        text = (data.get("text") or "").strip()
        if text:
            self._send_app_text(text, bold=False, color_idx=STYLE_USER,
                                append=self._user_open)
            self._user_open = True

    def _handle_bot_output(self, data) -> None:
        """The bot's words (cyan): one display entry per reply,
        grown by continuation frames — the first sentence opens the
        entry, the next ones continue it.

        A segment's progress updates repeat the sentence its first
        message carried, and word/token units are pieces of one — the
        first message of a segment is the display unit, later messages
        of the same segment stay out. Only spoken text arrives here
        (queued text whose speech was cut off never reaches the wire),
        so what the app shows is what the bot actually said."""
        if data.get("spoken_status") not in ("new", "completed"):
            return
        if data.get("output_type") in ("word", "token"):
            return
        segment = data.get("segment_id")
        if segment is not None:
            if segment in self._seen_bot_segments:
                return
            self._seen_bot_segments.add(segment)
        text = (data.get("text") or "").strip()
        if not text:
            return
        self._send_app_text(text, bold=False, color_idx=STYLE_ASSISTANT,
                            append=self._assistant_open)
        # The bot spoke: the user's turn is consumed — their display
        # entry closes so their next words open a fresh one. This is
        # the user entry's close signal: not bot-llm-started /
        # bot-interrupted, which can fire while the user is still
        # mid-thought (2026-12-26).
        self._user_open = False

    def _handle_function_call(self, data) -> None:
        """Tool-call activity (light gray): a [tool] prefix and the
        tool's name, one line per call. The prefix keeps tool calls
        identifiable should other system messages be added later; the
        name alone is all the display needs (no arguments/results).
        The handshake raises the report level so the name is on the
        wire (the default exposes only the call id); a call without a
        name shows nothing."""
        name = data.get("function_name")
        if name:
            self._send_app_text(f"[tool] {name}", bold=False,
                                color_idx=STYLE_SYSTEM)

    def _handle_error(self, data) -> None:
        """A bot-side failure (light gray)."""
        text = (data.get("error") or "").strip()
        if text:
            self._send_app_text(f"[error] {text}", bold=False,
                                color_idx=STYLE_SYSTEM)

    def _run_writer(self) -> None:
        """Drain the buffered bot audio into DATA PCM packets; the app
        plays it (its buffer back-pressures the write, which paces the
        stream). Chunks are resampled HERE, at send time, with the
        negotiated rate sampled once per batch: a RATE command that
        lands between batches applies from the next one (batches drain
        in milliseconds, so the stale-rate window is tiny), and the
        carry tail — at the old rate — is dropped on a change so no
        stale bytes mix into a new-rate packet."""
        carry = bytearray()
        out_rate = self._out_rate
        while True:
            with self._buf_cond:
                while (not self._buf and not self._stop_evt.is_set()
                       and not self._failed.is_set()):
                    self._buf_cond.wait(0.5)
                if self._stop_evt.is_set() or self._failed.is_set():
                    # Session over: whatever is left belongs to a
                    # conversation that ended.
                    self._buf.clear()
                    self._buf_cond.notify_all()
                    return
                chunks = list(self._buf)
                self._buf.clear()
            if self._out_rate != out_rate:
                out_rate = self._out_rate
                carry = bytearray()
            for pcm, rate in chunks:
                carry += resample(pcm, rate, out_rate)
                while len(carry) >= DOWNLINK_PAYLOAD:
                    if self._stop_evt.is_set() or self._failed.is_set():
                        return
                    payload = bytes(carry[:DOWNLINK_PAYLOAD])
                    del carry[:DOWNLINK_PAYLOAD]
                    if not self._send_downlink(payload):
                        self._log(f"{self._tag} pipecat: app link gone — "
                                  f"downlink stopped")
                        self._fail()
                        return