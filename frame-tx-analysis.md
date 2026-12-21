# Suricata Frame Implementation — Current State Analysis

Goal context: bring the `Frame` mechanism into the transaction (tx) logic where
possible. Today frames are a separate mechanism with their own tracking, and rules
cannot mix frame and non-frame keywords. This document analyzes the current
implementation as the basis for that work.

Branch analyzed: `main` @ acd9d3a09 (2026-08).

---

## 1. What a Frame is

A Frame is a **stream annotation**: a byte range of the (reassembled) app-layer
stream, or of a UDP payload, tagged with a protocol-specific type
(`hdr`, `pdu`, `data`, `request`, `response`, ...). Parsers create frames as they
parse records; the detection engine can then match directly on "the bytes of one
record of type X" instead of matching against parser-derived tx buffers or raw
stream offsets.

Design docs: `doc/userguide/devguide/extending/app-layer/app-layer-frames.rst`
(frames introduced in Suricata 7.0; "expose PDUs to the detection engine
directly, instead of relying on Transactions").

## 2. Data model

`src/app-layer-frames.h`:

```c
typedef struct Frame {
    uint8_t type;           // protocol specific frame type id
    uint8_t flags;          // FRAME_FLAG_TX_ID_SET, FRAME_FLAG_ENDS_AT_EOF, FRAME_FLAG_LOGGED
    uint8_t event_cnt;
    uint8_t events[4];      // per-frame event storage (write-only today, see §8)
    uint64_t offset;        // absolute offset from stream start (or UDP payload start)
    int64_t len;            // -1 == "open", length not yet known
    int64_t id;             // per-direction sequence number, starts at 1
    uint64_t tx_id;         // optional reference to an app-layer transaction
    uint64_t inspect_progress; // detect progress, relative to frame start
} Frame;

typedef struct Frames {          // one per direction
    uint16_t cnt;
    uint16_t dyn_size;           // #elements in dframes
    uint32_t left_edge_rel;      // min frame left edge, rel. to stream base offset
    uint64_t base_id;            // id counter
    Frame sframes[3];            // static slots
    Frame *dframes;              // dynamic, grows x2, capped at 256
} Frames;

typedef struct FramesContainer { // per flow, per AppLayerParserState
    Frames toserver;
    Frames toclient;
} FramesContainer;
```

Storage location: `f->alparser->frames` (i.e. inside `AppLayerParserState`,
`src/app-layer-parser.c:193-230`). **Not** in the flow, not in the app-layer
state (`alstate`), not in the TCP session. Freed with the parser state at flow
teardown (`AppLayerParserStateFree`, app-layer-parser.c:264).

Special type values: `FRAME_ANY_TYPE 62`, `FRAME_STREAM_TYPE 63`
(the generic `<alproto>.stream` frame).

Notable constraints:
- max **256 dynamic frames per direction** (`FrameNew`, app-layer-frames.c);
  beyond that, frame creation silently fails (returns NULL).
- frame `id` is a per-direction counter (`base_id`); the `.stream` frame is
  always id 1 (`DEBUG_VALIDATE_BUG_ON(frame->id != 1)` in
  `HandleStreamFrames`, app-layer-parser.c:1508ff).
- `left_edge_rel` tells the stream buffer where it may slide
  (`GetLeftEdgeForApp`, stream-tcp-list.c:750) — open frames pin the reassembly
  buffer back up to 2500 bytes before the frame start.

## 3. Frame creation

API (C): `AppLayerFrameNewByPointer`, `SCAppLayerFrameNewByRelativeOffset`,
`AppLayerFrameNewByAbsoluteOffset` (app-layer-frames.c).
API (Rust): `frames::Frame::new` (rust/src/frames.rs), with `set_len`, `set_tx`,
`add_event`.

Creation is **gated by config**: `FrameConfigTypeIsEnabled(alproto, type)` —
a per-protocol bitmap. A frame type is enabled when (a) a rule uses it
(`FrameConfigEnable` in `DetectFrameSetup`, detect-frame.c:151), or (b)
eve-log `frame:` is enabled, which calls `FrameConfigEnableAll()`
(output-json-frame.c:534) — enabling frame *logging* globally turns on frame
*creation* for all protocols.

Creators today:

| Parser | File | Frame types | tx_id set |
|---|---|---|---|
| HTTP/1 | src/app-layer-htp.c:1663,1696 | `request`, `response` | yes (active req/resp tx) |
| TLS | src/app-layer-ssl.c:2198ff,2406ff,2509ff | `pdu hdr data alert heartbeat ssl2.hdr ssl2.pdu` | no |
| SMTP | src/app-layer-smtp.c:657,1309,1388 | command/response line, data | yes (reply/curr tx) |
| generic stream | src/app-layer-parser.c:1508 (`HandleStreamFrames`) | `<alproto>.stream` (one per direction; len set at EOF) | no |
| Rust: sip, smb, telnet, ldap, mqtt, dns, http2, ssh, nfs, dcerpc, websocket, rfb, enip | rust/src/... | per proto (`pdu`/`hdr`/`data`/`request`/`response`/...) | mostly no; yes for sip, enip, ssh (partial) |

Typical patterns:
- length unknown at parse time → `len = -1`, later `AppLayerFrameSetLength`
  (e.g. telnet, HTTP until body length known);
- tx_id often set after creation (`AppLayerFrameSetTxId` / `set_tx`) because the
  tx may not exist yet at frame-creation time (explicit comment in
  app-layer-smtp.c:664: "can't set tx id before (possibly) creating it").

UDP: `AppLayerFrameUdp` — offsets are **relative to the UDP payload of the
current packet**, and the per-direction frame list is **cleared on every
packet** (`FramesPrune`, app-layer-frames.c). So UDP "frames" are
per-datagram, a fundamentally different model from TCP stream frames.

## 4. Frame lifecycle

- **Create**: parser callbacks (flow-worker → app-layer parse).
- **Update len / tx_id / events**: parser, at any time before the frame is
  pruned.
- **Prune**: `FramesPrune` (flow-worker.c:409,464,682-691) on every packet /
  pseudo packet: frames fully acked (`FrameIsDone`) or any frame at EOF are
  removed; remaining frames' left edges are folded into `left_edge_rel`.
  If app-layer is disabled (`STREAMTCP_FLAG_APP_LAYER_DISABLED`) the whole
  container is freed (except for detect/flush pseudo packets).
- **Slide**: `AppLayerFramesSlide` (stream buffer slide) removes frames fully
  before the new base offset and shifts `left_edge_rel`.
- **Destroy**: with `AppLayerParserState` at flow teardown.

## 5. Rule side

Keyword: `frame:<proto>.<type>` sticky buffer, `src/detect-frame.c`
(`DetectFrameSetup`):
- only TCP and UDP;
- resolves `<proto>.<frame>` via the parser's registered
  `GetFrameIdByName`/`GetFrameNameById` (registered per proto, e.g.
  `HTTPGetFrameIdByName`, `SSLStateGetFrameIdByName`,
  `SMTPGetFrameIdByName`);
- registers a sticky buffer named `<alproto>.<frame>` via
  `DetectEngineBufferTypeRegisterWithFrameEngines` (detect-engine.c:1506),
  which for each direction registers:
  - a frame MPM engine (`DetectEngineFrameMpmRegister` →
    `PrefilterGenericMpmFrameRegister`, `frame_v1 = {alproto, type}`,
    `DETECT_BUFFER_MPM_TYPE_FRAME`), and
  - a generic frame inspection engine
    (`DetectEngineFrameInspectEngineRegister` →
    `DetectEngineInspectFrameBufferGeneric`).
- enables frame creation for that type (`FrameConfigEnable`);
- sets `SIG_FLAG_INIT_FRAME`.

### The "no mixing" restriction

`SigValidateCheckBuffers` (src/detect-parse.c:2795-2958): for each sticky buffer
in the rule it accumulates `has_frame |= bt->frame`,
`has_app |= (!bt->frame && !bt->packet)`, `has_pkt |= bt->packet`, and then:

- `has_pmatch && has_frame` → "can't mix pure content and frame inspection"
- `has_app && has_frame` → "can't mix app-layer buffer and frame inspection"
- `has_pkt && has_frame` → "can't mix pkt buffer and frame inspection"

So a rule is either frame-only, app-tx-only, or packet-only — enforced at rule
load. (Unit test: `DetectFrameTestBadRules`, detect-frame.c.)

### Signature classification & build

- `SignatureSetType` (detect-engine-build.c:1735-1753): a rule with frame
  buffers is classified `SIG_TYPE_APP_TX`.
- At finalize, buffers with `bt->frame` attach `frame_inspect` engines to the
  signature (`AppendFrameInspectEngine`, detect-engine.c:641ff; wired at
  detect-engine.c:993ff) — **not** `app_inspect`. This is the structural reason
  tx inspection can never run a frame rule.
- Prefilter setup (`SetupNonPrefilter`, detect-engine-prefilter.c:~1000): frame
  rules without an MPM are collected into `frame_non_pf_array` and become one
  `PrefilterFrameNonPF` engine per sgh (alproto=UNKNOWN, type=ANY). Frame MPM
  rules get a `PrefilterMpmFrame` engine in `sgh->frame_engines` keyed by
  `(alproto, frame_type)`.
- `detect.mpm.frame.shared` config controls per-sgh MPM ctx sharing for frame
  mpms (detect-engine-mpm.c).

## 6. Runtime detection path

`DetectRun` (src/detect.c:105ff), after packet rules:

```
DetectRunFrames(...)   <- frames pass (TCP: established + app-layer enabled;
                          pseudo packets or packets with FLOW_*_APP_UPDATED)
DetectRunTx(...)       <- transactions pass
AppLayerParserSetTransactionInspectId(...)
```

`DetectRunFrames` (detect.c:2735ff), **per frame** in the direction's container:

1. reset `det_ctx->frame_inspect_progress = 0`;
2. run `sgh->frame_engines` (`DetectRunPrefilterFrame`, matching
   `engine->alproto` and `engine->ctx.frame_type == frame->type || ANY_TYPE`) →
   candidates into `det_ctx->tx_candidates`;
3. merge any `s->frame_inspect != NULL` rules already in the packet
   `match_array` (e.g. added by other prefilters);
4. dedup candidates;
5. per candidate: `DetectRunInspectRuleHeader` (flow/ip-only style header
   keywords) then `DetectRunFrameInspectRule` (detect.c:2837) which walks
   `s->frame_inspect` and calls the generic inspect callback for matching
   frame types;
6. on match: `DetectRunPostMatch`, `det_ctx->frame_id = frame->id`, alert flags
   `PACKET_ALERT_FLAG_STATE_MATCH | PACKET_ALERT_FLAG_FRAME`, then
   **alert attribution** (detect.c:2845-2856):
   - frame has `FRAME_FLAG_TX_ID_SET`: look up the tx
     (`AppLayerParserGetTx(ipproto, alproto, alstate, frame->tx_id)`) only to
     read its `tx_type` (sub_state) → `AlertQueueAppendAppTx(...)` (tx-based
     alert + dedup; note the alert is still appended even if the tx lookup
     fails);
   - else: `AlertQueueAppendPacket` (packet-based alert, no dedup).
7. after all candidates: `frame->inspect_progress =
   max(frame->inspect_progress, det_ctx->frame_inspect_progress)`.

Note: the packet-rules pass explicitly skips frame rules
(`s->frame_inspect != NULL → goto next`, detect.c:848), so the frames pass is
the *only* place frame rules run.

### How frame data is fed to content inspection

`DetectEngineInspectFrameBufferGeneric` (detect-engine-frame.c):
- **UDP**: slice the current packet payload at `frame->offset..len`
  (`BufferSetupUdp`);
- **TCP**: `SetupStreamCallbackData` + `StreamReassembleForFrame`
  (stream-tcp-reassemble.c:1891 = `StreamReassembleRawDo` over
  `[frame->offset + frame->inspect_progress, STREAM_APP_PROGRESS]`):
  - IDS: waits until the whole frame (or 2500 bytes for open frames) is
    available before inspecting;
  - IPS: inspects with a 2500-byte sliding window, keeping
    `frame_inspect_progress -= 2500` so the window stays behind the stream.
- `BufferSetup` slices each reassembly chunk to the frame's byte range, sets
  `DETECT_CI_FLAGS_START/END` at the frame's boundaries, and sets
  `buffer->inspect_offset` to the frame-relative offset — so content keywords
  (`offset`, `isdataat`, ...) are **frame-relative**.
- content inspection runs with `DETECT_ENGINE_CONTENT_INSPECTION_MODE_FRAME`
  (currently a marker only; the frame semantics live in the buffer setup).

Contrast with tx inspection: tx engines get parser-provided buffers
(`AppLayerGetTxBuffer` etc.), progress per tx state machine
(`detect_progress_ts/tc`, `tx_progress`, `tx_end_state`), per-tx `de_state`,
and firewall policy integration — none of which exist for frames.

## 7. The frame→tx link: "its own tx id tracking"

The *only* coupling of frames to transactions is `Frame::tx_id` +
`FRAME_FLAG_TX_ID_SET`:

- set by parsers (HTTP req/resp, SMTP, SIP, ENIP, SSH partially) via
  `AppLayerFrameSetTxId` / `SCAppLayerFrameSetTxIdById` / `set_tx`;
- consumed in exactly two places:
  1. **alert attribution** (§6.5) — to get the sub_state and to make the alert
     a tx-based alert;
  2. **eve-log frame** — `tx_id` field in the JSON (`FrameJsonLogOneFrame`).

It is *not* used for: inspection scheduling, progress, dedup of inspection,
state, events, firewall policy, or frame lifetime. Frames whose parser never
sets a tx_id (TLS, SMB, DNS, MQTT, HTTP/2, NFS, DCERPC, RFB, TELNET, LDAP,
generic stream) have no tx relationship at all.

## 8. Other frame consumers

- **eve-log `frame:`** (output-json-frame.c): packet logger, "eve-log.frame".
  Logs every frame once (`FRAME_FLAG_LOGGED`), payload via
  `StreamReassembleLog` (log API, not the detect reassembly); TCP defers until
  the frame is complete or 2500 bytes visible; UDP logs per datagram. Enabling
  it enables frame creation globally (§3).
- **eve alert**: `AlertAddFrame` (output-json-alert.c:500) embeds a `frame`
  object (id/type/offset/length/payload/tx_id) in every frame alert.
- **frame events**: `Frame::events[4]` + `AppLayerFrameAddEvent` /
  `SCAppLayerFrameAddEventById` / Rust `Frame::add_event` — **write-only
  today**; no detect/log consumer reads them.
- **`FRAME_FLAG_ENDS_AT_EOF`**: set on the generic stream frame with
  "TODO logic is not yet implemented" (app-layer-parser.c:1512).
- **flow-timeout**: open frames mark the stream as
  `STREAM_HAS_UNPROCESSED_SEGMENTS_NEED_ONLY_DETECTION` (flow-timeout.c:320) so
  pseudo packets keep coming.

## 9. Gap analysis: Frame vs transaction logic

This is the core of the integration question.

| Aspect | Transactions (tx) | Frames |
|---|---|---|
| Owner | app-layer state (`alstate`), per protocol | `AppLayerParserState` (f->alparser), per direction |
| Creation/finalization | tx API (create/finalize callbacks, progress) | ad-hoc parser calls; "final" = len set + acked, or EOF |
| Identity | `tx_id` (per proto, per direction, assigned by app-layer tx allocator) | `Frame::id` (per direction, own counter) + optional `tx_id` reference |
| Data access for detect | parser-provided buffers via tx buffer API | raw reassembly window over frame byte range (`StreamReassembleForFrame`) |
| Detect pass | `DetectRunTx` (per tx, per state machine) | `DetectRunFrames` (per frame, per packet w/ app update) |
| Prefilter engines | `sgh->tx_engines` (per alproto/substate/progress) | `sgh->frame_engines` (per alproto/frame_type) |
| Rule attach | `s->app_inspect` list | `s->frame_inspect` list |
| Rule type | `SIG_TYPE_APP_TX` + state keywords ok | `SIG_TYPE_APP_TX` but no state keywords (mixing forbidden) |
| Progress/state | `detect_progress_ts/tc`, `tx_progress`, `tx_end_state`, `de_state` | `frame->inspect_progress` only |
| Firewall | full fw policy integration per tx | none (frame rules can't be fw rules; no accept/drop semantics) |
| Events | `AppLayerDecoderEvents` on tx | `Frame::events[4]` (unused) |
| Alert model | tx-based (dedup per sig+tx) | tx-based **iff** parser set tx_id, else packet-based (no dedup) |
| Cleanup | parser tx cleanup | prune on ack/EOF; 256-frame cap; freed with parser state |
| UDP | tx per packet (same model) | per-datagram, cleared per packet (different model) |

Concrete consequences of the split today:

1. **Two parallel detection passes** with duplicated candidate-merge logic
   (frames pass re-implements prefilter→candidates→inspect for frames).
2. **Frame rules are re-evaluated on every app-update packet** for every
   still-open frame (the `frame:non_pf` engine re-adds all frame rules for the
   sgh every time); only the byte-range re-inspection is skipped via
   `inspect_progress`.
3. **No statefulness**: no `de_state`, no tx progress, no per-tx dedup of
   inspection; a long-lived open frame (len = -1) is re-matched repeatedly.
4. **No firewall mode**: frame rules cannot express accept/drop, no policy
   state; `accept:packet/flow` semantics unreachable.
5. **No mixing**: `has_app && has_frame` rejection (detect-parse.c:2953) means
   e.g. "frame:pdu contains X **and** the tx response was Y" is impossible;
   frame rules can't use `filedata`, tx events, `http_*` etc.
6. **tx_id is a weak, late, optional pointer**: set post-creation, may point
   at a tx already cleaned up (lookup can return NULL), ignored by all logic
   except alerting; many parsers don't set it at all.
7. **Lifetime decoupled from tx**: frames pin stream buffer space
   (`left_edge_rel`) independently of tx data retention; a frame and its tx can
   be pruned on different schedules.
8. **Frame events are dead storage**; `FRAME_FLAG_ENDS_AT_EOF` unimplemented.
9. **256-frame hard cap per direction** with silent drop — no backpressure or
   event.
10. **Logging side-effect**: eve-log.frame globally enables frame creation for
    every protocol (`FrameConfigEnableAll`).
11. **UDP model mismatch**: per-datagram clearing makes UDP frames a different
    animal from TCP stream frames; a unified tx-based model has to handle
    both.
12. The generic `.stream` frame (id 1, open until EOF) is the one frame type
    *every* TCP protocol gets for free — it overlaps with what tx logic already
    provides for "the whole stream".

## 10. Integration directions (input for the design phase)

Observations that shape how frames could move into tx logic:

- **Frames as tx children.** Give each frame a *required* owner tx and store
  the frame list in `AppLayerTxData` (or the tx payload structure) instead of
  in `AppLayerParserState`. Frame creation becomes part of the tx lifecycle
  (created when the tx is created, pruned when the tx is cleaned). Parsers
  that have no natural tx today (TLS records, SMB) would need either a
  pseudo-tx per record (one tx per PDU) or a "stream tx".
- **Frame inspection as a tx inspection engine.** The generic frame buffer
  inspect (`DetectEngineInspectFrameBufferGeneric`) becomes an
  `app_inspect` engine running inside `DetectRunTx` at a registered progress;
  `s->frame_inspect` disappears and rules with frame buffers flow through the
  normal tx state machine — automatically gaining `de_state`, fw policy,
  events, and alert dedup. The `has_app && has_frame` restriction could then
  be lifted (frame buffer = another buffer of the same tx).
- **Data source unification.** Frame data is just a byte range of the stream
  (or UDP payload); the tx buffer API could expose "frame ranges" of a tx's
  data instead of a second reassembly walk (`StreamReassembleForFrame`).
  `inspect_progress` maps onto the existing per-tx detect progress.
- **tx_id inversion.** Instead of frame→tx reference set late by the parser,
  tx→frames ownership is implicit; alert attribution then never needs a
  lookup.
- **The `.stream` frame** may become redundant (the tx itself represents the
  stream) or stay as a frame type that maps 1:1 onto a synthetic tx.
- **UDP**: one tx per datagram already exists in the tx model; per-datagram
  frames map cleanly onto that.
- **Left-edge/buffer pinning** moves with frames into tx data retention
  (already partly true: tx data retention pins the buffer too).
- Open questions:
  - how to handle frame types that span no tx boundary vs txs that span
    multiple frames (SMB: 1 tx = 1 PDU; HTTP: 1 tx = request+response = 2
    frames; TLS: tx = handshake, records/frames not tied to it);
  - `frame:` keyword semantics for rules written today (buffer names,
    frame-relative offsets) should keep working;
  - performance: the frames pass today runs even when a flow has no frame
    rules (it early-returns via `frames_container == NULL` only when no frames
    were created — creation is gated by rules/logging, so mostly ok);
  - the 256 cap and event storage look like they were designed for a
    per-tx model that never landed.

## 11. Key file map

| Area | Files |
|---|---|
| Core frame model + lifecycle | src/app-layer-frames.{c,h}, src/app-layer-parser.c (container, HandleStreamFrames) |
| Frame creation (C) | src/app-layer-htp.c, src/app-layer-ssl.c, src/app-layer-smtp.c |
| Frame creation (Rust) | rust/src/frames.rs + per-parser (sip, smb, telnet, ldap, mqtt, dns, http2, ssh, nfs, dcerpc, websocket, rfb, enip) |
| `frame:` keyword | src/detect-frame.{c,h} |
| Buffer/MPM/inspect registration | src/detect-engine.c (RegisterWithFrameEngines, AppendFrameInspectEngine), src/detect-engine-mpm.c (frame MPM), src/detect-engine-frame.{c,h} (generic frame inspect + frame MPM prefilter) |
| Rule validation (no mixing) | src/detect-parse.c (SigValidateCheckBuffers) |
| Signature classification | src/detect-engine-build.c (SignatureSetType) |
| Prefilter engines | src/detect-engine-prefilter.c (frame non-pf, frame engine list) |
| Detection runtime | src/detect.c (DetectRun, DetectRunFrames), src/detect-engine-frame.c (BufferSetup, SetupStreamCallbackData) |
| Stream access for frames | src/stream-tcp-reassemble.c (StreamReassembleForFrame), src/stream-tcp-list.c (GetLeftEdgeForApp) |
| Alerts | src/detect.c (attribution), src/detect-engine-alert.c (AppendAppTx/Packet), src/output-json-alert.c (AlertAddFrame) |
| Logging | src/output-json-frame.{c,h} (eve-log.frame) |
| Pruning/cleanup | src/flow-worker.c (FramesPrune calls), src/flow-timeout.c (ffr), src/app-layer-parser.c (state free) |
| Docs | doc/userguide/devguide/extending/app-layer/app-layer-frames.rst |
