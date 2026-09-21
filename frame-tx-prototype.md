# Frames-as-Tx-Children: prototype summary

Prototype of the tx-child frame data model (see `frame-tx-analysis.md` for the
background analysis). Goal: frames become children of transactions — they live
and die with their owning tx, and frame-rule detection for them runs inside the
tx pass instead of a separate per-frame pass. HTTP/1 is the reference parser;
all other protocols keep using the legacy frames container.

## Data model

```
AppLayerTxData {
    ...
    struct FramesContainer *frames;   /* NULL if the tx has no frames */
}
```

* A `FramesContainer` (toserver/toclient `Frames` lists) is lazily allocated
  per tx by `TxFrameContainerGet()` and freed with the tx in
  `SCAppLayerTxDataCleanup()` (all tx-free paths — C parsers and the Rust FFI —
  go through that function).
* `Frame::tx_id` + `FRAME_FLAG_TX_ID_SET` are set at frame creation (no late
  `AppLayerFrameSetTxId` for migrated parsers).

## New frame API (`app-layer-frames.{c,h}`)

* `AppLayerFrameNewInTxByAbsoluteOffset(f, alstate, tx_id, slice, start, len,
  dir, type)` — create a frame owned by a tx.
* `AppLayerFrameGetByIdInTx(f, alstate, tx_id, dir, frame_id)` — look a frame
  up through its owning tx.
* `AppLayerFramesSlideTx(f, slide, direction)` — slide all tx-owned containers
  (called alongside `AppLayerFramesSlide` in `StreamTcpPruneSession`).
* `AppLayerFramesGetLeftEdge(f, dir)` — min left edge across the legacy
  container and all tx containers (see "Bugs found" for the semantics).
* `TxFramesForEach()` — internal iterator over a flow's tx-owned containers.
* `FramesPrune()` now also prunes tx-owned containers (`TxFramesPrune`), and
  frees them all when the app layer is disabled (`TxFramesFreeAll`).

## Detection (`detect.c`)

* The per-frame body of `DetectRunFrames()` was extracted into
  `DetectRunFrameFrame(..., tx, frames, frame)`; `tx == NULL` keeps the legacy
  attribution (frame's own `tx_id`), non-NULL attributes the match directly to
  the owning tx.
* `DetectRunTxFrames()` is called from the per-tx loop in `DetectRunTx()`
  (right after `det_ctx->p = p;`), so tx-owned frames are inspected inside the
  transaction pass: same tx windowing, progress and candidate machinery.
* The legacy `DetectRunFrames()` pass still runs for the legacy container
  (unmigrated protocols + the generic `<proto>.stream` frame).

## HTTP/1 migration (`app-layer-htp.{c,h}`)

* `HtpState` gained `request_frame_tx_id` / `response_frame_tx_id`.
* Request and response frames are created with
  `AppLayerFrameNewInTxByAbsoluteOffset()` in the tx that owns them and their
  length is updated with `AppLayerFrameGetByIdInTx()`.
* The generic `http1.stream` frame stays in the legacy container.

## Logging

* `output-json-frame.c`: the per-frame logging loop was extracted to
  `FrameJsonLogFrames()`; `FrameJson()` now logs the legacy container **and**
  iterates all tx-owned containers (dedup via `FRAME_FLAG_LOGGED`).
* `output-json-alert.c`: `AlertAddFrame()` takes the alert's `tx_id` and first
  resolves the frame from the owning tx, falling back to the legacy container.

## Frame id compatibility

Frame ids are one sequence per flow and direction. Legacy allocation uses
`Frames::base_id`; tx-owned frames advance the **flow-level container's**
`base_id` (via `FrameNewWithId()`), so `frame.id` in eve-log and alerts keeps
its existing meaning (e.g. `frame.id: 2` in `http-gap-simple-frames` still
works). The tx-child creation API creates the flow-level container on
demand when missing, so the shared id counter always exists.

## FFI / Rust

Adding the field to `AppLayerTxData` required regenerating `rust/sys/src/sys.rs`
(`make update-bindings` needs bindgen, not installed here). The generated file
was patched by hand: the `frames` pointer appended to `AppLayerTxData`, plus an
opaque `#[repr(C)] #[derive(Default)] pub struct FramesContainer` stub.

**Bindings verified (2026-09-21):** a fresh `bindgen 0.71.1` run against the
current headers was diffed against the committed `sys.rs` after normalizing
away formatting (the local toolchain's internal rustfmt step fails and
emits single-line output, so the committed file is kept as the canonical
layout): the identifier streams are token-identical apart from the header
comment and a bindgen-internal `__BindgenOpaqueArray` helper. All four
hand-maintained additions are present in the committed file (`frames` in
`AppLayerTxData`, `close_progress` in `Frame`, `FramesContainer`, and
`SCAppLayerFrameNewInTxByRelativeOffset`). A real `make update-bindings` on a
machine with a working bindgen+rustfmt toolchain remains a pre-promotion
sanity step (expected no-op modulo the header comment).

## Unit test

`DetectFrameTestTxChild()` (`detect-frame.c`): parses a DNS query, creates a
frame owned by tx 0, verifies fields, lookup through the tx, and that the tx
owns the container.

## Bugs found while getting the prototype green

1. **Left-edge semantics** (broke `smb-named-pipe-ascii-frames`,
   `tls13-draft28-frames`, `smb-eicar-file-frames` — protocols NOT migrated):
   `Frames::left_edge_rel` starts at 0 before the first prune/slide, and
   `GetLeftEdge()` combines the app edge with `MIN(app_le, raw_progress)`, so
   a 0 return value means "do not slide". The left edge is the minimum across
   the legacy container and all tx containers with frames in the direction;
   a container's 0 `left_edge_rel` ("no slide yet") is a valid value and must
   NOT be treated as "no frames → app progress". The `STREAM_APP_PROGRESS`
   fallback applies only when no container (legacy or tx-owned) has frames in
   the direction: in a tx-child-only configuration (only tx-child frame rules
   loaded, frame JSON output off) the legacy container never exists, and the
   tx containers are what pin the stream data. `AppLayerTxFramesDetachToFlow`
   creates the flow container on demand for the same reason. The tx-frames
   direction arguments are the `STREAM_TOSERVER`/`STREAM_TOCLIENT` flags
   (0x04/0x08); callers passing a 0/1 index silently select toclient for
   both directions (found in review: the left-edge helper and
   `AppLayerFlowHasTxFrames` passed 0/1, so toserver tx frames were never
   pinned at all).
2. **Half-migrated parser** (broke `http-gap-simple-frames`): migrating the
   response frame but not the request frame meant the request frame's `len`
   was never set (`AppLayerFrameGetByIdInTx` couldn't find it in the legacy
   container) → wrong `length` in eve-log at EOF. Migration must move frame
   creation and the length update together.
3. **Per-container frame ids**: a fresh tx container restarts ids at 1,
   breaking `frame.id` consumers; fixed with the shared flow-level id counter
   above.
4. **htp frame length on forced completion** (found by the http-frame-slide
   work, 2026-09-21): `HTPCallback{Request,Response}Complete` set the frame
   `len` from the data consumed *in the completing parse call*; when the
   completion fires outside a data call (a forced EOF completion after
   stream data loss - see the base stream limit note) the call consumed no
   data and the frame ended up with `len 0`, which makes the frame part of
   a rule dead (zero-length frame buffer). The length update is now guarded
   (`abs_right_edge > start stamp`); a forced completion keeps the length
   unknown (-1) so the frame inspection falls back to the stream window.
   The normal case (completion in the data call that carries the last byte)
   is unchanged: the per-call consumption position is an offset into that
   call's slice, so `slice->offset + consumed` is the absolute end of the
   response there.

## Test results

* `make`: clean build, no new warnings.
* Unit tests: `src/suricata -u -l /tmp/ --fatal-unittests` → 2622 passed, 0
  failed (incl. the new test).
* `suricata-verify` full suite: 2449 passed, 0 failed, 62 skipped (baseline
  2445 + the 4 new tests: `http-frame-mix`, `smb1-frame-mix`,
  `smb2-frame-mix`, `tls-frame-mix`).

## POC: SMB PDU frames (SMB1 + SMB2)

The SMB1 and SMB2 PDU frames are migrated to the tx-child model on top of
the HTTP/1 reference parser. In the Rust parse loop the record is processed
first (creating or updating the protocol's own tx), and the PDU frame is
then created in the frames container of the tx that record created
(request) or updated (response); a record matching no tx (e.g. READ/WRITE
responses, which are not tx-bearing) keeps its PDU frame in the legacy
container. NBSS/SMB header and data frames stay in the legacy container for
now.

The tx is identified by diffing a snapshot of `(id, request_done,
response_done)` taken before the record function against the state
afterwards, instead of re-implementing the protocol's tx matching
(`frame_tx_id_from_diff`). Two bugs were found and fixed while getting this
green:

* **Attribution bug**: a lenient "find any tx matching the record header"
  lookup attached PDU frames to txs the protocol never updates in the
  frame's direction. A tx-child frame is only inspected while its tx is
  inspected, and such a tx is skipped by the tx pass until it is freed, so
  the frames were created but never detected. Attaching the frame to the
  exact tx the record created/updated (the diff) fixes it.
* **Mixed-rule candidate bug** (see the `detect-engine-mpm.c` commit):
  when the longest content of a mixed rule lives in a frame buffer, the MPM
  fast pattern (and with it the rule's sid registration) is in a frame
  buffer, so the rule becomes a frame-pass-only candidate — but the frame
  pass skips mixed rules. The fast pattern of a rule that has content in
  both a frame and a regular buffer is now chosen from a regular buffer;
  the same filter applies to an explicit `fast_pattern` on a frame content
  (it is skipped and the search for a fast pattern in a regular buffer
  continues), so such a rule is not silently dead. The computation also
  counts a *negated* content in a regular buffer; for a mixed rule whose
  only positive content lives in a frame buffer the selection filter can
  then skip every candidate list - the rule-load code now leaves such a
  rule without an MPM (a tx non-prefilter candidate, inspected on every
  tx visit of the regular part's buffer direction) instead of hitting the
  load-time `BUG_ON(count_final_sm_list == 0)`. Two more limitations of
  that path (both since fixed, 2026-09-21): the frame part was only
  checked on visits of the regular part's direction - it is now evaluated
  against the frames of both of the tx's direction containers (cross-
  direction mixing, e.g. a request keyword + the response frame, works);
  and the non-prefilter builder used to stop at the first frame buffer,
  so a mixed rule with no MPM whose app buffers are all listed after the
  first frame keyword was not a tx candidate at all - the builder now
  continues past a frame buffer for rules that also have an app
  inspection chain.

The PDU frame's `close_progress` is the tx's per-direction done flag (SMB
progress is a simple 0/1 done flag), so the frame closes when the tx is done
in the frame's direction. Verified by the `smb1-frame-mix` and
`smb2-frame-mix` suricata-verify tests (frame-only and mixed rules,
request and response direction, with tx + frame attribution).

A second-opinion review (code + security) of these commits verified the FFI
signatures, the 0-based/1-based tx id convention, the offset math and the
tx-child frame lifetime, and found the following (all verified in code):

* the MPM fast-pattern fix only covers rules with content in a regular
  *app* buffer plus a frame buffer; a mixed rule whose other content is
  plain payload content, or whose app keywords have no content term, can
  still end up with its fast pattern in a frame buffer and then never
  becomes a candidate of the tx pass (frame-only candidate, skipped in
  the frame pass) — follow-up,
* the id-based frame APIs (`SCAppLayerFrame{AddEvent,SetLength,SetTxId}
  ById`) resolve frames through the flow-level container only, so they
  are silent no-ops for tx-child frames (e.g. the SMB anomaly-direction
  `add_event`); frame events are not consumed by detection today, but
  the API surface needs tx-container lookup — follow-up,
* an SMB1 response that matches no existing tx and carries events creates
  a fresh tx (`smb1_response_record_generic`); the response-side diff only
  sees false->true flips of existing txs, so the PDU frame of such a record
  stays in the legacy container (still detected by the frame pass, but not
  tx-attributed) — POC gap,
* an ANDX compound record can create several txs; the single PDU frame is
  owned by the newest (request) / first flipped (response) tx only.

## POC: TLS PDU frames

TLS (the `ssl` parser) extends the POC to the non-1:1 protocol case: it has
a **single tx for the whole flow** (`SSLGetTxCnt` is always 1, the tx lives
until the flow ends and is marked updated on every parsed record, in both
directions), while records — and therefore frames — come one after the
other for the flow's lifetime.

The PDU frame of every record (`TLS_FRAME_PDU`, and the SSLv2
`TLS_FRAME_SSLV2_PDU`) is now created in that tx's frames container
(`AppLayerFrameNewInTxByAbsoluteOffset`, tx id 0); the record header, data,
alert and heartbeat frames stay in the legacy container. Attribution is
trivial (there is one tx), so no diffing is needed. The single tx is
updated on every record, so its frames are inspected by the tx pass on the
packet they are created in, including records created after the handshake.

The frames are not tied to a progress state (`close_progress` 0, the
conservative default): TLS progress is a per-direction handshake state
machine (client/server state), which has no per-record granularity, so a
frame would either close too early (record still growing) or never close
before the direction end state. This means a rule's frame part revisits the
open frames on every tx pass visit until the direction completes — the
known revisit re-scan follow-up, more visible here because a long flow
accumulates one PDU frame per record.

The single-tx model also changes what the negative tests can pin: with one
tx, "the frame's tx differs from the keyword's tx" is impossible, so the
`tls-frame-mix` test covers value mismatch (frame content absent) and
frame-type/value mismatch (the bytes exist in the PDU frames but the rule
targets the payload-only `tls.data` frame). Verified by the `tls-frame-mix`
suricata-verify test (frame-only and mixed `tls.sni` rules, with negatives),
and the pre-existing `tls13-draft28-frames` test (frame-only `tls.pdu`
rules, frame events) still passes with the frames in the tx container.

## POC: SMTP frames (data + response_line)

The SMTP parser migrates the `data` (message body) and `response_line`
frames to the tx-child model; `command_line` frames stay in the legacy flow
container (the frame is created when the line starts, before the owning
transaction exists, and re-ordering the parser to fix that is out of scope
for the POC).

- `response_line`: created in the reply tx's frames container
  (`AppLayerFrameNewInTxByAbsoluteOffset` with the tx from
  `SMTPGetReplyTx`); falls back to the flow container when the reply has no
  tx (e.g. the 220 banner before any transaction). `close_progress` is set
  to `SMTP_RESPONSE_COMPLETE`: a response line is complete once the tx
  progress has reached response complete.
- `data`: created in the current tx's frames container at the `DATA`
  command; `close_progress` is set to `SMTP_REQUEST_COMPLETE` (the body is
  complete once the request is complete). The frame stays open (`len -1`)
  while the body arrives and its length is finalized when DATA mode ends.

Two infrastructure changes were needed:

1. **Open-frame lookup across the tx containers.**
   `AppLayerFrameGetLastOpenByType()` now also searches the frames
   containers of the live transactions (after the flow container), so a
   multi-packet line/body can find and update the already-open tx-child
   frame instead of creating a duplicate.
2. **Frame pass for txs skipped for rule inspection.** A frame can
   complete without the owning tx being updated in the current packet's
   direction (the record-based parser can deliver a deferred record of the
   opposite direction while parsing a packet; the 354 reply of a pipelined
   SMTP flow completes while a body packet of the other direction is
   processed). The tx pass only visits txs that were updated in the
   packet, so such frames would be pruned before the tx is visited again
   and never inspected. `DetectRunTx` now runs the frame pass
   (`DetectRunTxFrames`) for a tx even when the tx itself is skipped for
   rule inspection, mirroring the legacy frame pass, which inspects all
   frames on every app-layer updated packet.

A third fix came from the frame JSON logging:

3. **Re-parent frames of a freed tx.** A tx can be freed in the same packet
   in which its last frame completed (the final SMTP reply completing the
   response side of a pipelined BDAT transaction). Frame detection had
   already run in the tx pass, but the frame JSON logging and any later
   frame-pass visit happen after the tx is gone, and the frames die with
   the tx. The framework (`AppLayerParserTransactionsCleanup`) now moves
   the tx's remaining frames into the flow frame container
   (`AppLayerTxFramesDetachToFlow()`) right before the tx is freed, keeping
   the frame id and tx_id association, so the frame events are not lost.
   The frames are pruned from the flow container as usual once their
   stream data has been consumed. The source containers are cleared after
   the copy (the flow container copies own the frames from now on): for
   TLS the single tx lives until flow teardown, and leaving the originals
   would make the frames reachable from both containers - an unfinished
   frame would be inspected and logged twice once it completes.

Mixed rules in SMTP are same-direction (toserver): the SMTP keywords
(`smtp.mail_from`, `smtp.mail_to`, `smtp.rcpt_to`, ...) are registered with
TOSERVER MPM engines, so a rule is only a candidate in the toserver
direction and the frame part can only match toserver frames (`smtp.data`).
Cross-direction mixing (request keyword + response frame) is a POC
limitation, as for the other protocols.

Verified by the `smtp-frame-mix` suricata-verify test (mixed
`smtp.mail_from` + `frame:smtp.data` rule, frame-only `response_line` and
`data` rules, and value/frame-type mismatches as negatives), and by the
pre-existing SMTP frame JSON tests (`smtp-bdat-*`, which pin the `tx_id`
association of response frames of a transaction that is freed mid-flow).

## POC: rules mixing frame and app-layer keywords

On top of the tx-child data model, the "no mixing frame and non-frame
keywords" restriction is lifted (for the POC) so a rule can combine a regular
app-layer part with a frame part, e.g.

    alert http any any -> any any (http.content_type; content:"text/html";
        frame:http1.response; content:"POCEND1"; sid:100; rev:1;)

The frame part is evaluated inside the tx pass (`DetectRunTxInspectRule`), at
the point the regular part is fully processed for the direction. The frame
data may not be available (yet) then, so the frame part is (re)checked on
every such visit until it matches or the tx reaches its end state. Mixed
rules are therefore NOT run in the regular frame pass (`DetectRunFrameFrame`
skips rules with an app inspection chain).

POC limitations / caveats:
* The tx-pass frame inspection resets the frame's `inspect_progress` before
  inspecting and restores it afterwards, so it is not affected by the frame
  prefilter having scanned the frame in the regular frame pass.
* Same-direction mixing (regular keyword and frame in the same direction) is
  the basic case; cross-direction mixing (e.g. a request keyword + the
  response frame) is supported as well: the frame part is evaluated on
  visits of the regular part's direction, against the frames in the other
  direction's container (2026-09-21). Direction keywords constrain the
  regular part; the frame part targets frames of the named type in either
  container. A direction-less frame rule (no direction keyword and no
  direction-implying buffer) targets frames of the type in either container;
  a direction-constrained rule only matches frames of its direction.
* A mixed rule whose frame buffer names a legacy (flow-level) frame type is
  loaded with a warning naming the buffer: that part can never match (the
  frame does not live in the tx's frame container). Frame-only rules on the
  same type are unaffected (the legacy frame pass still covers them).
* The frame part is re-checked on every visit where the regular part is done,
  which is acceptable POC cost but would need a proper revisit signal.
* Verified by the `http-frame-mix` suricata-verify test (same-direction and
  cross-direction positive mixed rules alert with tx + frame attribution;
  the negatives - absent frame content, absent regular part, absent
  cross-direction frame content - don't; a frame-buffer-first mixed rule
  proves the non-prefilter builder fix). Full suite: 2446 passed, 0 failed,
  62 skipped (pre-extension; see the test results section).

### Per-frame completeness state

The revisit/finalize decision above now uses a per-frame completeness state
instead of the coarse tx end-state. `Frame` is modelled as a small state
machine from the detector's point of view:

* `FRAME_STATE_NEW` — just created / never inspected.
* `FRAME_STATE_IN_PROGRESS` — may still grow (the tx has not reached the frame's
  completion state yet).
* `FRAME_STATE_CLOSED` — complete (the tx progress has reached the frame's
  completion state).

The frame is tied to the app-layer progress state at which it completes
(`Frame::close_progress`, set by the parser — e.g. the request frame closes at
`HTP_REQUEST_PROGRESS_COMPLETE`, the response frame at
`HTP_RESPONSE_PROGRESS_COMPLETE`). `FrameGetState(frame, progress_state)` is
CLOSED once the tx progress in the frame's direction has reached
`close_progress`. This uses the parser's authoritative logical boundary rather
than inferring completion from a byte count, so it also covers frames whose
byte length is unknown (`len == -1`): they close when the parser reaches their
completion state, not when a byte count is reached. Because `tx_progress` is
per-direction, a request frame's `close_progress` is in the request state space
and a response frame's in the response state space, and the comparison is always
within one direction's space.

This is the **data-availability (completeness) axis**, orthogonal to the
**inspection axis** (`Frame::inspect_progress`), which tracks how far a rule has
scanned and is the source of the multi-rule prefilter interference handled
above. It is also distinct from the byte-level `FrameIsDone(frame, right_edge)`
the pruner uses to decide when pinned stream data can be freed (a memory
concern, answered by delivered/acked bytes rather than logical completion).

In the tx pass, a mixed rule's frame part:
* alerts as soon as the content matches (regardless of state);
* revisits (`frame_pending`) while a targeted frame is still growing, or while
  no targeted frame has appeared yet and the tx is still open;
* is marked `CANT_MATCH` once every targeted frame is `CLOSED` (or the tx
  reached its end state with no frame) and none matched.

A frame not tied to a state (`close_progress == 0`) is conservatively closed
only when the whole direction is complete. The two-valued closed check (state
reached, or end state for an untied frame) is
`FrameIsClosed(frame, tx_progress, tx_end_state)` in `app-layer-frames`;
`FrameGetState()` is the three-valued view of the same completeness axis.
This also gives a clean home for the
still unimplemented `FRAME_FLAG_ENDS_AT_EOF`: such a frame simply ties its
`close_progress` to the direction's end state.

The next step is to *hook* frame inspection into the state machine itself —
inspect a frame exactly when the tx transitions to its `close_progress` (rather
than re-checking on every visit) — and to add finer-grained frames (e.g. a
`request_line` frame tied to `HTP_REQUEST_PROGRESS_LINE`), which the
`close_progress` mechanism supports directly.

## Follow-ups for a real (non-prototype) implementation

* Migrate the remaining C parser frame types (SMTP command_line) and the
  Rust parsers (DNS, HTTP/2, ...) to the tx API, then retire the legacy
  container. (SMB PDU, TLS PDU and SMTP data/response_line frames are
  migrated; SMTP command_line and SMB NBSS/hdr/data and TLS
  hdr/data/alert/heartbeat frames are not.)
* Decide the model for protocols where frames and txs are not 1:1 (TLS
  records vs handshake txs; HTTP/2 frames vs request/response txs).
* Revisit the "no mixing frame and non-frame keywords" restriction
  (`SigValidateCheckBuffers`) now that frame inspection runs inside the tx
  pass.
* Replace `Frame::inspect_progress` bookkeeping with tx progress where
  possible.
* The Rust bindings for the tx-child frame API were hand-maintained
  (`rust/sys/src/sys.rs`); they have since been verified against a fresh
  bindgen run (token-identical identifier streams, see the FFI / Rust
  section). A real `make update-bindings` on a machine with a working
  bindgen+rustfmt toolchain remains a pre-promotion sanity step (expected
  no-op modulo the header comment).
* Extend the mixed-rule MPM fast-pattern fix to rules whose regular part
  has no content in a non-frame buffer (plain payload content, or app
  keywords without content terms), or make the tx pass admit them as
  candidates another way.
* Make the id-based frame APIs (`*ById`) look up tx-child frames (tx
  containers), or replace the SMB anomaly-direction `add_event` call
  sites with a direct (non-id) variant.
* Close the attribution gap for responses that create a new tx (diff the
  created-tx set on the response side too).
* The generic `<proto>.stream` frame has no natural tx owner; keep it in a
  flow-level container or attach it to a synthetic flow-level tx.
* Frame-only rules whose content is below the frame-MPM threshold become
  candidates via the regular prefilter's list; the tx-child frames pass
  mirrors the legacy frame pass' candidate selection, but this deserves an
  explicit test (a cheap "targets this frame type" prefilter would make it
  robust).
* Add an explicit test for the frame pass of txs skipped for rule
  inspection (`DetectRunTx`, the `tx_ptr == NULL` branch): no current SV
  test exercises that path (verified by disabling the fix and re-running
  the frame test suite - all pass), because today's C parsers update the
  owning tx on the packets that grow its frames; the case the fix guards
  (a frame needing inspection on a packet that updates no tx in the
  frame's direction) needs a record-based parser timing, e.g. a pipelined
  flow with out-of-order replies.
* Integrate the frame part of mixed rules into the per-tx engine machinery
  (frame engines as part of the mpm/app engine list for the regular tx
  buffers) instead of the separate frame pass run alongside the tx loop;
  the POC keeps the pass separate to mirror the legacy frame pass
  semantics (candidate selection, per-frame inspection state) with minimal
  change to the tx engine loop.
* Pre-promotion: replace the re-inspect-from-frame-start revisit of the
  mixed-rule frame part (O(n^2) over the frame while it stays open, e.g.
  multi-MB HTTP response bodies) by hooking frame inspection into the
  close_progress state machine (inspect a frame exactly when the tx
  transitions to its close_progress).
* Add unit-test coverage for the tx-child detection paths (DetectRunTxFrames,
  the mixed-rule frame part, the frame pass for skipped txs); unit tests
  cover frame creation, lookup and re-parenting (detach) today.
* Add an SV repro with slide pressure (long flow, only tx-child frame
  rules loaded, frame JSON output disabled) to pin the frame left-edge and
  frame-id sequence behavior in that configuration. (Done 2026-09-21 as
  `tests/http-frame-slide`; see the note below on the base stream limit -
  true slide pressure for C-htp flows is not reproducible on this base yet.)
* BASE LIMITATION (found by the http-frame-slide work, 2026-09-21; pre-
  existing on main, unrelated to the frame model): the stream engine only
  slides when the app parser reports partial consumption
  (`consumed != input_len` in `SCAppLayerParserParse`); the C htp driver
  reports full consumption (it returns `APP_LAYER_OK` even when htp is
  mid-body and wants more data), so `app_progress_rel` never advances for
  HTTP and the reassembly window (8 streaming-buffer regions, ~64 KiB with
  the default settings) starves any HTTP flow beyond it - verified with
  and without frame rules (a 5 MiB response and multi-transaction flows
  only parse their first ~64 KiB). Note `StreamTcpInit` (which wires
  `stream.reassembly.max-regions` and the streaming-buffer config into
  `stream_config`) is never called, so that config is dead on this base.
  Needs a base fix (htp driver incomplete-consumption reporting and/or
  slide trigger for full-consumption parsers) before long HTTP flows with
  frame rules can be exercised end to end.
* FFI contract (decided): the tx-child frame creation API should pass the
  tx pointer (or its `AppLayerTxData`) through the FFI instead of
  re-resolving it via `AppLayerParserGetTx`: for Rust parsers the
  re-resolution calls back into the parser state (smb_state_get_tx ->
  get_tx_by_id(&mut self)) while parse() holds its &mut self (see the NOTE
  in app-layer-frames.c).
* Warn (or reject) at load time mixed rules that target frame types that
  still live in the legacy container (tls.data, smb*.hdr,
  smtp.command_line, http1.stream): they are accepted today but can never
  match (the SV tests pin this as a negative). (Done 2026-09-21: the load
  emits a per-buffer warning - `frame buffer %s is not created in the
  transaction's frame container, the frame part of a rule mixing frame
  and app-layer keywords can never match it` - using the registered
  buffer names; the rule still loads, the frame-only rules on the same
  type are unaffected, and the `smb1-frame-mix` negative pin remains
  valid.)
* Create a Redmine ticket before any upstream submission (none referenced
  for this inliniac POC).
