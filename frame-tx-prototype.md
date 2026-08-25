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
**TODO: regenerate the bindings properly before upstreaming.**

## Unit test

`DetectFrameTestTxChild()` (`detect-frame.c`): parses a DNS query, creates a
frame owned by tx 0, verifies fields, lookup through the tx, and that the tx
owns the container.

## Bugs found while getting the prototype green

1. **Left-edge semantics** (broke `smb-named-pipe-ascii-frames`,
   `tls13-draft28-frames`, `smb-eicar-file-frames` — protocols NOT migrated):
   `Frames::left_edge_rel` starts at 0 before the first prune/slide, and
   `GetLeftEdge()` combines the app edge with `MIN(app_le, raw_progress)`, so
   a 0 return value means "do not slide". The new left-edge helper must return
   the legacy container's value unconditionally (a container always exists for
   TCP flows with frames) and must NOT treat 0 as "no frames → app progress";
   only the no-container case maps to `STREAM_APP_PROGRESS`.
2. **Half-migrated parser** (broke `http-gap-simple-frames`): migrating the
   response frame but not the request frame meant the request frame's `len`
   was never set (`AppLayerFrameGetByIdInTx` couldn't find it in the legacy
   container) → wrong `length` in eve-log at EOF. Migration must move frame
   creation and the length update together.
3. **Per-container frame ids**: a fresh tx container restarts ids at 1,
   breaking `frame.id` consumers; fixed with the shared flow-level id counter
   above.

## Test results

* `make`: clean build, no new warnings.
* Unit tests: `src/suricata -u -l /tmp/ --fatal-unittests` → 2621 passed, 0
  failed (incl. the new test).
* `suricata-verify` full suite: 2445 passed, 0 failed, 62 skipped — identical
  to the pristine baseline.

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
  the well-supported case; cross-direction mixing (e.g. a request keyword +
  the response frame) is not fully supported yet.
* The frame part is re-checked on every visit where the regular part is done,
  which is acceptable POC cost but would need a proper revisit signal.
* Verified by the `http-frame-mix` suricata-verify test (3 positive mixed
  rules alert with tx + frame attribution; 2 negatives don't). Full suite:
  2446 passed, 0 failed, 62 skipped.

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

* Migrate the remaining C parsers (TLS, SMTP) and the Rust parsers (SMB, DNS,
  HTTP/2, ...) to the tx API, then retire the legacy container.
* Decide the model for protocols where frames and txs are not 1:1 (TLS
  records vs handshake txs; HTTP/2 frames vs request/response txs).
* Revisit the "no mixing frame and non-frame keywords" restriction
  (`SigValidateCheckBuffers`) now that frame inspection runs inside the tx
  pass.
* Replace `Frame::inspect_progress` bookkeeping with tx progress where
  possible.
* Regenerate Rust bindings with bindgen (`make update-bindings`).
* The generic `<proto>.stream` frame has no natural tx owner; keep it in a
  flow-level container or attach it to a synthetic flow-level tx.
