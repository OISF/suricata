# Frames-as-Tx-Children: prototype summary

Prototype of the tx-child frame data model (see `frame-tx-analysis.md` for the
background analysis). Goal: frames become children of transactions — they live
and die with their owning tx, and frame-rule detection for them runs inside the
tx pass instead of a separate per-frame pass. HTTP/1 is the reference parser;
the per-protocol migration status is summarized in the Protocol overview
below.

## Protocol overview (tx-child frame support)

16 protocols create frames at runtime. Migration status (tx = the tx's
frames container, legacy = the flow-level container):

**Migrated** - the protocol's frame types live in the tx's frames container:

* **HTTP/1**: `request`, `response` (the generic `http1.stream` frame stays
  in the legacy container).
* **TLS**: every frame type - `pdu`, `ssl2.pdu`, `hdr`, `ssl2.hdr`, `data`,
  `alert`, `heartbeat`.
* **DNS**: `pdu` (stateless parser: every message is its own tx).
* **SIP**: every frame type - `pdu`, `request.line`, `response.line`,
  `request.headers`, `response.headers`, `request.body`, `response.body`
  (the deferred-attach prototype; the Pdu is attached to the tx after the tx
  is formed).
* **SSH**: `record.hdr`, `record.data`, `record.pdu` (one tx per connection,
  like TLS; the generic `ssh.stream` frame stays in the legacy container).
* **ENIP**: `hdr`, `data`, `pdu`, `cip`, `enip.item` (a message that exceeds
  `enip.max-tx` has no tx to own its frames, so those stay legacy).
* **WEBSOCKET**: `header`, `pdu`, `data` (one tx per message; the generic
  `websocket.stream` frame stays in the legacy container).
* **LDAP**: `pdu` - the first parser of the frame-first class to migrate, on
  the deferred-attach path (the frame is created while the message is still
  being parsed, and moved to the tx once it exists, the SIP mechanism; over
  UDP as well, so that a datagram that does not parse still gets a frame).
* **DCERPC**: `pdu`, `hdr`, `data` (frame-first; the owner is the transaction the
  call id resolves to, which is not the newest one when calls are pipelined).
* **MQTT**: `pdu`, `header`, `data` (frame-first; `handle_msg()` records the
  transaction that took the message).
* **SMTP**: `command_line`, `data`, `response_line` - all three types, so no
  SMTP frame is left in the legacy container.
* **HTTP/2**: `pdu`, `hdr`, `data` (frame-first; the three frames of one header
  move together to the transaction its stream id resolves to, and a connection
  level frame gets a transaction of its own).
* **RFB**: `pdu` - one transaction per connection, so every handshake message
  is cut with its owner in hand; only the server's ProtocolVersion, the
  message that creates the transaction, had to move below the push.

**Partially migrated** - the PDU is tx-child, the sub-frames still live in
the legacy container:

* **SMB**: `smb1.pdu`, `smb2.pdu` migrated; the `hdr`/`data` frames (SMB1/2/3),
  `smb3.pdu` and the NBSS frames stay legacy.

**Not migrated** - all frames in the legacy container (3 protocols): IMAP, NFS,
TELNET. TELNET has transactions in `main` now (the parser
fills its tx list), so it is a normal frame-first candidate rather than the
blocked case it was when this survey was first written; its frames are held in
state-level fields, where the length does get set at the message end
(`frame.set_len(consumed)`, `telnet.rs` 203, 208, 317, 321) but no transaction is
ever named for them (`set_tx` appears nowhere in the parser), so migrating it
needs a tx id at message end plus the attach (re-checked 2026-11-22). IMAP
arrived with the Rust rewrite of the parser on `main`, after this count was set
at two (re-checked 2026-12-05): it is frame-first, and the only one of the three
that already sets both the length and a 0-based tx id on its frames, so it needs
nothing but the attach. Because its frames stay in the flow container, the model
changes nothing for rules over `imap.pdu` - the frame pass inspects them as
before, which is what `tests/firewall/ruletype-firewall-imap-fetch-streaming`
pins.

The generic `<proto>.stream` frame stays in the legacy container. The
per-protocol POC notes below (SMB, TLS, SMTP, DNS, SIP) carry the rationale,
the attribution model and the suricata-verify pins for the migrated protocols.

## The tx-child contract and the frame-first problem

The tx-child model imposes a lifecycle constraint: a frame is created in the
frames container of its owning tx, so **the tx must already exist (and be
reachable) when the frame is created**. Detection then runs inside the tx pass:
the tx's frames container is walked when the tx is inspected, and the frame's
`tx_id` (0-based, matching `AppLayerParserGetTx`) resolves the owning tx. A
frame and its tx live and die together.

For UDP there is a second lifetime, shorter than the tx's: a frame's offset
counts from the start of the datagram it was made from, so a UDP frame is done
when that packet is done even if its transaction is still open (an LDAP request
tx waits for a response that arrives in a later packet). The flow container has
always been cleared per packet by `FramesPrune()`; the tx containers now are as
well, for the packet's direction. A UDP frame that outlived its datagram would
be handed the next packet's bytes by both the inspect path and `FrameJsonUdp()`,
which duplicates alerts and credits content to the wrong transaction.

This splits the parsers into two lifecycle classes:

* **tx-first** - the tx is created (and pushed to the parser's tx list) before
  the frame. The frame is created in the tx's container directly
  (`Frame::new_in_tx` / `AppLayerFrameNewInTxByAbsoluteOffset`). Migration is
  a reorder plus an API swap. Every migrated parser so far (HTTP/1, TLS, DNS,
  and the SIP sub-frames) belongs to this class.
* **frame-first** - the frame is created before the tx exists. The frame is
  seen (and parsed into its fields) as part of forming the tx, so the tx is
  only known after the frame. The frame is created in the flow container and,
  at best, annotated with the tx id after the fact. A straight `new_in_tx`
  swap is not possible: the tx is not reachable yet.

### Per-parser survey (the remaining protocols)

Classified by the tx id the parser has at frame creation (`None`/unset =
frame-first, a value = tx-known). The Rust `Frame::new(..., tx_id)` takes an
optional 0-based tx id; the C parsers create frames in the flow container and
annotate the tx id later (frame-first).

| Parser    | Frame creation at parse             | Class      |
|-----------|-------------------------------------|------------|
| ENIP      | `Some(tx_id)`, now in the tx        | tx-known   |
| SSH       | `Some(0)`, now in the tx (single tx, like TLS) | tx-known |
| WEBSOCKET | `Some(tx_id)`, now in the tx        | tx-known   |
| DCERPC    | `None`, moved to the tx once the call id resolves it | frame-first → done |
| HTTP/2    | `None`, moved once the stream resolves | frame-first → done |
| IMAP      | `None`, tx id set when the command line makes its tx | frame-first |
| LDAP      | `None`, moved to the tx at message end | frame-first → done |
| MQTT      | `None`, moved to the tx per message | frame-first → done |
| NFS       | `None`                              | frame-first |
| RFB       | `Some(0)`, now in the tx (handshake only) | tx-known → done |
| TELNET    | `None` (state-level frame fields)   | frame-first |
| SIP       | Pdu `None`; sub-frames `Some(tx_id)`| mixed      |

* **tx-known (4)** - ENIP, SSH, WEBSOCKET, RFB. The tx id is known at frame
  creation. Migration is a reorder (push the tx first) plus the `new_in_tx`
  swap; no lifecycle restructure. **Done**: the four are now tx-child, so a
  rule mixing their app-layer keywords with a frame part runs in the tx pass
  (`tests/{ssh,enip,websocket,rfb}-frame-tx`). RFB is the plainest of the
  four: one transaction per connection, made at `rfb.rs:479` in the first arm
  of the state machine, with 10 of the 11 `Pdu` sites already holding it. The
  eleventh is the server's ProtocolVersion, cut 12 lines above the `new_tx()`,
  which now follows it.
  Its progress getter (`rfb_tx_get_alstate_progress`) ignores the direction
  and returns `complete ? 1 : 0`, which is harmless only because nothing after
  the handshake is parsed - see the note below on its progress getter.
* **frame-first (6)** - HTTP/2, IMAP, LDAP, MQTT, NFS, TELNET. The
  frame is created before the tx. A straight migration needs either a parser
  restructure (create the tx first, defer the frame) or a deferred-attach path
  (create the frame in the flow container, attach it to the tx once the tx is
  formed). LDAP, DCERPC and MQTT take the deferred-attach path (their POC
  sections below); TELNET's frames are held open in state fields and do get
  their length there at the message end, so what it owes is a tx id at that point
  as well as the attach. IMAP joined `main` after this class held five: it cuts
  `imap.pdu` with `Frame::new(flow, ..., None)` held open in
  `request_frame` / `response_frame`, and closes it with `set_len(consumed)` plus
  `set_tx(tx_id - 1)` when the command line (or the response) makes its
  transaction - so it already has both the length and the 0-based tx id at the
  point a migration would move the frame. That is one step past the other two
  unmigrated parsers: TELNET sets its lengths at the message end but never names
  a transaction, and NFS knows the length at the cut and does the same. For IMAP
  the deferred-attach path is the whole of its migration. It is also the parser
  that showed up in the load-time check of the fast-pattern follow-up below:
  its frames stay in the flow container, so a hook rule over `imap.pdu` keeps
  working.
* **mixed (1)** - SIP. The Pdu is frame-first, the sub-frames (line / headers /
  body) are tx-known. SIP is the deferred-attach prototype (below).

### Design branching points

Three ways to handle the frame-first frames:

1. **Strict** - restructure every parser so the tx is created before any
   frame. Uniform, keeps the contract simple (the tx always precedes the
   frame), but is invasive for the 7 frame-first parsers: the frame fields are
   needed to form the tx, so the tx cannot be created without first parsing
   the frame.
2. **Relaxed (deferred-attach)** - a frame may be created in the flow
   container before the tx exists, then **attached** to the tx's frames
   container once the tx is formed. The frame is moved (not copied) from the
   flow container into the tx container. Adds a new API
   (`AppLayerFrameAttachToTx`) and a move/compact step, but lets a parser keep
   its natural frame-first flow. Prototyped on SIP (below).
3. **Hybrid (current POC)** - strict for the PDU where the reorder is cheap,
   legacy for the frame-first sub-frames that can't be reordered. This is what
   the POC does today for SMB (its `hdr`/`data`/NBSS frames stay in the legacy
   container, the PDU frames are tx children); parsers whose frame-first type is
   worth moving have taken option 2 instead (SIP, then LDAP, DCERPC, MQTT and the
   SMTP command line).

The SIP prototype exercises the relaxed path end to end (new C API, FFI, and
parser changes) to gauge how invasive it is before deciding which class of
parser takes which path.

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
* `AppLayerTxFramesDetachToFlow(f, txd)` — move a freed tx's frames into the
  flow container (called by the framework right before the tx is freed, so
  the frames of a tx freed in the same packet as their completion stay
  visible; see the DNS POC section). The reverse of the attach below.
* `AppLayerFrameAttachToTx(f, alstate, tx_id, dir, frame_id)` — deferred-
  attach: move a flow-container frame into the owning tx's frames container
  (the relaxed path for frame-first parsers; see the SIP POC section).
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

Adding the field to `AppLayerTxData` requires regenerating
`rust/sys/src/sys.rs` - regenerate with `make -C rust update-bindings`
(bindgen). The committed file is what that recipe produces: the `frames`
pointer on `AppLayerTxData`, the opaque `#[repr(C)] #[derive(Default)]
pub struct FramesContainer` stub, `close_progress` in `Frame`, and
`SCAppLayerFrameNewInTxByRelativeOffset`. If the struct changes again,
regenerate with the same recipe.

**Bindings verified (2026-09-28):** in a clean worktree, `make -C rust
update-bindings` (bindgen 0.66.0) regenerated `rust/sys/src/sys.rs`
byte-identically (`git status --porcelain` empty afterwards) - the expected
no-op, confirmed. An earlier token-level diff (2026-09-21, bindgen 0.71.1)
agrees: the identifier streams are token-identical apart from the header
comment and a bindgen-internal `__BindgenOpaqueArray` helper.

The deferred-attach FFI binding (`SCAppLayerFrameAttachToTx`) is added by
hand to `rust/sys/src/sys.rs` (matching the existing `SCAppLayerFrame*` FFI
entries) and exposed to the Rust parsers as `Frame::attach_to_tx()`
(`rust/src/frames.rs`, with a `#[cfg(test)]` no-op variant).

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
5. **SMTP cut two frames per command line** (found by the `command_line`
   migration): the line reader closes the frame it started as soon as it
   finds the line ending, so the command parser's open-frame lookup missed it
   and cut a second frame over the same bytes. Both were reported, so every
   frame rule over a command line alerted twice, on `main` as well: only the
   payload told the two records apart, since they cover the same bytes. The
   copies differed by two bytes, as the first includes the line ending and the
   second does not, which is what `tests/from_base64-04` matched on. The
   command parser now takes the reader's frame by id from the state and
   finishes that one, so a line is one frame covering the line and its ending.
   Attribution is as before - the transaction gets the line's frame - only the
   second record goes away.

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
  ById`) resolve frames through the flow-level container only, so writes
  against a tx-child frame are silent no-ops. The tx creation API was
  added without touching the by-id mutators, so the SMB anomaly-direction
  `frame.add_event(...)` sites this branch added (smb.rs, four call sites)
  now target tx-child frames and their per-frame events are dropped - a
  behavioural regression from before this branch, not a pre-existing
  no-op. Frame events are not consumed by detection today (`output-json
  -frame` emits no events field; only `FrameDebug` prints them), so nothing
  user-visible breaks yet, but a silent no-op on a public API is how the
  next parser migration loses data unnoticed. Deferred: extend the by-id
  lookup to walk the tx containers (mirroring `AppLayerFrameGetLastOpenBy
  Type`), or make the miss loud in the three mutators - follow-up,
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

Every frame of every record (the PDU `TLS_FRAME_PDU` and the SSLv2
`TLS_FRAME_SSLV2_PDU`, plus the record header, data, alert and heartbeat
frames) is now created in that tx's frames container
(`AppLayerFrameNewInTxByAbsoluteOffset`, tx id 0). Attribution is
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

## POC: SMTP frames (command_line + data + response_line)

All three SMTP frame types are children of the transaction: `command_line` (a
command line from the client), `response_line` (a reply line) and `data` (the
body of a `DATA` transfer). `command_line` is the frame-first case of this
parser and takes the deferred-attach path: the frame is started as soon as the
parser begins reading a line, so a line spread over several packets keeps one
frame, and only once the line is complete does the parser know which command it
carries and whether that opens a new transaction. `data` and `response_line` are
tx-known and are created in the container directly.

- `command_line`: created in the flow container by `SMTPGetLine()`, then moved to
  the tx that `SMTPProcessRequest()` settled on, by
  `AppLayerFrameAttachToTx()`. `close_progress` is set to
  `SMTP_REQUEST_COMPLETE` *before* the move, because attaching copies the frame.
  It stays in the flow container when there is no transaction to attach to, which
  is the normal case for `QUIT`: SMTP gives a new transaction only to a command
  that opens an envelope (and `QUIT` and `RSET` are explicitly exempt), and by
  `QUIT` time the current one is finished and `state->curr_tx` is `NULL`.
  The old code labelled such a frame with `AppLayerFrameSetTxId()` and left it in
  the flow container; that labelling is now only the fallback for an attach that
  fails.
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
   frames on every app-layer updated packet. The skipped-tx frame pass
   inspects both of the tx's direction containers (the deferred record of
   the opposite direction completes a frame in the other container); the
   regular per-tx pass inspects only the visit-direction container, because
   no current SV test exercises the regular-pass other-container case
   (disabling that second container iteration changes no test result), so
   the cost is not paid on the regular hot path. A follow-up SV repro
   (pipelined / out-of-order record, a frame-only `flow:to_client;
   frame:<type>` rule asserting the frame fields) would pin the
   deferred-record guarantee; until it lands, the both-containers scan is
   load-bearing only on the skipped-tx path. (The both-containers visit is
   direction-correct only because the frame stream is selected from the
   frame's direction, which is a TCP property; for non-TCP a frame's bytes are
   the packet's payload, so the opposite container is not visited - see the
   DNS POC note.)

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
limitation, as for the other protocols. With `command_line` migrated, a rule
can now combine an envelope keyword with a command line (`smtp.mail_from` +
`frame:smtp.command_line; content:"RCPT TO"`); it could not match before, because
the transaction owned no frame of that type.

Three things the measurement showed about SMTP frames, the first pre-existing
and fixed here, the other two worth knowing when a rule is written:

* **SMTP cut two frames per command line, and this fixes it.** The ids and
  lengths of both are unchanged by the migration itself, but it is what put
  them on the map: one of the two went to the transaction and the other stayed
  in the flow container, so a frame rule matched a command line twice. See
  "Bugs found" for the detail; the command parser now finishes the frame the
  line reader started instead of cutting a second one.
* **Moving the type to the tx container costs a frame-only rule nothing.** The
  alert sets before and after are identical on the same capture, including for
  the unattributed `QUIT` frames: a rule whose only app-layer content is a frame
  keyword still visits flow-container frames of a tx-child buffer name through
  the frame pass. What changes is that a *mixed* rule now has a frame to look at.
  A `QUIT` only stays unattributed when it arrives on its own: if it is pipelined
  behind the end-of-data dot, the message's transaction has not been freed yet,
  `curr_tx` still points at it, and the QUIT line is attached to it.
* **A line frame includes its terminator.** `command_line` and `response_line`
  cover the line *with* its CRLF - measured on the same capture: `EHLO
  client.example.org\r\n` logs length 25, `250 PIPELINING\r\n` length 16. That is
  how the other migrated line-ish frames behave too (SIP's `request.line` logs
  `INVITE sip:bob@example.com SIP/2.0\r\n`, length 36, and its headers frame
  starts where the line frame ends), and it is what keeps the property that a
  transaction's frames tile its bytes with no gap. The cost: `SMTPGetLine()`
  subtracts the delimiter from `line->len` for the parser's own use, so a rule
  written as `frame:smtp.command_line; content:"..."; endswith` matched on `main`
  only because the duplicate frame happened to cover the trimmed form of the
  same bytes (measured with a rule of that shape; `from_base64-04` itself uses no
  `endswith`, it just sees both payloads because it matches the line's content).
  With one frame per line such a rule needs the terminator in the content
  (`content:"...\r\n"; endswith`), and that is said in `doc/userguide/upgrade.rst`
  under Keyword Changes.

Verified by the `smtp-frame-mix` suricata-verify test (mixed
`smtp.mail_from` + `frame:smtp.data` rule, frame-only `response_line` and
`data` rules, and value/frame-type mismatches as negatives), by
`tests/smtp-frame-tx` (the command lines of two messages on two transactions,
two mixed rules over `smtp.command_line`, two cross-transaction negatives, the
unattributed `QUIT` line and a frame-only rule that still sees it) and by the
pre-existing SMTP frame JSON tests (`smtp-bdat-*`, which pin the `tx_id`
association of response frames of a transaction that is freed mid-flow).

## POC: DNS PDU frames

The DNS PDU frame is migrated to the tx-child model. DNS is a *stateless*
parser: every message (request or response) is its own tx and the tx progress
is always the "done" state (`tx_get_alstate_progress` returns 1), so the PDU
frame is tied to `close_progress = DNS_TX_PROGRESS_DONE` (1) and is complete
as soon as the owning tx exists.

Both the request and response PDU frames are created with the tx-child API
(`Frame::new_in_tx`) inside the tx's frames container, in the message's
direction (request -> toserver, response -> toclient).

* **Ordering**: the parser previously created the frame *before* the tx and
  associated it with `frame.set_tx(flow, tx.id)`. The tx-child API requires
  the tx (and its `AppLayerTxData` frames container) to exist first, so the
  parse functions were restructured to create the tx first and then create the
  PDU frame in that tx's container. The frame is only created on the success
  path.
* **tx id convention**: `new_in_tx` takes the 0-based framework tx id (the
  same value the framework passes to `state_get_tx`), i.e. `tx.id - 1`. The
  old `set_tx(flow, tx.id)` path stored the 1-based `tx.id` on the frame, an
  off-by-one relative to the framework convention; the migration corrects it
  (the alert's `frame.tx_id` and the top-level alert `tx_id` now agree).
* **Whitelist**: `dns.pdu` is added to `DetectFrameTxFramesBuffers`
  (`detect-frame.c`), so the frame buffer is inspected in the tx pass and the
  mixed-rule legacy warning no longer applies to it.
* **`AlertAddFrame` UDP gap** (`output-json-alert.c`): the tx-child frame path
  only logged the matched frame for TCP (`p->proto == IPPROTO_TCP`), so a
  UDP tx-child frame was found but never written to the alert. DNS is the
  first UDP protocol with tx-child frames, which exposed the gap; the UDP case
  is now logged (with a `NULL` stream, the frame is the datagram), mirroring
  the legacy fallback.
* **UDP both-container scan** (`detect.c`): the tx pass frame inspection visits
  both of a tx's direction containers so a mixed rule's frame part can target
  the opposite direction. That is direction-correct for TCP because the frame
  stream is selected from the frame's `dir` (round-4 fix). For UDP there is no
  stream - a frame's bytes are the packet's payload (`BufferSetupUdp`), so
  visiting the opposite container would match a frame against the wrong
  datagram. DNS is the first UDP tx-child parser and exposed this: on a
  toclient packet the toserver (request) PDU frame was inspected against the
  response datagram (a false positive/negative, and a debug `BUG_ON` abort when
  `frame->offset >= payload_len`). Fix: for non-TCP, the frame loops
  (`DetectRunTxFramePart` and the skipped-tx `inspect_both` arm of
  `DetectRunTxFrames`) visit only the packet's own direction, matching the
  legacy UDP frame pass (`DetectRunFrames`). The `dns-frame-mix` SV test (a
  mixed rule whose frame part targets the opposite direction) pins the frame
  attribution: the alert carries the toclient (response) PDU, not a toserver
  frame matched against the response datagram. On the request/response pcap
  the guard's presence or absence is not observably distinguishable (the
  opposite PDU only sees the first <request-len> bytes of the datagram), so
  the test is an attribution pin, not a guard discriminator; the UDP tx-child
  fixes are discriminated by `dns-udp-frame-log` (it fails before the fix
  with 0 UDP `frame` events, passes with 2).
* **UDP `frame` event logging** (`output-json-frame.c`): the `frame` eve-log
  type read only the legacy flow container for UDP (and skipped the packet
  entirely when that container was empty - `JsonFrameLogCondition`), so DNS
  PDU frames, which live in the tx containers, were never logged (measured:
  2 UDP `frame` events on main, 0 on this branch). `FrameJsonUdp` now walks
  the live tx containers as well (per datagram, bounded to the packet's own
  direction like the inspect path, `FRAME_FLAG_LOGGED` prevents double
  logging), and `JsonFrameLogCondition` checks the tx containers before
  skipping. The walk hands the current packet's bytes (`p->payload`) to every
  live frame it logs, so it is only correct because every UDP tx-child frame
  is logged by the datagram that created it: by the time a later datagram
  reaches the same flow the frame already carries `FRAME_FLAG_LOGGED` and is
  skipped, so a frame is never logged with another datagram's bytes. That
  per-datagram lifetime is load-bearing - if a frame could still be unlogged
  at a later datagram (e.g. frame logging enabled after the frame was
  created), the walk would have to be bounded to the tx(es) this packet
  created instead of all live txs. Pinned by the `dns-udp-frame-log` SV test (asserts the 2 UDP `frame`
  events with `direction` and `tx_id`, and the 4 TCP ones). Callout: `eve-log:
  types: [frame]` output for UDP is empty until this fix is in - frame events
  for UDP tx-child parsers are only available from the tx containers now.

Verified by the `dns/dns-frames` suricata-verify test (frame-only
`frame:dns.pdu` rules for both TCP and UDP), by the request/response frame
direction and `tx_id` in the alert `frame` object (request: toserver / tx 0,
response: toclient / tx 1), and by the full unit + SV suites.

## POC: SIP frames (deferred-attach)

SIP is the prototype for the relaxed (deferred-attach) path (see the tx-child
contract section above). SIP has a Pdu frame that is created before the tx
(frame-first: the whole PDU is parsed into the request/response before the tx
is formed) and sub-frames (request/response line, headers, body) that are
tx-known.

Migration:

* **Pdu (deferred-attach)** - created in the flow container as before
  (`Frame::new(..., None)`), then moved into the owning tx's frames container
  via `AppLayerFrameAttachToTx()` once the tx is pushed. The attach is the
  reverse of `AppLayerTxFramesDetachToFlow()`: it resolves the tx
  (`AppLayerParserGetTx`, 0-based `tx_id`), copies the frame into the tx's
  container (`FrameNewWithId` + `FrameCopy` + `AppLayerFrameSetTxId`), and
  removes the original from the flow container (compact in place via the
  static `FrameRemoveById`).
* **sub-frames (tx-child)** - the tx is pushed before the sub-frames are
  created, and they are created in the tx's container via `Frame::new_in_tx`
  (`sip_frames_ts_in_tx` / `sip_frames_tc_in_tx`). The request/response is
  set on the pushed tx via `back_mut()`, because it is moved out of the local
  `tx` before the sub-frames are created.

New API (`src/app-layer-frames.c`):

* `AppLayerFrameAttachToTx(Flow *f, void *alstate, uint64_t tx_id, int dir,
  FrameId id)` - move a flow-container frame into the tx's frames container.
  Returns 0 on success, -1 on failure.
* `SCAppLayerFrameAttachToTx(Flow *f, uint64_t tx_id, int dir, FrameId id)` -
  FFI wrapper (uses the flow's app-layer state), exposed to Rust as
  `Frame::attach_to_tx()` (`rust/src/frames.rs`).
* `FrameRemoveById(Frames *, FrameId)` - static compact-in-place removal,
  the inverse of the `FramePrune` compaction pattern.

All 7 SIP frame types (`sip.pdu`, `sip.request.line`, `sip.response.line`,
`sip.request.headers`, `sip.response.headers`, `sip.request.body`,
`sip.response.body`) are added to `DetectFrameTxFramesBuffers` so mixed-rule
loading treats them as tx-child.

Tests:

* `DetectFrameTestAttachToTx` (C unit) - mirrors `DetectFrameTestDetachToFlow`
  in the flow→tx direction: a flow-created frame is attached to the tx, the
  flow container loses it and the tx container gains it, and the frame keeps
  its id/type and gains the `tx_id` association.
* suricata-verify: the SIP frame tests (`sip-body-frames` and the SIP
  detection tests) pass; the frames are detected through the tx pass.

This is a prototype: the deferred-attach mechanism (the new C API, the
move/compact, and the parser reorder) is demonstrated, but the per-parser
decision (which frame-first parser takes the relaxed path vs a strict
restructure) is not made until the invasiveness across the 7 frame-first
parsers is assessed.

## POC: the tx-known class (SSH, ENIP, WEBSOCKET)

These three are the tx-known class of the survey above: each already had the
owning transaction id at frame-creation time, so migration is the reorder plus
the API swap, with no parser restructure and no deferred attach.

* **SSH** - one tx for the whole connection (id 0), like TLS. The record
  frames are created with `new_in_tx(tx_id = 0, progress = 0)`: a record is
  only parsed once it is fully buffered (`read_data` waits for the record
  length), so its frames are complete at creation and `FrameGetState` never
  needs a progress boundary.
* **ENIP** - the request path already creates the tx before the frames, so the
  swap is direct. The response path did the opposite (it built the tx, ran the
  items, pushed the tx after), so both paths now share a helper that pushes
  the tx and then adds the frames: one `process_frames` covers the header,
  data, PDU, item and CIP frames of the message. A message in a
  connection that exceeded `enip.max-tx` still goes to the flow container:
  there is no tx to own it.
* **WEBSOCKET** - `handle_frame` creates the tx, pushes it, then creates the
  frames, so the swap is direct. The frames point into the reassembled
  message, so no stream slice is passed - the data frame used to deref the
  slice pointer with a fallback to the parse input, and now passes NULL with
  the length, which is what the DNS data frames do. A latent bug surfaced
  here: the tx id stored with the frames was the parser's 1-based push id, so
  every websocket frame named the *next* transaction; the tx pass then
  resolved the wrong tx. It now takes `iter().count() - 1`, the 0-based id of
  the tx just pushed.

The frames are closed with the tx (tx-child model): `FrameGetState` uses the
tx progress, and for SSH and WEBSOCKET no `close_progress` is set since the
frames are complete at creation. The generic `<proto>.stream` frames of SSH
and ENIP (and websocket) stay in the flow container, as they are not created
from a tx.

Tests:

* suricata-verify: `tests/ssh-frame-tx`, `tests/enip-frame-tx`,
  `tests/websocket-frame-tx`. Each pins a mixed rule (an app-layer keyword
  plus a frame part) matching through the tx pass with tx and frame
  attribution, a pure frame rule carrying the 0-based tx id, and the generic
  `<proto>.stream` frames still in the flow container (no tx id). Verified
  positive on the branch and negative with the three parser changes stashed:
  every attribution assertion fails.

## POC: LDAP frames (deferred attach for the frame-first class)

LDAP is the first migration of the frame-first class, so it uses the
mechanism prototyped for SIP rather than the reorder-plus-swap of the
tx-known one.

The shape of the parser forces it: a message may span many packets, and the
frame has to exist from the first one so the whole message stays one frame.
So `parse_request`/`parse_response` create the open `ldap.pdu` frame (length
`-1`) *before* calling `ldap_parse_msg`, and only once the message is complete
does the transaction exist - the request path creates it from the parsed
message, the response path *finds* it by message id, which is not necessarily
the most recent one. The message end is where the frame moves:

    frame.set_len(flow, consumed);        // still in the flow container
    frame.attach_to_tx(flow, tx_id - 1);  // 0-based, moves it to the tx

Two things worth pinning down:

* **The length needs no new API**, because it is set before the move. A
  parser that resized a frame *after* attaching it would need a tx-scoped
  variant of `SCAppLayerFrameSetLengthById`, which looks ids up in the flow
  container only; that case is still ahead of us. TELNET is not an instance of
  it: it sets its frame lengths at the message end (`set_len(consumed)`,
  `telnet.rs` 203, 208, 317, 321) while the frames are still in the flow
  container, and what parks TELNET is that no transaction is ever named for
  them.
* **The tx id was off by one.** LDAP annotated its frames with `tx.id()`, the
  parser's 1-based push id, so on `main` the frame events of the first
  transaction log `tx_id: 1`. That is invisible on `main`, where the field is
  only logged, but with tx-child frames it is how the tx pass resolves the
  owning transaction, so the frames now take `tx.id() - 1`. The version
  dependency is why `tests/ldap-frames` no longer asserts `frame.tx_id`: it
  is 1-based up to 8 and 0-based from 9, and suricata-verify has no
  `max-version` to express that; the 9 behaviour is pinned in the new tests.

A message that never completes (parse error, or a gap that ends the flow) has
no tx, so its frame simply stays in the flow container and the legacy frame
pass still covers it.

The UDP request path parses first, so it could have taken the tx-known shape,
but it keeps the frame-first one on purpose: a datagram whose message does not
parse must still produce a frame (that is what `main` does, and what a
`frame:` rule matches on malformed traffic). So the frame is created before
the parse, in the flow container, and moved to the tx in the success arm; the
error and over-`ldap.max-tx` arms simply leave it there.

**UDP frames are per datagram.** A UDP frame has no stream: its offset counts
from the start of the packet it was made from. The flow container is cleared
after every UDP packet (`FramesPrune`), and the tx containers now get the same
treatment for the packet's direction - a tx outlives its datagram (LDAP keeps a
request tx open until the response arrives), and without that a later datagram
of the same direction would walk the old frame and inspect it against the new
packet's bytes: duplicated alerts, and content credited to the wrong
transaction (found in review, 2026-11-19). Pinned by
`tests/ldap-udp-frame-per-datagram` (two requests, one alert each, the second
request's content named by tx 1 only) and `tests/ldap-udp-frame-malformed` (a
datagram that fails to parse is still a frame, with no tx).

Tests:

* suricata-verify: `tests/ldap-frame-tx` (TCP: a pure frame rule, a mixed
  `ldap.request.dn` + frame rule matching through the tx pass, and a tx with
  two response frames, the second at a nonzero stream offset) and
  `tests/ldap-udp-frame-tx` (the `new_in_tx` path, 0-based ids). Both verified
  positive, and negative with the parser change stashed: every attribution
  assertion goes.

## POC: DCERPC frames (deferred attach, owner not the newest tx)

DCERPC is the second frame-first migration, and the first where the tx a frame
belongs to is *not* the one at the back of the list. The parser cuts three
frames per PDU (`dcerpc.hdr`, `dcerpc.pdu`, `dcerpc.data`) from the header it
has just read, and only then dispatches on `hdrtype`: a request creates a tx,
a response looks one up by the `call_id` in that same header, which can be any
of the calls still open. The whole PDU is already buffered when the frames are
cut (the incomplete arms return before that point), so the migration is the
deferred attach alone:

    let tx_owner_before = self.tx_id_by_call_id(call_id, dir, hdrtype);  // before the arms
    match hdrtype { ... }                                               // as today
    if let Some(id) = tx_owner { frame.attach_to_tx(flow, id) }          // hdr, pdu, data

Two details that the earlier migrations did not surface:

* **The lookup has to happen before the arms run.** `get_tx_by_call_id`
  disqualifies a tx whose `req_done`/`resp_done` flag is set, and the arms are
  what set those flags on the tx they just used. Asking afterwards would find
  nothing and quietly leave the frames flow-level.
* **DCERPC numbers its txs by id, not by position.** `AppLayerParserGetTx` for
  this parser matches `tx.id == tx_id + 1`, and `free_tx` takes completed txs
  out of the middle of the list, so the two stop agreeing as soon as a tx is
  freed. Every other migrated parser resolves a tx by its position, where
  `transactions.len() - 1` is the newest one. Here the frame has to carry
  `tx.id - 1`, which is what the lookup returns. A migration that used the
  list position would attach the frames of a pipelined connection to the wrong
  tx once a call completed and was freed - the check is silent because the
  index stays in range.

An unhandled PDU type or a parse error produces no tx, and its frames stay in
the flow container, as on `main`. DCERPC emits no standalone `frame` events,
and emitted none before this change either (measured with the parser edit
stashed); why this parser's frames escape the logger - it is not the tx move -
was not chased here. The `frame` object an alert carries does name the tx, so
that is where the pin lives.

Tests: `tests/dcerpc-frame-tx`, on the bind/request pair of
`tests/dcerpc/dcerpc-dce-iface-02`: four PDU frames, tx 0 for the bind and its
answer, tx 1 for the request and its answer, stream offsets continuing from
one to the other, and the generic `dcerpc.stream` frame asserting the flow
level (`frame.tx_id: null`) in the same run.

`tests/dcerpc-frame-tx-pipelined` is the case the id-vs-position distinction is
for: three calls, the first completed while the other two are pipelined and
answered out of order, so a tx is freed from the middle of the list before the
last frames attach. Attaching by list position instead of `tx.id - 1` fails 5 of
its checks, and only 1 of the sequential test's - the sequential capture looks
healthier than it tests, which is why both are here.

## POC: MQTT frames (deferred attach, one owner per message)

MQTT cuts three frame types - `mqtt.pdu` (the whole message), `mqtt.header` (the
fixed header: the control byte plus the 1 to 4 bytes of the remaining-length
varint) and `mqtt.data` (the rest of the message) - from four creation
sites in the parse loops. All are frame-first: the fixed header has to be parsed
to know what the message is, and that happens before `handle_msg()` decides which
transaction takes it. The migration keeps the creation order and attaches each
message's three frames once `handle_msg()` has run, so a message that no
transaction took keeps its frames in the flow container.

`handle_msg()` records the transaction it took the message with - the one it
pushed, or the existing one `get_tx_by_pkt_id()` matched - and returns it to the
parse loop as `Some(tx.tx_id - 1)`. MQTT's own way of finding that transaction
would be the packet id, but it is buried in the operation enum (one variant per
message type), so asking for it from the parse loop means duplicating that match.
An earlier shape of this POC diffed a snapshot of the transaction list around the
call instead, as SMB does; that costs an allocation and a scan per message,
which on a session with many open transactions (up to `max-tx`, 1024 by default)
measurably slower than the record-and-return version, and it left the frames of a
message that only set an event - a PUBREL past `MQTT_MAX_MSGS`, say - in the flow
container because no observable field had changed.

Two MQTT-specific details:

* **id, not position.** `mqtt_state_get_tx()` compares `tx.tx_id == tx_id + 1`
  and `free_tx()` removes from the middle of the list, so the frames carry
  `tx.tx_id - 1` (the DCERPC rule). Note that the same state also exposes
  `get_transaction_by_index()`, which is positional, and
  `get_transaction_count()`, which is `transactions.len()` - the two agree only
  while nothing is freed out of order. The C-facing resolution is the one that
  counts for frame ownership.
* **frames of a pipelined packet were aliased.** `mqtt_hdr_and_data_frames()`
  sliced the header and data out of `stream_slice.as_slice()` rather than out of
  the message being parsed, so in a packet carrying more than one message every
  message after the first got `mqtt.header` and `mqtt.data` frames covering the
  *first* message's bytes. Measured before/after on the same capture: at packet
  12 the frame log had `header` twice at offset 63 and `data` twice at 65; it now
  has 63/65 for tx 2 and 76/78 for tx 3. The consequence for detection is that a
  `frame:mqtt.data` rule counted the same payload twice, and
  `tests/mqtt-frames-xpdu` had pinned that - its counts are now split by version
  instead of flipped. The attach work makes the bug visible (the aliased frames
  would otherwise land on the wrong transaction), which is why it is fixed here.
* **the header length was assumed to be two bytes.** The same function cut
  `mqtt.header` 2 bytes long and started `mqtt.data` at offset 2, but the fixed
  header is only 2 bytes when the remaining length fits one byte: a message of
  128 bytes or more carries a longer varint, and then the header frame ended in
  the middle of it and the data frame started on its last byte and lost the
  message's last byte. Both are now derived from the message: the header is what
  the message is long minus what the varint announced, clamped to 2..5. This is
  pre-existing on `main`, and it covers most PUBLISH messages with a real
  payload; `tests/mqtt-frame-tx-long-header` pins it.

Two oddities noticed on the way and deliberately not touched:

* the two `TRUNCATED` arms of `parse_request()` call `handle_msg(flow, msg,
  true)`, i.e. they record a to-server message as a to-client transaction; the
  frames still attach by id, so ownership is unaffected, but the transaction
  direction looks wrong (pre-existing).
* a hex content at the start of an `mqtt.data` frame (`content:"|00 03 00 06|"`)
  does not match, while the same bytes as text, or the same bytes inside
  `mqtt.pdu`, do. There is nothing wrong to explain: these are MQTT v5
  UNSUBSCRIBE messages, and a property-length byte sits between the packet id
  and the topic length, so the frame really starts `00 03 00 00 06` and the
  four-byte pattern is not in it.

Verified by `tests/mqtt-frame-tx` (pcap reused from `mqtt5-unsub-userpass`): 27
message frames owned by 5 transactions with the two flow-level `stream` frames
left over, the two messages pipelined into packet 12 landing on tx 2 and tx 3
with their own offsets, each response naming the transaction of its request in
the other direction container, one mixed rule (`mqtt.unsubscribe.topic` +
`frame:mqtt.data`) and one across `mqtt.header`, plus two negative controls that
mix the keyword of one transaction with the frame of another.
`tests/mqtt-frame-tx-long-header` (crafted) adds the multi-byte remaining length:
the 3-byte header frame and the data frame that begins after it, the short
message that follows in the same packet keeping its own 2-byte header and its own
bytes, and two controls for the shapes a two-byte assumption would have cut.
As a mutation control, reverting only the parser change (leaving the buffers
registered as tx-child) fails 17 of the first test's 19 checks and 17 of the
second's 20 - including both negative controls, which is what mixing a
transaction keyword with a flow-level frame does.

MQTT's `tx_get_alstate` reports a request transaction's to-client side
complete the moment the request is parsed, so with pipelined requests a
response visit moves the to-client inspect watermark past the later
transactions before their responses arrive. The frames of such a late
response then attach to a transaction detection no longer reaches, and
an inline deploy loses alerts that a release build produces (the
SUBACK/PUBACK/UNSUBACK and PUBREL four). The attach and create paths
reopen the direction: they clear the transaction's inspected mark for
the frame's direction and pull the direction's tx watermark back to the
transaction (`AppLayerParserTxGainedFrames()`), so the next visit of the
direction inspects the new frames.
`tests/mqtt-unsuback-frame-ips` pins the case with `--simulate-ips` on
the pipelined UNSUBSCRIBE capture.
## POC: HTTP/2 frames (deferred attach, one owner per header)

HTTP/2 cuts three frames per frame header - `http2.hdr` (the 9 bytes of header),
`http2.data` (the payload) and `http2.pdu` (the two together) - at one site, in
`HTTP2State::parse_frames()`, and only then finds out which transaction the frame
belongs to: `find_or_create_tx()` takes the stream id from the header, except for
PUSH_PROMISE and CONTINUATION, where the id that matters is the one *inside* the
payload. So HTTP/2 is frame-first and takes the deferred attach, with the three
frames of a header moving to the transaction together.

Who owns what:

* **stream 0 has a transaction of its own.** A SETTINGS, PING, GOAWAY or
  WINDOW_UPDATE on stream 0 goes to a *global* transaction, which
  `create_global_tx()` pushes and marks state complete right away - so
  connection-level frames are tx-child, not flow-level: on the crafted session
  the client and server SETTINGS land on tx 0 and tx 1, and the WINDOW_UPDATE on
  tx 4.
* **one frame gets no transaction: SETTINGS with no payload.**
  `parse_frames()` moves on before resolving an owner when a SETTINGS has length
  0, which is the acknowledge. Its three frames stay in the flow container - the
  only unattributed HTTP/2 frames in the session, and its `data` frame has length
  0 and is never marked complete. A frame-only rule still alerts on them; a rule
  that also names a transaction keyword cannot, since it has no transaction to be
  the candidate of.
* **id, not position.** `free()` removes a transaction by its own id, so a
  completed stream goes out of the middle of the list and a later stream is no
  longer at the position its id suggests: the crafted session's second request is
  tx 3, and if the frames were attached by list position instead, that request's
  own header frames do not appear in the log at all and its response DATA lands
  on tx 4 - the transaction of a WINDOW_UPDATE that came later - which makes both
  mixed rules stop alerting. The frames therefore carry `tx.tx_id - 1`, the DCERPC
  and MQTT rule, and `tests/http2-frame-tx` pins the owner of every frame of the
  session so that neither the off-by-one nor the position can come back.
* **the parser annotated its own 1-based counter.** The three `set_tx()` calls
  passed `tx.tx_id`, which HTTP/2 numbers from 1 and the frame API counts from 0.
  Nothing noticed, because on `main` that field is only logged (the tx pass never
  ran for these frames, as the buffers were registered as legacy); the attach
  takes `tx.tx_id - 1`. No existing test pinned `frame.tx_id` for HTTP/2, which is
  why `tests/http2-frame-tx` does.

One detail of mixed rules first shows here, because HTTP/2 is the first migrated
parser whose request and response are frames of *different directions inside one
transaction*: the tx pass looks at the frames of the direction it is inspecting,
so a request keyword pairs with the request's frames and a response keyword with
the response's, and a request keyword with a response frame gives no alert. A
frame-only rule with a `flow:` that does not match the frame's own direction gives
none either. HTTP/1 hides this because its request and response are two
transactions; there the pairing is across the flow.

Verified by `tests/http2-frame-tx` (crafted h2c session: client preface, SETTINGS
both ways, a SETTINGS acknowledge, two requests on streams 1 and 3 each answered
with HEADERS and a DATA that ends the stream, and a WINDOW_UPDATE): 32 frame
events, 30 of them the ten header triples - one each on tx 0 and tx 1, nine on tx
2 and nine on tx 3, one triple on tx 4 and the acknowledge's three unattributed -
plus the two generic stream frames. The pins cover the owner of each, the
acknowledge's empty open data frame at stream offset 24, stream 3's request header
on tx 3 (not at position 1), two mixed rules (uri with its own request header
block, both directions), and three negatives: the other stream's bytes, a request
keyword with a response frame, and a keyword against the acknowledge. Reverting
only the parser change (leaving the buffers registered as tx-child) fails 10 of
the 21 checks.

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

## Survey notes on the parsers, migrated or not

Things found while reading the remaining candidates, plus the two RFB bugs its
migration had to fix first. None of them is anything the other migrations
depend on:

The file-transfer ownership question for NFS and SMB - which transaction owns
the frames of a chunk, the record's or the file's - is large enough to have its
own note: `file-tx-frame-ownership.md`.

* **RFB's pdu frames used to overlap instead of tiling.** All ten frame sites
  passed a running total as the length (`consumed as i64`, and `consumed +
  request.to_skip` at the ServerInit site) instead of the length of the message
  being cut, while the frame's own start is that message. When one call handles
  more than one message the frames therefore reached past their message:
  measured on `tests/rfb-parser/input.pcap`, the client's ClientInit is one byte
  at toserver offset 13 and was cut as a frame two bytes long, which ran to the
  end of the stream and one byte past it. Single-message calls were unaffected -
  the same capture's ServerInit frame (toclient offset 15, length 54) is exactly
  its message - which is why this stayed hidden. It was live for rules: a
  `frame:rfb.pdu` buffer is (pointer, length), so a rule could match bytes that
  belong to the *following* message. It is the same property the SMTP section
  above argues for - a parser's frames should cover its bytes once, no more and
  no less. Fixed in the RFB series on this branch (`rfb: give a pdu frame the
  length of its message`, with the matching `upgrade.rst` entry and the
  `tests/rfb-frame-tx` pin: the client init frame at toserver offset 13 is one
  byte, and was two before). The fix does not depend on the tx-child model and
  is main-takable on its own.
* **RFB's FailureReason message made no frame at all.** It was the one handshake
  message without one (11 sites, 10 of them framing), so an authentication
  failure could only be matched with `frame:rfb.stream`, which hands over the
  whole direction and attributes nothing. It is cut now, 4 bytes of length plus
  the reason, spanning the bytes the parser truncated away like the ServerInit
  frame does for an over-long desktop name. Pinned by
  `tests/rfb-failure-reason-frame`.
* **RFB's progress getter is direction blind.** `rfb_tx_get_alstate_progress`
  returns `complete ? 1 : 0` for both directions, and the one transaction is
  marked `complete` only on paths that end the handshake - the `Err` arms, the
  FailureReason arm and the ServerInit arm, which sets the state to `Skip`
  *before* marking it complete. The paths that stopped parsing without marking
  it (FailureReason, and an unimplemented client selection) end it as well now;
  see the RFB commits in the series. So it is not the lifecycle problem it first
  looks like; but once the
  `//todo implement RFB messages` in the `Skip` arm is filled, post-handshake
  messages would land on a transaction the in-order inspection walk has already
  moved past, which is the SSH pattern's job (stay inspectable until the flow
  ends) or a per-direction state machine's.

## The tiling invariant, measured over the corpus

"Frames tile the transaction's bytes" is the claim behind putting frames in the
transaction, so it is worth checking rather than asserting. Sweeping the migrated
parsers (112 captures, ~23k length-known frames, grouped by flow, direction and
tx, treating a `pdu`/`record`/`request` frame as the container of its `hdr`/
`data`/`line`/`body` views and requiring containment plus sibling disjointness)
leaves two flags over the whole set:

* `tests/dns-over-http2`: a "gap" in tx 9's range, which turns out to be tx 11
  and tx 12's frames - HTTP/2 multiplexes, so a per-transaction grouping
  necessarily shows holes that another transaction covers. The invariant for a
  multiplexed parser is per *connection*, not per tx; a frame-only rule does not
  care, and a mixed rule is evaluated inside its own tx anyway. Checker artifact,
  not a code finding.
* `tests/ssh-hassh-long-kexinit`: a hole in the *log*, not in the frames, and it
  is a known one. The flow's toserver stream is 66895 bytes: an oversized KEXINIT
  at 18 (declared 65537, framed end to end by `record.pdu@18+65541`), a
  well-formed KEXINIT at 65559 (declared 1316, 1320 total), and the next record at
  66879 (16 bytes, framed) - `18 + 65541 + 1320 + 16 = 66895`, so the stream is
  fully accounted for. The eve frame log shows nothing for the middle record,
  which reads exactly like a missing frame, and a first version of this note said
  just that. It is wrong: frame rules against a build off `main` alert on that
  record's `record.hdr`, `record.data` and `record.pdu` at offset 65559, so the
  frames exist and are inspected; and adding the one-line logger fix from #9446
  makes them appear in the log. What the logger cannot do is address a frame
  whose start the stream buffer has already slid past, which is #9446 itself. So
  the sweep result is an instrument artifact with a real ticket already attached,
  and the lesson is the one this section keeps teaching, in two parts. The eve
  frame log is a lossy view of the frame list, and the loss is one-way: the
  logger never invents a frame, it only drops them. So an eve-based sweep
  produces candidates and a detection rule produces facts - overlaps are
  definite, holes are questions until a `frame:` rule with `startswith` aimed at
  the middle of the range says otherwise. Measured that way, the two binaries
  agree and the three frames of the middle record tile it exactly
  (`65559 + 1320 = 66879`).

A stronger invariant than tiling, and the one that found this: *a transaction
that the parser handled must have at least one frame covering its own bytes*.
Tiling only says there is a hole; this says the hole contains a transaction.

Seven things a sweep like this can get wrong, and a rule about what a non-alert
is worth, all of them cheaper to know than to find:

* container/view nesting is not overlap (WEBSOCKET's `pdu` contains its `header`
  and `data`),
* a tunneled protocol tiles the same bytes twice on purpose (NBSS framing over
  SMB2 messages, so the 4-byte NBSS header belongs to no SMB2-level frame),
* a frame's range must be compared against the reassembled direction, not the
  right edge at some packet (see the RFB note above),
* the logger can drop a frame whose start the stream buffer has slid past
  (#9446, fixed by MR 261), which reads exactly like a missing frame,
* a *trailing* hole is frequently the parser having given up rather than a frame
  that went missing - every RFB capture with post-handshake traffic reports one
  on both binaries, because the state machine reaches `Skip` and the
  `//todo implement RFB messages` beside it is not implemented. That is a
  question about parser state, not about framing,
* and the one that makes the other five cheap: a discriminator rule means
  nothing until its anchor is confirmed. Match the same bytes against the
  direction's `stream` buffer, which spans everything the reassembly holds. If
  that alerts and the `frame:` rule does not, a frame is genuinely missing. If
  neither alerts, the offset was wrong - pcap-level arithmetic and the engine's
  reassembly disagree quite easily - and nothing has been shown either way.
* and the trap that hides all six: **an empty result is not a clean result**. A
  sweep over a run that logged no frames at all reports perfect tiling, and there
  are at least two common ways to get there by accident - a counter that greps a
  pretty-printed `"event_type": "frame"` against eve's compact output, which can
  only ever read zero, and a `--set` into a `types` list that holds bare names
  rather than mappings, which the loader drops without a word. So the tool has to
  count the records it is about to reason over and refuse to judge a file with
  none.

Three of the seven are the same failure wearing different clothes - a sweep
reports the absence of evidence as though it were the evidence of absence: the
logger dropping addressable frames, a trailing range the parser never took, and
an empty input read as a clean bill. The discriminator is identical each time:
ask something that can answer in both directions.

So the honest shape of a sweep is: overlaps are evidence, holes are candidates,
and a candidate becomes evidence only through a rule whose anchor has been
proved. Where that pipeline did work end to end is RFB's failure-reason path -
candidate hole from the sweep, confirmed by a rule that alerts on one tree and
not the other, fixed by cutting the frame that was never made.

## Follow-ups for a real (non-prototype) implementation

* **Per packet tx walk for UDP pruning.** `TxFramesPruneUdp()` walks the live
  transactions of the flow on every UDP packet that has app-layer state,
  including the protocols that never put a frame in a tx. The cleanup path
  already walks the txs per packet, so this is a constant factor rather than a
  new order, but a flow or parser-state bit set by the tx-child frame creation
  entry points (`AppLayerFrameNewInTxByAbsoluteOffset`,
  `AppLayerFrameAttachToTx`) would skip the walk for everyone else.

* **The same walk, at TCP transaction counts.** HTTP/2 is the migrated parser
  with the most live transactions per flow: up to `max-streams` open streams
  (256 by default), each owning frames. The per-packet slide, prune and
  left-edge work in `app-layer-frames.c` runs `TxFramesForEach()` over that
  list, so a flow with many concurrent streams pays up to three walks of it per
  packet, where a protocol with one or two transactions per flow does not. The
  cached-min-left-edge and skip-empty-containers ideas above help, but the scale
  differs by protocol enough to measure before promotion rather than assume the
  UDP case is the bound.

* **SMTP: `BDAT` chunks get a `command_line` frame** (pre-existing, the same on
  `main`): the data-mode exclusion in `SMTPGetLine()` and
  `SMTPProcessRequest()` tests `SMTP_COMMAND_DATA` only, so the chunk bytes that
  `SMTPPreProcessCommandBDAT()` pushes through `SMTPProcessRequest()` are cut as
  command lines. A frame rule over `smtp.command_line` therefore sees message
  content, not just commands; measured on a BDAT session, two such rules match
  the chunk bytes.
* **What an unfinished frame should report.** A frame that never completed - an
  oversized or truncated record, a file transfer cut short, a line that hit the
  parser's buffer limit - currently keeps the length from its last inspection,
  which is neither its declared extent nor the bytes that arrived. The `ssh`
  case above shows what that costs in observability: 1320 bytes of a flow that no
  frame claims. Decide once, for all parsers, what `length` and `complete` mean
  for a frame that is retired without ever finishing.
* **SMTP: command lines after a line truncated at the limit get no `frame`
  record** (pre-existing): once a line is cut at `SMTP_LINE_BUFFER_LIMIT`, the
  following command lines still alert with a `frame` object, but no `frame` event
  is written for them.

* Migrate the remaining C parser frame types and the
  Rust parsers (HTTP/2, ...) to the tx API, then retire the legacy
  container. (SMB PDU, all TLS frames, all SMTP frames, DNS PDU and
  all SIP frames are migrated; SMB NBSS/hdr/data are
  not.) SIP is the first frame-first migration, via the deferred-attach
  prototype (`AppLayerFrameAttachToTx`, see the tx-child contract section):
  the 4 tx-known parsers (ENIP, SSH, WEBSOCKET, RFB) are a simple reorder +
  `new_in_tx` swap, while the frame-first ones (LDAP, DCERPC, MQTT and HTTP/2
  done; IMAP, NFS and TELNET left) need either a strict restructure
  or the deferred attach - decide per parser. The promotion-time scope for these - which
  frame types stay flow-level at promotion and which migrate with it - is
  postponed for now (decided 2026-09-25); until they migrate, the remaining
  types stay flow-level and frame-only rules on them keep working through the
  frame pass.
* Hot-path cost of the tx-child frame bookkeeping: `AppLayerFramesGetLeftEdge()`
  and `AppLayerFlowHasTxFrames()` (prune/slide path) and the `frame` eve-log
  condition each iterate the flow's txs per packet/direction, where main read
  one counter and one container. For keep-alive HTTP or SMB with many live
  txs this is a new O(ntx)/packet cost. Record it in profiling before
  promotion; the suggested mitigation is a per-flow, per-direction count of
  tx containers holding frames (skip the walk when 0) plus a cached min left
  edge.
* Decide the model for protocols where frames and txs are not 1:1 (TLS
  records vs handshake txs; HTTP/2 frames vs request/response txs).
* Revisit the "no mixing frame and non-frame keywords" restriction
  (`SigValidateCheckBuffers`) now that frame inspection runs inside the tx
  pass.
* Replace `Frame::inspect_progress` bookkeeping with tx progress where
  possible.
* The tx-child frame API is exposed to Rust through the generated bindings
  (`rust/sys/src/sys.rs`); regenerate with `make -C rust update-bindings`
  when the structs change (verified no-op at 2026-09-28, see the FFI / Rust
  section).
* Mixed rules whose only fast pattern is in a frame buffer: reject at
  load time instead of extending the fix (decided 2026-09-25: limit rules
  to what can be safely loaded, error out on the rest for now). Plain
  payload content plus a frame buffer is already rejected at parse time
  ("can't mix pure content and frame inspection"). The remaining dead
  shape - a fast pattern in a frame buffer plus a non-frame part that
  carries no content term (app keywords all require content, but the
  app-layer-state keyword - hook form and <state buffer form - and the
  protocol:hook header syntax create a non-frame part without content, as
  does an explicit fast_pattern on the frame content) - is rejected by
  SigValidateMixedFrameMpm, but only where the rule really has no way to be
  inspected: a rule with a non-negated MPM in a frame buffer plus a regular
  app buffer is skipped by the frame pass (it inspects no rule with an app
  chain) and the tx non-prefilter builder skips rules with a MPM; a rule
  whose only non-frame part is an app-layer hook keeps being inspected by
  the frame pass, so over a frame buffer still living in the flow container
  it matches exactly as it does without the model and must load: main's
  tests/firewall/ruletype-firewall-imap-fetch-streaming
  (`accept:hook imap:response_in_progress ... frame:imap.pdu; content:...`)
  is that rule, and the unqualified rejection made its sid 1 and sid 3 fail
  to load (found by the rebase onto current main, 2026-12-04). The same
  rejection was too broad for hook rules over frames the transaction owns:
  the firewall hook form is still inspected on tx visits while the hook
  state is current, and firewall traffic keeps visiting the tx (main's
  tests/firewall/firewall-frames-both-directions,
  `accept:hook ssh:request_started ... frame:ssh.record.pdu`, found by the
  rebase onto main `3b001617` 2026-12-17: both its directions alert under
  the model) - SigValidateMixedFrameMpm exempts firewall hook rules. The
  app-layer-state form over a tx-child response buffer does stay dead - by
  the time the response frames exist the request-side state is past - and
  remains rejected. Frame-only
  rules with a frame-buffer fast pattern (the frame pass inspects them) and
  mixed rules without an MPM (tx non-prefilter candidate) still load.
* Make the id-based frame APIs (`*ById`) look up tx-child frames (tx
  containers), or replace the SMB anomaly-direction `add_event` call
  sites with a direct (non-id) variant. (Postponed 2026-09-25: the SMB
  sites this branch added are a behavioural regression - their per-frame
  events are dropped; revisit at the parser migration / pre-promotion.)
* Close the attribution gap for responses that create a new tx (diff the
  created-tx set on the response side too). (Listed as a known issue for
  now, 2026-09-25: such PDU frames stay in the legacy container, are
  still detected by the frame pass, and simply lack the tx attribution.)
* The generic `<proto>.stream` frame (decided 2026-09-25: stays in its
  own lane): it keeps the flow-level container (no tx owner - the
  framework creates it per direction on first parse, it outlives every
  tx), frame-pass-only inspection, and no mixing with tx-based logic or
  tx-owned frames. The load-time enforcement is the tx-frames buffer
  whitelist (`DetectFrameTxFramesBuffers`): a `*.stream` buffer is never
  added to it, so a mixed rule on a stream buffer loads with the "can
  never match" warning, and a stream-frame MPM can not make a mixed rule
  a frame-pass-only candidate (see the fast-pattern rejection above).
  Wiring its detection like the implicit raw-content stream inspection
  (`StreamReassembleRaw` data path, stream-level completeness) is parked
  as an optional data-path improvement, not a requirement.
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
  change to the tx engine loop. (Decided 2026-09-25: the integrated
  design is the promotion target; the rework lands on a new set of
  branches (a follow-up MR series after this one), not in this MR - this
  MR ships the verified separate-pass design as the base for the rework.)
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
  still live in the legacy container (smb*.hdr, http1.stream): they are accepted today but can never
  match (the SV tests pin this as a negative). (Done 2026-09-21: the load
  emits a per-buffer warning - `frame buffer %s is not created in the
  transaction's frame container, the frame part of a rule mixing frame
  and app-layer keywords can never match it` - using the registered
  buffer names; the rule still loads, the frame-only rules on the same
  type are unaffected, and the `smb1-frame-mix` negative pin remains
  valid.)
* IPS-timing behaviors observed in the frame tests, identical on main
  (not model regressions; recorded here so a future pass can fix them
  at the source): pipe-only `smb_named_pipe` rules alert with `-k none`
  but not with `--simulate-ips` (the `smb1-frame-mix` sid 2 case: the
  request-side named pipe state is gone by the first response-side tx
  visit), and frame-only rules that match a still-open frame are
  re-inspected on every revisit of the tx in IPS mode (the
  `smtp-frame-mix` sid 3 case: 5 alerts on one data frame). Both are
  the re-inspect-from-frame-start revisit story of this list, seen
  through IPS packet timings rather than through a mixed rule.
* IPS-timing survey of this branch's frame tests (2026-12-18 review,
  per-sid counts IDS versus `--simulate-ips`): `dcerpc-frame-tx` sid 11
  (2/6), `http-frame-slide` sids 200/201 (1/2, 1/3),
  `ldap-udp-frame-malformed` sid 10 (3/1) and `smtp-frame-mix` sid 3
  (2/5) count the same on main; `smb1-frame-mix` sid 2 (1/0) is already
  the item above; `enip-frame-tx` sid 11 (2/1) loses the to-server
  alert because `enip.product_name` only exists once the response is
  parsed, and `rfb-failure-reason-frame-long` sid 2 (1/3) - neither
  traceable to a mechanism yet, and not comparable to main (the frame
  or rule is new here).
