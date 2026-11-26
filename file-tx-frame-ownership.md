# File transfers and frame ownership: NFS and SMB

Part of the frames-as-tx-children prototype (see `frame-tx-prototype.md` for the
model itself). This note covers one open design question: **when a file transfer
spans many protocol records, which transaction should own the frames of a
record?**

Status: design discussion, **nothing here is implemented**. Facts, line numbers
and measurements are from `1485e4746`, plus a review pass on the first draft of
this note that corrected three of its premises (noted where it matters). Where
something is inferred rather than verified it says so.

## 1. The goal, and the constraint it imposes

The point of the tx-child model is to write one rule that mixes a frame with
other per-transaction detection, e.g.

    alert nfs any any -> any any (file.name; content:"secret"; \
        frame:nfs.nfs.pdu; content:"XYZ";)

Bulk file transfers are the traffic where that is most useful and where the
model is currently least settled. The constraint that decides the design is
narrow:

> a rule's frame part is evaluated against the transaction whose regular part
> just matched (`DetectRunTxFramePart()`), so **the frame must live on the
> transaction that carries the keywords the rule uses**.

Two secondary effects matter when a container holds many records' frames:

* inspection scheduling: `GetDetectTx()` (`src/detect.c`) hands detection a
  transaction only if it was `updated` in this packet's direction (or has not
  reached its end state), so a transaction that is never marked updated is never
  inspected - and its frames, for mixed rules, are never visited;
* scan cost: the frame part walks every targeted frame of the container on every
  visit (`DetectRunTxFramePart()`). Containers are pruned after detection and
  output on every app-updated packet (`FramesPrune()` in
  `src/flow-worker.c`), so a container is bounded by the stream's unacked /
  unreassembled window, not by the length of the transfer - but the scan is
  still proportional to how many records fit in that window.

## 2. Vocabulary

* **record** - one protocol message (an SMB2 READ response, an NFS RPC reply).
* **call/reply unit** - the record pair that makes one operation: SMB2 matched
  by MessageId (and AsyncId when async), NFS by XID. This is the protocol-level
  "small unit".
* **file tx** - the transaction that represents the file and owns the transfer;
  it carries the file tracker and is the only transaction that can answer the
  file keywords.
* **frame** - a message's bytes: a stream offset and a length inside one record,
  owned by exactly one transaction or by the flow container.

The central fact of this note: **for file-transfer records, neither parser has
a small unit as a transaction.** SMB never creates one for READ/WRITE
(`*_create_new_tx()` returns false for exactly those commands). NFS explicitly
excludes READ/WRITE/COMMIT from transaction creation and handles them on the file
transaction instead. So the choice is not "small unit or file tx" - it is "file
tx, or invent the small unit".

## 3. What the code does today

### SMB

* Non-file commands get one transaction per command; the request creates it and
  the response completes it through the generic-tx cache, keyed by the SMB
  header (`smb2_read_response_record_generic()`, `smb2_write_request_record()`).
* File-transfer commands get **no transaction per record**:
  `smb2_create_new_tx()` (`rust/src/smb/smb2.rs`) returns false for READ,
  WRITE, GET_INFO and SET_INFO, and `smb1_create_new_tx()`
  (`rust/src/smb/smb1.rs`) for READ_ANDX, WRITE_ANDX, TRANS and TRANS2.
* The call state a transaction would normally hold lives in a flow-level LRU:
  a READ request stores guid + offset in `SMBState::read_offset_cache`
  (`rust/src/smb/smb.rs`), keyed by the record header, for the response to pick
  up.
* The file gets **one transaction**, created on the first READ response or WRITE
  request touching it (`new_file_tx()`, `rust/src/smb/files.rs`) and reused for
  every later chunk (`get_file_tx_by_fuid_with_open_file()`). Its
  `file_tracker.tx_id` is `tx.id - 1`.
* Frames for file-transfer records are attributed by diffing a snapshot of
  `(id, request_done, response_done)` around the record function
  (`SMBState::frame_tx_id_from_diff()`). The diff can only see a **new**
  transaction (on the request) or one that just got `response_done` set (on the
  response). A chunk that extends an already-open file tx is neither, so its
  frames stay in the flow container. Measured on `filestore-filecontainer-smb`:
  the tx-owned PDUs are the generic records (TRANS, NT_CREATE, CLOSE);
  READ/WRITE chunk PDUs are flow-owned.

### NFS

* **Non-file procedures** get one call transaction per RPC record, created on
  the request and completed by the reply (`mark_response_tx_done()`); they are
  keyed by XID in `NFSState::requestmap`.
* **File-transfer procedures** (READ, WRITE, COMMIT in v3) create **no call
  transaction** - the request path excludes them
  (`rust/src/nfs/nfs3.rs`), with the comment "read handled in file tx at reply".
  A READ request instead finds or creates the **file** transaction
  (`get_file_tx_by_handle()` / `new_file_tx(..., ToClient)`), and the WRITE
  request does the same in the ToServer direction.
* The file transaction is reused while the handle matches and the file is open
  (`get_file_tx_by_handle()`). A closed file transaction is not reused: the
  next chunk creates a new one, so one transfer can spread over several file
  transactions.
* The READ reply skips `mark_response_tx_done()` because there is no call
  transaction to complete: `get_tx_by_xid()` deliberately only matches
  non-file transactions (`rust/src/nfs/nfs.rs`). This is not a lifetime
  mechanism. The state field `tc_chunk_fh` exists for a narrower reason: the XID
  map is bounded and may evict the READ's entry while its reply is still being
  delivered, so the chunk's handle is kept outside it. If the entry is evicted
  before the reply starts, the field does not help either - the reply takes the
  unknown-XID path.

### File keywords are answered only by the file transaction

Both parsers answer the file-keyword accessor from the file transaction's type
data only: `smb_gettxfiles()` (`rust/src/smb/files.rs`) and
`nfs_gettxfiles()` (`rust/src/nfs/nfs.rs`) return `tdf.file_tracker.file` when
the transaction carries `FILE` type data, and an empty result otherwise.
`file.*` keywords are registered both as sticky buffers and as file handlers
(`DetectFilenameSetupSticky()` in `src/detect-filename.c` sets
`FILE_SIG_NEED_FILE | FILE_SIG_NEED_FILENAME`, and the handler is in
`filehandler_table`), so they match on the file transaction.

## 4. Why that matters, concretely

Take the rule at the top of this note. Against today's code:

* the **file transaction is the only transaction** for a READ or WRITE record in
  both parsers, and it is the one marked updated on the reply, so it is the one
  detection inspects and the one whose container the frame part searches;
* today that container holds no frames for bulk records (NFS frames are still
  cut in the flow container; SMB's chunk frames are flow-owned by construction),
  so the rule loads but can never match. That is what the frame migration
  changes;
* the rule *loads*: `file.name` provides a content buffer, so the fast pattern
  is not in the frame buffer and the mixed-rule validator
  (`SigValidateMixedFrameMpm()`, `src/detect-parse.c`) accepts it. What does not
  load is a rule whose only non-frame part is an integer keyword:
  `nfs_procedure:6; frame:nfs.nfs.pdu; content:"XYZ";` is rejected with "a rule
  with a fast pattern in frame buffer nfs.nfs.pdu can not have a non-frame
  part" (verified on this build). For SMB, the same applies to `smb.*` buffers
  only insofar as they carry content; the record-level keywords are filled from
  state the parser stores on the create/connect transactions.

## 5. Model 1 - one transaction per file, frames on it

The file transaction owns the frames of every record in its transfer. For SMB
this needs the attribution fixed (use the file transaction the record already
resolved, `get_file_tx_by_fuid*()`, instead of the diff). For NFS the chunk
frames move from the flow container to the file transaction.

* Rule shapes that work: file-level keyword + frame (`file.name` + `frame:`),
  because both live on the file transaction. This is the rule shape that
  motivates the work, and it is the one that works today with the least
  machinery.
* `frame.tx_id` names the transfer, not the record; an alert says "somewhere in
  this transfer". The frame's own `stream_offset` still localises the bytes.
* Container size is bounded by the unacked window, not by the transfer
  (`FramesPrune()` on every app-updated packet; housekeeping only visits
  transactions that opened files, `AppLayerParserHasFilesInDir()`), so memory is
  bounded - except for a frame with an unknown length (`len < 0`), which is
  never pruned before EOF (`FrameIsDone()`). The cost is that the frame part
  scans every frame of the window on every visit, i.e. proportional to how many
  chunks fit in the window, per mixed rule.
* A transfer whose file transaction closes and reopens (a long or interrupted
  read) splits its frames over several transactions.
* No new transactions, no change to the parsers' transaction-count behaviour, no
  change to file logging.

## 6. Model 2 - one transaction per record, frames on it

The call/reply unit owns its own frames - which means **creating that
transaction first**, in both parsers, because neither has one for these
commands today:

* SMB: make `smb2_create_new_tx()`/`smb1_create_new_tx()` true for the file
  commands, let the request create the transaction and the response complete it
  by MessageId, and retire `read_offset_cache` and `frame_tx_id_from_diff()`
  along the way.
* NFS: remove the READ/WRITE/COMMIT exclusion in the request path and let those
  procedures create a call transaction like any other; it should complete when
  its chunk completes (`response_done` on the reply), not be left open with only
  `updated_tc` set. The file transaction stays as the file owner.

Two things are needed beyond moving the frames:

1. **The record transaction must be inspectable.** With a per-record transaction
   created on the request and completed on the reply, the existing mechanism
   does this; no `updated_*` special case is needed.
2. **`file.*` must be answerable from the record transaction.** The file itself
   should stay owned by the file transaction (that is what `file_tracker` and
   the file log are keyed on). The contained way is to let the record
   transaction answer the file accessor by looking up the owning file
   transaction - `smb_gettxfiles()`/`nfs_gettxfiles()` already dispatch per
   transaction type, so this becomes a lookup (by guid / handle) that returns
   the file transaction's container.

On the output and prune side this is safe: file logging through a transaction is
gated on `txd->files_opened > txd->files_logged` (`src/output-tx.c`), and
housekeeping only visits transactions that opened files
(`AppLayerParserHasFilesInDir()`), so a record transaction that merely
references the file transaction's container does not produce a second file
record.

The cost is on the detection side, and it is two separate costs:

* **every `file.*` rule changes, not only mixed ones.** Detection state is per
  transaction, so a plain `file.name; content:"secret";` rule also matches on
  each record transaction: its alerts go from once per file to once per chunk.
  That is a user-visible behaviour change for rules that have nothing to do with
  frames.
* **`file.data` progress is shared per `File`.** The data-inspection offset
  lives on the `File` (`content_inspected` in `src/detect-file-data.c`), so
  inspecting the file through a record transaction advances the offset the file
  transaction's own visit starts from - and a pattern can be missed there. Two
  transactions inspecting the same file's bytes is not a neutral operation.

With that, the rule at the top of this note matches on the *chunk*: file keyword
from the shared file, frame from this record, `frame.tx_id` naming the record.
Container size is the number of frames of one record (~6), so the scan is
bounded per visit.

Costs: one additional transaction per file-transfer record, in both parsers.
SMB refuses to create a transaction once the list is at `SMB_MAX_TX` (1024) and
sets `TooManyTransactions` (`rust/src/smb/smb.rs`), so doubling transaction
counts on bulk traffic is a hard-cap question, not just a memory question. NFS
evicts one incomplete transaction per `new_tx()` once the list exceeds 1024 and
closes its file tracker. Under Model 2 the record transactions are short-lived
because they complete with their chunk, not because of that eviction - but
existing pins that count transactions (`issue-9192`,
`nfs-tx-eviction-file-release`) will still move. The per-packet cost of
`TxFramesForEach()`, which walks every transaction of the flow, also grows with
the number of live record transactions.

## 7. Side by side

| | Model 1 (file tx) | Model 2 (record tx) |
|---|---|---|
| frame owner | file transaction | call/reply transaction (new) |
| `frame.tx_id` means | the transfer | the record |
| file keyword + frame | works today | works via the accessor delegation |
| `nfs_procedure` + frame | not expressible (integer-only buffer, rejected at load) | still not expressible (no content buffer) |
| container size | bounded by the unacked window | ~6 frames |
| mixed-rule scan cost | O(frames in window) per visit | O(record) per visit |
| transactions per chunk | 1 (SMB: 1 file tx, created on first chunk) | 2 |
| transfer spanning several file txs | frames split across them | unaffected |
| file logging | unchanged | unchanged (gated on `files_opened`/`files_logged`) |
| plain `file.*` rules | one match per file | one match per record - alerts multiply |
| `file.data` progress | per file transaction | shared `File` offset, so a record visit can consume the file transaction's window |
| parser change | SMB: use the resolved file tx for the frame id; NFS: move frame sites | both: create a transaction per file record, retire the LRU, add the accessor delegation |
| existing test impact | small | transaction counts and ids move; SMB cap pressure |

## 8. Open questions

1. **SMB keyword state.** Should a record transaction expose the create/connect
   state (`smb.share`, `smb_named_pipe`, tree/file names) by lookup as well, or
   is `file.*` enough for the rules we want? Copying state into every record
   transaction would multiply memory on bulk transfers.
2. **The unacked window in practice.** The container is bounded by the window,
   but how many frames that is on a fast local transfer is unmeasured; it is the
   number that decides whether Model 1's per-visit scan is acceptable.
3. **UDP.** NFS over UDP still pairs call and reply by XID across datagrams, but
   a frame's bytes are the datagram's payload, so the frame's lifetime is the
   datagram even when the transaction outlives it (see the UDP lifetime note in
   `frame-tx-prototype.md`). Either model has to be checked against it.

## 9. What to measure before choosing

* frames per file-transaction container, maximum and mean, on a large SMB read
  and a large NFS read - the window bound, measured rather than assumed. A first
  data point from review: on 2.7 MB SMB transfers the peak is 13 frames per
  container (mean 5.9), and NFSv3 bulk reads stay at 6-7 frames flat from 200 to
  1500 chunks. That is the Model 1 scan width in practice;
* time in the mixed-rule frame part for a `file.name` + `frame:` rule on such a
  capture, under Model 1;
* if Model 2 is pursued: SMB transaction counts against the 1024 cap and peak
  memory on a bulk transfer, and whether the NFS eviction behaviour still holds.

## 10. Recommendation

**Model 1 for both parsers, with the SMB attribution fix as the concrete next
step.** The first draft of this note recommended Model 2 for NFS on the
assumption that NFS already had a per-record transaction for READ; it does not
(the request path excludes READ/WRITE/COMMIT and handles them on the file
transaction), so Model 2 would mean inventing transactions in *both* parsers,
and its main cost argument - an unbounded container - does not hold either,
because pruning bounds it by the unacked window.

What that leaves:

* Model 1 needs no new transactions, works with the rule shape that motivates
  the work (`file.*` + `frame:`), and is a small change in both parsers: SMB
  must stop using the diff and attach the record's frames to the file
  transaction the record already resolved; NFS must move its chunk frames from
  the flow container to the file transaction.
* Model 2 stays on the table only if the measurement in section 9 shows the
  per-visit scan over a window's worth of frames to be a problem. Then it is a
  deliberate parser restructure in both protocols, and the accessor delegation
  is the piece that makes it usable for file keywords.

The thing that should not be done is a per-protocol convenience decision: the
two parsers have the same protocol shape and now the same transaction shape for
file records (one file transaction, no record transaction), so they should get
the same answer.
