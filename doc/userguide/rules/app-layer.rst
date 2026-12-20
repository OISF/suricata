Generic App Layer Keywords
==========================

.. _rule-keyword-app-layer-protocol:

app-layer-protocol
------------------

Match on the detected app-layer protocol.

Syntax::

    app-layer-protocol:[!]<protocol>[,<qualifier>]...;
    app-layer-protocol:[!]<proto1>|<proto2>[|...|<protoN>][,<qualifier>]...;

Each ``<qualifier>`` is either a ``<mode>`` (at most one, see below) or the
``exact`` option, in any order.

Examples::

    app-layer-protocol:ssh;
    app-layer-protocol:!tls;
    app-layer-protocol:failed;
    app-layer-protocol:!http,final;
    app-layer-protocol:http,to_server; app-layer-protocol:tls,to_client;
    app-layer-protocol:http2,final; app-layer-protocol:http1,original;
    app-layer-protocol:unknown;
    app-layer-protocol:unknown|tls;
    app-layer-protocol:unknown|tls|http;
    app-layer-protocol:!tls|http;
    app-layer-protocol:tls|http,either;
    app-layer-protocol:dns,exact;
    app-layer-protocol:tls|dns,either,exact;

A special value 'failed' can be used for matching on flows in which
protocol detection failed. This can happen if Suricata doesn't know
the protocol or when certain 'bail out' conditions happen.

A special value 'unknown' can be used to match on a protocol being
not yet known. It can not be negated.

The different modes are
* direction : protocol recognized on the direction of the current packet
* to_server : protocol recognized in the direction to server
* to_client : protocol recognized in the direction to client
* either : tries to match protocols found on both directions
* final : final protocol chosen by Suricata for parsing
* original : original protocol (in case of protocol change)

By default, (if no mode is specified), the mode is ``direction``.

.. note:: when negation is used, like ``!http``, it will not match on the
   "unknown" state in the flow.

Protocol equivalences and the ``exact`` option
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

By default a value matches its related protocols as well as itself. For
example ``http`` matches ``http1`` and ``http2``, ``dns`` also matches
``doh2`` (DNS over HTTP/2), and ``dcerpc`` also matches ``smb``. This is the
long-standing behaviour and keeps existing rules working.

Add the ``exact`` qualifier to match strictly, with no equivalences: the
flow's protocol must equal the configured value exactly. ``exact`` applies to
all values in the list and can be combined with a mode::

    app-layer-protocol:dns,exact;          # matches dns only, not doh2
    app-layer-protocol:tls|dns,either,exact;

Because ``exact`` disables all equivalences, the generic ``http`` value is not
expanded to ``http1``/``http2`` either. A flow is never classified as the
generic ``http``, so ``app-layer-protocol:http,exact`` can never match and is
rejected at rule load; use ``http1`` or ``http2`` instead.

Here is an example of a rule matching non-http traffic on port 80:

.. container:: example-rule

    alert tcp any any -> any 80 (msg:"non-HTTP traffic over HTTP standard port"; flow:to_server; app-layer-protocol:!http,final; sid:1; )

Multi-value form
~~~~~~~~~~~~~~~~

The ``app-layer-protocol`` keyword also accepts a pipe-separated (``|``) list
of protocol values. A rule matches when the flow's resolved application-layer
protocol equals **any** value in the list (logical OR).

Syntax::

    app-layer-protocol:[!]<proto1>|<proto2>[|...|<protoN>](,<mode>);

Using ``|`` for the list keeps the optional trailing ``,<mode>`` qualifier
unambiguous, so the single-value ``<protocol>,<mode>`` form is unchanged.

Examples::

    app-layer-protocol:unknown|tls;
    app-layer-protocol:unknown|tls|http;
    app-layer-protocol:tls|http,either;
    app-layer-protocol:!tls|http;

The ``unknown|<proto>`` detection-window idiom
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

When Suricata has not yet classified a flow's protocol (the "detection
window"), the flow's app-layer protocol is ``unknown``. Once protocol
detection completes, the protocol transitions to its classified value
(e.g., ``tls``, ``http``). Including ``unknown`` in a multi-value list
allows a single rule to cover both the detection window and the confirmed
protocol::

    app-layer-protocol:unknown|tls;

This rule matches during the detection window (while the protocol is still
``unknown``) **and** after classification (when the protocol is ``tls``).
If the flow is classified to a protocol not in the list (e.g., ``http``),
the rule stops matching once the protocol is classified; in firewall mode the
flow is then handled by the default policy if no other rule accepts it.

Negated multi-value (NOR semantics)
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

When the multi-value form is negated with ``!``, it implements NOR semantics
across the entire list: the rule matches when the resolved application-layer
protocol is **known** AND matches **none** of the listed values.

Example::

    app-layer-protocol:!tls|http;

This matches when the flow's protocol is known and is neither ``tls`` nor
``http`` (e.g., it matches ``dns``, ``ssh``, ``smtp``, etc.).

.. note:: Negated multi-value rules do not match during the detection window
   (when the protocol is still ``unknown``). This prevents false positives
   before protocol classification is complete.

.. note:: The value ``unknown`` cannot appear in a negated list. The parser
   rejects ``!unknown`` and ``!unknown|tls`` at rule-load time.

.. _proto-detect-bail-out:

Bail out conditions
~~~~~~~~~~~~~~~~~~~

Protocol detection gives up in several cases:

* both sides are inspected and no match was found
* side A detection failed, side B has no traffic at all (e.g. FTP data channel)
* side A detection failed, side B has so little data detection is inconclusive

In these last 2 cases the ``app-layer-event:applayer_proto_detection_skipped``
is set.


app-layer-event
---------------

Match on events generated by the App Layer Parsers, the protocol detection
engine, or the file decoder.

Syntax::

  app-layer-event:<event name>;
  app-layer-event:file.<event name>;

Examples::

    app-layer-event:applayer_mismatch_protocol_both_directions;
    app-layer-event:http.gzip_decompression_failed;
    app-layer-event:file.Z_DATA_ERROR;

Protocol Detection
~~~~~~~~~~~~~~~~~~

applayer_mismatch_protocol_both_directions
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

The toserver and toclient directions have different protocols. For example a
client talking HTTP to a SSH server.

applayer_wrong_direction_first_data
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

Some protocol implementations in Suricata have a requirement with regards to
the first data direction. The HTTP parser is an example of this.

https://redmine.openinfosecfoundation.org/issues/993

applayer_detect_protocol_only_one_direction
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

Protocol detection only succeeded in one direction. For FTP and SMTP this is
expected.

applayer_proto_detection_skipped
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

Protocol detection was skipped because of :ref:`proto-detect-bail-out`.

File Decoder Events
~~~~~~~~~~~~~~~~~~~

The file decoder raises events using the ``file.`` prefix when it fails to
decompress a Flash (SWF) file in an HTTP/1 response body. Decompression only
runs when ``swf-decompression`` is enabled in the libhtp configuration and a
rule inspects the response with :ref:`file.data`. A rule matches the event
on the HTTP transaction that carried the file. The events also appear in EVE
output as anomaly events.

A rule with a ``file.`` event only matches HTTP/1 responses. It fails to load
if it also uses a request keyword such as ``http.uri``, or another protocol.

To make these rules match reliably, load at least one rule whose fast pattern
is a ``content`` match on ``file.data``. Without one, the event can be logged
while the ``app-layer-event`` rule doesn't alert. A single rule that uses both
keywords also needs its fast pattern on ``file.data``.

file.NO_MEMORY
^^^^^^^^^^^^^^

Memory allocation failed during file decompression.

file.INVALID_SWF_LENGTH
^^^^^^^^^^^^^^^^^^^^^^^

The SWF file is not longer than its header (8 bytes for zlib, 17 bytes for LZMA).

file.INVALID_SWF_VERSION
^^^^^^^^^^^^^^^^^^^^^^^^

The SWF version is too low for the compression used: zlib needs version 6 or later,
LZMA needs version 13 or later.

file.Z_DATA_ERROR
^^^^^^^^^^^^^^^^^

zlib decompression of the SWF body reported a data error.

file.Z_STREAM_ERROR
^^^^^^^^^^^^^^^^^^^

Not currently raised. zlib decompression reported a stream error.

file.Z_BUF_ERROR
^^^^^^^^^^^^^^^^

Not currently raised. A truncated zlib file is inspected up to the point where
it ends.

file.Z_UNKNOWN_ERROR
^^^^^^^^^^^^^^^^^^^^

zlib decompression failed with another error, such as a request for a preset
dictionary.

file.LZMA_IO_ERROR
^^^^^^^^^^^^^^^^^^

The LZMA data could not be decoded, for example because it is corrupt, its
properties are invalid, or decoding it needs more than 50 MB of memory.

file.LZMA_HEADER_TOO_SHORT_ERROR
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

Not currently raised. A file of less than 22 bytes raises
``file.INVALID_SWF_LENGTH`` or ``file.LZMA_DECODER_ERROR``.

file.LZMA_DECODER_ERROR
^^^^^^^^^^^^^^^^^^^^^^^

The file ends too soon after its 17-byte header for LZMA decompression to
start.

file.LZMA_MEMLIMIT_ERROR
^^^^^^^^^^^^^^^^^^^^^^^^

Not currently raised. Exceeding the memory limit raises
``file.LZMA_IO_ERROR``.

file.LZMA_XZ_ERROR
^^^^^^^^^^^^^^^^^^

Not currently raised. SWF files don't use the XZ format.

file.LZMA_UNKNOWN_ERROR
^^^^^^^^^^^^^^^^^^^^^^^

Not currently raised. LZMA decompression failed with an unrecognized error.

.. _rule-keyword-detect-event:

detect-event
------------

Match on events raised by the detect engine itself. A rule matches an event
only on the transaction Suricata was inspecting when the event was raised, so
these rules need traffic that an application-layer parser handles, such as
HTTP or DNS.

Syntax::

  detect-event:<event name>;

Examples::

    detect-event:TOO_MANY_BUFFERS;
    detect-event:POST_MATCH_QUEUE_FAILED;

Event names are case-insensitive.

The events also appear in EVE output as anomaly events, with a ``detect.``
prefix that the keyword doesn't accept: EVE logs ``detect.TOO_MANY_BUFFERS``
for ``detect-event:TOO_MANY_BUFFERS``. An event can be logged without a
``detect-event`` rule matching it, so use the anomaly events to find every
occurrence.

TOO_MANY_BUFFERS
~~~~~~~~~~~~~~~~

A transaction had more than 1024 buffers of one type, for example more than
1024 files, and the buffers past that limit were not inspected.

POST_MATCH_QUEUE_FAILED
~~~~~~~~~~~~~~~~~~~~~~~

Suricata could not allocate memory to recheck the rules that check a flowbit
after another rule set it, so those rules may not have been checked for this
packet.

.. _app-layer-state:

app-layer-state
---------------

Match on the detected app-layer protocol transaction state. ``<`` and
``>`` are strict comparisons against the current per-direction
transaction progress.

Syntax::

    app-layer-state:[<>]<state>;

Examples::

    app-layer-state:request_headers;
    app-layer-state:>request_body;

A comparison that can never hold is rejected at rule load:

* ``>`` with a state at or beyond the protocol's completion state;
* ``<`` with the protocol's first state (progress 0).

.. note:: The keyword only resolves on protocols whose parser registers a
   top-level state table (``get_state_id_by_name``). The ``http2`` and
   ``doh2`` parsers do not, so ``app-layer-state`` cannot be used on them.
