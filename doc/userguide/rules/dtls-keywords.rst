DTLS Keywords
=============

Suricata parses DTLS (the Datagram variant of TLS) handshakes, including the
fragmented handshake messages used over lossy links: messages are reassembled
from fragments before parsing, retransmissions are recognised by their bytes
and delivered once, and a message that only looks like a retransmission is
delivered and flagged (``dtls.conflicting_retransmission``). DTLS versions:
1.0, 1.2 and 1.3; DTLS 1.3 is detected via the ``supported_versions``
extension while its record layer carries the DTLS 1.2 value (RFC 9147), and
early DTLS 1.0 drafts (OpenSSL before 0.9.8f) used the pre-standard record
version 0x0100, reported as "DTLS 1.0 draft". Records of an epoch already in
progress carry protected payloads and are not parsed; connection-id records
cannot be framed without the negotiated length and are skipped. DTLS is
tracked over UDP and the parser is enabled with
'app-layer.protocols.dtls.enabled' in the Suricata config file. The ports on
which DTLS is looked for are configured with
'app-layer.protocols.dtls.detection-ports'; the default is 5060 and 5061.

The reassembly limits below matter to anyone writing DTLS rules, because a
hello that never completes logs no ``client_hello`` event: the contract this
parser keeps is that a message lost to those limits never leaves the queue
in silence, and a message that disagrees with what the same handshake number
has already delivered is delivered and flagged rather than suppressed.

dtls.version
------------

Sticky buffer for the DTLS version, as the two bytes of the protocol version.
The version is the one negotiated or advertised by the peer of the record: a
DTLS 1.3 ClientHello carries the DTLS 1.2 value in its record layer, so the
version is taken from the ``supported_versions`` extension when present.

Values:

- ``0xfe 0xff``: DTLS 1.0
- ``0xfe 0xfd``: DTLS 1.2, and the record layer of DTLS 1.3
- ``0xfe 0xfc``: DTLS 1.3
- ``0x01 0x00``: early DTLS 1.0 drafts (OpenSSL before 0.9.8f)

Examples::

  alert dtls any any -> any any (msg:"DTLS 1.2"; \
    dtls.version; content:"|fe fd|"; sid:1;)

  alert dtls any any -> any any (msg:"DTLS pre-standard version"; \
    dtls.version; content:"|01 00|"; sid:2;)

dtls.sni
--------

Sticky buffer for the Server Name Indication of a DTLS ClientHello.

Examples::

  alert dtls any any -> any any (msg:"DTLS SNI"; \
    dtls.sni; content:"dtls.example.com"; sid:3;)

dtls.ja4
--------

Sticky buffer for the JA4 fingerprint of a DTLS ClientHello, in the
``JA4_a_b_c`` form. The value is only set on client hellos; other DTLS
transactions do not populate the buffer.

The version code follows the JA4 reference implementations: when the
hello carries supported_versions, the numerically highest value is used,
so a hello offering both DTLS 1.3 and 1.2 gets the DTLS 1.2 code.

JA4 support can be disabled at compile time; rules can use the
``requires: feature ja4;`` keyword to skip where it is not built in.

Example::

  alert dtls any any -> any any (msg:"DTLS JA4"; \
    dtls.ja4; content:"dd2d0908de_01c3c29c993b_4047f81a2e58"; sid:4;)

.. _dtls-ja3:

dtls.ja3
--------

Sticky buffer for the JA3 string of a DTLS ClientHello, the same
``version,ciphers,extensions,elliptic_curves,ec_point_formats`` form
the TLS ``ja3.string`` keyword matches; GREASE values (RFC 8701) are
skipped as in TLS. The version field holds the numeric value of the
hello's legacy version, so a DTLS 1.2 ClientHello starts with
``65277,``.

The companion ``dtls.ja3.hash`` buffer matches the lowercase hex MD5
of that string, the value logged in eve; it is the TLS ``ja3.hash``
counterpart. Hash buffers can be used as ``fast_pattern``.

JA3 support can be disabled at compile time; rules can use the
``requires: feature ja3;`` keyword to skip where it is not built in.

Example::

  alert dtls any any -> any any (msg:"DTLS JA3 hash"; \
    dtls.ja3.hash; content:"e7c2e7df0f301b60a1d6f4a4d2e48c8e"; sid:6;)

.. _dtls-ja3s:

dtls.ja3s
---------

Sticky buffer for the JA3S string of a DTLS ServerHello, the
server-side counterpart of :ref:`dtls-ja3`; the TLS equivalent is the
``ja3s.string`` keyword. It is only set on server hellos. As for
``dtls.ja3``, ``dtls.ja3s.hash`` matches the MD5 of the string.

A rule cannot pair the client and server buffers the way a TLS rule
can pair ``ja3.hash`` with ``ja3s.hash``: every DTLS hello is its own
transaction, so a buffer and its counterpart never see the same one;
split them into two rules, one per hello. Each buffer is keyed on the
handshake message type and inspects in both directions, so it yields
exactly what eve labels: a peer putting the other side's hello on its
own stream matches that hello's buffer on the stream it appeared on.

Example::

  alert dtls any any -> any any (msg:"DTLS JA3S"; \
    dtls.ja3s; content:"65277,49195,"; sid:7;)

.. _dtls-alpn:

dtls.alpn
---------

Sticky buffer for the ALPN protocol list of a DTLS hello, matched one
protocol at a time like the TLS ``tls.alpn`` keyword: a ClientHello
carries the offered list, and a DTLS 1.2 ServerHello echoes the
selected protocol (RFC 7301). In DTLS 1.3 the selection moves to the
encrypted extensions, which the DTLS parser does not decrypt, so only
the offered list is matchable there.

Examples::

  alert dtls any any -> any any (msg:"DTLS ALPN"; \
    dtls.alpn; content:"h2"; sid:8;)

  alert dtls any any -> any any (msg:"DTLS ALPN not http/1.1"; \
    flow:to_client; dtls.alpn; content:!"http/1.1"; sid:9;)

.. _dtls-events:

App-Layer Events
----------------

The parser reports protocol anomalies as app-layer events, which can be
matched with the ``app-layer-event`` keyword and are alerted on by the
shipped ``dtls-events.rules``:

``dtls.invalid_record``
  The datagram does not start with a well formed DTLS record header.

``dtls.invalid_handshake``
  A handshake record does not hold a well formed handshake message header, or
  a fragment announces more data than the message holds.

``dtls.frag_too_long``
  A handshake message, or the fragments of one, exceeds the reassembly limits
  (a single message of more than 64 KiB, or more than 512 fragments of one).
  It means a single message is oversized or over-fragmented.

``dtls.conflicting_retransmission``
  A handshake message disagreed with what its number had delivered before.
  RFC 6347 4.2.5 makes a retransmission the same bytes, so a message
  repeating a delivered number, length and type with a different body is
  not a retransmission but somebody rewriting the handshake: it is
  delivered like any message and flagged here, rather than suppressed as a
  duplicate. The same disagreement at fragment level - a fragment carrying
  bytes different from what the message in progress already holds at that
  range - is flagged the same way, and the later bytes win, as they do in
  OpenSSL. A message is logged under the type its first fragment
  carried, as the endpoints assembling it do; a whole message is judged
  by its own bytes. Fragments of one number and length that disagree on
  the type are another form of rewriting and are flagged the same way.
  Up to two lengths coexist at one message number, so a lone
  decoy of a message in progress decides nothing; at the cap the sender who
  arrived first keeps the number, and the refusal is what makes the attack
  visible: every one of these conflicts raises the event. A message sent
  whole in one fragment is the exception: it completes on arrival, needs
  no slot, and is delivered even at the cap, so two decoy fragments
  cannot blind an unfragmented handshake message.

``dtls.reassembly_overflow``
  A handshake message was dropped before it completed. The reassembly
  queue caps the number of messages in progress and the total bytes kept
  for all of them, the same in both directions.
  Under that pressure the queue evicts by message number: the highest
  number goes first, the newest arrival among equals. The lowest
  outstanding message - the one the handshake is waiting on, a client
  hello in the opening flight - is therefore what survives, whether the
  pressure came from a flood of fragments, from whole messages filling the
  byte budget, or from growth of a message already in the queue. Every
  eviction of an incomplete message raises this event; a message lost to
  the limits never leaves the queue in silence.

Examples::

  alert dtls any any -> any any (msg:"SURICATA DTLS invalid record"; \
    app-layer-event:dtls.invalid_record; sid:5;)
