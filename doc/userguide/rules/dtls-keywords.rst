DTLS Keywords
=============

Suricata parses DTLS (the Datagram variant of TLS) handshakes, including the
fragmented handshake messages used over lossy links. DTLS is tracked over UDP
and the parser is enabled with 'app-layer.protocols.dtls.enabled' in the
Suricata config file. The ports on which DTLS is looked for are configured
with 'app-layer.protocols.dtls.detection-ports'; the default is 5060 and 5061.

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
  A handshake message, or the fragments of one, exceeds the reassembly limits.
  The oldest incomplete messages are dropped before this is reported, so it
  means a single message is oversized or has too many fragments.

Examples::

  alert dtls any any -> any any (msg:"SURICATA DTLS invalid record"; \
    app-layer-event:dtls.invalid_record; sid:5;)
