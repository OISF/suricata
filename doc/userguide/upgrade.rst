
Upgrading
=========

General instructions
--------------------

Suricata can be upgraded by simply installing the new version to the same
locations as the already installed version. When installing from source,
this means passing the same ``--prefix``, ``--sysconfdir``,
``--localstatedir`` and ``--datadir`` options to ``configure``.

::

    $ suricata --build-info|grep -A 3 '\-\-prefix'
        --prefix                                 /usr
        --sysconfdir                             /etc
        --localstatedir                          /var
        --datarootdir                            /usr/share


Configuration Updates
~~~~~~~~~~~~~~~~~~~~~

New versions of Suricata will occasionally include updated config files:
``classification.config`` and ``reference.config``. Since the Suricata
installation will not overwrite these if they exist, they must be manually
updated. If there are no local modifications they can simply be overwritten
by the ones Suricata supplies.

Major updates include new features, new default settings and often also remove
features. This upgrade guide covers the changes that might have an impact of
migrating from an older version and keeping the config. We encourage you to
also check all the new features that have been added but are not covered by
this guide. Those features are either not enabled by default or require
dedicated new configuration.

Upgrading to 9.0.0
------------------

Major Changes
~~~~~~~~~~~~~
- Encrypted quic traffic bypass is now independently controlled through
  ``app-layer.protocols.quic.encryption-handling`` setting. The setting can either
  be ``bypass``, ``track-only`` or ``full``.
- Default value for ``stream.reassembly.depth`` when the value is not specified in
  suricata.yaml is now 1 MiB instead of 0/unlimited.
- Default value for ``app-layer.protocols.ftp.memcap`` when the value is not
  specified in suricata.yaml is now 64 MiB instead of 0/unlimited. The limit
  also covers FTP-DATA file buffering. An invalid value also keeps the 64 MiB
  default. Set it to ``0`` to remove the limit.
- SMTP now keeps at most 64 KiB and 1000 ``RCPT TO`` recipients per flow
  (``max-rcpt-size``, ``max-rcpt``); recipients past either limit are not
  logged or matched. See :ref:`suricata-yaml-configure-smtp`.
- LLMNR protocol parser, logger and sticky buffers are implemented.
- ERSPAN Type III (GRE protocol type ``0x22EB``) is now decoded. Only
  Ethernet frames are supported; other frame types set the
  ``erspan.unsupported_encapsulation`` decoder event.
- IMAP is now parsed and logged by default, with unlimited reassembly unless
  ``app-layer.protocols.imap.stream-depth`` is set. Configurations that keep
  ``enabled: detection-only`` are unchanged. See :ref:`suricata-yaml-configure-imap`.
- HTTP trailer fields are no longer part of the header buffers. They have buffers of
  their own: ``http.trailer``, ``http.trailer.raw`` and ``http.trailer_names``. A rule
  that matched trailer content through ``http.header``, ``http.header.raw``,
  ``http.header_names`` or a field keyword such as ``http.user_agent`` stops matching
  and needs one of the trailer buffers. This also closes a hole where a trailer could
  extend a header value that detection and logging had already accepted.
  EVE output still covers them: with ``dump-all-headers`` set they appear in the
  ``http.request_headers`` and ``http.response_headers`` arrays as entries of their own,
  instead of being appended to the value of a header field that shares their name. So a name
  used in both blocks is listed twice, once per block. No EVE key for trailer fields exists
  yet.
  The Lua http library has accessors of its own for them now: ``tx:request_trailer()``,
  ``tx:request_trailers()``, ``tx:request_trailers_raw()`` and the response twins, next to
  the header functions that keep reading the header section only.

- A HTTP/1 header block spanning several packets is no longer re-inspected while it is still
  arriving: a rule on ``http.header`` or ``http.header.raw`` now alerts once per transaction
  instead of once per inspection round. Which transactions alert is unchanged, so alert counts
  drop on captures where such a block arrived in pieces. This is what makes a negated match or a
  ``within:`` distance on a header buffer decide on the whole block.

- HTTP/2 gained a transaction state for the trailer block,
  ``http2:stream:request_trailers`` and ``http2:stream:response_trailers``, between
  ``..._data`` and ``..._closed``. Firewall rules with a state range spanning them (for
  example ``http2:stream:request_complete<``) now cover one more state. The new states
  start out with the built-in default policy ``accept:hook`` instead of ``drop:flow``,
  so streams carrying trailers are not blocked before a policy is chosen.

- HTTP/2 trailer fields keep being logged in the ``http.request_headers`` and
  ``http.response_headers`` arrays, as with HTTP/1: what changed for them is detection only,
  through the buffers and the new stream states above. As with HTTP/1 there is no EVE key for
  trailer fields yet.
- ``pgsql`` is no longer enabled by default. Previously, if the
  ``app-layer.protocols.pgsql`` section was absent from suricata.yaml, the
  parser would be enabled. It's now disabled by default. Simply enabling its EVE
  output will no longer suffice, either.
- The TLS state names used in firewall rules (``accept:hook
  tls:<state>``, ``alert tls:<state>``) and in the
  ``firewall.policies.app.tls`` config keys changed from completion
  milestones to active phases (e.g. ``client_hello_done`` becomes
  ``client_hello``, ``client_in_progress`` becomes ``client_started``).
  A rule with an old state name fails to load and is **not enforced**,
  and a config key that matches a renamed state is reported at load
  and aborts init when ``engine.init-failure-fatal`` is set (a warning
  otherwise). The certificate phase states (``client_cert``,
  ``server_cert``) are entered when the hello completes, before any
  certificate data exists: migrated certificate content rules must be
  paired with a plain accept at the cert state (or a drop-based cert
  check plus that accept). See
  :doc:`firewall/tls-state-migration` for the old-to-new mapping.
- The firewall's per-packet evaluation of app-layer states is now
  bounded by the state the packet's parse progress reaches. This
  applies to every app-layer protocol, not only the renamed TLS
  states: a state above the packet's current progress can no longer
  decide the packet (for example, a default policy configured at a
  later state no longer drops a packet that stops at an earlier
  state), and on a rule no-match the states between the last rule and
  the packet's progress are now evaluated. Existing rulesets that
  relied on a policy at a later state to drop packets in an earlier
  state need to move that policy to the state the packet actually
  reaches.
- The string mode byte count of ``byte_test``, ``byte_jump`` and
  ``byte_extract`` is now limited per base to 16 hex, 20 decimal and 23
  octal characters, and ``byte_math`` without ``string`` now rejects a
  literal ``bytes`` value above 4 at load time; such rules were previously
  accepted but could never match. A count taken from a variable is
  still only checked at match time.
- A ClientHello that carries no SNI extension is decided at the
  certificate state (the state the hello-completing record reaches)
  instead of at the hello-completion milestone: it matches no
  ``tls.sni`` rule (the buffer only exists once the message is fully
  parsed) and, without an accept at the certificate state, falls on the
  implicit default policy (drop:flow) - the same drop the base release
  gave it at the milestone. A plain accept at the certificate state
  (the remedy for migrated certificate rules) changes that: it also
  decides the hello-completing record, so a SNI-less hello is accepted
  by it. If your ruleset accepts SNI-less hellos, that is a relaxation
  over the base behaviour - pair the certificate-state accept with an
  explicit rule that catches the SNI-less case if you want to keep the
  drop (the reference SNI example in :doc:`firewall/firewall-example`
  keeps the drop by having no certificate-state accept).
- With ``stream.reassembly.urgent.policy: oob`` the octet taken out of band is the one the
  urgent pointer aims at, not the segment's last octet; for ``linux`` and ``old-linux``
  host-os-policy also when it arrives in a later segment. See :ref:`tcp-urgent-handling`.
- SMTP/MIME stored header values are bounded by ``header-value-depth``
  (default 2000) and raise ``MIME_LONG_HEADER_VALUE`` past it; ``email.*``
  logging and matching see at most that many bytes of a header value.
  A value of 0 for ``header-value-depth`` will truncate all headers.
  Content-Type, Content-Transfer-Encoding and Content-Disposition values are
  processed up to 64 KiB first; a longer one is cut there and raises
  ``MIME_TRUNCATED_HEADER_VALUE``.
- The SMTP/MIME parser stores at most 100 headers per message section;
  further headers are dropped and ``MIME_MAX_HEADERS`` is raised once per
  message.
- The SMTP/MIME parser stores at most 1000 URLs per message and raises the
  new ``MIME_MAX_URLS`` event for the URLs it drops.
- The SMTP/MIME parser keeps at most 100 open multipart boundaries and 100
  attachment names per message, raising ``MIME_MAX_BOUNDARIES`` or
  ``MIME_MAX_ATTACHMENTS`` once per message when a body exceeds either.

Logging Changes
~~~~~~~~~~~~~~~
- The ssh eve record now carries the per-direction fields
  ``ssh.client.error`` / ``ssh.client.state`` and
  ``ssh.server.error`` / ``ssh.server.state`` (``invalid_banner`` or
  ``invalid_record``, and the state the failure occurred in - the
  state field is present only alongside the error) for flows that
  hit an unrecoverable ssh parse error; a failed direction is
  logged even when it parsed no banner. The object is logged at
  the failing delivery, carrying the error and the state;
  successful flows are logged at the next EOF-flush delivery.

- The format of IKEv1 proposal attributes has been changed to handle
  duplicate attribute types. See :ref:`IKE logging changes
  <9.0-ike-logging-changes>`

- Ethertype values (``ether.ether_type``) are now logged matching the network order value.
  E.g., previously, ``ether_type`` values were logged in host order;  an ethertype value of ``0xfbb7``
  (network order) was logged as `47099`` (``0xb7fb``). This ethertype value will be logged as ``64439``.

- Alert verdict key is changed from to ``reject-target`` to ``reject_target``

- App-layer stats protocols names replace dash by underscore, meaning
  ``stats.app_layer.*.ftp-data`` becomes ``stats.app_layer.*.ftp_data``,
  and same for bittorrent_dht


- MQTT user properties are now logged as a new object called ``user_properties``
  as an array of key-value pairs like ``[{"key":"mykey", "value":"myvalue"}]``
  under ``properties`` object, instead of as ``{key: value}`` pairs as a part
  of the ``properties`` object itself.

- The ``ts_progress``/``tc_progress`` values in alerts for the renamed
  TLS firewall states now use the new phase names (e.g.
  ``client_hello_done`` is now ``client_hello``). See
  :doc:`firewall/tls-state-migration` for the old-to-new mapping.

- NFS eve records are now logged in the flow direction, like SMB, HTTP and
  DNS records: a record completed on a reply carries the client as
  ``src_ip``/``src_port`` where 8.x logged the packet's addresses. Filters
  that matched responses on ``src_port 2049`` need ``dest_port 2049`` now.

Removals
~~~~~~~~

- The deprecated ``http-log`` output has been removed. Use ``eve-log``
  with the ``http`` event type for HTTP logging.
- flowbits ``toggle`` command has been deprecated.

Keyword Changes
~~~~~~~~~~~~~~~

- HTTP2 keywords have now better progress defined, with the http2 transaction progress
  being split per direction. This means that some rules should match sooner,
  some rules will have less false negatives, and some rules will trigger once per transaction
  instead of twice (one time for each direction)
- Thresholding is restricted in firewall mode. The ``threshold`` and
  ``detection_filter`` keywords are rejected in firewall rules, and
  ``threshold.config`` entries (``threshold``, ``event_filter``, ``suppress``,
  ``rate_filter``) may no longer name a firewall rule's signature id. Wildcard
  ``threshold.config`` entries skip firewall rules. Threat Detection rules are
  unaffected.

- The SSH app-layer state hooks have been reworked and renamed:
  the hooks are now ``request_banner``, ``request_kex`` and
  ``request_session`` (and the ``response_`` equivalents); rules
  using the old names fail to load. The completion state is never
  reported, so ``ssh:request_complete`` and the
  ``request-complete`` policy key match nothing for ssh except
  disrupted flows (depth truncation or async reassembly) -
  session-admit rules or policies no longer fire, review them
  before upgrading. Failed key exchanges are reported through the
  ``ssh.invalid_banner`` / ``ssh.invalid_record`` app-layer events
  and the new ``error`` / ``state`` fields of the ssh eve record.
  See :doc:`rules/ssh-keywords` for the full state and failure
  semantics.

- ``flowint`` addition and subtraction no longer wrap around; results
  are capped at 4294967295 and floored at 0. See :ref:`flowint`.

- Packet keywords such as ``dsize`` are no longer accepted in app-hook rules.

- HTTP keywords that are only to server (like http.accept) no longer accept
  an optional argument (they were never meant to).

Default Changes
~~~~~~~~~~~~~~~
- ``dnp3`` has reduced the maximum number of open transactions from
  500 down to 32, the maximum number of points per message from
  unbounded to 16384, and the maximum number of objects per message
  from unbounded to 2048. Configuration options, ``max-tx``,
  ``max-points``, and ``max-objects`` have been added for users who
  may need to change these defaults.
- An absent configuration value for ``stream.reassembly.urgent.policy`` is now treated as ``oob`` instead of ``inline``.
- An absent configuration value for ``stream.reassembly.urgent.oob-limit-policy`` is now treated as ``drop`` instead of ``inline``.
- ``ldap`` has bound the maximum number of responses per transaction
  to 1024 by default.
- ``ldap`` now skips messages whose declared content exceeds
  ``max-message-size`` (1048576 bytes by default, ``0`` disables the
  limit) and raises ``ldap.message_too_large``, so such messages are not
  parsed, logged or inspected. See :ref:`suricata-yaml-configure-ldap`.
- ``http2`` default value for max-streams is now 256 (instead of 4096).
- ``ftp`` keeps at most 16 preliminary (``1xx``) responses per transaction
  by default, set with ``max-preliminary-responses``. Past the limit, the
  ``ftp.too_many_preliminary_responses`` event is raised. See
  :ref:`suricata-yaml-configure-ftp`.
- A dataset with no memcap set now uses a memcap of 32 MiB, or the memory
  in use after loading its file if that is larger, instead of no limit.
  Once the memcap is reached, existing entries are removed to make room for
  new values. See :ref:`the dataset memcap note <datasets_default_memcap>`.
- ``http2`` now limits headers per transaction for each direction (1024 by default).
- ``stream.reassembly.max-region-size`` (default 4 MiB) bounds the data stored behind a hole
  in a stream, with any number of regions in use; in-order data does not count. IPS drops a
  flow that reaches it by default. See :ref:`max-region-size <stream-reassembly-region-limit>`.
- ``stream.reassembly.max-regions`` is capped at 256. ``0`` no longer means
  unlimited; it and any larger value are clamped to 256 with a startup warning.

Other Changes
~~~~~~~~~~~~~
- ``engine-analysis`` output has been changed for keywords that now use the generic integers framework

  - icmp_id
  - tcp.ack
  - tcp.seq
  - tcp.window

- ``dnp3`` now recovers from TCP gaps. A gap no longer ends DNP3 parsing
  for the rest of the flow: the partial frame is dropped, open transactions
  in that direction are closed, and the parser resynchronizes on the next
  link-layer start bytes.
- LDAP messages whose operation or top-level search filter uses an
  indefinite-length encoding are now rejected, and LDAP parsing stops
  for the rest of the flow.
- Hyperscan caching (`detect.sgh-mpm-caching`), when enabled, prunes
  cache files that have not been used in the last 7 days by default.
  See :ref:`Hyperscan caching configuration
  <hyperscan-cache-configuration>` for more information.

- The ``no`` option in ``app-layer.protocols.ssh.hassh`` is now
  really enforced and there will be no hassh computation
  even if rules try to use it.

- Any inconsistent protocol enable/disable settings will issue a warning and would
  favor ipproto specific settings over protocol's global enable/disable settings. e.g.
  ``app-layer.protocols.sip.tcp.enabled`` would be read and preferred over
  ``app-layer.protocols.sip.enabled``.

- An invalid ``stream.reassembly`` setting, such as ``max-regions`` or
  ``segment-prealloc``, now stops startup. Before, Suricata logged an error and
  ran on with stream buffers outside the reassembly memcap.
- A RST that closes an established session no longer ends inspection when the RST's
  sender continues: its data resumes the session and raises
  ``stream.suspected_rst_inject``.
- `alert pkthdr` is now only available for decoder event rules. Previously it acted
  like `alert ip`.
- A FIN without ACK is rejected in the synchronized states, as endpoints drop it:
  ``stream.fin_invalid_ack`` is raised and its payload is not reassembled. In IPS
  mode ``stream.drop-invalid`` drops it.
- When an app-layer parser enters its error state, a reassembly depth the protocol
  raised above ``stream.reassembly.depth`` falls back to it.
- The ``linux`` ``host-os-policy`` validates RSTs like Linux 3.6 and later do:
  only a RST at exactly the next expected sequence number, or the one before it
  after the sender's FIN, closes a session. Use ``old-linux`` for hosts running
  an older kernel. See :ref:`host-os-policy`.
- In IDS mode, a client ACK for a SYN/ACK that the ``stream.max-synack-queued``
  queue evicted or refused completes the handshake with the server ISN taken from
  the ACK, raising ``stream.3whs_right_seq_wrong_ack_evasion``. Inline mode rejects it.
- With Landlock enabled, recent kernels also restrict TCP connect/bind and
  connecting to external Unix sockets. Allow the needed ports, such as the
  Redis output one, and sockets under ``security.landlock``. See
  :ref:`landlock`.
- Lua scripts used by the ``lua`` and ``luaxform`` rule keywords must now
  be Lua source. Precompiled Lua bytecode (``luac`` output) is now rejected.

Changes for Library Users and Plugin Developers
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

- The built-in library run-mode has been removed. If your application
  is relying on this run-mode, it should implement its own application
  specific run-mode. See the example, ``examples/lib/custom`` for an
  example. For more details, see
  https://redmine.openinfosecfoundation.org/issues/8259.
- A probing parser registered with a pattern that needs more data must
  return ``ALPROTO_UNKNOWN`` within its maximum depth, or set a minimum
  depth, instead of ``ALPROTO_FAILED``. See :ref:`Protocol detection`.

Upgrading to 8.0.1
------------------

Major changes
~~~~~~~~~~~~~

- Various expected PPP packet types will no longer be marked as Unsupported Protocol
  when in a PPPOE packet.
- Added Cisco Discovery Protocol Control Protocol as a valid PPP packet.

Keyword changes
~~~~~~~~~~~~~~~
- Usage of multiple ``tls.cert_subject`` in a rule will print a warning
  as this keyword was not and is not implemented as a multi-buffer.

Upgrading 7.0 to 8.0
--------------------
.. note:: ``stats.whitelist`` has been renamed to ``stats.score`` in ``eve.json``

Major changes
~~~~~~~~~~~~~
- SIP parser has been updated to inspect traffic carried by TCP as well.
  SIP keywords can still match on their respective fields in addition
  to these improvements.
  Transactions are logged with the same schema regardless of which
  transport protocol is carrying the payload.
  Also, SIP protocol is detected using pattern matching and not only
  probing parser.
- ``SIP_PORTS`` variable has been introduced in suricata.yaml
- Application layer's ``sip`` counter has been split into ``sip_tcp`` and ``sip_udp``
  for the ``stats`` event.
- Stats counters that are 0 can now be hidden from EVE logs. Default behavior
  still logs those (see :ref:`EVE Output - Stats <eve-json-output-stats>` for configuration setting).
- SDP parser, logger and sticky buffers have been introduced.
  Due to SDP being encapsulated within other protocols, such as SIP, they cannot be directly enabled or disabled.
  Instead, both the SDP parser and logger depend on being invoked by another parser (or logger).
- ARP decoder and logger have been introduced.
  Since ARP can be quite verbose and produce many events, the logger is disabled by default.
- It is possible to see an increase of alerts, for the same rule-sets, if you
  use many stream/payload rules, due to Suricata triggering TCP stream
  reassembly earlier.
- New transform ``from_base64`` that base64 decodes a buffer and passes the
  decoded buffer. It's recommended that ``from_base64`` be used instead of ``base64_decode``
- Datasets of type String now include the length of the strings to determine if the memcap value is reached.
  This may lead to memcaps being hit for older setups that didn't take that into account.
  For more details, check https://redmine.openinfosecfoundation.org/issues/3910
- DNS logging has been modified to be more consistent across requests,
  responses and alerts. See :doc:`DNS Logging Changes for 8.0
  <upgrade/8.0-dns-logging-changes>`.
- PF_RING support has been moved to a plugin. See :doc:`PF_RING plugin
  <upgrade/8.0-pfring-plugin>`.
- LDAP parser and logger have been introduced.
- The following sticky buffers for matching SIP headers have been implemented:

  - sip.via
  - sip.from
  - sip.to
  - sip.content_type
  - sip.content_length

- Napatech support has been moved to a capture plugin. See :doc:`Napatech plugin
  <upgrade/8.0-napatech-plugin>`.
- Unknown requirements in the ``requires`` keyword will now be treated
  as unmet requirements, causing the rule to not be loaded. See
  :ref:`keyword_requires`.
- The configuration setting controlling stream checksum checks no longer affects
  checksum keyword validation. In Suricata 7.0, when ``stream.checksum-validation``
  was set to ``no``, the checksum keywords (e.g., ``ipv4-csum``, ``tcpv4-csum``, etc)
  will always consider it valid; e.g., ``tcpv4-csum: invalid`` will never match. In
  Suricata 8.0, ``stream.checksum-validation`` no longer affects the checksum rule keywords.
  E.g., ``ipv4-csum: valid`` will only match if the check sum is valid, even when engine
  checksum validations are disabled.
- Lua detection scripts (rules) now run in a sandboxed
  environment. See :ref:`lua-detection`. Lua rules are now also
  enabled by default.
- Lua output scripts have no default module search path, a search path
  will need to be set before external modules can be loaded. See the
  new default configuration file or :ref:`lua-output-yaml` for more
  details.
- If the configuration value ``ftp.memcap`` is invalid, Suricata will set it to ``0`` which means
  no limit will be placed. In previous Suricata releases, Suricata would terminate execution. A
  warning message will be displayed `Invalid value <value> for ftp.memcap` when this occurs.
- The utility applications ``suricatasc`` and ``suricatactl`` have
  been rewritten in Rust. For most end-users this is a transparent
  change, however if you run these tools from the source directory,
  patch them or use them as Python modules your workflows may need to
  be adapted.
- Datasets now have a default max limit for hashsize of 65536. This is
  configurable via the ``datasets.limits`` options.
- For detect inspection recursion limits, if no value is provided, the default is
  now set to 3000.
- AF_PACKET now has better defaults:

  - AF_PACKET will now default to defrag off for inline mode with
    ``cluster_flow`` as its not recommended for inline use. However
    it can still be enabled with the ``defrag`` configuration
    parameter.
  - AF_PACKET will now default to tpacket-v3 for non-inline modes,
    it remains disabled for inline modes. To keep tpacket-v2 for
    non-inline modes, the existing ``tpacket-v3`` configuration
    parameter can be set to ``false``.
  - The AF_PACKET default block size for both TPACKET_V2 and
    TPACKET_V3 has been increased from 32k to 128k. This is to allow
    for full size defragmented packets. For TPACKET_V3 the existing
    ``block-size`` parameter can be used to change this back to the
    old default of 32768 if needed. For TPACKET_V2 a new
    configuration parameter has been added, ``v2-block-size`` which
    can be used to tune this value for TPACKET_V2. Due to the
    increased block size, memory usage has been increased, but
    should not be an issue in most cases.
- DPDK interface settings can now be configured automatically by setting 
  ``auto`` to ``mempool-size``, ``mempool-cache-size``, ``rx-descriptors``,
  ``tx-descriptors``. See :ref:`dpdk-automatic-interface-configuration`.
- DPDK interface mempools are now allocated per thread instead of per port. This
  change improves performance and should not be visible from the user
  configuration perspective.
- DPDK supports link state check, allowing Suricata to start only when the link
  is up. This is especially useful for Intel E810 (ice) NICs as they need 
  a few seconds before they are ready to receive packets. With this check
  disabled, Suricata reports as started but only begins processing packets
  after the previously mentioned interval. Other cards were not observed to have
  this issue. This feature is disabled by default.
  See :ref:`dpdk-link-state-change-timeout`.
- Encrypted traffic bypass has been decoupled from stream.bypass setting.
  This means that encrypted traffic can be bypassed while tracking/fully
  inspecting other traffic as well.
- Encrypted SSH traffic bypass is now independently controlled through
  ``app-layer.protocols.ssh.encryption-handling`` setting. The setting can either
  be ``bypass``, ``track-only`` or ``full``.
  To retain the previous behavior of encrypted traffic bypass
  combined with stream depth bypass, set
  ``app-layer.protocols.ssh.encryption-handling`` to ``bypass`` (while also
  setting ``app-layer.protocols.tls.encryption-handling`` to ``bypass`` and
  ``stream.bypass`` to ``true``).
- Spaces are accepted in HTTP1 URIs instead of in the protocol version. That is:
  `GET /a b HTTP/1.1` gets now URI as `/a b` and protocol as `HTTP/1.1` when
  it used to be URI as `/a` and protocol as `b HTTP/1.1`
- The configuration structure of ``threading.cpu-affinity`` has been changed
  from a list format to a dictionary format. Additionally, member properties of
  `*-cpu-set` nodes have been moved one level up.
  The support for list items such as `- worker-cpu-set`, `- management-cpu-set`,
  etc. is still supported.
  To convert to the new configuration format follow the example below or
  the description in :ref:`suricata-yaml-threading`.

  .. code-block:: diff

      threading:
        cpu-affinity:
    -     - worker-cpu-set:
    -         cpu: [0, 1]
    +     worker-cpu-set:
    +       cpu: [0, 1]
- All applayer protocols except FTP and HTTP now trigger inspection upon completion
  of a request/response in the respective direction. This means that earlier a
  content that matched just because it fell in the inspection chunk without wholly
  belonging to any one request/response may not match any longer.

Removals
~~~~~~~~
- The ssh keywords ``ssh.protoversion`` and ``ssh.softwareversion`` have been removed.
- The detect engine stats counters for non-mpm-prefiltered rules ``fnonmpm_list``
  and ``nonmpm_list`` were not in use since Suricata 8.0.0 and **were thus removed
  in 8.0.1.**

Deprecations
~~~~~~~~~~~~
- The ``http-log`` output is now deprecated and will be removed in Suricata 9.0.
- The ``tls-log`` output is now deprecated and will be removed in Suricata 9.0.
- The ``syslog`` output is now deprecated and will be removed in
  Suricata 9.0. Note that this is the standalone ``syslog`` output and
  does **not** affect the ``eve`` outputs ability to send to syslog.
- The ``default`` option in ``app-layer.protocols.tls.encryption-handling`` is
  now deprecated and will be removed in Suricata 9.0. The ``track-only`` option
  should be used instead.

Keyword changes
~~~~~~~~~~~~~~~
- ``ja3.hash`` and ``ja3s.hash`` no longer accept contents with non hexadecimal
  characters, as they will never match.

Logging changes
~~~~~~~~~~~~~~~
- RFB security result is now consistently logged as ``security_result`` when it was
  sometimes logged with a dash instead of an underscore.
- Application layer metadata is logged with alerts by default **only for rules that
  use application layer keywords**. For other rules, the configuration parameter
  ``detect.guess-applayer-tx`` can be used to force the detect engine to guess a
  transaction, which is not guaranteed to be the one you expect. **In this case,
  the engine will NOT log any transaction metadata if there is more than one
  live transaction, to reduce the chances of logging unrelated data.** This may
  lead to what looks like a regression in behavior, but it is a considered choice.

Other Changes
~~~~~~~~~~~~~
- libhtp has been replaced with a rust version. This means libhtp is no longer built and linked as a shared library, and the libhtp dependency is now built directly into suricata.

Upgrading 6.0 to 7.0
--------------------

Major changes
~~~~~~~~~~~~~
- Upgrade of PCRE1 to PCRE2. See :ref:`pcre-update-v1-to-v2` for more details.
- IPS users: by default various new "exception policies" are set to DROP
  traffic. Please see :ref:`Exception Policies <exception policies>` for details
  on the settings and their scope. For trouble shooting, please check `My traffic gets
  blocked after upgrading to Suricata 7
  <https://forum.suricata.io/t/my-traffic-gets-blocked-after-upgrading-to-suricata-7>`_.
- New protocols enabled by default: bittorrent-dht, quic, http2.
- The telnet protocol is also enabled by default, but only for the ``app-layer``.

Security changes
~~~~~~~~~~~~~~~~
- suricata.yaml now prevents process creation by Suricata by default with `security.limit-noproc`.
  The suricata.yaml configuration file needs to be updated to enable this feature.
  For more info, see :ref:`suricata-yaml-config-hardening`.
- Absolute filenames and filenames containing parent directory
  traversal are no longer allowed by default for datasets when the
  filename is specified as part of a rule. See :ref:`Datasets Security
  <datasets_security>` and :ref:`Datasets File Locations
  <datasets_file_locations>` for more information.
- Lua rules are now disabled by default (change also introduced in 6.0.13), see :ref:`lua-detection`.

Removals
~~~~~~~~
- The libprelude output plugin has been removed.
- EVE DNS v1 logging support has been removed. If still using EVE DNS v1 logging, see the manual section on DNS logging configuration for the current configuration options: :ref:`DNS EVE Configuration <output-eve-dns>`

Logging changes
~~~~~~~~~~~~~~~
- IKEv2 Eve logging changed, the event_type has become ``ike`` which covers both protocol versions. The fields ``errors`` and ``notify`` have moved to
  ``ike.ikev2.errors`` and ``ike.ikev2.notify``.
- FTP DATA metadata for alerts are now logged in ``ftp_data`` instead of root.
- Alert ``xff`` field is now logged as ``alert.xff`` for alerts instead of at the root.
- Protocol values and their names are built into Suricata instead of using the system's ``/etc/protocols`` file. Some names and casing may have changed
  in the values ``proto`` in ``eve.json`` log entries and other logs containing protocol names and values.
  See https://redmine.openinfosecfoundation.org/issues/4267 for more information.
- Logging of additional HTTP headers configured through the EVE
  ``http.custom`` option will now be logged in the ``request_headers``
  and/or ``response_headers`` respectively instead of merged into the
  existing ``http`` object. In Suricata 6.0, a configuration like::

    http:
      custom: [Server]

  would result in a log entry like::

    "http": {
      "hostname": "suricata.io",
      "http_method": "GET",
      "protocol": "HTTP/1/1",
      "server": "nginx",
      ...
    }

  This merging of custom headers in the ``http`` object could result
  in custom headers overwriting standard fields in the ``http``
  object, or a response header overwriting request header.

  To prevent the possibility of fields being overwritten, **all**
  custom headers are now logged into the ``request_headers`` and
  ``response_headers`` arrays to avoid any chance of collision.  This
  also facilitates the logging of headers that may appear multiple
  times, with each occurrence being logged in future releases (see
  note below).

  While these arrays are not new in Suricata 7.0, they had previously
  been used exclusively for the ``dump-all-headers`` option.

  As of Suricata 7.0, the above configuration example will now be
  logged like::

    "http": {
      "hostname": "suricata.io",
      "http_method": "GET",
      "protocol": "HTTP/1/1",
      "response_headers": [
        { "name": "Server", "value": "nginx" }
      ]
    }

  Effectively making the ``custom`` option a subset of the
  ``dump-all-headers`` option.

  If you've been using the ``custom`` option, this may represent a
  breaking change. However, if you haven't used it, there will be no
  change in the output.

  .. note::

     Currently, if the same HTTP header is seen multiple times, the
     values are concatenated into a comma-separated value.

     For more information, refer to:
     https://redmine.openinfosecfoundation.org/issues/1275.

- Engine logging/output now uses separate defaults for ``console`` and ``file``, to provide a cleaner output on the console.

  Defaults are:

  * ``console``: ``%D: %S: %M``

  * ``file``: ``[%i - %m] %z %d: %S: %M``

  The ``console`` output also changes based on verbosity level.

Deprecations
~~~~~~~~~~~~
- Multiple "include" fields in the configuration file will now issue a
  warning and in Suricata 8.0 will not be supported. See
  :ref:`includes` for documentation on including multiple files.
- For AF-Packet, the `cluster_rollover` setting is no longer supported. Configuration settings using ``cluster_rollover``
  will cause a warning message and act as though `cluster_flow`` was specified. Please update your configuration settings.

Other changes
~~~~~~~~~~~~~
- Experimental keyword `http2.header` is removed. `http.header`, `http.request_header`, and `http.response_header` are to be used.
- NSS is no longer required. File hashing and JA3 can now be used without the NSS compile time dependency.
- If installing Suricata without the bundled Suricata-Update, the ``default-rule-path`` has been changed from ``/etc/suricata/rules`` to ``/var/lib/suricata/rules`` to be consistent with Suricata when installed with Suricata-Update.
- FTP has been updated with a maximum command request and response line length of 4096 bytes. To change the default see :ref:`suricata-yaml-configure-ftp`.
- SWF decompression in http has been disabled by default. To change the default see :ref:`suricata-yaml-configure-libhtp`. Users with configurations from previous releases may want to modify their config to match the new default.
  See https://redmine.openinfosecfoundation.org/issues/5632 for more information.
- The new option `livedev` is enabled by default with `use-for-tracking` being set to `true`. This should be disabled if multiple live devices are used to capture traffic from the same network.

Upgrading 5.0 to 6.0
--------------------
- SIP now enabled by default
- RDP now enabled by default
- ERSPAN Type I enabled by default.

Major changes
~~~~~~~~~~~~~
- New protocols enabled by default: mqtt, rfb
- SSH Client fingerprinting for SSH clients
- Conditional logging
- Initial HTTP/2 support
- DCERPC logging
- Improved EVE logging performance

Removals
~~~~~~~~
- File-store v1 has been removed. If using file extraction, the file-store configuration
  will need to be updated to version 2. See :ref:`filestore-update-v1-to-v2`.
- Individual Eve (JSON) loggers have been removed. For example,
  ``stats-json``, ``dns-json``, etc. Use multiple Eve logger instances
  if this behavior is still required. See :ref:`multiple-eve-instances`.
- Unified2 has been removed. See :ref:`unified2-removed`.

Performance
~~~~~~~~~~~
- In YAML files w/o a `flow-timeouts.tcp.closed` setting, the default went from 0 to 10 seconds.
  This may lead to higher than expected TCP memory use:
  https://redmine.openinfosecfoundation.org/issues/6552

Upgrading 4.1 to 5.0
--------------------

Major changes
~~~~~~~~~~~~~
- New protocols enabled by default: snmp (new config only)
- New protocols disabled by default: rdp, sip
- New defaults for protocols: nfs, smb, tftp, krb5 ntp are all enabled
  by default (new config only)
- VXLAN decoder enabled by default. To disable, set
  ``decoder.vxlan.enabled`` to ``false``.
- HTTP LZMA support enabled by default. To disable, set ``lzma-enabled``
  to ``false`` in each of the ``libhtp`` configurations in use.
- classification.config updated. ET 5.0 ruleset will use this.
- decoder event counters use 'decoder.event' as prefix now. This can
  be controlled using the ``stats.decoder-events-prefix`` setting.

Removals
~~~~~~~~
- ``dns-log``, the text dns log. Use EVE.dns instead.
- ``file-log``, the non-EVE JSON file log. Use EVE.files instead.
- ``drop-log``, the non-EVE JSON drop log.

See https://suricata.io/about/deprecation-policy/
