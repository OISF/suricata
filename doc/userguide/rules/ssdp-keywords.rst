SSDP Keywords
#############

.. role:: example-rule-emphasis

The SSDP header buffers contain the parsed header value. Optional whitespace
(``SP`` and ``HTAB``) after the colon and at the end of the value is removed.
Other bytes, including non-UTF-8 bytes and non-ASCII whitespace, are preserved.
Header names use the HTTP/1.1 ``token`` syntax and are matched ASCII
case-insensitively while preserving the received casing in EVE output: each
keyword inspects matching headers regardless of case, for example ``LOCATION``,
``Location``, or ``location`` for ``ssdp.location``. Semantic validation looks
up headers the same way. A header line that cannot be parsed, for example
because its field name is invalid or it has no colon, is skipped and raises
``ssdp.invalid_header``. At most 64 headers are retained per message; additional
headers are discarded and raise ``ssdp.too_many_headers``. The other headers of
the message are still inspected and logged.

Lines are normally terminated by CRLF. Like many UPnP stacks, Suricata also
accepts a bare LF as a line terminator, so LF-only and mixed messages are
detected, parsed, and inspected normally.

Sticky buffers expose the preserved bytes directly. In EVE output, valid UTF-8
is logged normally. If a value is not valid UTF-8, its non-ASCII bytes use
``\xNN`` notation.

If a header occurs more than once, each value is exposed as a separate buffer.
The header keywords therefore support :doc:`multi-buffer-matching`.

Header buffers expose matching headers whenever they occur in a supported
direction. They do not enforce the message profiles in which the UPnP
specification normally defines those headers. This allows rules to inspect
non-compliant messages. Sticky-buffer extraction is independent of SSDP
semantic validation and app-layer events.

Semantic validation
*******************

After parsing, Suricata checks that the headers required by the message
profile are present (``ssdp.missing_required_header``), that known headers are
not repeated (``ssdp.duplicate_header``), and that ``NTS`` carries a known
notification subtype (``ssdp.invalid_notification_subtype``). Header values
are not validated: they are exposed to the keywords and EVE as received. A
syntactically valid message is still retained, inspected, and logged when a
semantic violation is reported. The ``ssdp.missing_required_header`` event
uses the following compatibility baseline:

.. list-table:: Required SSDP headers
   :header-rows: 1

   * - Message profile
     - Required headers
   * - M-SEARCH
     - ``HOST``, ``MAN``, ``ST``
   * - NOTIFY (all subtypes)
     - ``HOST``, ``NT``, ``NTS``, ``USN``
   * - NOTIFY ``ssdp:alive`` (additional)
     - ``CACHE-CONTROL``, ``LOCATION``, ``SERVER``
   * - NOTIFY ``ssdp:byebye`` (additional)
     - None
   * - NOTIFY ``ssdp:update`` (additional)
     - ``LOCATION``, ``BOOTID.UPNP.ORG``, ``CONFIGID.UPNP.ORG``,
       ``NEXTBOOTID.UPNP.ORG``
   * - Search response
     - ``CACHE-CONTROL``, ``EXT``, ``LOCATION``, ``SERVER``, ``ST``, ``USN``

This baseline accepts UPnP 1.0-style traffic and is not a complete UPnP 1.1
conformance check. In particular:

* ``MX`` is optional because message-local validation cannot distinguish a
  multicast M-SEARCH from a unicast M-SEARCH.
* ``BOOTID.UPNP.ORG`` and ``CONFIGID.UPNP.ORG`` are optional in
  ``ssdp:alive``, ``ssdp:byebye``, and search responses. Both remain required
  for ``ssdp:update``.
* The final blank line terminating the header block is optional, and so is the
  line ending of the last header.

ssdp.method
***********

``ssdp.method`` is a sticky buffer containing the request method. Its value is
either ``M-SEARCH`` or ``NOTIFY``. The buffer is available to-server only.

Example:

.. container:: example-rule

  alert ssdp any any -> any any (msg:"SSDP M-SEARCH request"; :example-rule-emphasis:`ssdp.method; content:"M-SEARCH";` sid:1; rev:1;)

ssdp.st
*******

``ssdp.st`` is a sticky buffer containing an ``ST`` (search target) header
value. It is available in both directions. ``ST`` normally occurs in M-SEARCH
requests and search responses, but remains inspectable if it occurs in another
message type.

Example::

  ssdp.st; content:"upnp:rootdevice";

ssdp.nt
*******

``ssdp.nt`` is a to-server sticky buffer containing an ``NT`` (notification
type) header value. ``NT`` normally occurs in NOTIFY requests, but remains
inspectable if it occurs in another request type.

Example::

  ssdp.nt; content:"upnp:rootdevice";

ssdp.nts
********

``ssdp.nts`` is a to-server sticky buffer containing an ``NTS`` (notification
subtype) header value. ``NTS`` normally occurs in NOTIFY requests, but remains
inspectable if it occurs in another request type.

Example::

  ssdp.nts; content:"ssdp:byebye";

ssdp.usn
********

``ssdp.usn`` is a sticky buffer containing a ``USN`` (unique service name)
header value. It is available in both directions.

Example::

  ssdp.usn; content:"uuid:"; startswith;

ssdp.location
*************

``ssdp.location`` is a sticky buffer containing a ``LOCATION`` header value.
It is available in both directions.

Example::

  ssdp.location; content:"http://"; startswith;

ssdp.server
***********

``ssdp.server`` is a sticky buffer containing a ``SERVER`` header value. It is
available in both directions.

Example::

  ssdp.server; content:"UPnP/1.1";

ssdp.user_agent
***************

``ssdp.user_agent`` is a to-server sticky buffer containing a ``USER-AGENT``
header value. ``USER-AGENT`` normally occurs in M-SEARCH requests, but remains
inspectable if it occurs in another request type.

Example::

  ssdp.user_agent; content:"UPnP/1.1";
