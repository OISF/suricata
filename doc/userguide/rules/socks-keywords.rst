SOCKS Keywords
==============

Frames
------

The SOCKS parser supports the following frames:

* ``pdu``: one client request message. For an RFC 1929 username/password
  request, the frame ends before the password bytes; the header, username and
  password-length byte are retained so username frame rules still work.
* ``connect.domain``: only the domain bytes of a CONNECT request using address
  type 3. The address-type, length and port fields are excluded.

Use ``frame:pdu`` or ``frame:connect.domain`` in rules. Frames are linked to
their SOCKS transaction, so frame alerts carry the transaction ID and the
corresponding ``socks`` fields.
