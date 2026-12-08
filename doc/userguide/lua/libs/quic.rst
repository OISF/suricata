QUIC
####

QUIC transaction details are exposed to Lua scripts with the
``suricata.quic`` library, for example::

  local quic = require("suricata.quic")

Setup
*****

The library works wherever a QUIC transaction is available to the script,
such as an alert logging script, for alerts on QUIC traffic, or a
detection script.

For use in rule matching, the rule must **hook** into a QUIC transaction
state. QUIC has the generic states listed in :ref:`rule-hooks`. The server
name is available from ``request_started``, for example:

.. container:: example-rule

  alert quic::example-rule-emphasis:`request_started` any any -> any any (msg:"QUIC SNI"; lua:quic-sni.lua; sid:1;)

Transaction
***********

QUIC is transaction based, and the current transaction must be obtained
before use::

  local tx, err = quic.get_tx()
  if tx == nil then
      print(err)
  end

All other functions are methods on the transaction table.

Transaction Methods
*******************

``get_sni()``
=============

Get the server name from the Client Hello of the QUIC handshake, the
same value the ``quic.sni`` keyword matches. Returns ``nil`` if the
transaction has no server name.

Example::

  local quic = require("suricata.quic")

  function init (args)
    return {}
  end

  function match (args)
    local tx = quic.get_tx()
    if tx ~= nil and tx:get_sni() == "example.com" then
      return 1
    end
    return 0
  end
