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

QUIC registers no rule hooks of its own, so a detection script that needs
the QUIC transaction can hang off the ``ja3`` buffer, which QUIC provides
(see :doc:`ja3`)::

  local ja3 = require("suricata.ja3")
  local quic = require("suricata.quic")

  function init (args)
    ja3.enable_ja3()
    local needs = {}
    needs["ja3"] = true
    return needs
  end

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

  local tx = quic.get_tx()
  local sni = tx:get_sni()
  if sni == "example.com" then
    return 1
  end
