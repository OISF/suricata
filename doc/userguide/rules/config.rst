Config Rules
============

Config rules are rules that when matching, will change the configuration of
Suricata for a flow, transaction, packet or other unit.

.. container:: example-rule

  config dns any any -> any any (dns.query; content:"suricata"; config: logging disable, type tx, scope tx; sid:1;)

This example will detect if a DNS query contains the string `suricata` and if
so disable the DNS transaction logging. This means that `eve.json` records,
but also Lua output, will not be generated/triggered for this DNS transaction.

.. container:: example-rule

  config tcp:pre_flow any any <> any 666 (config: tracking disable, type flow, scope packet; sid:1;)

This example skips flow tracking for any packet from or to tcp port 666.

Keyword
-------

The `config` rule keyword provides the setting and the scope of the change.

.. note::

   Currently, the ``config`` keyword is not supported in Firewall mode,   for Threat Detection rules.

Syntax::

  config:<subsys> <action>, type <type>, scope <scope>;

`subsys` can be set to:

* `logging` setting affects logging.
* `tracking` setting affects tracking.

`type` can be set to:

* `tx` sub type of the `subsys`. If `subsys` is set to `logging`, setting the `type` to `tx` means transaction logging is affected.
* `flow` sub type of the `subsys`. If `subsys` is set to `flow`, setting the `type` to `flow` means flow tracking is disabled.

`scope` can be set to:

* `tx` setting affects the matching transaction. A rule that uses a packet hook (e.g.
  ``udp:all``, ``tcp:pre_flow``) is only evaluated per transaction if it also uses an app-layer
  buffer, e.g. ``http.uri`` or ``dns.query`` (``app-layer-protocol`` is not enough): without one,
  `scope tx` is rejected. Rules that use ``frame`` are accepted, but are not evaluated per
  transaction: `scope tx` does not apply to the transaction of the frame.
* `packet` setting affects the matching packet.

The `action` in `<subsys>` is currently limited to `disable`.


Action
------

Config rules can, but don't have to, use the `config` rule action. The `config`
rule action won't generate an alert when the rule matches, but the rule actions
will still be applied. It is equivalent to `alert ... (noalert; ...)`.

.. note::

   Currently, the ``config`` action is not supported in Firewall mode,
   for Threat Detection rules.
