.. _bypass-keyword:

Bypass Keyword
==============

.. role:: example-rule-emphasis

Suricata has a ``bypass`` keyword that can be used in signatures to exclude
traffic from further evaluation.

The ``bypass`` keyword is useful in cases where there is a large flow expected
(e.g. Netflix, Spotify, YouTube).

The ``bypass`` keyword is considered a post-match keyword.

.. note::
    In firewall mode, ``bypass`` can only be used in firewall rules. If a threat
    detection rule uses the ``bypass`` keyword and you try to run Suricata in
    firewall mode, the offending rule will produce an error and won't be
    loaded. This is to prevent a threat detection rule from bypassing the
    firewall altogether. (To make the engine error out in such a case, use
    ``--init-errors-fatal``).


bypass
------

Bypass a flow on matching http traffic.

.. container:: example-rule

  alert http any any -> any any (http.host; \
  content:"suricata.io"; :example-rule-emphasis:`bypass;` \
  sid:10001; rev:1;)

Firewall mode
-------------

``bypass`` is only accepted with a specific combination of `action` and
`scope`:
``accept:flow``.

Not accepted:
    - Action: ``config``
    - Action: ``reject``
    - Action: ``drop``
    - Scope: ``packet``
    - Scope: ``tx``
    - Scope: ``hook``

.. attention:: ``bypass`` on a firewall rule terminates threat detection. Threat
  detection verdicts and alerts for the matching packet are discarded, and
  threat detection rules not yet evaluated for that packet are skipped. Unlike
  two separate firewall and IPS devices, traffic bypassed by the firewall is
  not passed to threat detection, for this packet or the rest of the flow. (cf.
  :ref:`firewall-vs-td` for more on the Firewall mode design.)

.. note:: The flow is only bypassed once the packet's firewall verdict is an
  ``accept:flow``: a firewall drop later on the same packet, e.g. for a
  pipelined transaction, cancels the bypass. A packet of another protocol
  attached to the flow, like an ICMP error, does not bypass it.

.. note:: The type of bypass will depend on whether the engine is configured
  for local or capture bypass: offloading is not guaranteed by a firewall
  bypass rule.

.. note:: **Known Limitations**

  Threat detection rules evaluated before the firewall verdict can still change
  shared state like xbits, hostbits and datasets: this is always true for
  ``pre_flow`` rules, true for IP-only rules unless the bypass happens at
  ``pre_stream``, true for ``packet:td`` and frame rules when the bypass
  happens at an app-layer hook, and true for app-layer rules on an earlier
  transaction in the same packet, e.g. pipelined requests
  (cf. https://redmine.openinfosecfoundation.org/issues/9505).

.. note:: dataset's ``set`` and ``unset`` are not delayed: they change the
  dataset while a threat detection rule is being inspected. Once a firewall rule
  bypasses the flow, no further threat detection rules are inspected for that
  packet. A threat detection rule inspected earlier on the same packet,
  such as a packet rule evaluated before an app-layer firewall rule bypasses
  the flow, can still have changed a dataset, and that change remains (see
  https://redmine.openinfosecfoundation.org/issues/5576). Datasets are shared
  between flows and can be saved to disk, so such a change can affect later
  firewall and threat detection decisions.


A valid firewall rule with bypass:

.. container:: example-rule

  :example-rule-emphasis:`accept:flow,alert` http1:request_headers any any -> \
  any any (http.host; content:"suricata.io"; :example-rule-emphasis:`bypass;` \
  sid:10001; rev:1;)


Special hooks
~~~~~~~~~~~~~

``pre_flow`` hook
^^^^^^^^^^^^^^^^^

If the ``bypass`` is applied locally, ``pre_flow`` rules will still be processed
and invoked, due to the fact that the engine can't apply nor control a flow
bypass at a stage where the packet hasn't been tied to its flow yet.

This won't happen in the case of an offloaded bypass, as there won't be
anything for the engine to inspect against.
