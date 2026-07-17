.. _dpdk:

DPDK
====

Introduction
-------------

The Data Plane Development Kit (DPDK) is a set of libraries and drivers that
enhance and speed up packet processing in the data plane. Its primary use is to
provide faster packet processing by bypassing the kernel network stack, which
can provide significant performance improvements. For detailed instructions on
how to setup DPDK, please refer to :doc:`../configuration/suricata-yaml` to
learn more about the basic setup for DPDK.
The following sections contain examples of how to set up DPDK and Suricata for
more obscure use-cases.

Hugepage analysis
-----------------

Suricata can analyse utilized hugepages on the system. This can be particularly 
beneficial when there's a potential overallocation of hugepages. 
The hugepage analysis is designed to examine the hugepages in use and 
provide recommendations on an adequate number of hugepages. This then ensures 
Suricata operates optimally while leaving sufficient memory for other 
applications on the system. The analysis works by comparing snapshots of the
hugepages before and after Suricata is initialized. After the initialization,
no more hugepages are allocated by Suricata.
The hugepage analysis can be seen in the Perf log level and is printed out 
during the Suricata start. It is only printed when Suricata detects some 
disrepancies in the system related to hugepage allocation.

It's recommended to perform this analysis from a "clean" state - 
that is a state when all your hugepages are free. It is especially recommended 
when no other hugepage-dependent applications are running on your system.
This can be checked in one of two ways:

.. code-block:: 

  # global check
  cat /proc/meminfo

  HugePages_Total:    1024
  HugePages_Free:     1024

  # per-numa check depends on NUMA node ID, hugepage size, 
  # and nr_hugepages/free_hugepages - e.g.:
  cat /sys/devices/system/node/node0/hugepages/hugepages-2048kB/free_hugepages

After the termination of Suricata and other hugepage-related applications, 
if the count of free hugepages is not equal with the total number of hugepages, 
it indicates some hugepages were not freed completely.
This can be fixed by removing DPDK-related files from the hugepage-mounted 
directory (filesystem). 
It's important to exercise caution while removing hugepages, especially when 
other hugepage-dependent applications are in operation, as this action will 
disrupt their memory functionality.
Removing the DPDK files from the hugepage directory can often be done as:

.. code-block:: bash

  sudo rm -rf /dev/hugepages/rtemap_*

  # To check where hugepages are mounted:
  dpdk-hugepages.py -s
  # or 
  mount | grep huge

Bond interface
--------------

Link Bonding Poll Mode Driver (Bond PMD), is a software
mechanism provided by the Data Plane Development Kit (DPDK) for aggregating
multiple physical network interfaces into a single logical interface.
Bonding can be e.g. used to:

* deliver bidirectional flows of tapped interfaces to the same worker,
* establish redundancy by monitoring multiple links,
* improve network performance by load-balancing traffic across multiple links.

Bond PMD is essentially a virtual driver that manipulates with multiple
physical network interfaces. It can operate in multiple modes as described
in the `DPDK docs
<https://doc.dpdk.org/guides/prog_guide/link_bonding_poll_mode_drv_lib.html>`_
The individual bonding modes can accustom user needs.
DPDK Bond PMD has a requirement that the aggregated interfaces must be
the same device types - e.g. both physical ports run on mlx5 PMD.
Bond PMD supports multiple queues and therefore can work in workers runmode.
It should have no effect on traffic distribution of the individual ports and
flows should be distributed by physical ports according to the RSS
configuration the same way as if they would be configured independently.

As an example of Bond PMD, we can setup Suricata to monitor 2 interfaces
that receive TAP traffic from optical interfaces. This means that Suricata
receive one direction of the communication on one interface and the other
direction is received on the other interface.

::

    ...
    dpdk:
      eal-params:
        proc-type: primary
        vdev: 'net_bonding0,mode=0,member=0000:04:00.0,member=0000:04:00.1'
        # On DPDK versions lower than 23.11
        #vdev: 'net_bonding0,mode=0,slave=0000:04:00.0,slave=0000:04:00.1'

      # DPDK capture support
      # RX queues (and TX queues in IPS mode) are assigned to cores in 1:1 ratio
      interfaces:
        - interface: net_bonding0 # PCIe address of the NIC port
          # Threading: possible values are either "auto" or number of threads
          # - auto takes all cores
          # in IPS mode it is required to specify the number of cores and the
          # numbers on both interfaces must match
          threads: 4
    ...

In the DPDK part of suricata.yaml we have added a new parameter to the
eal-params section for virtual devices - `vdev`.
DPDK Environment Abstraction Layer (EAL) can initialize some virtual devices
during the initialization of EAL.
In this case, EAL creates a new device of type `net_bonding`. Suffix of
`net_bonding` signifies the name of the interface (in this case the zero).
Extra arguments are passed after the device name, such as the bonding mode
(`mode=0`). This is the round-robin mode as is described in the DPDK
documentation of Bond PMD.
Members (slaves) of the `net_bonding0` interface are appended after
the bonding mode parameter.

When the device is specified within EAL parameters, it can be used within
Suricata `interfaces` list. Note that the list doesn't contain PCIe addresses
of the physical ports but instead the `net_bonding0` interface.
Threading section is also adjusted according to the items in the interfaces
list by enablign set-cpu-affinity and listing CPUs that should be used in
management and worker CPU set.

::

    ...
    threading:
      set-cpu-affinity: yes
      cpu-affinity:
        management-cpu-set:
          cpu: [ 0 ]  # include only these CPUs in affinity settings
        receive-cpu-set:
          cpu: [ 0 ]  # include only these CPUs in affinity settings
        worker-cpu-set:
          cpu: [ 2,4,6,8 ]
    ...

Interrupt (power-saving) mode
-----------------------------

The DPDK is traditionally recognized for its polling mode operation. 
In this mode, CPU cores are continuously querying for packets from 
the Network Interface Card (NIC). While this approach offers benefits like 
reduced latency and improved performance, it might not be the most efficient 
in scenarios with sporadic or low traffic. 
The constant polling can lead to unnecessary CPU consumption. 
To address this, DPDK offers an `interrupt` mode.

The obvious advantage that interrupt mode brings is power efficiency. 
So far in our tests, we haven't observed a decrease in performance. Suricata's
performance has actually seen a slight improvement.
The (IPS runmode) users should be aware that interrupts can 
introduce non-deterministic latency. However, the latency should never be 
higher than in other (e.g. AF_PACKET/AF_XDP/...) capture methods. 

Interrupt mode in DPDK can be configured on a per-interface basis. 
This allows for a hybrid setup where some workers operate in polling mode, 
while others utilize the interrupt mode. 
The configuration for the interrupt mode can be found and modified in the 
DPDK section of the suricata.yaml file.

Below is a sample configuration that demonstrates how to enable the interrupt mode for a specific interface:

::

  ...
  dpdk:
      eal-params:
        proc-type: primary

      interfaces:
        - interface: 0000:3b:00.0
          interrupt-mode: true
          threads: 4

.. _dpdk-automatic-interface-configuration:

Automatic interface configuration
---------------------------------

A number of interface properties can be manually configured. However, Suricata
can automatically configure the interface properties based on the NIC
capabilities. This can be done by setting ``auto`` to ``mempool-size``,
``mempool-cache-size``, ``rx-descriptors``, and ``tx-descriptors`` interface
node properties.
This will allow Suricata to automatically set the sizes of individual properties
according to the best-effort calculation based on the NIC capabilities.
For example, receive (RX) descriptors are calculated based on the maximal
"power of 2" that is lower or equal to the number of descriptors supported
by the NIC. Number of TX descriptors depends on the configured ``copy-mode``.
IDS (none) mode uses no TX descriptors and does not create any TX queues by
default. IPS and TAP mode uses the same number of TX descriptors as RX
descriptors.
The number of mempool and its cache is then derived from the count of
descriptors.

Rx (and Tx) descriptors are set to the highest possible value to allow more
buffer room when traffic spikes occur. However, it requires more memory.
Individual properties can still be set manually if needed.

.. note:: Mellanox ConnectX-4 NICs may not support auto-configuration of
  ``RX /TX descriptors``. Instead it can be set to a fixed value (e.g. 16384).

.. _dpdk-link-state-change-timeout:

Link State Change timeout
-------------------------

The `linkup-timeout` YAML configuration option allows the user to set a timeout
period to wait until the interface's link is detected. This ensures that
Suricata does not start processing packets until the link is up. This option is
particularly useful for Intel E810 (Ice) NICs, which begin receiving packets
only after a few seconds have passed since the interface started. In such cases,
if this check is disabled, Suricata reports as started but only begins
processing packets after a few seconds. This issue has not been observed with
other cards.

Setting the value to 0 causes Suricata to skip the link check.
If the interface's link remains down after the timeout period, Suricata warns
the user but continues with the engine initialization.

.. _dpdk-encapsulation-stripping:

Encapsulation stripping
-----------------------

Suricata supports stripping the hardware-offloaded encapsulation stripping on
the supported NICs. Currently, VLAN encapsulation stripping is supported.
VLAN encapsulation stripping can be enabled with `vlan-strip-offload`.

.. _dpdk-segmented-mbufs:

Segmented mbufs
---------------

A packet larger than one mbuf arrives as a chain of segmented mbufs. Suricata
sizes its mbufs from the configured ``mtu``.
Setting the MTU to the largest expected packet size is beneficial for
the performance so that no segmented mbufs occur.
Segmented mbufs still occur when a virtual PMD does not enforce
the MTU, or when the primary DPDK application uses small mbufs, so
avoiding mbuf segments is not always possible.

Some devices, e.g. the pcap virtual PMD (``net_pcap``), do not support setting
the MTU and can deliver frames larger than the mbufs. At startup, Suricata logs
the warning ``changing MTU is not supported`` for such an interface and enables
the RX scatter offload on it when the device offers the offload, so that these
frames are received as segmented mbufs. Without RX scatter, the device may drop
them. Suricata logs ``RX scatter enabled`` for each interface it enables the
offload on. On all other interfaces RX scatter stays disabled, as frames within
the MTU fit into one mbuf. There is no setting for it.

Suricata merges the chain into one contiguous mbuf or, when that is not
possible, inspects a contiguous copy of the packet.

In the copy modes (IPS/TAP), Suricata forwards a chain it cannot merge only
with ``tx-segmented-mbufs: true``. The forwarded chain carries the
modifications made by inline stream normalization. A chain with shared
segments is an exception, see :ref:`dpdk-shared-mbufs`.
To transmit segmented mbufs, Suricata enables the multi-segment TX offload
and disables the ``MBUF_FAST_FREE`` TX offload on the copy interfaces. On some
NICs, this selects a slower TX path, so enable ``tx-segmented-mbufs`` only when
Suricata drops segmented mbufs because it is disabled.
When an interface does not support multi-segment TX, Suricata logs a warning at
startup and attempts to forward segmented mbufs anyway.
Both copy interfaces must have the same ``tx-segmented-mbufs`` setting.

Suricata drops a chain it cannot merge, e.g. when:

- in the copy modes, ``tx-segmented-mbufs`` is ``false`` (the default), counted
  in ``capture.dpdk.segmented_drops``;
- in the copy modes, the chain has more segments than the copy interface can
  transmit, counted in ``capture.dpdk.segmented_drops``;
- in the copy modes, the chain has a segment without data, which some NICs
  cannot transmit, counted in ``capture.dpdk.segmented_drops``;
- the packet cannot be copied because memory for it cannot be allocated,
  counted in ``capture.dpdk.segmented_drops``;
- the packet is larger than the maximum packet size Suricata can process
  (about 64 KiB), counted in ``capture.dpdk.segmented_too_large``.

Suricata always drops a malformed chain, i.e. a chain whose segments do not add
up to the packet length, and counts it in ``capture.dpdk.segmented_drops``.

In each worker thread, the first drop for each reason logs a warning that names
the reason. In IPS mode, these packets are also counted in ``ips.blocked`` and
``ips.drop_reason.capture_error``.

.. _dpdk-shared-mbufs:

Shared mbufs
------------

An mbuf is shared when Suricata is not the only holder of its data: the mbuf is
a clone, or the mbuf or its external buffer is referenced elsewhere, e.g. by
the primary DPDK application. Suricata does not write to shared mbufs.

Inline stream normalization (``stream.inline``, enabled by default in IPS mode)
rewrites packet data. When it is enabled, Suricata inspects a copy of every
packet it receives in a shared mbuf that is not segmented, which costs
performance. Without inline stream normalization, such a packet is inspected
without a copy. A chain of segmented mbufs is merged or copied regardless of
this setting, see :ref:`dpdk-segmented-mbufs`; a chain whose first segment is
shared or uses an external buffer cannot be merged.

In the copy modes (IPS/TAP), Suricata forwards a shared mbuf as long as it does
not modify the packet. A modified packet is dropped only if the mbuf is still
shared when Suricata releases the packet. The drop is counted in
``capture.dpdk.shared_mbuf_drops`` and the first one in each worker thread logs
a warning. Such a packet has no drop event and the ``ips.*`` counters still
count it as forwarded, so ``capture.dpdk.shared_mbuf_drops`` is the counter to
watch. The same applies to a chain of segmented mbufs that Suricata cannot
merge and of which at least one segment is shared.

A packet in a shared mbuf that is not segmented and that Suricata fails to copy
is dropped before inspection. It is counted in
``capture.dpdk.shared_mbuf_drops`` and, in IPS mode, in ``ips.blocked`` and
``ips.drop_reason.capture_error``.

To avoid the copies and the drops, have the primary application pass mbufs it
holds no other reference to.

.. _dpdk-dynamic-bypass:

Dynamic bypass
--------------

Suricata in IDS mode supports hardware accelerated flow bypass directly in the NIC.
The capabilities of the bypass, such as how many flows can be bypassed in the hardware before
switching to software bypass, depend on the underlying hardware and the Poll Mode Driver.

The DPDK hardware bypass is enabled per-interface in the ``suricata.yaml`` file
via the ``capture-bypass`` option (default: ``false``). It is mandatory to also
set ``resource-id`` on every interface that has ``capture-bypass`` enabled, as
the value identifies the physical NIC for HW resource management. The value must be
an integer in the range 0-65534. Interfaces that share the same physical NIC
(e.g. two ports on one multi-port mlx5 card) must use the same
``resource-id``; up to 64 distinct values are supported.

Other bypass parameters:

* ``dpdk.bypass-info-mp-size``: the maximum number of flows bypassed in
  hardware at the same time, across all NICs. ``auto`` uses the
  maximum: each flow needs two rules, so it is half the rule capacity of all
  NICs with a distinct ``resource-id``, minus one. For mlx5 that is 2097151
  flows with one NIC (4194304 rules / 2 - 1) and 4194303 with two NICs; each
  NIC is still limited by its own rule capacity. Larger values are capped to
  the maximum. The ideal size is ``(2^n)-1``. The memory comes from hugepages,
  about 400 MB for the ``auto`` size with one mlx5 NIC. If Suricata fails to
  start because it cannot allocate the memory, add hugepages or lower the value.
* ``dpdk.bypass-ring-size``: the size of the ring defines how many flows can
  wait for being bypassed at once. Default ``16384`` and
  **must be a power of two**. If the ring is full, further flows are not
  bypassed in hardware and fall back to software bypass.
* ``dpdk.bypass-ring-dequeue-burst-size``: the maximum number of flows taken
  from the bypass ring and offloaded to the NIC in one round of the
  BypassManager thread (see ``flow.bypass.delay`` below).
  Default ``16383``. Values larger than ``bypass-ring-size`` are
  **capped with a warning** to ``bypass-ring-size - 1``.

The rule loading latency is controlled by
:ref:`flow.bypass.delay <suricata-yaml-flow-bypass-delay>`. Every
``flow.bypass.delay x 100`` microseconds, the BypassManager thread installs
rules for up to ``dpdk.bypass-ring-dequeue-burst-size`` flows. With ``auto``
(default) the delay is ``1`` (100 microseconds) when capture-bypass is enabled
on a DPDK interface. For DPDK hardware bypass a value in the range 1-100
(100 microseconds - 10 ms) is recommended.

Constraints:

* The minimal DPDK version is 21.11. With older DPDK versions, Suricata
  refuses to start if ``capture-bypass`` is enabled on any interface.
* Only IDS mode is supported (``copy-mode: none`` on every bypass-enabled
  interface).
* ``livedev.use-for-tracking`` must be enabled (the default).
* With ``vlan.use-for-tracking`` enabled (the default), the hardware rules
  match the VLAN tag of the flow: an untagged flow only untagged packets, a
  single-tagged flow only packets with the same VLAN ID. Flows with more
  than one VLAN tag are bypassed in software only. With
  ``vlan.use-for-tracking`` disabled, the rules match any VLAN tags.
* ``vlan-strip-offload`` must be disabled (the default) on every
  bypass-enabled interface, unless ``vlan.use-for-tracking`` is disabled.
* The outer flows of tunnels (e.g. VXLAN) are bypassed in software only, so
  that the tunneled traffic is still inspected.
* Only the ``mlx5_pci`` PMD is currently supported. The DPDK capture-bypass
  in Suricata supports offload of approximately 2 million flows on NICs with this PMD.
* On mlx5, up to one second of packets can be missing from the statistics of a
  flow that is downgraded to local bypass after it was offloaded.
* While using a bond interface with enabled capture-bypass,
  it is recommended to bond only interfaces on the same physical NIC,
  as the resources used for bypass are shared within the NIC.

The global bypass statistics are gathered in eve.json (in the flow section) and stats.log (``flow_bypassed.*``).
The DPDK bypass specific statistics are gathered in stats.log, under the
``capture.dpdk.bypass.*`` category.

Every flow that Suricata tries to bypass in hardware is counted in exactly one
of the following counters. Flows in all counters but
``flows.success`` are bypassed in software (local bypass) instead, or have
ended.

* ``flows.success``: the flow was offloaded to the NIC.
* ``flows.capacity_full``: the rte_flow rule capacity of the NIC was exhausted.
* ``flows.error``: the NIC did not accept the rte_flow rules of the flow.
* ``ring.enqueue_error``: the internal bypass ring was full.
* ``mempool.key_get_error``, ``mempool.info_get_error``: the internal bypass
  memory pools were exhausted.
* ``flows.lookup_error``: the flow ended before it could be offloaded, also if a
  new flow with the same addresses and ports was offloaded in the meantime.
* ``flows.stale``: the flow was downgraded to local bypass before it could be
  offloaded. This is expected to stay at zero; a growing value means the
  BypassManager thread cannot keep up with the workers.

The other counters describe the internals of the offload:

* ``ring.enqueue_success``, ``ring.dequeue_success``: flows put on and taken off
  the internal bypass ring. ``ring.occupancy_max`` and ``ring.occupancy_avg``
  track how full the ring is.
* ``rules.created``: rte_flow rules installed for offloaded flows, two per flow
  in ``flows.success``. A rule that is removed right after creation, because
  the rule for the other direction failed, is not counted.
* ``rules.error``, ``rules.destroy_error``, ``rules.query_error``: failed
  rte_flow rule creation, removal and counter queries, counted per rule.
* ``rules.active_max``: the maximum number of rules installed at the same time.

Example configuration with bypass enabled on 2 interfaces:

::

  ...
  dpdk:
      eal-params:
        proc-type: primary

      bypass-info-mp-size: auto
      bypass-ring-size: auto
      bypass-ring-dequeue-burst-size: auto

      interfaces:
        - interface: 0000:03:00.0
          capture-bypass: yes
          resource-id: 0
        - interface: 0000:03:00.1
          capture-bypass: yes
          resource-id: 0

  flow:
    bypass:
      delay: 1
