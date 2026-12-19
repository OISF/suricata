AF_XDP
======

AF_XDP (eXpress Data Path) is a high speed capture framework for Linux that was
introduced in Linux v4.18. AF_XDP aims at improving capture performance by
redirecting ingress frames to user-space memory rings, thus bypassing the network
stack.

Note that during ``af_xdp`` operation the selected interface cannot be used for
regular network usage.

Further reading:

    - https://www.kernel.org/doc/html/latest/networking/af_xdp.html

Compiling Suricata
------------------

Linux
~~~~~

libxdp and libpbf are required for this feature. When building from source the
development files will also be required.

Example::

    dnf -y install libxdp-devel libbpf-devel

This feature is enabled provided the libraries above are installed, the user
does not need to add any additional command line options. 

The command line option ``--disable-af-xdp`` can be used to disable this
feature.

Example::

    ./configure --disable-af-xdp

Starting Suricata
-----------------

IDS
~~~

Suricata can be started as follows to use af-xdp:

::

  af-xdp:
    suricata --af-xdp=<interface>
    suricata --af-xdp=igb0

In the above example Suricata will start reading from the `igb0` network interface.

AF_XDP Configuration
--------------------

Each of these settings can be configured under ``af-xdp`` within the "Configure
common capture settings" section of suricata.yaml configuration file.

The number of threads created can be configured in the suricata.yaml configuration
file. It is recommended to use threads equal to NIC queues/CPU cores.

Another option is to select ``auto`` which will allow Suricata to configure the
number of threads based on the number of RSS queues available on the NIC.

With ``auto`` selected, Suricata spawns receive threads equal to the number of
configured RSS queues on the interface.

::

  af-xdp:
    threads: <number>
    threads: auto
    threads: 8

Advanced setup
---------------

af-xdp capture source will operate using the default configuration settings.
However, these settings are available in the suricata.yaml configuration file.

Available configuration options are:

force-xdp-mode
~~~~~~~~~~~~~~

There are two operating modes employed when loading the XDP program, these are:

- XDP_DRV: Mode chosen when the driver supports AF_XDP
- XDP_SKB: Mode chosen when no AF_XDP support is unavailable

XDP_DRV mode is the preferred mode, used to ensure best performance.

::

  af-xdp:
    force-xdp-mode: <value> where: value = <skb|drv|none>
    force-xdp-mode: drv

force-bind-mode
~~~~~~~~~~~~~~~

During binding the kernel will first attempt to use zero-copy (preferred). If
zero-copy support is unavailable it will fallback to copy mode, copying all
packets out to user space.

::

  af-xdp:
    force-bind-mode: <value> where: value = <copy|zero|none>
    force-bind-mode: zero

For both options, the kernel will attempt the 'preferred' option first and
fallback upon failure. Therefore the default (none) means the kernel has
control of which option to apply. By configuring these options the user
is forcing said option. Note that if enabled, the bind will only attempt
this option, upon failure the bind will fail i.e. no fallback.

copy-mode
~~~~~~~~~

By default the AF_XDP source is capture-only. Setting ``copy-mode: ips``
enables inline IPS on the interface: the verdict for every inspected frame
is transmitted on this interface.

Without ``copy-iface`` the verdict leaves the same port (hairpin /
single-port inline). Pass frames are transmitted, dropped frames are not.

With ``copy-iface`` the verdict leaves the peer interface instead (a
two-port A->B / B->A inline bridge):

- the peer has to be an af-xdp interface with ``copy-mode: ips``, not the
  interface itself, and both interfaces need the same ``threads`` value
- ``copy-iface`` has to be reciprocal: that interface's own
  ``copy-iface`` must name this one again, otherwise startup fails. For a
  two-port bridge configure both directions
- a thread with no peer on its queue number aborts startup after a 10
  second wait (AF_PACKET parity). ``tx_peer_dropped`` counts the verdicts
  dropped at runtime, when the peer port is down or its tx ring or frame
  pool is exhausted

Every ``copy-mode: ips`` interface, hairpin included, needs:

- ``enable-busy-poll: yes`` (kernel 5.11+); an interface configured with
  ``enable-busy-poll: no``, or on a kernel that cannot set busy polling
  up, is rejected at startup
- ``threads`` equal to the number of RSS queues. The sockets bind queues
  0..threads-1 only, and the default XDP program passes every other queue
  to the host stack, so flows hashed to them are neither inspected nor
  forwarded. Either set ``threads`` to the queue count or reduce the
  count with ``ethtool -L <iface> combined <n>``. The interface also has
  to report its queue count; ``lo``, veth and some virtual NICs do not
- RX VLAN offload off (``ethtool -K <iface> rxvlan off``): the NIC strips
  the 802.1Q tag before XDP sees the frame and AF_XDP descriptors carry no
  VLAN metadata, so the verdict would leave untagged. An interface with
  the offload on is rejected at startup. The check covers the 802.1Q
  (C-tag) bit only, not hardware S-tag parsing
- the same mode on every interface: a mixed configuration (``ips`` and
  capture-only interfaces) is rejected at startup, because in IDS mode
  the ``ips`` interfaces would still forward verdicts while
  ``stream.inline`` stays off

``tap`` is not implemented and is rejected at startup.

::

  af-xdp:
    - interface: enp1s0f0np0
      copy-mode: ips
      copy-iface: enp1s0f1np1
      threads: 8
    - interface: enp1s0f1np1
      copy-mode: ips
      copy-iface: enp1s0f0np0
      threads: 8

The following counters are exposed in ``stats.log`` in IPS mode:

- ``capture.afxdp.tx_published``: tx descriptors published
- ``capture.afxdp.tx_completions``: tx completions reclaimed
- ``capture.afxdp.tx_dropped``: verdict frames dropped because the tx ring
  or the tx frame pool was exhausted (backpressure), or because the rewritten
  verdict is longer than the egress ``frame-size`` minus headroom
- ``capture.afxdp.tx_peer_published``: cross-port verdicts published on
  the copy-iface socket (counted on the publishing thread)
- ``capture.afxdp.tx_peer_dropped``: cross-port verdicts dropped because
  the peer's tx ring or tx frame pool was exhausted, the peer port was
  down, no peer thread resolved, or the verdict is longer than the peer's
  ``frame-size`` minus headroom (a peer with a smaller ``frame-size`` drops
  every larger rewritten frame)
- ``capture.afxdp.fill_short``: fill-ring refills that could not post as
  many frames as received (rx frame pool backpressure)

``tx_published`` is counted on the thread that published the descriptor,
so the peer's own counter does not include cross-port verdicts (those are
counted by the publishing thread). ``tx_completions`` is counted on the
thread that reclaims the completion ring: the peer reclaims its whole ring,
so its ``tx_completions`` also includes the cross-port descriptors that
completed on its socket.

Independent of the mode, the per-socket counters the kernel keeps are
exposed as well:

- ``capture.afxdp.rx_dropped``: frames dropped by the kernel, e.g. because
  no UMEM frame was available or the frame did not fit the chunk
- ``capture.afxdp.rx_invalid_descs``: descriptors the kernel rejected as
  invalid
- ``capture.afxdp.rx_ring_full``: frames dropped because the rx ring was
  full
- ``capture.afxdp.fill_ring_empty``: times the kernel found the fill ring
  empty. In copy mode each of those events is also counted in
  ``rx_dropped``; in zero-copy mode the driver retries, so this is not a
  drop count

``capture.afxdp.acquire_pkt_failed`` is Suricata's own counter: frames
dropped because no packet could be allocated.

``capture.kernel_drops`` aggregates ``rx_dropped``, ``rx_invalid_descs``
and ``rx_ring_full``, so it is not additive with them, nor is
``fill_ring_empty`` additive with ``rx_dropped``. The counters are kept
monotonic across an interface down/up cycle, which reopens the socket and
restarts the kernel counters.

umem-frames
~~~~~~~~~~~~~~~~

Number of frames in the UMEM, a power of two, at least 4. Defaults to
4096. Together with ``frame-size`` it sets the memory per thread
(``umem-frames`` x ``frame-size``) and the rx ring depth, which is
``umem-frames / 2``. The fill ring is sized for the whole UMEM.

::

  af-xdp:
    umem-frames: 8192

frame-size
~~~~~~~~~~~~~~~~

Size of one UMEM frame in bytes: a power of two from 2048 to the page
size (4096 on 4K-page kernels), defaults to 4096. A frame holds a single
packet, and the kernel stores it past its own 256 byte headroom plus the
umem headroom, so a 2048 byte frame carries at most 1792 bytes. A
``frame-size`` that cannot hold the interface MTU plus the Ethernet header
is accepted with a warning, and the larger packets are then dropped by the
kernel and counted in ``capture.afxdp.rx_dropped``.

::

  af-xdp:
    frame-size: 2048

mem-unaligned
~~~~~~~~~~~~~~~~

AF_XDP can operate in two memory alignment modes, these are:

- Aligned chunk mode
- Unaligned chunk mode

Aligned chunk mode is the default option which ensures alignment of the
data within the UMEM.

Unaligned chunk mode uses hugepages for the UMEM.
Hugepages start at the size of 2MB but they can be as large as 1GB.
Lower count of pages (memory chunks) allows faster lookup of page entries.
The hugepages need to be allocated on the NUMA node where the NIC and CPU resides.
Otherwise, if the hugepages are allocated only on NUMA node 0 and the NIC is
connected to NUMA node 1, then the application will fail to start.
Therefore, it is recommended to first find out to which NUMA node the NIC is
connected to and only then allocate hugepages and set CPU cores affinity
to the given NUMA node.

Memory assigned per socket/thread is ``umem-frames`` x ``frame-size``
(16 MiB at the defaults); with ``copy-mode: ips`` that umem is split 50/50
between the rx frame pool (lower half, used by the fill ring) and the tx
frame pool (upper half, verdict frames), so each worker thread requires
at least that much free space. As stated above
hugepages can be of various sizes, consult the OS with
``cat /proc/meminfo``.

Each thread maps its own UMEM, rounded up to the hugepage size, so the
pages needed are ``threads * ceil(umem-frames * frame-size / hugepage size)``.

Example at the defaults ::

    8 worker threads * 16 MiB = 128 MiB
    hugepage size = 2 MiB
    pages required = 8 * 8 = 64

See https://www.kernel.org/doc/Documentation/vm/hugetlbpage.txt for detailed
description.

To enable unaligned chunk mode:

::

  af-xdp:
    mem-unaligned: <yes/no>
    mem-unaligned: yes

Introduced from Linux v5.11 a ``SO_PREFER_BUSY_POLL`` option has been added to
AF_XDP that allows a true polling of the socket queues. This feature has
been introduced to reduce context switching and improve CPU reaction time
during traffic reception.

Enabled by default, this feature will apply the following options, unless
disabled (see below). The following options are used to configure this feature.

enable-busy-poll
~~~~~~~~~~~~~~~~

Enables or disables busy polling.

::

  af-xdp:
    enable-busy-poll: <yes/no>
    enable-busy-poll: yes

busy-poll-time
~~~~~~~~~~~~~~

Sets the approximate time in microseconds to busy poll on a ``blocking receive``
when there is no data.

::

  af-xdp:
    busy-poll-time: <time>
    busy-poll-time: 20

busy-poll-budget
~~~~~~~~~~~~~~~~

Budget allowed for batching of ingress frames. Larger values means more
frames can be stored/read. It is recommended to test this for performance.

::

  af-xdp:
    busy-poll-budget: <budget>
    busy-poll-budget: 64

Linux tunables
~~~~~~~~~~~~~~~

The ``SO_PREFER_BUSY_POLL`` option works in concert with the following two Linux
knobs to ensure best capture performance. These are not socket options:

- gro-flush-timeout
- napi-defer-hard-irq

The purpose of these two knobs is to defer interrupts and to allow the
NAPI context to be scheduled from a watchdog timer instead.

The ``gro-flush-timeout`` indicates the timeout period for the watchdog
timer. When no traffic is received for ``gro-flush-timeout`` the timer will
exit and softirq handling will resume.

The ``napi-defer-hard-irq`` indicates the number of queue scan attempts
before exiting to interrupt context. When enabled, the softirq NAPI context will
exit early, allowing busy polling.

::

  af-xdp:
    gro-flush-timeout: 2000000
    napi-defer-hard-irq: 2


Hardware setup
---------------

Intel NIC setup
~~~~~~~~~~~~~~~

Intel network cards don't support symmetric hashing but it is possible to emulate
it by using a specific hashing function.

Follow these instructions closely for desired result::

 ifconfig eth3 down

Enable symmetric hashing ::

 ifconfig eth3 down 
 ethtool -L eth3 combined 16 # if you have at least 16 cores
 ethtool -K eth3 rxhash on 
 ethtool -K eth3 ntuple on
 ifconfig eth3 up
 ./set_irq_affinity 0-15 eth3
 ethtool -X eth3 hkey 6D:5A:6D:5A:6D:5A:6D:5A:6D:5A:6D:5A:6D:5A:6D:5A:6D:5A:6D:5A:6D:5A:6D:5A:6D:5A:6D:5A:6D:5A:6D:5A:6D:5A:6D:5A:6D:5A:6D:5A equal 16
 ethtool -x eth3
 ethtool -n eth3

In the above setup you are free to use any recent ``set_irq_affinity`` script. It is available in any Intel x520/710 NIC sources driver download.

**NOTE:**
We use a special low entropy key for the symmetric hashing. `More info about the research for symmetric hashing set up <http://www.ndsl.kaist.edu/~kyoungsoo/papers/TR-symRSS.pdf>`_

Disable any NIC offloading
~~~~~~~~~~~~~~~~~~~~~~~~~~

Suricata shall disable NIC offloading based on configuration parameter ``disable-offloading``, which is enabled by default.
See ``capture`` section of yaml file.

::

  capture:
    # disable NIC offloading. It's restored when Suricata exits.
    # Enabled by default.
    #disable-offloading: false

Balance as much as you can
~~~~~~~~~~~~~~~~~~~~~~~~~~

Try to use the network card's flow balancing as much as possible ::
 
 for proto in tcp4 udp4 ah4 esp4 sctp4 tcp6 udp6 ah6 esp6 sctp6; do 
    /sbin/ethtool -N eth3 rx-flow-hash $proto sd
 done

This command triggers load balancing using only source and destination IPs. This may be not optimal
in terms of load balancing fairness but this ensures all packets of a flow will reach the same thread
even in the case of IP fragmentation (where source and destination port will not be available for
some fragmented packets).
