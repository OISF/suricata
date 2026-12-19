.. _memory-sizing:

Memory and CPU Sizing
=====================

Suricata can estimate how much memory a configuration needs, check that estimate against a limit
at startup, and report its memory and CPU use in the stats. Together they let you size a sensor:
start with the estimate, run with typical traffic, and use the peaks and drop counters to
decide whether to give Suricata less or more.

Estimating Memory
-----------------

Run Suricata with ``--memory-analysis`` on the sensor, with the configuration, rules and capture
options it will run with::

  suricata -c /etc/suricata/suricata.yaml --af-packet --memory-analysis

Suricata loads the rules, creates its threads, prints the estimate and exits before it processes
any packet. Capture buffers such as AF_PACKET rings are counted from their settings but not created.
The same data is written to ``memory-analysis.json`` in the log directory. Without a capture
option, Suricata loads the configuration and rules only, and estimates the packet pools as one
worker per CPU.

With NFQ, DPDK or AF_XDP, stop the Suricata that is running on the sensor first: the analysis
opens the queue, the ports or the sockets the same way a normal start does. Do the same for
AF_PACKET with ``xdp-filter-file`` and without ``pinned-maps``: the analysis loads its own XDP
filter on the interface, replacing the running Suricata's, and leaves it there when it exits.

The estimate is the most memory the configuration can use. It adds up:

- the memory in use when setup starts, and what setup allocates outside the memcaps, such as
  outputs and datasets defined in ``suricata.yaml``
- the detection engine, counted twice when detection is enabled: a rule reload builds the new
  engine before it frees the old one
- when detection is enabled, a second set of the workers' detection contexts, which a rule reload
  also builds before it frees the old ones
- what the threads allocate when they start, such as packet pools and detection buffers
- capture buffers (AF_PACKET rings)
- every memcap at its full size, leaving out the memcaps of disabled app-layer parsers
- the headroom (see below)

Example, with the notes at the end of some lines shortened::

  memory analysis (worst case, measured with heap statistics):
    process before setup                             11.51 MiB
    setup outside memcaps                             6.69 MiB
    detection engine                                  1.18 GiB  (2 x 603.46 MiB, ...)
    threads                                         201.88 MiB  (16 packet threads: W 16; ...)
    detection thread contexts                       109.72 MiB  (16 x 6.86 MiB, ...)
    capture buffers                                   4.00 MiB
    flow.memcap                                     128.00 MiB  (6.82 MiB in use)
    ...
    headroom                                        250.47 MiB
    total                                             2.69 GiB
    per packet thread                                12.87 MiB  (...)

Check the ``threads`` line after changing worker settings. For AF_PACKET, the number of worker
threads comes from the interface's ``threads`` setting. When ``threading.set-cpu-affinity`` is
``yes``, the ``threads`` setting of ``worker-cpu-set`` limits that number; the list of worker CPUs
only decides which CPUs the threads run on.

The estimate does not include memory for protocols without a memcap, such as DNS, TLS and SMB
state, datasets that grow while Suricata runs, or hugepage memory used by DPDK and Napatech. Use the
headroom to cover the first two.

Checking a Limit at Startup
---------------------------

::

  resources:
    memory:
      limit: 8 GiB
      headroom: 10%
      report-only: no

``limit`` is the most memory Suricata may use, as a size such as ``8 GiB``.
``--memory-limit=<size>`` sets it on the command line. Without a limit, which is the default,
Suricata doesn't check the estimate. ``headroom`` is added to the estimate, as a size or as a
percentage of the estimate; by default there is none.

With a limit set, Suricata checks the estimate twice at startup: before it loads the rules, and
after its threads start, before it processes any packet. When the estimate is larger than the
limit, Suricata logs both numbers and exits with an error. A memcap set to no limit also stops
startup, since its memory can't be estimated; this applies to the ``stream``,
``stream.reassembly``, ``app-layer.protocols.http`` and ``app-layer.protocols.ftp`` memcaps.
The ``suricata.yaml`` shipped with Suricata leaves ``app-layer.protocols.http.memcap`` unset,
which means no limit, so set it before you set a limit.

With ``report-only: yes`` or ``--memory-report``, an estimate over the limit and a memcap with no
limit are logged as warnings and Suricata continues. With a limit set, ``-T`` checks its
estimate the same way; without one, it doesn't estimate.
``-T`` creates no threads, so its estimate leaves out the threads and their packet pools, the
detection thread contexts and the capture buffers, and is lower than the one checked at startup.
Size the limit with ``--memory-analysis``.

With ``detect.delayed-detect`` enabled, the rules load after the second check, so that check leaves
out the detection engine and logs a warning. Once the rules load, Suricata adds the detection
engine to the estimate and the stats, and logs the new estimate against the limit. Suricata is
already processing packets by then, so an estimate over the limit doesn't stop it, and memory the
traffic uses while the rules load is counted as part of the detection engine.
``--memory-analysis`` loads the rules first, so use it to size such a sensor.

Turning the Statistics On and Off
---------------------------------

::

  resources:
    enabled: no
    memory:
      heap: no

``resources.enabled`` turns the ``resources`` section of the stats event on and off. It is off by
default, so a normal start does none of the measuring this page describes. Turn it on while sizing
a sensor. ``--memory-analysis`` and a memory limit work either way.

The ``heap`` counters are off by default, because reading the heap can make packet threads wait
while it runs: with glibc it took 68 ms per stats write on a sensor with 16 worker threads. Set
``resources.memory.heap: yes`` to report them. The sizing workflow below uses
``heap.uncapped_peak`` to set the headroom, so turn them on while sizing a sensor.

Memory Statistics
-----------------

The stats event has a ``resources.memory`` section, in bytes. For example, with
``resources.memory.heap: yes`` and some memcaps left out:

.. code-block:: json

  "resources": {
    "memory": {
      "limit": 8589934592,
      "estimate": { "worst_case": 2557653168, "headroom": 232513920 },
      "rss": { "current": 937623552, "peak": 937627648 },
      "cgroup": {
        "current": 1342177280, "peak": 1610612736, "limit": 4294967296,
        "events": { "high": 0, "max": 0, "oom_kill": 0 }
      },
      "heap": {
        "in_use": 904899008, "startup": 870803168, "uncapped": 397040,
        "uncapped_peak": 397040
      },
      "memcaps": {
        "in_use": 33698800, "peak": 33698800, "total": 809500672,
        "flow": { "in_use": 7154304, "peak": 7154304, "total": 134217728 },
        "reassembly": { "in_use": 1835008, "peak": 1835008, "total": 268435456 }
      },
      "capture_buffers": 0
    }
  }

======================= ===============================================================
Counter                 Description
======================= ===============================================================
limit                   The configured limit. Left out when none is set.
estimate.worst_case     The estimate from the startup check after the threads start.
estimate.headroom       The headroom added to that estimate. Left out when none is set.
rss.current             Memory Suricata has in RAM.
rss.peak                The highest ``rss.current`` since Suricata started.
cgroup.current          Memory the kernel counts against Suricata's cgroup, including page
                        cache.
cgroup.peak             The highest ``cgroup.current`` since the cgroup was created.
cgroup.limit            The cgroup's memory limit (``memory.max``). Left out when the
                        cgroup has none.
cgroup.events.high      Times the cgroup went over ``memory.high`` and the kernel started
                        reclaiming memory from it.
cgroup.events.max       Times the cgroup reached ``memory.max``.
cgroup.events.oom_kill  Processes in the cgroup the kernel killed for running out of
                        memory.
heap.in_use             Memory Suricata has allocated and not freed.
heap.startup            Memory allocated outside the memcaps by the time the threads start.
                        It does not grow with traffic.
heap.uncapped           Memory outside the memcaps that has grown since startup.
heap.uncapped_peak      The highest ``heap.uncapped``.
memcaps.in_use          Memory in use under the memcaps. A memcap with no limit adds
                        nothing to ``memcaps.total``, so ``in_use`` can then be larger
                        than ``total``.
memcaps.peak            The highest ``memcaps.in_use``.
memcaps.total           The sum of the memcaps.
memcaps.<name>          ``in_use``, ``peak`` and ``total`` for one memcap: ``flow``,
                        ``stream``, ``reassembly``, ``defrag``, ``host``, ``ippair``,
                        ``http``, ``http_byterange``, ``ftp`` or ``thresholds``. A
                        ``total`` of 0 means no limit for ``stream``, ``reassembly``,
                        ``http`` and ``ftp``.
capture_buffers         Capture buffers, such as AF_PACKET rings.
======================= ===============================================================

``heap.uncapped`` is ``heap.in_use`` minus ``heap.startup`` and ``memcaps.in_use``, or 0 when the
heap is below their sum. The ``heap`` counters are reported when ``resources.memory.heap`` is
``yes``, with glibc 2.33 or later, jemalloc or tcmalloc. The ``cgroup`` counters are reported
when Suricata runs in a cgroup v2 group; they cover the whole group, so they include other
processes when Suricata shares it.

Peaks other than ``rss.peak`` and ``cgroup.peak`` are the highest values seen when the stats were
written, so a short spike between two writes can be missed.

In unix-socket mode Suricata doesn't check the limit, so ``limit``, ``estimate``,
``heap.startup``, ``heap.uncapped`` and ``heap.uncapped_peak`` are left out.

CPU Statistics
--------------

The ``resources.cpu`` section:

.. code-block:: json

  "cpu": {
    "available": 16,
    "workers": { "threads": 17, "cores": 16 },
    "used": { "millicores": 1579, "peak_millicores": 5043 },
    "busiest_worker": { "millicores": 990, "peak_millicores": 1000 },
    "time": { "user_ms": 761300, "system_ms": 82400 },
    "cgroup": {
      "limit_millicores": 8000, "usage_ms": 846000, "throttled_ms": 0,
      "throttled_periods": 0
    }
  }

=================================== ===================================================
Counter                             Description
=================================== ===================================================
available                           CPUs Suricata may run on.
workers.threads                     Packet threads.
workers.cores                       CPUs the packet threads may run on. Fewer cores than
                                    threads means threads share cores.
used.millicores                     Cores Suricata used since the previous stats write,
                                    in thousandths of a core: 1500 is one and a half
                                    cores.
used.peak_millicores                The highest ``used.millicores``.
busiest_worker.millicores           CPU use of the busiest packet thread since the
                                    previous stats write. 1000 means that thread was
                                    busy the whole time.
busiest_worker.peak_millicores      The highest ``busiest_worker.millicores``.
time.user_ms, time.system_ms        CPU time Suricata used since it started.
cgroup.limit_millicores             The cgroup's CPU quota (``cpu.max``). Left out when
                                    the cgroup has none.
cgroup.usage_ms                     CPU time the whole cgroup used.
cgroup.throttled_ms                 Time the cgroup's threads were stopped because the
                                    cgroup had used its CPU quota.
cgroup.throttled_periods            Periods in which that happened.
=================================== ===================================================

The first stats write after startup reports ``busiest_worker`` as 0, since a rate needs two
samples. ``available``, ``workers.cores`` and ``busiest_worker`` are measured on Linux only and
read 0 on other systems.

On Linux, Suricata warns at startup when there are more worker threads than CPUs they may run on,
for example ``threads: 16`` with eight CPUs in ``worker-cpu-set``. The threads will share CPUs and
may drop packets. Reading a pcap doesn't warn.

Sizing a Sensor
---------------

Start with the ``--memory-analysis`` estimate, run the sensor with typical traffic, and then read
the stats:

.. list-table::
   :header-rows: 1
   :widths: 45 55

   * - What the stats show
     - What to do
   * - ``rss.peak`` or ``cgroup.peak`` well below ``estimate.worst_case``, and memcap peaks well
       below their totals
     - Lower the memcaps whose ``peak`` stays far below their ``total``, then rerun
       ``--memory-analysis`` and lower the limit.
   * - A memcap ``peak`` at its ``total``
     - Check the counters for memcap drops in the stats (for example ``flow.memcap``,
       ``tcp.ssn_memcap_drop``, ``tcp.segment_memcap_drop``, ``http.memcap`` and ``ftp.memcap``). If
       they grow, raise that memcap.
   * - ``cgroup.events.max`` or ``oom_kill`` above 0
     - Give the cgroup more memory, or lower the memcaps.
   * - ``heap.uncapped_peak`` near the headroom
     - Raise the headroom.
   * - ``used.peak_millicores`` well below ``workers.threads`` × 1000, no capture drops, and
       ``busiest_worker.peak_millicores`` well below 1000
     - Use fewer worker threads.
   * - Capture drops (``capture.kernel_drops``) in short bursts, with
       ``busiest_worker.peak_millicores`` below 1000
     - Raise the capture ring size, for AF_PACKET the interface's ``ring-size``. ``capture_buffers``
       and ``--memory-analysis`` show the memory the rings take.
   * - Capture drops (``capture.kernel_drops``) with ``busiest_worker.peak_millicores`` near 1000
     - Add worker threads or CPUs, or spread the traffic more evenly across threads. If the
       per-thread stats (the stats output's ``threads`` setting) show the drops on one thread, a few
       large flows are landing on it, and more threads, CPUs or memory won't help.
   * - ``cgroup.throttled_ms`` growing
     - Raise the cgroup's CPU quota.

Sizing Workflow
---------------

Sizing usually takes a few rounds:

1. Set ``resources.enabled: yes`` and ``resources.memory.heap: yes`` for the sizing runs. Set the
   worker threads and memcaps you expect to need, then run ``--memory-analysis`` on the sensor
   with its capture options. Give the container or cgroup at least the estimate, and set
   ``resources.memory.limit`` to the same value so Suricata refuses to start when a later change
   no longer fits.
2. Run with typical traffic, including the busiest hours, and keep the stats.
3. Read the stats with the table above, then change the settings below: lower the memcaps whose
   ``peak`` stays far below their ``total``, raise the ones whose drop counters grow, and adjust
   the worker threads from ``used`` and ``busiest_worker``.
4. Run ``--memory-analysis`` again for the new estimate, set the limit to it, and repeat from step
   2 until no drop counter grows.

The drop counters decide whether a memcap is too small. A memcap can fill and refuse memory
between two stats writes while its ``peak`` stays below its ``total``.

Before raising a memcap, check whether its drop counter grows steadily or jumps in a few stats
writes. Steady growth means the memcap is too small for the traffic. A few large jumps mean a
burst of traffic, such as a scan, filled it: raise the memcap to absorb such bursts, or keep it
and accept that some sessions are dropped while they last. The memcap exception policies decide
what happens to that traffic.

==================== ============================================== ================================
Stats name           Setting                                        Drop counters
==================== ============================================== ================================
``flow``             ``flow.memcap``                                ``flow.memcap``
``stream``           ``stream.memcap``                              ``tcp.ssn_memcap_drop``
``reassembly``       ``stream.reassembly.memcap``                   ``tcp.segment_memcap_drop``
``defrag``           ``defrag.memcap``
``host``             ``host.memcap``
``ippair``           ``ippair.memcap``
``http``             ``app-layer.protocols.http.memcap``            ``http.memcap``
``http_byterange``   ``app-layer.protocols.http.byterange.memcap``
``ftp``              ``app-layer.protocols.ftp.memcap``             ``ftp.memcap``
``thresholds``       ``detect.thresholds.memcap``
==================== ============================================== ================================

The headroom is ``resources.memory.headroom``.

Example
~~~~~~~

These rounds used the ET Pro rules and a set of 217 pcap files (83 million packets), with 16
worker threads, 16 CPUs and ``resources.memory.heap: yes``.

Round 1, with ``resources.memory.limit: 1 GiB``: Suricata refused to start. The estimate after the
threads started was 2.17 GiB.

Round 2, with the limit at 2.5 GiB and ``headroom: 10%`` (estimate 2.38 GiB): Suricata ran. The
stats showed:

- ``rss.peak`` at 1.32 GiB, about half of the estimate
- ``flow`` and ``stream`` at their totals (128 MiB and 64 MiB), with 191,593 ``flow.memcap`` and
  330,640 ``tcp.ssn_memcap_drop`` drops
- ``reassembly`` at 9% of 256 MiB, and ``http``, ``http_byterange``, ``ftp``, ``host`` and
  ``ippair`` at 3% or less of their totals
- ``heap.uncapped_peak`` at 223 MiB, just over the 222 MiB of headroom
- ``busiest_worker.peak_millicores`` at 999 while ``used`` peaked at 2.75 cores: one thread was
  busy all the time and most workers were idle

Round 3 doubled ``flow.memcap`` and ``stream.memcap``, lowered ``stream.reassembly.memcap`` to 64
MiB, ``app-layer.protocols.http.memcap`` to 16 MiB, ``app-layer.protocols.http.byterange.memcap``
and ``app-layer.protocols.ftp.memcap`` to 8 MiB and ``host.memcap``, ``ippair.memcap`` and
``detect.thresholds.memcap`` to 4 MiB, and raised the headroom to 15%. The estimate fell to 2.21
GiB and the limit to 2.3 GiB. The stats showed:

- ``rss.peak`` at 1.50 GiB, still well below the estimate
- ``flow.memcap`` drops down from 191,593 to 17
- ``tcp.ssn_memcap_drop`` up to 451,119 and 1,107 ``tcp.segment_memcap_drop`` drops: with fewer
  flows dropped, more sessions reached the stream memcap, and ``reassembly`` became too small,
  although their peaks read 89% and 45%
- ``heap.uncapped_peak`` at 234 MiB, within the 295 MiB of headroom

Round 4 raised ``flow.memcap`` to 320 MiB, ``stream.memcap`` to 256 MiB and
``stream.reassembly.memcap`` to 128 MiB. The estimate rose to 2.50 GiB and the limit to 2.6 GiB.
The stats showed:

- ``rss.peak`` at 1.66 GiB
- no ``flow.memcap`` or ``tcp.segment_memcap_drop`` drops, with ``flow`` at 90% of its total and
  ``reassembly`` at 16%
- ``tcp.ssn_memcap_drop`` down to 117,845, with ``stream`` at its total
- ``heap.uncapped_peak`` at 242 MiB, within the 334 MiB of headroom

In every round nearly all drops came in the first 32 seconds, in one or two stats writes: a burst
of new TCP sessions early in the pcap set filled the memcaps, while the rest of the traffic never
did. Each larger ``stream.memcap`` let more sessions in, but raising it further would only absorb
that burst. Keeping it at 256 MiB accepts dropped sessions during such bursts.
The number of alerts changed by less than 0.2% across the rounds.
