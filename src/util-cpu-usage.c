/* Copyright (C) 2026 Open Information Security Foundation
 *
 * You can copy, redistribute or modify this Program under the terms of
 * the GNU General Public License version 2 as published by the Free
 * Software Foundation.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * version 2 along with this program; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA
 * 02110-1301, USA.
 */

/**
 * \file
 *
 * resources.cpu stats: CPU time, cores in use and cgroup CPU limits.
 *
 * Rates (cores in use) are computed from the change in CPU time between
 * two writes of the stats, and peaks are the highest rate seen at a write.
 */

#include "suricata-common.h"
#include "util-cpu-usage.h"

#include "counters.h"
#include "runmodes.h"
#include "suricata.h"
#include "threadvars.h"
#include "tm-threads.h"
#include "util-cgroup.h"
#include "util-debug.h"

#ifdef HAVE_SYS_RESOURCE_H
#include <sys/resource.h>
#endif

/** a rate needs at least this much time between two samples; the stats
 *  can be read more than once per write, e.g. by eve and stats.log */
#define CPU_RATE_MIN_INTERVAL_NS 1000000000ULL

#define NS_PER_SEC 1000000000ULL

/** packet threads tracked for the busiest-worker counter; worker threads
 *  are capped at 1024, see TmThreadsGetWorkerThreadMax() */
#define CPU_THREADS_MAX 2048

static struct {
    /** CPUs the process may run on when the counters are registered */
    uint64_t available;
    /** process CPU time and wall time at the last rate sample */
    uint64_t last_cpu_ns;
    uint64_t last_wall_ns;
    uint64_t used;
    uint64_t used_peak;
    /** packet thread CPU times at the last sample, in thread list order */
    uint64_t thread_cpu_ns[CPU_THREADS_MAX];
#ifdef OS_LINUX
    /** the thread each CPU time belongs to; unix-socket mode replaces the
     *  threads for every pcap, often with as many new ones */
    pthread_t thread_id[CPU_THREADS_MAX];
#endif
    uint32_t nthreads;
    uint64_t last_thread_wall_ns;
    uint64_t busiest;
    uint64_t busiest_peak;
    int cpu_max_fd;
    int cpu_stat_fd;
} cpu = { .cpu_max_fd = -1, .cpu_stat_fd = -1 };

static uint64_t WallNs(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
        return 0;
    return (uint64_t)ts.tv_sec * NS_PER_SEC + (uint64_t)ts.tv_nsec;
}

/** \brief user and system CPU time of the process, in nanoseconds */
static bool ProcessCpuNs(uint64_t *user, uint64_t *sys)
{
#ifdef HAVE_SYS_RESOURCE_H
    struct rusage ru;
    if (getrusage(RUSAGE_SELF, &ru) != 0)
        return false;
    *user = (uint64_t)ru.ru_utime.tv_sec * NS_PER_SEC + (uint64_t)ru.ru_utime.tv_usec * 1000;
    *sys = (uint64_t)ru.ru_stime.tv_sec * NS_PER_SEC + (uint64_t)ru.ru_stime.tv_usec * 1000;
    return true;
#else
    return false;
#endif
}

#ifdef OS_LINUX
/** \brief a packet thread whose CPU clock and affinity can be read; in
 *         library mode the application creates the threads and tv->t is 0 */
static bool ThreadIsLive(ThreadVars *tv)
{
    return tv->t && TmThreadsCheckFlag(tv, THV_INIT_DONE) && !TmThreadsCheckFlag(tv, THV_CLOSED) &&
           !TmThreadsCheckFlag(tv, THV_DEAD);
}
#endif

static uint64_t CounterAvailable(void)
{
    return cpu.available;
}

/** \brief average cores in use by the process since the last sample, in
 *         thousandths of a core */
static uint64_t CounterUsed(void)
{
    uint64_t user, sys;
    const uint64_t now = WallNs();
    if (!ProcessCpuNs(&user, &sys) || now == 0)
        return cpu.used;
    const uint64_t cpu_ns = user + sys;
    if (cpu.last_wall_ns == 0) {
        cpu.last_wall_ns = now;
        cpu.last_cpu_ns = cpu_ns;
        return 0;
    }
    if (now - cpu.last_wall_ns < CPU_RATE_MIN_INTERVAL_NS)
        return cpu.used;
    cpu.used = (cpu_ns - cpu.last_cpu_ns) * 1000 / (now - cpu.last_wall_ns);
    cpu.used_peak = MAX(cpu.used_peak, cpu.used);
    cpu.last_wall_ns = now;
    cpu.last_cpu_ns = cpu_ns;
    return cpu.used;
}

static uint64_t CounterUsedPeak(void)
{
    (void)CounterUsed();
    return cpu.used_peak;
}

/** \brief CPU use of the busiest packet thread since the last sample, in
 *         thousandths of a core */
static uint64_t CounterBusiestWorker(void)
{
#ifdef OS_LINUX
    const uint64_t now = WallNs();
    if (now == 0)
        return cpu.busiest;
    if (cpu.last_thread_wall_ns != 0 && now - cpu.last_thread_wall_ns < CPU_RATE_MIN_INTERVAL_NS)
        return cpu.busiest;

    SCMutexLock(&tv_root_lock);
    uint32_t n = 0;
    for (ThreadVars *tv = tv_root[TVT_PPT]; tv != NULL; tv = tv->next)
        n++;
    n = MIN(n, CPU_THREADS_MAX);
    if (n != cpu.nthreads) {
        /* the thread list changed, start over */
        memset(cpu.thread_cpu_ns, 0, sizeof(cpu.thread_cpu_ns));
        cpu.nthreads = n;
        cpu.last_thread_wall_ns = 0;
    }
    uint64_t busiest = 0;
    uint32_t i = 0;
    for (ThreadVars *tv = tv_root[TVT_PPT]; tv != NULL && i < cpu.nthreads; tv = tv->next, i++) {
        if (!ThreadIsLive(tv))
            continue;
        clockid_t cid;
        struct timespec ts;
        if (pthread_getcpuclockid(tv->t, &cid) != 0 || clock_gettime(cid, &ts) != 0)
            continue;
        const uint64_t ns = (uint64_t)ts.tv_sec * NS_PER_SEC + (uint64_t)ts.tv_nsec;
        const bool same = pthread_equal(cpu.thread_id[i], tv->t) != 0;
        cpu.thread_id[i] = tv->t;
        if (same && cpu.last_thread_wall_ns != 0 && ns >= cpu.thread_cpu_ns[i])
            busiest = MAX(
                    busiest, (ns - cpu.thread_cpu_ns[i]) * 1000 / (now - cpu.last_thread_wall_ns));
        cpu.thread_cpu_ns[i] = ns;
    }
    SCMutexUnlock(&tv_root_lock);

    if (cpu.last_thread_wall_ns != 0) {
        cpu.busiest = busiest;
        cpu.busiest_peak = MAX(cpu.busiest_peak, busiest);
    }
    cpu.last_thread_wall_ns = now;
    return cpu.busiest;
#else
    return 0;
#endif
}

static uint64_t CounterBusiestWorkerPeak(void)
{
    (void)CounterBusiestWorker();
    return cpu.busiest_peak;
}

static uint64_t CounterWorkerThreads(void)
{
    uint64_t n = 0;
    SCMutexLock(&tv_root_lock);
    for (ThreadVars *tv = tv_root[TVT_PPT]; tv != NULL; tv = tv->next)
        n++;
    SCMutexUnlock(&tv_root_lock);
    return n;
}

/** \brief CPUs the packet threads may run on, counted once each */
static uint64_t CounterWorkerCores(void)
{
#ifdef OS_LINUX
    cpu_set_t all;
    CPU_ZERO(&all);
    SCMutexLock(&tv_root_lock);
    for (ThreadVars *tv = tv_root[TVT_PPT]; tv != NULL; tv = tv->next) {
        if (!ThreadIsLive(tv))
            continue;
        cpu_set_t set;
        if (pthread_getaffinity_np(tv->t, sizeof(set), &set) == 0)
            CPU_OR(&all, &all, &set);
    }
    SCMutexUnlock(&tv_root_lock);
    return (uint64_t)CPU_COUNT(&all);
#else
    return 0;
#endif
}

/** \brief worker threads, and the CPUs they may run on, counted once each;
 *         the autofp receive threads and the IPS verdict threads are left out,
 *         since they're expected to share CPUs with the workers */
static void WorkerCpus(uint64_t *threads, uint64_t *cpus)
{
    *threads = 0;
    *cpus = 0;
#ifdef OS_LINUX
    const size_t len = strlen(thread_name_workers);
    cpu_set_t all;
    CPU_ZERO(&all);
    SCMutexLock(&tv_root_lock);
    for (ThreadVars *tv = tv_root[TVT_PPT]; tv != NULL; tv = tv->next) {
        if (!ThreadIsLive(tv) || strncmp(tv->name, thread_name_workers, len) != 0)
            continue;
        cpu_set_t set;
        if (pthread_getaffinity_np(tv->t, sizeof(set), &set) != 0)
            continue;
        CPU_OR(&all, &all, &set);
        (*threads)++;
    }
    SCMutexUnlock(&tv_root_lock);
    *cpus = (uint64_t)CPU_COUNT(&all);
#endif
}

/**
 * \brief warn when there are more worker threads than CPUs they may run on
 *
 * Runs once, after the threads finish their setup. Offline runs can't drop
 * packets, so they're skipped.
 */
void CpuUsageCheckWorkers(void)
{
    if (SCRunmodeGet() == RUNMODE_UNIX_SOCKET || IsRunModeOffline(SCRunmodeGet()))
        return;
    uint64_t threads, cpus;
    WorkerCpus(&threads, &cpus);
    if (cpus > 0 && threads > cpus)
        SCLogWarning("%" PRIu64 " worker threads can run on only %" PRIu64
                     " CPU%s, so threads will share CPUs and may drop packets. Give "
                     "worker-cpu-set more CPUs or set fewer threads.",
                threads, cpus, cpus == 1 ? "" : "s");
}

static uint64_t CounterUserMs(void)
{
    uint64_t user = 0, sys = 0;
    (void)ProcessCpuNs(&user, &sys);
    return user / 1000000;
}

static uint64_t CounterSystemMs(void)
{
    uint64_t user = 0, sys = 0;
    (void)ProcessCpuNs(&user, &sys);
    return sys / 1000000;
}

/** \brief the cgroup's CPU quota from cpu.max, in thousandths of a core;
 *         0 when the quota is "max" */
static uint64_t CounterCgroupLimit(void)
{
    char buf[64];
    if (CgroupReadFile(cpu.cpu_max_fd, buf, sizeof(buf)) < 0)
        return 0;
    unsigned long long quota = 0, period = 0;
    if (sscanf(buf, "%llu %llu", &quota, &period) != 2 || period == 0)
        return 0;
    return (uint64_t)quota * 1000 / period;
}

static uint64_t CounterCgroupUsageMs(void)
{
    return CgroupReadKey(cpu.cpu_stat_fd, "usage_usec") / 1000;
}

static uint64_t CounterCgroupThrottledMs(void)
{
    return CgroupReadKey(cpu.cpu_stat_fd, "throttled_usec") / 1000;
}

static uint64_t CounterCgroupThrottledPeriods(void)
{
    return CgroupReadKey(cpu.cpu_stat_fd, "nr_throttled");
}

/**
 * \brief read the CPUs available, start measuring cores in use, and open
 *        the cgroup CPU files
 *
 * Runs once, from PostConfLoadedSetup, before the threads start and before
 * the Landlock sandbox is applied. In unix-socket mode the counters are
 * registered again for every pcap file and reuse what this sets up.
 */
void CpuUsageSetup(void)
{
#ifdef OS_LINUX
    cpu_set_t set;
    if (sched_getaffinity(0, sizeof(set), &set) == 0)
        cpu.available = (uint64_t)CPU_COUNT(&set);
#endif
    /* start measuring cores in use now, so the first stats write reports
     * the average since startup */
    uint64_t user, sys;
    if (ProcessCpuNs(&user, &sys)) {
        cpu.last_cpu_ns = user + sys;
        cpu.last_wall_ns = WallNs();
    }
    cpu.cpu_max_fd = CgroupOpen("cpu.max");
    cpu.cpu_stat_fd = CgroupOpen("cpu.stat");
}

/** \brief register the resources.cpu counters; runs from PreRunInit */
void CpuUsageRegisterGlobalCounters(void)
{
    StatsRegisterGlobalCounter("resources.cpu.available", CounterAvailable);
    StatsRegisterGlobalCounter("resources.cpu.workers.threads", CounterWorkerThreads);
    StatsRegisterGlobalCounter("resources.cpu.workers.cores", CounterWorkerCores);
    StatsRegisterGlobalCounter("resources.cpu.used.millicores", CounterUsed);
    StatsRegisterGlobalCounter("resources.cpu.used.peak_millicores", CounterUsedPeak);
    StatsRegisterGlobalCounter("resources.cpu.busiest_worker.millicores", CounterBusiestWorker);
    StatsRegisterGlobalCounter(
            "resources.cpu.busiest_worker.peak_millicores", CounterBusiestWorkerPeak);
    StatsRegisterGlobalCounter("resources.cpu.time.user_ms", CounterUserMs);
    StatsRegisterGlobalCounter("resources.cpu.time.system_ms", CounterSystemMs);
    /* a cpu.max quota of "max" means the group has no limit */
    if (CounterCgroupLimit() != 0)
        StatsRegisterGlobalCounter("resources.cpu.cgroup.limit_millicores", CounterCgroupLimit);
    if (cpu.cpu_stat_fd >= 0) {
        StatsRegisterGlobalCounter("resources.cpu.cgroup.usage_ms", CounterCgroupUsageMs);
        StatsRegisterGlobalCounter("resources.cpu.cgroup.throttled_ms", CounterCgroupThrottledMs);
        StatsRegisterGlobalCounter(
                "resources.cpu.cgroup.throttled_periods", CounterCgroupThrottledPeriods);
    }
}
