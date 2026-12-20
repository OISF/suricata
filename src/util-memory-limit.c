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
 * Startup memory estimate, memory limit check and resources.memory stats.
 *
 * The estimate is the worst case: memory in use before setup, what setup,
 * rule loading and thread setup allocate outside the memcaps (from heap
 * statistics when available, RSS otherwise), the detection engine a second
 * time when detection is enabled since a rule reload holds two engines,
 * capture buffers, every memcap in full, and headroom.
 *
 * Two checks run at startup when resources.memory.limit is set:
 *
 * - after PreRunInit, before rules load: RSS outside the memcaps plus every
 *   memcap in full. This leaves out the detection engine and the threads,
 *   so it is the smallest the estimate can be.
 * - after all threads finish their setup and before they process packets:
 *   the worst-case estimate above.
 *
 * Either check stops Suricata when the estimate exceeds the limit, unless
 * resources.memory.report-only is set.
 */

#include "suricata-common.h"
#include "util-memory-limit.h"

#include "app-layer-ftp.h"
#include "app-layer-htp-mem.h"
#include "app-layer-htp-range.h"
#include "app-layer-parser.h"
#include "conf.h"
#include "counters.h"
#include "decode.h"
#include "defrag-hash.h"
#include "detect-engine-threshold.h"
#include "detect-engine.h"
#include "flow.h"
#include "host.h"
#include "ippair.h"
#include "runmodes.h"
#include "stream-tcp-reassemble.h"
#include "stream-tcp.h"
#include "suricata.h"
#include "threadvars.h"
#include "tm-threads.h"
#include "util-conf.h"
#include "util-cpu.h"
#include "util-debug.h"
#include "util-byte.h"
#include "util-cgroup.h"
#include "util-misc.h"

#ifdef HAVE_SYS_RESOURCE_H
#include <sys/resource.h>
#endif

#ifdef OS_WIN32
/* version 2 takes GetProcessMemoryInfo from kernel32 instead of psapi */
#define PSAPI_VERSION 2
#include <psapi.h>
#endif

#ifdef HAVE_DLFCN_H
#include <dlfcn.h>
#endif

/* mallinfo2() was added in glibc 2.33 */
#if defined(__GLIBC__) && (__GLIBC__ > 2 || (__GLIBC__ == 2 && __GLIBC_MINOR__ >= 33))
#include <malloc.h>
#define HAVE_MALLINFO2 1
#endif

extern uint32_t max_pending_packets;

/** gperftools tcmalloc: MallocExtension_GetNumericProperty() */
typedef int (*TcmallocGetPropertyFunc)(const char *, size_t *);
/** jemalloc: mallctl() */
typedef int (*JemallocCtlFunc)(const char *, void *, size_t *, void *, size_t);

/** the allocator behind malloc(), found once at startup */
static struct {
    /** allocator name, NULL when its heap statistics can't be read */
    const char *name;
    TcmallocGetPropertyFunc tcmalloc_get;
    JemallocCtlFunc jemalloc_ctl;
    bool glibc;
} heap;

typedef struct MemoryLimitMemcap_ {
    /** configuration key, used as the name in reports */
    const char *name;
    /** name under resources.memory.memcaps in the stats */
    const char *stats_name;
    uint64_t (*GetMemcap)(void);
    uint64_t (*GetMemuse)(void);
    /** a memcap of 0 means no limit, instead of nothing allowed */
    bool zero_is_unlimited;
    /** the app-layer parser the memcap belongs to, ALPROTO_UNKNOWN for none */
    AppProto alproto;
} MemoryLimitMemcap;

static const MemoryLimitMemcap memcaps[] = {
    { "flow.memcap", "flow", FlowGetMemcap, FlowGetMemuse, false, ALPROTO_UNKNOWN },
    { "stream.memcap", "stream", StreamTcpGetMemcap, StreamTcpMemuseCounter, true,
            ALPROTO_UNKNOWN },
    { "stream.reassembly.memcap", "reassembly", StreamTcpReassembleGetMemcap,
            StreamTcpReassembleMemuseGlobalCounter, true, ALPROTO_UNKNOWN },
    { "defrag.memcap", "defrag", DefragTrackerGetMemcap, DefragTrackerGetMemuse, false,
            ALPROTO_UNKNOWN },
    { "host.memcap", "host", HostGetMemcap, HostGetMemuse, false, ALPROTO_UNKNOWN },
    { "ippair.memcap", "ippair", IPPairGetMemcap, IPPairGetMemuse, false, ALPROTO_UNKNOWN },
    { "app-layer.protocols.http.memcap", "http", HTPGetMemcap, HTPMemuseGlobalCounter, true,
            ALPROTO_HTTP1 },
    { "app-layer.protocols.http.byterange.memcap", "http_byterange",
            HTPByteRangeMemcapGlobalCounter, HTPByteRangeMemuseGlobalCounter, false,
            ALPROTO_HTTP1 },
    { "app-layer.protocols.ftp.memcap", "ftp", FTPGetMemcap, FTPMemuseGlobalCounter, true,
            ALPROTO_FTP },
    { "detect.thresholds.memcap", "thresholds", ThresholdMemcapCounter, ThresholdMemuseCounter,
            false, ALPROTO_UNKNOWN },
};

static struct {
    /** limit in bytes, 0 when no limit is set */
    uint64_t limit;
    /** headroom as a percentage of the estimate, used when headroom_bytes is 0 */
    uint32_t headroom_pct;
    uint64_t headroom_bytes;
    bool report_only;
    bool analysis_mode;
    /** resources.enabled isn't yes, which leaves out every resources.* counter */
    bool stats_disabled;
    /** resources.memory.heap: yes, which adds the heap.* counters */
    bool heap_stats;
    /** RSS, heap in use and the memcaps' memuse at each sample point */
    uint64_t sample_rss[MEMORY_SAMPLE_MAX];
    uint64_t sample_heap[MEMORY_SAMPLE_MAX];
    uint64_t sample_memuse[MEMORY_SAMPLE_MAX];
    bool sampled[MEMORY_SAMPLE_MAX];
    /** worst-case estimate from the check after thread setup, 0 until it runs */
    uint64_t estimate_init;
    /** heap (or RSS) outside the memcaps at thread setup, set with estimate_init */
    uint64_t startup_alloc;
    /** the process's cgroup v2 memory.current and memory.peak, kept open
     *  across the Landlock sandbox; -1 when not available */
    int cgroup_current_fd;
    int cgroup_peak_fd;
    int cgroup_max_fd;
    int cgroup_events_fd;
    /** highest values seen when the stats were written */
    uint64_t memcaps_peak;
    uint64_t memcap_peak[16];
    uint64_t uncapped_peak;
    /** headroom in bytes added by the most recent estimate */
    uint64_t headroom_used;
    /** size of one detection thread context and the number of flow workers,
     *  measured after thread setup */
    uint64_t detect_ctx_size;
    uint32_t detect_ctx_cnt;
} mlimit = {
    .cgroup_current_fd = -1,
    .cgroup_peak_fd = -1,
    .cgroup_max_fd = -1,
    .cgroup_events_fd = -1,
};

/** capture buffers mapped by the capture threads, e.g. AF_PACKET rings */
SC_ATOMIC_DECLARE(uint64_t, capture_bytes);
/** set when detect.delayed-detect has loaded the rules; the stats thread
 *  then starts heap.uncapped_peak over */
SC_ATOMIC_DECLARE(bool, uncapped_peak_reset);

void MemoryLimitCaptureAdd(uint64_t bytes)
{
    (void)SC_ATOMIC_ADD(capture_bytes, bytes);
}

void MemoryLimitCaptureSub(uint64_t bytes)
{
    (void)SC_ATOMIC_SUB(capture_bytes, bytes);
}

uint64_t MemoryLimitCaptureGet(void)
{
    return SC_ATOMIC_GET(capture_bytes);
}

void MemoryLimitSetAnalysisMode(void)
{
    mlimit.analysis_mode = true;
}

bool MemoryLimitIsAnalysisMode(void)
{
    return mlimit.analysis_mode;
}

#ifdef OS_LINUX
/**
 * \brief read a file that is kept open, from its start, into buf
 *
 * The /proc and /sys files read here are opened before the Landlock sandbox
 * is applied, since it denies opening them afterwards.
 *
 * \retval bytes read, or -1 on error
 */
static ssize_t ReadOpenFile(int fd, char *buf, size_t len)
{
    if (fd < 0 || len == 0)
        return -1;
    ssize_t r = pread(fd, buf, len - 1, 0);
    if (r < 0)
        return -1;
    buf[r] = '\0';
    return r;
}
#endif

/** \brief current resident set size of the process in bytes, 0 if unknown */
uint64_t MemoryLimitGetRss(void)
{
#ifdef OS_LINUX
    /* opened on the first call, the sample taken at the start of
     * PostConfLoadedSetup, before any thread starts or Landlock applies.
     * The file belongs to the process that opened it, so open it again in
     * the child after -D forks; the PRERUN sample does that, also before
     * Landlock applies. */
    static int statm_fd = -2;
    static pid_t statm_pid = 0;
    if (statm_fd == -2 || statm_pid != getpid()) {
        if (statm_fd >= 0)
            close(statm_fd);
        statm_fd = open("/proc/self/statm", O_RDONLY | O_CLOEXEC);
        statm_pid = getpid();
    }
    char buf[128];
    if (ReadOpenFile(statm_fd, buf, sizeof(buf)) < 0)
        return 0;
    unsigned long long size = 0, resident = 0;
    if (sscanf(buf, "%llu %llu", &size, &resident) != 2)
        return 0;
    long page_size = sysconf(_SC_PAGESIZE);
    if (page_size <= 0)
        return 0;
    return (uint64_t)resident * (uint64_t)page_size;
#elif defined(OS_WIN32)
    PROCESS_MEMORY_COUNTERS pmc;
    if (!GetProcessMemoryInfo(GetCurrentProcess(), &pmc, sizeof(pmc)))
        return 0;
    return (uint64_t)pmc.WorkingSetSize;
#else
    /* no portable way to read the current RSS; the peak is the closest value */
    return MemoryLimitGetRssPeak();
#endif
}

/** \brief largest resident set size the process has reached, in bytes */
uint64_t MemoryLimitGetRssPeak(void)
{
#ifdef HAVE_SYS_RESOURCE_H
    struct rusage ru;
    if (getrusage(RUSAGE_SELF, &ru) != 0)
        return 0;
#ifdef __APPLE__
    const uint64_t peak = (uint64_t)ru.ru_maxrss;
#else
    /* Linux and the BSDs report kilobytes */
    const uint64_t peak = (uint64_t)ru.ru_maxrss * 1024;
#endif
#ifdef OS_LINUX
    /* the kernel updates the peak lazily, so it can trail the current RSS */
    return MAX(peak, MemoryLimitGetRss());
#else
    return peak;
#endif
#elif defined(OS_WIN32)
    PROCESS_MEMORY_COUNTERS pmc;
    if (!GetProcessMemoryInfo(GetCurrentProcess(), &pmc, sizeof(pmc)))
        return 0;
    return (uint64_t)pmc.PeakWorkingSetSize;
#else
    return 0;
#endif
}

#ifdef HAVE_DLFCN_H
/** \brief true when both symbols are defined in the same loaded object */
static bool SameObject(void *a, void *b)
{
    Dl_info ia, ib;
    if (a == NULL || b == NULL)
        return false;
    if (dladdr(a, &ia) == 0 || dladdr(b, &ib) == 0)
        return false;
    return ia.dli_fbase == ib.dli_fbase;
}
#endif

/**
 * \brief find the allocator behind malloc() and how to read its heap use
 *
 * A preloaded or linked allocator replaces malloc() for the life of the
 * process, so this runs once. An allocator's statistics function is used
 * only when it is defined in the same object as malloc(): a library can be
 * loaded without being the allocator in use, and glibc's mallinfo2()
 * reports 0 when another allocator replaces malloc().
 */
static void HeapStatsSetup(void)
{
#ifdef HAVE_DLFCN_H
    void *m = dlsym(RTLD_DEFAULT, "malloc");
    void *f = dlsym(RTLD_DEFAULT, "MallocExtension_GetNumericProperty");
    if (SameObject(m, f)) {
        heap.tcmalloc_get = (TcmallocGetPropertyFunc)f;
        heap.name = "tcmalloc";
        return;
    }
    f = dlsym(RTLD_DEFAULT, "mallctl");
    if (SameObject(m, f)) {
        heap.jemalloc_ctl = (JemallocCtlFunc)f;
        heap.name = "jemalloc";
        return;
    }
#ifdef HAVE_MALLINFO2
    f = dlsym(RTLD_DEFAULT, "mallinfo2");
    if (SameObject(m, f)) {
        heap.glibc = true;
        heap.name = "glibc";
        return;
    }
#endif
#endif
}

uint64_t MemoryLimitGetHeapInUse(void);

/** \brief find the allocator, then drop it if its statistics read as 0
 *
 *  A read of 0 means the statistics are unavailable, for example a jemalloc
 *  built without statistics. This read also takes jemalloc's first refresh,
 *  which its first mallctl() call does on its own. */
static void HeapStatsInit(void)
{
    static bool done = false;
    if (done)
        return;
    done = true;
    HeapStatsSetup();
    if (heap.name != NULL && MemoryLimitGetHeapInUse() == 0) {
        SCLogConfig("heap statistics from %s read as 0, not using them", heap.name);
        memset(&heap, 0, sizeof(heap));
    }
}

/** \brief bytes allocated through malloc() and not yet freed, 0 if unknown */
uint64_t MemoryLimitGetHeapInUse(void)
{
    if (heap.tcmalloc_get != NULL) {
        size_t v = 0;
        if (heap.tcmalloc_get("generic.current_allocated_bytes", &v) == 0)
            return 0;
        return (uint64_t)v;
    }
    if (heap.jemalloc_ctl != NULL) {
        /* jemalloc statistics are a snapshot that writing "epoch" refreshes */
        uint64_t epoch = 1;
        size_t sz = sizeof(epoch);
        (void)heap.jemalloc_ctl("epoch", &epoch, &sz, &epoch, sz);
        size_t v = 0;
        sz = sizeof(v);
        if (heap.jemalloc_ctl("stats.allocated", &v, &sz, NULL, 0) != 0)
            return 0;
        return (uint64_t)v;
    }
#ifdef HAVE_MALLINFO2
    if (heap.glibc) {
        struct mallinfo2 mi = mallinfo2();
        return (uint64_t)mi.uordblks + (uint64_t)mi.hblkhd;
    }
#endif
    return 0;
}

static uint64_t MemcapMemuseTotal(void)
{
    uint64_t total = 0;
    for (size_t i = 0; i < ARRAY_SIZE(memcaps); i++)
        total += memcaps[i].GetMemuse();
    return total;
}

/** \brief heap in use, or RSS when the heap statistics are unavailable */
static uint64_t MemNow(void)
{
    return heap.name != NULL ? MemoryLimitGetHeapInUse() : MemoryLimitGetRss();
}

/**
 * \brief measure one detection thread context
 *
 * A rule reload builds a new detection context for every flow worker before
 * it frees the old ones. Build one the same way while the threads are paused
 * after their setup, measure it and free it.
 */
static void MeasureDetectThreadCtx(void)
{
    if (!DetectEngineEnabled())
        return;
    DetectEngineCtx *de_ctx = DetectEngineGetCurrent();
    if (de_ctx == NULL)
        return;
    /* the same locks, in the same order, as a rule reload: building a
     * multi-tenant context needs the master lock */
    DetectEngineMasterLock();
    SCMutexLock(&tv_root_lock);
    ThreadVars *worker = NULL;
    uint32_t cnt = 0;
    for (ThreadVars *tv = tv_root[TVT_PPT]; tv != NULL; tv = tv->next) {
        if ((tv->tmm_flags & TM_FLAG_FLOWWORKER_TM) == 0)
            continue;
        if (worker == NULL)
            worker = tv;
        cnt++;
    }
    if (worker != NULL) {
        const uint64_t before = MemNow();
        DetectEngineThreadCtx *det_ctx = DetectEngineThreadCtxInitForReload(worker, de_ctx, 1);
        if (det_ctx != NULL) {
            const uint64_t after = MemNow();
            mlimit.detect_ctx_size = after > before ? after - before : 0;
            mlimit.detect_ctx_cnt = cnt;
            DetectEngineThreadCtxDeinit(NULL, det_ctx);
        }
    }
    SCMutexUnlock(&tv_root_lock);
    DetectEngineMasterUnlock();
    DetectEngineDeReference(&de_ctx);
}

/** \brief true when something reads the samples: a limit, --memory-analysis
 *         or the resources stats */
static bool SamplesNeeded(void)
{
    return mlimit.limit != 0 || mlimit.analysis_mode || !mlimit.stats_disabled;
}

void MemoryLimitSample(enum MemoryLimitSamplePoint point)
{
    if (point >= MEMORY_SAMPLE_MAX || !SamplesNeeded())
        return;
    HeapStatsInit();
    mlimit.sample_rss[point] = MemoryLimitGetRss();
    mlimit.sample_heap[point] = MemoryLimitGetHeapInUse();
    mlimit.sample_memuse[point] = point == MEMORY_SAMPLE_BASE ? 0 : MemcapMemuseTotal();
    mlimit.sampled[point] = true;
    /* after the sample, so the context built here isn't counted in it; only
     * the limit check, the analysis and estimate.worst_case use it */
    if (point == MEMORY_SAMPLE_THREADS || point == MEMORY_SAMPLE_DELAYED_RULES)
        MeasureDetectThreadCtx();
}

static void FormatSize(uint64_t bytes, char *out, size_t out_len)
{
    const double v = (double)bytes;
    if (bytes >= (1ULL << 30))
        snprintf(out, out_len, "%.2f GiB", v / (double)(1ULL << 30));
    else if (bytes >= (1ULL << 20))
        snprintf(out, out_len, "%.2f MiB", v / (double)(1ULL << 20));
    else if (bytes >= (1ULL << 10))
        snprintf(out, out_len, "%.2f KiB", v / (double)(1ULL << 10));
    else
        snprintf(out, out_len, "%" PRIu64 " B", bytes);
}

/** \brief open the process's cgroup v2 memory files
 *
 *  Runs once, from MemoryLimitConfigure, before the Landlock sandbox is
 *  applied. In unix-socket mode the counters are registered again for every
 *  pcap file, after the sandbox is in place, and reuse these files. */
static void CgroupSetup(void)
{
    mlimit.cgroup_current_fd = CgroupOpen("memory.current");
    /* memory.peak was added in Linux 5.19 */
    mlimit.cgroup_peak_fd = CgroupOpen("memory.peak");
    mlimit.cgroup_max_fd = CgroupOpen("memory.max");
    mlimit.cgroup_events_fd = CgroupOpen("memory.events");
}

/** \brief true when resources.enabled is yes */
bool MemoryLimitStatsEnabled(void)
{
    return !mlimit.stats_disabled;
}

/**
 * \brief read resources.memory.* settings
 *
 * \retval 0 on success, -1 when a value can't be parsed
 */
int MemoryLimitConfigure(void)
{
    const char *str = NULL;

    /* off unless set: the samples and counters are for sizing a sensor */
    int enabled = 0;
    if (SCConfGetBool("resources.enabled", &enabled) != 1)
        enabled = 0;
    mlimit.stats_disabled = enabled == 0;
    int heap_stats = 0;
    if (SCConfGetBool("resources.memory.heap", &heap_stats) == 1)
        mlimit.heap_stats = heap_stats != 0;
    if (!mlimit.stats_disabled)
        CgroupSetup();

    if (SCConfGetNonNull("resources.memory.limit", &str) == 1) {
        if (ParseSizeStringU64(str, &mlimit.limit) < 0) {
            SCLogError("invalid value for resources.memory.limit: %s", str);
            return -1;
        }
    }

    if (SCConfGetNonNull("resources.memory.headroom", &str) == 1) {
        size_t len = strlen(str);
        if (len > 1 && str[len - 1] == '%') {
            char pct[16];
            if (len >= sizeof(pct)) {
                SCLogError("invalid value for resources.memory.headroom: %s", str);
                return -1;
            }
            memcpy(pct, str, len - 1);
            pct[len - 1] = '\0';
            if (StringParseUint32(&mlimit.headroom_pct, 10, 0, pct) <= 0 ||
                    mlimit.headroom_pct > 1000) {
                SCLogError("invalid value for resources.memory.headroom: %s", str);
                return -1;
            }
        } else if (ParseSizeStringU64(str, &mlimit.headroom_bytes) < 0) {
            SCLogError("invalid value for resources.memory.headroom: %s", str);
            return -1;
        }
    }

    int report_only = 0;
    if (SCConfGetBool("resources.memory.report-only", &report_only) == 1)
        mlimit.report_only = report_only != 0;

    return 0;
}

static uint64_t Headroom(uint64_t estimate)
{
    if (mlimit.headroom_bytes)
        return mlimit.headroom_bytes;
    return estimate / 100 * mlimit.headroom_pct;
}

/** \brief false when the memcap's app-layer parser is disabled, so nothing
 *         allocates under it */
static bool MemcapInUse(const MemoryLimitMemcap *m)
{
    return m->alproto == ALPROTO_UNKNOWN ||
           AppLayerParserProtoIsRegistered(IPPROTO_TCP, m->alproto);
}

static bool MemcapIsUnlimited(const MemoryLimitMemcap *m, uint64_t memcap)
{
    return memcap == 0 && m->zero_is_unlimited;
}

static uint64_t PacketPoolEstimate(uint32_t *workers)
{
    /* one worker thread per CPU, each with its own packet pool */
    uint16_t ncpus = UtilCpuGetNumProcessorsOnline();
    *workers = ncpus ? ncpus : 1;
    return (uint64_t)*workers * max_pending_packets * SIZE_OF_PACKET;
}

/**
 * \brief log memcaps that have no limit
 *
 * \retval number of unlimited memcaps
 */
static int ReportUnlimited(bool as_error)
{
    int cnt = 0;
    for (size_t i = 0; i < ARRAY_SIZE(memcaps); i++) {
        if (MemcapInUse(&memcaps[i]) && MemcapIsUnlimited(&memcaps[i], memcaps[i].GetMemcap())) {
            if (as_error)
                SCLogError(
                        "%s is unlimited; set it to use resources.memory.limit", memcaps[i].name);
            else
                SCLogWarning("%s is unlimited and is not counted in the memory estimate",
                        memcaps[i].name);
            cnt++;
        }
    }
    return cnt;
}

/**
 * \brief log the verdict for an estimate
 *
 * \retval 0 to continue, -1 to stop Suricata
 */
static int Verdict(const char *stage, uint64_t estimate)
{
    char limit_str[32], est_str[32];
    FormatSize(mlimit.limit, limit_str, sizeof(limit_str));
    FormatSize(estimate, est_str, sizeof(est_str));

    if (estimate <= mlimit.limit) {
        SCLogInfo("%s: memory limit of %s, expected to use %s", stage, limit_str, est_str);
        return 0;
    }
    if (mlimit.report_only) {
        SCLogWarning(
                "%s: memory limit of %s exceeded, expected to use %s", stage, limit_str, est_str);
        return 0;
    }
    SCLogError("%s: memory limit of %s exceeded, expected to use %s", stage, limit_str, est_str);
    return -1;
}

/**
 * \brief first check, after PreRunInit and before the rules load
 *
 * \retval 0 to continue, -1 to stop Suricata
 */
int MemoryLimitCheckConfig(void)
{
    MemoryLimitSample(MEMORY_SAMPLE_PRERUN);

    uint64_t memuse = 0, memcap = 0;
    for (size_t i = 0; i < ARRAY_SIZE(memcaps); i++) {
        if (!MemcapInUse(&memcaps[i]))
            continue;
        memcap += memcaps[i].GetMemcap();
        memuse += memcaps[i].GetMemuse();
    }
    uint64_t estimate = mlimit.sample_rss[MEMORY_SAMPLE_PRERUN];
    estimate -= MIN(estimate, memuse);
    estimate += memcap;
    mlimit.headroom_used = Headroom(estimate);
    estimate += mlimit.headroom_used;

    if (mlimit.limit == 0)
        return 0;
    if (ReportUnlimited(!mlimit.report_only) && !mlimit.report_only)
        return -1;
    return Verdict("before loading rules", estimate);
}

/** threads counted by name, e.g. "W" for workers and "RX" for receive threads */
#define THREAD_GROUPS_MAX 16
typedef struct ThreadCounts_ {
    uint32_t packet;
    uint32_t management;
    uint32_t ngroups;
    struct {
        char name[16];
        uint32_t cnt;
        bool packet;
    } groups[THREAD_GROUPS_MAX];
} ThreadCounts;

static void CountThreads(ThreadCounts *tc)
{
    memset(tc, 0, sizeof(*tc));
    SCMutexLock(&tv_root_lock);
    for (int t = 0; t < TVT_MAX; t++) {
        if (t != TVT_PPT && t != TVT_MGMT)
            continue;
        for (ThreadVars *tv = tv_root[t]; tv != NULL; tv = tv->next) {
            if (t == TVT_PPT)
                tc->packet++;
            else
                tc->management++;

            /* thread names look like "W#01-eth0"; group by the part before '#' */
            char name[16];
            strlcpy(name, tv->name, sizeof(name));
            char *hash = strchr(name, '#');
            if (hash != NULL)
                *hash = '\0';
            uint32_t g = 0;
            while (g < tc->ngroups && (strcmp(tc->groups[g].name, name) != 0 ||
                                              tc->groups[g].packet != (t == TVT_PPT)))
                g++;
            if (g == tc->ngroups) {
                if (tc->ngroups == THREAD_GROUPS_MAX)
                    continue;
                strlcpy(tc->groups[g].name, name, sizeof(tc->groups[g].name));
                tc->groups[g].packet = t == TVT_PPT;
                tc->ngroups++;
            }
            tc->groups[g].cnt++;
        }
    }
    SCMutexUnlock(&tv_root_lock);
}

typedef struct MemoryEstimate_ {
    /** RSS before setup: code, libraries, configuration */
    uint64_t base;
    /** setup memory outside the memcaps */
    uint64_t setup;
    /** one detection engine */
    uint64_t detect;
    /** 2 when a rule reload can hold two engines at once */
    uint32_t detect_copies;
    /** one detection thread context and the flow workers that have one; a
     *  rule reload builds a second set before freeing the first */
    uint64_t detect_ctx_size;
    uint32_t detect_ctx_cnt;
    /** memory the threads allocated during their setup, outside the memcaps;
     *  estimated as packet pools when the threads were not created */
    uint64_t threads;
    bool threads_measured;
    /** workers assumed for the packet pool estimate */
    uint32_t pool_workers;
    /** capture buffers mapped by the capture threads */
    uint64_t capture;
    uint64_t memcaps;
    int unlimited;
    uint64_t headroom;
    uint64_t total;
} MemoryEstimate;

static uint64_t SampleMem(enum MemoryLimitSamplePoint p)
{
    /* the heap counts allocations whether or not their pages were touched;
     * RSS leaves untouched pages out */
    return heap.name != NULL ? mlimit.sample_heap[p] : mlimit.sample_rss[p];
}

/** \brief growth between two samples, minus what the memcaps account for */
static uint64_t Growth(enum MemoryLimitSamplePoint from, enum MemoryLimitSamplePoint to)
{
    const uint64_t a = SampleMem(from), b = SampleMem(to);
    const uint64_t grown = b > a ? b - a : 0;
    const uint64_t mf = mlimit.sample_memuse[from], mt = mlimit.sample_memuse[to];
    const uint64_t memcap_grown = mt > mf ? mt - mf : 0;
    return grown > memcap_grown ? grown - memcap_grown : 0;
}

/**
 * \brief worst-case estimate: every memcap full and, when detection is
 *        enabled, two detection engines during a rule reload
 */
static void ComputeEstimate(MemoryEstimate *e)
{
    memset(e, 0, sizeof(*e));
    e->base = mlimit.sample_rss[MEMORY_SAMPLE_BASE];
    /* outputs and datasets are set up between PreRunInit and the rule load;
     * they count as setup, since a rule reload doesn't copy them */
    e->setup = Growth(MEMORY_SAMPLE_BASE, MEMORY_SAMPLE_OUTPUTS);
    e->detect = Growth(MEMORY_SAMPLE_OUTPUTS, MEMORY_SAMPLE_RULES);
    /* SIGUSR2 and the unix socket can reload rules whenever detection is on */
    e->detect_copies = DetectEngineEnabled() ? 2 : 1;
    if (mlimit.sampled[MEMORY_SAMPLE_THREADS]) {
        e->threads = Growth(MEMORY_SAMPLE_RULES, MEMORY_SAMPLE_THREADS);
        e->threads_measured = true;
        /* the first set is part of the threads' setup */
        if (e->detect_copies > 1) {
            e->detect_ctx_size = mlimit.detect_ctx_size;
            e->detect_ctx_cnt = mlimit.detect_ctx_cnt;
        }
    } else if (mlimit.analysis_mode) {
        /* without a capture source, guess one worker per CPU; -T leaves the
         * threads out, since it doesn't know how many the capture method
         * starts */
        e->threads = PacketPoolEstimate(&e->pool_workers);
    }
    if (mlimit.sampled[MEMORY_SAMPLE_DELAYED_RULES]) {
        /* detect.delayed-detect loaded the rules after thread setup, and
         * built a detection context for every flow worker with them */
        const uint64_t grown = Growth(MEMORY_SAMPLE_DELAYED_START, MEMORY_SAMPLE_DELAYED_RULES);
        const uint64_t ctxs = MIN(grown, mlimit.detect_ctx_size * mlimit.detect_ctx_cnt);
        e->detect += grown - ctxs;
        e->threads += ctxs;
    }
    e->capture = SC_ATOMIC_GET(capture_bytes);
    for (size_t i = 0; i < ARRAY_SIZE(memcaps); i++) {
        if (!MemcapInUse(&memcaps[i]))
            continue;
        uint64_t memcap = memcaps[i].GetMemcap();
        if (MemcapIsUnlimited(&memcaps[i], memcap))
            e->unlimited++;
        e->memcaps += memcap;
    }
    uint64_t subtotal = e->base + e->setup + e->detect * e->detect_copies +
                        e->detect_ctx_size * e->detect_ctx_cnt + e->threads + e->capture +
                        e->memcaps;
    e->headroom = Headroom(subtotal);
    e->total = subtotal + e->headroom;
}

/** \brief sample memory at a point, then set estimate.worst_case and
 *         heap.startup from it */
static void UpdateEstimate(enum MemoryLimitSamplePoint point, MemoryEstimate *e)
{
    MemoryLimitSample(point);
    ComputeEstimate(e);
    mlimit.headroom_used = e->headroom;
    mlimit.estimate_init = e->total;
    const uint64_t alloc = SampleMem(point);
    const uint64_t memuse = mlimit.sample_memuse[point];
    mlimit.startup_alloc = alloc > memuse ? alloc - memuse : 0;
}

/**
 * \brief second check, after all threads finish their setup
 *
 * \param rules_loaded false when detect.delayed-detect loads the rules after
 *        this check, which leaves the detection engine out of the estimate
 *
 * \retval 0 to continue, -1 to stop Suricata
 */
int MemoryLimitCheckInit(bool rules_loaded)
{
    if (!SamplesNeeded())
        return 0;
    MemoryEstimate e;
    UpdateEstimate(MEMORY_SAMPLE_THREADS, &e);

    if (mlimit.limit == 0)
        return 0;
    if (!rules_loaded)
        SCLogWarning("detect.delayed-detect loads the rules after the memory limit check, so "
                     "the estimate leaves out the detection engine");
    return Verdict("after thread setup", e.total);
}

/**
 * \brief sample memory right before detect.delayed-detect loads the rules, so
 *        the update after the load counts only what the load allocated
 */
void MemoryLimitDelayedRulesLoading(void)
{
    /* unix-socket mode doesn't run the checks */
    if (!mlimit.sampled[MEMORY_SAMPLE_THREADS])
        return;
    MemoryLimitSample(MEMORY_SAMPLE_DELAYED_START);
}

/**
 * \brief update the estimate after detect.delayed-detect loads the rules
 *
 * The check after thread setup ran before the rules loaded. Count the
 * detection engine now, in estimate.worst_case and heap.startup, and with a
 * limit set, log the new estimate against it. Packets are already being
 * processed, so an estimate over the limit is logged but doesn't stop
 * Suricata.
 */
void MemoryLimitDelayedRulesLoaded(void)
{
    /* unix-socket mode doesn't run the checks */
    if (!mlimit.sampled[MEMORY_SAMPLE_DELAYED_START])
        return;
    MemoryEstimate e;
    UpdateEstimate(MEMORY_SAMPLE_DELAYED_RULES, &e);
    /* a stats write while the rules loaded counted them as uncapped */
    SC_ATOMIC_SET(uncapped_peak_reset, true);

    if (mlimit.limit == 0)
        return;
    char limit_str[32], est_str[32];
    FormatSize(mlimit.limit, limit_str, sizeof(limit_str));
    FormatSize(e.total, est_str, sizeof(est_str));
    if (e.total > mlimit.limit)
        SCLogWarning("after loading rules: memory limit of %s exceeded, expected to use %s",
                limit_str, est_str);
    else
        SCLogInfo(
                "after loading rules: memory limit of %s, expected to use %s", limit_str, est_str);
}

static void WriteAnalysisJson(json_t *js)
{
    char path[PATH_MAX];
    snprintf(path, sizeof(path), "%s/memory-analysis.json", SCConfigGetLogDirectory());
    if (json_dump_file(js, path, JSON_COMPACT | JSON_PRESERVE_ORDER) != 0) {
        SCLogError("failed to write %s", path);
        return;
    }
    SCLogNotice("memory analysis written to %s", path);
}

static void LogRow(const char *label, uint64_t bytes, const char *note)
{
    char s[32];
    FormatSize(bytes, s, sizeof(s));
    if (note != NULL && note[0] != '\0')
        SCLogNotice("  %-45s %12s  (%s)", label, s, note);
    else
        SCLogNotice("  %-45s %12s", label, s);
}

static void ReportDetailed(const MemoryEstimate *e, const ThreadCounts *tc)
{
    char note[256], s1[32], s2[32];
    json_t *js = json_object();
    json_t *jcomp = json_object();
    json_t *jcaps = json_array();

    SCLogNotice("memory analysis (worst case, measured with %s):",
            heap.name != NULL ? "heap statistics" : "RSS");
    LogRow("process before setup", e->base, NULL);
    LogRow("setup outside memcaps", e->setup, NULL);
    FormatSize(e->detect, s1, sizeof(s1));
    snprintf(note, sizeof(note), "%u x %s%s", e->detect_copies, s1,
            e->detect_copies > 1 ? ", a rule reload holds two engines" : "");
    LogRow("detection engine", e->detect * e->detect_copies, note);

    uint32_t workers = e->pool_workers;
    if (e->threads_measured) {
        workers = tc->packet;
        size_t n = 0;
        for (int packet = 1; packet >= 0 && n < sizeof(note); packet--) {
            const uint32_t cnt = packet ? tc->packet : tc->management;
            n += (size_t)snprintf(note + n, sizeof(note) - n,
                    "%s%u %s thread%s:", packet ? "" : "; ", cnt, packet ? "packet" : "management",
                    cnt == 1 ? "" : "s");
            for (uint32_t g = 0; g < tc->ngroups && n < sizeof(note); g++) {
                if (tc->groups[g].packet != (packet == 1))
                    continue;
                n += (size_t)snprintf(note + n, sizeof(note) - n, " %s %u", tc->groups[g].name,
                        tc->groups[g].cnt);
            }
        }
        LogRow("threads", e->threads, note);
        if (e->detect_ctx_cnt > 0) {
            FormatSize(e->detect_ctx_size, s1, sizeof(s1));
            snprintf(note, sizeof(note), "%u x %s, a rule reload builds a second set",
                    e->detect_ctx_cnt, s1);
            LogRow("detection thread contexts", e->detect_ctx_size * e->detect_ctx_cnt, note);
        }
    } else {
        FormatSize(SIZE_OF_PACKET, s2, sizeof(s2));
        snprintf(note, sizeof(note), "estimated: %u workers x %u packets x %s", workers,
                max_pending_packets, s2);
        LogRow("packet pools", e->threads, note);
    }
    LogRow("capture buffers", e->capture, NULL);

    for (size_t i = 0; i < ARRAY_SIZE(memcaps); i++) {
        if (!MemcapInUse(&memcaps[i]))
            continue;
        uint64_t memcap = memcaps[i].GetMemcap();
        uint64_t memuse = memcaps[i].GetMemuse();
        bool unl = MemcapIsUnlimited(&memcaps[i], memcap);
        FormatSize(memcap, s1, sizeof(s1));
        FormatSize(memuse, s2, sizeof(s2));
        SCLogNotice("  %-45s %12s  (%s in use)", memcaps[i].name, unl ? "unlimited" : s1, s2);

        json_t *jc = json_object();
        json_object_set_new(jc, "name", json_string(memcaps[i].name));
        json_object_set_new(jc, "memcap", json_integer((json_int_t)memcap));
        json_object_set_new(jc, "memuse", json_integer((json_int_t)memuse));
        json_object_set_new(jc, "unlimited", json_boolean(unl));
        json_array_append_new(jcaps, jc);
    }
    LogRow("headroom", e->headroom, NULL);
    LogRow("total", e->total, NULL);

    uint64_t per_thread = 0;
    if (e->threads_measured && tc->packet > 0) {
        per_thread = (e->threads + e->capture) / tc->packet;
        LogRow("per packet thread", per_thread, "threads and capture buffers / packet threads");
    }
    if (heap.name != NULL) {
        FormatSize(MemoryLimitGetHeapInUse(), s1, sizeof(s1));
        SCLogNotice("  heap in use now: %s (%s)", s1, heap.name);
    }
    if (e->threads_measured)
        SCLogNotice("  not counted: app-layer state for protocols without a memcap");
    else
        SCLogNotice("  not counted: per-thread detection contexts, capture buffers, "
                    "app-layer state for protocols without a memcap; give a capture "
                    "interface or pcap to create the threads and measure them");

    json_object_set_new(jcomp, "process_before_setup", json_integer((json_int_t)e->base));
    json_object_set_new(jcomp, "setup_outside_memcaps", json_integer((json_int_t)e->setup));
    json_object_set_new(jcomp, "detection_engine", json_integer((json_int_t)e->detect));
    json_object_set_new(jcomp, "detection_engine_copies", json_integer(e->detect_copies));
    json_object_set_new(jcomp, "threads", json_integer((json_int_t)e->threads));
    json_object_set_new(
            jcomp, "detection_thread_context", json_integer((json_int_t)e->detect_ctx_size));
    json_object_set_new(jcomp, "detection_thread_context_count", json_integer(e->detect_ctx_cnt));
    json_object_set_new(jcomp, "capture_buffers", json_integer((json_int_t)e->capture));
    json_object_set_new(jcomp, "memcaps", json_integer((json_int_t)e->memcaps));
    json_object_set_new(jcomp, "headroom", json_integer((json_int_t)e->headroom));

    json_object_set_new(js, "limit", json_integer((json_int_t)mlimit.limit));
    json_object_set_new(js, "estimate", json_integer((json_int_t)e->total));
    json_object_set_new(js, "fits", json_boolean(mlimit.limit == 0 || e->total <= mlimit.limit));
    json_object_set_new(js, "measured_with", json_string(heap.name != NULL ? "heap" : "rss"));
    if (heap.name != NULL) {
        json_object_set_new(js, "allocator", json_string(heap.name));
        json_object_set_new(js, "heap_in_use", json_integer((json_int_t)MemoryLimitGetHeapInUse()));
    }
    json_object_set_new(js, "threads_measured", json_boolean(e->threads_measured));
    json_object_set_new(js, "workers", json_integer(workers));
    if (e->threads_measured) {
        json_t *jt = json_object();
        json_t *jpg = json_object();
        json_t *jmg = json_object();
        json_object_set_new(jt, "packet", json_integer(tc->packet));
        json_object_set_new(jt, "management", json_integer(tc->management));
        for (uint32_t g = 0; g < tc->ngroups; g++)
            json_object_set_new(tc->groups[g].packet ? jpg : jmg, tc->groups[g].name,
                    json_integer(tc->groups[g].cnt));
        json_object_set_new(jt, "packet_by_name", jpg);
        json_object_set_new(jt, "management_by_name", jmg);
        json_object_set_new(js, "threads", jt);
        json_object_set_new(js, "per_packet_thread", json_integer((json_int_t)per_thread));
    }
    json_object_set_new(js, "max_pending_packets", json_integer(max_pending_packets));
    json_object_set_new(js, "packet_size", json_integer((json_int_t)SIZE_OF_PACKET));
    json_object_set_new(js, "components", jcomp);
    json_object_set_new(js, "memcaps", jcaps);
    WriteAnalysisJson(js);
    json_decref(js);
}

/**
 * \brief report the estimate for -T and --memory-analysis
 *
 * With --memory-analysis and a capture source, this runs after the threads
 * finish their setup and the estimate includes what they allocated. With -T,
 * or --memory-analysis without a capture source, it runs after the rules
 * load: --memory-analysis estimates the packet pools as one per CPU, and -T
 * leaves the threads out.
 *
 * \param detailed log every component and write memory-analysis.json
 *
 * \retval 0 when the estimate fits or no limit is set, -1 otherwise
 */
int MemoryLimitReport(bool detailed)
{
    /* without a limit, -T has nothing to check */
    if (mlimit.limit == 0 && !detailed)
        return 0;
    if (!mlimit.sampled[MEMORY_SAMPLE_RULES])
        MemoryLimitSample(MEMORY_SAMPLE_RULES);

    MemoryEstimate e;
    ComputeEstimate(&e);
    ThreadCounts tc;
    memset(&tc, 0, sizeof(tc));
    if (e.threads_measured)
        CountThreads(&tc);

    char s1[32], s2[32];
    if (detailed)
        ReportDetailed(&e, &tc);

    /* -T fails on unlimited memcaps the same way startup does; the
     * analysis report only warns, and without a limit -T says nothing */
    const bool unlimited_fails =
            e.unlimited && mlimit.limit != 0 && !mlimit.report_only && !detailed;
    if (e.unlimited && (mlimit.limit != 0 || detailed))
        ReportUnlimited(unlimited_fails);

    if (mlimit.limit == 0) {
        FormatSize(e.total, s1, sizeof(s1));
        SCLogNotice("no memory limit set, expected to use %s", s1);
        return 0;
    }

    FormatSize(mlimit.limit, s1, sizeof(s1));
    FormatSize(e.total, s2, sizeof(s2));
    if (unlimited_fails)
        return -1;
    if (e.total > mlimit.limit) {
        if (mlimit.report_only) {
            SCLogWarning("memory limit of %s exceeded, expected to use %s", s1, s2);
            return 0;
        }
        SCLogError("memory limit of %s exceeded, expected to use %s", s1, s2);
        return -1;
    }
    SCLogNotice("memory limit of %s, expected to use %s", s1, s2);
    return 0;
}

static uint64_t CounterLimit(void)
{
    return mlimit.limit;
}

static uint64_t CounterHeadroom(void)
{
    return mlimit.headroom_used;
}

static uint64_t CounterEstimateWorstCase(void)
{
    return mlimit.estimate_init;
}

static uint64_t CounterMemcapTotal(void)
{
    uint64_t total = 0;
    for (size_t i = 0; i < ARRAY_SIZE(memcaps); i++)
        if (MemcapInUse(&memcaps[i]))
            total += memcaps[i].GetMemcap();
    return total;
}

/** a heap read is reused for this long, so the counters of one stats write
 *  share it */
#define HEAP_STATS_REUSE_NS 500000000ULL

/**
 * \brief heap in use, for the stats counters
 *
 * heap.in_use, heap.uncapped and heap.uncapped_peak are read in the same
 * stats write. A glibc heap read walks the free memory of every malloc arena
 * with the arena locked, and a jemalloc read refreshes the statistics of all
 * arenas, so read the heap once per write and share the value.
 */
static uint64_t StatsHeapInUse(void)
{
    static uint64_t value;
    static uint64_t read_ns;
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
        return MemoryLimitGetHeapInUse();
    const uint64_t now = (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
    if (read_ns == 0 || now - read_ns >= HEAP_STATS_REUSE_NS) {
        value = MemoryLimitGetHeapInUse();
        read_ns = now;
    }
    return value;
}

/** \brief heap allocated outside the memcaps by the time the threads
 *         finished their setup; it doesn't grow with traffic */
static uint64_t CounterHeapStartup(void)
{
    if (!mlimit.sampled[MEMORY_SAMPLE_THREADS])
        return 0;
    return mlimit.startup_alloc;
}

/** \brief heap growth outside the memcaps since the threads finished their
 *         setup */
static uint64_t CounterHeapUncapped(void)
{
    if (!mlimit.sampled[MEMORY_SAMPLE_THREADS])
        return 0;
    const uint64_t now = StatsHeapInUse();
    const uint64_t bound = MemcapMemuseTotal() + mlimit.startup_alloc;
    return now > bound ? now - bound : 0;
}

static uint64_t CgroupValue(int fd)
{
    uint64_t v = 0;
    if (!CgroupReadValue(fd, &v) || v == CGROUP_NO_LIMIT)
        return 0;
    return v;
}

static uint64_t CounterCgroupCurrent(void)
{
    return CgroupValue(mlimit.cgroup_current_fd);
}

static uint64_t CounterCgroupPeak(void)
{
    return CgroupValue(mlimit.cgroup_peak_fd);
}

static uint64_t CounterCgroupLimit(void)
{
    return CgroupValue(mlimit.cgroup_max_fd);
}

/* memory.events: times the group went over memory.high, times it hit
 * memory.max, and processes the kernel killed for running out of memory */
static uint64_t CounterCgroupEventsHigh(void)
{
    return CgroupReadKey(mlimit.cgroup_events_fd, "high");
}

static uint64_t CounterCgroupEventsMax(void)
{
    return CgroupReadKey(mlimit.cgroup_events_fd, "max");
}

static uint64_t CounterCgroupEventsOomKill(void)
{
    return CgroupReadKey(mlimit.cgroup_events_fd, "oom_kill");
}

/** \brief highest memcaps.in_use seen when the stats were written */
static uint64_t CounterMemcapsPeak(void)
{
    mlimit.memcaps_peak = MAX(mlimit.memcaps_peak, MemcapMemuseTotal());
    return mlimit.memcaps_peak;
}

/** \brief highest heap.uncapped seen when the stats were written */
static uint64_t CounterHeapUncappedPeak(void)
{
    /* only the stats thread writes the peak; take the reset before reading
     * heap.uncapped, so the read uses the updated heap.startup */
    bool expected = true;
    const bool reset = SC_ATOMIC_CAS(&uncapped_peak_reset, expected, false);
    const uint64_t uncapped = CounterHeapUncapped();
    mlimit.uncapped_peak = reset ? uncapped : MAX(mlimit.uncapped_peak, uncapped);
    return mlimit.uncapped_peak;
}

static uint64_t MemcapPeak(size_t i)
{
    mlimit.memcap_peak[i] = MAX(mlimit.memcap_peak[i], memcaps[i].GetMemuse());
    return mlimit.memcap_peak[i];
}

/* stats counters take no argument, so each memcap's peak has its own
 * function, in the order of memcaps[] */
static uint64_t MemcapPeak0(void)
{
    return MemcapPeak(0);
}
static uint64_t MemcapPeak1(void)
{
    return MemcapPeak(1);
}
static uint64_t MemcapPeak2(void)
{
    return MemcapPeak(2);
}
static uint64_t MemcapPeak3(void)
{
    return MemcapPeak(3);
}
static uint64_t MemcapPeak4(void)
{
    return MemcapPeak(4);
}
static uint64_t MemcapPeak5(void)
{
    return MemcapPeak(5);
}
static uint64_t MemcapPeak6(void)
{
    return MemcapPeak(6);
}
static uint64_t MemcapPeak7(void)
{
    return MemcapPeak(7);
}
static uint64_t MemcapPeak8(void)
{
    return MemcapPeak(8);
}
static uint64_t MemcapPeak9(void)
{
    return MemcapPeak(9);
}

static uint64_t (*const memcap_peak_funcs[])(void) = { MemcapPeak0, MemcapPeak1, MemcapPeak2,
    MemcapPeak3, MemcapPeak4, MemcapPeak5, MemcapPeak6, MemcapPeak7, MemcapPeak8, MemcapPeak9 };

void MemoryLimitRegisterGlobalCounters(void)
{
    HeapStatsInit();

    /* unix-socket mode doesn't check the limit or compute the estimate, so
     * the counters that come from them are left out */
    const bool checked = SCRunmodeGet() != RUNMODE_UNIX_SOCKET;

    /* a limit or headroom of 0 means none is set, so leave those out */
    if (checked && mlimit.limit != 0)
        StatsRegisterGlobalCounter("resources.memory.limit", CounterLimit);
    if (checked)
        StatsRegisterGlobalCounter(
                "resources.memory.estimate.worst_case", CounterEstimateWorstCase);
    if (checked && (mlimit.headroom_bytes != 0 || mlimit.headroom_pct != 0))
        StatsRegisterGlobalCounter("resources.memory.estimate.headroom", CounterHeadroom);
    StatsRegisterGlobalCounter("resources.memory.rss.current", MemoryLimitGetRss);
    StatsRegisterGlobalCounter("resources.memory.rss.peak", MemoryLimitGetRssPeak);
    if (mlimit.cgroup_current_fd >= 0)
        StatsRegisterGlobalCounter("resources.memory.cgroup.current", CounterCgroupCurrent);
    if (mlimit.cgroup_peak_fd >= 0)
        StatsRegisterGlobalCounter("resources.memory.cgroup.peak", CounterCgroupPeak);
    /* a memory.max of "max" means the group has no limit */
    if (CounterCgroupLimit() != 0)
        StatsRegisterGlobalCounter("resources.memory.cgroup.limit", CounterCgroupLimit);
    if (mlimit.cgroup_events_fd >= 0) {
        StatsRegisterGlobalCounter("resources.memory.cgroup.events.high", CounterCgroupEventsHigh);
        StatsRegisterGlobalCounter("resources.memory.cgroup.events.max", CounterCgroupEventsMax);
        StatsRegisterGlobalCounter(
                "resources.memory.cgroup.events.oom_kill", CounterCgroupEventsOomKill);
    }
    if (heap.name != NULL) {
        SCLogConfig("heap statistics from %s", heap.name);
    } else {
        SCLogConfig("heap statistics not available for this allocator");
    }
    /* reading the heap is costly with glibc, so these are opt-in */
    if (heap.name != NULL && mlimit.heap_stats) {
        StatsRegisterGlobalCounter("resources.memory.heap.in_use", StatsHeapInUse);
        if (checked) {
            StatsRegisterGlobalCounter("resources.memory.heap.startup", CounterHeapStartup);
            StatsRegisterGlobalCounter("resources.memory.heap.uncapped", CounterHeapUncapped);
            StatsRegisterGlobalCounter(
                    "resources.memory.heap.uncapped_peak", CounterHeapUncappedPeak);
        }
    }
    StatsRegisterGlobalCounter("resources.memory.memcaps.in_use", MemcapMemuseTotal);
    StatsRegisterGlobalCounter("resources.memory.memcaps.peak", CounterMemcapsPeak);
    StatsRegisterGlobalCounter("resources.memory.memcaps.total", CounterMemcapTotal);
    BUG_ON(ARRAY_SIZE(memcap_peak_funcs) != ARRAY_SIZE(memcaps) ||
            ARRAY_SIZE(memcaps) > ARRAY_SIZE(mlimit.memcap_peak));
    /* the stats keep a pointer to each name, so the names live here */
    static char names[ARRAY_SIZE(memcaps)][3][64];
    for (size_t i = 0; i < ARRAY_SIZE(memcaps); i++) {
        if (!MemcapInUse(&memcaps[i]))
            continue;
        snprintf(names[i][0], sizeof(names[i][0]), "resources.memory.memcaps.%s.in_use",
                memcaps[i].stats_name);
        StatsRegisterGlobalCounter(names[i][0], memcaps[i].GetMemuse);
        snprintf(names[i][1], sizeof(names[i][1]), "resources.memory.memcaps.%s.peak",
                memcaps[i].stats_name);
        StatsRegisterGlobalCounter(names[i][1], memcap_peak_funcs[i]);
        snprintf(names[i][2], sizeof(names[i][2]), "resources.memory.memcaps.%s.total",
                memcaps[i].stats_name);
        StatsRegisterGlobalCounter(names[i][2], memcaps[i].GetMemcap);
    }
    StatsRegisterGlobalCounter("resources.memory.capture_buffers", MemoryLimitCaptureGet);
}
