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
 * The estimate is the memory the process already uses plus the room each
 * memcap still allows it to grow. Memory a memcap covers that is already
 * allocated (hash tables, preallocated flows and sessions) is part of the
 * process RSS, so only the part of each memcap that is not in use is added.
 *
 * Two checks run at startup when resources.memory.limit is set:
 *
 * - after PreRunInit, before rules load: RSS plus every memcap in full.
 *   This leaves out the detection engine, so it is the smallest the
 *   estimate can be.
 * - after all threads finish their setup and before they process packets:
 *   RSS plus the unused part of every memcap.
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
#include "flow.h"
#include "host.h"
#include "ippair.h"
#include "stream-tcp-reassemble.h"
#include "stream-tcp.h"
#include "util-conf.h"
#include "util-cpu.h"
#include "util-debug.h"
#include "util-byte.h"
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
    uint64_t (*GetMemcap)(void);
    uint64_t (*GetMemuse)(void);
    /** a memcap of 0 means no limit, instead of nothing allowed */
    bool zero_is_unlimited;
    /** the app-layer parser the memcap belongs to, ALPROTO_UNKNOWN for none */
    AppProto alproto;
} MemoryLimitMemcap;

static const MemoryLimitMemcap memcaps[] = {
    { "flow.memcap", FlowGetMemcap, FlowGetMemuse, false, ALPROTO_UNKNOWN },
    { "stream.memcap", StreamTcpGetMemcap, StreamTcpMemuseCounter, true, ALPROTO_UNKNOWN },
    { "stream.reassembly.memcap", StreamTcpReassembleGetMemcap,
            StreamTcpReassembleMemuseGlobalCounter, true, ALPROTO_UNKNOWN },
    { "defrag.memcap", DefragTrackerGetMemcap, DefragTrackerGetMemuse, false, ALPROTO_UNKNOWN },
    { "host.memcap", HostGetMemcap, HostGetMemuse, false, ALPROTO_UNKNOWN },
    { "ippair.memcap", IPPairGetMemcap, IPPairGetMemuse, false, ALPROTO_UNKNOWN },
    { "app-layer.protocols.http.memcap", HTPGetMemcap, HTPMemuseGlobalCounter, true,
            ALPROTO_HTTP1 },
    { "app-layer.protocols.http.byterange.memcap", HTPByteRangeMemcapGlobalCounter,
            HTPByteRangeMemuseGlobalCounter, false, ALPROTO_HTTP1 },
    { "app-layer.protocols.ftp.memcap", FTPGetMemcap, FTPMemuseGlobalCounter, true, ALPROTO_FTP },
    { "detect.thresholds.memcap", ThresholdMemcapCounter, ThresholdMemuseCounter, false,
            ALPROTO_UNKNOWN },
};

static struct {
    /** limit in bytes, 0 when no limit is set */
    uint64_t limit;
    /** headroom as a percentage of the estimate, used when headroom_bytes is 0 */
    uint32_t headroom_pct;
    uint64_t headroom_bytes;
    bool report_only;
    bool analysis_mode;
    uint64_t sample[MEMORY_SAMPLE_MAX];
    /** worst-case estimate from the check after thread setup, 0 until it runs */
    uint64_t estimate_init;
    /** headroom in bytes added by the most recent estimate */
    uint64_t headroom_used;
} mlimit;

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

void MemoryLimitSample(enum MemoryLimitSamplePoint point)
{
    if (point < MEMORY_SAMPLE_MAX)
        mlimit.sample[point] = MemoryLimitGetRss();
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

/**
 * \brief read resources.memory.* settings
 *
 * \retval 0 on success, -1 when a value can't be parsed
 */
int MemoryLimitConfigure(void)
{
    const char *str = NULL;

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
    uint64_t estimate = mlimit.sample[MEMORY_SAMPLE_PRERUN];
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

/**
 * \brief second check, after all threads finish their setup
 *
 * \retval 0 to continue, -1 to stop Suricata
 */
int MemoryLimitCheckInit(void)
{
    uint64_t estimate = MemoryLimitGetRss();
    for (size_t i = 0; i < ARRAY_SIZE(memcaps); i++) {
        if (!MemcapInUse(&memcaps[i]))
            continue;
        uint64_t memcap = memcaps[i].GetMemcap();
        uint64_t memuse = memcaps[i].GetMemuse();
        if (memcap > memuse)
            estimate += memcap - memuse;
    }
    mlimit.headroom_used = Headroom(estimate);
    estimate += mlimit.headroom_used;
    mlimit.estimate_init = estimate;

    if (mlimit.limit == 0)
        return 0;
    return Verdict("after thread setup", estimate);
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

/**
 * \brief report the estimate for -T and --memory-analysis
 *
 * Runs after the rules load. Threads haven't started, so --memory-analysis
 * estimates the packet pools as one per CPU and -T leaves them out.
 * Per-thread detection contexts and capture buffers are not counted.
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
    MemoryLimitSample(MEMORY_SAMPLE_RULES);

    const uint64_t base = mlimit.sample[MEMORY_SAMPLE_BASE];
    const uint64_t prerun = mlimit.sample[MEMORY_SAMPLE_PRERUN];
    const uint64_t rules = mlimit.sample[MEMORY_SAMPLE_RULES];

    uint64_t memcap_total = 0, memuse_total = 0;
    int unlimited = 0;
    for (size_t i = 0; i < ARRAY_SIZE(memcaps); i++) {
        if (!MemcapInUse(&memcaps[i]))
            continue;
        uint64_t memcap = memcaps[i].GetMemcap();
        if (MemcapIsUnlimited(&memcaps[i], memcap))
            unlimited++;
        memcap_total += memcap;
        memuse_total += memcaps[i].GetMemuse();
    }

    /* setup memory not covered by a memcap: what PreRunInit and the setup
     * before it allocated, minus what the memcaps already account for */
    const uint64_t setup = prerun > base ? prerun - base : 0;
    const uint64_t setup_other = setup > memuse_total ? setup - memuse_total : 0;
    const uint64_t detect = rules > prerun ? rules - prerun : 0;
    /* -T doesn't know how many workers the capture method starts, so it
     * leaves the packet pools out; the analysis guesses one per CPU */
    uint32_t workers = 0;
    const uint64_t pools = detailed ? PacketPoolEstimate(&workers) : 0;

    uint64_t estimate = base + setup_other + detect + pools + memcap_total;
    const uint64_t headroom = Headroom(estimate);
    estimate += headroom;

    char s1[32], s2[32];
    if (detailed) {
        json_t *js = json_object();
        json_t *jcomp = json_object();
        json_t *jcaps = json_array();

        SCLogNotice("memory analysis:");
        FormatSize(base, s1, sizeof(s1));
        SCLogNotice("  %-45s %12s", "process before setup", s1);
        FormatSize(setup_other, s1, sizeof(s1));
        SCLogNotice("  %-45s %12s", "setup outside memcaps", s1);
        FormatSize(detect, s1, sizeof(s1));
        SCLogNotice("  %-45s %12s", "detection engine", s1);
        FormatSize(pools, s1, sizeof(s1));
        FormatSize(SIZE_OF_PACKET, s2, sizeof(s2));
        SCLogNotice("  %-45s %12s  (%u workers x %u packets x %s)", "packet pools", s1, workers,
                max_pending_packets, s2);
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
        FormatSize(headroom, s1, sizeof(s1));
        SCLogNotice("  %-45s %12s", "headroom", s1);
        FormatSize(estimate, s1, sizeof(s1));
        SCLogNotice("  %-45s %12s", "total", s1);
        if (heap.name != NULL) {
            FormatSize(MemoryLimitGetHeapInUse(), s1, sizeof(s1));
            SCLogNotice("  heap in use now: %s (%s)", s1, heap.name);
        }
        SCLogNotice("  not counted: per-thread detection contexts, capture buffers, "
                    "app-layer state for protocols without a memcap");

        json_object_set_new(jcomp, "process_before_setup", json_integer((json_int_t)base));
        json_object_set_new(jcomp, "setup_outside_memcaps", json_integer((json_int_t)setup_other));
        json_object_set_new(jcomp, "detection_engine", json_integer((json_int_t)detect));
        json_object_set_new(jcomp, "packet_pools", json_integer((json_int_t)pools));
        json_object_set_new(jcomp, "memcaps", json_integer((json_int_t)memcap_total));
        json_object_set_new(jcomp, "headroom", json_integer((json_int_t)headroom));

        json_object_set_new(js, "limit", json_integer((json_int_t)mlimit.limit));
        json_object_set_new(js, "estimate", json_integer((json_int_t)estimate));
        json_object_set_new(
                js, "fits", json_boolean(mlimit.limit == 0 || estimate <= mlimit.limit));
        if (heap.name != NULL) {
            json_object_set_new(js, "allocator", json_string(heap.name));
            json_object_set_new(
                    js, "heap_in_use", json_integer((json_int_t)MemoryLimitGetHeapInUse()));
        }
        json_object_set_new(js, "workers", json_integer(workers));
        json_object_set_new(js, "max_pending_packets", json_integer(max_pending_packets));
        json_object_set_new(js, "packet_size", json_integer((json_int_t)SIZE_OF_PACKET));
        json_object_set_new(js, "components", jcomp);
        json_object_set_new(js, "memcaps", jcaps);
        WriteAnalysisJson(js);
        json_decref(js);
    }

    /* -T fails on unlimited memcaps the same way startup does; the
     * analysis report only warns, and without a limit -T says nothing */
    const bool unlimited_fails = unlimited && mlimit.limit != 0 && !mlimit.report_only && !detailed;
    if (unlimited && (mlimit.limit != 0 || detailed))
        ReportUnlimited(unlimited_fails);

    if (mlimit.limit == 0) {
        FormatSize(estimate, s1, sizeof(s1));
        SCLogNotice("no memory limit set, expected to use %s", s1);
        return 0;
    }

    FormatSize(mlimit.limit, s1, sizeof(s1));
    FormatSize(estimate, s2, sizeof(s2));
    if (unlimited_fails)
        return -1;
    if (estimate > mlimit.limit) {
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

static uint64_t CounterMemuseTotal(void)
{
    uint64_t total = 0;
    for (size_t i = 0; i < ARRAY_SIZE(memcaps); i++)
        total += memcaps[i].GetMemuse();
    return total;
}

void MemoryLimitRegisterGlobalCounters(void)
{
    HeapStatsInit();

    /* a limit or headroom of 0 means none is set, so leave those out */
    if (mlimit.limit != 0)
        StatsRegisterGlobalCounter("resources.memory.limit", CounterLimit);
    StatsRegisterGlobalCounter("resources.memory.estimate.worst_case", CounterEstimateWorstCase);
    if (mlimit.headroom_bytes != 0 || mlimit.headroom_pct != 0)
        StatsRegisterGlobalCounter("resources.memory.estimate.headroom", CounterHeadroom);
    StatsRegisterGlobalCounter("resources.memory.rss.current", MemoryLimitGetRss);
    StatsRegisterGlobalCounter("resources.memory.rss.peak", MemoryLimitGetRssPeak);
    if (heap.name != NULL) {
        SCLogConfig("heap statistics from %s", heap.name);
        StatsRegisterGlobalCounter("resources.memory.heap.in_use", MemoryLimitGetHeapInUse);
    } else {
        SCLogConfig("heap statistics not available for this allocator");
    }
    StatsRegisterGlobalCounter("resources.memory.memcaps.in_use", CounterMemuseTotal);
    StatsRegisterGlobalCounter("resources.memory.memcaps.total", CounterMemcapTotal);
}
