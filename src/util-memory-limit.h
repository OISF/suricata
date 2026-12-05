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
 */

#ifndef SURICATA_UTIL_MEMORY_LIMIT_H
#define SURICATA_UTIL_MEMORY_LIMIT_H

/** points during startup where the process RSS is recorded */
enum MemoryLimitSamplePoint {
    /** start of PostConfLoadedSetup, before subsystems allocate */
    MEMORY_SAMPLE_BASE = 0,
    /** after PreRunInit: hash tables and preallocated objects exist */
    MEMORY_SAMPLE_PRERUN,
    /** after the outputs and datasets are set up, before the rules load */
    MEMORY_SAMPLE_OUTPUTS,
    /** after the detection engine is built */
    MEMORY_SAMPLE_RULES,
    /** after all threads finish their setup, before packets are processed */
    MEMORY_SAMPLE_THREADS,
    /** before detect.delayed-detect loads the rules, with packets flowing */
    MEMORY_SAMPLE_DELAYED_START,
    /** after detect.delayed-detect loads the rules, with packets flowing */
    MEMORY_SAMPLE_DELAYED_RULES,
    MEMORY_SAMPLE_MAX,
};

void MemoryLimitSetAnalysisMode(void);
bool MemoryLimitIsAnalysisMode(void);

void MemoryLimitSample(enum MemoryLimitSamplePoint point);
uint64_t MemoryLimitGetRss(void);
uint64_t MemoryLimitGetRssPeak(void);
uint64_t MemoryLimitGetHeapInUse(void);

void MemoryLimitCaptureAdd(uint64_t bytes);
void MemoryLimitCaptureSub(uint64_t bytes);
uint64_t MemoryLimitCaptureGet(void);

int MemoryLimitConfigure(void);
bool MemoryLimitStatsEnabled(void);
void MemoryLimitRegisterGlobalCounters(void);

int MemoryLimitCheckConfig(void);
int MemoryLimitCheckInit(bool rules_loaded);
void MemoryLimitDelayedRulesLoading(void);
void MemoryLimitDelayedRulesLoaded(void);
int MemoryLimitReport(bool detailed);

#endif /* SURICATA_UTIL_MEMORY_LIMIT_H */
