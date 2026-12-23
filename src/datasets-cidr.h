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
 * \author Jeff Lucovsky <jlucovsky@oisf.net>
 */

#ifndef SURICATA_DATASETS_CIDR_H
#define SURICATA_DATASETS_CIDR_H

#include "datasets.h"
#include "util-radix4-tree.h"
#include "util-radix6-tree.h"
#include "threads.h"

/* Lookups never take a lock. A lookup counts itself in on the tree it
 * uses. A change to the set builds a new tree, makes it the active one,
 * waits until no lookup is counted in on the old tree, and frees it.
 *
 * Each thread counts in its own slot, so lookups from different threads
 * don't write to the same cache line. Threads beyond this number share
 * slots. */
#define CIDR_READER_SLOTS 64

/* Two cache lines. A set is not aligned to a cache line, so one line of
 * padding would not keep the counts of two slots on separate lines. */
#define CIDR_SLOT_SIZE (2 * CLS)

typedef struct CIDRReaderCount {
    SC_ATOMIC_DECLARE(uint32_t, n);
} CIDRReaderCount;

/* One slot: the number of lookups in progress on each of the two trees. */
typedef union CIDRReaderSlot {
    CIDRReaderCount tree[2];
    uint8_t pad[CIDR_SLOT_SIZE];
} CIDRReaderSlot;

typedef struct CIDRReaders {
    /* Index (0 or 1) of the tree that lookups use. */
    SC_ATOMIC_DECLARE(uint32_t, active);
    /* Every lookup reads active and the tree heads placed before this
     * struct, so keep them off the cache line that slot 0 writes. */
    uint8_t pad[CIDR_SLOT_SIZE];
    CIDRReaderSlot slots[CIDR_READER_SLOTS];
} CIDRReaders;

/* Memcap accounting for one address family. Protected by the family's
 * write_lock. */
typedef struct CIDRMemcap {
    uint64_t bytes;    /* approximate bytes used by stored entries */
    uint64_t rejected; /* inserts rejected because memcap was reached */
    uint64_t memcap;   /* 0 = unlimited; set at CIDRNew */
} CIDRMemcap;

/* trees[readers.active] holds the set. The other tree is empty except
 * while a change is in progress. */
typedef struct CIDRIPv4Type {
    SCRadix4Tree trees[2];
    CIDRReaders readers;
    SCMutex write_lock; /* one change at a time; lookups don't take it */
    CIDRMemcap mc;
} CIDRIPv4Type;

typedef struct CIDRIPv6Type {
    SCRadix6Tree trees[2];
    CIDRReaders readers;
    SCMutex write_lock;
    CIDRMemcap mc;
} CIDRIPv6Type;

typedef struct CIDRType {
    CIDRIPv4Type ipv4;
    CIDRIPv6Type ipv6;
    /* True while the load file is read. No lookup can reach the set yet,
     * so entries go straight into the active tree. */
    bool loading;
} CIDRType;

/* Bytes counted per entry when checking memcap. These are estimates: real
 * use depends on the shape of the tree, and an IPv4 entry can use more
 * than this. The second tree that exists during a change is not counted. */
#define CIDR_IPV4_ENTRY_BYTES 128
#define CIDR_IPV6_ENTRY_BYTES 192

CIDRType *CIDRNew(uint64_t memcap);
void CIDRFree(CIDRType *cidr);
void CIDRClear(CIDRType *cidr);

bool CIDRLookupIPv4(CIDRIPv4Type *ipv4, const uint8_t *addr);
bool CIDRLookupIPv6(CIDRIPv6Type *ipv6, const uint8_t *addr);

int DatasetRemoveCIDRString(Dataset *set, const char *cidr_str);
int DatasetLookupCIDRString(Dataset *set, const char *cidr_str);

#ifdef UNITTESTS
void CIDRRegisterTests(void);
#endif

#endif /* SURICATA_DATASETS_CIDR_H */
