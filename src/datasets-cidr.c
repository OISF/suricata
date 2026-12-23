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

#include "suricata-common.h"
#include "datasets-cidr.h"
#include "tm-threads.h"
#include "util-ip.h"
#include "util-unittest.h"

/* How often a change checks whether the old tree is still in use. */
#define CIDR_WAIT_USEC 100

static SC_ATOMIC_DECLARE(uint32_t, cidr_next_slot);
static thread_local int cidr_slot = -1;

/** \internal \brief This thread's reader slot, assigned on first use. */
static inline CIDRReaderSlot *CIDRReaderSlotGet(CIDRReaders *r)
{
    if (cidr_slot < 0)
        cidr_slot = (int)(SC_ATOMIC_ADD(cidr_next_slot, 1) % CIDR_READER_SLOTS);
    return &r->slots[cidr_slot];
}

/**
 * \internal
 * \brief Count a lookup in on a tree, if that tree is still active.
 *
 * The check after the count is required. Without it, a change made
 * between the caller reading active and the count here could free the
 * tree while the lookup walks it.
 *
 * \retval true the tree stays valid until CIDRReadEnd
 * \retval false the tree is no longer active and must not be used
 */
static inline bool CIDRReadTry(CIDRReaders *r, CIDRReaderSlot *slot, uint32_t idx)
{
    SC_ATOMIC_ADD(slot->tree[idx].n, 1);
    if (likely(SC_ATOMIC_GET(r->active) == idx))
        return true;
    SC_ATOMIC_SUB(slot->tree[idx].n, 1);
    return false;
}

/**
 * \internal
 * \brief Start a lookup. Never blocks; retries only if a change lands
 *        between reading active and counting in.
 * \retval index of the tree to use, to be passed to CIDRReadEnd
 */
static inline uint32_t CIDRReadBegin(CIDRReaders *r)
{
    CIDRReaderSlot *slot = CIDRReaderSlotGet(r);
    uint32_t idx;
    do {
        idx = SC_ATOMIC_GET(r->active);
    } while (!CIDRReadTry(r, slot, idx));
    return idx;
}

static inline void CIDRReadEnd(CIDRReaders *r, uint32_t idx)
{
    SC_ATOMIC_SUB(CIDRReaderSlotGet(r)->tree[idx].n, 1);
}

/**
 * \internal
 * \brief Make the other tree active and wait until no lookup uses the old
 *        one. Called with the family's write_lock held.
 *
 * New lookups use the new tree. A lookup that read the old index before
 * the switch may still count itself in on the old tree, but CIDRReadTry
 * then sees the change and counts it out again without using the tree.
 *
 * \retval index of the old tree, which the caller may now free
 */
static uint32_t CIDRSwitchTree(CIDRReaders *r)
{
    const uint32_t old = SC_ATOMIC_GET(r->active);
    SC_ATOMIC_SET(r->active, old ^ 1);
    for (int i = 0; i < CIDR_READER_SLOTS; i++) {
        while (SC_ATOMIC_GET(r->slots[i].tree[old].n) != 0)
            SleepUsec(CIDR_WAIT_USEC);
    }
    return old;
}

static void CIDRReadersInit(CIDRReaders *r)
{
    SC_ATOMIC_INIT(r->active);
    for (int i = 0; i < CIDR_READER_SLOTS; i++) {
        SC_ATOMIC_INIT(r->slots[i].tree[0].n);
        SC_ATOMIC_INIT(r->slots[i].tree[1].n);
    }
}

/* Radix tree configs: no user-data free callback, no debug print callback. */
static SCRadix4Config radix4_cfg = { 0 };
static SCRadix6Config radix6_cfg = { 0 };

/**
 * \internal
 * \brief Check whether one more entry fits in a family's memcap.
 *
 * Logs a warning on the first rejection and on every millionth after it.
 * Called with the family's write_lock held.
 */
static bool CIDRMemcapCheck(
        CIDRMemcap *mc, uint64_t entry_bytes, const char *set_name, const char *family_str)
{
    /* bytes never exceeds memcap, so this subtraction can't wrap, while
     * adding to bytes could if memcap is close to UINT64_MAX */
    if (mc->memcap == 0 || entry_bytes <= mc->memcap - mc->bytes)
        return true;

    mc->rejected++;
    if (mc->rejected == 1 || (mc->rejected % 1000000) == 0) {
        SCLogWarning("CIDR dataset '%s' memcap reached (%s); rejected %" PRIu64
                     " new-entry insert(s) so far",
                set_name, family_str, mc->rejected);
    }
    return false;
}

/**
 * \brief Parse a CIDR notation string into a binary address and prefix length.
 *        Does not log on failure, because the caller tries both address
 *        families.
 * \param cidr_str Input string, e.g. "192.168.1.0/24" or "2001:db8::/32"
 * \param af Address family: AF_INET or AF_INET6
 * \param addr_out Receives the parsed address bytes
 * \param prefix_out Receives the prefix length
 * \param max_prefix Maximum valid prefix length (32 for IPv4, 128 for IPv6)
 * \retval 0 on success
 * \retval -1 on parse error
 */
static int ParseCIDRString(
        const char *cidr_str, int af, void *addr_out, uint8_t *prefix_out, uint8_t max_prefix)
{
    char ip_copy[256];
    if (strlcpy(ip_copy, cidr_str, sizeof(ip_copy)) >= sizeof(ip_copy))
        return -1;

    uint8_t prefix = max_prefix;
    char *slash = strchr(ip_copy, '/');
    if (slash != NULL) {
        *slash = '\0';
        const char *prefix_str = slash + 1;
        /* strtol accepts leading spaces and a sign */
        if (!isdigit((unsigned char)*prefix_str))
            return -1;
        char *endptr = NULL;
        errno = 0;
        long m = strtol(prefix_str, &endptr, 10);
        if (errno != 0 || *endptr != '\0' || m > max_prefix)
            return -1;
        prefix = (uint8_t)m;
    }

    if (inet_pton(af, ip_copy, addr_out) != 1)
        return -1;

    *prefix_out = prefix;
    return 0;
}

/** \brief Move the IPv4 address of an IPv4-mapped IPv6 address
 *         (::ffff:192.0.2.1) to the first 4 bytes.
 *  \retval false if addr is not IPv4-mapped; it is unchanged */
static bool CIDRUnmapIPv4(uint8_t addr[16])
{
    static const uint8_t mapped[12] = { [10] = 0xff, [11] = 0xff };
    if (memcmp(addr, mapped, sizeof(mapped)) != 0)
        return false;
    memcpy(addr, addr + 12, 4);
    return true;
}

/**
 * \brief Parse a CIDR string of either address family. An IPv4-mapped IPv6
 *        range is returned as IPv4, as for datasets of type ip.
 * \param addr Receives the address: 4 bytes for IPv4, 16 for IPv6
 * \param prefix Receives the prefix length
 * \retval AF_INET or AF_INET6
 * \retval -1 on parse error
 */
static int ParseCIDRAny(const char *cidr_str, uint8_t addr[16], uint8_t *prefix)
{
    if (ParseCIDRString(cidr_str, AF_INET, addr, prefix, 32) == 0)
        return AF_INET;
    if (ParseCIDRString(cidr_str, AF_INET6, addr, prefix, 128) != 0)
        return -1;
    /* ::ffff:0:0/96 and wider ranges stay IPv6: /96 would become an IPv4
     * prefix length of 0, which can't be stored */
    if (*prefix > 96 && CIDRUnmapIPv4(addr)) {
        *prefix -= 96;
        return AF_INET;
    }
    return AF_INET6;
}

typedef struct CIDRIPv4Copy {
    SCRadix4Tree *tree;
    const uint8_t *skip_addr; /* entry to leave out, or NULL */
    uint8_t skip_prefix;
} CIDRIPv4Copy;

/** \internal \brief SCRadix4ForEachNode callback: add one entry to the copy. */
static int CIDRCopyIPv4Entry(
        const SCRadix4Node *node, void *user_data, const uint8_t netmask, void *data)
{
    CIDRIPv4Copy *copy = data;
    if (copy->skip_addr != NULL && netmask == copy->skip_prefix &&
            memcmp(node->prefix_stream, copy->skip_addr, sizeof(node->prefix_stream)) == 0)
        return 0;
    if (SCRadix4AddKeyIPV4Netblock(copy->tree, &radix4_cfg, node->prefix_stream, netmask, NULL) ==
            NULL)
        return -1;
    return 0;
}

/**
 * \internal
 * \brief Copy the active IPv4 tree into the unused one, for the caller to
 *        change. Called with write_lock held.
 *
 * To remove an entry, leave it out of the copy. SCRadix4RemoveKeyIPV4Netblock
 * can make lookups miss other entries with the same prefix length.
 *
 * \param skip_addr masked address of an entry to leave out, or NULL
 * \param skip_prefix prefix length of the entry to leave out
 * \retval the copy, or NULL if memory ran out
 */
static SCRadix4Tree *CIDRCopyIPv4Tree(
        CIDRIPv4Type *ipv4, const uint8_t *skip_addr, uint8_t skip_prefix)
{
    const uint32_t active = SC_ATOMIC_GET(ipv4->readers.active);
    CIDRIPv4Copy copy = { &ipv4->trees[active ^ 1], skip_addr, skip_prefix };
    if (SCRadix4ForEachNode(&ipv4->trees[active], CIDRCopyIPv4Entry, &copy) < 0) {
        SCRadix4TreeRelease(copy.tree, &radix4_cfg);
        return NULL;
    }
    return copy.tree;
}

typedef struct CIDRIPv6Copy {
    SCRadix6Tree *tree;
    const uint8_t *skip_addr; /* entry to leave out, or NULL */
    uint8_t skip_prefix;
} CIDRIPv6Copy;

/** \internal \brief SCRadix6ForEachNode callback: add one entry to the copy. */
static int CIDRCopyIPv6Entry(
        const SCRadix6Node *node, void *user_data, const uint8_t netmask, void *data)
{
    CIDRIPv6Copy *copy = data;
    if (copy->skip_addr != NULL && netmask == copy->skip_prefix &&
            memcmp(node->prefix_stream, copy->skip_addr, sizeof(node->prefix_stream)) == 0)
        return 0;
    if (SCRadix6AddKeyIPV6Netblock(copy->tree, &radix6_cfg, node->prefix_stream, netmask, NULL) ==
            NULL)
        return -1;
    return 0;
}

/**
 * \internal
 * \brief Copy the active IPv6 tree into the unused one, for the caller to
 *        change. Called with write_lock held.
 *
 * To remove an entry, leave it out of the copy. SCRadix6RemoveKeyIPV6Netblock
 * can make lookups miss other entries with the same prefix length.
 *
 * \param skip_addr masked address of an entry to leave out, or NULL
 * \param skip_prefix prefix length of the entry to leave out
 * \retval the copy, or NULL if memory ran out
 */
static SCRadix6Tree *CIDRCopyIPv6Tree(
        CIDRIPv6Type *ipv6, const uint8_t *skip_addr, uint8_t skip_prefix)
{
    const uint32_t active = SC_ATOMIC_GET(ipv6->readers.active);
    CIDRIPv6Copy copy = { &ipv6->trees[active ^ 1], skip_addr, skip_prefix };
    if (SCRadix6ForEachNode(&ipv6->trees[active], CIDRCopyIPv6Entry, &copy) < 0) {
        SCRadix6TreeRelease(copy.tree, &radix6_cfg);
        return NULL;
    }
    return copy.tree;
}

CIDRType *CIDRNew(uint64_t memcap)
{
    CIDRType *cidr = SCCalloc(1, sizeof(*cidr));
    if (cidr == NULL)
        return NULL;
    cidr->ipv4.mc.memcap = memcap;
    cidr->ipv6.mc.memcap = memcap;
    for (int i = 0; i < 2; i++) {
        cidr->ipv4.trees[i] = SCRadix4TreeInitialize();
        cidr->ipv6.trees[i] = SCRadix6TreeInitialize();
    }
    CIDRReadersInit(&cidr->ipv4.readers);
    CIDRReadersInit(&cidr->ipv6.readers);
    SCMutexInit(&cidr->ipv4.write_lock, NULL);
    SCMutexInit(&cidr->ipv6.write_lock, NULL);
    return cidr;
}

void CIDRFree(CIDRType *cidr)
{
    if (cidr == NULL)
        return;
    for (int i = 0; i < 2; i++) {
        SCRadix4TreeRelease(&cidr->ipv4.trees[i], &radix4_cfg);
        SCRadix6TreeRelease(&cidr->ipv6.trees[i], &radix6_cfg);
    }
    SCMutexDestroy(&cidr->ipv4.write_lock);
    SCMutexDestroy(&cidr->ipv6.write_lock);
    SCFree(cidr);
}

/** \brief Remove all entries, IPv4 first and then IPv6. */
void CIDRClear(CIDRType *cidr)
{
    if (cidr == NULL)
        return;

    /* the unused tree is empty, so switching to it clears the family */
    CIDRIPv4Type *ipv4 = &cidr->ipv4;
    SCMutexLock(&ipv4->write_lock);
    SCRadix4TreeRelease(&ipv4->trees[CIDRSwitchTree(&ipv4->readers)], &radix4_cfg);
    ipv4->mc.bytes = 0;
    ipv4->mc.rejected = 0;
    SCMutexUnlock(&ipv4->write_lock);

    CIDRIPv6Type *ipv6 = &cidr->ipv6;
    SCMutexLock(&ipv6->write_lock);
    SCRadix6TreeRelease(&ipv6->trees[CIDRSwitchTree(&ipv6->readers)], &radix6_cfg);
    ipv6->mc.bytes = 0;
    ipv6->mc.rejected = 0;
    SCMutexUnlock(&ipv6->write_lock);
}

/**
 * \brief Add a raw-byte IPv4 network entry, enforcing the tree's memcap.
 * \param cidr The CIDR set
 * \param set_name Dataset name for the memcap warning log
 * \param addr 4-byte IPv4 address (host bits may be set; will be masked)
 * \param prefix Prefix length (1..32; 32 = single host)
 * \retval 1 if a new entry was inserted
 * \retval 0 if the entry was already present
 * \retval -1 if the prefix length is out of range or memory ran out
 * \retval -2 on memcap exhaustion
 */
static int CIDRAddIPv4Netblock(
        CIDRType *cidr, const char *set_name, const uint8_t *addr, uint8_t prefix)
{
    if (prefix == 0 || prefix > 32)
        return -1;

    uint8_t masked[4];
    memcpy(masked, addr, 4);
    MaskIPNetblock(masked, prefix, 32);

    CIDRIPv4Type *ipv4 = &cidr->ipv4;
    int rc = -1;
    SCMutexLock(&ipv4->write_lock);
    SCRadix4Tree *tree = &ipv4->trees[SC_ATOMIC_GET(ipv4->readers.active)];
    if (SCRadix4TreeFindNetblock(tree, masked, prefix, NULL) != NULL) {
        rc = 0;
        goto done;
    }
    if (!CIDRMemcapCheck(&ipv4->mc, CIDR_IPV4_ENTRY_BYTES, set_name, "IPv4")) {
        rc = -2;
        goto done;
    }
    if (!cidr->loading) {
        tree = CIDRCopyIPv4Tree(ipv4, NULL, 0);
        if (tree == NULL)
            goto done;
    }
    if (SCRadix4AddKeyIPV4Netblock(tree, &radix4_cfg, masked, prefix, NULL) == NULL) {
        /* lookups never saw the copy, so the set is unchanged */
        if (!cidr->loading)
            SCRadix4TreeRelease(tree, &radix4_cfg);
        goto done;
    }
    if (!cidr->loading)
        SCRadix4TreeRelease(&ipv4->trees[CIDRSwitchTree(&ipv4->readers)], &radix4_cfg);
    ipv4->mc.bytes += CIDR_IPV4_ENTRY_BYTES;
    rc = 1;
done:
    SCMutexUnlock(&ipv4->write_lock);
    return rc;
}

/**
 * \brief Add a raw-byte IPv6 network entry, enforcing the tree's memcap.
 * \param cidr The CIDR set
 * \param set_name Dataset name for the memcap warning log
 * \param addr 16-byte IPv6 address (host bits may be set; will be masked)
 * \param prefix Prefix length (1..128; 128 = single host)
 * \retval 1 if a new entry was inserted
 * \retval 0 if the entry was already present
 * \retval -1 if the prefix length is out of range or memory ran out
 * \retval -2 on memcap exhaustion
 */
static int CIDRAddIPv6Netblock(
        CIDRType *cidr, const char *set_name, const uint8_t *addr, uint8_t prefix)
{
    if (prefix == 0 || prefix > 128)
        return -1;

    uint8_t masked[16];
    memcpy(masked, addr, 16);
    MaskIPNetblock(masked, prefix, 128);

    CIDRIPv6Type *ipv6 = &cidr->ipv6;
    int rc = -1;
    SCMutexLock(&ipv6->write_lock);
    SCRadix6Tree *tree = &ipv6->trees[SC_ATOMIC_GET(ipv6->readers.active)];
    if (SCRadix6TreeFindNetblock(tree, masked, prefix, NULL) != NULL) {
        rc = 0;
        goto done;
    }
    if (!CIDRMemcapCheck(&ipv6->mc, CIDR_IPV6_ENTRY_BYTES, set_name, "IPv6")) {
        rc = -2;
        goto done;
    }
    if (!cidr->loading) {
        tree = CIDRCopyIPv6Tree(ipv6, NULL, 0);
        if (tree == NULL)
            goto done;
    }
    if (SCRadix6AddKeyIPV6Netblock(tree, &radix6_cfg, masked, prefix, NULL) == NULL) {
        /* lookups never saw the copy, so the set is unchanged */
        if (!cidr->loading)
            SCRadix6TreeRelease(tree, &radix6_cfg);
        goto done;
    }
    if (!cidr->loading)
        SCRadix6TreeRelease(&ipv6->trees[CIDRSwitchTree(&ipv6->readers)], &radix6_cfg);
    ipv6->mc.bytes += CIDR_IPV6_ENTRY_BYTES;
    rc = 1;
done:
    SCMutexUnlock(&ipv6->write_lock);
    return rc;
}

/**
 * \brief Check if an IPv4 address falls within any CIDR in the tree
 * \param ipv4 The IPv4 part of the set
 * \param addr IPv4 address (4 bytes)
 * \retval true if address is covered by a stored prefix
 */
bool CIDRLookupIPv4(CIDRIPv4Type *ipv4, const uint8_t *addr)
{
    const uint32_t idx = CIDRReadBegin(&ipv4->readers);
    bool found = SCRadix4TreeFindBestMatch(&ipv4->trees[idx], addr, NULL) != NULL;
    CIDRReadEnd(&ipv4->readers, idx);
    return found;
}

/**
 * \brief Check if an IPv6 address falls within any CIDR in the tree
 * \param ipv6 The IPv6 part of the set
 * \param addr IPv6 address (16 bytes)
 * \retval true if address is covered by a stored prefix
 */
bool CIDRLookupIPv6(CIDRIPv6Type *ipv6, const uint8_t *addr)
{
    const uint32_t idx = CIDRReadBegin(&ipv6->readers);
    bool found = SCRadix6TreeFindBestMatch(&ipv6->trees[idx], addr, NULL) != NULL;
    CIDRReadEnd(&ipv6->readers, idx);
    return found;
}

/**
 * \brief Remove an exact netblock IPv4 entry if present
 * \param cidr The CIDR set
 * \param addr IPv4 address (4 bytes)
 * \param prefix Prefix length (1-32)
 * \retval true if the entry was found and removed
 * \retval false if the entry was not present, or memory ran out
 */
static bool CIDRRemoveIPv4Netblock(CIDRType *cidr, const uint8_t *addr, uint8_t prefix)
{
    /* The tree stores masked network addresses; mask the query address to match. */
    uint8_t masked[4];
    memcpy(masked, addr, 4);
    MaskIPNetblock(masked, prefix, 32);

    CIDRIPv4Type *ipv4 = &cidr->ipv4;
    bool removed = false;
    SCMutexLock(&ipv4->write_lock);
    SCRadix4Tree *tree = &ipv4->trees[SC_ATOMIC_GET(ipv4->readers.active)];
    if (SCRadix4TreeFindNetblock(tree, masked, prefix, NULL) != NULL) {
        if (CIDRCopyIPv4Tree(ipv4, masked, prefix) != NULL) {
            SCRadix4TreeRelease(&ipv4->trees[CIDRSwitchTree(&ipv4->readers)], &radix4_cfg);
            ipv4->mc.bytes -= CIDR_IPV4_ENTRY_BYTES;
            removed = true;
        }
    }
    SCMutexUnlock(&ipv4->write_lock);
    return removed;
}

/**
 * \brief Remove an exact netblock IPv6 entry if present
 * \param cidr The CIDR set
 * \param addr IPv6 address (16 bytes)
 * \param prefix Prefix length (1-128)
 * \retval true if the entry was found and removed
 * \retval false if the entry was not present, or memory ran out
 */
static bool CIDRRemoveIPv6Netblock(CIDRType *cidr, const uint8_t *addr, uint8_t prefix)
{
    /* The tree stores masked network addresses; mask the query address to match. */
    uint8_t masked[16];
    memcpy(masked, addr, 16);
    MaskIPNetblock(masked, prefix, 128);

    CIDRIPv6Type *ipv6 = &cidr->ipv6;
    bool removed = false;
    SCMutexLock(&ipv6->write_lock);
    SCRadix6Tree *tree = &ipv6->trees[SC_ATOMIC_GET(ipv6->readers.active)];
    if (SCRadix6TreeFindNetblock(tree, masked, prefix, NULL) != NULL) {
        if (CIDRCopyIPv6Tree(ipv6, masked, prefix) != NULL) {
            SCRadix6TreeRelease(&ipv6->trees[CIDRSwitchTree(&ipv6->readers)], &radix6_cfg);
            ipv6->mc.bytes -= CIDR_IPV6_ENTRY_BYTES;
            removed = true;
        }
    }
    SCMutexUnlock(&ipv6->write_lock);
    return removed;
}

/**
 * \brief Add a CIDR string to a dataset
 * \param set The dataset
 * \param cidr_str CIDR string (e.g., "192.168.1.0/24" or "2001:db8::/32")
 * \retval 1 if the entry was added
 * \retval 0 if the entry was already present
 * \retval -1 if the string is invalid or memory ran out
 * \retval -2 on memcap exhaustion
 */
int SCDatasetAddCIDRString(Dataset *set, const char *cidr_str)
{
    CIDRType *cidr = set->cidr_data;
    uint8_t addr[16];
    uint8_t prefix = 0;
    switch (ParseCIDRAny(cidr_str, addr, &prefix)) {
        case AF_INET:
            return CIDRAddIPv4Netblock(cidr, set->name, addr, prefix);
        case AF_INET6:
            return CIDRAddIPv6Netblock(cidr, set->name, addr, prefix);
    }
    SCLogDebug("invalid CIDR address format: %s", cidr_str);
    return -1;
}

/**
 * \brief Remove a CIDR string from a dataset
 * \param set The dataset
 * \param cidr_str CIDR string (e.g., "192.168.1.0/24" or "2001:db8::/32")
 * \retval 1 if removed
 * \retval -1 if not present or on error
 */
int DatasetRemoveCIDRString(Dataset *set, const char *cidr_str)
{
    CIDRType *cidr = set->cidr_data;
    uint8_t addr[16];
    uint8_t prefix = 0;
    switch (ParseCIDRAny(cidr_str, addr, &prefix)) {
        case AF_INET:
            return CIDRRemoveIPv4Netblock(cidr, addr, prefix) ? 1 : -1;
        case AF_INET6:
            return CIDRRemoveIPv6Netblock(cidr, addr, prefix) ? 1 : -1;
    }
    SCLogDebug("invalid CIDR address format: %s", cidr_str);
    return -1;
}

/**
 * \brief Look up an IP address in a CIDR dataset
 * \param set The dataset
 * \param ip_str IP string (e.g., "192.168.1.5" or "2001:db8::1")
 * \retval 1 if found
 * \retval 0 if not found
 * \retval -1 on error
 */
int DatasetLookupCIDRString(Dataset *set, const char *ip_str)
{
    CIDRType *cidr = set->cidr_data;

    uint8_t addr[16];
    if (inet_pton(AF_INET, ip_str, addr) == 1)
        return CIDRLookupIPv4(&cidr->ipv4, addr) ? 1 : 0;

    if (inet_pton(AF_INET6, ip_str, addr) != 1) {
        SCLogDebug("invalid IP address format: %s", ip_str);
        return -1;
    }
    if (CIDRLookupIPv6(&cidr->ipv6, addr))
        return 1;
    return CIDRUnmapIPv4(addr) && CIDRLookupIPv4(&cidr->ipv4, addr) ? 1 : 0;
}

#ifdef UNITTESTS
static const uint8_t ut_v4[4] = { 10, 1, 2, 3 };
static const uint8_t ut_v6[16] = { 0x20, 0x01, 0x0d, 0xb8, [15] = 1 };

/** \test every entry survives the copies made by adds and removes, including
 *        prefixes that share an address */
static int CIDRTestChange(void)
{
    CIDRType *c = CIDRNew(0);
    FAIL_IF_NULL(c);
    const uint8_t other[4] = { 192, 168, 0, 1 };

    FAIL_IF(CIDRLookupIPv4(&c->ipv4, ut_v4));
    FAIL_IF_NOT(CIDRAddIPv4Netblock(c, "ut", ut_v4, 8) == 1);
    FAIL_IF_NOT(CIDRAddIPv4Netblock(c, "ut", ut_v4, 16) == 1);
    FAIL_IF_NOT(CIDRAddIPv4Netblock(c, "ut", ut_v4, 32) == 1);
    FAIL_IF_NOT(CIDRAddIPv4Netblock(c, "ut", other, 24) == 1);
    FAIL_IF_NOT(CIDRAddIPv4Netblock(c, "ut", ut_v4, 16) == 0);
    FAIL_IF_NOT(CIDRAddIPv4Netblock(c, "ut", ut_v4, 0) == -1);
    FAIL_IF_NOT(CIDRAddIPv4Netblock(c, "ut", ut_v4, 33) == -1);
    FAIL_IF_NOT(c->ipv4.mc.bytes == 4 * CIDR_IPV4_ENTRY_BYTES);

    /* the lookup matches until the last covering prefix is gone */
    FAIL_IF(CIDRRemoveIPv4Netblock(c, ut_v4, 24));
    FAIL_IF_NOT(CIDRRemoveIPv4Netblock(c, ut_v4, 32));
    FAIL_IF_NOT(CIDRLookupIPv4(&c->ipv4, ut_v4));
    FAIL_IF_NOT(CIDRRemoveIPv4Netblock(c, ut_v4, 8));
    FAIL_IF_NOT(CIDRLookupIPv4(&c->ipv4, ut_v4));
    FAIL_IF_NOT(CIDRRemoveIPv4Netblock(c, ut_v4, 16));
    FAIL_IF(CIDRLookupIPv4(&c->ipv4, ut_v4));
    FAIL_IF_NOT(CIDRLookupIPv4(&c->ipv4, other));
    FAIL_IF_NOT(c->ipv4.mc.bytes == CIDR_IPV4_ENTRY_BYTES);

    FAIL_IF_NOT(CIDRAddIPv6Netblock(c, "ut", ut_v6, 32) == 1);
    FAIL_IF_NOT(CIDRAddIPv6Netblock(c, "ut", ut_v6, 48) == 1);
    FAIL_IF_NOT(CIDRAddIPv6Netblock(c, "ut", ut_v6, 128) == 1);
    FAIL_IF_NOT(CIDRAddIPv6Netblock(c, "ut", ut_v6, 48) == 0);
    FAIL_IF_NOT(CIDRAddIPv6Netblock(c, "ut", ut_v6, 129) == -1);
    FAIL_IF_NOT(CIDRRemoveIPv6Netblock(c, ut_v6, 32));
    FAIL_IF_NOT(CIDRRemoveIPv6Netblock(c, ut_v6, 128));
    FAIL_IF_NOT(CIDRLookupIPv6(&c->ipv6, ut_v6));
    FAIL_IF_NOT(c->ipv6.mc.bytes == CIDR_IPV6_ENTRY_BYTES);

    /* the tree that lookups don't use is left empty */
    FAIL_IF_NOT_NULL(c->ipv4.trees[SC_ATOMIC_GET(c->ipv4.readers.active) ^ 1].head);
    FAIL_IF_NOT_NULL(c->ipv6.trees[SC_ATOMIC_GET(c->ipv6.readers.active) ^ 1].head);

    CIDRClear(c);
    FAIL_IF(CIDRLookupIPv4(&c->ipv4, other));
    FAIL_IF(CIDRLookupIPv6(&c->ipv6, ut_v6));
    FAIL_IF_NOT(c->ipv4.mc.bytes == 0 && c->ipv6.mc.bytes == 0);
    FAIL_IF_NOT(CIDRAddIPv4Netblock(c, "ut", other, 24) == 1);
    FAIL_IF_NOT(CIDRLookupIPv4(&c->ipv4, other));
    CIDRFree(c);
    PASS;
}

/** \test an IPv4 range written as IPv6 is stored and looked up as IPv4 */
static int CIDRTestMapped(void)
{
    static const struct {
        const char *str;
        int family;
        uint8_t prefix;
    } tests[] = {
        { "::ffff:10.1.2.3", AF_INET, 32 },
        { "::ffff:10.1.2.3/128", AF_INET, 32 },
        { "::ffff:10.0.0.0/104", AF_INET, 8 },
        { "::ffff:10.0.0.0/97", AF_INET, 1 },
        { "::ffff:0.0.0.0/96", AF_INET6, 96 },
        { "::ffff:0.0.0.0/95", AF_INET6, 95 },
        { "::fffe:10.1.2.3", AF_INET6, 128 },
        { "::10.1.2.3", AF_INET6, 128 },
        { "::1:ffff:10.1.2.3", AF_INET6, 128 },
    };
    for (size_t i = 0; i < ARRAY_SIZE(tests); i++) {
        uint8_t addr[16];
        uint8_t prefix = 0;
        FAIL_IF_NOT(ParseCIDRAny(tests[i].str, addr, &prefix) == tests[i].family);
        FAIL_IF_NOT(prefix == tests[i].prefix);
    }

    Dataset set = { .type = DATASET_TYPE_CIDR, .cidr_data = CIDRNew(0) };
    FAIL_IF_NULL(set.cidr_data);
    FAIL_IF_NOT(SCDatasetAddCIDRString(&set, "::ffff:10.1.0.0/112") == 1);
    FAIL_IF_NOT(SCDatasetAddCIDRString(&set, "10.1.0.0/16") == 0);
    FAIL_IF_NOT(CIDRLookupIPv4(&set.cidr_data->ipv4, ut_v4));
    FAIL_IF_NOT(DatasetLookupCIDRString(&set, "::ffff:10.1.9.9") == 1);
    FAIL_IF_NOT(DatasetLookupCIDRString(&set, "::ffff:10.2.0.1") == 0);
    FAIL_IF_NOT(DatasetLookupCIDRString(&set, "::10.1.9.9") == 0);
    FAIL_IF_NOT(DatasetRemoveCIDRString(&set, "::ffff:10.1.0.0/112") == 1);
    FAIL_IF_NOT(DatasetLookupCIDRString(&set, "10.1.9.9") == 0);

    /* a wider IPv6 range covers the IPv4-mapped form, not the IPv4 address */
    FAIL_IF_NOT(SCDatasetAddCIDRString(&set, "::ffff:0:0/96") == 1);
    FAIL_IF_NOT(DatasetLookupCIDRString(&set, "::ffff:10.1.9.9") == 1);
    FAIL_IF_NOT(DatasetLookupCIDRString(&set, "10.1.9.9") == 0);
    FAIL_IF_NOT(DatasetRemoveCIDRString(&set, "::ffff:0:0/96") == 1);
    FAIL_IF_NOT(DatasetLookupCIDRString(&set, "::ffff:10.1.9.9") == 0);
    CIDRFree(set.cidr_data);
    PASS;
}

/** \test removing an entry leaves others with the same prefix length alone */
static int CIDRTestRemoveNeighbor(void)
{
    for (uint8_t gone = 0; gone < 3; gone++) {
        CIDRType *c = CIDRNew(0);
        FAIL_IF_NULL(c);
        for (uint8_t i = 0; i < 3; i++) {
            const uint8_t a[4] = { 10, 0, i, 0 };
            const uint8_t b[16] = { 0x20, 0x01, 0x0d, 0xb8, 0, i };
            FAIL_IF_NOT(CIDRAddIPv4Netblock(c, "ut", a, 24) == 1);
            FAIL_IF_NOT(CIDRAddIPv6Netblock(c, "ut", b, 48) == 1);
        }
        const uint8_t a[4] = { 10, 0, gone, 0 };
        const uint8_t b[16] = { 0x20, 0x01, 0x0d, 0xb8, 0, gone };
        FAIL_IF_NOT(CIDRRemoveIPv4Netblock(c, a, 24));
        FAIL_IF_NOT(CIDRRemoveIPv6Netblock(c, b, 48));
        for (uint8_t i = 0; i < 3; i++) {
            const uint8_t x[4] = { 10, 0, i, 5 };
            const uint8_t y[16] = { 0x20, 0x01, 0x0d, 0xb8, 0, i, [15] = 5 };
            FAIL_IF_NOT(CIDRLookupIPv4(&c->ipv4, x) == (i != gone));
            FAIL_IF_NOT(CIDRLookupIPv6(&c->ipv6, y) == (i != gone));
        }
        CIDRFree(c);
    }
    PASS;
}

static uint32_t ut_seed;
static uint8_t CIDRTestRand(uint32_t limit)
{
    ut_seed = ut_seed * 1103515245 + 12345;
    return (uint8_t)((ut_seed >> 16) % limit);
}

/** \internal \brief Fill in an address in a small range, so that random
 *         prefixes often overlap. Varies the first 32 bits only. */
static void CIDRTestRandAddr(uint8_t addr[16])
{
    memset(addr, 0, 16);
    addr[0] = 10;
    addr[1] = CIDRTestRand(4);
    addr[2] = (uint8_t)(CIDRTestRand(4) << 6);
    addr[3] = (uint8_t)(CIDRTestRand(4) << 6);
}

/** \test random adds and removes give the same lookup results as a list
 *        that is searched entry by entry */
static int CIDRTestRandom(void)
{
    ut_seed = 8124;
    for (int round = 0; round < 300; round++) {
        CIDRType *c = CIDRNew(0);
        FAIL_IF_NULL(c);
        struct {
            uint8_t addr[16];
            uint8_t prefix;
        } list[32];
        int cnt = 0;
        for (int op = 0; op < 32; op++) {
            if (cnt == 0 || CIDRTestRand(3) != 0) {
                uint8_t addr[16];
                CIDRTestRandAddr(addr);
                const uint8_t prefix = (uint8_t)(8 + CIDRTestRand(25));
                MaskIPNetblock(addr, prefix, 128);
                int stored = 0;
                for (int i = 0; i < cnt; i++)
                    stored |= list[i].prefix == prefix && memcmp(list[i].addr, addr, 16) == 0;
                FAIL_IF_NOT(CIDRAddIPv4Netblock(c, "ut", addr, prefix) == !stored);
                FAIL_IF_NOT(CIDRAddIPv6Netblock(c, "ut", addr, prefix) == !stored);
                if (!stored) {
                    memcpy(list[cnt].addr, addr, 16);
                    list[cnt++].prefix = prefix;
                }
            } else {
                const int i = CIDRTestRand(cnt);
                FAIL_IF_NOT(CIDRRemoveIPv4Netblock(c, list[i].addr, list[i].prefix));
                FAIL_IF_NOT(CIDRRemoveIPv6Netblock(c, list[i].addr, list[i].prefix));
                list[i] = list[--cnt];
            }
            for (int l = 0; l < 8; l++) {
                uint8_t addr[16];
                CIDRTestRandAddr(addr);
                bool expect = false;
                for (int i = 0; i < cnt; i++) {
                    uint8_t masked[16];
                    memcpy(masked, addr, 16);
                    MaskIPNetblock(masked, list[i].prefix, 128);
                    expect |= memcmp(masked, list[i].addr, 16) == 0;
                }
                FAIL_IF_NOT(CIDRLookupIPv4(&c->ipv4, addr) == expect);
                FAIL_IF_NOT(CIDRLookupIPv6(&c->ipv6, addr) == expect);
            }
        }
        CIDRFree(c);
    }
    PASS;
}

/** \test loading fills the active tree in place; later adds keep the entries */
static int CIDRTestLoading(void)
{
    CIDRType *c = CIDRNew(2 * CIDR_IPV4_ENTRY_BYTES);
    FAIL_IF_NULL(c);
    const uint8_t second[4] = { 172, 16, 0, 1 };
    const uint8_t third[4] = { 192, 168, 0, 1 };

    c->loading = true;
    FAIL_IF_NOT(CIDRAddIPv4Netblock(c, "ut", ut_v4, 16) == 1);
    FAIL_IF_NOT(SC_ATOMIC_GET(c->ipv4.readers.active) == 0);
    FAIL_IF_NOT_NULL(c->ipv4.trees[1].head);
    c->loading = false;

    FAIL_IF_NOT(CIDRAddIPv4Netblock(c, "ut", second, 16) == 1);
    FAIL_IF_NOT(SC_ATOMIC_GET(c->ipv4.readers.active) == 1);
    /* memcap allows two entries; adding a stored entry again still returns 0 */
    FAIL_IF_NOT(CIDRAddIPv4Netblock(c, "ut", third, 16) == -2);
    FAIL_IF_NOT(CIDRAddIPv4Netblock(c, "ut", second, 16) == 0);
    FAIL_IF_NOT(c->ipv4.mc.rejected == 1);
    FAIL_IF_NOT(CIDRLookupIPv4(&c->ipv4, ut_v4));
    FAIL_IF_NOT(CIDRLookupIPv4(&c->ipv4, second));
    FAIL_IF(CIDRLookupIPv4(&c->ipv4, third));

    /* a removed entry makes room again */
    FAIL_IF_NOT(CIDRRemoveIPv4Netblock(c, second, 16));
    FAIL_IF_NOT(CIDRAddIPv4Netblock(c, "ut", third, 16) == 1);
    CIDRFree(c);
    PASS;
}

/** \test a lookup that read the active index just before a change must not
 *        use the old tree */
static int CIDRTestStaleRead(void)
{
    CIDRType *c = CIDRNew(0);
    FAIL_IF_NULL(c);
    CIDRReaders *r = &c->ipv4.readers;
    CIDRReaderSlot *slot = CIDRReaderSlotGet(r);

    const uint32_t stale = SC_ATOMIC_GET(r->active);
    FAIL_IF_NOT(CIDRReadTry(r, slot, stale));
    CIDRReadEnd(r, stale);
    FAIL_IF_NOT(CIDRAddIPv4Netblock(c, "ut", ut_v4, 16) == 1);
    FAIL_IF(CIDRReadTry(r, slot, stale));
    FAIL_IF_NOT(SC_ATOMIC_GET(slot->tree[stale].n) == 0);

    const uint32_t idx = CIDRReadBegin(r);
    FAIL_IF(idx == stale);
    FAIL_IF_NOT(SC_ATOMIC_GET(slot->tree[idx].n) == 1);
    CIDRReadEnd(r, idx);
    FAIL_IF_NOT(SC_ATOMIC_GET(slot->tree[idx].n) == 0);
    CIDRFree(c);
    PASS;
}

typedef struct CIDRTestThread {
    CIDRType *c;
    int op; /* 0: add, 1: remove, 2: clear, 3: look up until stop */
    SC_ATOMIC_DECLARE(uint32_t, done);
    SC_ATOMIC_DECLARE(uint32_t, stop);
    uint32_t bad;
} CIDRTestThread;

static void *CIDRTestThreadFunc(void *arg)
{
    CIDRTestThread *t = arg;
    const uint8_t b[4] = { 172, 16, 0, 1 };
    switch (t->op) {
        case 0:
            t->bad = CIDRAddIPv4Netblock(t->c, "ut", b, 16) != 1;
            break;
        case 1:
            t->bad = !CIDRRemoveIPv4Netblock(t->c, ut_v4, 16);
            break;
        case 2:
            CIDRClear(t->c);
            break;
        case 3:
            /* these entries are never removed, so every lookup must match */
            while (SC_ATOMIC_GET(t->stop) == 0) {
                if (!CIDRLookupIPv4(&t->c->ipv4, ut_v4) || !CIDRLookupIPv6(&t->c->ipv6, ut_v6))
                    t->bad++;
            }
            break;
    }
    SC_ATOMIC_SET(t->done, 1);
    return NULL;
}

/** \test a change waits for a lookup in progress on the old tree, and other
 *        lookups go on meanwhile */
static int CIDRTestWaitForReader(void)
{
    for (int op = 0; op < 3; op++) {
        CIDRType *c = CIDRNew(0);
        FAIL_IF_NULL(c);
        FAIL_IF_NOT(CIDRAddIPv4Netblock(c, "ut", ut_v4, 16) == 1);

        CIDRTestThread t = { .c = c, .op = op };
        SC_ATOMIC_INIT(t.done);
        SC_ATOMIC_INIT(t.stop);
        const uint32_t idx = CIDRReadBegin(&c->ipv4.readers);
        pthread_t thread;
        FAIL_IF(pthread_create(&thread, NULL, CIDRTestThreadFunc, &t) != 0);

        /* wait for the switch, for at most 10 seconds */
        for (int i = 0; i < 10000 && SC_ATOMIC_GET(c->ipv4.readers.active) == idx; i++)
            SleepUsec(1000);
        FAIL_IF(SC_ATOMIC_GET(c->ipv4.readers.active) == idx);
        SleepUsec(20000);

        /* the change is not done, the old tree is intact, and a new
         * lookup sees the new tree without waiting */
        FAIL_IF_NOT(SC_ATOMIC_GET(t.done) == 0);
        FAIL_IF_NULL(c->ipv4.trees[idx].head);
        FAIL_IF_NOT(CIDRLookupIPv4(&c->ipv4, ut_v4) == (op == 0));

        CIDRReadEnd(&c->ipv4.readers, idx);
        pthread_join(thread, NULL);
        FAIL_IF_NOT(t.bad == 0);
        FAIL_IF_NOT_NULL(c->ipv4.trees[idx].head);
        CIDRFree(c);
    }
    PASS;
}

/** \test lookups always match an entry that stays in the set while other
 *        entries change */
static int CIDRTestConcurrent(void)
{
    CIDRType *c = CIDRNew(0);
    FAIL_IF_NULL(c);
    FAIL_IF_NOT(CIDRAddIPv4Netblock(c, "ut", ut_v4, 16) == 1);
    FAIL_IF_NOT(CIDRAddIPv6Netblock(c, "ut", ut_v6, 48) == 1);

    CIDRTestThread t[4];
    pthread_t threads[4];
    for (int i = 0; i < 4; i++) {
        t[i] = (CIDRTestThread){ .c = c, .op = 3 };
        SC_ATOMIC_INIT(t[i].done);
        SC_ATOMIC_INIT(t[i].stop);
        FAIL_IF(pthread_create(&threads[i], NULL, CIDRTestThreadFunc, &t[i]) != 0);
    }
    uint32_t bad = 0;
    for (int i = 0; i < 500; i++) {
        const uint8_t a[4] = { 10, 1, (uint8_t)i, 0 };
        uint8_t b[16];
        memcpy(b, ut_v6, sizeof(b));
        b[7] = (uint8_t)i;
        bad += CIDRAddIPv4Netblock(c, "ut", a, 24) != 1;
        bad += CIDRAddIPv6Netblock(c, "ut", b, 64) != 1;
        bad += !CIDRRemoveIPv4Netblock(c, a, 24);
        bad += !CIDRRemoveIPv6Netblock(c, b, 64);
    }
    for (int i = 0; i < 4; i++) {
        SC_ATOMIC_SET(t[i].stop, 1);
        pthread_join(threads[i], NULL);
        bad += t[i].bad;
    }
    FAIL_IF_NOT(bad == 0);
    CIDRFree(c);
    PASS;
}

void CIDRRegisterTests(void)
{
    UtRegisterTest("CIDRTestChange", CIDRTestChange);
    UtRegisterTest("CIDRTestMapped", CIDRTestMapped);
    UtRegisterTest("CIDRTestRemoveNeighbor", CIDRTestRemoveNeighbor);
    UtRegisterTest("CIDRTestRandom", CIDRTestRandom);
    UtRegisterTest("CIDRTestLoading", CIDRTestLoading);
    UtRegisterTest("CIDRTestStaleRead", CIDRTestStaleRead);
    UtRegisterTest("CIDRTestWaitForReader", CIDRTestWaitForReader);
    UtRegisterTest("CIDRTestConcurrent", CIDRTestConcurrent);
}
#endif /* UNITTESTS */
