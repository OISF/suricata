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
 * Read the process's cgroup v2 memory and cpu files.
 *
 * Files are opened once, before the Landlock sandbox is applied, since it
 * denies opening them afterwards; the descriptors are then read from their
 * start on each call.
 */

#include "suricata-common.h"
#include "util-cgroup.h"
#include "util-debug.h"

#ifdef OS_LINUX
/** the process's cgroup v2 directory, empty when unknown */
static char cgroup_dir[PATH_MAX];
static bool cgroup_dir_done = false;

static void CgroupFindDir(void)
{
    if (cgroup_dir_done)
        return;
    cgroup_dir_done = true;
    FILE *fp = fopen("/proc/self/cgroup", "r");
    if (fp == NULL)
        return;
    char line[PATH_MAX];
    while (fgets(line, sizeof(line), fp) != NULL) {
        /* the cgroup v2 entry is "0::<path>" */
        if (strncmp(line, "0::", 3) != 0)
            continue;
        char *nl = strchr(line, '\n');
        if (nl != NULL)
            *nl = '\0';
        const char *path = line + 3;
        /* the kernel writes an absolute path inside the cgroup mount; don't
         * follow anything that could leave it */
        if (path[0] != '/' || strstr(path, "/..") != NULL)
            break;
        int n = snprintf(cgroup_dir, sizeof(cgroup_dir), "/sys/fs/cgroup%s", path);
        /* a path that doesn't fit would name a different file */
        if (n < 0 || (size_t)n >= sizeof(cgroup_dir))
            cgroup_dir[0] = '\0';
        break;
    }
    fclose(fp);
}
#endif

/**
 * \brief open a file in the process's cgroup v2 directory
 *
 * \retval file descriptor, or -1 when the file is not available
 */
int CgroupOpen(const char *name)
{
#ifdef OS_LINUX
    CgroupFindDir();
    if (cgroup_dir[0] == '\0')
        return -1;
    char path[PATH_MAX];
    int n = snprintf(path, sizeof(path), "%s/%s", cgroup_dir, name);
    if (n < 0 || (size_t)n >= sizeof(path))
        return -1;
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd >= 0)
        SCLogConfig("cgroup %s", path);
    return fd;
#else
    (void)name;
    return -1;
#endif
}

/**
 * \brief read an open file from its start into buf
 *
 * \retval bytes read, or -1 on error
 */
ssize_t CgroupReadFile(int fd, char *buf, size_t len)
{
#ifdef OS_LINUX
    if (fd < 0 || len == 0)
        return -1;
    ssize_t r = pread(fd, buf, len - 1, 0);
    if (r < 0)
        return -1;
    buf[r] = '\0';
    return r;
#else
    (void)fd;
    (void)buf;
    (void)len;
    return -1;
#endif
}

/**
 * \brief read a file holding one value, such as memory.current or the quota
 *        in cpu.max; "max" reads as CGROUP_NO_LIMIT
 *
 * \retval true when a value was read
 */
bool CgroupReadValue(int fd, uint64_t *value)
{
    char buf[64];
    if (CgroupReadFile(fd, buf, sizeof(buf)) < 0)
        return false;
    if (strncmp(buf, "max", 3) == 0) {
        *value = CGROUP_NO_LIMIT;
        return true;
    }
    unsigned long long v = 0;
    if (sscanf(buf, "%llu", &v) != 1)
        return false;
    *value = (uint64_t)v;
    return true;
}

/**
 * \brief read one "key value" line of a file such as memory.events or
 *        cpu.stat
 *
 * \retval the value, 0 when the key is missing
 */
uint64_t CgroupReadKey(int fd, const char *key)
{
    char buf[1024];
    if (CgroupReadFile(fd, buf, sizeof(buf)) < 0)
        return 0;
    const size_t klen = strlen(key);
    for (char *line = buf; line != NULL && *line != '\0';) {
        char *next = strchr(line, '\n');
        if (strncmp(line, key, klen) == 0 && line[klen] == ' ')
            return (uint64_t)strtoull(line + klen + 1, NULL, 10);
        line = next ? next + 1 : NULL;
    }
    return 0;
}
