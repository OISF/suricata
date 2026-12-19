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
 */

#ifndef SURICATA_UTIL_CGROUP_H
#define SURICATA_UTIL_CGROUP_H

/** a cgroup v2 file read as "max": no limit */
#define CGROUP_NO_LIMIT UINT64_MAX

int CgroupOpen(const char *name);
ssize_t CgroupReadFile(int fd, char *buf, size_t len);
bool CgroupReadValue(int fd, uint64_t *value);
uint64_t CgroupReadKey(int fd, const char *key);

#endif /* SURICATA_UTIL_CGROUP_H */
