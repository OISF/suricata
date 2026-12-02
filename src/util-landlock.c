/* Copyright (C) 2022,2026 Open Information Security Foundation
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
 * \author Eric Leblond <el@stamus-networks.com>
 */

#include "suricata.h"
#include "datasets.h"
#include "detect-engine.h"
#include "feature.h"
#include "output.h"
#include "util-byte.h"
#include "util-conf.h"
#include "util-dpdk-common.h"
#include "util-file.h"
#include "util-landlock.h"
#include "util-path.h"
#include "util-plugin.h"
#include "util-validate.h"

/**
 * \brief Run \a cb for every enabled instance of the \a name output
 *
 * The "outputs" configuration is a YAML sequence, so an output is found at
 * outputs.<n>.<name> and can be declared more than once. Instances whose
 * "enabled" key is absent or not true are skipped.
 *
 * \param ruleset opaque landlock ruleset, passed as-is to \a cb
 * \param name name of the output, as used in the YAML configuration
 * \param cb callback run for each enabled instance of the output
 */
void SCLandlockForEachOutput(void *ruleset, const char *name, SCLandlockOutputFunc cb)
{
    if (name == NULL || cb == NULL)
        return;

    SCConfNode *outputs = SCConfGetNode("outputs");
    if (outputs == NULL)
        return;

    SCConfNode *conf = NULL;
    while ((conf = SCConfNodeLookupInSequence(outputs, name, conf)) != NULL) {
        const char *enabled = SCConfNodeLookupChildValue(conf, "enabled");
        if (enabled == NULL || !SCConfValIsTrue(enabled))
            continue;
        cb(ruleset, conf);
    }
}

/**
 * \brief Grant the access needed by a file output after sandboxing
 *
 * For outputs opened with SCConfLogOpenGeneric(), using the same "filename"
 * and "filetype" keys and resolving a relative filename against the log
 * directory:
 *
 * - a regular file in the log directory needs nothing, the log directory
 *   being already granted.
 * - a file elsewhere is created again on rotation, so write access is given
 *   on its directory, see SCLandlockGrantOutputFile(). The same is needed
 *   when the output is threaded or the filename holds a time pattern.
 * - a file that is not a regular one, such as /dev/null, gets write access
 *   on the file only, threaded or not.
 * - a Unix socket is reconnected to after sandboxing, so connect access is
 *   given on the socket.
 *
 * \param ruleset opaque landlock ruleset
 * \param conf configuration node of the output
 * \param default_filename filename used when the "filename" key is not set
 */
void SCLandlockGrantLogFile(void *ruleset, SCConfNode *conf, const char *default_filename)
{
    if (conf == NULL)
        return;
    const char *filename = SCConfNodeLookupChildValue(conf, "filename");
    if (filename == NULL)
        filename = default_filename;
    if (filename == NULL)
        return;
    const char *filetype = SCConfNodeLookupChildValue(conf, "filetype");

    char path[PATH_MAX];
    if (PathIsAbsolute(filename)) {
        strlcpy(path, filename, sizeof(path));
    } else if (PathMerge(path, sizeof(path), SCConfigGetLogDirectory(), filename) < 0) {
        return;
    }

    if (filetype != NULL &&
            (strcasecmp(filetype, "unix_stream") == 0 || strcasecmp(filetype, "unix_dgram") == 0)) {
        SCLandlockGrantOutputUnixSocket(ruleset, path);
        return;
    }
    if (filetype != NULL && strcasecmp(filetype, "regular") != 0 &&
            strcasecmp(filetype, "file") != 0)
        return;

    /* in the log directory */
    if (!PathIsAbsolute(filename) && !SCPathContainsTraversal(filename))
        return;

    int threaded = 0;
    (void)SCConfGetChildValueBool(conf, "threaded", &threaded);
    struct stat sb;
    if (stat(path, &sb) == 0 && !S_ISREG(sb.st_mode)) {
        /* such as /dev/null, also used as is by a threaded output */
        SCLandlockGrantFile(ruleset, path, SC_LANDLOCK_FILE_WRITE);
    } else if (threaded || strchr(filename, '%') != NULL) {
        /* The time pattern is expanded on the whole path and the missing
         * directories are created when the file is opened: grant on the
         * directory above the first pattern. It must exist for the rule. */
        char dir[PATH_MAX];
        strlcpy(dir, path, sizeof(dir));
        char *pattern = strchr(dir, '%');
        if (pattern != NULL)
            *pattern = '\0';
        char *slash = strrchr(dir, '/');
        if (slash == NULL)
            return;
        if (slash == dir)
            slash++;
        *slash = '\0';
        if (!SCPathExists(dir) && SCCreateDirectoryTree(dir, true) != 0) {
            SCLogWarning("Can't create output directory %s: %s", dir, strerror(errno));
            return;
        }
        SCLandlockGrantOutputDirectory(ruleset, dir, false);
    } else {
        SCLandlockGrantOutputFile(ruleset, path);
    }
}

#ifndef HAVE_LINUX_LANDLOCK_H

void LandlockSandboxing(SCInstance *suri)
{
}

void SCLandlockGrantReadPath(void *ruleset, const char *path)
{
}

void SCLandlockGrantWritePath(void *ruleset, const char *path)
{
}

void SCLandlockGrantUnixSocket(void *ruleset, const char *path)
{
}

void SCLandlockGrantOutputUnixSocket(void *ruleset, const char *path)
{
}

void SCLandlockGrantOutputFile(void *ruleset, const char *path)
{
}

bool SCLandlockGrantOutputDirectory(void *ruleset, const char *directory, bool refer)
{
    return false;
}

bool SCLandlockIsEnforced(void)
{
    return false;
}

void SCLandlockGrantWriteReferPath(void *ruleset, const char *path)
{
}

void SCLandlockGrantListPath(void *ruleset, const char *path)
{
}

void SCLandlockGrantNetBindTCP(void *ruleset, uint16_t port)
{
}

void SCLandlockGrantNetConnectTCP(void *ruleset, uint16_t port)
{
}

void SCLandlockGrantFile(void *ruleset, const char *path, uint32_t access)
{
}

void LandlockRunPluginSetup(void *ruleset, const char *name, SCLandlockEnableFunc cb)
{
}

#else /* HAVE_LINUX_LANDLOCK_H */

#include <linux/landlock.h>

#ifndef landlock_create_ruleset
static inline int landlock_create_ruleset(
        const void *const attr, const size_t size, const __u32 flags)
{
    long r = syscall(__NR_landlock_create_ruleset, attr, size, flags);
    DEBUG_VALIDATE_BUG_ON(r > INT_MAX);
    return (int)r;
}
#endif

#ifndef landlock_add_rule
static inline int landlock_add_rule(const int ruleset_fd, const enum landlock_rule_type rule_type,
        const void *const rule_attr, const __u32 flags)
{
    long r = syscall(__NR_landlock_add_rule, ruleset_fd, rule_type, rule_attr, flags);
    DEBUG_VALIDATE_BUG_ON(r > INT_MAX);
    return (int)r;
}
#endif

#ifndef landlock_restrict_self
static inline int landlock_restrict_self(const int ruleset_fd, const __u32 flags)
{
    long r = syscall(__NR_landlock_restrict_self, ruleset_fd, flags);
    DEBUG_VALIDATE_BUG_ON(r > INT_MAX);
    return (int)r;
}
#endif

#ifndef LANDLOCK_ACCESS_FS_REFER
#define LANDLOCK_ACCESS_FS_REFER (1ULL << 13)
#endif

#ifndef LANDLOCK_ACCESS_FS_TRUNCATE
#define LANDLOCK_ACCESS_FS_TRUNCATE (1ULL << 14)
#endif

#ifndef LANDLOCK_ACCESS_FS_IOCTL_DEV
#define LANDLOCK_ACCESS_FS_IOCTL_DEV (1ULL << 15)
#endif

#ifndef LANDLOCK_ACCESS_FS_RESOLVE_UNIX
#define LANDLOCK_ACCESS_FS_RESOLVE_UNIX (1ULL << 16)
#endif

#ifndef LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET
#define LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET (1ULL << 0)
#endif

#ifndef LANDLOCK_SCOPE_SIGNAL
#define LANDLOCK_SCOPE_SIGNAL (1ULL << 1)
#endif

#define _LANDLOCK_ACCESS_FS_WRITE                                                                  \
    (LANDLOCK_ACCESS_FS_WRITE_FILE | LANDLOCK_ACCESS_FS_REMOVE_DIR |                               \
            LANDLOCK_ACCESS_FS_REMOVE_FILE | LANDLOCK_ACCESS_FS_MAKE_CHAR |                        \
            LANDLOCK_ACCESS_FS_MAKE_DIR | LANDLOCK_ACCESS_FS_MAKE_REG |                            \
            LANDLOCK_ACCESS_FS_MAKE_SOCK | LANDLOCK_ACCESS_FS_MAKE_FIFO |                          \
            LANDLOCK_ACCESS_FS_MAKE_BLOCK | LANDLOCK_ACCESS_FS_MAKE_SYM |                          \
            LANDLOCK_ACCESS_FS_REFER | LANDLOCK_ACCESS_FS_TRUNCATE |                               \
            LANDLOCK_ACCESS_FS_IOCTL_DEV | LANDLOCK_ACCESS_FS_RESOLVE_UNIX)

#define _LANDLOCK_ACCESS_FS_READ (LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR)

/* IOCTL_DEV only applies to device files, it allows devices listed in the
 * write directories (DPDK VFIO, netmap) to be configured after sandboxing.
 * TRUNCATE is granted along with REMOVE_FILE: truncating a file in a write
 * directory gives nothing more than removing it. Handling it still prevents
 * truncating files outside of the write directories. */
#define _LANDLOCK_SURI_ACCESS_FS_WRITE                                                             \
    (LANDLOCK_ACCESS_FS_WRITE_FILE | LANDLOCK_ACCESS_FS_MAKE_DIR | LANDLOCK_ACCESS_FS_MAKE_REG |   \
            LANDLOCK_ACCESS_FS_REMOVE_FILE | LANDLOCK_ACCESS_FS_MAKE_SOCK |                        \
            LANDLOCK_ACCESS_FS_TRUNCATE | LANDLOCK_ACCESS_FS_IOCTL_DEV)

#ifndef LANDLOCK_ACCESS_NET_BIND_TCP
#define LANDLOCK_ACCESS_NET_BIND_TCP (1ULL << 0)
#endif
#ifndef LANDLOCK_ACCESS_NET_CONNECT_TCP
#define LANDLOCK_ACCESS_NET_CONNECT_TCP (1ULL << 1)
#endif
#define _LANDLOCK_ACCESS_NET      (LANDLOCK_ACCESS_NET_BIND_TCP | LANDLOCK_ACCESS_NET_CONNECT_TCP)

/* Copies of the kernel uapi structures of linux/landlock.h, so that the
 * features of the running kernel are used whatever the version of the kernel
 * headers used for the build. Their layout is part of the kernel ABI: fields
 * are only appended, and the size given to the kernel tells it which fields
 * are used. The fields unknown to an older kernel must be zero. */
struct SCLandlockRulesetAttr {
    __u64 handled_access_fs;
    __u64 handled_access_net; /* Landlock ABI 4 */
    __u64 scoped;             /* Landlock ABI 6 */
};

struct SCLandlockNetPortAttr {
    __u64 allowed_access;
    __u64 port;
};

/* LANDLOCK_RULE_NET_PORT of enum landlock_rule_type, Landlock ABI 4 */
#define SC_LANDLOCK_RULE_NET_PORT 2

struct landlock_ruleset {
    int fd;
    struct SCLandlockRulesetAttr attr;
};

static inline struct landlock_ruleset *LandlockCreateRuleset(void)
{
    struct landlock_ruleset *ruleset = SCCalloc(1, sizeof(struct landlock_ruleset));
    if (ruleset == NULL) {
        SCLogError("Can't alloc landlock ruleset");
        return NULL;
    }

    ruleset->attr.handled_access_fs =
            _LANDLOCK_ACCESS_FS_READ | _LANDLOCK_ACCESS_FS_WRITE | LANDLOCK_ACCESS_FS_EXECUTE;
    ruleset->attr.handled_access_net = _LANDLOCK_ACCESS_NET;

    int abi = landlock_create_ruleset(NULL, 0, LANDLOCK_CREATE_RULESET_VERSION);
    if (abi < 0) {
        SCFree(ruleset);
        return NULL;
    }
    switch (abi) {
        case 1:
            /* Refer is only available from ABI 2 */
            if (SCRequiresFeature(FEATURE_OUTPUT_FILESTORE)) {
                SCLogError("Landlock disabled: need Linux 5.19+ for file store support");
                SCFree(ruleset);
                return NULL;
            } else {
                ruleset->attr.handled_access_fs &= ~LANDLOCK_ACCESS_FS_REFER;
            }
            __attribute__((fallthrough));
        case 2:
            /* Truncate is only available from ABI 3 */
            ruleset->attr.handled_access_fs &= ~LANDLOCK_ACCESS_FS_TRUNCATE;
            __attribute__((fallthrough));
        case 3:
            /* Network access is only available from ABI 4 */
            ruleset->attr.handled_access_net &= ~_LANDLOCK_ACCESS_NET;
            __attribute__((fallthrough));
        case 4:
            /* Device ioctl is only available from ABI 5 */
            ruleset->attr.handled_access_fs &= ~LANDLOCK_ACCESS_FS_IOCTL_DEV;
            __attribute__((fallthrough));
        case 5:
            /* Scoping is only available from ABI 6 */
            ruleset->attr.scoped &= ~(LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET | LANDLOCK_SCOPE_SIGNAL);
            __attribute__((fallthrough));
        case 6 ... 8:
            /* Unix socket resolution is only available from ABI 9 */
            ruleset->attr.handled_access_fs &= ~LANDLOCK_ACCESS_FS_RESOLVE_UNIX;
    }

    ruleset->fd = landlock_create_ruleset(&ruleset->attr, sizeof(ruleset->attr), 0);
    if (ruleset->fd < 0) {
        SCFree(ruleset);
        SCLogError("Can't create landlock ruleset");
        return NULL;
    }
    return ruleset;
}

/* Set once the sandbox is in place, before the packet threads are started. */
static bool landlock_enforced = false;

/**
 * \brief Check if the landlock sandbox is in place
 *
 * To be used to give a hint when an access is denied.
 *
 * \retval true if the sandbox is in place
 */
bool SCLandlockIsEnforced(void)
{
    return landlock_enforced;
}

static inline void LandlockEnforceRuleset(struct landlock_ruleset *ruleset)
{
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == -1) {
        SCLogError("Can't self restrict (prctl phase): %s", strerror(errno));
        return;
    }
    if (landlock_restrict_self(ruleset->fd, 0)) {
        SCLogError("Can't self restrict (landlock phase): %s", strerror(errno));
        return;
    }
    landlock_enforced = true;
}

/* Name of the plugin whose LandlockEnable callback is running, NULL when the
 * grant is done by Suricata itself. Only used before the packet threads are
 * started. */
static const char *landlock_plugin_grantor = NULL;

/* Grants done by plugins are logged at info level with the plugin name so
 * that what a plugin asked for is visible in the default logs. */
#define LandlockLogGrant(fmt, ...)                                                                 \
    do {                                                                                           \
        if (landlock_plugin_grantor != NULL) {                                                     \
            SCLogInfo("Plugin '%s': " fmt, landlock_plugin_grantor, ##__VA_ARGS__);                \
        } else {                                                                                   \
            SCLogConfig(fmt, ##__VA_ARGS__);                                                       \
        }                                                                                          \
    } while (0)

/**
 * \brief Run the LandlockEnable callback of a plugin
 *
 * The grants done by the callback are logged with the name of the plugin.
 *
 * \param ruleset opaque landlock ruleset
 * \param name name of the plugin
 * \param cb LandlockEnable callback of the plugin
 */
void LandlockRunPluginSetup(void *ruleset, const char *name, SCLandlockEnableFunc cb)
{
    if (cb == NULL)
        return;
    landlock_plugin_grantor = name != NULL ? name : "unknown";
    SCLogInfo("Running landlock setup of plugin '%s'", landlock_plugin_grantor);
    cb(ruleset);
    landlock_plugin_grantor = NULL;
}

static int LandlockSandboxingAddRule(
        struct landlock_ruleset *ruleset, const char *directory, uint64_t permission)
{
    struct landlock_path_beneath_attr path_beneath = {
        .allowed_access = permission & ruleset->attr.handled_access_fs,
    };

    int dir_fd = open(directory, O_PATH | O_CLOEXEC | O_DIRECTORY);
    if (dir_fd == -1) {
        SCLogError("Can't open %s", directory);
        return -1;
    }
    path_beneath.parent_fd = dir_fd;

    if (landlock_add_rule(ruleset->fd, LANDLOCK_RULE_PATH_BENEATH, &path_beneath, 0)) {
        SCLogError("Can't add write rule: %s", strerror(errno));
        close(dir_fd);
        return -1;
    }

    close(dir_fd);
    return 0;
}

void SCLandlockGrantWritePath(void *vruleset, const char *directory)
{
    struct landlock_ruleset *ruleset = vruleset;
    if (ruleset == NULL || directory == NULL)
        return;
    if (LandlockSandboxingAddRule(ruleset, directory, _LANDLOCK_SURI_ACCESS_FS_WRITE) == 0) {
        LandlockLogGrant("Added write permission to '%s'", directory);
    }
}

/**
 * \brief Grant write access on a directory, plus moving files inside it
 *
 * Same as SCLandlockGrantWritePath() but also grants LANDLOCK_ACCESS_FS_REFER,
 * allowing rename() between subdirectories of \a directory. It should only be
 * used on a directory fully owned by the caller.
 *
 * \param vruleset opaque landlock ruleset
 * \param directory directory to grant the access on
 */
void SCLandlockGrantWriteReferPath(void *vruleset, const char *directory)
{
    struct landlock_ruleset *ruleset = vruleset;
    if (ruleset == NULL || directory == NULL)
        return;
    if (LandlockSandboxingAddRule(ruleset, directory,
                _LANDLOCK_SURI_ACCESS_FS_WRITE | LANDLOCK_ACCESS_FS_REFER) == 0) {
        LandlockLogGrant("Added write and rename permission to '%s'", directory);
    }
}

void SCLandlockGrantReadPath(void *vruleset, const char *directory)
{
    struct landlock_ruleset *ruleset = vruleset;
    if (ruleset == NULL || directory == NULL)
        return;
    if (LandlockSandboxingAddRule(ruleset, directory, _LANDLOCK_ACCESS_FS_READ) == 0) {
        LandlockLogGrant("Added read permission to '%s'", directory);
    }
}

/**
 * \brief Grant listing the content of a directory
 *
 * Only the directory entries can be read, not the content of the files.
 *
 * \param vruleset opaque landlock ruleset
 * \param directory directory to grant the access on
 */
void SCLandlockGrantListPath(void *vruleset, const char *directory)
{
    struct landlock_ruleset *ruleset = vruleset;
    if (ruleset == NULL || directory == NULL)
        return;
    if (LandlockSandboxingAddRule(ruleset, directory, LANDLOCK_ACCESS_FS_READ_DIR) == 0) {
        LandlockLogGrant("Added list permission to '%s'", directory);
    }
}

/**
 * \brief Grant read, write and/or truncate access on a single file
 *
 * The access is granted on the file itself, so the parent directory keeps its
 * own, potentially more restrictive, permissions. As a landlock rule can only
 * be attached to an existing inode, a missing file is created empty (0644)
 * when a write or truncate access is asked for. An existing file is never
 * opened for writing here.
 *
 * Directories are refused: a file access right on a directory would apply to
 * every file beneath it.
 *
 * \param vruleset opaque landlock ruleset
 * \param path path of the file to grant the access on
 * \param access bit field of SC_LANDLOCK_FILE_* access flags
 */
void SCLandlockGrantFile(void *vruleset, const char *path, uint32_t access)
{
    struct landlock_ruleset *ruleset = vruleset;
    if (ruleset == NULL || path == NULL || access == 0)
        return;

    uint64_t permission = 0;
    if (access & SC_LANDLOCK_FILE_READ)
        permission |= LANDLOCK_ACCESS_FS_READ_FILE;
    if (access & SC_LANDLOCK_FILE_WRITE)
        permission |= LANDLOCK_ACCESS_FS_WRITE_FILE;
    if (access & SC_LANDLOCK_FILE_TRUNCATE)
        permission |= LANDLOCK_ACCESS_FS_TRUNCATE;
    permission &= ruleset->attr.handled_access_fs;
    if (permission == 0)
        return;

    /* a symbolic link is followed, the rule is on its target */
    int fd = open(path, O_PATH | O_CLOEXEC);
    if (fd == -1 && errno == ENOENT &&
            (access & (SC_LANDLOCK_FILE_WRITE | SC_LANDLOCK_FILE_TRUNCATE)) != 0) {
        int cfd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
        if (cfd == -1 && errno != EEXIST) {
            SCLogWarning("Can't create %s to grant landlock permission: %s", path, strerror(errno));
            return;
        }
        if (cfd != -1)
            close(cfd);
        fd = open(path, O_PATH | O_CLOEXEC);
    }
    if (fd == -1) {
        SCLogWarning("Can't open %s to grant landlock permission: %s", path, strerror(errno));
        return;
    }
    struct stat sb;
    if (fstat(fd, &sb) != 0 || S_ISDIR(sb.st_mode)) {
        SCLogWarning("Not granting landlock file permission to '%s': not a file", path);
        close(fd);
        return;
    }
    struct landlock_path_beneath_attr path_beneath = {
        .allowed_access = permission,
        .parent_fd = fd,
    };
    if (landlock_add_rule(ruleset->fd, LANDLOCK_RULE_PATH_BENEATH, &path_beneath, 0)) {
        if (errno == EBADFD) {
            /* not in the filesystem, such as a pipe behind /dev/stdout:
             * landlock doesn't restrict its access */
            SCLogDebug("No landlock rule needed for %s", path);
        } else {
            SCLogError("Can't add file rule for %s: %s", path, strerror(errno));
        }
        close(fd);
        return;
    }
    close(fd);
    LandlockLogGrant("Added file permission (%s%s%s) to '%s'",
            (permission & LANDLOCK_ACCESS_FS_READ_FILE) ? "r" : "",
            (permission & LANDLOCK_ACCESS_FS_WRITE_FILE) ? "w" : "",
            (permission & LANDLOCK_ACCESS_FS_TRUNCATE) ? "t" : "", path);
}

static void LandlockGrantNetPort(
        struct landlock_ruleset *ruleset, uint16_t port, uint64_t access, const char *access_name)
{
    if (ruleset == NULL)
        return;
    if ((ruleset->attr.handled_access_net & access) == 0) {
        SCLogInfo("Landlock network access %s not available; skipping port %u", access_name, port);
        return;
    }
    struct SCLandlockNetPortAttr net_port = {
        .allowed_access = access,
        .port = port,
    };
    if (landlock_add_rule(
                ruleset->fd, (enum landlock_rule_type)SC_LANDLOCK_RULE_NET_PORT, &net_port, 0)) {
        SCLogError("Can't add net rule (%s, port %u): %s", access_name, port, strerror(errno));
        return;
    }
    LandlockLogGrant("Added net %s permission on port %u", access_name, port);
}

/**
 * \brief Grant TCP bind permission on the given port
 *
 * Silently no-op when running on a kernel where landlock network support is
 * not available.
 *
 * \param vruleset opaque landlock ruleset
 * \param port TCP port to allow bind() on
 */
void SCLandlockGrantNetBindTCP(void *vruleset, uint16_t port)
{
    LandlockGrantNetPort(
            (struct landlock_ruleset *)vruleset, port, LANDLOCK_ACCESS_NET_BIND_TCP, "bind-tcp");
}

/**
 * \brief Grant TCP connect permission on the given port
 *
 * Silently no-op when running on a kernel where landlock network support is
 * not available.
 *
 * \param vruleset opaque landlock ruleset
 * \param port TCP port to allow connect() on
 */
void SCLandlockGrantNetConnectTCP(void *vruleset, uint16_t port)
{
    LandlockGrantNetPort((struct landlock_ruleset *)vruleset, port, LANDLOCK_ACCESS_NET_CONNECT_TCP,
            "connect-tcp");
}

/**
 * \brief Grant connect permission on a pathname unix socket
 *
 * RESOLVE_UNIX is a file access right: the rule can target the socket
 * itself, or a directory to cover every socket beneath it. Silently no-op
 * when running on a kernel where it is not available (ABI < 9).
 *
 * \param vruleset opaque landlock ruleset
 * \param path unix socket path or directory containing sockets
 */
void SCLandlockGrantUnixSocket(void *vruleset, const char *path)
{
    struct landlock_ruleset *ruleset = vruleset;
    if (ruleset == NULL || path == NULL)
        return;
    if ((ruleset->attr.handled_access_fs & LANDLOCK_ACCESS_FS_RESOLVE_UNIX) == 0)
        return;
    int fd = open(path, O_PATH | O_CLOEXEC);
    if (fd == -1) {
        SCLogError("Can't open unix socket %s: %s", path, strerror(errno));
        return;
    }
    struct landlock_path_beneath_attr path_beneath = {
        .allowed_access = LANDLOCK_ACCESS_FS_RESOLVE_UNIX,
        .parent_fd = fd,
    };
    if (landlock_add_rule(ruleset->fd, LANDLOCK_RULE_PATH_BENEATH, &path_beneath, 0)) {
        SCLogError("Can't add unix socket rule for %s: %s", path, strerror(errno));
    } else {
        LandlockLogGrant("Added unix socket connect permission to '%s'", path);
    }
    close(fd);
}

/**
 * \brief Check if a directory is known to hold files of unrelated services
 *
 * A rule on a directory covers every file and socket beneath it, so one on
 * such a directory would give access to the files of other services.
 *
 * \param dir directory with symbolic links resolved
 */
static bool LandlockIsSharedDirectory(const char *dir)
{
    static const char *const shared[] = { "/", "/run", "/var/run", "/tmp", "/var/tmp", "/dev",
        "/dev/shm", "/var", "/var/lib", "/var/log", "/home" };
    for (size_t i = 0; i < ARRAY_SIZE(shared); i++) {
        if (strcmp(dir, shared[i]) == 0)
            return true;
    }
    /* anybody can create a socket there */
    struct stat sb;
    if (stat(dir, &sb) == 0 && (sb.st_mode & S_IWOTH))
        return true;
    return false;
}

/**
 * \brief Check if a directory is covered by a list of directories
 *
 * \param key configuration key of the list, such as
 *        security.landlock.unix-sockets
 * \param dir directory with symbolic links resolved
 */
static bool LandlockConfListCovers(const char *key, const char *dir)
{
    SCConfNode *list = SCConfGetNode(key);
    if (list == NULL || !SCConfNodeIsSequence(list))
        return false;
    SCConfNode *item;
    TAILQ_FOREACH (item, &list->head, next) {
        char resolved[PATH_MAX];
        if (item->val == NULL || SCRealPath(item->val, resolved) == NULL)
            continue;
        size_t len = strlen(resolved);
        /* "/" has its separator already */
        if (len == 1)
            return true;
        if (strncmp(dir, resolved, len) == 0 && (dir[len] == '\0' || dir[len] == '/'))
            return true;
    }
    return false;
}

/**
 * \brief Grant connect permission on the unix socket of an output
 *
 * A rule on the socket doesn't cover the socket its server creates again, on
 * restart for example, as this is a new file. The output could not reconnect
 * to it and its events would be lost. So the rule is added on the directory
 * of the socket, which covers the sockets created in it later.
 *
 * This is not done when the directory is a shared one, such as /run or /tmp,
 * as it would allow to connect to the sockets of other services. The rule is
 * then added on the socket only and a warning is issued.
 *
 * \param vruleset opaque landlock ruleset
 * \param path unix socket path
 */
void SCLandlockGrantOutputUnixSocket(void *vruleset, const char *path)
{
    struct landlock_ruleset *ruleset = vruleset;
    if (ruleset == NULL || path == NULL)
        return;
    if ((ruleset->attr.handled_access_fs & LANDLOCK_ACCESS_FS_RESOLVE_UNIX) == 0)
        return;

    char dir[PATH_MAX];
    char *copy = SCStrdup(path);
    if (copy == NULL)
        return;
    char *resolved = SCRealPath(dirname(copy), dir);
    SCFree(copy);
    if (resolved == NULL) {
        /* reports the error */
        SCLandlockGrantUnixSocket(ruleset, path);
        return;
    }

    if (!LandlockIsSharedDirectory(dir)) {
        SCLandlockGrantUnixSocket(ruleset, dir);
        return;
    }
    SCLandlockGrantUnixSocket(ruleset, path);
    if (!LandlockConfListCovers("security.landlock.unix-sockets", dir)) {
        SCLogWarning("Unix socket '%s' is in the shared directory '%s': the landlock permission "
                     "is given on the socket only and the output can't reconnect if the socket "
                     "is created again. Use a dedicated directory for the socket, or add '%s' "
                     "to security.landlock.unix-sockets.",
                path, dir, dir);
    }
}

/**
 * \brief Resolve the directory of an output file and check if it is shared
 *
 * \param path absolute path of the file
 * \param dir buffer of PATH_MAX bytes receiving the resolved directory
 * \param resolved set to true when the directory could be resolved
 * \retval true if the directory was resolved and is not a shared one, or is
 *         listed in security.landlock.directories.write
 */
static bool LandlockOutputDirectoryUsable(const char *directory, char *dir, bool *resolved)
{
    *resolved = SCRealPath(directory, dir) != NULL;
    if (!*resolved)
        return false;
    return !LandlockIsSharedDirectory(dir) ||
           LandlockConfListCovers("security.landlock.directories.write", dir);
}

/**
 * \brief Grant write access for an output file outside of the write directories
 *
 * On rotation, the file is renamed by an external tool and Suricata creates
 * it again, so write access is given on its directory. It is given on the
 * file only when it is not a regular file, such as /dev/null, or when the
 * directory is shared with other services: a warning is then logged as
 * rotation by renaming the file will fail.
 *
 * \param ruleset opaque landlock ruleset
 * \param path absolute path of the file
 */
void SCLandlockGrantOutputFile(void *vruleset, const char *path)
{
    struct landlock_ruleset *ruleset = vruleset;
    if (ruleset == NULL || path == NULL)
        return;

    struct stat sb;
    if (stat(path, &sb) == 0 && !S_ISREG(sb.st_mode)) {
        SCLandlockGrantFile(ruleset, path, SC_LANDLOCK_FILE_WRITE);
        return;
    }

    char dir[PATH_MAX];
    bool resolved = false;
    bool usable = false;
    char *copy = SCStrdup(path);
    if (copy != NULL) {
        usable = LandlockOutputDirectoryUsable(dirname(copy), dir, &resolved);
        SCFree(copy);
    }
    if (usable) {
        SCLandlockGrantWritePath(ruleset, dir);
        return;
    }
    SCLandlockGrantFile(ruleset, path, SC_LANDLOCK_FILE_WRITE);
    if (resolved) {
        SCLogWarning("Output file '%s' is in the shared directory '%s': the landlock permission "
                     "is given on the file only and rotating it by renaming will fail. Use a "
                     "dedicated directory, or add '%s' to security.landlock.directories.write.",
                path, dir, dir);
    }
}

/**
 * \brief Grant write access on a directory where an output creates files
 *
 * An output creating its files after sandboxing, such as a threaded one, one
 * with a time pattern in its filename, or one writing files in a directory
 * like pcap-log or file-store, needs write access on their directory. It is
 * not given on a directory shared with other services, unless it is listed in
 * security.landlock.directories.write: a warning is logged instead, as the
 * output will fail to create its files.
 *
 * \param ruleset opaque landlock ruleset
 * \param directory directory of the files
 * \param refer also allow renaming files from one subdirectory to another
 * \retval true if the access is given
 */
bool SCLandlockGrantOutputDirectory(void *vruleset, const char *directory, bool refer)
{
    struct landlock_ruleset *ruleset = vruleset;
    if (ruleset == NULL || directory == NULL)
        return false;

    char dir[PATH_MAX];
    bool resolved;
    if (LandlockOutputDirectoryUsable(directory, dir, &resolved)) {
        if (refer)
            SCLandlockGrantWriteReferPath(ruleset, dir);
        else
            SCLandlockGrantWritePath(ruleset, dir);
        return true;
    }
    if (resolved) {
        SCLogWarning("Output directory '%s' is shared with other services: no landlock "
                     "permission is given on it and the output will fail to create its files. "
                     "Use a dedicated directory, or add '%s' to "
                     "security.landlock.directories.write.",
                dir, dir);
    } else {
        SCLogWarning("Output directory '%s' can't be resolved: %s. No landlock permission is "
                     "given on it and the output will fail to create its files.",
                directory, strerror(errno));
    }
    return false;
}

static void LandlockSandboxingApplyNetPorts(
        void *v_ruleset, const char *conf_key, void (*grant)(void *, uint16_t))
{
    struct landlock_ruleset *ruleset = v_ruleset;
    SCConfNode *ports = SCConfGetNode(conf_key);
    if (ports == NULL)
        return;
    if (!SCConfNodeIsSequence(ports)) {
        SCLogWarning(
                "Invalid %s configuration section: expected a list of port numbers.", conf_key);
        return;
    }
    SCConfNode *port_node;
    TAILQ_FOREACH (port_node, &ports->head, next) {
        if (port_node->val == NULL)
            continue;
        uint16_t port = 0;
        if (StringParseUint16(&port, 10, 0, port_node->val) < 0 || port == 0) {
            SCLogWarning("Invalid port '%s' in %s: expected a value in [1, 65535].", port_node->val,
                    conf_key);
            continue;
        }
        grant(ruleset, port);
    }
}

#ifdef HAVE_DPDK
/**
 * \brief Allow DPDK to use its runtime directory
 *
 * rte_eal_init() runs after the sandbox is in place and creates its shared
 * configuration files and its telemetry socket in the runtime directory. The
 * directory is created here as a rule can only be added on an existing
 * directory.
 *
 * The location is the one computed by DPDK in eal_create_runtime_dir():
 * <base>/dpdk/<file-prefix>, <base> being $RUNTIME_DIRECTORY when set (DPDK
 * 22.03+, set by systemd RuntimeDirectory=), /var/run for root, and
 * $XDG_RUNTIME_DIR or /tmp otherwise.
 */
static void LandlockGrantDpdkRuntimeDir(struct landlock_ruleset *ruleset)
{
    const SCConfNode *eal_params = SCConfGetNode("dpdk.eal-params");
    if (eal_params == NULL)
        return;
    /* The runtime directory holds the shared configuration files and the
     * telemetry socket. It is not needed only when both are disabled: DPDK
     * still tries to create it, but ignores the error with no-shconf. */
    if ((SCConfNodeLookupChild(eal_params, "in-memory") != NULL ||
                SCConfNodeLookupChild(eal_params, "no-shconf") != NULL) &&
            SCConfNodeLookupChild(eal_params, "no-telemetry") != NULL)
        return;

    const char *prefix = SCConfNodeLookupChildValue(eal_params, "file-prefix");
    if (prefix == NULL || prefix[0] == '\0')
        prefix = "rte";
    if (strchr(prefix, '/') != NULL || strcmp(prefix, "..") == 0) {
        SCLogWarning("Invalid dpdk.eal-params.file-prefix '%s': not granting landlock "
                     "permission on the DPDK runtime directory",
                prefix);
        return;
    }

    const char *base = NULL;
#if RTE_VERSION >= RTE_VERSION_NUM(22, 3, 0, 0)
    base = getenv("RUNTIME_DIRECTORY");
#endif
    if (base == NULL) {
        if (getuid() == 0) {
            base = "/var/run";
        } else {
            base = getenv("XDG_RUNTIME_DIR");
            if (base == NULL)
                base = "/tmp";
        }
    }

    char dir[PATH_MAX];
    int r = snprintf(dir, sizeof(dir), "%s/dpdk", base);
    if (r < 0 || (size_t)r >= sizeof(dir))
        return;
    if (mkdir(dir, 0700) != 0 && errno != EEXIST) {
        SCLogWarning("Can't create DPDK runtime directory %s: %s", dir, strerror(errno));
        return;
    }
    r = snprintf(dir, sizeof(dir), "%s/dpdk/%s", base, prefix);
    if (r < 0 || (size_t)r >= sizeof(dir))
        return;
    if (mkdir(dir, 0700) != 0 && errno != EEXIST) {
        SCLogWarning("Can't create DPDK runtime directory %s: %s", dir, strerror(errno));
        return;
    }

    if (LandlockSandboxingAddRule(
                ruleset, dir, _LANDLOCK_SURI_ACCESS_FS_WRITE | _LANDLOCK_ACCESS_FS_READ) == 0) {
        SCLogConfig("Added write permission to DPDK runtime directory '%s'", dir);
    }
}
#endif /* HAVE_DPDK */

void LandlockSandboxing(SCInstance *suri)
{
    /* Read configuration variable and exit if no enforcement */
    int conf_status;
    if (SCConfGetBool("security.landlock.enabled", &conf_status) == 0) {
        conf_status = 0;
    }
    if (!conf_status) {
        SCLogConfig("Landlock is not enabled in configuration");
        return;
    }
    struct landlock_ruleset *ruleset = LandlockCreateRuleset();
    if (ruleset == NULL) {
        SCLogError("Kernel does not support Landlock");
        return;
    }

    SCLandlockGrantWritePath(ruleset, SCConfigGetLogDirectory());
    struct stat sb;
    if (stat(ConfigGetDataDirectory(), &sb) == 0) {
        LandlockSandboxingAddRule(ruleset, ConfigGetDataDirectory(),
                _LANDLOCK_SURI_ACCESS_FS_WRITE | _LANDLOCK_ACCESS_FS_READ);
    }
    /* YAML datasets can have their state file outside of the write
     * directories, grant write on these files. */
    DatasetsLandlockGrant(ruleset);
    if (DetectEngineMpmCachingEnabled() && stat(DetectEngineMpmCachingGetPath(), &sb) == 0) {
        LandlockSandboxingAddRule(ruleset, DetectEngineMpmCachingGetPath(),
                _LANDLOCK_SURI_ACCESS_FS_WRITE | _LANDLOCK_ACCESS_FS_READ);
    }
#ifdef HAVE_DPDK
    if (suri->run_mode == RUNMODE_DPDK) {
        LandlockGrantDpdkRuntimeDir(ruleset);
    }
#endif
    if (suri->run_mode == RUNMODE_PCAP_FILE) {
        const char *pcap_file;
        if (SCConfGetNonNull("pcap-file.file", &pcap_file) == 1) {
            char *file_name = SCStrdup(pcap_file);
            if (file_name != NULL) {
                struct stat statbuf;
                if (stat(file_name, &statbuf) != -1) {
                    if (S_ISDIR(statbuf.st_mode)) {
                        SCLandlockGrantReadPath(ruleset, file_name);
                    } else {
                        SCLandlockGrantReadPath(ruleset, dirname(file_name));
                    }
                } else {
                    SCLogError("Can't open pcap file");
                }
                SCFree(file_name);
            }
        }
    }
    if (suri->sig_file) {
        char *file_name = SCStrdup(suri->sig_file);
        if (file_name != NULL) {
            SCLandlockGrantReadPath(ruleset, dirname(file_name));
            SCFree(file_name);
        }
    }
    if (suri->pid_filename) {
        char *file_name = SCStrdup(suri->pid_filename);
        if (file_name != NULL) {
            SCLandlockGrantWritePath(ruleset, dirname(file_name));
            SCFree(file_name);
        }
    }
    if (ConfUnixSocketIsEnable()) {
        const char *socketname;
        if (SCConfGetNonNull("unix-command.filename", &socketname) == 1) {
            if (PathIsAbsolute(socketname)) {
                char *file_name = SCStrdup(socketname);
                if (file_name != NULL) {
                    SCLandlockGrantWritePath(ruleset, dirname(file_name));
                    SCFree(file_name);
                }
            } else {
                SCLandlockGrantWritePath(ruleset, LOCAL_STATE_DIR "/run/suricata/");
            }
        } else {
            SCLandlockGrantWritePath(ruleset, LOCAL_STATE_DIR "/run/suricata/");
        }
    }
    if (!suri->sig_file_exclusive) {
        const char *rule_path;
        if (SCConfGetNonNull("default-rule-path", &rule_path) == 1 && rule_path) {
            SCLandlockGrantReadPath(ruleset, rule_path);
        }
    }

    SCConfNode *read_dirs = SCConfGetNode("security.landlock.directories.read");
    if (read_dirs) {
        if (!SCConfNodeIsSequence(read_dirs)) {
            SCLogWarning("Invalid security.landlock.directories.read configuration section: "
                         "expected a list of directory names.");
        } else {
            SCConfNode *directory;
            TAILQ_FOREACH (directory, &read_dirs->head, next) {
                SCLandlockGrantReadPath(ruleset, directory->val);
            }
        }
    }
    SCConfNode *write_dirs = SCConfGetNode("security.landlock.directories.write");
    if (write_dirs) {
        if (!SCConfNodeIsSequence(write_dirs)) {
            SCLogWarning("Invalid security.landlock.directories.write configuration section: "
                         "expected a list of directory names.");
        } else {
            SCConfNode *directory;
            TAILQ_FOREACH (directory, &write_dirs->head, next) {
                SCLandlockGrantWritePath(ruleset, directory->val);
            }
        }
    }

    SCConfNode *unix_sockets = SCConfGetNode("security.landlock.unix-sockets");
    if (unix_sockets) {
        if (!SCConfNodeIsSequence(unix_sockets)) {
            SCLogWarning("Invalid security.landlock.unix-sockets configuration section: "
                         "expected a list of unix socket paths.");
        } else {
            SCConfNode *sock;
            TAILQ_FOREACH (sock, &unix_sockets->head, next) {
                SCLandlockGrantUnixSocket(ruleset, sock->val);
            }
        }
    }

    LandlockSandboxingApplyNetPorts(
            ruleset, "security.landlock.network.connect.tcp", SCLandlockGrantNetConnectTCP);
    LandlockSandboxingApplyNetPorts(
            ruleset, "security.landlock.network.bind.tcp", SCLandlockGrantNetBindTCP);

    /* Let plugins declare their landlock needs. */
#ifdef HAVE_PLUGINS
    SCPluginsLandlockEnable(ruleset);
#endif

    /* Let registered output modules declare theirs. */
    OutputModule *output_module;
    TAILQ_FOREACH (output_module, &output_modules, entries) {
        if (output_module->LandlockEnable != NULL) {
            output_module->LandlockEnable(ruleset);
        }
    }

    LandlockEnforceRuleset(ruleset);
    SCFree(ruleset);
}

#endif /* HAVE_LINUX_LANDLOCK_H */
