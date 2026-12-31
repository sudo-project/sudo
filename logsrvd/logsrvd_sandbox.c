/*
 * SPDX-License-Identifier: ISC
 *
 * Copyright (c) 2026 Ievgen Bondarenko <hi@ibondarenko.com>
 *
 * Permission to use, copy, modify, and distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */

#include <config.h>

#include <sys/types.h>
#include <sys/stat.h>
#ifdef HAVE_LINUX_LANDLOCK_H
# include <sys/prctl.h>
# include <sys/syscall.h>
# include <linux/capability.h>
# include <linux/landlock.h>
#endif

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#ifdef HAVE_STDBOOL_H
# include <stdbool.h>
#else
# include <compat/stdbool.h>
#endif /* HAVE_STDBOOL_H */
#if defined(HAVE_STDINT_H)
# include <stdint.h>
#elif defined(HAVE_INTTYPES_H)
# include <inttypes.h>
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <sudo_compat.h>
#include <sudo_conf.h>
#include <sudo_debug.h>
#include <sudo_fatal.h>
#include <sudo_gettext.h>
#include <sudo_iolog.h>
#include <sudo_util.h>

#include <logsrvd.h>

#if defined(HAVE_LINUX_LANDLOCK_H) && defined(SYS_landlock_create_ruleset)

/* The relay moves files between directories, this needs Landlock ABI 2. */
#define LANDLOCK_MIN_ABI	2

/* Everything that can create, change or remove a file. */
#define ACCESS_FS_CHANGE						\
    (LANDLOCK_ACCESS_FS_WRITE_FILE | LANDLOCK_ACCESS_FS_REMOVE_DIR |	\
    LANDLOCK_ACCESS_FS_REMOVE_FILE | LANDLOCK_ACCESS_FS_MAKE_CHAR |	\
    LANDLOCK_ACCESS_FS_MAKE_DIR | LANDLOCK_ACCESS_FS_MAKE_REG |		\
    LANDLOCK_ACCESS_FS_MAKE_SOCK | LANDLOCK_ACCESS_FS_MAKE_FIFO |	\
    LANDLOCK_ACCESS_FS_MAKE_BLOCK | LANDLOCK_ACCESS_FS_MAKE_SYM)

/* Access needed to store the logs in a directory. */
#define ACCESS_FS_LOG_DIR						\
    (LANDLOCK_ACCESS_FS_WRITE_FILE | LANDLOCK_ACCESS_FS_REMOVE_DIR |	\
    LANDLOCK_ACCESS_FS_REMOVE_FILE | LANDLOCK_ACCESS_FS_MAKE_DIR |	\
    LANDLOCK_ACCESS_FS_MAKE_REG | LANDLOCK_ACCESS_FS_REFER |		\
    LANDLOCK_ACCESS_FS_TRUNCATE)

/* Access needed to open a log file again after it has been rotated. */
#define ACCESS_FS_LOG_FILE						\
    (LANDLOCK_ACCESS_FS_WRITE_FILE | LANDLOCK_ACCESS_FS_MAKE_REG |	\
    LANDLOCK_ACCESS_FS_TRUNCATE)

/* Not all versions of the system header have these. */
#ifndef LANDLOCK_ACCESS_FS_REFER
# define LANDLOCK_ACCESS_FS_REFER		(1ULL << 13)
#endif
#ifndef LANDLOCK_ACCESS_FS_TRUNCATE
# define LANDLOCK_ACCESS_FS_TRUNCATE		(1ULL << 14)
#endif
#ifndef LANDLOCK_ACCESS_FS_IOCTL_DEV
# define LANDLOCK_ACCESS_FS_IOCTL_DEV		(1ULL << 15)
#endif
#ifndef LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET
# define LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET	(1ULL << 0)
#endif
#ifndef LANDLOCK_SCOPE_SIGNAL
# define LANDLOCK_SCOPE_SIGNAL			(1ULL << 1)
#endif

/* Same as struct landlock_ruleset_attr in Landlock ABI 6. */
struct ruleset_attr {
    uint64_t handled_access_fs;
    uint64_t handled_access_net;
    uint64_t scoped;
};

#define CAP_BIT(_c)	(1ULL << (_c))

/* Capabilities needed to create the logs and to reload the configuration. */
#define CAPS_KEEP							\
    (CAP_BIT(CAP_CHOWN) | CAP_BIT(CAP_DAC_OVERRIDE) |			\
    CAP_BIT(CAP_FOWNER) | CAP_BIT(CAP_SETGID) | CAP_BIT(CAP_SETUID) |	\
    CAP_BIT(CAP_NET_BIND_SERVICE))

/*
 * Allow access to path (or to its parent directory if parent is set).
 * Paths that don't exist are ignored.
 */
static bool
sandbox_allow(int ruleset, uint64_t handled, uint64_t access, const char *path,
    bool parent)
{
    struct landlock_path_beneath_attr attr = { 0 };
    char pathbuf[PATH_MAX];
    struct stat sb;
    bool ret = false;
    debug_decl(sandbox_allow, SUDO_DEBUG_UTIL);

    if (parent) {
	const char *base = sudo_basename(path);
	const int len = (int)(base - path);
	if (snprintf(pathbuf, sizeof(pathbuf), "%.*s", len, path) >=
		ssizeof(pathbuf)) {
	    errno = ENAMETOOLONG;
	    sudo_warn("%s", path);
	    debug_return_bool(false);
	}
	path = pathbuf;
    }

    attr.parent_fd = open(*path ? path : "/", O_PATH|O_CLOEXEC);
    if (attr.parent_fd == -1 || fstat(attr.parent_fd, &sb) == -1) {
	if (errno == ENOENT) {
	    sudo_debug_printf(SUDO_DEBUG_INFO|SUDO_DEBUG_LINENO,
		"%s does not exist", path);
	    ret = true;
	} else {
	    sudo_warn("%s", path);
	}
	goto done;
    }
    if (!S_ISDIR(sb.st_mode)) {
	/* Only these can be used for a file. */
	access &= LANDLOCK_ACCESS_FS_WRITE_FILE|LANDLOCK_ACCESS_FS_TRUNCATE;
    }
    attr.allowed_access = access & handled;
    if (syscall(SYS_landlock_add_rule, ruleset, LANDLOCK_RULE_PATH_BENEATH,
	    &attr, 0) == -1) {
	sudo_warn("landlock_add_rule: %s", path);
	goto done;
    }
    ret = true;
done:
    if (attr.parent_fd != -1)
	close(attr.parent_fd);
    debug_return_bool(ret);
}

/*
 * Drop the capabilities that are not needed after startup.
 * Landlock does not prevent things like loading a kernel module.
 */
static bool
drop_capabilities(void)
{
    struct __user_cap_header_struct hdr = { _LINUX_CAPABILITY_VERSION_3, 0 };
    struct __user_cap_data_struct data[_LINUX_CAPABILITY_U32S_3];
    int i;
    debug_decl(drop_capabilities, SUDO_DEBUG_UTIL);

    memset(data, 0, sizeof(data));
    if (syscall(SYS_capget, &hdr, data) == -1) {
	sudo_warn("capget");
	debug_return_bool(false);
    }
    for (i = 0; i < _LINUX_CAPABILITY_U32S_3; i++) {
	data[i].permitted &= (uint32_t)(CAPS_KEEP >> (i * 32));
	data[i].effective &= data[i].permitted;
	data[i].inheritable = 0;
    }
    if (syscall(SYS_capset, &hdr, data) == -1) {
	sudo_warn("capset");
	debug_return_bool(false);
    }
    debug_return_bool(true);
}

/*
 * Restrict what the server can do after startup to limit the impact of
 * a bug in the code that handles the connections:
 *  - only the directories used for the logs can be modified
 *  - programs cannot be executed
 *  - other processes cannot be accessed or signalled
 *  - only the capabilities that are still required are kept
 * There are no restrictions for reading files, reloading the configuration
 * requires access to the TLS files and to the files used by name lookups.
 */
bool
logsrvd_sandbox(bool nofork)
{
    struct ruleset_attr attr = { 0 };
    struct sudo_conf_debug_file_list *debug_files;
    struct sudo_debug_file *debug_file;
    const uint64_t log_dir = ACCESS_FS_LOG_DIR;
    const uint64_t log_file = ACCESS_FS_LOG_FILE;
    const char *path;
    int ruleset = -1;
    long abi;
    bool ret = false;
    debug_decl(logsrvd_sandbox, SUDO_DEBUG_UTIL);

    if (!logsrvd_conf_sandbox())
	debug_return_bool(true);

    abi = syscall(SYS_landlock_create_ruleset, NULL, 0,
	LANDLOCK_CREATE_RULESET_VERSION);
    if (abi < LANDLOCK_MIN_ABI) {
	/* Not supported by the kernel or disabled. */
	sudo_debug_printf(SUDO_DEBUG_WARN|SUDO_DEBUG_LINENO,
	    "sandbox not supported, Landlock ABI %ld", abi);
	debug_return_bool(true);
    }

    attr.handled_access_fs = ACCESS_FS_CHANGE | LANDLOCK_ACCESS_FS_EXECUTE |
	LANDLOCK_ACCESS_FS_REFER;
    if (abi >= 3)
	attr.handled_access_fs |= LANDLOCK_ACCESS_FS_TRUNCATE;
    if (abi >= 5)
	attr.handled_access_fs |= LANDLOCK_ACCESS_FS_IOCTL_DEV;
    if (abi >= 6)
	attr.scoped = LANDLOCK_SCOPE_SIGNAL|LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET;
    ruleset = (int)syscall(SYS_landlock_create_ruleset, &attr, sizeof(attr), 0);
    if (ruleset == -1) {
	sudo_warn("landlock_create_ruleset");
	goto done;
    }

    /* The I/O log directory is usually created by the first connection. */
    path = logsrvd_conf_iolog_base();
    if (*path != '\0' && access(path, F_OK) == -1 && errno == ENOENT) {
	if (!iolog_mkdirs(path))
	    goto done;
    }
    if (!sandbox_allow(ruleset, attr.handled_access_fs, log_dir, path, false))
	goto done;
    if (!TAILQ_EMPTY(logsrvd_conf_relay_address())) {
	if (!sandbox_allow(ruleset, attr.handled_access_fs, log_dir,
		logsrvd_conf_relay_dir(), false))
	    goto done;
    }

    /* Log files can be opened again when the configuration is reloaded. */
    path = logsrvd_conf_event_log_file();
    if (path != NULL && !sandbox_allow(ruleset, attr.handled_access_fs,
	    log_file, path, true))
	goto done;
    path = logsrvd_conf_server_log_file();
    if (path != NULL && !sandbox_allow(ruleset, attr.handled_access_fs,
	    log_file, path, true))
	goto done;
    debug_files = sudo_conf_debug_files(getprogname());
    if (debug_files != NULL) {
	TAILQ_FOREACH(debug_file, debug_files, entries) {
	    if (!sandbox_allow(ruleset, attr.handled_access_fs, log_file,
		    debug_file->debug_file, false))
		goto done;
	}
    }

    /* The pid file is removed on exit. */
    path = logsrvd_conf_pid_file();
    if (!nofork && path != NULL) {
	if (!sandbox_allow(ruleset, attr.handled_access_fs,
		LANDLOCK_ACCESS_FS_REMOVE_FILE, path, true))
	    goto done;
    }

    if (!drop_capabilities())
	goto done;
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == -1) {
	sudo_warn("PR_SET_NO_NEW_PRIVS");
	goto done;
    }
    if (syscall(SYS_landlock_restrict_self, ruleset, 0) == -1) {
	sudo_warn("landlock_restrict_self");
	goto done;
    }
    sudo_debug_printf(SUDO_DEBUG_INFO|SUDO_DEBUG_LINENO,
	"sandbox enabled, Landlock ABI %ld", abi);
    logsrvd_conf_set_sandboxed();
    ret = true;

done:
    if (ruleset != -1)
	close(ruleset);
    debug_return_bool(ret);
}

#else

bool
logsrvd_sandbox(bool nofork)
{
    debug_decl(logsrvd_sandbox, SUDO_DEBUG_UTIL);

    sudo_debug_printf(SUDO_DEBUG_INFO|SUDO_DEBUG_LINENO,
	"sandbox not supported on this system");
    debug_return_bool(true);
}

#endif /* HAVE_LINUX_LANDLOCK_H && SYS_landlock_create_ruleset */
