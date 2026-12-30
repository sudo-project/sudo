/*
 * SPDX-License-Identifier: ISC
 *
 * Copyright (c) 2009-2022 Todd C. Miller <Todd.Miller@sudo.ws>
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

#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#ifdef HAVE_PRIV_SET
# include <priv.h>
#endif
#include <errno.h>
#include <stddef.h>
#if defined(HAVE_ENDIAN_H)
# include <endian.h>
#elif defined(HAVE_SYS_ENDIAN_H)
# include <sys/endian.h>
#elif defined(HAVE_MACHINE_ENDIAN_H)
# include <machine/endian.h>
#else
# include <compat/endian.h>
#endif

#include <sudo.h>
#include <sudo_exec.h>
#if defined(HAVE_DECL_SECCOMP_MODE_FILTER) && HAVE_DECL_SECCOMP_MODE_FILTER
# include <exec_ptrace.h>
#endif

#if defined(HAVE_DECL_SECCOMP_MODE_FILTER) && HAVE_DECL_SECCOMP_MODE_FILTER
/* SECCOMP_RET_KILL_PROCESS was added in Linux 4.14. */
# ifndef SECCOMP_RET_KILL_PROCESS
#  define SECCOMP_RET_KILL_PROCESS SECCOMP_RET_KILL
# endif

/* System call arguments are 64-bit but BPF loads 32 bits at a time. */
# if BYTE_ORDER == LITTLE_ENDIAN
#  define SECCOMP_ARG_LO(_n)	(offsetof(struct seccomp_data, args) + (_n) * 8)
#  define SECCOMP_ARG_HI(_n)	(SECCOMP_ARG_LO(_n) + 4)
# else
#  define SECCOMP_ARG_HI(_n)	(offsetof(struct seccomp_data, args) + (_n) * 8)
#  define SECCOMP_ARG_LO(_n)	(SECCOMP_ARG_HI(_n) + 4)
# endif
#endif /* HAVE_DECL_SECCOMP_MODE_FILTER */

/* Copy of the argument vector used with the noexec seccomp(2) filter. */
static char **noexec_argv;

/*
 * Disable execution of child processes in the command we are about
 * to run.  On systems with privilege sets, we can remove the exec
 * privilege.  On other systems we use LD_PRELOAD and the like.
 */
char **
disable_execute(char *envp[], const char *dso)
{
    debug_decl(disable_execute, SUDO_DEBUG_UTIL);

#ifdef HAVE_PRIV_SET
    /* Solaris privileges, remove PRIV_PROC_EXEC post-execve. */
    (void)priv_set(PRIV_ON, PRIV_INHERITABLE, "PRIV_FILE_DAC_READ", NULL);
    (void)priv_set(PRIV_ON, PRIV_INHERITABLE, "PRIV_FILE_DAC_WRITE", NULL);
    (void)priv_set(PRIV_ON, PRIV_INHERITABLE, "PRIV_FILE_DAC_SEARCH", NULL);
    if (priv_set(PRIV_OFF, PRIV_LIMIT, "PRIV_PROC_EXEC", NULL) == 0)
	debug_return_ptr(envp);
    sudo_warn("%s", U_("unable to remove PRIV_PROC_EXEC from PRIV_LIMIT"));
#endif /* HAVE_PRIV_SET */

#ifdef RTLD_PRELOAD_VAR
    if (dso != NULL)
	envp = sudo_preload_dso(envp, dso, -1);
#endif /* RTLD_PRELOAD_VAR */

    debug_return_ptr(envp);
}

/*
 * On Linux, sudo_noexec.so has no effect on a command that is statically
 * linked, or if the dynamic loader ignores LD_PRELOAD, as it does for
 * set-user-ID programs.  Install a seccomp(2) filter that does not depend
 * on the command.  It must still allow us to run the command itself, so
 * execve(2) and execveat(2) are permitted for the argument vector that we
 * pass to them.  That address does not refer to anything meaningful after
 * the command has been executed.
 * Must be called with CAP_SYS_ADMIN, before privs are dropped.
 * Returns the argument vector to use, which is a copy of argv if the filter
 * was installed.  Otherwise, we have to rely on sudo_noexec.so.
 */
char **
set_noexec_filter(char *argv[])
{
#if defined(HAVE_DECL_SECCOMP_MODE_FILTER) && HAVE_DECL_SECCOMP_MODE_FILTER && defined(SECCOMP_AUDIT_ARCH)
    size_t argc;
    debug_decl(set_noexec_filter, SUDO_DEBUG_EXEC);

    if (noexec_argv != NULL)
	debug_return_ptr(noexec_argv);

    /* Leave room for sudo_execve() to run the command via /bin/sh. */
    for (argc = 0; argv[argc] != NULL; argc++)
	continue;
    noexec_argv = reallocarray(NULL, argc + 2, sizeof(char *));
    if (noexec_argv == NULL)
	debug_return_ptr(argv);
    memcpy(noexec_argv, argv, (argc + 1) * sizeof(char *));

    {
	const uint64_t addr = (uintptr_t)noexec_argv;
	const uint32_t addr_hi = (uint32_t)(addr >> 32);
	const uint32_t addr_lo = (uint32_t)addr;
	struct sock_filter noexec_filter[] = {
	    /* Load architecture value (AUDIT_ARCH_*) into the accumulator. */
	    BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)),
# ifdef SECCOMP_AUDIT_ARCH_COMPAT2
	    /* We never use the compat2 system calls, deny execve/execveat. */
	    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SECCOMP_AUDIT_ARCH_COMPAT2, 0, 5),
	    BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
	    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, COMPAT2_execve, 1, 0),
	    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, COMPAT2_execveat, 0, 1),
	    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EACCES & SECCOMP_RET_DATA)),
	    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
# endif /* SECCOMP_AUDIT_ARCH_COMPAT2 */
# ifdef SECCOMP_AUDIT_ARCH_COMPAT
	    /* We never use the compat system calls, deny execve/execveat. */
	    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SECCOMP_AUDIT_ARCH_COMPAT, 0, 5),
	    BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
	    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, COMPAT_execve, 1, 0),
	    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, COMPAT_execveat, 0, 1),
	    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EACCES & SECCOMP_RET_DATA)),
	    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
# endif /* SECCOMP_AUDIT_ARCH_COMPAT */
	    /* Kill the process unless the (native) architecture matches. */
	    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SECCOMP_AUDIT_ARCH, 1, 0),
	    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
	    /* Load syscall number into the accumulator. */
	    BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
# ifdef X32_execve
	    /* We never use the x32 system calls, deny execve/execveat. */
	    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, X32_execve, 1, 0),
	    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, X32_execveat, 0, 1),
	    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EACCES & SECCOMP_RET_DATA)),
# endif /* X32_execve */
/*00*/	    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_execve, 0, 4),
	    /* For execve(2), argv is the second argument. */
/*01*/	    BPF_STMT(BPF_LD | BPF_W | BPF_ABS, SECCOMP_ARG_HI(1)),
/*02*/	    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, addr_hi, 0, 7),
/*03*/	    BPF_STMT(BPF_LD | BPF_W | BPF_ABS, SECCOMP_ARG_LO(1)),
/*04*/	    BPF_STMT(BPF_JMP | BPF_JA, 4),
/*05*/	    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_execveat, 0, 5),
	    /* For execveat(2), argv is the third argument. */
/*06*/	    BPF_STMT(BPF_LD | BPF_W | BPF_ABS, SECCOMP_ARG_HI(2)),
/*07*/	    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, addr_hi, 0, 2),
/*08*/	    BPF_STMT(BPF_LD | BPF_W | BPF_ABS, SECCOMP_ARG_LO(2)),
/*09*/	    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, addr_lo, 1, 0),
	    /* Not our argv, deny. */
/*10*/	    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EACCES & SECCOMP_RET_DATA)),
	    /* Allow non-matching syscalls. */
/*11*/	    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW)
	};
	const struct sock_fprog noexec_fprog = {
	    nitems(noexec_filter),
	    noexec_filter
	};

	/*
	 * We do not set the no_new_privs bit, it would prevent the command
	 * itself from being run set-user-ID.
	 */
	if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &noexec_fprog) == -1) {
	    sudo_debug_printf(SUDO_DEBUG_WARN|SUDO_DEBUG_ERRNO,
		"%s: unable to set seccomp filter", __func__);
	    free(noexec_argv);
	    noexec_argv = NULL;
	    debug_return_ptr(argv);
	}
    }
    debug_return_ptr(noexec_argv);
#else
    return argv;
#endif /* HAVE_DECL_SECCOMP_MODE_FILTER */
}

/*
 * Trap execution of child processes in the command we are about to run.
 * Uses LD_PRELOAD and the like to perform a policy check on child commands.
 */
static char **
enable_intercept(char *envp[], const char *dso, int intercept_fd)
{
    debug_decl(enable_intercept, SUDO_DEBUG_UTIL);

    if (dso != NULL) {
#ifdef RTLD_PRELOAD_VAR
	if (intercept_fd == -1)
	    sudo_fatalx("%s: no intercept fd", __func__);

	envp = sudo_preload_dso(envp, dso, intercept_fd);
#else
	/* Intercept not supported, envp unchanged. */
	if (intercept_fd != -1)
	    close(intercept_fd);
#endif /* RTLD_PRELOAD_VAR */
    }

    debug_return_ptr(envp);
}

/*
 * Like execve(2) but falls back to running through /bin/sh
 * ala execvp(3) if we get ENOEXEC.
 */
int
sudo_execve(int fd, const char *path, char *const argv[], char *envp[],
    int intercept_fd, unsigned int flags)
{
    debug_decl(sudo_execve, SUDO_DEBUG_UTIL);

    sudo_debug_execve(SUDO_DEBUG_INFO, path, argv, envp);

    /* Modify the environment as needed to trap execve(). */
    if (ISSET(flags, CD_NOEXEC)) {
	envp = disable_execute(envp, sudo_conf_noexec_path());
	if (envp == NULL)
	    debug_return_int(-1);
	/* Already done by exec_setup() unless we were called by sesh. */
	argv = set_noexec_filter((char **)argv);
    }
    if (ISSET(flags, CD_INTERCEPT|CD_LOG_SUBCMDS)) {
	if (!ISSET(flags, CD_USE_PTRACE)) {
	    envp = enable_intercept(envp, sudo_conf_intercept_path(),
		intercept_fd);
	    if (envp == NULL)
		debug_return_int(-1);
	}
    }

#ifdef HAVE_FEXECVE
    if (fd != -1)
	    fexecve(fd, argv, envp);
    else
#endif
	    execve(path, argv, envp);
    if (fd == -1 && errno == ENOEXEC) {
	int argc;
	const char **nargv;

	for (argc = 0; argv[argc] != NULL; argc++)
	    continue;
	if (argv == noexec_argv) {
	    /* The noexec filter only permits this argv, it has enough room. */
	    nargv = (const char **)noexec_argv;
	    noexec_argv = NULL;
	} else {
	    nargv = reallocarray(NULL, (size_t)argc + 2, sizeof(char *));
	}
	if (nargv != NULL) {
	    memmove(nargv + 2, argv + 1, (size_t)argc * sizeof(char *));
	    nargv[0] = "sh";
	    nargv[1] = path;
	    execve(_PATH_SUDO_BSHELL, (char **)nargv, envp);
	    free(nargv);
	}
    }
    debug_return_int(-1);
}
