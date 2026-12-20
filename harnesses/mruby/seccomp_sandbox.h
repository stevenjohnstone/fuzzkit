/*
 * Linux seccomp-bpf sandbox for mruby execution fuzzing (`mruby_exec`).
 *
 * Returns EPERM (SECCOMP_RET_ERRNO) rather than SIGSYS so mruby's C mrbgems
 * (mruby-io, mruby-dir, mruby-socket, mruby-process, mruby-signal, mruby-sleep,
 * etc.) remain 100% unstubbed and exercise their real argument parsing and
 * error-unwinding paths safely.
 *
 * Policy:
 *   - ALLOW read-only filesystem opens: openat(O_RDONLY) (and allow_file_writes=1
 *     for LLVM coverage builds so libclang_rt.profile can write .profraw on exit).
 *   - DENY (EPERM): execve/execveat, fork/vfork/clone/clone3, ptrace,
 *                   kill/tkill/tgkill to other PIDs, rt_sigaction/sigaction,
 *                   network (socket/connect/bind/listen/accept/accept4/sendto/sendmsg),
 *                   filesystem mutations (openat write/create/trunc/append, unlink*,
 *                   rename*, mkdir*, rmdir, chmod*, chown*, symlink*, link*,
 *                   truncate/ftruncate, chdir/fchdir/chroot/mount/umount2),
 *                   blocking waits/sleeps (nanosleep, clock_nanosleep, select,
 *                   pselect6, poll, ppoll).
 *
 * On non-Linux or non-x86_64/aarch64 (e.g. arm32/ppc cross-builds under QEMU
 * user-mode), compiles to a no-op returning 0.
 */

#ifndef MRUBY_SECCOMP_SANDBOX_H
#define MRUBY_SECCOMP_SANDBOX_H

#if defined(__linux__) && (defined(__aarch64__) || defined(__x86_64__))

#include <errno.h>
#include <fcntl.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>

#if defined(__aarch64__)
#  define MRUBY_FUZZ_AUDIT_ARCH AUDIT_ARCH_AARCH64
#elif defined(__x86_64__)
#  define MRUBY_FUZZ_AUDIT_ARCH AUDIT_ARCH_X86_64
#endif

#define MRUBY_FUZZ_SECCOMP_EPERM (SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA))

#define MRUBY_FUZZ_DENY_NR(nr_val) \
  BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)(nr_val), 0, 1), \
  BPF_STMT(BPF_RET | BPF_K, MRUBY_FUZZ_SECCOMP_EPERM)

static int
mruby_fuzz_install_seccomp(int allow_file_writes)
{
    pid_t self_pid = getpid();
    uint32_t write_flags = allow_file_writes
        ? 0u
        : (uint32_t)(O_WRONLY | O_RDWR | O_CREAT | O_TRUNC | O_APPEND);

    struct sock_filter filter[] = {
        /* Verify architecture */
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, MRUBY_FUZZ_AUDIT_ARCH, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),

        /* Load syscall number */
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),

        /* Process creation / execution / debugging (mruby is single-threaded) */
#ifdef __NR_execve
        MRUBY_FUZZ_DENY_NR(__NR_execve),
#endif
#ifdef __NR_execveat
        MRUBY_FUZZ_DENY_NR(__NR_execveat),
#endif
#ifdef __NR_fork
        MRUBY_FUZZ_DENY_NR(__NR_fork),
#endif
#ifdef __NR_vfork
        MRUBY_FUZZ_DENY_NR(__NR_vfork),
#endif
#ifdef __NR_clone
        MRUBY_FUZZ_DENY_NR(__NR_clone),
#endif
#ifdef __NR_clone3
        MRUBY_FUZZ_DENY_NR(__NR_clone3),
#endif
#ifdef __NR_ptrace
        MRUBY_FUZZ_DENY_NR(__NR_ptrace),
#endif
#ifdef __NR_process_vm_writev
        MRUBY_FUZZ_DENY_NR(__NR_process_vm_writev),
#endif

        /* Signal handler mutation (protect ASan/UBSan/AFL handlers from mruby-signal) */
#ifdef __NR_rt_sigaction
        MRUBY_FUZZ_DENY_NR(__NR_rt_sigaction),
#endif
#ifdef __NR_sigaction
        MRUBY_FUZZ_DENY_NR(__NR_sigaction),
#endif

        /* Network (mruby-socket) */
#ifdef __NR_socket
        MRUBY_FUZZ_DENY_NR(__NR_socket),
#endif
#ifdef __NR_socketpair
        MRUBY_FUZZ_DENY_NR(__NR_socketpair),
#endif
#ifdef __NR_connect
        MRUBY_FUZZ_DENY_NR(__NR_connect),
#endif
#ifdef __NR_bind
        MRUBY_FUZZ_DENY_NR(__NR_bind),
#endif
#ifdef __NR_listen
        MRUBY_FUZZ_DENY_NR(__NR_listen),
#endif
#ifdef __NR_accept
        MRUBY_FUZZ_DENY_NR(__NR_accept),
#endif
#ifdef __NR_accept4
        MRUBY_FUZZ_DENY_NR(__NR_accept4),
#endif
#ifdef __NR_sendto
        MRUBY_FUZZ_DENY_NR(__NR_sendto),
#endif
#ifdef __NR_sendmsg
        MRUBY_FUZZ_DENY_NR(__NR_sendmsg),
#endif

        /* Anonymous pipes (prevent IO.pipe / IO.popen("-") self-deadlock hangs) */
#ifdef __NR_pipe
        MRUBY_FUZZ_DENY_NR(__NR_pipe),
#endif
#ifdef __NR_pipe2
        MRUBY_FUZZ_DENY_NR(__NR_pipe2),
#endif

        /* Blocking sleeps & IO multiplexing (mruby-sleep, IO.select) */
#ifdef __NR_nanosleep
        MRUBY_FUZZ_DENY_NR(__NR_nanosleep),
#endif
#ifdef __NR_clock_nanosleep
        MRUBY_FUZZ_DENY_NR(__NR_clock_nanosleep),
#endif
#ifdef __NR_select
        MRUBY_FUZZ_DENY_NR(__NR_select),
#endif
#ifdef __NR_pselect6
        MRUBY_FUZZ_DENY_NR(__NR_pselect6),
#endif
#ifdef __NR_poll
        MRUBY_FUZZ_DENY_NR(__NR_poll),
#endif
#ifdef __NR_ppoll
        MRUBY_FUZZ_DENY_NR(__NR_ppoll),
#endif

        /* Filesystem mutations (mruby-io, mruby-dir) */
#ifdef __NR_unlink
        MRUBY_FUZZ_DENY_NR(__NR_unlink),
#endif
#ifdef __NR_unlinkat
        MRUBY_FUZZ_DENY_NR(__NR_unlinkat),
#endif
#ifdef __NR_rename
        MRUBY_FUZZ_DENY_NR(__NR_rename),
#endif
#ifdef __NR_renameat
        MRUBY_FUZZ_DENY_NR(__NR_renameat),
#endif
#ifdef __NR_renameat2
        MRUBY_FUZZ_DENY_NR(__NR_renameat2),
#endif
#ifdef __NR_mkdir
        MRUBY_FUZZ_DENY_NR(__NR_mkdir),
#endif
#ifdef __NR_mkdirat
        MRUBY_FUZZ_DENY_NR(__NR_mkdirat),
#endif
#ifdef __NR_rmdir
        MRUBY_FUZZ_DENY_NR(__NR_rmdir),
#endif
#ifdef __NR_chmod
        MRUBY_FUZZ_DENY_NR(__NR_chmod),
#endif
#ifdef __NR_fchmod
        MRUBY_FUZZ_DENY_NR(__NR_fchmod),
#endif
#ifdef __NR_fchmodat
        MRUBY_FUZZ_DENY_NR(__NR_fchmodat),
#endif
#ifdef __NR_chown
        MRUBY_FUZZ_DENY_NR(__NR_chown),
#endif
#ifdef __NR_fchown
        MRUBY_FUZZ_DENY_NR(__NR_fchown),
#endif
#ifdef __NR_fchownat
        MRUBY_FUZZ_DENY_NR(__NR_fchownat),
#endif
#ifdef __NR_lchown
        MRUBY_FUZZ_DENY_NR(__NR_lchown),
#endif
#ifdef __NR_symlink
        MRUBY_FUZZ_DENY_NR(__NR_symlink),
#endif
#ifdef __NR_symlinkat
        MRUBY_FUZZ_DENY_NR(__NR_symlinkat),
#endif
#ifdef __NR_link
        MRUBY_FUZZ_DENY_NR(__NR_link),
#endif
#ifdef __NR_linkat
        MRUBY_FUZZ_DENY_NR(__NR_linkat),
#endif
#ifdef __NR_truncate
        MRUBY_FUZZ_DENY_NR(__NR_truncate),
#endif
#ifdef __NR_ftruncate
        MRUBY_FUZZ_DENY_NR(__NR_ftruncate),
#endif
#ifdef __NR_mknod
        MRUBY_FUZZ_DENY_NR(__NR_mknod),
#endif
#ifdef __NR_mknodat
        MRUBY_FUZZ_DENY_NR(__NR_mknodat),
#endif
#ifdef __NR_chdir
        MRUBY_FUZZ_DENY_NR(__NR_chdir),
#endif
#ifdef __NR_fchdir
        MRUBY_FUZZ_DENY_NR(__NR_fchdir),
#endif
#ifdef __NR_chroot
        MRUBY_FUZZ_DENY_NR(__NR_chroot),
#endif
#ifdef __NR_mount
        MRUBY_FUZZ_DENY_NR(__NR_mount),
#endif
#ifdef __NR_umount2
        MRUBY_FUZZ_DENY_NR(__NR_umount2),
#endif
#ifdef __NR_openat2
        MRUBY_FUZZ_DENY_NR(__NR_openat2),
#endif

        /* openat(dirfd, path, flags, mode): deny write/create/trunc/append unless allow_file_writes */
#ifdef __NR_openat
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)__NR_openat, 0, 4),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[2])),
        BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, write_flags, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, MRUBY_FUZZ_SECCOMP_EPERM),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
#endif

        /* open(path, flags, mode) on x86_64 */
#ifdef __NR_open
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)__NR_open, 0, 4),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[1])),
        BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, write_flags, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, MRUBY_FUZZ_SECCOMP_EPERM),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
#endif

        /* kill(pid, sig): always deny (blocks Process.kill("HUP", $$) etc.; abort() uses tgkill) */
#ifdef __NR_kill
        MRUBY_FUZZ_DENY_NR(__NR_kill),
#endif
        /* tgkill(tgid, tid, sig): allow self + SIGABRT/SIGSTOP only (abort()/ASan/UBSan + AFL __AFL_LOOP) */
#ifdef __NR_tgkill
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)__NR_tgkill, 0, 7),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0])),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)self_pid, 0, 3),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[2])),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)SIGABRT, 2, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)SIGSTOP, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, MRUBY_FUZZ_SECCOMP_EPERM),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
#endif
        /* tkill(tid, sig): allow self + SIGABRT/SIGSTOP only */
#ifdef __NR_tkill
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)__NR_tkill, 0, 7),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0])),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)self_pid, 0, 3),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[1])),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)SIGABRT, 2, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)SIGSTOP, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, MRUBY_FUZZ_SECCOMP_EPERM),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
#endif

        /* Default: allow */
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW)
    };

    struct sock_fprog prog = {
        .len = (unsigned short)(sizeof(filter) / sizeof(filter[0])),
        .filter = filter
    };

    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
        return (errno == ENOSYS || errno == EINVAL) ? 0 : -1;
    }
    if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog) != 0) {
        return (errno == ENOSYS || errno == EINVAL) ? 0 : -1;
    }
    return 0;
}

#else

static inline int
mruby_fuzz_install_seccomp(int allow_file_writes)
{
    (void)allow_file_writes;
    return 0;
}

#endif /* __linux__ && (__aarch64__ || __x86_64__) */

#endif /* MRUBY_SECCOMP_SANDBOX_H */
