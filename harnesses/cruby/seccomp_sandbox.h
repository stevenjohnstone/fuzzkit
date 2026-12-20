/*
 * Child-side Linux seccomp-bpf sandbox for CRuby execution fuzzing.
 *
 * Installed in each forked AFL++ child right after reading the input file.
 * Returns EPERM (SECCOMP_RET_ERRNO) rather than SIGSYS so CRuby's C stdlib
 * (IO, File, Dir, Process, Signal, Socket, etc.) stays 100% unstubbed and
 * exercises its real error-unwinding paths safely.
 *
 * Policy:
 *   - ALLOW Thread/Ractor creation: clone(CLONE_THREAD)
 *   - ALLOW read-only filesystem opens: openat(O_RDONLY)
 *   - DENY (EPERM): execve/execveat, fork/vfork/non-thread clone/clone3,
 *                   ptrace, kill/tkill/tgkill (to other PIDs),
 *                   network (socket/connect/bind/listen/accept/sendto/sendmsg),
 *                   filesystem writes/mutators (openat with write/create/trunc/append,
 *                   unlinkat, renameat*, mkdirat, fchmod*, fchown*, symlinkat, linkat,
 *                   truncate, ftruncate),
 *                   blocking sleeps (nanosleep, clock_nanosleep).
 */

#ifndef CRUBY_SECCOMP_SANDBOX_H
#define CRUBY_SECCOMP_SANDBOX_H

#if defined(__linux__) && (defined(__aarch64__) || defined(__x86_64__))

#include <errno.h>
#include <fcntl.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/sched.h>
#include <linux/seccomp.h>
#include <sched.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>

#if defined(__aarch64__)
#  define FUZZ_AUDIT_ARCH AUDIT_ARCH_AARCH64
#elif defined(__x86_64__)
#  define FUZZ_AUDIT_ARCH AUDIT_ARCH_X86_64
#else
#  error "Unsupported architecture for seccomp_sandbox.h"
#endif

#define FUZZ_SECCOMP_EPERM  (SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA))
#define FUZZ_SECCOMP_ENOSYS (SECCOMP_RET_ERRNO | (ENOSYS & SECCOMP_RET_DATA))

#define FUZZ_DENY_NR(nr_val) \
  BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)(nr_val), 0, 1), \
  BPF_STMT(BPF_RET | BPF_K, FUZZ_SECCOMP_EPERM)

#define FUZZ_ENOSYS_NR(nr_val) \
  BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)(nr_val), 0, 1), \
  BPF_STMT(BPF_RET | BPF_K, FUZZ_SECCOMP_ENOSYS)

static int
cruby_fuzz_install_seccomp(void)
{
  pid_t self_pid = getpid();
  uint32_t write_flags = (uint32_t)(O_WRONLY | O_RDWR | O_CREAT | O_TRUNC | O_APPEND);

  struct sock_filter filter[] = {
    /* Verify architecture */
    BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, FUZZ_AUDIT_ARCH, 1, 0),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),

    /* Load syscall number */
    BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),

    /* Process execution / debugging */
#ifdef __NR_execve
    FUZZ_DENY_NR(__NR_execve),
#endif
#ifdef __NR_execveat
    FUZZ_DENY_NR(__NR_execveat),
#endif
#ifdef __NR_fork
    FUZZ_DENY_NR(__NR_fork),
#endif
#ifdef __NR_vfork
    FUZZ_DENY_NR(__NR_vfork),
#endif
#ifdef __NR_clone3
    /* Return ENOSYS (not EPERM) so glibc 2.34+ pthread_create() falls back to
     * clone(CLONE_THREAD, ...), which is allowed below while fork/non-thread clone
     * is denied with EPERM. Returning EPERM here breaks CRuby's timer thread restart
     * after a denied Process.fork(). */
    FUZZ_ENOSYS_NR(__NR_clone3),
#endif
#ifdef __NR_ptrace
    FUZZ_DENY_NR(__NR_ptrace),
#endif
#ifdef __NR_process_vm_writev
    FUZZ_DENY_NR(__NR_process_vm_writev),
#endif

    /* Network */
#ifdef __NR_socket
    FUZZ_DENY_NR(__NR_socket),
#endif
#ifdef __NR_connect
    FUZZ_DENY_NR(__NR_connect),
#endif
#ifdef __NR_bind
    FUZZ_DENY_NR(__NR_bind),
#endif
#ifdef __NR_listen
    FUZZ_DENY_NR(__NR_listen),
#endif
#ifdef __NR_accept
    FUZZ_DENY_NR(__NR_accept),
#endif
#ifdef __NR_accept4
    FUZZ_DENY_NR(__NR_accept4),
#endif
#ifdef __NR_sendto
    FUZZ_DENY_NR(__NR_sendto),
#endif
#ifdef __NR_sendmsg
    FUZZ_DENY_NR(__NR_sendmsg),
#endif
#ifdef __NR_socketpair
    FUZZ_DENY_NR(__NR_socketpair),
#endif

    /* Blocking sleeps */
#ifdef __NR_nanosleep
    FUZZ_DENY_NR(__NR_nanosleep),
#endif
#ifdef __NR_clock_nanosleep
    FUZZ_DENY_NR(__NR_clock_nanosleep),
#endif

    /* Filesystem mutations */
#ifdef __NR_unlink
    FUZZ_DENY_NR(__NR_unlink),
#endif
#ifdef __NR_unlinkat
    FUZZ_DENY_NR(__NR_unlinkat),
#endif
#ifdef __NR_rename
    FUZZ_DENY_NR(__NR_rename),
#endif
#ifdef __NR_renameat
    FUZZ_DENY_NR(__NR_renameat),
#endif
#ifdef __NR_renameat2
    FUZZ_DENY_NR(__NR_renameat2),
#endif
#ifdef __NR_mkdir
    FUZZ_DENY_NR(__NR_mkdir),
#endif
#ifdef __NR_mkdirat
    FUZZ_DENY_NR(__NR_mkdirat),
#endif
#ifdef __NR_rmdir
    FUZZ_DENY_NR(__NR_rmdir),
#endif
#ifdef __NR_chmod
    FUZZ_DENY_NR(__NR_chmod),
#endif
#ifdef __NR_fchmod
    FUZZ_DENY_NR(__NR_fchmod),
#endif
#ifdef __NR_fchmodat
    FUZZ_DENY_NR(__NR_fchmodat),
#endif
#ifdef __NR_chown
    FUZZ_DENY_NR(__NR_chown),
#endif
#ifdef __NR_fchown
    FUZZ_DENY_NR(__NR_fchown),
#endif
#ifdef __NR_fchownat
    FUZZ_DENY_NR(__NR_fchownat),
#endif
#ifdef __NR_symlink
    FUZZ_DENY_NR(__NR_symlink),
#endif
#ifdef __NR_symlinkat
    FUZZ_DENY_NR(__NR_symlinkat),
#endif
#ifdef __NR_link
    FUZZ_DENY_NR(__NR_link),
#endif
#ifdef __NR_linkat
    FUZZ_DENY_NR(__NR_linkat),
#endif
#ifdef __NR_truncate
    FUZZ_DENY_NR(__NR_truncate),
#endif
#ifdef __NR_ftruncate
    FUZZ_DENY_NR(__NR_ftruncate),
#endif
#ifdef __NR_openat2
    FUZZ_DENY_NR(__NR_openat2),
#endif
#ifdef __NR_memfd_create
    FUZZ_DENY_NR(__NR_memfd_create),
#endif

    /* clone: allow only when CLONE_THREAD is set (Threads/Ractors), deny fork-like clone */
#ifdef __NR_clone
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)__NR_clone, 0, 3),
    BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0])),
    BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, (uint32_t)CLONE_THREAD, 1, 0),
    BPF_STMT(BPF_RET | BPF_K, FUZZ_SECCOMP_EPERM),
    BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
#endif

    /* openat: allow read-only, deny O_WRONLY|O_RDWR|O_CREAT|O_TRUNC|O_APPEND */
#ifdef __NR_openat
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)__NR_openat, 0, 3),
    BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[2])),
    BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, write_flags, 0, 1),
    BPF_STMT(BPF_RET | BPF_K, FUZZ_SECCOMP_EPERM),
    BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
#endif

    /* setrlimit / prlimit64: deny mutating process resource limits (e.g. RLIMIT_DATA=0),
     * while still allowing prlimit64(..., new_limit=NULL, ...) used by getrlimit(). */
#ifdef __NR_setrlimit
    FUZZ_DENY_NR(__NR_setrlimit),
#endif
#ifdef __NR_prlimit64
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)__NR_prlimit64, 0, 6),
    BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[2])),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 2),
    BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[2]) + 4),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 1, 0),
    BPF_STMT(BPF_RET | BPF_K, FUZZ_SECCOMP_EPERM),
    BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
#endif

    /* kill: always deny (blocks Process.kill("HUP", $$) etc.; abort()/pthread_kill use tgkill) */
#ifdef __NR_kill
    FUZZ_DENY_NR(__NR_kill),
#endif

    /* tgkill: allow self_pid only */
#ifdef __NR_tgkill
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)__NR_tgkill, 0, 3),
    BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0])),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)self_pid, 1, 0),
    BPF_STMT(BPF_RET | BPF_K, FUZZ_SECCOMP_EPERM),
    BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
#endif

    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
  };

  struct sock_fprog prog = {
    .len = (unsigned short)(sizeof(filter) / sizeof(filter[0])),
    .filter = filter,
  };

  if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
    return -1;
  }
  if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog) != 0) {
    return -1;
  }
  return 0;
}

#else

static int
cruby_fuzz_install_seccomp(void)
{
  return 0;
}

#endif /* __linux__ */

#endif /* CRUBY_SECCOMP_SANDBOX_H */
