//! The custodian's hold on its own process, so that its keys stay its own even from root in its namespace where the
//! kernel allows it. In order, as `serve` runs them:
//!
//! 1. [`lock_memory`], first: every page now and later locked, so no key reaches swap; the custodian refuses to run
//!    without it.
//! 2. [`seal`], once the socket is bound: not dumpable (no core file, and no ptrace or `/proc/<pid>/mem` by any caller
//!    without CAP_SYS_PTRACE), no core size, no new privileges, every capability given up but CAP_SYS_PTRACE (the
//!    bounding set emptied of the rest too, where it runs as root): reading a capable caller's executable needs it, and
//!    seccomp refuses all else it would allow.
//! 3. [`confine`]: seccomp, refusing new programs, debugging, other processes' memory, executable memory, kernel
//!    modules and BPF, any new socket or connection, and any file opened, made, removed or changed. Not Landlock: its
//!    domain would keep the custodian from reading a caller's executable, which naming a caller by its program needs.
//!
//! What it cannot hold off from inside: a process with CAP_SYS_PTRACE in its user namespace may still ptrace it, unless
//! the machine sets `kernel.yama.ptrace_scope = 3`; and the kernel itself.

use std::io;

/// What the custodian locks at most, in bytes: its program, its stacks, its allocator's heap, its slots and the requests
/// it holds. Every page it maps is locked, so the memory-lock limit must cover all of it.
pub const LOCKED_BUDGET: u64 = 8 << 20;

/// Raises the memory-lock limit to its ceiling, and refuses if that cannot cover [`LOCKED_BUDGET`]: better not to start
/// than to fail an allocation later, with keys held. One allocator arena (glibc), not one per thread, each of which
/// would be locked whole.
pub fn memory_limit() -> io::Result<()> {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `limit` is this frame's, sized for the call.
    check(
        unsafe { libc::getrlimit(libc::RLIMIT_MEMLOCK, &mut limit) },
        "the memory-lock limit",
    )?;
    if limit.rlim_cur != limit.rlim_max {
        limit.rlim_cur = limit.rlim_max;
        // SAFETY: as above; raising the soft limit to the hard one needs no privilege.
        check(
            unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &limit) },
            "the memory-lock limit raised",
        )?;
    }
    if limit.rlim_max != libc::RLIM_INFINITY && limit.rlim_max < LOCKED_BUDGET {
        return Err(io::Error::other(format!(
            "the memory-lock limit is {} KiB, and the custodian locks up to {} KiB (raise it: LimitMEMLOCK= for a \
             service, --ulimit memlock= for a container)",
            limit.rlim_max / 1024,
            LOCKED_BUDGET / 1024
        )));
    }
    #[cfg(target_env = "gnu")]
    // SAFETY: mallopt takes plain integers; called before any thread is made.
    unsafe {
        libc::mallopt(libc::M_ARENA_MAX, 1);
    }
    Ok(())
}

/// Locks every page mapped now and every page mapped later, each as it is first touched (`MCL_ONFAULT`), so the
/// allocator's untouched reservations do not become resident.
pub fn lock_memory() -> io::Result<()> {
    // SAFETY: mlockall takes no pointers; it changes only this process.
    let locked = unsafe { libc::mlockall(libc::MCL_CURRENT | libc::MCL_FUTURE | libc::MCL_ONFAULT) };
    if locked == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

fn check(result: libc::c_int, what: &str) -> io::Result<()> {
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::other(format!("{what}: {}", io::Error::last_os_error())))
    }
}

/// Undumpable, no core, no new privileges, no capabilities: what a process does for itself, before it serves anyone.
pub fn seal() -> io::Result<()> {
    // SAFETY: each call takes plain integers or this frame's values, and changes only this process.
    unsafe {
        check(libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0), "undumpable")?;
        let none = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        check(libc::setrlimit(libc::RLIMIT_CORE, &none), "no core file")?;
        check(libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0), "no new privileges")?;
        // Every capability out of the bounding set where this process may empty it (it holds CAP_SETPCAP, as root does);
        // one that holds none has nothing to empty it of, and with no new privileges it can gain none. Then out of the
        // sets it holds.
        let header = CapHeader {
            version: CAPABILITY_V3,
            pid: 0,
        };
        let mut held = [CapData::default(); 2];
        check(
            libc::syscall(libc::SYS_capget, &raw const header, held.as_mut_ptr()) as libc::c_int,
            "the capabilities held",
        )?;
        const CAP_SETPCAP: u32 = 8;
        if held[0].effective & (1 << CAP_SETPCAP) != 0 {
            for capability in 0..=libc::c_ulong::from(63u8) {
                if capability != libc::c_ulong::from(CAP_SYS_PTRACE)
                    && libc::prctl(libc::PR_CAPBSET_READ, capability, 0, 0, 0) == 1
                {
                    check(
                        libc::prctl(libc::PR_CAPBSET_DROP, capability, 0, 0, 0),
                        "a capability out of the bounding set",
                    )?;
                }
            }
        }
        // CAP_SYS_PTRACE alone is kept, where it is held: reading a caller's executable is a ptrace read, which the
        // kernel grants a process without it only over a caller holding no capability it lacks, and the kubelet, as
        // root, holds them all. What else it would grant is refused: ptrace and other processes' memory by seccomp,
        // and with no file opened, nothing of another's under /proc but its links; and the machine's Yama refuses any
        // attach.
        let ptrace = held[0].permitted & (1 << CAP_SYS_PTRACE);
        let data = [
            CapData {
                effective: ptrace,
                permitted: ptrace,
                inheritable: 0,
            },
            CapData::default(),
        ];
        check(
            libc::syscall(libc::SYS_capset, &raw const header, data.as_ptr()) as libc::c_int,
            "no capability held but CAP_SYS_PTRACE",
        )?;
    }
    Ok(())
}

const CAPABILITY_V3: u32 = 0x2008_0522;
const CAP_SYS_PTRACE: u32 = 19;

#[repr(C)]
struct CapHeader {
    version: u32,
    pid: libc::c_int,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct CapData {
    effective: u32,
    permitted: u32,
    inheritable: u32,
}

/// Seccomp's refusals, on every thread of the process.
pub fn confine() -> io::Result<()> {
    let program = filter()?;
    // Every thread: the filter is installed before any is made, and every one made later inherits it.
    seccompiler::apply_filter_all_threads(&program).map_err(|e| io::Error::other(e.to_string()))
}

/// What seccomp refuses, built: a program for [`confine`] to install, or a test to install in a process of its own.
pub fn filter() -> io::Result<seccompiler::BpfProgram> {
    use seccompiler::{
        SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter, SeccompRule, TargetArch,
    };
    let mut refused = vec![
        // New programs, debugging, other processes' memory, kernel modules, BPF.
        libc::SYS_execve,
        libc::SYS_execveat,
        libc::SYS_ptrace,
        libc::SYS_process_vm_readv,
        libc::SYS_process_vm_writev,
        libc::SYS_memfd_create,
        libc::SYS_bpf,
        libc::SYS_init_module,
        libc::SYS_finit_module,
        libc::SYS_delete_module,
        libc::SYS_userfaultfd,
        libc::SYS_perf_event_open,
        libc::SYS_kexec_load,
        // No new socket or connection: it serves the one it bound.
        libc::SYS_socket,
        libc::SYS_connect,
        // No file opened, made, removed, renamed, linked or changed. Landlock would say this too, but a Landlock domain
        // also keeps its process from reading another's `/proc/<pid>/exe`, which naming a caller by its program needs;
        // the rest of what that keeps from it (ptrace, other processes' memory) is refused above, and with no file
        // opened, `/proc/<pid>/mem` is not read either. Reading a link (`readlink`) is not refused.
        libc::SYS_openat,
        libc::SYS_openat2,
        libc::SYS_open_by_handle_at,
        libc::SYS_name_to_handle_at,
        libc::SYS_mknodat,
        libc::SYS_mkdirat,
        libc::SYS_unlinkat,
        libc::SYS_renameat2,
        libc::SYS_linkat,
        libc::SYS_symlinkat,
        libc::SYS_fchmodat,
        libc::SYS_fchmod,
        libc::SYS_fchownat,
        libc::SYS_fchown,
        libc::SYS_truncate,
        libc::SYS_ftruncate,
        libc::SYS_utimensat,
        libc::SYS_setxattr,
        libc::SYS_lsetxattr,
        libc::SYS_fsetxattr,
        libc::SYS_removexattr,
        libc::SYS_lremovexattr,
        libc::SYS_fremovexattr,
        libc::SYS_mount,
        libc::SYS_umount2,
        libc::SYS_pivot_root,
        libc::SYS_chroot,
    ];
    // The older calls an architecture keeps beside the `*at` ones.
    #[cfg(target_arch = "x86_64")]
    refused.extend([
        libc::SYS_open,
        libc::SYS_creat,
        libc::SYS_mknod,
        libc::SYS_mkdir,
        libc::SYS_rmdir,
        libc::SYS_unlink,
        libc::SYS_rename,
        libc::SYS_renameat,
        libc::SYS_link,
        libc::SYS_symlink,
        libc::SYS_chmod,
        libc::SYS_chown,
        libc::SYS_lchown,
        libc::SYS_utime,
        libc::SYS_utimes,
    ]);
    let exec = |argument: u8| -> io::Result<SeccompRule> {
        SeccompRule::new(vec![
            SeccompCondition::new(
                argument,
                SeccompCmpArgLen::Dword,
                SeccompCmpOp::MaskedEq(libc::PROT_EXEC as u64),
                libc::PROT_EXEC as u64,
            )
            .map_err(|e| io::Error::other(e.to_string()))?,
        ])
        .map_err(|e| io::Error::other(e.to_string()))
    };
    let mut rules: std::collections::BTreeMap<i64, Vec<SeccompRule>> =
        refused.iter().map(|call| (*call, Vec::new())).collect();
    rules.insert(libc::SYS_mmap, vec![exec(2)?]);
    rules.insert(libc::SYS_mprotect, vec![exec(2)?]);
    rules.insert(libc::SYS_pkey_mprotect, vec![exec(2)?]);
    let arch = TargetArch::try_from(std::env::consts::ARCH).map_err(|e| io::Error::other(e.to_string()))?;
    let filter = SeccompFilter::new(
        rules,
        SeccompAction::Allow,
        SeccompAction::Errno(libc::EPERM as u32),
        arch,
    )
    .map_err(|e| io::Error::other(e.to_string()))?;
    filter
        .try_into()
        .map_err(|e: seccompiler::BackendError| io::Error::other(e.to_string()))
}
