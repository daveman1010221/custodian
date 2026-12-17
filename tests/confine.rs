#![cfg(feature = "server")]
//! The custodian's confinement as it holds a process: under its seccomp program, no file is opened, made or removed,
//! and an executable's link is still read, which naming a caller by its program needs.

#[test]
fn under_the_filter_no_file_is_opened_or_changed_but_a_link_is_read() {
    let dir = tempfile::tempdir().unwrap();
    let existing = dir.path().join("existing");
    std::fs::write(&existing, "x").unwrap();
    let cpath = |p: std::path::PathBuf| std::ffi::CString::new(p.into_os_string().into_encoded_bytes()).unwrap();
    let (existing, made, link) = (
        cpath(existing),
        cpath(dir.path().join("made")),
        std::ffi::CString::new("/proc/self/exe").unwrap(),
    );
    // Built here, before the fork: the child only installs it, and makes raw system calls.
    let program = custodian::harden::filter().unwrap();
    // SAFETY: the child makes system calls alone (no allocation, no lock), and leaves by _exit.
    unsafe {
        let child = libc::fork();
        assert!(child >= 0);
        if child == 0 {
            let refused = |result: libc::c_int| result == -1 && *libc::__errno_location() == libc::EPERM;
            if seccompiler::apply_filter(&program).is_err() {
                libc::_exit(10);
            }
            if !refused(libc::open(existing.as_ptr(), libc::O_RDONLY)) {
                libc::_exit(11);
            }
            if !refused(libc::open(made.as_ptr(), libc::O_CREAT | libc::O_WRONLY, 0o600)) {
                libc::_exit(12);
            }
            if !refused(libc::mkdir(made.as_ptr(), 0o700)) {
                libc::_exit(13);
            }
            if !refused(libc::unlink(existing.as_ptr())) {
                libc::_exit(14);
            }
            let mut buffer = [0u8; 256];
            if libc::readlink(link.as_ptr(), buffer.as_mut_ptr().cast(), buffer.len()) <= 0 {
                libc::_exit(15);
            }
            libc::_exit(0);
        }
        let mut status = 0;
        assert_eq!(libc::waitpid(child, &mut status, 0), child);
        assert!(libc::WIFEXITED(status), "the child did not exit");
        assert_eq!(
            libc::WEXITSTATUS(status),
            0,
            "10 filter, 11 open, 12 create, 13 mkdir, 14 unlink, 15 readlink"
        );
    }
    assert!(dir.path().join("existing").exists() && !dir.path().join("made").exists());
}
