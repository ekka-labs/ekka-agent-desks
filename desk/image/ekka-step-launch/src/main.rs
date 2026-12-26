//! A desk's protected launcher.
//!
//! OpenShell reports, for each request that leaves a desk, the programs above the one that made it. EKKA tells one
//! governed job from any other work on the desk by finding exactly one launcher path among them. The image holds a
//! fixed set of these programs, each a separate root-owned file in its own folder under `/opt/ekka/step-launch`. The
//! Enclave gives each job one that no other job on that desk has had, and starts the job's work through it.
//!
//! So it does two things only. It STAYS ALIVE above the work until the work ends, and it starts nothing but the desk's
//! wall, `ekka-session`. Behind the wall `/opt` cannot be read, so no job can start a launcher, its own or another's.
//!
//! It holds no privilege: it refuses to run as root or with a changed identity, and it gives up the right to gain any.
//! The work's exit is its own exit. If it is killed, the work is killed with it. Exit 86, with nothing started, is a
//! refusal, as `ekka-session` itself refuses.
#![no_std]
#![no_main]

use core::ffi::{c_char, c_int, CStr};

const SESSION: &CStr = c"/usr/local/bin/ekka-session";
const JOBS_ROOT: &CStr = c"--jobs-root";
const REFUSED: c_int = 86;

#[link(name = "c", kind = "static")]
extern "C" {}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    // SAFETY: abort takes no argument and does not return.
    unsafe { libc::abort() }
}

fn refuse(why: &CStr) -> c_int {
    // SAFETY: the pointer and length are this static string's own.
    unsafe { libc::write(2, why.as_ptr().cast(), why.count_bytes()) };
    REFUSED
}

/// Whether argument `n` is exactly `want`.
///
/// # Safety
/// `argv` is the program's own argument list and `n` is below its count.
unsafe fn is(argv: *const *const c_char, n: usize, want: &CStr) -> bool {
    CStr::from_ptr(*argv.add(n)) == want
}

/// # Safety
/// Called by the C runtime with the program's own argument list, which ends with a null pointer.
#[no_mangle]
pub unsafe extern "C" fn main(argc: c_int, argv: *const *const c_char) -> c_int {
    if argc < 4 || !is(argv, 1, SESSION) || !is(argv, 2, JOBS_ROOT) {
        return refuse(c"ekka-step-launch refused: it starts only the desk's wall\n");
    }
    let (uid, gid) = (libc::getuid(), libc::getgid());
    if uid == 0 || gid == 0 || libc::geteuid() != uid || libc::getegid() != gid {
        return refuse(c"ekka-step-launch refused: it runs only as the desk's ordinary user\n");
    }
    if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
        return refuse(c"ekka-step-launch refused: privileges could not be given up\n");
    }
    let me = libc::getpid();
    let child = libc::fork();
    if child < 0 {
        return refuse(c"ekka-step-launch refused: no process could be made\n");
    }
    if child == 0 {
        // Die with the launcher: work without it above would have no identity. The second check is for a launcher that
        // died before the first took effect.
        if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) == 0 && libc::getppid() == me {
            libc::execv(SESSION.as_ptr(), argv.add(1));
        }
        libc::_exit(refuse(c"ekka-step-launch refused: the desk's wall could not be started\n"));
    }
    let mut status: c_int = 0;
    while libc::waitpid(child, &mut status, 0) < 0 {
        if *libc::__errno_location() != libc::EINTR {
            // The work did start and its end is not known: never the refusal code.
            libc::kill(child, libc::SIGKILL);
            return 125;
        }
    }
    if libc::WIFEXITED(status) {
        libc::WEXITSTATUS(status)
    } else {
        128 + libc::WTERMSIG(status)
    }
}
