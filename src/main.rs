//! rcontainer M1: `rcontainer run <rootfs> <cmd...>` in new UTS/PID/mount namespaces + chroot.
//! Linux only. std-only: syscalls go through a tiny extern "C" block (libc is linked by std).

use std::ffi::CString;
use std::os::raw::{c_char, c_int, c_ulong, c_void};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{exit, Command};

use rcontainer::auth::{
    credential_helper_get, docker_config_auth, docker_credential_helper, helper_server_url, Login,
};
use rcontainer::reference::Reference;
use rcontainer::registry::Registry;

const USAGE: &str = "usage: rcontainer run <rootfs> <cmd> [args...]
       rcontainer pull <image> <dir>";

const CLONE_NEWNS: c_int = 0x0002_0000;
const CLONE_NEWUTS: c_int = 0x0400_0000;
const CLONE_NEWUSER: c_int = 0x1000_0000;
const CLONE_NEWPID: c_int = 0x2000_0000;
const MS_REC: c_ulong = 16384;
const MS_PRIVATE: c_ulong = 1 << 18;

extern "C" {
    fn unshare(flags: c_int) -> c_int;
    fn sethostname(name: *const c_char, len: usize) -> c_int;
    fn chroot(path: *const c_char) -> c_int;
    fn chdir(path: *const c_char) -> c_int;
    fn mount(
        src: *const c_char,
        target: *const c_char,
        fstype: *const c_char,
        flags: c_ulong,
        data: *const c_void,
    ) -> c_int;
    fn geteuid() -> u32;
    fn getegid() -> u32;
}

/// The container spec built from the CLI. Later milestones grow this toward an OCI runtime-spec.
#[derive(Debug, PartialEq)]
pub struct Spec {
    pub rootfs: PathBuf,
    pub args: Vec<String>,
    pub hostname: String,
}

impl Spec {
    pub fn new(rootfs: PathBuf, args: Vec<String>) -> Self {
        Spec {
            rootfs,
            args,
            hostname: "rcontainer".into(),
        }
    }
}

/// A parsed command line.
#[derive(Debug, PartialEq)]
pub enum Cli {
    Run(Spec),
    Pull { image: Reference, dest: PathBuf },
}

/// Parses argv without the program name.
pub fn parse_args(args: &[String]) -> Result<Cli, String> {
    match args {
        [sub, rootfs, cmd @ ..] if sub == "run" && !cmd.is_empty() => {
            Ok(Cli::Run(Spec::new(PathBuf::from(rootfs), cmd.to_vec())))
        }
        [sub, image, dest] if sub == "pull" => Ok(Cli::Pull {
            image: Reference::parse(image)?,
            dest: PathBuf::from(dest),
        }),
        _ => Err(USAGE.into()),
    }
}

/// Pulls `image` into `dest` as `dest/rootfs/` plus the image config in `dest/image.json`
/// (kept out of the rootfs so the container can't see or edit it). `dest` must be missing
/// or empty so layers never land on top of unrelated files.
fn pull(image: Reference, dest: &Path) -> std::io::Result<()> {
    if dest.exists() && std::fs::read_dir(dest)?.next().is_some() {
        return Err(std::io::Error::other(format!(
            "{} is not empty",
            dest.display()
        )));
    }
    let rootfs = dest.join("rootfs");
    std::fs::create_dir_all(&rootfs)?;
    let name = image.to_string();
    let credentials = saved_login(&image.registry)?;
    let (config, layers) = Registry::new(image)
        .with_credentials(credentials)
        .pull(&rootfs)?;
    // Written last, so its presence marks a complete pull.
    std::fs::write(dest.join("image.json"), config)?;
    println!("pulled {name} ({layers} layers) into {}", rootfs.display());
    Ok(())
}

/// The `docker login` login (password or identity token) for `registry` from
/// `$DOCKER_CONFIG/config.json` (default `~/.docker/config.json`), or `None` when there is no
/// such file or entry. A login kept in a credential helper (`credHelpers`/`credsStore`) is
/// asked for first.
fn saved_login(registry: &str) -> std::io::Result<Option<Login>> {
    let dir = match (std::env::var_os("DOCKER_CONFIG"), std::env::var_os("HOME")) {
        (Some(dir), _) => PathBuf::from(dir),
        (None, Some(home)) => Path::new(&home).join(".docker"),
        (None, None) => return Ok(None),
    };
    let path = dir.join("config.json");
    let config = match std::fs::read_to_string(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        r => r?,
    };
    let invalid = |e: String| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("{}: {e}", path.display()),
        )
    };
    if let Some(helper) = docker_credential_helper(&config, registry).map_err(invalid)? {
        let program = format!("docker-credential-{helper}");
        match credential_helper_get(program.as_ref(), helper_server_url(registry)) {
            Ok(Some(login)) => return Ok(Some(login)),
            Ok(None) => {}
            // Docker would fail here; we keep anonymous pulls working, as before helpers.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                eprintln!("warning: {program} is not installed; ignoring credsStore/credHelpers");
            }
            Err(e) => return Err(e),
        }
    }
    docker_config_auth(&config, registry).map_err(invalid)
}

fn check(ret: c_int, what: &str) -> std::io::Result<()> {
    if ret == 0 {
        Ok(())
    } else {
        let e = std::io::Error::last_os_error();
        Err(std::io::Error::new(e.kind(), format!("{what}: {e}")))
    }
}

fn run(spec: &Spec) -> std::io::Result<i32> {
    let (uid, gid) = unsafe { (geteuid(), getegid()) };
    let rootless = uid != 0;
    let mut flags = CLONE_NEWUTS | CLONE_NEWPID | CLONE_NEWNS;
    if rootless {
        flags |= CLONE_NEWUSER;
    }
    // Our own process enters the new UTS/mount (and user) ns; the PID ns applies to the child we spawn.
    check(unsafe { unshare(flags) }, "unshare")?;
    if rootless {
        std::fs::write("/proc/self/setgroups", "deny")?;
        std::fs::write("/proc/self/uid_map", format!("0 {uid} 1"))?;
        std::fs::write("/proc/self/gid_map", format!("0 {gid} 1"))?;
    }
    // Stop our mounts (proc) from propagating back to the host.
    let root = CString::new("/").unwrap();
    check(
        unsafe {
            mount(
                std::ptr::null(),
                root.as_ptr(),
                std::ptr::null(),
                MS_REC | MS_PRIVATE,
                std::ptr::null(),
            )
        },
        "make / private",
    )?;

    // Everything pre_exec touches is allocated before fork.
    let rootfs = CString::new(spec.rootfs.as_os_str().as_bytes())?;
    let hostname = spec.hostname.clone().into_bytes();
    let proc_ = CString::new("proc").unwrap();
    let proc_dir = CString::new("/proc").unwrap();

    let mut cmd = Command::new(&spec.args[0]);
    cmd.args(&spec.args[1..]).env_clear().env(
        "PATH",
        "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
    );
    unsafe {
        cmd.pre_exec(move || {
            check(
                sethostname(hostname.as_ptr() as *const c_char, hostname.len()),
                "sethostname",
            )?;
            check(chroot(rootfs.as_ptr()), "chroot")?;
            check(chdir(root.as_ptr()), "chdir")?;
            // Best effort: rootfs may not have /proc.
            mount(
                proc_.as_ptr(),
                proc_dir.as_ptr(),
                proc_.as_ptr(),
                0,
                std::ptr::null(),
            );
            Ok(())
        });
    }
    let status = cmd.status()?;
    Ok(status.code().unwrap_or(1))
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let spec = match parse_args(&args) {
        Ok(Cli::Run(s)) => s,
        Ok(Cli::Pull { image, dest }) => match pull(image, &dest) {
            Ok(()) => exit(0),
            Err(e) => {
                eprintln!("rcontainer: {e}");
                exit(1);
            }
        },
        Err(e) => {
            eprintln!("{e}");
            exit(2);
        }
    };
    if !spec.rootfs.is_dir() {
        eprintln!("rootfs {} is not a directory", spec.rootfs.display());
        exit(2);
    }
    match run(&spec) {
        Ok(code) => exit(code),
        Err(e) => {
            eprintln!("rcontainer: {e}");
            exit(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| x.to_string()).collect()
    }

    #[test]
    fn parses_run() {
        let cli = parse_args(&s(&["run", "/tmp/rootfs", "/bin/sh", "-c", "echo hi"])).unwrap();
        let Cli::Run(spec) = cli else {
            panic!("expected run, got {cli:?}")
        };
        assert_eq!(spec.rootfs, PathBuf::from("/tmp/rootfs"));
        assert_eq!(spec.args, s(&["/bin/sh", "-c", "echo hi"]));
    }

    #[test]
    fn parses_pull() {
        assert_eq!(
            parse_args(&s(&["pull", "alpine:3.21", "./alpine"])).unwrap(),
            Cli::Pull {
                image: Reference::parse("alpine:3.21").unwrap(),
                dest: "./alpine".into()
            }
        );
        // A bad reference reports why, not just the usage line.
        let err = parse_args(&s(&["pull", "Alpine", "./a"])).unwrap_err();
        assert_ne!(err, USAGE);
    }

    #[test]
    fn rejects_bad_args() {
        assert!(parse_args(&s(&[])).is_err());
        assert!(parse_args(&s(&["run", "/tmp/rootfs"])).is_err());
        assert!(parse_args(&s(&["exec", "/tmp/rootfs", "sh"])).is_err());
        assert!(parse_args(&s(&["pull", "alpine"])).is_err());
        assert!(parse_args(&s(&["pull", "alpine", "a", "b"])).is_err());
    }

    #[test]
    fn pull_refuses_a_non_empty_dir() {
        let dir = std::env::temp_dir().join(format!("rcontainer-pull-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("keep"), "x").unwrap();
        // Fails before any network access.
        let err = pull(Reference::parse("alpine").unwrap(), &dir).unwrap_err();
        assert!(err.to_string().contains("not empty"));
        assert!(dir.join("keep").exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn spec_defaults() {
        let spec = Spec::new("/r".into(), s(&["sh"]));
        assert_eq!(spec.hostname, "rcontainer");
        assert_eq!(
            spec,
            Spec {
                rootfs: "/r".into(),
                args: s(&["sh"]),
                hostname: "rcontainer".into()
            }
        );
    }
}
