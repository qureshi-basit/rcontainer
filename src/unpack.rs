//! Unpacking one layer tarball onto a rootfs directory (M2).
//!
//! The tar stream is read directly (ustar headers plus the GNU long-name and PAX extensions
//! real layers use), every path goes through [`Entry::classify`], and whiteouts and opaque
//! directories are applied against what lower layers left in the rootfs.
//!
//! The stream must already be decompressed: OCI's `...layer.v1.tar` media type as is, and
//! `...tar+gzip` after [`crate::gzip::gunzip`].

use crate::layer::Entry;
use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{self, Read};
use std::mem;
use std::os::unix::fs::{fchown, lchown, symlink, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

const BLOCK: u64 = 512;
/// Upper bound for PAX and GNU long-name payloads, which are read into memory.
const MAX_META: u64 = 1 << 20;

/// Unpacks an uncompressed layer tar stream onto `rootfs`, applying whiteouts and opaque
/// directories to what lower layers left there.
///
/// File, directory and symlink mtimes are restored (from the header or a PAX `mtime` record),
/// and so are owners (header or PAX `uid`/`gid`) where the kernel allows it: as root every
/// entry gets its uid and gid, without root entries stay owned by the user unpacking them.
/// Xattrs (PAX `SCHILY.xattr.<name>`) are restored the same way: those the kernel refuses us
/// (`security.*` and `trusted.*` without root) or the filesystem doesn't support are skipped.
/// FIFOs are created. Device nodes are created where the kernel allows it (CAP_MKNOD, so as
/// root) and skipped otherwise, like an owner we can't set. An entry that would be written
/// through a symlink is rejected rather than resolved, so a hostile layer can't plant `x -> /` and
/// then write `x/etc/...`.
pub fn unpack(mut layer: impl Read, rootfs: &Path) -> io::Result<()> {
    let mut pending = Pending::default();
    // PAX global (`g`) records: defaults for every later entry, under its own `x` records.
    let mut global = Pending::default();
    // Total size of the `g` payloads, capped so repeated global headers can't grow `global`
    // (cloned for every entry) without bound.
    let mut global_size = 0;
    // Paths (and their ancestors) this layer created. Whiteouts and opaque markers only hide
    // lower layers, never the layer's own entries, whatever order the tar lists them in.
    let mut written = HashSet::new();
    // Directory modes and mtimes are applied last, so a read-only directory can still be
    // filled and adding its children doesn't move the mtime again.
    let mut dirs = Vec::new();
    // Lower layers' directories made writable for this layer, with the modes to put back.
    let mut unlocked = Vec::new();

    loop {
        let mut block = [0u8; BLOCK as usize];
        layer.read_exact(&mut block)?;
        if block.iter().all(|&b| b == 0) {
            break; // End-of-archive marker.
        }
        let header = Header::parse(&block)?;
        match header.kind {
            b'x' => pending.parse_pax(&read_meta(&mut layer, header.size)?)?,
            b'L' => pending.path = Some(text(&read_meta(&mut layer, header.size)?)?),
            b'K' => pending.link = Some(text(&read_meta(&mut layer, header.size)?)?),
            b'g' => {
                global_size += header.size;
                if global_size > MAX_META {
                    return Err(invalid("global PAX headers too large"));
                }
                global.parse_pax(&read_meta(&mut layer, header.size)?)?;
            }
            _ => {
                let pending = mem::take(&mut pending).or(&global);
                let size = pending.size.unwrap_or(header.size);
                let path = pending.path.unwrap_or(header.path);
                let link = pending.link.unwrap_or(header.link);

                let consumed = match Entry::classify(&path).map_err(invalid)? {
                    Entry::Ignore => 0,
                    Entry::Whiteout(rel) => {
                        if !written.contains(&rel) {
                            let dest = safe_dest(rootfs, &rel)?;
                            unlock(rootfs, parent(&rel), &mut unlocked)?;
                            remove_all(&dest)?;
                        }
                        0
                    }
                    Entry::Opaque(rel) => {
                        no_symlinks(rootfs, &rel)?;
                        unlock(rootfs, &rel, &mut unlocked)?;
                        clear_lower(&rootfs.join(&rel), &rel, &written)?;
                        0
                    }
                    Entry::Extract(rel) => {
                        let item = Item {
                            kind: header.kind,
                            mode: header.mode,
                            mtime: time(pending.mtime.unwrap_or(header.mtime))?,
                            uid: id(pending.uid.unwrap_or(header.uid))?,
                            gid: id(pending.gid.unwrap_or(header.gid))?,
                            rdev: makedev(header.dev_major, header.dev_minor)?,
                            size,
                            link: &link,
                            xattrs: &pending.xattrs,
                        };
                        unlock(rootfs, parent(&rel), &mut unlocked)?;
                        let consumed = extract(&mut layer, rootfs, &rel, item, &mut dirs)?;
                        written.extend(rel.ancestors().map(Path::to_path_buf));
                        consumed
                    }
                };
                skip(&mut layer, size - consumed + padding(size))?;
            }
        }
    }

    // A directory this layer lists gets the layer's mode below, not the lower one back.
    unlocked.retain(|(path, _)| !dirs.iter().any(|(dir, ..)| dir == path));
    for (dir, mode, mtime) in dirs {
        // Time first: a mode like 0o000 would stop us opening the directory.
        File::open(&dir)?.set_modified(mtime)?;
        fs::set_permissions(dir, fs::Permissions::from_mode(mode))?;
    }
    // Deepest first: a restored parent without u+x would stop us reaching its children.
    for (dir, mode) in unlocked.into_iter().rev() {
        // Skip what this layer removed or replaced since unlocking it.
        if fs::symlink_metadata(&dir).is_ok_and(|m| m.is_dir()) {
            fs::set_permissions(dir, fs::Permissions::from_mode(mode))?;
        }
    }
    Ok(())
}

/// `rel`'s parent, or the empty path (the rootfs itself) for a top-level entry.
fn parent(rel: &Path) -> &Path {
    rel.parent().unwrap_or(Path::new(""))
}

/// The fields of a 512-byte tar header that unpacking uses.
struct Header {
    path: String,
    link: String,
    mode: u32,
    uid: u64,
    gid: u64,
    size: u64,
    mtime: u64,
    kind: u8,
    dev_major: u64,
    dev_minor: u64,
}

impl Header {
    fn parse(b: &[u8; BLOCK as usize]) -> io::Result<Self> {
        // The checksum is the byte sum of the header with its own field read as spaces.
        let sum: u64 = b
            .iter()
            .enumerate()
            .map(|(i, &x)| {
                if (148..156).contains(&i) {
                    32
                } else {
                    u64::from(x)
                }
            })
            .sum();
        if number(&b[148..156])? != sum {
            return Err(invalid("tar header checksum mismatch"));
        }
        let mut path = text(&b[..100])?;
        // POSIX ustar splits long names into prefix + name. GNU tar's magic ("ustar  ") uses
        // those bytes for other things.
        if &b[257..263] == b"ustar\0" {
            let prefix = text(&b[345..500])?;
            if !prefix.is_empty() {
                path = format!("{prefix}/{path}");
            }
        }
        let kind = b[156];
        // Only device entries are read: other writers may leave these fields blank or junk.
        let (dev_major, dev_minor) = if matches!(kind, b'3' | b'4') {
            (number(&b[329..337])?, number(&b[337..345])?)
        } else {
            (0, 0)
        };
        Ok(Header {
            path,
            link: text(&b[157..257])?,
            mode: (number(&b[100..108])? & 0o7777) as u32,
            uid: number(&b[108..116])?,
            gid: number(&b[116..124])?,
            size: number(&b[124..136])?,
            mtime: number(&b[136..148])?,
            kind,
            dev_major,
            dev_minor,
        })
    }
}

/// Values from PAX (`x`, `g`) or GNU (`L`, `K`) headers that override an entry's header.
#[derive(Clone, Default)]
struct Pending {
    path: Option<String>,
    link: Option<String>,
    size: Option<u64>,
    mtime: Option<u64>,
    uid: Option<u64>,
    gid: Option<u64>,
    /// Extended attributes as (name, raw value), in archive order.
    xattrs: Vec<(String, Vec<u8>)>,
}

impl Pending {
    /// This entry's overrides, with `global`'s filling the fields it doesn't set (POSIX pax:
    /// `g` records apply to every later entry, `x` records win for their own entry). Global
    /// xattrs come first, so an entry's own value for the same name is set last and wins.
    fn or(self, global: &Pending) -> Pending {
        Pending {
            path: self.path.or_else(|| global.path.clone()),
            link: self.link.or_else(|| global.link.clone()),
            size: self.size.or(global.size),
            mtime: self.mtime.or(global.mtime),
            uid: self.uid.or(global.uid),
            gid: self.gid.or(global.gid),
            xattrs: global.xattrs.iter().cloned().chain(self.xattrs).collect(),
        }
    }

    /// Parses PAX records, each `"<len> <key>=<value>\n"` where `<len>` counts the whole record.
    fn parse_pax(&mut self, mut data: &[u8]) -> io::Result<()> {
        let bad = || invalid("malformed PAX header");
        while !data.is_empty() {
            let space = data.iter().position(|&b| b == b' ').ok_or_else(bad)?;
            let len = std::str::from_utf8(&data[..space])
                .ok()
                .and_then(|s| s.parse::<usize>().ok())
                .filter(|&len| len > space && len <= data.len())
                .ok_or_else(bad)?;
            let record = data[space + 1..len].strip_suffix(b"\n").ok_or_else(bad)?;
            let eq = record.iter().position(|&b| b == b'=').ok_or_else(bad)?;
            let value = || String::from_utf8(record[eq + 1..].to_vec()).map_err(|_| bad());
            match &record[..eq] {
                b"path" => self.path = Some(value()?),
                b"linkpath" => self.link = Some(value()?),
                b"size" => self.size = Some(value()?.parse().map_err(|_| bad())?),
                b"uid" => self.uid = Some(value()?.parse().map_err(|_| bad())?),
                b"gid" => self.gid = Some(value()?.parse().map_err(|_| bad())?),
                // "<secs>[.<frac>]": the fraction is dropped, and a pre-1970 (negative) time
                // falls back to the header's field.
                b"mtime" => self.mtime = value()?.split('.').next().and_then(|s| s.parse().ok()),
                // Go's archive/tar (and so Docker) and GNU tar write xattrs this way. The value
                // is raw bytes: `security.capability` is a binary struct, not text.
                key if key.starts_with(b"SCHILY.xattr.") => {
                    let name = std::str::from_utf8(&key[13..]).map_err(|_| bad())?;
                    self.xattrs
                        .push((name.to_owned(), record[eq + 1..].to_vec()));
                }
                _ => {}
            }
            data = &data[len..];
        }
        Ok(())
    }
}

/// What `extract` needs from a header, after PAX overrides.
struct Item<'a> {
    kind: u8,
    mode: u32,
    mtime: SystemTime,
    uid: u32,
    gid: u32,
    /// Device number, for character and block device entries.
    rdev: u64,
    size: u64,
    link: &'a str,
    xattrs: &'a [(String, Vec<u8>)],
}

/// Creates one entry at `rootfs/rel`, replacing whatever a lower layer left there (but
/// merging into an existing directory). Returns how many data bytes it read.
fn extract(
    layer: &mut impl Read,
    rootfs: &Path,
    rel: &Path,
    item: Item,
    dirs: &mut Vec<(PathBuf, u32, SystemTime)>,
) -> io::Result<u64> {
    let is_dir = item.kind == b'5';
    if rel.as_os_str().is_empty() {
        // The layer's `./` entry: the rootfs itself, which we don't touch.
        return if is_dir {
            Ok(0)
        } else {
            Err(invalid("non-directory entry for the rootfs itself"))
        };
    }
    // Other types (GNU sparse 'S', volume labels 'V', ...) aren't written by image builders.
    if !matches!(
        item.kind,
        b'0' | b'\0' | b'7' | b'1' | b'2' | b'3' | b'4' | b'5' | b'6'
    ) {
        return Ok(0);
    }

    let dest = safe_dest(rootfs, rel)?;
    if let Some(parent) = dest.parent() {
        // Tar entries may omit parent directories. No ancestor is a symlink (`safe_dest`).
        fs::create_dir_all(parent)?;
    }
    let existing_dir = fs::symlink_metadata(&dest).is_ok_and(|m| m.is_dir());
    if !(is_dir && existing_dir) {
        // Remove first: `File::create` on a planted symlink would write through it.
        remove_all(&dest)?;
    }

    match item.kind {
        b'5' => {
            if !existing_dir {
                fs::create_dir(&dest)?;
            }
            // Before the deferred chmod: chown clears setuid/setgid bits.
            owned(lchown(&dest, Some(item.uid), Some(item.gid)))?;
            // Before the chmod too: a 0o555 dir would refuse us `user.*` xattrs.
            set_xattrs(&dest, item.xattrs)?;
            dirs.push((dest, item.mode, item.mtime));
            Ok(0)
        }
        b'2' => {
            symlink(item.link, &dest)?;
            owned(lchown(&dest, Some(item.uid), Some(item.gid)))?;
            set_xattrs(&dest, item.xattrs)?;
            set_mtime(&dest, item.mtime)?;
            Ok(0)
        }
        b'3' | b'4' | b'6' => {
            if !make_node(&dest, item.kind, item.rdev)? {
                return Ok(0);
            }
            // Same order as files: chown clears setuid bits and `security.capability`.
            owned(lchown(&dest, Some(item.uid), Some(item.gid)))?;
            set_xattrs(&dest, item.xattrs)?;
            fs::set_permissions(&dest, fs::Permissions::from_mode(item.mode))?;
            // Not `File::set_modified`: opening a FIFO blocks, and opening a device may act.
            set_mtime(&dest, item.mtime)?;
            Ok(0)
        }
        b'1' => match Entry::classify(item.link).map_err(invalid)? {
            Entry::Extract(target) if !target.as_os_str().is_empty() => {
                fs::hard_link(safe_dest(rootfs, &target)?, &dest).map(|()| 0)
            }
            _ => Err(invalid(format!("bad hard link target {:?}", item.link))),
        },
        _ => {
            let mut file = File::create(&dest)?;
            if io::copy(&mut layer.take(item.size), &mut file)? != item.size {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            // Before chmod: chown clears setuid/setgid bits.
            owned(fchown(&file, Some(item.uid), Some(item.gid)))?;
            // After chown, which also clears `security.capability`.
            set_xattrs(&dest, item.xattrs)?;
            file.set_permissions(fs::Permissions::from_mode(item.mode))?;
            file.set_modified(item.mtime)?;
            Ok(item.size)
        }
    }
}

/// Sets the mtime of `path` itself without opening it, leaving its atime alone. std's
/// `set_modified` needs an open file, and opening a symlink follows it (and a FIFO blocks), so
/// this calls `utimensat` directly.
fn set_mtime(path: &Path, mtime: SystemTime) -> io::Result<()> {
    use std::ffi::{c_char, c_int, c_long, CString};
    use std::os::unix::ffi::OsStrExt;

    /// `struct timespec`: `time_t` and the nanoseconds are both `long` on Linux glibc.
    #[repr(C)]
    struct Timespec {
        sec: c_long,
        nsec: c_long,
    }
    extern "C" {
        fn utimensat(
            dirfd: c_int,
            path: *const c_char,
            times: *const Timespec,
            flags: c_int,
        ) -> c_int;
    }
    const AT_FDCWD: c_int = -100;
    const AT_SYMLINK_NOFOLLOW: c_int = 0x100;
    const UTIME_OMIT: c_long = (1 << 30) - 2;

    let since = mtime
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or_default();
    let sec = c_long::try_from(since.as_secs()).map_err(|_| invalid("tar mtime out of range"))?;
    let times = [
        Timespec {
            sec: 0,
            nsec: UTIME_OMIT,
        }, // atime
        Timespec {
            sec,
            nsec: since.subsec_nanos() as c_long,
        }, // mtime, always < 1e9
    ];
    let path = CString::new(path.as_os_str().as_bytes()).map_err(|_| invalid("NUL in path"))?;
    // SAFETY: `path` is NUL-terminated and `times` holds the two timespecs utimensat reads;
    // both outlive the call, and AT_SYMLINK_NOFOLLOW keeps it from touching the target.
    let ret = unsafe { utimensat(AT_FDCWD, path.as_ptr(), times.as_ptr(), AT_SYMLINK_NOFOLLOW) };
    if ret != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Creates a character device ('3'), block device ('4') or FIFO ('6') at `path`. Returns
/// false, having created nothing, when the kernel refuses a device node (EPERM: no CAP_MKNOD,
/// as without root or in a user namespace); FIFOs need no privilege, so any error is returned.
fn make_node(path: &Path, kind: u8, rdev: u64) -> io::Result<bool> {
    use std::ffi::{c_char, c_int, CString};
    use std::os::unix::ffi::OsStrExt;

    // `mode_t` is u32 and `dev_t` u64 on Linux (glibc and musl). glibc exports `mknod` as a
    // symbol since 2.33; older versions only had it as an inline wrapper.
    extern "C" {
        fn mknod(path: *const c_char, mode: u32, dev: u64) -> c_int;
    }
    const S_IFCHR: u32 = 0o020000;
    const S_IFBLK: u32 = 0o060000;
    const S_IFIFO: u32 = 0o010000;
    const EPERM: i32 = 1;

    let file_type = match kind {
        b'3' => S_IFCHR,
        b'4' => S_IFBLK,
        _ => S_IFIFO,
    };
    let c_path = CString::new(path.as_os_str().as_bytes()).map_err(|_| invalid("NUL in path"))?;
    // Owner-only until the caller's chmod, so nobody else can open it in between.
    // SAFETY: `c_path` is NUL-terminated and outlives the call, which only reads it.
    if unsafe { mknod(c_path.as_ptr(), file_type | 0o600, rdev) } == 0 {
        return Ok(true);
    }
    let err = io::Error::last_os_error();
    if kind != b'6' && err.raw_os_error() == Some(EPERM) {
        return Ok(false);
    }
    Err(io::Error::new(
        err.kind(),
        format!("mknod {}: {err}", path.display()),
    ))
}

/// Linux's `dev_t` encoding (glibc's `makedev`): the low 12 bits of the major and low 8 of
/// the minor sit where 16-bit device numbers had them, and the higher bits go above.
fn makedev(major: u64, minor: u64) -> io::Result<u64> {
    let bad = || invalid("tar device number out of range");
    let major = u64::from(u32::try_from(major).map_err(|_| bad())?);
    let minor = u64::from(u32::try_from(minor).map_err(|_| bad())?);
    Ok(((major & 0xffff_f000) << 32)
        | ((major & 0xfff) << 8)
        | ((minor & 0xffff_ff00) << 12)
        | (minor & 0xff))
}

/// Sets each extended attribute on `path` itself (not a symlink's target). One the kernel
/// won't let us set (EPERM: `security.*`/`trusted.*` without the capability, `user.*` on a
/// symlink) or the filesystem doesn't support (EOPNOTSUPP) is skipped, like a chown we may not
/// make. Any other error, such as a malformed `security.capability` value, is returned.
fn set_xattrs(path: &Path, xattrs: &[(String, Vec<u8>)]) -> io::Result<()> {
    use std::ffi::{c_char, c_int, c_void, CString};
    use std::os::unix::ffi::OsStrExt;

    extern "C" {
        fn lsetxattr(
            path: *const c_char,
            name: *const c_char,
            value: *const c_void,
            size: usize,
            flags: c_int,
        ) -> c_int;
    }
    const EPERM: i32 = 1;
    const EOPNOTSUPP: i32 = 95;

    if xattrs.is_empty() {
        return Ok(());
    }
    let c_path = CString::new(path.as_os_str().as_bytes()).map_err(|_| invalid("NUL in path"))?;
    for (name, value) in xattrs {
        let c_name = CString::new(name.as_str()).map_err(|_| invalid("NUL in xattr name"))?;
        // SAFETY: both strings are NUL-terminated and `value` is valid for `value.len()` bytes;
        // all three outlive the call, which only reads them.
        let ret = unsafe {
            lsetxattr(
                c_path.as_ptr(),
                c_name.as_ptr(),
                value.as_ptr().cast(),
                value.len(),
                0,
            )
        };
        if ret != 0 {
            let err = io::Error::last_os_error();
            if !matches!(err.raw_os_error(), Some(EPERM | EOPNOTSUPP)) {
                return Err(io::Error::new(
                    err.kind(),
                    format!("set xattr {name} on {}: {err}", path.display()),
                ));
            }
        }
    }
    Ok(())
}

/// Treats a chown we aren't allowed to make as done, like `tar` without root: EPERM when we
/// lack CAP_CHOWN, EINVAL for an id our user namespace doesn't map. The entry then keeps the
/// unpacking user as owner. Any other error is returned.
fn owned(chown: io::Result<()>) -> io::Result<()> {
    const EPERM: i32 = 1;
    const EINVAL: i32 = 22;
    match chown {
        Err(e) if matches!(e.raw_os_error(), Some(EPERM | EINVAL)) => Ok(()),
        result => result,
    }
}

/// `rootfs/rel`, after checking that no existing ancestor of it inside the rootfs is a symlink.
fn safe_dest(rootfs: &Path, rel: &Path) -> io::Result<PathBuf> {
    no_symlinks(rootfs, rel.parent().unwrap_or(Path::new("")))?;
    Ok(rootfs.join(rel))
}

/// Errors if `rootfs/rel` or any of its ancestors below the rootfs is an existing symlink.
fn no_symlinks(rootfs: &Path, rel: &Path) -> io::Result<()> {
    let mut path = rootfs.to_path_buf();
    for component in rel.components() {
        path.push(component);
        match fs::symlink_metadata(&path) {
            Ok(m) if m.file_type().is_symlink() => {
                return Err(invalid(format!(
                    "refusing to write through symlink {}",
                    path.display()
                )))
            }
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Makes every existing directory from `rootfs/rel`'s first component down to `rootfs/rel`
/// writable and searchable for us, recording each changed mode in `unlocked` so it can be put
/// back. Without root, a lower layer's read-only directory (`/proc` and `/sys` are 0o555 in
/// most images) would otherwise refuse this layer's changes inside it. Root needs none of it.
fn unlock(rootfs: &Path, rel: &Path, unlocked: &mut Vec<(PathBuf, u32)>) -> io::Result<()> {
    let mut path = rootfs.to_path_buf();
    for component in rel.components() {
        path.push(component);
        let mode = match fs::symlink_metadata(&path) {
            Ok(m) if m.is_dir() => m.mode() & 0o7777,
            // Missing (to be created) or not a directory (to be replaced): nothing below exists.
            Ok(_) => return Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e),
        };
        if mode & 0o700 != 0o700 {
            fs::set_permissions(&path, fs::Permissions::from_mode(mode | 0o700))?;
            unlocked.push((path.clone(), mode));
        }
    }
    Ok(())
}

/// Removes a file, symlink or whole directory tree; a missing path is fine. Directories in the
/// tree are made writable first, since without root a read-only one keeps its children.
fn remove_all(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(m) if m.is_dir() => {
            if m.mode() & 0o700 != 0o700 {
                fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
            }
            for child in fs::read_dir(path)? {
                remove_all(&child?.path())?;
            }
            fs::remove_dir(path)
        }
        Ok(_) => fs::remove_file(path),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

/// Opaque directory: removes everything under `dir` that this layer didn't write.
fn clear_lower(dir: &Path, rel: &Path, written: &HashSet<PathBuf>) -> io::Result<()> {
    let children = match fs::read_dir(dir) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        children => children?,
    };
    for child in children {
        let child = child?;
        let child_rel = rel.join(child.file_name());
        if !written.contains(&child_rel) {
            remove_all(&child.path())?;
        } else if child.file_type()?.is_dir() {
            // Kept because this layer wrote into it, but lower content inside still goes.
            clear_lower(&child.path(), &child_rel, written)?;
        }
    }
    Ok(())
}

/// Reads a metadata payload (PAX records or a GNU long name) and its padding.
fn read_meta(layer: &mut impl Read, size: u64) -> io::Result<Vec<u8>> {
    if size > MAX_META {
        return Err(invalid("tar metadata entry too large"));
    }
    let mut data = vec![0; size as usize];
    layer.read_exact(&mut data)?;
    skip(layer, padding(size))?;
    Ok(data)
}

fn skip(layer: &mut impl Read, n: u64) -> io::Result<()> {
    if io::copy(&mut layer.take(n), &mut io::sink())? != n {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    Ok(())
}

/// Seconds since the epoch as a `SystemTime`, refusing values it can't represent.
fn time(secs: u64) -> io::Result<SystemTime> {
    SystemTime::UNIX_EPOCH
        .checked_add(Duration::from_secs(secs))
        .ok_or_else(|| invalid("tar mtime out of range"))
}

/// A tar uid or gid, refusing values that don't fit Linux's 32-bit ids.
fn id(n: u64) -> io::Result<u32> {
    u32::try_from(n).map_err(|_| invalid("tar uid/gid out of range"))
}

/// Tar pads every entry's data to a whole number of 512-byte blocks.
fn padding(size: u64) -> u64 {
    (BLOCK - size % BLOCK) % BLOCK
}

/// A NUL-terminated header string. Non-UTF-8 names are rejected: `Entry::classify` takes &str.
fn text(field: &[u8]) -> io::Result<String> {
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    String::from_utf8(field[..end].to_vec()).map_err(|_| invalid("non-UTF-8 name in layer"))
}

/// A numeric header field: octal text, or GNU base-256 (high bit set) for large values.
fn number(field: &[u8]) -> io::Result<u64> {
    let bad = || invalid("bad number in tar header");
    if field[0] & 0x80 != 0 {
        return field[1..]
            .iter()
            .try_fold(u64::from(field[0] & 0x7f), |n, &b| {
                n.checked_mul(256)
                    .and_then(|n| n.checked_add(u64::from(b)))
                    .ok_or_else(bad)
            });
    }
    let digits = std::str::from_utf8(field).map_err(|_| bad())?;
    let digits = digits.trim_matches(|c| c == '\0' || c == ' ');
    if digits.is_empty() {
        return Ok(0);
    }
    u64::from_str_radix(digits, 8).map_err(|_| bad())
}

fn invalid(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.into())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::os::unix::fs::MetadataExt;

    /// A tar archive built in memory, in the ustar format `tar` and Docker write.
    #[derive(Default)]
    pub(crate) struct Tar {
        bytes: Vec<u8>,
        owner: (u32, u32),
        device: (u32, u32),
    }

    impl Tar {
        /// Sets the uid and gid written into the headers of the entries that follow.
        pub(crate) fn owner(mut self, uid: u32, gid: u32) -> Self {
            self.owner = (uid, gid);
            self
        }
        /// Sets the device major and minor written into the headers of the entries that follow.
        pub(crate) fn device(mut self, major: u32, minor: u32) -> Self {
            self.device = (major, minor);
            self
        }
        pub(crate) fn entry(
            self,
            path: &str,
            kind: u8,
            data: &[u8],
            link: &str,
            mode: u32,
        ) -> Self {
            self.entry_at(path, kind, data, link, mode, 0)
        }
        /// Like `entry`, with an mtime in seconds since the epoch.
        pub(crate) fn entry_at(
            mut self,
            path: &str,
            kind: u8,
            data: &[u8],
            link: &str,
            mode: u32,
            mtime: u64,
        ) -> Self {
            let mut h = [0u8; BLOCK as usize];
            h[..path.len()].copy_from_slice(path.as_bytes());
            h[100..108].copy_from_slice(format!("{mode:07o}\0").as_bytes());
            let (uid, gid) = self.owner;
            h[108..116].copy_from_slice(format!("{uid:07o}\0").as_bytes());
            h[116..124].copy_from_slice(format!("{gid:07o}\0").as_bytes());
            h[124..136].copy_from_slice(format!("{:011o}\0", data.len()).as_bytes());
            h[136..148].copy_from_slice(format!("{mtime:011o}\0").as_bytes());
            h[156] = kind;
            h[157..157 + link.len()].copy_from_slice(link.as_bytes());
            h[257..265].copy_from_slice(b"ustar\x0000");
            let (major, minor) = self.device;
            h[329..337].copy_from_slice(format!("{major:07o}\0").as_bytes());
            h[337..345].copy_from_slice(format!("{minor:07o}\0").as_bytes());
            let sum: u32 = h.iter().map(|&b| u32::from(b)).sum::<u32>() + 8 * 32;
            h[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
            self.bytes.extend_from_slice(&h);
            self.bytes.extend_from_slice(data);
            let padded = self.bytes.len() + padding(data.len() as u64) as usize;
            self.bytes.resize(padded, 0);
            self
        }
        pub(crate) fn dir(self, path: &str) -> Self {
            self.entry(path, b'5', b"", "", 0o755)
        }
        pub(crate) fn file(self, path: &str, data: &str) -> Self {
            self.entry(path, b'0', data.as_bytes(), "", 0o644)
        }
        pub(crate) fn bytes(mut self) -> Vec<u8> {
            let end = self.bytes.len() + 2 * BLOCK as usize;
            self.bytes.resize(end, 0);
            self.bytes
        }
    }

    /// A scratch directory under the system temp dir, removed on drop.
    pub(crate) struct TempDir(pub(crate) PathBuf);

    impl TempDir {
        pub(crate) fn new(name: &str) -> Self {
            let dir = std::env::temp_dir()
                .join(format!("rcontainer-unpack-{name}-{}", std::process::id()));
            let _ = remove_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            TempDir(dir)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            // Not `remove_dir_all`, which can't empty the read-only dirs tests leave.
            let _ = remove_all(&self.0);
        }
    }

    fn read(path: PathBuf) -> String {
        fs::read_to_string(path).unwrap()
    }

    #[test]
    fn unpacks_a_tar_gz_made_by_another_tool() {
        // `cargo package` output: GNU tar headers, gzip'd by flate2.
        let gz = include_bytes!("../testdata/fixture-0.1.0.tar.gz");
        let tmp = TempDir::new("targz");
        let tar = crate::gzip::gunzip(&gz[..]).unwrap();
        unpack(tar.as_slice(), &tmp.0).unwrap();
        let lib = read(tmp.0.join("fixture-0.1.0/src/lib.rs"));
        assert!(lib.contains("Pack my box with five dozen liquor jugs."));
        assert!(lib.ends_with("pub const ANSWER: u32 = 42;\n"));
    }

    #[test]
    fn unpacks_files_dirs_links_and_long_names() {
        let tmp = TempDir::new("basic");
        let root = &tmp.0;
        let long = format!("opt/{}/data.txt", "d".repeat(120));
        // "143 path=<133 bytes>\n": the length prefix counts the whole record, itself included.
        let pax = format!("{} path={long}\n", long.len() + 10);
        assert_eq!(pax.len(), long.len() + 10);
        let layer = Tar::default()
            .dir("./")
            .dir("etc/")
            .file("etc/hostname", "box\n")
            .entry("bin/tool", b'0', b"#!/bin/sh\n", "", 0o750) // parent dir not listed
            .entry("etc/alias", b'2', b"", "hostname", 0o777)
            .entry("etc/hard", b'1', b"", "./etc/hostname", 0o644)
            .entry("ignored", b'x', pax.as_bytes(), "", 0o644)
            .file("short-name-replaced-by-pax", "long\n")
            .bytes();
        unpack(layer.as_slice(), root).unwrap();

        assert_eq!(read(root.join("etc/hostname")), "box\n");
        let tool = fs::metadata(root.join("bin/tool")).unwrap();
        assert_eq!(tool.mode() & 0o7777, 0o750);
        assert_eq!(
            fs::read_link(root.join("etc/alias")).unwrap(),
            Path::new("hostname")
        );
        assert_eq!(read(root.join("etc/alias")), "box\n");
        let hard = fs::metadata(root.join("etc/hard")).unwrap();
        assert_eq!(
            hard.ino(),
            fs::metadata(root.join("etc/hostname")).unwrap().ino()
        );
        assert_eq!(read(root.join(&long)), "long\n");
        assert!(!root.join("short-name-replaced-by-pax").exists());
    }

    #[test]
    fn whiteouts_and_opaque_dirs_hide_only_lower_layers() {
        let tmp = TempDir::new("whiteout");
        let root = &tmp.0;
        let lower = Tar::default()
            .file("etc/motd", "hi\n")
            .file("etc/keep", "k\n")
            .file("cache/old", "o\n")
            .file("cache/sub/old", "o\n")
            .bytes();
        unpack(lower.as_slice(), root).unwrap();

        let upper = Tar::default()
            .file("etc/.wh.motd", "")
            // Written before the opaque marker: must survive it.
            .file("cache/sub/new", "n\n")
            .file("cache/.wh..wh..opq", "")
            .file("cache/new", "n\n")
            .file(".wh.absent", "") // whiteout of something no lower layer had
            .file(".wh..wh.plnk", "")
            .bytes();
        unpack(upper.as_slice(), root).unwrap();

        assert!(!root.join("etc/motd").exists());
        assert_eq!(read(root.join("etc/keep")), "k\n");
        assert!(!root.join("cache/old").exists());
        assert!(!root.join("cache/sub/old").exists());
        assert_eq!(read(root.join("cache/sub/new")), "n\n");
        assert_eq!(read(root.join("cache/new")), "n\n");
        assert!(!root.join(".wh..wh.plnk").exists());
    }

    #[test]
    fn a_later_layer_replaces_files_dirs_and_symlinks() {
        let tmp = TempDir::new("replace");
        let root = &tmp.0;
        let lower = Tar::default()
            .file("a", "file\n")
            .file("b/inner", "x\n")
            .entry("c", b'2', b"", "a", 0o777)
            .bytes();
        unpack(lower.as_slice(), root).unwrap();
        let upper = Tar::default()
            .dir("a")
            .file("b", "now a file\n")
            .file("c", "plain\n")
            .bytes();
        unpack(upper.as_slice(), root).unwrap();

        assert!(root.join("a").is_dir());
        assert_eq!(read(root.join("b")), "now a file\n");
        assert!(!fs::symlink_metadata(root.join("c")).unwrap().is_symlink());
        assert_eq!(read(root.join("c")), "plain\n");
    }

    #[test]
    fn later_layers_change_read_only_lower_dirs() {
        let tmp = TempDir::new("readonly");
        let root = &tmp.0;
        let lower = Tar::default()
            .entry("ro/", b'5', b"", "", 0o555)
            .file("ro/old", "o\n")
            .file("ro/gone", "g\n")
            .entry("ro/sub/", b'5', b"", "", 0o555)
            .file("ro/sub/f", "f\n")
            .entry("opq/", b'5', b"", "", 0o555)
            .file("opq/old", "o\n")
            .bytes();
        unpack(lower.as_slice(), root).unwrap();

        // Without root, every one of these needs write access to a 0o555 directory.
        let upper = Tar::default()
            .file("ro/new", "n\n")
            .file("ro/old", "replaced\n")
            .file("ro/.wh.gone", "")
            .file("ro/.wh.sub", "") // a read-only tree, removed whole
            .file("opq/.wh..wh..opq", "")
            .bytes();
        unpack(upper.as_slice(), root).unwrap();

        assert_eq!(read(root.join("ro/new")), "n\n");
        assert_eq!(read(root.join("ro/old")), "replaced\n");
        assert!(!root.join("ro/gone").exists());
        assert!(!root.join("ro/sub").exists());
        assert!(!root.join("opq/old").exists());
        let mode = |p: &str| fs::metadata(root.join(p)).unwrap().mode() & 0o7777;
        assert_eq!(mode("ro"), 0o555, "the lower layer's mode is put back");
        assert_eq!(mode("opq"), 0o555);
    }

    #[test]
    fn refuses_to_write_through_symlinks() {
        let tmp = TempDir::new("escape");
        let (root, outside) = (tmp.0.join("root"), tmp.0.join("outside"));
        fs::create_dir_all(&root).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("victim"), "safe\n").unwrap();
        let link = outside.to_str().unwrap();

        for layer in [
            Tar::default()
                .entry("evil", b'2', b"", link, 0o777)
                .file("evil/pwned", "x\n"),
            Tar::default()
                .entry("evil", b'2', b"", link, 0o777)
                .file("evil/.wh.victim", ""),
            Tar::default()
                .entry("evil", b'2', b"", link, 0o777)
                .file("evil/.wh..wh..opq", ""),
            Tar::default().file("../pwned", "x\n"),
            Tar::default().entry("h", b'1', b"", "../outside/victim", 0o644),
        ] {
            let _ = fs::remove_file(root.join("evil"));
            assert!(unpack(layer.bytes().as_slice(), &root).is_err());
        }
        assert_eq!(read(outside.join("victim")), "safe\n");
        assert_eq!(fs::read_dir(&outside).unwrap().count(), 1);
    }

    #[test]
    fn rejects_corrupt_and_truncated_archives() {
        let tmp = TempDir::new("corrupt");
        let mut bad_sum = Tar::default().file("f", "data\n").bytes();
        bad_sum[0] = b'g'; // the name changes but the checksum doesn't
        assert!(unpack(bad_sum.as_slice(), &tmp.0).is_err());

        let whole = Tar::default().file("f", "data\n").bytes();
        assert!(unpack(&whole[..BLOCK as usize + 2], &tmp.0).is_err());
        assert!(unpack(&whole[..BLOCK as usize * 2], &tmp.0).is_err()); // no end marker
    }

    #[test]
    fn restores_file_and_directory_mtimes() {
        let tmp = TempDir::new("mtime");
        let root = &tmp.0;
        let layer = Tar::default()
            .entry_at("srv/", b'5', b"", "", 0o555, 1_000)
            // Written after its (read-only) parent dir, which must keep its own mtime.
            .entry_at("srv/app.py", b'0', b"print(1)\n", "", 0o644, 2_000)
            .entry("pax", b'x', b"16 mtime=3000.5\n", "", 0o644)
            .entry_at("srv/data", b'0', b"x", "", 0o644, 4_000)
            .entry_at("srv/link", b'2', b"", "app.py", 0o777, 5_000)
            .entry_at("srv/dangling", b'2', b"", "missing", 0o777, 6_000)
            .bytes();
        unpack(layer.as_slice(), root).unwrap();

        let mtime = |p: &str| fs::symlink_metadata(root.join(p)).unwrap().mtime();
        assert_eq!(mtime("srv"), 1_000);
        assert_eq!(
            mtime("srv/app.py"),
            2_000,
            "the symlink's time isn't followed"
        );
        assert_eq!(mtime("srv/data"), 3_000, "PAX mtime overrides the header");
        assert_eq!(mtime("srv/link"), 5_000);
        assert_eq!(mtime("srv/dangling"), 6_000);
        assert_eq!(
            fs::metadata(root.join("srv")).unwrap().mode() & 0o7777,
            0o555
        );

        assert!(time(u64::MAX).is_err());
    }

    #[test]
    fn global_pax_records_apply_to_every_later_entry() {
        let tmp = TempDir::new("pax-global");
        let root = &tmp.0;
        let layer = Tar::default()
            .entry_at("early", b'0', b"x", "", 0o644, 1_000) // before any `g`: untouched
            // `git archive` writes a `comment` like this one; unknown keys are ignored.
            .entry(
                "g",
                b'g',
                &pax(&[("comment", b"abc"), ("mtime", b"2000")]),
                "",
                0,
            )
            .entry_at("a", b'0', b"x", "", 0o644, 9_000)
            .entry_at("d/", b'5', b"", "", 0o755, 9_000)
            .entry("x", b'x', &pax(&[("mtime", b"3000")]), "", 0)
            .entry_at("own", b'0', b"x", "", 0o644, 9_000) // `x` beats `g`
            .entry_at("b", b'0', b"x", "", 0o644, 9_000) // and only for its own entry
            .entry("g", b'g', &pax(&[("mtime", b"4000")]), "", 0)
            .entry_at("c", b'0', b"x", "", 0o644, 9_000) // a later `g` replaces the value
            .bytes();
        unpack(layer.as_slice(), root).unwrap();

        let mtime = |p: &str| fs::symlink_metadata(root.join(p)).unwrap().mtime();
        assert_eq!(mtime("early"), 1_000);
        assert_eq!(mtime("a"), 2_000);
        assert_eq!(mtime("d"), 2_000);
        assert_eq!(mtime("own"), 3_000);
        assert_eq!(mtime("b"), 2_000);
        assert_eq!(mtime("c"), 4_000);

        // Each `g` fits in MAX_META, but together they don't.
        let half = pax(&[("comment", &vec![b'c'; MAX_META as usize / 2])]);
        let too_much = Tar::default()
            .entry("g", b'g', &half, "", 0)
            .entry("g", b'g', &half, "", 0)
            .file("f", "x\n")
            .bytes();
        let err = unpack(too_much.as_slice(), &root.join("too-much")).unwrap_err();
        assert!(err.to_string().contains("global PAX"), "{err}");
    }

    #[test]
    fn restores_owners_it_is_allowed_to_and_keeps_setuid_bits() {
        let tmp = TempDir::new("owner");
        let root = &tmp.0;
        let me = fs::metadata(root).unwrap();
        let (uid, gid) = (me.uid(), me.gid());
        let owner = |p: &str| {
            let m = fs::symlink_metadata(root.join(p)).unwrap();
            (m.uid(), m.gid())
        };

        // Our own ids: chown is allowed without root, and must run before the chmod, since
        // chown clears setuid bits.
        let layer = Tar::default()
            .owner(uid, gid)
            .entry("mine/", b'5', b"", "", 0o755)
            .entry("mine/su", b'0', b"#!/bin/sh\n", "", 0o4755)
            .entry("mine/link", b'2', b"", "su", 0o777)
            .bytes();
        unpack(layer.as_slice(), root).unwrap();
        assert_eq!(owner("mine/su"), (uid, gid));
        let su = fs::metadata(root.join("mine/su")).unwrap();
        assert_eq!(su.mode() & 0o7777, 0o4755);

        // Someone else's ids: only root may give them away. Without root the layer still
        // unpacks and we keep ownership, like `tar` does.
        let layer = Tar::default()
            .owner(4242, 4242)
            .dir("theirs/")
            .entry("pax", b'x', b"13 uid=43430\n13 gid=43431\n", "", 0o644)
            .file("theirs/data", "x\n")
            .entry("theirs/link", b'2', b"", "data", 0o777)
            .bytes();
        unpack(layer.as_slice(), root).unwrap();
        let expect = |ids| if uid == 0 { ids } else { (uid, gid) };
        assert_eq!(owner("theirs"), expect((4242, 4242)));
        assert_eq!(owner("theirs/data"), expect((43430, 43431)), "PAX wins");
        assert_eq!(owner("theirs/link"), expect((4242, 4242)));

        let too_big = Tar::default()
            .entry("pax", b'x', b"18 uid=4294967296\n", "", 0o644)
            .file("big", "x\n")
            .bytes();
        assert!(unpack(too_big.as_slice(), root).is_err());
    }

    #[test]
    fn makes_fifos_and_the_device_nodes_it_is_allowed_to() {
        use std::os::unix::fs::FileTypeExt;
        let tmp = TempDir::new("special");
        let root = &tmp.0;
        let me = fs::metadata(root).unwrap();
        let layer = Tar::default()
            .owner(me.uid(), me.gid())
            .entry_at("run/pipe", b'6', b"", "", 0o620, 7_000)
            .device(1, 3)
            .entry("dev/null", b'3', b"", "", 0o666)
            .device(7, 0)
            .entry("dev/loop0", b'4', b"", "", 0o660)
            .bytes();
        unpack(layer.as_slice(), root).unwrap();

        // FIFOs need no privilege. Its mtime is set without opening it (which would block).
        let pipe = fs::symlink_metadata(root.join("run/pipe")).unwrap();
        assert!(pipe.file_type().is_fifo());
        assert_eq!(pipe.mode() & 0o7777, 0o620);
        assert_eq!(pipe.mtime(), 7_000);
        assert_eq!((pipe.uid(), pipe.gid()), (me.uid(), me.gid()));

        // Device nodes need CAP_MKNOD: made with the right numbers when we have it, skipped
        // (not an error) when we don't.
        let null = fs::metadata("/dev/null").unwrap().rdev();
        for (path, rdev, is_kind) in [
            (
                "dev/null",
                null,
                FileTypeExt::is_char_device as fn(&_) -> bool,
            ),
            (
                "dev/loop0",
                makedev(7, 0).unwrap(),
                FileTypeExt::is_block_device,
            ),
        ] {
            match fs::symlink_metadata(root.join(path)) {
                Ok(m) => {
                    assert!(is_kind(&m.file_type()), "{path}");
                    assert_eq!(m.rdev(), rdev, "{path}");
                }
                Err(e) => assert_eq!(e.kind(), io::ErrorKind::NotFound, "{path}"),
            }
        }

        // The encoding agrees with the kernel's own /dev/null (1, 3), even without root.
        assert_eq!(makedev(1, 3).unwrap(), null);
        assert_eq!(makedev(0x1234, 0x5_6789).unwrap(), 0x1000_5672_3489);
        assert!(makedev(1 << 32, 0).is_err());
    }

    /// PAX records `"<len> <key>=<value>\n"`, where `<len>` counts the record's own digits.
    fn pax(records: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        for (key, value) in records {
            let body = key.len() + value.len() + 3; // ' ', '=' and '\n'
            let mut len = body + 1;
            while len != body + len.to_string().len() {
                len = body + len.to_string().len();
            }
            out.extend_from_slice(format!("{len} {key}=").as_bytes());
            out.extend_from_slice(value);
            out.push(b'\n');
        }
        out
    }

    /// The value of xattr `name` on `path` itself, or None if it isn't set (or unsupported).
    fn xattr(path: &Path, name: &str) -> Option<Vec<u8>> {
        use std::ffi::{c_char, c_void, CString};
        use std::os::unix::ffi::OsStrExt;
        extern "C" {
            fn lgetxattr(
                path: *const c_char,
                name: *const c_char,
                value: *mut c_void,
                size: usize,
            ) -> isize;
        }
        let path = CString::new(path.as_os_str().as_bytes()).unwrap();
        let name = CString::new(name).unwrap();
        let mut buf = vec![0u8; 256];
        // SAFETY: NUL-terminated strings and a buffer valid for `buf.len()` bytes, all live.
        let n = unsafe { lgetxattr(path.as_ptr(), name.as_ptr(), buf.as_mut_ptr().cast(), 256) };
        buf.truncate(usize::try_from(n).ok()?);
        Some(buf)
    }

    #[test]
    fn restores_xattrs_it_is_allowed_to() {
        let tmp = TempDir::new("xattr");
        let root = &tmp.0;
        // Not every filesystem takes `user.*` xattrs (tmpfs only since Linux 6.6).
        let probe = root.join("probe");
        fs::write(&probe, "").unwrap();
        set_xattrs(&probe, &[("user.probe".into(), b"1".to_vec())]).unwrap();
        let supported = xattr(&probe, "user.probe").is_some();

        let binary: &[u8] = b"a=b\n\0\xff"; // '=', newline, NUL and non-UTF-8 survive
        let layer = Tar::default()
            .entry("pax", b'x', &pax(&[("SCHILY.xattr.user.dir", b"d")]), "", 0)
            .entry("ro/", b'5', b"", "", 0o555) // xattrs go on before the chmod
            .entry(
                "pax",
                b'x',
                &pax(&[
                    ("SCHILY.xattr.user.mime", binary),
                    ("SCHILY.xattr.trusted.rcontainer", b"t"), // root only
                ]),
                "",
                0,
            )
            .entry("ro/file", b'0', b"x", "", 0o444)
            // `user.*` on a symlink: refused by the kernel, skipped.
            .entry("pax", b'x', &pax(&[("SCHILY.xattr.user.l", b"l")]), "", 0)
            .entry("ro/link", b'2', b"", "file", 0o777)
            .file("ro/plain", "no xattrs\n") // pending xattrs don't leak to the next entry
            .bytes();
        unpack(layer.as_slice(), root).unwrap();

        if supported {
            assert_eq!(xattr(&root.join("ro"), "user.dir").unwrap(), b"d");
            assert_eq!(xattr(&root.join("ro/file"), "user.mime").unwrap(), binary);
            assert_eq!(xattr(&root.join("ro/plain"), "user.mime"), None);
            let root_user = fs::metadata(root).unwrap().uid() == 0;
            assert_eq!(
                xattr(&root.join("ro/file"), "trusted.rcontainer").is_some(),
                root_user
            );
        } else {
            eprintln!(
                "skipping xattr checks: {} has no user xattrs",
                root.display()
            );
        }
        assert_eq!(xattr(&root.join("ro/link"), "user.l"), None);
        assert_eq!(read(root.join("ro/file")), "x");

        assert_eq!(pax(&[("k", b"v")]), b"6 k=v\n");
        // A 10-byte record would say "10", making it 11 bytes long.
        assert_eq!(pax(&[("k", &[b'v'; 5])]), b"11 k=vvvvv\n");
        let bad_name = Tar::default()
            .entry(
                "pax",
                b'x',
                &pax(&[("SCHILY.xattr.user.a\0b", b"v")]),
                "",
                0,
            )
            .file("f", "x\n")
            .bytes();
        assert!(unpack(bad_name.as_slice(), root).is_err());
    }

    #[test]
    fn numbers_and_padding() {
        assert_eq!(number(b"0000644\0").unwrap(), 0o644);
        assert_eq!(number(b"   12 \0\0").unwrap(), 0o12);
        assert_eq!(number(b"\0\0\0\0").unwrap(), 0);
        // GNU base-256: high bit set, big-endian bytes.
        assert_eq!(number(&[0x80, 0, 0, 0, 0, 0, 0x01, 0x00]).unwrap(), 256);
        assert!(number(b"0009\0").is_err());
        assert_eq!([0, 1, 511, 512, 513].map(padding), [0, 511, 1, 0, 511]);
    }
}
