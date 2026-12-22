use std::ffi::{CStr, CString, OsStr, OsString};
use std::fs::{File, Permissions};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

pub(crate) struct Dir(File);

fn c_name(name: &OsStr) -> io::Result<CString> {
    CString::new(name.as_bytes()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "path component contains a NUL byte",
        )
    })
}

fn file_from_fd(fd: libc::c_int) -> io::Result<File> {
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` is a fresh descriptor returned by open/openat and is owned here.
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };
    Ok(File::from(owned))
}

impl Dir {
    pub(crate) fn open(path: &Path) -> io::Result<Self> {
        let c = CString::new(path.as_os_str().as_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains a NUL byte"))?;
        // SAFETY: `c` is a valid NUL-terminated path string.
        let fd = unsafe {
            libc::open(
                c.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        Ok(Self(file_from_fd(fd)?))
    }

    fn map_nofollow_error(&self, c: &CString, err: io::Error) -> io::Error {
        if err.raw_os_error() != Some(libc::ENOTDIR) && err.raw_os_error() != Some(libc::ELOOP) {
            return err;
        }
        let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
        // SAFETY: `self.0` is an open directory fd, `c` is valid, and `stat` is initialized on success.
        let rc = unsafe {
            libc::fstatat(
                self.0.as_raw_fd(),
                c.as_ptr(),
                stat.as_mut_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if rc == 0 {
            // SAFETY: fstatat succeeded above.
            let stat = unsafe { stat.assume_init() };
            if (stat.st_mode & libc::S_IFMT) == libc::S_IFLNK {
                return io::Error::from_raw_os_error(libc::ELOOP);
            }
        }
        err
    }

    pub(crate) fn open_child(&self, name: &OsStr) -> io::Result<Self> {
        let c = c_name(name)?;
        // SAFETY: `self.0` is an open directory fd and `c` is valid.
        let fd = unsafe {
            libc::openat(
                self.0.as_raw_fd(),
                c.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            let err = io::Error::last_os_error();
            return Err(self.map_nofollow_error(&c, err));
        }
        Ok(Self(file_from_fd(fd)?))
    }

    pub(crate) fn create_child(&self, name: &OsStr, mode: u32) -> io::Result<Self> {
        let c = c_name(name)?;
        // SAFETY: `self.0` is an open directory fd and `c` is valid.
        let rc = unsafe { libc::mkdirat(self.0.as_raw_fd(), c.as_ptr(), mode as libc::mode_t) };
        if rc != 0 {
            let err = io::Error::last_os_error();
            if err.kind() != io::ErrorKind::AlreadyExists {
                return Err(err);
            }
        }
        self.open_child(name)
    }

    pub(crate) fn create_child_new(&self, name: &OsStr, mode: u32) -> io::Result<Self> {
        let c = c_name(name)?;
        // SAFETY: `self.0` is an open directory fd and `c` is valid.
        let rc = unsafe { libc::mkdirat(self.0.as_raw_fd(), c.as_ptr(), mode as libc::mode_t) };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        self.open_child(name)
    }

    pub(crate) fn open_file(
        &self,
        name: &OsStr,
        flags: libc::c_int,
        mode: u32,
    ) -> io::Result<File> {
        let c = c_name(name)?;
        // SAFETY: `self.0` is an open directory fd and `c` is valid.
        let fd = unsafe {
            libc::openat(
                self.0.as_raw_fd(),
                c.as_ptr(),
                flags | libc::O_CLOEXEC | libc::O_NOFOLLOW,
                mode as libc::c_uint,
            )
        };
        if fd < 0 {
            let err = io::Error::last_os_error();
            return Err(self.map_nofollow_error(&c, err));
        }
        file_from_fd(fd)
    }

    pub(crate) fn set_mode(&self, mode: u32) -> io::Result<()> {
        self.0.set_permissions(Permissions::from_mode(mode))
    }

    pub(crate) fn metadata(&self) -> io::Result<std::fs::Metadata> {
        self.0.metadata()
    }

    pub(crate) fn rename_child(&self, from: &OsStr, to: &OsStr) -> io::Result<()> {
        let from_c = c_name(from)?;
        let to_c = c_name(to)?;
        // SAFETY: both names are valid and `self.0` is an open directory fd.
        let rc = unsafe {
            libc::renameat(
                self.0.as_raw_fd(),
                from_c.as_ptr(),
                self.0.as_raw_fd(),
                to_c.as_ptr(),
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    pub(crate) fn unlink_file(&self, name: &OsStr) -> io::Result<()> {
        let c = c_name(name)?;
        // SAFETY: `self.0` is an open directory fd and `c` is valid.
        let rc = unsafe { libc::unlinkat(self.0.as_raw_fd(), c.as_ptr(), 0) };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    pub(crate) fn remove_dir(&self, name: &OsStr) -> io::Result<()> {
        let c = c_name(name)?;
        // SAFETY: `self.0` is an open directory fd and `c` is valid.
        let rc = unsafe { libc::unlinkat(self.0.as_raw_fd(), c.as_ptr(), libc::AT_REMOVEDIR) };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    pub(crate) fn entries(&self) -> io::Result<Vec<OsString>> {
        // SAFETY: duplicating our fd before fdopendir takes ownership of it.
        let dup = unsafe { libc::dup(self.0.as_raw_fd()) };
        if dup < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `dup` is a valid directory fd.
        let dirp = unsafe { libc::fdopendir(dup) };
        if dirp.is_null() {
            let err = io::Error::last_os_error();
            // SAFETY: fdopendir failed, so `dup` is still open and ours to close.
            unsafe { libc::close(dup) };
            return Err(err);
        }
        let mut names = Vec::new();
        loop {
            // SAFETY: `dirp` is a valid DIR* owned by this function.
            let entry = unsafe { libc::readdir(dirp) };
            if entry.is_null() {
                break;
            }
            // SAFETY: `d_name` is a NUL-terminated filename inside the directory entry.
            let bytes = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) }.to_bytes();
            if bytes == b"." || bytes == b".." {
                continue;
            }
            names.push(OsString::from_vec(bytes.to_vec()));
        }
        // SAFETY: closes `dirp` and its duplicate fd.
        unsafe { libc::closedir(dirp) };
        Ok(names)
    }
}

pub(crate) fn rename_child_between(
    from_dir: &Dir,
    from: &OsStr,
    to_dir: &Dir,
    to: &OsStr,
) -> io::Result<()> {
    let from_c = c_name(from)?;
    let to_c = c_name(to)?;
    // SAFETY: both directory fds are open and both names are valid.
    let rc = unsafe {
        libc::renameat(
            from_dir.0.as_raw_fd(),
            from_c.as_ptr(),
            to_dir.0.as_raw_fd(),
            to_c.as_ptr(),
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub(crate) fn is_symlink_error(err: &io::Error) -> bool {
    err.raw_os_error() == Some(libc::ELOOP)
}
