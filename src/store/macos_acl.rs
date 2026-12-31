use crate::{Error, Result};
use libc::{c_char, c_int, c_uint, c_void};
use std::ffi::CString;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::ptr::{NonNull, null_mut};

// Darwin's sys/acl.h. Its extended ACLs apply independently of POSIX mode bits.
const ACL_TYPE_EXTENDED: c_uint = 0x100;
const ACL_FIRST_ENTRY: c_int = 0;
const ACL_NEXT_ENTRY: c_int = -1;
const ACL_ENTRY_FILE_INHERIT: c_uint = 1 << 5;
const INSPECTION_FAILED: Error = Error::Failed("unable to inspect store ACL");

unsafe extern "C" {
    fn acl_get_file(path: *const c_char, kind: c_uint) -> *mut c_void;
    fn acl_get_entry(acl: *mut c_void, index: c_int, entry: *mut *mut c_void) -> c_int;
    fn acl_get_flagset_np(entry: *mut c_void, flags: *mut *mut c_void) -> c_int;
    fn acl_get_flag_np(flags: *mut c_void, flag: c_uint) -> c_int;
    fn acl_free(acl: *mut c_void) -> c_int;
}

struct Acl(NonNull<c_void>);

impl Acl {
    fn read(path: &Path) -> Result<Option<Self>> {
        let path = CString::new(path.as_os_str().as_bytes()).map_err(|_| INSPECTION_FAILED)?;
        // SAFETY: path is a live, NUL-terminated string. A successful call
        // returns a private copy owned by the caller.
        let acl = unsafe { acl_get_file(path.as_ptr(), ACL_TYPE_EXTENDED) };
        match NonNull::new(acl) {
            Some(acl) => Ok(Some(Self(acl))),
            // Darwin reports ENOENT for a file or directory with no ACL.
            None if io::Error::last_os_error().raw_os_error() == Some(libc::ENOENT) => Ok(None),
            None => Err(INSPECTION_FAILED),
        }
    }

    fn any_entry(&self, mut matches: impl FnMut(NonNull<c_void>) -> Result<bool>) -> Result<bool> {
        let mut index = ACL_FIRST_ENTRY;
        loop {
            let mut entry = null_mut();
            // SAFETY: this ACL remains live throughout iteration. NEXT is
            // only used after a successful call on the same ACL.
            if unsafe { acl_get_entry(self.0.as_ptr(), index, &mut entry) } != 0 {
                // Darwin uses EINVAL at the end of a valid ACL's entry list.
                return match io::Error::last_os_error().raw_os_error() {
                    Some(libc::EINVAL) => Ok(false),
                    _ => Err(INSPECTION_FAILED),
                };
            }
            if matches(NonNull::new(entry).ok_or(INSPECTION_FAILED)?)? {
                return Ok(true);
            }
            index = ACL_NEXT_ENTRY;
        }
    }
}

impl Drop for Acl {
    fn drop(&mut self) {
        // SAFETY: this is the owned pointer returned by acl_get_file.
        unsafe { acl_free(self.0.as_ptr()) };
    }
}

pub(super) fn reject_extended_acl(path: &Path) -> Result<()> {
    if let Some(acl) = Acl::read(path)?
        && acl.any_entry(|_| Ok(true))?
    {
        return Err(Error::Failed("store must have no extended ACL"));
    }
    Ok(())
}

pub(super) fn reject_inheritable_acl(database: &Path) -> Result<()> {
    let parent = database.parent().ok_or(INSPECTION_FAILED)?;
    if let Some(acl) = Acl::read(parent)?
        && acl.any_entry(|entry| {
            let mut flags = null_mut();
            // SAFETY: entry and its borrowed flag set are valid while the
            // enclosing ACL is alive. The flag is defined by Darwin.
            unsafe {
                if acl_get_flagset_np(entry.as_ptr(), &mut flags) != 0 || flags.is_null() {
                    return Err(INSPECTION_FAILED);
                }
                match acl_get_flag_np(flags, ACL_ENTRY_FILE_INHERIT) {
                    0 => Ok(false),
                    1 => Ok(true),
                    _ => Err(INSPECTION_FAILED),
                }
            }
        })?
    {
        return Err(Error::Failed("store directory has an inheritable ACL"));
    }
    Ok(())
}
