//! Filesystem ownership for one installation's daemon.
//! Lock files must never be unlinked: a replacement inode would permit another owner.
use sha2::{Digest, Sha256};
use std::{
    fs::{File, OpenOptions},
    io,
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
};
use waymark::{interconnect::installation::Installation, program::private_directory};

/// Directory under `$XDG_RUNTIME_DIR` that holds each installation's runtime directory.
const RUNTIME_ROOT: &str = "waymark";
const CONTROL_SOCKET: &str = "control.sock";
const LIFECYCLE_LOCK: &str = "lifecycle.lock";

#[derive(Clone)]
pub(crate) struct RuntimeDirectory(pub PathBuf);
impl RuntimeDirectory {
    pub fn for_installation(state: &Path) -> io::Result<Self> {
        let (core, client_id) = Installation::identity(state).map_err(io::Error::other)?;
        let base = std::env::var_os("XDG_RUNTIME_DIR")
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
            .ok_or_else(|| {
                io::Error::other("XDG_RUNTIME_DIR must name an absolute, private runtime directory")
            })?;
        let key = Sha256::digest(format!("{core}\0{client_id}"));
        let directory = base.join(RUNTIME_ROOT).join(&format!("{key:x}")[..24]);
        private_directory(&base)?;
        private_directory(&directory)?;
        let result = Self(directory);
        result.unix_socket(CONTROL_SOCKET)?;
        Ok(result)
    }
    pub fn socket(&self) -> PathBuf {
        self.0.join(CONTROL_SOCKET)
    }
    /// The path of Unix socket `name` in this private directory.
    pub fn unix_socket(&self, name: &str) -> io::Result<PathBuf> {
        let path = self.0.join(name);
        // sockaddr_un includes a trailing NUL; report the path problem before spawning.
        if path.as_os_str().as_encoded_bytes().len() >= 104 {
            return Err(io::Error::other(
                "XDG_RUNTIME_DIR is too long for a Unix socket path",
            ));
        }
        Ok(path)
    }
    pub fn open_lock(&self, name: &str) -> io::Result<File> {
        OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
            .open(self.0.join(name))
    }
    pub async fn lock_lifecycle(&self) -> io::Result<File> {
        let lock = self.open_lock(LIFECYCLE_LOCK)?;
        loop {
            match lock.try_lock() {
                Ok(()) => return Ok(lock),
                Err(std::fs::TryLockError::WouldBlock) => {
                    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                }
                Err(std::fs::TryLockError::Error(error)) => return Err(error),
            }
        }
    }
}
