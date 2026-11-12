//! Filesystem ownership for one installation's daemon.
//! Lock files must never be unlinked: a replacement inode would permit another owner.
use sha2::{Digest, Sha256};
use std::{
    fs::{File, OpenOptions},
    io,
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};
use waymark_interconnect::installation::Installation;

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
        private_directory(&base, false)?;
        let root = base.join("waymark");
        private_directory(&root, true)?;
        let key = Sha256::digest(format!("{core}\0{client_id}"));
        let directory = root.join(&format!("{key:x}")[..24]);
        private_directory(&directory, true)?;
        let result = Self(directory);
        result.unix_socket("control.sock")?;
        Ok(result)
    }
    pub fn socket(&self) -> PathBuf {
        self.0.join("control.sock")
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
        let lock = self.open_lock("lifecycle.lock")?;
        // Keep blocking flock off the event loop; the returned File owns the lock.
        tokio::task::spawn_blocking(move || {
            lock.lock()?;
            Ok(lock)
        })
        .await
        .map_err(io::Error::other)?
    }
}
fn private_directory(path: &Path, create: bool) -> io::Result<()> {
    if create {
        match std::fs::DirBuilder::new().mode(0o700).create(path) {
            Ok(()) => (),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => (),
            Err(error) => return Err(error),
        }
    }
    let metadata = std::fs::symlink_metadata(path)?;
    if !metadata.is_dir()
        || metadata.uid() != rustix::process::getuid().as_raw()
        || metadata.mode() & 0o077 != 0
    {
        return Err(io::Error::other(format!(
            "{} must be an owned, private directory",
            path.display()
        )));
    }
    Ok(())
}
