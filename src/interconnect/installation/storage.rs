use super::{Error, InstallationRecord};
use std::{
    fs::{File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

pub(super) struct Store {
    path: PathBuf,
    _lock: File,
}
impl Store {
    pub fn open(path: &Path) -> Result<Self, Error> {
        let path = std::path::absolute(path).map_err(Error::Storage)?;
        let mut lock_name = path.as_os_str().to_owned();
        lock_name.push(".lock");
        let lock = private_options()
            .create(true)
            .truncate(false)
            .open(lock_name)
            .map_err(Error::Storage)?;
        lock.try_lock().map_err(|error| match error {
            std::fs::TryLockError::WouldBlock => Error::InUse,
            std::fs::TryLockError::Error(error) => Error::Storage(error),
        })?;
        Ok(Self { path, _lock: lock })
    }
    pub fn load(&self) -> Result<Option<InstallationRecord>, Error> {
        load(&self.path)
    }
    pub fn save(&self, record: &InstallationRecord) -> Result<(), Error> {
        let bytes = Zeroizing::new(serde_json::to_vec(record).map_err(|_| Error::InvalidState)?);
        let parent = self.path.parent().ok_or(Error::InvalidState)?;
        let temporary = parent.join(format!(".waymark-{}.json", uuid::Uuid::new_v4()));
        let result = (|| {
            let mut file = private_options().create_new(true).open(&temporary)?;
            file.write_all(&bytes)?;
            file.sync_all()?;
            std::fs::rename(&temporary, &self.path)?;
            File::open(parent)?.sync_all()
        })();
        if result.is_err() {
            let _ = std::fs::remove_file(&temporary);
        }
        result.map_err(Error::Storage)
    }
}

pub(super) fn load(path: &Path) -> Result<Option<InstallationRecord>, Error> {
    let mut file = match OpenOptions::new()
        .read(true)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
        .open(path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) if error.raw_os_error() == Some(rustix::io::Errno::LOOP.raw_os_error()) => {
            return Err(Error::InvalidState);
        }
        Err(error) => return Err(Error::Storage(error)),
    };
    let metadata = file.metadata().map_err(Error::Storage)?;
    if !metadata.is_file()
        || metadata.uid() != rustix::process::getuid().as_raw()
        || metadata.permissions().mode() & 0o077 != 0
    {
        return Err(Error::InvalidState);
    }
    let mut bytes = Zeroizing::new(Vec::new());
    file.read_to_end(&mut bytes).map_err(Error::Storage)?;
    serde_json::from_slice(&bytes)
        .map(Some)
        .map_err(|_| Error::InvalidState)
}

fn private_options() -> OpenOptions {
    let mut options = OpenOptions::new();
    options
        .read(true)
        .write(true)
        .mode(0o600)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32);
    options
}
