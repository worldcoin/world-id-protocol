//! File access with the path in every error.

use std::{fs, path::Path};

use eyre::WrapErr as _;

/// The bytes of the file at `path`.
pub fn read(path: &Path) -> eyre::Result<Vec<u8>> {
    fs::read(path).wrap_err_with(|| format!("reading {}", path.display()))
}

/// Writes `bytes` to `path`, replacing any file there.
pub fn write(path: &Path, bytes: &[u8]) -> eyre::Result<()> {
    fs::write(path, bytes).wrap_err_with(|| format!("writing {}", path.display()))
}

/// Replaces the file at `path` with `bytes` through a rename, so a failed write leaves it intact.
pub fn replace(path: &Path, bytes: &[u8]) -> eyre::Result<()> {
    let mut temporary = path.as_os_str().to_owned();
    temporary.push(".tmp");
    write(Path::new(&temporary), bytes)?;
    fs::rename(&temporary, path).wrap_err_with(|| format!("replacing {}", path.display()))
}
