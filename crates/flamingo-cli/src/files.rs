//! File access with the path in every error.

use std::{fs, io::Write as _, path::Path};

use eyre::WrapErr as _;
use tempfile::NamedTempFile;

/// The bytes of the file at `path`.
pub fn read(path: &Path) -> eyre::Result<Vec<u8>> {
    fs::read(path).wrap_err_with(|| format!("reading {}", path.display()))
}

/// Replaces the file at `path` with `bytes` through a rename, so a failed write leaves any file
/// there intact.
pub fn replace(path: &Path, bytes: &[u8]) -> eyre::Result<()> {
    let context = || format!("writing {}", path.display());
    let dir = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    let mut temporary = NamedTempFile::new_in(dir).wrap_err_with(context)?;
    temporary.write_all(bytes).wrap_err_with(context)?;
    temporary.as_file().sync_all().wrap_err_with(context)?;
    temporary.persist(path).wrap_err_with(context)?;
    Ok(())
}
