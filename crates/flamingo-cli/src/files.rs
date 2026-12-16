//! File access with the path in every error.

use std::{
    fs,
    io::{self, Write as _},
    path::Path,
};

use eyre::WrapErr as _;
use tempfile::NamedTempFile;

/// The bytes of the file at `path`.
pub fn read(path: &Path) -> eyre::Result<Vec<u8>> {
    fs::read(path).wrap_err_with(|| format!("reading {}", path.display()))
}

/// Replaces the file at `path` with `bytes` through a rename, so a failed write leaves any file
/// there intact. The new file keeps the old one's permissions.
pub fn replace(path: &Path, bytes: &[u8]) -> eyre::Result<()> {
    let context = || format!("writing {}", path.display());
    let dir = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    let mut temporary = NamedTempFile::new_in(dir).wrap_err_with(context)?;
    match fs::metadata(path) {
        Ok(existing) => temporary
            .as_file()
            .set_permissions(existing.permissions())
            .wrap_err_with(context)?,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error).wrap_err_with(context),
    }
    temporary.write_all(bytes).wrap_err_with(context)?;
    temporary.as_file().sync_all().wrap_err_with(context)?;
    temporary.persist(path).wrap_err_with(context)?;
    Ok(())
}
