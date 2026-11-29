//! Key file handling: two hex lines, private then public.

use crate::BoxError;
use veil_proto::{key_from_hex, to_hex, Keypair};

pub async fn load_or_create(path: &str) -> Result<Keypair, BoxError> {
    match tokio::fs::read_to_string(path).await {
        Ok(s) => {
            let mut lines = s.lines();
            let private = key_from_hex(lines.next().ok_or("empty key file")?)?;
            let public = key_from_hex(lines.next().ok_or("key file missing public key")?)?;
            Ok(Keypair { private, public })
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let kp = Keypair::generate()?;
            write_private(
                path,
                format!("{}\n{}\n", to_hex(&kp.private), to_hex(&kp.public)),
            )
            .await?;
            Ok(kp)
        }
        Err(e) => Err(e.into()),
    }
}

async fn write_private(path: &str, contents: String) -> Result<(), BoxError> {
    if let Some(dir) = std::path::Path::new(path)
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
    {
        tokio::fs::create_dir_all(dir).await?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let path = path.to_owned();
        tokio::task::spawn_blocking(move || -> std::io::Result<()> {
            use std::io::Write;
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(path)?;
            f.write_all(contents.as_bytes())
        })
        .await??;
    }
    #[cfg(not(unix))]
    tokio::fs::write(path, contents).await?;
    Ok(())
}
