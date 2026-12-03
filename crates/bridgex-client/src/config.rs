//! On-disk client config (`~/.config/bridgex/config.toml`) and settings resolution.

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::ConfigError;

/// Server used when neither flags, env nor the config file name one.
pub const DEFAULT_SERVER: &str = "127.0.0.1:4321";

/// Persisted settings.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigFile {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
    /// Speak plaintext to the server (dev only; see `--insecure-plaintext`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub insecure_plaintext: Option<bool>,
}

/// Default config path: `<config_dir>/bridgex/config.toml`.
pub fn default_path() -> Result<PathBuf, ConfigError> {
    dirs::config_dir()
        .map(|d| d.join("bridgex").join("config.toml"))
        .ok_or(ConfigError::NoConfigDir)
}

impl ConfigFile {
    /// Load the file; a missing file yields the default (empty) config.
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let text = match fs::read_to_string(path) {
            Ok(t) => t,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(source) => {
                return Err(ConfigError::Read {
                    path: path.display().to_string(),
                    source,
                })
            }
        };
        toml::from_str(&text).map_err(|source| ConfigError::Parse {
            path: path.display().to_string(),
            source,
        })
    }

    /// Write the file, creating parent directories. Permissions are 0600 on unix because it
    /// holds a secret.
    pub fn save(&self, path: &Path) -> Result<(), ConfigError> {
        let werr = |source| ConfigError::Write {
            path: path.display().to_string(),
            source,
        };
        let text = toml::to_string_pretty(self)?;
        if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
            fs::create_dir_all(dir).map_err(werr)?;
        }
        write_private(path, text.as_bytes()).map_err(werr)
    }
}

#[cfg(unix)]
fn write_private(path: &Path, data: &[u8]) -> io::Result<()> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let mut f = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)?;
    // `mode` only applies on creation; tighten a pre-existing file too.
    f.set_permissions(fs::Permissions::from_mode(0o600))?;
    f.write_all(data)
}

#[cfg(not(unix))]
fn write_private(path: &Path, data: &[u8]) -> io::Result<()> {
    let mut f = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(path)?;
    f.write_all(data)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_file_is_default() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = ConfigFile::load(&dir.path().join("nope.toml")).unwrap();
        assert_eq!(cfg, ConfigFile::default());
    }

    #[test]
    fn round_trip_creates_parents() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a/b/config.toml");
        let cfg = ConfigFile {
            server: Some("example.com:4321".into()),
            token: Some("tok".into()),
            insecure_plaintext: None,
        };
        cfg.save(&path).unwrap();
        assert_eq!(ConfigFile::load(&path).unwrap(), cfg);
    }

    #[cfg(unix)]
    #[test]
    fn saved_file_is_0600_even_if_preexisting() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        fs::write(&path, "").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        ConfigFile::default().save(&path).unwrap();
        let mode = fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    #[test]
    fn invalid_toml_is_typed_error() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        fs::write(&path, "server = [").unwrap();
        assert!(matches!(
            ConfigFile::load(&path),
            Err(ConfigError::Parse { .. })
        ));
    }

    #[test]
    fn default_path_lives_under_bridgex_config_dir() {
        let p = default_path().unwrap();
        assert!(p.ends_with("bridgex/config.toml"), "{p:?}");
    }

    #[test]
    fn unreadable_path_is_read_error_with_path() {
        let dir = tempfile::tempdir().unwrap();
        // A directory exists but cannot be read as a file.
        let err = ConfigFile::load(dir.path()).unwrap_err();
        assert!(matches!(&err, ConfigError::Read { .. }), "{err:?}");
        assert!(err.to_string().contains(&dir.path().display().to_string()));
    }

    #[test]
    fn save_reports_unwritable_locations() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("plain");
        fs::write(&file, "x").unwrap();
        // Parent "directory" is a regular file: create_dir_all fails.
        let err = ConfigFile::default()
            .save(&file.join("sub/config.toml"))
            .unwrap_err();
        assert!(matches!(err, ConfigError::Write { .. }), "{err:?}");
        // Target is a directory: opening for write fails.
        let err = ConfigFile::default().save(dir.path()).unwrap_err();
        assert!(matches!(&err, ConfigError::Write { .. }), "{err:?}");
        assert!(
            fs::read_to_string(&file).unwrap() == "x",
            "existing files untouched"
        );
    }

    #[test]
    fn insecure_plaintext_round_trips_and_unknown_none_is_omitted() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("c.toml");
        let cfg = ConfigFile {
            server: None,
            token: None,
            insecure_plaintext: Some(true),
        };
        cfg.save(&path).unwrap();
        let text = fs::read_to_string(&path).unwrap();
        assert!(text.contains("insecure_plaintext = true"), "{text}");
        assert!(!text.contains("token"), "{text}");
        assert_eq!(ConfigFile::load(&path).unwrap(), cfg);
    }
}
