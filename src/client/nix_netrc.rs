//! Nix netrc files.
//!
//! We automatically edit the user's `netrc` to add cache server
//! tokens.
//!
//! This is a very naive implementation. The whole thing should be
//! refactored to be cleaner and operate on streams.

use std::collections::HashMap;
use std::fmt;
use std::fs::{self as std_fs, Permissions};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow};
use tempfile::NamedTempFile;
use tokio::fs;
use xdg::BaseDirectories;

/// The permission the configuration file should have.
const FILE_MODE: u32 = 0o600;

#[derive(Debug)]
pub struct NixNetrc {
    /// Path to write the modified netrc back to.
    path: Option<PathBuf>,

    /// Machines in the netrc file.
    machines: HashMap<String, Machine>,
}

#[derive(Debug, PartialEq, Eq)]
struct Machine {
    /// A password.
    password: Option<String>,

    /// Any other tokens that we must preserve.
    ///
    /// We output in pairs when reserializing. Curl allows the key
    /// and value to be on different lines, but who knows about other
    /// implementations?
    other: Vec<String>,
}

impl NixNetrc {
    pub fn default_path() -> Result<PathBuf> {
        Ok(oath::credentials::app_state_dir("bank")?.join("netrc"))
    }

    pub fn legacy_nix_netrc_path() -> Option<PathBuf> {
        BaseDirectories::with_prefix("nix").find_config_file("netrc")
    }

    pub async fn load() -> Result<Self> {
        let path = Self::default_path()?;
        Self::load_from(path).await
    }

    /// Loads `$XDG_STATE_HOME/bank/netrc`, migrating entries from `existing_netrc` or
    /// `$XDG_CONFIG_HOME/nix/netrc` if the target file does not yet exist.
    pub async fn load_or_migrate(existing_netrc: Option<&Path>) -> Result<Self> {
        let target = Self::default_path()?;
        let mut sources = Vec::new();
        if let Some(legacy) = Self::legacy_nix_netrc_path()
            && legacy != target
        {
            sources.push(legacy);
        }
        if let Some(configured) = existing_netrc
            && configured != target
            && !sources.iter().any(|p| p == configured)
        {
            sources.push(configured.to_path_buf());
        }
        Self::load_with_migration(target, &sources).await
    }

    /// Loads `path` if it exists; otherwise merges machine entries from each existing path in `sources`.
    pub async fn load_with_migration(path: PathBuf, sources: &[PathBuf]) -> Result<Self> {
        if path.exists() {
            return Self::load_from(path).await;
        }
        let mut machines = HashMap::new();
        for src in sources {
            if src == &path || !src.exists() {
                continue;
            }
            let content = fs::read_to_string(src)
                .await
                .with_context(|| format!("reading existing netrc {}", src.display()))?;
            let parsed = parse_machines(&content)
                .with_context(|| format!("parsing existing netrc {}", src.display()))?;
            for (host, entry) in parsed {
                machines.insert(host, entry);
            }
        }
        Ok(Self {
            path: Some(path),
            machines,
        })
    }

    pub async fn load_from(path: PathBuf) -> Result<Self> {
        let machines = if path.exists() {
            let content = fs::read_to_string(&path).await?;
            parse_machines(&content)?
        } else {
            HashMap::new()
        };

        Ok(Self {
            path: Some(path),
            machines,
        })
    }

    /// Returns the path to the netrc file.
    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    /// Saves the netrc file atomically with `0600` permissions in `$XDG_STATE_HOME/bank/`.
    pub async fn save(&self) -> Result<()> {
        let Some(path) = &self.path else {
            return Err(anyhow!("Don't know how to save the netrc"));
        };
        let mut content = String::new();
        serialize_machines(&mut content, &self.machines)?;
        let path = path.clone();
        tokio::task::spawn_blocking(move || -> Result<()> {
            let parent = path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(Path::new("."));
            std_fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(parent)
                .with_context(|| format!("creating netrc state dir {}", parent.display()))?;
            let mut tmp = NamedTempFile::new_in(parent)
                .with_context(|| format!("creating temp netrc in {}", parent.display()))?;
            tmp.as_file()
                .set_permissions(Permissions::from_mode(FILE_MODE))?;
            tmp.write_all(content.as_bytes())?;
            tmp.as_file().sync_all()?;
            tmp.persist(&path)
                .map_err(|e| anyhow!("persisting {}: {}", path.display(), e.error))?;
            Ok(())
        })
        .await??;
        Ok(())
    }

    /// Adds a token as a password.
    pub fn add_token(&mut self, machine: String, token: String) {
        if let Some(m) = self.machines.get_mut(&machine) {
            m.password = Some(token);
        } else {
            self.machines.insert(
                machine,
                Machine {
                    password: Some(token),
                    other: Vec::new(),
                },
            );
        }
    }
}

fn strip_comment_lines(netrc: &str) -> String {
    let mut out = String::with_capacity(netrc.len());
    for line in netrc.lines() {
        if line.trim_start_matches([' ', '\t']).starts_with('#') {
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }
    out
}

fn parse_machines(netrc: &str) -> Result<HashMap<String, Machine>> {
    let stripped = strip_comment_lines(netrc);
    let mut machines = HashMap::new();
    let mut cur_machine = None;

    let mut cur;
    let mut remaining = stripped.as_str();
    while !remaining.is_empty() {
        (cur, remaining) = get_next_token(remaining);

        match cur {
            "" => {
                break;
            }
            "default" => {
                if let Some((name, machine)) = cur_machine {
                    machines.insert(name, machine);
                }

                cur_machine = Some((
                    "".to_string(),
                    Machine {
                        password: None,
                        other: Vec::new(),
                    },
                ));
            }
            "machine" => {
                let (m_name, m_remaining) = get_next_token(remaining);
                remaining = m_remaining;

                if let Some((name, machine)) = cur_machine {
                    machines.insert(name, machine);
                }

                cur_machine = Some((
                    m_name.to_string(),
                    Machine {
                        password: None,
                        other: Vec::new(),
                    },
                ));
            }
            "password" => {
                let (m_password, m_remaining) = get_next_token(remaining);
                remaining = m_remaining;

                if let Some((_, machine)) = &mut cur_machine {
                    machine.password = Some(m_password.to_string());
                } else {
                    return Err(anyhow!("Password field outside a machine block"));
                }
            }
            "login" | "account" => {
                let (val, m_remaining) = get_next_token(remaining);
                remaining = m_remaining;

                if let Some((_, machine)) = &mut cur_machine {
                    if val.is_empty() {
                        return Err(anyhow!("Missing value for {cur} field"));
                    }
                    machine.other.push(cur.to_string());
                    machine.other.push(val.to_string());
                } else {
                    return Err(anyhow!("{cur} field outside a machine block"));
                }
            }
            tok => {
                if let Some((_, machine)) = &mut cur_machine {
                    machine.other.push(tok.to_string());
                } else {
                    return Err(anyhow!("Unknown token {} outside a machine block", tok));
                }
            }
        }
    }

    if let Some((name, machine)) = cur_machine {
        machines.insert(name, machine);
    }

    Ok(machines)
}

fn serialize_machines(w: &mut impl fmt::Write, machines: &HashMap<String, Machine>) -> Result<()> {
    for (name, machine) in machines.iter() {
        if name.is_empty() {
            writeln!(w, "default")?;
        } else {
            writeln!(w, "machine {}", name)?;
        }

        if let Some(password) = &machine.password {
            writeln!(w, "password {}", password)?;
        }

        for chunk in machine.other.chunks(2) {
            writeln!(w, "{}", chunk.join(" "))?;
        }
    }

    Ok(())
}

fn get_next_token(s: &str) -> (&str, &str) {
    let s = strip_leading_whitespace(s);
    if let Some(idx) = s.find(['\n', '\r', ' ', '\t']) {
        (&s[..idx], strip_leading_whitespace(&s[idx + 1..]))
    } else {
        (s, "")
    }
}

fn strip_leading_whitespace(s: &str) -> &str {
    if let Some(idx) = s.find(|c| c != '\n' && c != '\r' && c != ' ' && c != '\t') {
        &s[idx..]
    } else {
        ""
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_netrc_strip() {
        assert_eq!("", strip_leading_whitespace("   "));
        assert_eq!("a", strip_leading_whitespace("   a"));
        assert_eq!("abc", strip_leading_whitespace("   \t\t\n\nabc"));
        assert_eq!("abc", strip_leading_whitespace("abc"));
    }

    #[test]
    fn test_netrc_tokenization() {
        assert_eq!(("", ""), get_next_token(""));
        assert_eq!(("", ""), get_next_token(" "));
        assert_eq!(("", ""), get_next_token("\n"));
        assert_eq!(("", ""), get_next_token("\t"));

        assert_eq!(("a", ""), get_next_token("a "));
        assert_eq!(("a", ""), get_next_token(" a"));
        assert_eq!(("a", ""), get_next_token("  a "));

        assert_eq!(("abc", ""), get_next_token("abc"));

        assert_eq!(("a", "b"), get_next_token("a b"));
        assert_eq!(("a", "b c"), get_next_token("a b c"));
        assert_eq!(("a", "b\nc"), get_next_token("a\nb\nc"));
        assert_eq!(("a", "b\nc"), get_next_token("a\tb\nc"));

        assert_eq!(("a", "b c"), get_next_token("a       b c"));
        assert_eq!(("a", "b\nc"), get_next_token("a\n\n\nb\nc"));
        assert_eq!(("a", "b\nc"), get_next_token("a\n\t\nb\nc"));
    }

    #[test]
    fn test_netrc_parse() {
        let machines = parse_machines(
            "default password hunter2 machine localhost login login password 114514",
        )
        .unwrap();
        eprintln!("{:#?}", machines);

        assert_eq!(Some("114514".to_string()), machines["localhost"].password);

        let mut serialized = String::new();
        serialize_machines(&mut serialized, &machines).unwrap();
        eprintln!("{}", serialized);

        let reparse = parse_machines(&serialized).unwrap();
        assert_eq!(machines, reparse);
    }

    #[tokio::test]
    async fn test_load_with_migration_preserves_existing_hosts() {
        let dir = tempfile::tempdir().unwrap();
        let legacy = dir.path().join("legacy-netrc");
        let custom = dir.path().join("custom-netrc");
        let target = dir.path().join("state/bank/netrc");

        std_fs::write(
            &legacy,
            "machine private.example login alice password secret-legacy\n",
        )
        .unwrap();
        std_fs::write(
            &custom,
            "machine other.example login bob password secret-custom\n",
        )
        .unwrap();

        let mut netrc = NixNetrc::load_with_migration(target.clone(), &[legacy, custom])
            .await
            .unwrap();
        netrc.add_token("bank.example".to_string(), "bank-token".to_string());
        netrc.save().await.unwrap();

        let reloaded = NixNetrc::load_from(target).await.unwrap();
        assert_eq!(
            reloaded.machines["private.example"].password.as_deref(),
            Some("secret-legacy")
        );
        assert_eq!(
            reloaded.machines["other.example"].password.as_deref(),
            Some("secret-custom")
        );
        assert_eq!(
            reloaded.machines["bank.example"].password.as_deref(),
            Some("bank-token")
        );
    }

    #[test]
    fn test_netrc_comments_and_login_account_values() {
        let input = "\
# Top-level comment
  \t # Indented comment\r
machine cache.example
  # password rotated
  login default
  account default
  password real#secret

# Another comment between blocks
machine hashpass.example
  login alice
  password #leading-hash
";
        let machines = parse_machines(input).unwrap();
        assert_eq!(machines.len(), 2);
        assert!(!machines.contains_key(""));
        assert_eq!(
            machines["cache.example"].password.as_deref(),
            Some("real#secret")
        );
        assert_eq!(
            machines["cache.example"].other,
            vec!["login", "default", "account", "default"]
        );
        assert_eq!(
            machines["hashpass.example"].password.as_deref(),
            Some("#leading-hash")
        );
        assert_eq!(machines["hashpass.example"].other, vec!["login", "alice"]);

        let mut serialized = String::new();
        serialize_machines(&mut serialized, &machines).unwrap();
        let reparsed = parse_machines(&serialized).unwrap();
        assert_eq!(machines, reparsed);
    }
}
