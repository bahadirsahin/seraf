//! The configuration directory and `client.toml` (ADR 0019 B5).
//!
//! The directory holds three files:
//!
//! * `client.toml`: the server's address and an optional default repository and
//!   environment. Nothing secret.
//! * `ca.pem`: the CA certificates from the last enrollment or renewal.
//! * `credentials.pem`: the private key and the certificate (see [`crate::credentials`]).

use std::path::{Path, PathBuf};

use rustls_pki_types::ServerName;
use seraf_core::{EnvironmentName, RepositorySlug};
use serde::Deserialize;

use crate::context::Defaults;
use crate::env::Env;
use crate::exit::Failure;
use crate::messages;
use crate::trust::{open_trusted, read_small};

/// The name of the settings file.
pub const CLIENT_TOML: &str = "client.toml";
/// The name of the CA bundle.
pub const CA_PEM: &str = "ca.pem";
/// The name of the key and certificate file.
pub const CREDENTIALS_PEM: &str = "credentials.pem";
/// The port used when `server` names none.
pub const DEFAULT_PORT: u16 = 8443;

/// The directory `seraf` uses, first match wins:
///
/// 1. `--config-dir`;
/// 2. `SERAF_CONFIG_DIR`;
/// 3. `$XDG_CONFIG_HOME/seraf`, or `~/.config/seraf`, if `client.toml` exists there;
/// 4. `/etc/seraf`.
#[must_use]
pub fn resolve_dir(flag: Option<&Path>, env: &Env) -> PathBuf {
    if let Some(dir) = flag {
        return dir.to_owned();
    }
    if let Some(dir) = env.non_empty("SERAF_CONFIG_DIR") {
        return PathBuf::from(dir);
    }
    let user = env
        .non_empty("XDG_CONFIG_HOME")
        .map(|x| Path::new(x).join("seraf"))
        .or_else(|| {
            env.non_empty("HOME")
                .map(|h| Path::new(h).join(".config").join("seraf"))
        });
    if let Some(dir) = user
        && dir.join(CLIENT_TOML).exists()
    {
        return dir;
    }
    PathBuf::from("/etc/seraf")
}

/// What `client.toml` says, as written. Unknown keys are refused.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    server: String,
    repository: Option<String>,
    environment: Option<String>,
}

/// The server's address: a host name or IP address and a port.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServerAddr {
    /// The host, without brackets. It is also the name the server's certificate must
    /// have.
    pub host: String,
    /// The TCP port.
    pub port: u16,
    /// `host` as the name the certificate is checked against.
    name: ServerName<'static>,
}

impl ServerAddr {
    /// Parses `host`, `host:port`, `[v6]` or `[v6]:port`.
    ///
    /// # Errors
    ///
    /// A text that says what is wrong with the address.
    pub fn parse(text: &str) -> Result<Self, String> {
        let (host, port) = if let Some(rest) = text.strip_prefix('[') {
            let (host, after) = rest.split_once(']').ok_or("a '[' without a closing ']'")?;
            let port = match after {
                "" => None,
                p => Some(p.strip_prefix(':').ok_or("text after the ']'")?),
            };
            (host, port)
        } else {
            match text.split_once(':') {
                Some((host, port)) if !port.contains(':') => (host, Some(port)),
                Some(_) => return Err("an IPv6 address needs brackets, as in [::1]:8443".into()),
                None => (text, None),
            }
        };
        let port = match port {
            None => DEFAULT_PORT,
            Some(p) => p
                .parse::<u16>()
                .map_err(|_| "the port is not a number from 1 to 65535")?,
        };
        if port == 0 {
            return Err("the port is not a number from 1 to 65535".into());
        }
        if host.is_empty() {
            return Err("the host is empty".into());
        }
        // `ServerName` is what the certificate is checked against; reject anything it
        // would not take (spaces, slashes, `@`, a scheme).
        let name = ServerName::try_from(host.to_owned())
            .map_err(|_| "the host is not a valid DNS name or IP address")?;
        Ok(Self {
            host: host.to_owned(),
            port,
            name,
        })
    }

    /// The name to check the server's certificate against.
    #[must_use]
    pub fn server_name(&self) -> ServerName<'static> {
        self.name.clone()
    }

    /// `host:port`, with brackets for an IPv6 address, as shown to people.
    #[must_use]
    pub fn display(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
}

/// A parsed `client.toml`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientConfig {
    /// Where the file was read from, for messages.
    pub path: PathBuf,
    /// The server.
    pub server: ServerAddr,
    /// The default repository.
    pub repository: Option<RepositorySlug>,
    /// The default environment.
    pub environment: Option<EnvironmentName>,
}

impl ClientConfig {
    /// The default context, as the first layer of context detection.
    #[must_use]
    pub fn defaults(&self) -> Defaults {
        Defaults {
            repository: self.repository.clone(),
            environment: self.environment.clone(),
        }
    }

    /// Parses the text of `client.toml` read from `path`.
    ///
    /// # Errors
    ///
    /// C6 (exit 1) for an unknown key, a missing `server` or a value that is not valid.
    pub fn parse(path: &Path, text: &str) -> Result<Self, Failure> {
        let bad = |why: &str| messages::bad_config(path, why);
        let raw: RawConfig = toml::from_str(text).map_err(|e| bad(&toml_reason(&e)))?;
        let server = ServerAddr::parse(&raw.server)
            .map_err(|e| bad(&format!("`server` is not valid ({e})")))?;
        let repository = raw
            .repository
            .map(|r| {
                RepositorySlug::new(r).map_err(|e| bad(&format!("`repository` is not valid ({e})")))
            })
            .transpose()?;
        let environment = raw
            .environment
            .map(|e| {
                EnvironmentName::new(e)
                    .map_err(|e| bad(&format!("`environment` is not valid ({e})")))
            })
            .transpose()?;
        Ok(Self {
            path: path.to_owned(),
            server,
            repository,
            environment,
        })
    }

    /// Reads and parses `client.toml` in `dir`.
    ///
    /// # Errors
    ///
    /// C1 when there is no file, C6 for a file that is not valid.
    pub fn load(dir: &Path) -> Result<Self, Failure> {
        let path = dir.join(CLIENT_TOML);
        let Some(file) = open_trusted(&path)? else {
            return Err(messages::not_enrolled(dir));
        };
        let bytes = read_small(file).map_err(|e| messages::cannot_read(&path, &e))?;
        let text = String::from_utf8(bytes)
            .map_err(|_| messages::bad_config(&path, "the file is not UTF-8 text"))?;
        Self::parse(&path, &text)
    }
}

/// The first line of a TOML error, which names the problem (for example
/// ``unknown field `x` ``) without echoing the whole file.
fn toml_reason(error: &toml::de::Error) -> String {
    let text = error.message();
    text.lines().next().unwrap_or("not valid TOML").to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exit;

    fn parse(text: &str) -> Result<ClientConfig, Failure> {
        ClientConfig::parse(Path::new("/c/client.toml"), text)
    }

    #[test]
    fn a_full_file_parses() {
        let c = parse("server = \"ci.example.org:9443\"\nrepository = \"web\"\nenvironment = \"production\"\n").unwrap();
        assert!(c.server.host == "ci.example.org" && c.server.port == 9443);
        assert!(c.repository == Some(RepositorySlug::new("web").unwrap()));
        assert!(c.environment == Some(EnvironmentName::new("production").unwrap()));
        let d = c.defaults();
        assert!(d.repository.is_some() && d.environment.is_some());
    }

    #[test]
    fn only_the_server_is_required() {
        let c = parse("server = \"ci.example.org\"").unwrap();
        assert!(c.server.port == DEFAULT_PORT);
        assert!(c.repository.is_none() && c.environment.is_none());
    }

    // Test 61.
    #[test]
    fn unknown_keys_are_refused() {
        let err = parse("server = \"h:1\"\nservr = 1\n").unwrap_err();
        assert!(err.code == exit::ERROR);
        assert!(err.message.contains("/c/client.toml"));
        assert!(err.message.contains("unknown field"));
        assert!(err.message.contains("servr"));
        assert!(
            err.message
                .contains("the keys are server, repository and environment")
        );
    }

    #[test]
    fn other_bad_files_are_refused() {
        for text in [
            "",
            "repository = \"web\"",
            "server = 5",
            "server = \"h:1\"\nrepository = \"-bad\"",
            "server = \"h:1\"\nenvironment = \"bad name\"",
            "server = \"h:0\"",
            "server = \"h:70000\"",
            "server = \"https://h:1\"",
            "server = \"::1\"",
            "server = \"\"",
            "= = =",
        ] {
            let err = parse(text).unwrap_err();
            assert!(err.code == exit::ERROR, "a bad client.toml exits 1");
            assert!(
                err.message.starts_with("/c/client.toml: "),
                "the message names the file"
            );
        }
    }

    #[test]
    fn addresses() {
        for (text, host, port) in [
            ("ci.example.org", "ci.example.org", 8443),
            ("ci.example.org:1", "ci.example.org", 1),
            ("10.1.2.3:8443", "10.1.2.3", 8443),
            ("[::1]:9", "::1", 9),
            ("[::1]", "::1", 8443),
            ("localhost:65535", "localhost", 65535),
        ] {
            let a = ServerAddr::parse(text).unwrap();
            assert!(a.host == host && a.port == port);
        }
        for text in [
            "", ":1", "a b:1", "a:b", "[::1", "[::1]x", "[::1]:", "a/b:1", "u@h:1",
        ] {
            assert!(
                ServerAddr::parse(text).is_err(),
                "an address that is not valid"
            );
        }
        assert!(ServerAddr::parse("[::1]:9").unwrap().display() == "[::1]:9");
        assert!(ServerAddr::parse("h:9").unwrap().display() == "h:9");
    }

    // The order of the directories.
    #[test]
    fn directory_order() {
        let tmp = tempfile::tempdir().unwrap();
        let xdg = tmp.path().join("xdg");
        std::fs::create_dir_all(xdg.join("seraf")).unwrap();
        let xdg_s = xdg.to_str().unwrap();
        let home = tmp.path().join("home");
        std::fs::create_dir_all(home.join(".config/seraf")).unwrap();
        let home_s = home.to_str().unwrap();

        // 1. The flag.
        let env = Env::from_pairs([("SERAF_CONFIG_DIR", "/from/env")]);
        assert!(resolve_dir(Some(Path::new("/from/flag")), &env) == Path::new("/from/flag"));
        // 2. The variable.
        assert!(resolve_dir(None, &env) == Path::new("/from/env"));
        // 3. XDG and HOME only count if client.toml is there.
        let env = Env::from_pairs([("XDG_CONFIG_HOME", xdg_s), ("HOME", home_s)]);
        assert!(resolve_dir(None, &env) == Path::new("/etc/seraf"));
        std::fs::write(xdg.join("seraf/client.toml"), "x").unwrap();
        assert!(resolve_dir(None, &env) == xdg.join("seraf"));
        // Without XDG_CONFIG_HOME: ~/.config/seraf.
        let env = Env::from_pairs([("HOME", home_s)]);
        assert!(resolve_dir(None, &env) == Path::new("/etc/seraf"));
        std::fs::write(home.join(".config/seraf/client.toml"), "x").unwrap();
        assert!(resolve_dir(None, &env) == home.join(".config/seraf"));
        // 4. /etc/seraf.
        assert!(resolve_dir(None, &Env::default()) == Path::new("/etc/seraf"));
    }

    #[test]
    fn a_missing_file_means_not_enrolled() {
        let tmp = tempfile::tempdir().unwrap();
        let err = ClientConfig::load(tmp.path()).unwrap_err();
        assert!(err.code == exit::DENIED);
        assert!(err.message.starts_with("not enrolled"));
    }

    #[test]
    fn load_reads_the_file() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("client.toml"), "server = \"h:7\"\n").unwrap();
        let c = ClientConfig::load(tmp.path()).unwrap();
        assert!(c.server.port == 7);
        assert!(c.path == tmp.path().join("client.toml"));
        std::fs::write(tmp.path().join("client.toml"), [0xff, 0xfe]).unwrap();
        assert!(ClientConfig::load(tmp.path()).unwrap_err().code == exit::ERROR);
    }
}
