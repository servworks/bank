use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use clap::Parser;
use oath::client::{default_ssh_key_path, resolve_direct_token};
use rand::Rng;
use reqwest::Url;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::process::Command as TokioCommand;
use tokio::time::timeout;

use crate::client::api::{ApiClient, validate_server_url};
use crate::client::cache::ServerName;
use crate::client::cli::Opts;
use crate::client::config::{BANK_APP, Config, ServerConfig, ServerTokenConfig};
use crate::server::access::ssh_auth::SSH_LOGIN_NAMESPACE;

const WEB_LOGIN_TIMEOUT_SECS: u64 = 300;
const CALLBACK_CONN_TIMEOUT_SECS: u64 = 5;
const MAX_CALLBACK_REQ_BYTES: usize = 8192;

/// Log into a Bank server.
#[derive(Debug, Parser)]
pub struct Login {
    /// Name of the server.
    pub name: ServerName,

    /// Endpoint URL of the server.
    pub endpoint: String,

    /// Access token, or `-` to read a single line from stdin.
    pub token: Option<String>,

    /// Authenticate via browser (`--web` loopback exchange).
    #[clap(long, conflicts_with_all = ["ssh", "token"])]
    pub web: bool,

    /// Authenticate via registered SSH key (`--ssh` challenge/SSHSIG).
    #[clap(long, conflicts_with_all = ["web", "token"])]
    pub ssh: bool,

    /// Path to SSH private key identity for `--ssh` login.
    #[clap(long, requires = "ssh")]
    pub identity: Option<PathBuf>,

    /// Allow plain `http://` for non-loopback endpoints.
    #[clap(long)]
    pub insecure_http: bool,

    /// Set the server as the default.
    #[clap(long)]
    pub set_default: bool,
}

async fn login_via_web(base_url: &Url) -> Result<String> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();

    let mut state_bytes = [0u8; 32];
    rand::rng().fill_bytes(&mut state_bytes);
    let state = hex::encode(state_bytes);

    let callback = format!("http://127.0.0.1:{port}/callback");
    let mut login_url = base_url.join("api/v1/auth/cli-login")?;
    login_url
        .query_pairs_mut()
        .append_pair("callback", &callback)
        .append_pair("state", &state);

    eprintln!("Open this URL in your browser to authenticate:\n  {login_url}");
    let _ = TokioCommand::new("xdg-open")
        .arg(login_url.as_str())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();

    let (code, returned_state) = timeout(
        Duration::from_secs(WEB_LOGIN_TIMEOUT_SECS),
        wait_for_loopback_callback(listener),
    )
    .await
    .map_err(|_| anyhow!("Timed out waiting for browser authentication callback"))??;

    if returned_state != state {
        bail!("OAuth/CLI login state mismatch");
    }

    let api = ApiClient::from_endpoint(base_url.as_str(), None)?;
    let exchanged = api.cli_exchange(&code, &state).await?;
    eprintln!("Authenticated as \"{}\" ({})", exchanged.sub, exchanged.alg);
    Ok(exchanged.token)
}

async fn wait_for_loopback_callback(listener: TcpListener) -> Result<(String, String)> {
    loop {
        let (mut socket, _) = listener.accept().await?;
        let mut request_line = String::new();
        let read_res = timeout(Duration::from_secs(CALLBACK_CONN_TIMEOUT_SECS), async {
            let mut limited = (&mut socket).take(MAX_CALLBACK_REQ_BYTES as u64);
            let mut reader = BufReader::new(&mut limited);
            reader.read_line(&mut request_line).await
        })
        .await;

        let Ok(Ok(n)) = read_res else {
            let _ = socket.shutdown().await;
            continue;
        };
        if n == 0 || request_line.len() >= MAX_CALLBACK_REQ_BYTES {
            let _ = socket.shutdown().await;
            continue;
        }

        let Some(target) = request_line.split_whitespace().nth(1) else {
            let _ = socket.shutdown().await;
            continue;
        };
        let Ok(parsed) = Url::parse(&format!("http://127.0.0.1{target}")) else {
            let _ = socket.shutdown().await;
            continue;
        };

        if parsed.path() != "/callback" {
            let body = "Not Found";
            let response = format!(
                "HTTP/1.1 404 Not Found\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = socket.write_all(response.as_bytes()).await;
            let _ = socket.shutdown().await;
            continue;
        }

        let mut code = None;
        let mut state = None;
        for (k, v) in parsed.query_pairs() {
            match k.as_ref() {
                "code" => code = Some(v.into_owned()),
                "state" => state = Some(v.into_owned()),
                _ => {}
            }
        }

        let (status, body) = if code.is_some() && state.is_some() {
            (
                "200 OK",
                "<html><body><h1>Authentication complete</h1><p>You may close this window.</p></body></html>",
            )
        } else {
            (
                "400 Bad Request",
                "<html><body><h1>Authentication failed</h1><p>Missing code or state.</p></body></html>",
            )
        };

        let response = format!(
            "HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let _ = socket.write_all(response.as_bytes()).await;
        let _ = socket.shutdown().await;

        if let (Some(c), Some(s)) = (code, state) {
            return Ok((c, s));
        }
    }
}

fn validate_ssh_challenge(namespace: &str, challenge: &str) -> Result<()> {
    if namespace != SSH_LOGIN_NAMESPACE {
        bail!("server returned unexpected SSH login namespace {namespace:?}");
    }
    if challenge.len() != 64 || !challenge.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("server returned invalid SSH challenge format");
    }
    Ok(())
}

async fn read_ssh_public_key(identity: &Path) -> Result<String> {
    let pub_path = PathBuf::from(format!("{}.pub", identity.display()));
    if pub_path.exists() {
        let content = tokio::fs::read_to_string(&pub_path)
            .await
            .with_context(|| format!("Failed to read {}", pub_path.display()))?;
        return Ok(content.trim().to_string());
    }

    let output = TokioCommand::new("ssh-keygen")
        .arg("-y")
        .arg("-f")
        .arg(identity)
        .output()
        .await
        .context("Failed to execute ssh-keygen -y")?;
    if !output.status.success() {
        bail!(
            "ssh-keygen -y failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(String::from_utf8(output.stdout)?.trim().to_string())
}

async fn sign_ssh_challenge(identity: &Path, namespace: &str, challenge: &str) -> Result<String> {
    let mut child = TokioCommand::new("ssh-keygen")
        .arg("-Y")
        .arg("sign")
        .arg("-f")
        .arg(identity)
        .arg("-n")
        .arg(namespace)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("Failed to execute ssh-keygen -Y sign")?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(challenge.as_bytes()).await?;
        stdin.shutdown().await?;
    }

    let output = child.wait_with_output().await?;
    if !output.status.success() {
        bail!(
            "ssh-keygen -Y sign failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(String::from_utf8(output.stdout)?)
}

async fn login_via_ssh(base_url: &Url, identity_override: Option<&Path>) -> Result<String> {
    let identity = match identity_override {
        Some(p) => p.to_path_buf(),
        None => default_ssh_key_path()?,
    };
    let public_key = read_ssh_public_key(&identity).await?;

    let api = ApiClient::from_endpoint(base_url.as_str(), None)?;
    let challenge = api.ssh_challenge(None).await?;
    validate_ssh_challenge(&challenge.namespace, &challenge.challenge)?;
    let signature =
        sign_ssh_challenge(&identity, &challenge.namespace, &challenge.challenge).await?;
    let verified = api
        .ssh_verify(&challenge.challenge_id, &public_key, &signature)
        .await?;

    eprintln!("Authenticated as \"{}\" ({})", verified.sub, verified.alg);
    Ok(verified.token)
}

pub async fn run(opts: Opts) -> Result<()> {
    let sub = opts.command.as_login().unwrap();
    let validated_url = validate_server_url(&sub.endpoint, sub.insecure_http)?;

    let token = if sub.web {
        Some(login_via_web(&validated_url).await?)
    } else if sub.ssh {
        Some(login_via_ssh(&validated_url, sub.identity.as_deref()).await?)
    } else {
        resolve_direct_token(BANK_APP, sub.token.as_deref())?
    };

    let mut config = Config::load_from(opts.config.as_deref())?;
    let mut config_m = config.as_mut();

    if let Some(server) = config_m.servers.get_mut(&sub.name) {
        eprintln!("Overwriting server \"{}\"", sub.name.as_str());
        server.endpoint = validated_url.to_string();
        if let Some(token) = token {
            server.token = Some(ServerTokenConfig::Raw { token });
        }
    } else {
        eprintln!("Configuring server \"{}\"", sub.name.as_str());
        config_m.servers.insert(
            sub.name.to_owned(),
            ServerConfig {
                endpoint: validated_url.to_string(),
                token: token.map(|token| ServerTokenConfig::Raw { token }),
            },
        );
    }

    if sub.set_default || config_m.servers.len() == 1 {
        config_m.default_server = Some(sub.name.to_owned());
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpStream;

    #[test]
    fn ssh_challenge_validation_rejects_wrong_namespace_and_bad_hex() {
        let valid_hex = "0123456789abcdef".repeat(4);
        assert!(validate_ssh_challenge(SSH_LOGIN_NAMESPACE, &valid_hex).is_ok());
        assert!(validate_ssh_challenge("git", &valid_hex).is_err());
        assert!(validate_ssh_challenge("file", &valid_hex).is_err());
        assert!(validate_ssh_challenge(SSH_LOGIN_NAMESPACE, "short").is_err());
        assert!(
            validate_ssh_challenge(SSH_LOGIN_NAMESPACE, &format!("{}zz", "a".repeat(62))).is_err()
        );
    }

    #[tokio::test]
    async fn loopback_callback_ignores_favicon_and_reads_callback() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let client_task = tokio::spawn(async move {
            let mut s1 = TcpStream::connect(addr).await.unwrap();
            s1.write_all(b"GET /favicon.ico HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
                .await
                .unwrap();
            let mut resp1 = Vec::new();
            let _ = s1.read_to_end(&mut resp1).await;
            assert!(String::from_utf8_lossy(&resp1).starts_with("HTTP/1.1 404"));

            let mut s2 = TcpStream::connect(addr).await.unwrap();
            s2.write_all(
                b"GET /callback?code=mycode&state=mystate HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
            )
            .await
            .unwrap();
            let mut resp2 = Vec::new();
            let _ = s2.read_to_end(&mut resp2).await;
            assert!(String::from_utf8_lossy(&resp2).starts_with("HTTP/1.1 200"));
        });

        let (code, state) = wait_for_loopback_callback(listener).await.unwrap();
        assert_eq!(code, "mycode");
        assert_eq!(state, "mystate");
        client_task.await.unwrap();
    }
}
