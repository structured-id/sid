// SPDX-License-Identifier: AGPL-3.0-only
//! An SMTP relay of a test: it takes every message without authentication or
//! TLS and keeps its text.

use std::sync::{Arc, Mutex};

use sid_core::models::{EmailProviderConfig, MailServer, SmtpAuthMethod, SmtpEncryption};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

pub struct SmtpRelay {
    port: u16,
    received: Arc<Mutex<Vec<String>>>,
}

impl SmtpRelay {
    pub async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let received = Arc::new(Mutex::new(Vec::new()));
        let messages = received.clone();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(session(stream, messages.clone()));
            }
        });
        Self { port, received }
    }

    /// The messages taken so far, headers included.
    pub fn received(&self) -> Vec<String> {
        self.received.lock().unwrap().clone()
    }

    /// The settings that send through this relay as `from`.
    pub fn settings(&self, from: &str) -> EmailProviderConfig {
        EmailProviderConfig {
            server: MailServer::Custom {
                host: "127.0.0.1".into(),
                port: self.port,
                encryption: SmtpEncryption::None,
            },
            from_address: from.into(),
            from_display_name: "SID".into(),
            reply_to: "help@sid.example.com".into(),
            auth_type: SmtpAuthMethod::None,
            username: String::new(),
            password: secrecy::SecretBox::new(Box::new(String::new())),
            xoauth2: None,
        }
    }
}

/// One RFC 5321 session: every command is accepted, a message ends at the
/// line holding a single dot.
async fn session(stream: TcpStream, messages: Arc<Mutex<Vec<String>>>) -> std::io::Result<()> {
    let (read, mut write) = stream.into_split();
    let mut lines = BufReader::new(read).lines();
    write.write_all(b"220 relay\r\n").await?;
    while let Some(command) = lines.next_line().await? {
        let verb = command
            .split([' ', ':'])
            .next()
            .unwrap_or_default()
            .to_ascii_uppercase();
        match verb.as_str() {
            "DATA" => {
                write.write_all(b"354 go on\r\n").await?;
                let mut message = String::new();
                while let Some(line) = lines.next_line().await? {
                    if line == "." {
                        break;
                    }
                    message.push_str(&line);
                    message.push('\n');
                }
                messages.lock().unwrap().push(message);
                write.write_all(b"250 taken\r\n").await?;
            }
            "QUIT" => {
                write.write_all(b"221 bye\r\n").await?;
                break;
            }
            _ => write.write_all(b"250 ok\r\n").await?,
        }
    }
    Ok(())
}
