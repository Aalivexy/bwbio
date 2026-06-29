// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2025 Aalivexy

use crate::biometric::{authenticate, status};
use crate::config::Config;
use crate::crypto::{Aes256CbcHmacKey, rsa_encrypt};
use crate::key_manager::KeyManager;
use crate::protocol::{EncString, EncryptedMessage, ResponseData, ResponseMessage};
use anyhow::{Context, Result, anyhow};
use serde_json::{Value, from_slice, from_value, json, to_vec};
use std::io::{BufReader, ErrorKind, Read, Stdin, Stdout, Write, stdin, stdout};

pub struct NativeMessagingSession {
    reader: BufReader<Stdin>,
    writer: Stdout,
    kmgr: KeyManager,
    shared_secret: Aes256CbcHmacKey,
}

impl NativeMessagingSession {
    pub fn new(config: Config) -> Self {
        Self {
            reader: BufReader::new(stdin()),
            writer: stdout(),
            kmgr: KeyManager::new(config.key_name, config.key_dir),
            shared_secret: Aes256CbcHmacKey::random(),
        }
    }

    pub fn run(&mut self) -> Result<()> {
        self.send(json!({
            "command": "connected",
            "app_id": "com.8bit.bitwarden"
        }))?;

        while let Some(msg) = self.read_message()? {
            self.parse_message(&msg)?;
        }

        Ok(())
    }

    fn send(&mut self, msg: Value) -> Result<()> {
        let serialized = to_vec(&msg)?;
        self.writer
            .write_all(&(serialized.len() as u32).to_ne_bytes())?;
        self.writer.write_all(&serialized)?;
        self.writer.flush()?;
        Ok(())
    }

    fn send_encrypted(&mut self, app_id: &str, message: ResponseMessage) -> Result<()> {
        let enc_str = self.shared_secret.encrypt(&to_vec(&message)?)?;
        self.send(json!({
            "appId": app_id,
            "messageId": message.message_id(),
            "message": {
                "encryptedString": enc_str.to_string()
            }
        }))
    }

    fn read_message(&mut self) -> Result<Option<Vec<u8>>> {
        let len_buf = match self.read_n(4)? {
            Some(buf) => buf,
            None => return Ok(None),
        };
        let len = u32::from_ne_bytes(
            len_buf
                .as_slice()
                .try_into()
                .context("invalid message length")?,
        );
        self.read_n(len as usize)
    }

    fn read_n(&mut self, n: usize) -> Result<Option<Vec<u8>>> {
        let mut buf = vec![0u8; n];
        match self.reader.read_exact(&mut buf) {
            Ok(()) => Ok(Some(buf)),
            Err(e) if e.kind() == ErrorKind::UnexpectedEof => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    fn parse_message(&mut self, msg: &[u8]) -> Result<()> {
        let msg = from_slice::<Value>(msg)?;
        let app_id = msg
            .get("appId")
            .and_then(Value::as_str)
            .ok_or(anyhow!("Missing 'appId' field"))?;

        let Some(message) = msg.get("message") else {
            return Err(anyhow!("Missing 'message' field"));
        };

        if message.get("command").and_then(Value::as_str) == Some("setupEncryption") {
            let Some(public_key) = message.get("publicKey").and_then(Value::as_str) else {
                return Err(anyhow!("Missing 'publicKey' field"));
            };
            let shared_secret = rsa_encrypt(public_key, &self.shared_secret.to_vec())?;
            self.send(json!({
                "command": "setupEncryption",
                "appId": app_id,
                "sharedSecret": shared_secret
            }))
        } else {
            let enc_str: EncString = from_value(message.clone())?;
            let decrypted = self.shared_secret.decrypt(
                &enc_str.to_iv_array()?,
                &enc_str.to_mac_array()?,
                &enc_str.data()?,
            )?;
            self.handle_message(app_id, from_slice(&decrypted)?)
        }
    }

    fn reply(
        &mut self,
        app_id: &str,
        msg: &EncryptedMessage,
        response: impl Into<ResponseData>,
    ) -> Result<()> {
        self.send_encrypted(
            app_id,
            ResponseMessage::new(msg.command(), msg.message_id(), response),
        )
    }

    fn reply_with_key(
        &mut self,
        app_id: &str,
        msg: &EncryptedMessage,
        response: impl Into<ResponseData>,
        key: String,
    ) -> Result<()> {
        self.send_encrypted(
            app_id,
            ResponseMessage::with_key(msg.command(), msg.message_id(), response, Some(key)),
        )
    }

    fn handle_message(&mut self, app_id: &str, msg: EncryptedMessage) -> Result<()> {
        match msg.command() {
            "unlockWithBiometricsForUser" => {
                let user_id = msg.user_id().ok_or(anyhow!("Missing 'userId' field"))?;
                match self.kmgr.load_key(user_id) {
                    Ok(bw_key) => {
                        self.reply_with_key(app_id, &msg, ResponseData::Bool(true), bw_key)?
                    }
                    Err(_) => self.reply(app_id, &msg, ResponseData::Bool(false))?,
                };
            }
            "authenticateWithBiometrics" => {
                let available = authenticate(self.kmgr.key_name()).unwrap_or(false);
                self.reply(app_id, &msg, ResponseData::Bool(available))?;
            }
            "getBiometricsStatus" => {
                self.reply(
                    app_id,
                    &msg,
                    ResponseData::Number(status(self.kmgr.key_name())),
                )?;
            }
            "getBiometricsStatusForUser" => {
                let user_id = msg.user_id().ok_or(anyhow!("Missing 'userId' field"))?;
                let code = if status(self.kmgr.key_name()) == 0 && self.kmgr.key_exists(user_id) {
                    0
                } else {
                    4
                };
                self.reply(app_id, &msg, ResponseData::Number(code))?;
            }
            _ => {}
        }

        Ok(())
    }
}
