// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2025 Aalivexy

use crate::config::Config;
use crate::crypto::{Aes256CbcHmacKey, rsa_encrypt};
use crate::hello::{authenticate, status};
use crate::kmgr::KeyManager;
use crate::proto::{EncString, EncryptedMessage, ResponseData, ResponseMessage};
use anyhow::{Context, Result, anyhow};
use serde_json::{Value, from_slice, from_value, json, to_vec};
use std::{
    io::{BufReader, ErrorKind, Read, Write, stdin, stdout},
    sync::OnceLock,
};

static SHARED_SECRET: OnceLock<Aes256CbcHmacKey> = OnceLock::new();

pub fn launch_native_messaging(config: Config) -> Result<()> {
    let kmgr = KeyManager::new(config.key_name, config.key_dir);
    SHARED_SECRET.get_or_init(Aes256CbcHmacKey::random);

    let mut r = BufReader::new(stdin());
    let mut out = stdout();

    send(
        &mut out,
        json!({
            "command": "connected",
            "app_id": "com.8bit.bitwarden"
        }),
    )?;

    loop {
        let len_buf = read_exact(&mut r, 4)?;
        if len_buf.is_empty() {
            break Ok(());
        }
        let len = u32::from_ne_bytes(
            len_buf
                .as_slice()
                .try_into()
                .context("invalid message length")?,
        );

        let msg_buf = read_exact(&mut r, len as usize)?;
        if msg_buf.is_empty() {
            break Ok(());
        }

        parse_message(&msg_buf, &kmgr, &mut out)?;
    }
}

fn send(out: &mut impl Write, msg: Value) -> Result<()> {
    let serialized = to_vec(&msg)?;
    out.write_all(&(serialized.len() as u32).to_ne_bytes())?;
    out.write_all(&serialized)?;
    out.flush()?;
    Ok(())
}

fn send_encrypted(out: &mut impl Write, app_id: &str, message: ResponseMessage) -> Result<()> {
    let enc_str = SHARED_SECRET.wait().encrypt(&to_vec(&message)?)?;
    send(
        out,
        json!({
            "appId": app_id,
            "messageId": message.message_id(),
            "message": {
                "encryptedString": enc_str.to_string()
            }
        }),
    )
}

fn read_exact<R: Read>(reader: &mut R, buf_len: usize) -> Result<Vec<u8>> {
    let mut buf = vec![0u8; buf_len];
    match reader.read_exact(&mut buf) {
        Ok(()) => Ok(buf),
        Err(e) if e.kind() == ErrorKind::UnexpectedEof => Ok(buf),
        Err(e) => Err(e.into()),
    }
}

fn parse_message(msg: &[u8], kmgr: &KeyManager, out: &mut impl Write) -> Result<()> {
    let msg = from_slice::<Value>(msg)?;
    let app_id = msg
        .get("appId")
        .and_then(Value::as_str)
        .ok_or(anyhow!("Missing 'appId' field"))?;
    if let Some(message) = msg.get("message")
        && let Some(command) = message.get("command")
        && let Some(command) = command.as_str()
        && command == "setupEncryption"
        && let Some(public_key) = message.get("publicKey")
        && let Some(public_key) = public_key.as_str()
    {
        let shared_secret = rsa_encrypt(public_key, &SHARED_SECRET.wait().to_vec())?;
        send(
            out,
            json!({
                "command": "setupEncryption",
                "appId": app_id,
                "sharedSecret": shared_secret
            }),
        )
    } else {
        let enc_str: EncString = from_value(
            msg.get("message")
                .ok_or(anyhow!("Missing 'message' field"))?
                .clone(),
        )?;
        handle_message(
            app_id,
            from_slice(&SHARED_SECRET.wait().decrypt(
                &enc_str.iv()?.as_slice().try_into()?,
                &enc_str.mac()?.as_slice().try_into()?,
                &enc_str.data()?,
            )?)?,
            kmgr,
            out,
        )
    }
}

fn handle_message(
    app_id: &str,
    msg: EncryptedMessage,
    kmgr: &KeyManager,
    out: &mut impl Write,
) -> Result<()> {
    match msg.command() {
        "unlockWithBiometricsForUser" => {
            let user_id = msg.user_id().ok_or(anyhow!("Missing 'userId' field"))?;
            match kmgr.export_key(user_id) {
                Ok(bw_key) => send_encrypted(
                    out,
                    app_id,
                    ResponseMessage::with_key(
                        "unlockWithBiometricsForUser",
                        msg.message_id(),
                        ResponseData::Bool(true),
                        Some(bw_key),
                    ),
                )?,
                Err(_) => send_encrypted(
                    out,
                    app_id,
                    ResponseMessage::new(
                        "unlockWithBiometricsForUser",
                        msg.message_id(),
                        ResponseData::Bool(false),
                    ),
                )?,
            };
        }
        "authenticateWithBiometrics" => {
            let available = authenticate(kmgr.key_name()).unwrap_or(false);
            send_encrypted(
                out,
                app_id,
                ResponseMessage::new(
                    "authenticateWithBiometrics",
                    msg.message_id(),
                    ResponseData::Bool(available),
                ),
            )?;
        }
        "getBiometricsStatus" => {
            send_encrypted(
                out,
                app_id,
                ResponseMessage::new(
                    "getBiometricsStatus",
                    msg.message_id(),
                    ResponseData::Number(status(kmgr.key_name())),
                ),
            )?;
        }
        "getBiometricsStatusForUser" => {
            let user_id = msg.user_id().ok_or(anyhow!("Missing 'userId' field"))?;
            let hello_status = status(kmgr.key_name());
            let exists = kmgr.check_key_exists(user_id)?;
            let code = if hello_status == 0 && exists { 0 } else { 4 };
            send_encrypted(
                out,
                app_id,
                ResponseMessage::new(
                    "getBiometricsStatusForUser",
                    msg.message_id(),
                    ResponseData::Number(code),
                ),
            )?;
        }
        _ => {}
    }

    Ok(())
}
