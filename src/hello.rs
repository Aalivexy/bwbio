// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2025 Aalivexy

use crate::crypto::Aes256CbcHmacKey;
use anyhow::{Result, bail};
use std::env;
use windows::{
    Security::Credentials::{
        KeyCredential, KeyCredentialCreationOption, KeyCredentialManager,
        KeyCredentialRetrievalResult, KeyCredentialStatus,
    },
    Security::Cryptography::CryptographicBuffer,
    Storage::Streams::{DataReader, IBuffer},
    UI::WindowId,
    Win32::UI::WindowsAndMessaging::GetForegroundWindow,
    core::HSTRING,
};

/// Public, fixed challenge used to derive the encryption key from a Windows Hello
/// signature.  The security of the scheme rests on the private key being usable
/// only after Windows Hello user verification, not on the secrecy of this value.
pub const USER_KEY_CHALLENGE: &[u8] = b"bwbio-user-key-challenge-v1";

pub fn default_key_name() -> HSTRING {
    HSTRING::from("bwbio")
}

/// Return the configured Windows Hello credential name, falling back to the
/// default if `HELLO_KEY_NAME` is not set.
pub fn key_name() -> HSTRING {
    env::var("HELLO_KEY_NAME")
        .map(HSTRING::from)
        .unwrap_or_else(|_| default_key_name())
}

pub async fn is_supported() -> Result<bool> {
    Ok(KeyCredentialManager::IsSupportedAsync()?.await?)
}

/// Build a `WindowId` from the current foreground window so the Windows Hello
/// prompt is parented to the active application (e.g. the browser or the bwbio
/// manager window).
pub fn foreground_window_id() -> WindowId {
    unsafe {
        let hwnd = GetForegroundWindow();
        WindowId {
            Value: hwnd.0 as u64,
        }
    }
}

async fn open_result(name: &HSTRING) -> Result<KeyCredentialRetrievalResult> {
    Ok(KeyCredentialManager::OpenAsync(name)?.await?)
}

/// Open an existing Windows Hello credential without creating one.
pub async fn get_credential(name: &HSTRING) -> Result<Option<KeyCredential>> {
    let result = open_result(name).await?;
    if result.Status()? == KeyCredentialStatus::Success {
        Ok(Some(result.Credential()?))
    } else {
        Ok(None)
    }
}

/// Open an existing credential, creating it (with user consent) if necessary.
pub async fn ensure_credential(name: &HSTRING) -> Result<KeyCredential> {
    if let Some(credential) = get_credential(name).await? {
        return Ok(credential);
    }

    let result = KeyCredentialManager::RequestCreateAsync(
        name,
        KeyCredentialCreationOption::ReplaceExisting,
    )?
    .await?;

    if result.Status()? == KeyCredentialStatus::Success {
        Ok(result.Credential()?)
    } else {
        bail!(
            "Failed to create Windows Hello credential: {:?}",
            result.Status()?
        )
    }
}

/// Delete the Windows Hello credential.
pub async fn delete_credential(name: &HSTRING) -> Result<()> {
    Ok(KeyCredentialManager::DeleteAsync(name)?.await?)
}

/// Sign a challenge with the Windows Hello credential. The user will be prompted
/// for biometric/PIN verification. The returned signature is deterministic for
/// the same challenge and credential, and can be hashed into an encryption key.
///
/// The prompt is parented to the current foreground window. This is called from
/// both the browser extension path and the bwbio GUI, and in both cases the
/// relevant window should be the foreground window when the user initiates the
/// action.
pub async fn sign_challenge(name: &HSTRING, challenge: &[u8]) -> Result<Vec<u8>> {
    let credential = ensure_credential(name).await?;
    let window_id = foreground_window_id();
    let challenge_buf = CryptographicBuffer::CreateFromByteArray(challenge)?;

    let result = credential
        .RequestSignForWindowAsync(window_id, &challenge_buf)?
        .await?;

    if result.Status()? != KeyCredentialStatus::Success {
        bail!(
            "Windows Hello signature request failed: {:?}",
            result.Status()?
        )
    }

    buffer_to_vec(&result.Result()?)
}

/// Perform a Windows Hello authentication and discard the signature.
pub async fn authenticate(name: &HSTRING) -> Result<bool> {
    const AUTH_CHALLENGE: &[u8] = b"bwbio-authenticate";
    match sign_challenge(name, AUTH_CHALLENGE).await {
        Ok(_) => Ok(true),
        Err(e) => {
            // Treat any failure (including user cancellation) as not verified.
            eprintln!("Windows Hello authentication failed: {e}");
            Ok(false)
        }
    }
}

/// Return a status code compatible with the Bitwarden extension expectations:
/// 0 = available, 4 = not configured, 5 = disabled/unavailable.
pub async fn status(name: &HSTRING) -> i32 {
    match is_supported().await {
        Ok(false) => 4,
        Err(_) => 5,
        Ok(true) => match get_credential(name).await {
            Ok(Some(_)) => 0,
            Ok(None) => 4,
            Err(_) => 5,
        },
    }
}

/// Derive the symmetric encryption key from a Windows Hello signature.
pub fn derive_key(signature: &[u8]) -> Aes256CbcHmacKey {
    Aes256CbcHmacKey::from_seed(signature)
}

fn buffer_to_vec(buf: &IBuffer) -> Result<Vec<u8>> {
    let reader = DataReader::FromBuffer(buf)?;
    let len = buf.Length()? as usize;
    let mut bytes = vec![0u8; len];
    reader.ReadBytes(&mut bytes)?;
    Ok(bytes)
}
