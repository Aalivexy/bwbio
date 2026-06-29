// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2025 Aalivexy

use crate::protocol::EncString;
use crate::util::{base64_decode, base64_encode};
use aes::{
    Aes256,
    cipher::{BlockModeDecrypt, BlockModeEncrypt, KeyIvInit, block_padding::Pkcs7},
};
use anyhow::{Result, anyhow};
use hmac::{Hmac, KeyInit, Mac};
use rand::RngExt;
use rsa::{Oaep, RsaPublicKey, pkcs8::DecodePublicKey};
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha512};
use subtle::ConstantTimeEq;

pub fn rsa_encrypt(public_key_b64: &str, message: &[u8]) -> Result<String> {
    let public_key = base64_decode(public_key_b64)?;
    let public_key = RsaPublicKey::from_public_key_der(&public_key)?;
    let mut rng = rand::rng();
    let padding = Oaep::<Sha1>::new();
    let ct = public_key.encrypt(&mut rng, padding, message)?;
    Ok(base64_encode(&ct))
}

pub fn generate_mac(mac_key: &[u8; 32], iv: &[u8; 16], data: &[u8]) -> Result<[u8; 32]> {
    let mut hmac =
        Hmac::<Sha256>::new_from_slice(mac_key).expect("HMAC-SHA256 key must be 32 bytes");
    hmac.update(iv);
    hmac.update(data);
    Ok((*hmac.finalize().into_bytes())
        .try_into()
        .expect("HMAC-SHA256 output is 32 bytes"))
}

pub struct Aes256CbcHmacKey {
    enc_key: [u8; 32],
    mac_key: [u8; 32],
}

impl Aes256CbcHmacKey {
    pub fn random() -> Self {
        let mut rng = rand::rng();
        Self {
            enc_key: rng.random::<[u8; 32]>(),
            mac_key: rng.random::<[u8; 32]>(),
        }
    }

    /// Derive a deterministic AES-256-CBC + HMAC-SHA256 key from a seed.
    ///
    /// The seed is expected to be high-entropy and only obtainable through
    /// Windows Hello (e.g. a KeyCredential signature). The same seed always
    /// produces the same key, making Windows Hello the effective encryption
    /// boundary rather than just an authentication gate.
    pub fn from_seed(seed: &[u8]) -> Self {
        let hash = Sha512::digest(seed);
        let enc_key: [u8; 32] = (&hash[..32]).try_into().unwrap();
        let mac_key: [u8; 32] = (&hash[32..64]).try_into().unwrap();
        Self { enc_key, mac_key }
    }

    pub fn to_vec(&self) -> Vec<u8> {
        let mut key_vec = Vec::with_capacity(64);
        key_vec.extend_from_slice(&self.enc_key);
        key_vec.extend_from_slice(&self.mac_key);
        key_vec
    }

    pub fn decrypt(&self, enc: &EncString) -> Result<Vec<u8>> {
        let iv = enc.to_iv_array()?;
        let data = enc.data()?;
        let res = generate_mac(&self.mac_key, &iv, &data)?;
        if res.ct_ne(&enc.to_mac_array()?).into() {
            return Err(anyhow!("MAC verification failed"));
        }
        cbc::Decryptor::<Aes256>::new(&self.enc_key.into(), &iv.into())
            .decrypt_padded_vec::<Pkcs7>(&data)
            .map_err(|e| anyhow!("AES decrypt error: {:?}", e))
    }

    pub fn encrypt(&self, msg: &[u8]) -> Result<EncString> {
        let iv = rand::rng().random::<[u8; 16]>();
        let data = cbc::Encryptor::<Aes256>::new(&self.enc_key.into(), &iv.into())
            .encrypt_padded_vec::<Pkcs7>(msg);
        let mac = generate_mac(&self.mac_key, &iv, &data)?;

        Ok(EncString::new(&data, &iv, &mac))
    }
}
