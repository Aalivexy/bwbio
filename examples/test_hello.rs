use anyhow::Result;
use base64::Engine;
use windows::{
    Security::Credentials::{
        KeyCredentialCreationOption, KeyCredentialManager, KeyCredentialRetrievalResult,
        KeyCredentialStatus,
    },
    Security::Cryptography::CryptographicBuffer,
    Storage::Streams::{DataReader, IBuffer},
    UI::WindowId,
    Win32::UI::WindowsAndMessaging::GetForegroundWindow,
    core::HSTRING,
};

fn main() -> Result<()> {
    unsafe {
        let hwnd = GetForegroundWindow();
        let window_id = WindowId {
            Value: hwnd.0 as u64,
        };

        let supported = KeyCredentialManager::IsSupportedAsync()?.join()?;
        println!("KeyCredentialManager supported: {}", supported);

        let retrieval: KeyCredentialRetrievalResult = KeyCredentialManager::RequestCreateAsync(
            &HSTRING::from("bwbio_test"),
            KeyCredentialCreationOption::ReplaceExisting,
        )?
        .join()?;
        println!("RequestCreate status: {:?}", retrieval.Status()?);
        if retrieval.Status()? != KeyCredentialStatus::Success {
            anyhow::bail!("Failed to create KeyCredential");
        }
        let credential = retrieval.Credential()?;

        let challenge = CryptographicBuffer::CreateFromByteArray(&[0u8; 32])?;
        let sign_result = credential
            .RequestSignForWindowAsync(window_id, &challenge)?
            .join()?;
        println!("Sign status: {:?}", sign_result.Status()?);
        if sign_result.Status()? != KeyCredentialStatus::Success {
            anyhow::bail!("Failed to sign");
        }
        let sig_buf: IBuffer = sign_result.Result()?;
        let sig = buffer_to_vec(&sig_buf)?;
        println!(
            "Signature 1: {}",
            base64::engine::general_purpose::STANDARD.encode(&sig)
        );

        // Sign the same challenge again to verify determinism.
        let sign_result2 = credential
            .RequestSignForWindowAsync(window_id, &challenge)?
            .join()?;
        let sig_buf2: IBuffer = sign_result2.Result()?;
        let sig2 = buffer_to_vec(&sig_buf2)?;
        println!(
            "Signature 2: {}",
            base64::engine::general_purpose::STANDARD.encode(&sig2)
        );
        println!("Deterministic: {}", sig == sig2);

        Ok(())
    }
}

fn buffer_to_vec(buf: &IBuffer) -> Result<Vec<u8>> {
    let reader = DataReader::FromBuffer(buf)?;
    let len = buf.Length()? as usize;
    let mut bytes = vec![0u8; len];
    reader.ReadBytes(&mut bytes)?;
    Ok(bytes)
}
