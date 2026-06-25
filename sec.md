Bitwarden 官方客户端用户密钥存储（Windows 侧 Rust 实现）

当浏览器请求 UnlockWithBiometricsForUser 时，需要把用户密钥（vault encryption key）发给浏览器。这个密钥在 Windows 上的保护分两层：

1. 内存中保护（临时存储）

DpapiSecretKVStore (secure_memory/dpapi.rs)

- 每个值用 CryptProtectMemory(CRYPTPROTECTMEMORY_SAME_PROCESS) 加密
- 只能被同一进程解密，其他用户态进程无法读取
- 局限：管理员权限进程可以绕过（代码注释明确指出了这一点）

2. 持久化保护（Windows Credential Manager）

① 生成随机 16 字节 challenge（每用户每次注册唯一）
       │
② Windows Hello 对 challenge 做 ECDSA 签名（需用户生物认证）
       │
③ SHA-256(signature) → 32 字节 Windows Hello Key (WHK)
       │
④ 用 WHK 对用户密钥做 XChaCha20-Poly1305 加密
   → { nonce(24字节), ciphertext }
       │
⑤ { nonce, challenge, wrapped_key } 序列化 JSON
       │
⑥ 写入 Windows Credential Manager（CredWriteW, CRED_PERSIST_ENTERPRISE）
   → 所有用户态进程可读，但猜不出密钥，因为 WHK 需要 Windows Hello 签名才能还原

解锁时（Windows 侧 Rust 代码 biometric_v2/windows.rs）:

1. 优先尝试 DpapiSecretKVStore 中已有的密钥（最快，只需 UserConsentVerifier UV 确认）
2. 如果不在内存中，从 Credential Manager 读取包裹的密钥 → Windows Hello 重新签名 challenge → SHA-256 → XChaCha20-Poly1305 解密
3. 解密后的密钥通过 已加密的 native messaging 信道（AES-256-CBC-HMAC-SHA256）发回浏览器


windows crate: DPAPI (CryptProtectMemory、CryptUnprotectMemory)、Windows Hello (KeyCredentialManager、UserConsentVerifier)、Credential Manager (CredWriteW、CredReadW、CredDeleteW)

memsec crate: malloc_sized + mlock，加密密钥内存锁定防止交换到磁盘，memsec::free 释放时自动归零

zeroizing-alloc crate: 全局分配器，所有 free 的内存自动归零后再归还 OS
