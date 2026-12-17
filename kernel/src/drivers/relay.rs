#![allow(dead_code)]

use alloc::vec::Vec;

/// EPR1 | id length | device id | client nonce (8 bytes).
pub fn make_hello(client_nonce: &[u8; 8]) -> Vec<u8> {
    let id = crate::relay_config::DEVICE_ID.as_bytes();
    let mut out = Vec::with_capacity(5 + id.len() + client_nonce.len());
    out.extend_from_slice(b"EPR1");
    out.push(id.len() as u8);
    out.extend_from_slice(id);
    out.extend_from_slice(client_nonce);
    out
}

fn proof(
    label: &[u8],
    client_nonce: &[u8; 8],
    server_nonce: &[u8; 32],
    token: &[u8],
) -> [u8; 32] {
    let id = crate::relay_config::DEVICE_ID.as_bytes();
    let mut message = Vec::with_capacity(label.len() + id.len() + 40);
    message.extend_from_slice(label);
    message.extend_from_slice(id);
    message.extend_from_slice(client_nonce);
    message.extend_from_slice(server_nonce);
    crate::drivers::passwd::hmac_sha256(token, &message)
}

/// Verifies server_nonce (32 bytes) + HMAC-SHA256(server transcript), then
/// returns the device proof required to finish mutual authentication.
pub fn verify_server_challenge(
    client_nonce: &[u8; 8],
    challenge: &[u8; 64],
    token: &[u8],
) -> Option<[u8; 32]> {
    let mut server_nonce = [0u8; 32];
    server_nonce.copy_from_slice(&challenge[..32]);
    let expected = proof(
        b"espresso-relay/server/v1",
        client_nonce,
        &server_nonce,
        token,
    );

    let mut diff = 0u8;
    for i in 0..32 {
        diff |= expected[i] ^ challenge[32 + i];
    }
    if diff != 0 {
        return None;
    }

    Some(proof(
        b"espresso-relay/client/v1",
        client_nonce,
        &server_nonce,
        token,
    ))
}

/// Loads the per-board shared token from a root-only persistent file. The
/// token is deliberately not compiled into the public firmware artifact.
pub fn load_token() -> Option<Vec<u8>> {
    let inode = crate::vfs::mount::resolve("/etc/espresso-relay.token").ok()?;
    let meta = inode.meta();
    if meta.uid != 0 || (meta.mode & 0o077) != 0 {
        return None;
    }

    let size = usize::try_from(inode.size()).ok()?;
    if !(32..=130).contains(&size) {
        return None;
    }

    let mut token = alloc::vec![0u8; size];
    let read = inode.read_at(0, &mut token).ok()?;
    if read != size {
        return None;
    }

    while token
        .last()
        .map(|b| *b == b'\n' || *b == b'\r')
        .unwrap_or(false)
    {
        token.pop();
    }
    if !(32..=128).contains(&token.len())
        || !token
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'-')
    {
        return None;
    }
    Some(token)
}

/// Remote access is enabled only with an endpoint configured and at least one
/// deliberate account using a password hash or authorized Ed25519 key. This
/// blocks the compiled development login from being exposed on the Internet.
pub fn configured() -> bool {
    if !crate::relay_config::ENABLED
        || crate::relay_config::DEVICE_ID.is_empty()
        || crate::relay_config::DEVICE_ID.len() > 32
        || crate::relay_config::SERVER_IP == [0, 0, 0, 0]
        || crate::relay_config::SERVER_PORT == 0
    {
        return false;
    }

    match crate::drivers::passwd::read_passwd_state() {
        crate::drivers::passwd::PasswdState::Configured(accounts) => accounts.iter().any(|account| {
            if !account.allows_shell_login() {
                return false;
            }
            let password_is_set = account.password_field.starts_with("$pbkdf2-sha256$");
            let has_key = !crate::drivers::ssh::config::authorized_key_blobs_for(&account.user).is_empty();
            password_is_set || has_key
        }),
        _ => false,
    }
}
