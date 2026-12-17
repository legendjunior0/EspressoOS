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

fn proof(label: &[u8], client_nonce: &[u8; 8], server_nonce: &[u8; 32]) -> [u8; 32] {
    let id = crate::relay_config::DEVICE_ID.as_bytes();
    let mut message = Vec::with_capacity(label.len() + id.len() + 40);
    message.extend_from_slice(label);
    message.extend_from_slice(id);
    message.extend_from_slice(client_nonce);
    message.extend_from_slice(server_nonce);
    crate::drivers::passwd::hmac_sha256(crate::relay_config::TOKEN, &message)
}

/// Verifies server_nonce (32 bytes) + HMAC-SHA256(server transcript), then
/// returns the device proof required to finish mutual authentication.
pub fn verify_server_challenge(
    client_nonce: &[u8; 8],
    challenge: &[u8; 64],
) -> Option<[u8; 32]> {
    let mut server_nonce = [0u8; 32];
    server_nonce.copy_from_slice(&challenge[..32]);
    let expected = proof(b"espresso-relay/server/v1", client_nonce, &server_nonce);

    let mut diff = 0u8;
    for i in 0..32 {
        diff |= expected[i] ^ challenge[32 + i];
    }
    if diff != 0 {
        return None;
    }

    Some(proof(b"espresso-relay/client/v1", client_nonce, &server_nonce))
}

pub fn configured() -> bool {
    if !crate::relay_config::ENABLED
        || crate::relay_config::TOKEN.len() < 32
        || crate::relay_config::DEVICE_ID.is_empty()
        || crate::relay_config::DEVICE_ID.len() > 32
        || crate::relay_config::SERVER_IP == [0, 0, 0, 0]
        || crate::relay_config::SERVER_PORT == 0
    {
        return false;
    }

    // Never expose the built-in development SSH credentials through a public
    // relay. Require at least one explicitly configured account that can log in
    // using a password hash or an authorized Ed25519 key.
    match crate::drivers::passwd::read_passwd_state() {
        crate::drivers::passwd::PasswdState::Configured(accounts) => accounts.iter().any(|account| {
            if !account.allows_shell_login() {
                return false;
            }
            let password_is_set = !account.password_field.is_empty()
                && account.password_field != "x"
                && account.password_field != "*"
                && !account.password_field.starts_with('!');
            let has_key = !crate::drivers::ssh::config::authorized_key_blobs_for(&account.user).is_empty();
            password_is_set || has_key
        }),
        _ => false,
    }
}
