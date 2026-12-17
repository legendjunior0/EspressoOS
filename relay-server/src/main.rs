use std::env;
use std::error::Error;
use std::fs::File;
use std::io::Read;
use std::sync::Arc;
use std::time::Duration;

use hmac::{Hmac, Mac};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;
use tokio::time::sleep;

type HmacSha256 = Hmac<Sha256>;
type DeviceSlot = Arc<Mutex<Option<TcpStream>>>;

const SERVER_LABEL: &[u8] = b"espresso-relay/server/v1";
const CLIENT_LABEL: &[u8] = b"espresso-relay/client/v1";

fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts keys of any size");
    mac.update(message);
    let digest = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

fn transcript(
    label: &[u8],
    device_id: &str,
    client_nonce: &[u8; 8],
    server_nonce: &[u8; 32],
) -> Vec<u8> {
    let mut msg = Vec::with_capacity(label.len() + device_id.len() + 40);
    msg.extend_from_slice(label);
    msg.extend_from_slice(device_id.as_bytes());
    msg.extend_from_slice(client_nonce);
    msg.extend_from_slice(server_nonce);
    msg
}

fn random_nonce() -> Result<[u8; 32], std::io::Error> {
    let mut nonce = [0u8; 32];
    File::open("/dev/urandom")?.read_exact(&mut nonce)?;
    Ok(nonce)
}

async fn authenticate_device(
    mut stream: TcpStream,
    expected_id: &str,
    token: &[u8],
) -> Result<TcpStream, Box<dyn Error + Send + Sync>> {
    let mut header = [0u8; 5];
    stream.read_exact(&mut header).await?;
    if &header[..4] != b"EPR1" {
        return Err("invalid relay handshake magic".into());
    }

    let id_len = header[4] as usize;
    if id_len == 0 || id_len > 32 {
        return Err("invalid device ID length".into());
    }

    let mut id_buf = vec![0u8; id_len];
    stream.read_exact(&mut id_buf).await?;
    let device_id = std::str::from_utf8(&id_buf)?;
    if device_id != expected_id {
        return Err("unexpected device ID".into());
    }

    let mut client_nonce = [0u8; 8];
    stream.read_exact(&mut client_nonce).await?;

    let server_nonce = random_nonce()?;
    let server_mac = hmac_sha256(
        token,
        &transcript(SERVER_LABEL, device_id, &client_nonce, &server_nonce),
    );
    stream.write_all(&server_nonce).await?;
    stream.write_all(&server_mac).await?;
    stream.flush().await?;

    let mut client_mac = [0u8; 32];
    stream.read_exact(&mut client_mac).await?;
    let expected_mac = hmac_sha256(
        token,
        &transcript(CLIENT_LABEL, device_id, &client_nonce, &server_nonce),
    );
    if !bool::from(client_mac.ct_eq(&expected_mac)) {
        return Err("device proof did not match".into());
    }

    stream.set_nodelay(true)?;
    Ok(stream)
}

async fn wait_for_device(slot: &DeviceSlot) -> Option<TcpStream> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    loop {
        if let Some(stream) = slot.lock().await.take() {
            return Some(stream);
        }
        if tokio::time::Instant::now() >= deadline {
            return None;
        }
        sleep(Duration::from_millis(200)).await;
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let device_id = env::var("ESPRESSO_RELAY_DEVICE_ID")
        .map_err(|_| "ESPRESSO_RELAY_DEVICE_ID is required")?;
    let token_text = env::var("ESPRESSO_RELAY_TOKEN")
        .map_err(|_| "ESPRESSO_RELAY_TOKEN is required")?;

    if device_id.is_empty()
        || device_id.len() > 32
        || !device_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
    {
        return Err("device ID must be 1..32 ASCII letters, digits, '.', '_' or '-'".into());
    }
    if token_text.len() < 32
        || token_text.len() > 128
        || !token_text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
    {
        return Err("relay token must be 32..128 ASCII letters, digits, '_' or '-'".into());
    }

    let token = Arc::<[u8]>::from(token_text.into_bytes());
    let device_bind =
        env::var("ESPRESSO_RELAY_DEVICE_BIND").unwrap_or_else(|_| "0.0.0.0:5100".to_string());
    let ssh_bind =
        env::var("ESPRESSO_RELAY_SSH_BIND").unwrap_or_else(|_| "0.0.0.0:2222".to_string());

    let device_listener = TcpListener::bind(&device_bind).await?;
    let ssh_listener = TcpListener::bind(&ssh_bind).await?;
    let slot: DeviceSlot = Arc::new(Mutex::new(None));

    println!("[relay] device listener: {device_bind}");
    println!("[relay] SSH ingress: {ssh_bind}");
    println!("[relay] waiting for device '{device_id}' (one remote SSH session at a time)");

    let device_slot = Arc::clone(&slot);
    let expected_id = device_id.clone();
    let device_token = Arc::clone(&token);
    tokio::spawn(async move {
        loop {
            match device_listener.accept().await {
                Ok((stream, peer)) => {
                    let slot = Arc::clone(&device_slot);
                    let expected_id = expected_id.clone();
                    let token = Arc::clone(&device_token);
                    tokio::spawn(async move {
                        match tokio::time::timeout(
                            Duration::from_secs(10),
                            authenticate_device(stream, &expected_id, &token),
                        )
                        .await
                        {
                            Ok(Ok(stream)) => {
                                println!("[relay] authenticated device '{expected_id}' from {peer}");
                                *slot.lock().await = Some(stream);
                            }
                            Ok(Err(error)) => {
                                eprintln!("[relay] rejected {peer}: {error}");
                            }
                            Err(_) => {
                                eprintln!("[relay] dropped {peer}: registration handshake timed out");
                            }
                        }
                    });
                }
                Err(error) => eprintln!("[relay] device accept failed: {error}"),
            }
        }
    });

    loop {
        let (mut client, peer) = ssh_listener.accept().await?;
        client.set_nodelay(true)?;
        let slot = Arc::clone(&slot);
        tokio::spawn(async move {
            let Some(mut device) = wait_for_device(&slot).await else {
                let _ = client
                    .write_all(b"EspressoOS is offline or busy\r\n")
                    .await;
                let _ = client.shutdown().await;
                eprintln!("[relay] refused SSH client {peer}: device offline/busy");
                return;
            };

            println!("[relay] forwarding SSH client {peer} to EspressoOS");
            match tokio::io::copy_bidirectional(&mut client, &mut device).await {
                Ok((to_device, to_client)) => {
                    println!(
                        "[relay] SSH session {peer} closed (client->device {to_device} bytes, device->client {to_client} bytes)"
                    );
                }
                Err(error) => eprintln!("[relay] SSH bridge {peer} failed: {error}"),
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hmac_transcript_is_bound_to_device_and_nonce() {
        let cn = [0x11; 8];
        let sn = [0x22; 32];
        let a = transcript(SERVER_LABEL, "esp32-main", &cn, &sn);
        let b = transcript(SERVER_LABEL, "esp32-other", &cn, &sn);
        assert_ne!(
            hmac_sha256(b"0123456789abcdef0123456789abcdef", &a),
            hmac_sha256(b"0123456789abcdef0123456789abcdef", &b)
        );
    }

    #[test]
    fn client_and_server_labels_are_separate() {
        let cn = [0x11; 8];
        let sn = [0x22; 32];
        let server = transcript(SERVER_LABEL, "esp32-main", &cn, &sn);
        let client = transcript(CLIENT_LABEL, "esp32-main", &cn, &sn);
        assert_ne!(server, client);
    }
}
