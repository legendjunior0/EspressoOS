# EspressoOS reverse SSH relay

This service lets the ESP32-S3 initiate an outbound connection to your VPS. A
remote SSH client connects to the VPS, and the VPS forwards that SSH stream over
the already-open device connection. No port forwarding to the ESP32 is needed.

This is an SSH-only relay. It does not expose the OTA listener or HTTP services.

## Network ports

- TCP 5100: ESP32 device registration and HMAC-SHA256 mutual authentication.
- TCP 2222: public SSH ingress forwarded to EspressoOS SSH port 22.

One remote SSH session per board is supported at a time. Direct LAN SSH on
port 22 remains available. The board still needs an Internet uplink, normally
a Wi-Fi access point.

The outer TCP tunnel uses an HMAC challenge-response to authenticate both
ends. It is not TLS. SSH encryption and authentication remain end-to-end
between your SSH client and EspressoOS; the VPS only relays the SSH byte
stream. Do not reuse this service as a general-purpose tunnel.

## Build and install the VPS service

The firmware CI workflow builds the espresso-relay-server executable as an
artifact. Download that artifact from the successful GitHub Actions run.

On Ubuntu 24.04, install it:

    sudo install -d -m 0755 /opt/espresso-relay
    sudo install -m 0755 espresso-relay-server /opt/espresso-relay/espresso-relay-server
    sudo install -d -m 0700 /etc/espresso-relay
    sudo nano /etc/espresso-relay/relay.env

Generate a fresh token on the VPS:

    openssl rand -hex 32

Put the token in the VPS environment file, with the same device ID that will
be embedded in the firmware:

    ESPRESSO_RELAY_DEVICE_ID=espresso-main
    ESPRESSO_RELAY_TOKEN=PASTE_THE_GENERATED_HEX_TOKEN_HERE
    ESPRESSO_RELAY_DEVICE_BIND=0.0.0.0:5100
    ESPRESSO_RELAY_SSH_BIND=0.0.0.0:2222

Protect the token and create the service account:

    sudo chmod 600 /etc/espresso-relay/relay.env
    sudo useradd --system --no-create-home --shell /usr/sbin/nologin espresso-relay

Create /etc/systemd/system/espresso-relay.service:

    [Unit]
    Description=EspressoOS reverse SSH relay
    After=network-online.target
    Wants=network-online.target

    [Service]
    Type=simple
    EnvironmentFile=/etc/espresso-relay/relay.env
    ExecStart=/opt/espresso-relay/espresso-relay-server
    Restart=always
    RestartSec=3
    User=espresso-relay
    Group=espresso-relay
    NoNewPrivileges=true
    PrivateTmp=true
    ProtectSystem=strict
    ProtectHome=true

    [Install]
    WantedBy=multi-user.target

Enable it:

    sudo systemctl daemon-reload
    sudo systemctl enable --now espresso-relay
    sudo systemctl status espresso-relay

Allow TCP 5100 and 2222 in both the VPS firewall and the cloud provider's
network security list:

    sudo ufw allow 5100/tcp
    sudo ufw allow 2222/tcp

## Configure the firmware build

Add these repository Actions secrets in Settings → Secrets and variables →
Actions:

- ESPRESSO_RELAY_IPV4: VPS public IPv4 address. Use the actual origin IPv4,
  not a Cloudflare-proxied DNS address.
- ESPRESSO_RELAY_DEVICE_ID (optional): espresso-main by default; must match
  the VPS environment.
- ESPRESSO_RELAY_PORT (optional): 5100 by default.

The shared HMAC token is intentionally NOT a GitHub Actions secret and is
never embedded in the firmware. This repository is public, so the firmware
image can be downloaded by anyone. The CI workflow only embeds the public
relay endpoint and device ID.

## Provision the board locally

Before enabling remote access, use the board's local console to set a non-empty
SSH password using the existing passwd utility (the firmware requires its
PBKDF2 password hash format), or install an authorized Ed25519 public key.
The relay refuses to register if the board would fall back to its compiled
development login.

Copy the exact token generated on the VPS into a root-only persistent file on
the ESP32. From a root shell on EspressoOS:

    printf '%s' 'PASTE_THE_SAME_HEX_TOKEN_HERE' > /etc/espresso-relay.token
    chmod 600 /etc/espresso-relay.token
    ls -l /etc/espresso-relay.token

The file must be owned by root and must not be readable by group or others.
The firmware loads it once at boot. Reboot after setting the password/key and
token file.

Flash the generated ESP32-S3 factory image, connect EspressoOS to Wi-Fi, and
check the VPS logs for an authenticated device registration.

## Connect remotely

From your phone or another computer:

    ssh -p 2222 <espressoos-user>@<VPS_PUBLIC_IP>

The username and credentials are checked by EspressoOS, not by the VPS relay.
Verify the EspressoOS host-key fingerprint through a trusted local connection
before accepting it remotely.

## Current limits

- ESP32 must have an Internet uplink; the tunnel cannot operate with no Wi-Fi
  or other network path.
- One remote SSH session per board at a time.
- Only SSH is forwarded. OTA and dashboard access are not included.
- The VPS must be reachable by public IPv4 from the ESP32.
