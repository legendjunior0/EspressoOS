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

Use the same device ID and token that you configure as GitHub Actions secrets:

    ESPRESSO_RELAY_DEVICE_ID=espresso-main
    ESPRESSO_RELAY_TOKEN=REPLACE_WITH_A_RANDOM_32_PLUS_CHARACTER_TOKEN
    ESPRESSO_RELAY_DEVICE_BIND=0.0.0.0:5100
    ESPRESSO_RELAY_SSH_BIND=0.0.0.0:2222

Protect the token:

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
- ESPRESSO_RELAY_TOKEN: random 32–128 character value using letters, digits,
  underscore or hyphen. Put the same value in /etc/espresso-relay/relay.env.
- ESPRESSO_RELAY_DEVICE_ID (optional): espresso-main by default; must match
  the VPS environment.
- ESPRESSO_RELAY_PORT (optional): 5100 by default.

The CI workflow generates kernel/src/relay_config.rs at build time. If the
endpoint or token secrets are missing, it deliberately builds with the remote
relay disabled. Each board should have a unique token. The token is embedded in
the firmware binary, so treat firmware artifacts as confidential.

Before reflashing, configure a non-empty SSH password using the board's
local console and the existing passwd utility (for example, the current
administrative account). Alternatively, install an authorized Ed25519 key.
The firmware checks this at boot and refuses to register if it would fall back
to the compiled development account. Reboot after changing credentials.

Flash the generated ESP32-S3 factory image and connect EspressoOS to Wi-Fi.
The relay service log should show an authenticated device.

## Connect remotely

From your phone or another computer:

    ssh -p 2222 <espressoos-user>@<VPS_PUBLIC_IP>

The username and credentials are checked by EspressoOS, not by the VPS relay.
Before exposing port 2222 publicly, create a strong non-empty SSH password or
configure an Ed25519 public key on the board. Verify the EspressoOS host-key
fingerprint through a trusted local connection before accepting it remotely.

## Current limits

- ESP32 must have an Internet uplink; the tunnel cannot operate with no Wi-Fi
  or other network path.
- One remote SSH session per board at a time.
- Only SSH is forwarded. OTA and dashboard access are not included.
- The VPS must be reachable by public IPv4 from the ESP32.
