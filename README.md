# LANChat-Next

LANChat-Next is a local-area-network (LAN) chat and file-transfer application with no registration and no central server: devices on the same network discover each other automatically and communicate directly. This is version `0.3.0-beta.1` (application ID `com.lanchat.next`), an independent release forked from [cap153/LANChat](https://github.com/cap153/LANChat).

> Beta pre-release — please read [Known Limitations](#known-limitations) before use.

## Features

- LAN device discovery over UDP broadcast/multicast; discovered peers appear in a device list
- Peer-to-peer text messaging and file transfer with chunked upload/download
- Per-install Ed25519 device identity, trust-on-first-use (TOFU) peer trust, and TLS/mTLS with SPKI pinning for peer connections
- Authenticated WebSocket and HTTP APIs — unauthenticated requests are rejected
- Local SQLite storage for configuration and chat history; no cloud service
- Theme and language customization (Chinese / English interface)

Peer-to-peer transport encryption is provided by TLS. This is not an audited or guaranteed-secure system: treat LAN peers as untrusted until you have confirmed their identity.

## Cross-Network P2P (new in 0.3.0)

Devices on **different networks** (e.g. two offices, each behind its own carrier NAT) can connect directly with WebRTC data channels — no TURN relay and no message/file relay: if a direct path cannot be established, the connection fails instead of being relayed.

- P2P is **off by default**. Enable it in Settings → P2P, configure a signaling server (`wss://…`) and optionally STUN servers (`stun:…`; TURN addresses are rejected). Deploy the included `lanchat-signaling` server (Linux/Windows binaries in the release assets; see [docs/P2P_DEPLOYMENT.md](docs/P2P_DEPLOYMENT.md)) or point it at a server you trust — signaling only coordinates connection setup (signed SDP/ICE exchange) and never carries chat or file content.
- To add a cross-network device: on one device open the P2P panel and generate an invite, copy it to the other device, and import it there. Compare the device fingerprint out-of-band (e.g. read it aloud) and confirm trust in the chat header — importing an invite alone never grants file-transfer rights.
- The device list and chat header show the actual path: `LAN` or `P2P`, with the failure reason when a P2P connection cannot be established. LAN remains preferred whenever both paths work.
- Limitations: direct-only means some NAT combinations (e.g. symmetric-to-symmetric, strict CGNAT) will fail — there is intentionally no TURN fallback. Keep the Android app in the foreground for P2P connections (Android may suspend background networking). Local two-instance tests verify the protocol and business paths; real dual-SIM carrier-NAT traversal is not yet field-verified — see [docs/P2P_DESIGN.md](docs/P2P_DESIGN.md).

## Supported Platforms and Downloads

Download only from the official GitHub Releases page:
<https://github.com/zhihao2022/LANChat-Next/releases/tag/v0.3.0-beta.1>

| Platform | Artifact | Notes |
| --- | --- | --- |
| Windows x64 | `LANChat-Next_0.3.0-beta.1_x64-setup.exe` | NSIS installer, CI-built, unsigned (SmartScreen warning expected) |
| Windows ARM64 | `LANChat-Next_0.3.0-beta.1_arm64-setup.exe` | NSIS installer, CI-built, unsigned (SmartScreen warning expected) |
| Android ARM64 | `LANChat-Next_0.3.0-beta.1_arm64.apk` | Signed with the project release key; package name `com.lanchat.next` (uninstall beta.1–beta.3 first) |
| Standalone Web server | `lanchat-web` (Axum) | Runs on a server or headless host, accessed from a browser; see the browser limitation below |
| Signaling server | `lanchat-signaling` (Axum) | Optional coordinator for cross-network P2P only; serves no chat/file data. See [docs/P2P_DEPLOYMENT.md](docs/P2P_DEPLOYMENT.md) |
| Linux desktop | Build scripts and configuration retained | Not a release target for this version |

## Quick Start

1. Download the artifact for your platform from the official Releases page (link above), then check its SHA-256 against `SHA256SUMS.txt`:

   ```powershell
   Get-FileHash -Algorithm SHA256 .\LANChat-Next_0.3.0-beta.1_x64-setup.exe
   ```

2. Install it. On Windows, run the NSIS installer and choose "More info" → "Run anyway" when SmartScreen warns. On Android, install the APK with:

   ```bash
   adb install LANChat-Next_0.3.0-beta.1_arm64.apk
   ```

   You can also copy the APK to the phone and open it there, allowing installation from unknown sources.

3. Connect the devices to the same LAN (same network segment). The app discovers peers automatically and shows them in the device list.

4. On first contact, confirm/trust the peer (trust-on-first-use, TOFU). Text messages are available after discovery; confirm the peer's identity before exchanging files.

5. Open a peer in the device list to chat, or attach a file to send it with chunked transfer.

For browser access, start `lanchat-web` and open its address in a browser; note the file-sending limitation below.

## Web Browser Mode Limitation

Peer connections use mTLS with SPKI pinning. A browser cannot present the required client certificate, so a browser session cannot send files directly to a peer. Use the desktop or Android app for full file transfer. Web mode still supports text messaging and receiving/downloading files.

## Known Limitations

- Beta pre-release. Windows ↔ Android complete communication (discovery, text, file transfer) was verified by the maintainer on real devices. Emulator CI covers install/launch/UI smoke tests only; it cannot validate ARM64-native behavior or ColorOS specifics.
- Android signing key was rotated in beta.4, so beta.4 cannot be installed over beta.1–beta.3: uninstall the old app first (local identity and chat history are lost). See [docs/ANDROID_SIGNING.md](docs/ANDROID_SIGNING.md).
- File transfer requires explicit peer confirmation: after upgrading, confirm each peer once (fingerprint shown in the chat header) before exchanging files. Text messaging works without confirmation.
- In browser/Web mode you cannot send files directly to peers, because the browser cannot present an mTLS client certificate. Use desktop or Android for file transfer.
- Windows installers are unsigned, so Windows SmartScreen shows a warning ("More info" → "Run anyway").
- Download only from the official GitHub Releases page, and verify files with `Get-FileHash -Algorithm SHA256` against `SHA256SUMS.txt`.

## Build from Source

Full prerequisites and all commands are in [docs/BUILD.md](docs/BUILD.md). The three key commands:

```bash
cd src-tauri && cargo build --release --bin lanchat --features desktop
cd src-tauri && cargo build --release --bin lanchat-web --features web --no-default-features
cd src-tauri && cargo tauri build --target aarch64-pc-windows-msvc --bundles nsis
```

The frontend needs no Node.js build step: `src/` is the shipped frontend (`frontendDist: "../src"` in `tauri.conf.json`).

## Documentation

| Document | Contents |
| --- | --- |
| [AGENTS.md](AGENTS.md) | Repository guide, coding rules, security invariants |
| [docs/BUILD.md](docs/BUILD.md) | Build, packaging and verification |
| [docs/DEVICE_AUTH_DESIGN.md](docs/DEVICE_AUTH_DESIGN.md) | Device identity and authentication design |
| [docs/RELEASE_VERIFICATION.md](docs/RELEASE_VERIFICATION.md) | Release verification checklist |
| [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) | Upstream and third-party notices |

## License and Attribution

The repository includes an MIT `LICENSE`. LANChat-Next modifications are Copyright (c) 2026 zhihao2022 (LANChat-Next modifications). The upstream [cap153/LANChat](https://github.com/cap153/LANChat) is declared MIT by its README without a specific copyright line; upstream code remains cap153's work. See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for details.

Thanks to cap153 for creating LANChat, on which LANChat-Next is based.
