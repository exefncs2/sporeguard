# SporeGuard

**Zero-dependency Python 3 Linux host log & listening-port anomaly scanner (lightweight Host IDS) powered by [SporeFlow](https://github.com/exefncs2/sporeflow) and [SporeVault](https://github.com/exefncs2/sporevault).**

[English](./README.md) | [繁體中文](./README.zh-TW.md) | [AI / Agent Index (`llms.txt`)](./llms.txt) | [SporeFlow (Engine)](https://github.com/exefncs2/sporeflow) | [SporeVault (Storage)](https://github.com/exefncs2/sporevault) | [SporeDesk (P2P Remote)](https://github.com/exefncs2/sporedesk)

---

## 1. Overview & Architectural Trade-Off

**SporeGuard** is a lightweight, monitor-only Linux host security script that audits `systemd-journald` error logs and exposed TCP/UDP listening sockets (`ss`).

While [SporeFlow](https://github.com/exefncs2/sporeflow) and [SporeVault](https://github.com/exefncs2/sporevault) are written in 100% pure Rust for sub-millisecond vector comparison on the hot data path, **SporeGuard intentionally uses a single-file Python 3 standard-library script (`0` third-party `pip` dependencies)**:
1. **Control Plane vs. Data Plane Separation**: Runs as a lightweight hourly `systemd --user` oneshot job (`~0.1s` runtime) orchestrating `journalctl` and `ss`, while offloading vector baseline similarity matching to the Rust sidecars.
2. **Transparent Security Auditing**: Security engineers can inspect every regex (`HIGH_RISK_PATTERNS`), log normalization rule, and fail-closed port allowlist in one readable ~500-line plain-text file without recompiling binaries.
3. **Zero Supply-Chain Footprint**: No `requirements.txt`, no virtual environments, and zero third-party PyPI package risks.

---

## 2. Detection Capabilities & OS Requirements

- **Baseline Learning (`--learn`)**: Normalizes 24 hours of local `journalctl` logs (stripping dynamic timestamps, PIDs, hex addresses, and numbers) and stores clean templates in SporeVault's `security-baseline` cluster.
- **Cursor-Based Incremental Anomaly Scan (`--scan`)**: Tracks `journalctl --cursor-file` across runs and flags `err..emerg` events whose cosine similarity against the learned baseline falls below `0.55`.
- **Mandatory High-Risk Triggers**: Immediately alerts on authentication failures, SELinux `avc: denied` events, and process `segfault` / OOM kills regardless of baseline similarity.
- **Fail-Closed Exposed Port Watchdog**: Inspects `ss -tulnH` and alerts on any non-loopback (`127.0.0.0/8`, `::1`) listening port not explicitly permitted in `~/.config/spore-guard/allowlist.toml`.
- **Alert Rate-Limiting**: Enforces a 2-hour SHA-256 fingerprint cooldown and caps output at 5 alerts per scan to prevent log-flooding.

### Platform Compatibility
- **Supported**: Linux distributions using `systemd` (`journalctl`) and `iproute2` (`ss`) — Fedora, Bazzite, Ubuntu, Debian, Arch, etc.
- **Not supported**: Windows and macOS (host OS logs do not use `systemd-journald`).

---

## 3. Quick Start

### Option A: Native Linux Installation & Hourly Timer (Recommended)

```bash
# 1. Install script (requires local SporeFlow + SporeVault running)
install -m 755 spore-guard.py ~/.local/bin/spore-guard.py

# 2. Build 24-hour normal log baseline
~/.local/bin/spore-guard.py --learn

# 3. Run manual scan or test desktop notification channel
~/.local/bin/spore-guard.py --scan
~/.local/bin/spore-guard.py --test-alert

# 4. Enable automatic hourly systemd --user timer
~/.local/bin/spore-guard.py --set-interval 60
```

### Option B: Read-Only Container Scan on Linux Host

```bash
docker build -t sporeguard:local .
docker run --rm --network host \
  -v /var/log/journal:/var/log/journal:ro \
  -e SPOREVAULT_BASE_URL="http://127.0.0.1:8081" \
  sporeguard:local --scan
```

**All Rights Reserved** — 個人自用與展示專案（未授權商業使用、修改或再散佈，不接受外部 PR 或維護請求）。
