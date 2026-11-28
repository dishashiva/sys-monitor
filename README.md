# Sentinel

A local Rust system-monitoring dashboard for Windows and Linux. It samples CPU, memory, process count and cumulative network interface traffic, reads recent warning/error logs, and optionally sends log excerpts through three NVIDIA NIM analysis stages.

## Run

Install Rust, then run `cargo run --release` and open http://127.0.0.1:47831. The server listens on localhost only. Collection refreshes every 30 seconds. On Linux, `journalctl` must be installed and the account must have permission to read the desired journal; on Windows, PowerShell and Event Log access are required. Collector errors are displayed in the dashboard.

Edit `.env` before starting. Add `NVIDIA_API_KEY` and set `ENABLE_AI=true` to enable the Analyze logs button. Analysis sends the collected log excerpts to NVIDIA; they can contain sensitive information. Set `ENABLE_ALERTS=true`, `GMAIL_ADDRESS`, `GMAIL_APP_PASSWORD`, and `ALERT_EMAIL` to enable email alerts. Desktop notifications also require a working desktop notification service. Restart after changing settings. Never commit `.env` or share credentials.

## Scope and limitations

Windows System and Application logs and Linux journal warnings/errors are the current sources. Visibility depends on OS audit settings, permissions, installed security software, and whether applications write events there. This is not comprehensive browsing history, download/install tracking, per-connection network monitoring, traffic inspection, antivirus, intrusion detection, or an endpoint security product. Network numbers are interface totals since boot, not per-app traffic. High-severity alerts currently use a small phrase match on collected logs and can miss threats or raise false alarms; alerts are best effort and email failures appear on stderr. A restart clears findings and alert deduplication.

The three AI stages run only when requested; their output is advisory and can be incorrect. No automatic system remediation is implemented. This deliberately avoids executing arbitrary model output; serious issues require human investigation. The dashboard must be kept local and is intended for a trusted single-user machine.
