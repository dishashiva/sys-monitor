# Sentinel desktop application handover

8 December 2026

In this handover I’ll walk you through running Sentinel, reading its output, and tracing an event through the Rust code. Start with local collection. Once you can see the device metrics and understand the Activity view, try AI analysis or the ELK lab if you need them.

## 1. Get the desktop app running

Sentinel opens its own desktop window. It collects basic system metrics and a recent snapshot of system logs. You need a graphical desktop session, Rust and Cargo, and the current source checkout. The Windows build uses the MSVC toolchain and Windows SDK to embed the app icon. Windows collection uses PowerShell. Linux collection needs systemd’s journalctl and permission to read the relevant journal.

Use the checkout that contains src/desktop.rs, build.rs, and assets/sentinel.png. The desktop build uses the current Rust source checkout.

Run these commands from the project directory in PowerShell. Copy the example only if you do not already have a .env file.

```powershell
rustc --version
cargo --version
if (!(Test-Path .env)) { Copy-Item .env.example .env }
cargo run --locked
```

On Linux, use `test -f .env || cp .env.example .env` before running Cargo. On the original Windows development machine, use `cargo +1.93.0 run --locked` if the default toolchain fails and Rust 1.93.0 is installed.

Leave LOG_SOURCE=local and the optional integrations disabled for the first run. Wait for Overview to show the host name and sample time. Close the window to stop monitoring. For a standalone executable, run `cargo build --release --locked`. Look in target/release for sentinel_monitor.exe on Windows or sentinel_monitor on Linux. Launch it with the project directory as the working directory so the app can load .env.

## 2. Read the three screens

- **Overview** shows CPU utilization, memory usage, process count, cumulative network interface traffic, log collector status, and the last sample time. Sent and received totals measure interface traffic, so they cannot identify which application used the network.
- **Activity** displays eight events per page. Each entry shows the source, message, and severity. Warnings are yellow. Errors and critical events are red. Valid timestamps appear in the device’s local time, and hovering the time reveals the source value.
- **AI analysis** has an Analyze logs action and expandable Findings. The action becomes available after AI is configured and events have loaded. Expand a finding to see its evidence, analysis, and recommended action. The app uses a fixed light theme and the Sentinel shield icon.

With local collection, Windows reads System and Application events at Warning, Error, or Critical level through Get-WinEvent. Linux reads warnings and higher severities from journalctl’s JSON output. Each snapshot covers up to 50 entries from the preceding 24 hours. The worker sleeps for 30 seconds between cycles, so collection and alert delivery can add time to the refresh interval.

When investigating a warning, start with its timestamp and source, then read the message. Compare nearby entries for context. An empty page can mean that no events matched the current source and window. Check the collector status before assuming collection succeeded.

## 3. Follow the code and data flow

Rust compiles the source into an executable. Cargo resolves dependencies, builds the app, and runs tests. Cargo.toml declares dependencies and Cargo.lock fixes their resolved versions, which is why the guide uses --locked.

- **src/main.rs** is the entry point. main loads .env, starts the Tokio background runtime, and opens the native eframe window. collect reads metrics through sysinfo and translates OS logs into a common Event structure.
- **src/main.rs** also contains collect_elk and elk_events. These functions query Elasticsearch and map the resulting documents into the same Event structure. Elasticsearch mode replaces the local event list while CPU, memory, and process metrics still describe the machine running Sentinel.
- **src/desktop.rs** draws the three views with egui. The UI reads the latest Snapshot from shared memory and starts requested AI analysis on the background runtime. It receives the result through a channel, which keeps the window responsive.
- **build.rs and assets/** package the Windows executable icon. The PNG also supplies the native window icon. **elk/** holds the optional ingestion lab. **static/index.html** is a legacy browser asset that the native entry point does not serve.

To trace one log entry, follow collect or collect_elk into Event, then look at the Snapshot published by main. In desktop.rs, find the Activity branch that reads snapshot.events. A Finding is separate from an Event. It represents an AI report or a potential security alert. Both snapshots and findings are held in memory.

## 4. Configure AI and alerts

Edit .env in the project directory and restart Sentinel after changing settings. Keep credentials in your local .env and out of Git. The example file contains placeholders.

- **AI analysis** needs ENABLE_AI=true and a valid NVIDIA_API_KEY. In AI analysis, select Analyze logs. The app sends the collected event snapshot to NVIDIA NIM. Set NVIDIA_MODEL in .env to choose a model; if it is omitted or empty, the app uses nvidia/nemotron-3.5-bolt-e4b. The log reader summarizes evidence, the root-cause stage evaluates possible explanations, and the remediation stage recommends next steps. Each later stage receives the previous stage’s output.
- **Desktop alerts** need ENABLE_ALERTS=true and a working desktop notification service. The assessor looks for four phrases in event messages, including “malware detected” and “threat detected.” It creates a finding even if alert delivery is disabled.
- **Gmail alerts** additionally need GMAIL_ADDRESS, GMAIL_APP_PASSWORD, and ALERT_EMAIL. Use a Gmail app password in place of your normal sign-in password. Run a debug build from a terminal when diagnosing SMTP errors because delivery failures are written to standard error.

Review whether the log data may be shared before turning on AI. The initial request can contain real host and application details from the collected records. Treat AI findings as guidance for manual investigation. The app does not execute fixes. Phrase-based findings can be wrong, and deduplication is limited to the current run.

## 5. Connect the optional ELK lab

ELK stands for Elasticsearch, Logstash, and Kibana. Winlogbeat reads Windows Event Logs, or Filebeat reads selected Linux log files. Beats sends events to Logstash on port 5044. Logstash forwards them to Elasticsearch on port 9200, where they become searchable. Kibana on port 5601 and Sentinel both read from Elasticsearch.

1. Start the Docker engine. From the project directory, run the command below and use `docker compose -f elk/compose.yaml ps` to check the services.
2. Install the matching 9.2.0 Beat on the machine hosting this lab. Use elk/winlogbeat.yml on Windows or elk/filebeat.yml on Linux with the corresponding service. The Windows example includes Security logs, which depend on audit configuration and permissions. The Linux example uses common files under /var/log. Journal-only systems need a different Filebeat input.
3. Open Kibana at http://127.0.0.1:5601. Once Elasticsearch has received events, create the sentinel-events-* data view with @timestamp as its time field. Look for events in Discover.
4. Set LOG_SOURCE=elasticsearch, ELASTICSEARCH_URL=http://127.0.0.1:9200, and ELASTICSEARCH_INDEX=sentinel-events-* in .env. Restart Sentinel, then check the collector status and compare Activity with Kibana. The Activity list remains limited to the 50 most recent events in the last 24 hours. Set LOG_SOURCE=local and restart to return to OS logs.

```powershell
docker compose -f elk/compose.yaml up -d
```

This Compose lab binds ports to localhost and disables Elasticsearch authentication and TLS. Use it only on a trusted local development machine. For a separately secured remote Elasticsearch instance, the app requires HTTPS and supports an encoded ELASTICSEARCH_API_KEY. Wazuh integration is outside the current implementation.

## 6. Troubleshoot and verify the handover

- **The window does not open.** Run Cargo from the current checkout in a graphical session and read the terminal error. On Windows, verify that the Rust MSVC toolchain and Windows SDK are available.
- **Activity is empty or unavailable.** Confirm the source in .env, check the collector message, then check whether the running account can read the selected logs. For Elasticsearch, check Docker, the Beat output, the index name, and the time window in Kibana. Sentinel clears the event list on an Elasticsearch failure.
- **Analyze logs is disabled.** Confirm ENABLE_AI=true, the NVIDIA key, and at least one collected event. Restart after changing .env. If the request fails, check the status shown in the app and connectivity to NVIDIA.
- **An email did not arrive.** Confirm alerts are enabled, all three Gmail settings are populated, and a new matching event produced a finding. Look for SMTP errors in the debug terminal.

For the first handover exercise, start in local mode, read the last sample time, find a warning in Activity, and trace it into the Event structure. Then run the test and explain where you would look if Elasticsearch reported an empty result.

```powershell
cargo test --locked
docker compose -f elk/compose.yaml config --quiet
```

The recorded Windows build and automated Elasticsearch mapping test passed. Compose syntax was checked. Live Linux collection, the full ELK pipeline, NVIDIA requests, and alert delivery still need end-to-end verification. The 50-event snapshot can miss bursts and provides no persistent incident history. Sentinel does not track comprehensive browsing, installs, downloads, or individual network connections.
