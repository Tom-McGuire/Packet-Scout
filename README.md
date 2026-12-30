# Packet Scout

**Analyze PCAP without Wireshark filters — find TCP latency spike delta time, silence LAN chatter, and decode custom UDP protocol hex in seconds.**

Ever opened a noisy `.pcap` or `.pcapng` capture full of ARP, mDNS, SSDP, and DHCP chatter just to stare at a wall of packets while trying to remember cryptic display filters like `tcp.analysis.retransmission && ip.addr == 10.0.0.1`? Or spent twenty minutes hunting for where a sudden latency stall happened, or deciphering an undocumented UDP binary protocol byte by byte? **Packet Scout** replaces filter-syntax memorization with one-click baseline triage, a synchronized $\Delta t$ spike timeline, and an interactive hex inspector that retroactively labels custom protocols in under `50ms`.

📖 **[Read the User Manual (`USER_MANUAL.pdf`)](USER_MANUAL.pdf)** · 🤖 **[Embedded Local AI Guide (`docs/EMBEDDED_LOCAL_AI_GUIDE.md`)](docs/EMBEDDED_LOCAL_AI_GUIDE.md)** · 📦 **[Download Latest Release](https://github.com/Tom-McGuire/Packet-Scout/releases)**

![Packet Scout overview showing the delta-t spike scrubber, Dual-Mode filter bar, virtualized packet table, and Hex/ASCII byte inspector](docs/images/packet-scout-overview.png)

---

## Download & Scout Launcher

Packet Scout is part of the **Network Suite** and works standalone or launched from the unified desktop hub:

- **Recommended Hub:** [**Scout Launcher**](https://github.com/Tom-McGuire/Net-App-Launcher) — install, update, launch, and share device identities across all Scout tools ([Scout Launcher Releases](https://github.com/Tom-McGuire/Net-App-Launcher/releases)).
- **Standalone Binaries:** [**Packet-Scout Releases**](https://github.com/Tom-McGuire/Packet-Scout/releases) — prebuilt desktop archives for Windows (x64), Linux (x64), and macOS (with bundled `packet_scout_cli` worker).

---

## Spike-to-Hex Workflow

Brush any $\Delta t$ timing spike on the timeline, inspect the offending packet, and highlight magic bytes in the hex inspector to create a reusable custom protocol rule:

![Animated workflow showing timeline spike zooming, packet flagging, and magic byte selection in the Hex Inspector](docs/images/packet-scout-spike-hex.gif)

---

## Core Capabilities

### 1. Analyze PCAP Without Wireshark Filters
- **Baseline Triage Mode:** Instantly groups packets into **Expected**, **Unclassified**, and **Unexpected** with a one-click **Silence LAN Chatter** toggle that hides ARP, mDNS, SSDP, NBNS, and DHCP broadcast noise.
- **Quick-Filter Pill Mode:** Toggle Triage Mode off to filter interactively with clickable protocol, source, and destination pills showing live packet counts.
- **Multi-Capture Diff Compare:** Correlate 2 or more captures to surface dropped packets, injected frames, clock skew estimates, out-of-order sequences, and per-hop latency deltas.
- **Syslog Overlay:** Import Syslog Scout JSON/CSV exports or RFC 3164/5424 logs to line device events up directly with capture timestamps.

### 2. Find TCP Latency Spike Delta Time
- **Synchronized $\Delta t$ Timeline Spike Scrubber:** Plots both **Global Capture $\Delta t$** (micro-bursts) and **5-Tuple Stream $\Delta t$** (application stalls and TCP latency spikes).
- **Drag-to-Brush Zoom & Flagged Packets Panel:** Zoom straight into a timing spike, flag packets of interest, and jump between them with per-flag $\Delta t$ readouts.
- **Color-Coded Virtualized Table:** Sub-millisecond bursts (`<0.05ms`) and stalls (`>100ms`) stand out visually in a keyboard-navigable, resizable table.

### 3. Decode Custom UDP Protocol Hex
- **Interactive Hex & ASCII Byte Inspector:** Switch between L4 payload and full Ethernet frame, highlight magic bytes directly, and click **Use Selection as Magic Bytes** to build a rule in seconds.
- **Built-In Entertainment Lighting & ProAV Signatures:** Ships read-only, toggleable definitions for **Art-Net** (UDP `6454`), **sACN / E1.31** (UDP `5568`), and **PTPv2 / Dante Clock Sync** (UDP `319` & `320`) with decoded field slices (`OpCode`, `Sequence`, `Universe`, `Priority`, `DomainNumber`, etc.).
- **Two-Tier Custom Protocol Library:** Match by transport/port/IP (Tier 1) and fixed-offset magic bytes (Tier 2), decode named slices (`uint8`, `uint16Be`, `uint16Le`, `uint32Be`, `uint32Le`, `asciiString`, `hexBytes`), and retroactively re-label the entire SQLite capture in `<50ms`.

---

## Dependencies & Optional Services

Packet Scout cleanly separates its core offline analyzer from optional AI assistance:

- **Core Offline Engine (Zero External Runtime Dependencies):**
  - 100% pure Dart parser & dissector with embedded SQLite (`sqlite3`) — no Wireshark, `tshark`, Npcap, or C/Rust toolchain required to open, dissect, diff, or export `.pcap` / `.pcapng` files.
  - Classic `.pcap` (microsecond & nanosecond, Big/Little Endian) and `.pcapng` (SHB, IDB, EPB) streaming reader.
- **Optional AI Investigation Assistant:**
  - Works offline with a **deterministic local tool engine** by default (`get_capture_summary`, `get_top_talkers`, `find_timing_anomalies`, `suggest_custom_protocol_signature`).
  - Optionally connect a **Cloud Gemini API key** or a **local Ollama / LAN Gemma server** (see [`docs/EMBEDDED_LOCAL_AI_GUIDE.md`](docs/EMBEDDED_LOCAL_AI_GUIDE.md)). Built-in PII masking sanitizes IPs, MACs, and file paths before anything leaves your machine.

---

## Headless CLI (`packet_scout_cli`) & Suite IPC

Every release bundles the pure-Dart `packet_scout_cli` worker alongside the desktop app:

```bash
# Summarize a capture (optionally filtered and including packet records)
packet_scout_cli inspect --file capture.pcapng --protocol Art-Net --include-packets --limit 50 --json

# Compare baseline vs target captures (drops, injected packets, clock skew, latency delta)
packet_scout_cli diff --baseline ingress.pcap --target egress.pcap --json

# List top 5-tuple streams
packet_scout_cli streams --file capture.pcapng --limit 25 --json

# Export filtered packets to CSV or JSON
packet_scout_cli export --file capture.pcapng --format csv --out filtered.csv
```

The desktop GUI also exposes the unified `SuiteControlServer` on **`127.0.0.1:44106`** (supporting `packet_scout_cli gui status|results|shutdown` and `open_pcap` handoffs from **TShark Interface**).

---

## Architecture

```mermaid
flowchart LR
    subgraph Input["Capture File"]
        PCAP[".pcap / .pcapng"]
    end

    subgraph Engine["Pure Dart Processing"]
        Parser["PcapBinaryReader\n(Streaming Reader)"]
        Dissector["PacketDissector\n(L2-L7 + Built-in/Custom Rules)"]
        Delta["Timing & 5-Tuple Flow\nAggregator"]
    end

    subgraph Storage["Embedded Analytical Store"]
        DB[("SQLite Database\n• packets\n• flows\n• timeline_buckets")]
    end

    subgraph UI["Flutter UI & CLI Layer"]
        Timeline["Spike Scrubber"]
        FilterBar["Dual-Mode Filter Bar"]
        Table["Virtualized Table"]
        HexView["Hex/ASCII Inspector"]
        CLI["packet_scout_cli\n(Headless JSON)"]
        AI["AI Assistant (Optional)"]
    end

    PCAP --> Parser --> Dissector --> Delta --> DB
    DB <--> Timeline
    DB <--> FilterBar
    DB <--> Table
    DB <--> HexView
    DB <--> CLI
    DB <--> AI
```

---

## Building From Source

### Prerequisites
- [Flutter SDK](https://docs.flutter.dev/) (Dart `3.13+`)
- Standard desktop build dependencies (e.g. `clang`, `cmake`, `ninja-build`, `libgtk-3-dev`, `libsqlite3-dev` on Linux)

### Run & Verify

```bash
git clone https://github.com/Tom-McGuire/Packet-Scout.git
cd Packet-Scout

flutter pub get
flutter run -d linux   # or -d macos / -d windows

# Build pure-Dart headless CLI worker
dart build cli --target=bin/packet_scout_cli.dart -o build/cli

# Static analysis & tests
flutter analyze
flutter test
```

---

### Note on Windows / macOS Security Prompts

These tools are free and independent projects and are not yet code-signed with expensive commercial certificates:

- **Windows:** If SmartScreen appears, click **"More info"** &rarr; **"Run anyway"**.
- **macOS:** Right-click the `.app` file, select **Open**, and confirm the prompt (or run `xattr -c "Packet Scout.app"` in Terminal).

---

## License

MIT License.
