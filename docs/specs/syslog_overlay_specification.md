# Feature Specification: Syslog Overlay & Timeline Correlation

## Summary
Allow users to import filtered syslog exports (`.csv` or `.json` from **Syslog Scout** / `syslog-server`, plus optional raw `.log`/`.txt` RFC 3164/5424 files) into **Packet Inspector** and overlay them chronologically alongside PCAP/PCAPNG packet data.

Each imported syslog entry appears as a **severity-colored marker line** both on the **Timeline Spike Scrubber** and inline in the **Packet Table**, and can be clicked to inspect the full log message and metadata. Because device/syslog clocks often differ from capture host clocks, users can adjust a **clock offset (`± ms / s`)** or click **"Align to Selected Packet"** to synchronize the two timelines.

---

## Workflow
1. In **Syslog Scout** (`syslog-server`), filter logs by device, IP, severity, or keyword and export via **Export → CSV** or **Export → JSON**.
2. In **Packet Inspector**, load a `.pcap`/`.pcapng` capture and click **Import Syslog** in the Top Control Bar (or an overlay control).
3. Packet Inspector parses the syslog timestamps and overlays severity-colored marker lines onto the timeline and packet table.
4. Click any colored syslog marker line to view the full syslog entry (timestamp, severity, facility, source IP/device name, app/PID, message, raw payload) and optionally adjust clock skew.

---

## Technical Design

### 1. Domain Model (`lib/domain/models/syslog_overlay_entry.dart`)
- `id` (`String`)
- `timestampUs` (`int` — parsed from ISO-8601 `Received At` / `receivedAt` or RFC 3164/5424 timestamp)
- `remoteIp` (`String`)
- `hostname` (`String`)
- `deviceName` (`String`)
- `severity` (`String` — e.g., `EMERG`, `ALERT`, `CRIT`, `ERR`, `WARN`, `NOTICE`, `INFO`, `DEBUG`)
- `facility` (`String`)
- `appName` (`String`)
- `procId` (`String`)
- `message` (`String`)
- `rawPayload` (`String`)

### 2. Import Service (`lib/data/services/import/syslog_overlay_import_service.dart`)
- **Syslog Scout JSON**: Supports JSON array (or `logs` / `records` wrapper) produced by `ExportService.logsToJson` (`receivedAt`, `remoteIp`, `severity`, `facility`, `hostname`, `customDeviceName`, `appName`, `procId`, `message`, `rawPayload`).
- **Syslog Scout CSV**: Supports CSV header produced by `ExportService.logsToCsv` (`ID`, `Received At`, `Remote IP`, `Remote Port`, `Transport`, `Severity`, `Facility`, `Hostname`, `Device Name`, `MAC Address`, `App / Tag`, `PID`, `Message`, `Raw Payload`) using the existing `csv` package.
- **Plain RFC 3164/5424 `.log`/`.txt` fallback** (optional best-effort line parser).

### 3. ViewModel State & Clock Alignment (`InspectorViewModel`)
- `_syslogEntries` (`List<SyslogOverlayEntry>`, sorted by `timestampUs`)
- `_syslogOffsetUs` (`int`, default `0`) — applied as `adjustedTimestampUs = entry.timestampUs + _syslogOffsetUs`
- `_selectedSyslogEntry` (`SyslogOverlayEntry?`)
- `_showSyslogOverlay` (`bool`, default `true` when entries are loaded)
- Actions:
  - `importSyslogEntries(List<SyslogOverlayEntry> entries, {String? fileName})`
  - `setSyslogOffsetUs(int offsetUs)`
  - `alignSyslogToSelectedPacket(SyslogOverlayEntry entry)` → sets `_syslogOffsetUs = _selectedPacket!.timestampUs - entry.timestampUs`
  - `selectSyslogEntry(SyslogOverlayEntry? entry)`
  - `toggleSyslogOverlay()` / `clearSyslogOverlay()`

### 4. UI Integration
1. **Top Control Bar (`InspectorTopControlBar`)**:
   - Add an **Import Syslog** button (or menu item) when a capture is loaded (or always available), plus a quick indicator/clear action when syslog entries are loaded.
2. **Timeline Spike Scrubber (`TimelineSpikeScrubber`)**:
   - Draw thin vertical severity-colored marker lines across the `BarChart` at each entry's `(adjustedTimestampUs - captureStartUs) / captureDurationUs * width` position (red for `ERR`/`CRIT`/`ALERT`/`EMERG`, amber for `WARN`, cyan/blue for `INFO`/`NOTICE`/`DEBUG`).
   - Clicking a marker selects the syslog entry and scrolls the packet table to that timestamp.
   - Include a compact **Syslog Offset (`± ms/s`)** nudge control in the timeline header when syslog entries are loaded.
3. **Packet Table (`PacketTableView`)**:
   - Interleave visible `_packets` and `_syslogEntries` (respecting active time-window zoom) by `timestampUs` / `adjustedTimestampUs`.
   - Render each syslog entry as a compact, full-width, severity-colored horizontal marker row (`[SYSLOG] <Time> • <Severity> • <Device/IP> • <App>: <Message>`).
   - **Click-to-Inspect**: Tapping a syslog row selects it and opens a detail dialog/popover (or bottom detail view) displaying the full message, raw payload, metadata, **"Jump to Nearest Packet"**, and **"Align Clock to Selected Packet"**.

---

## Acceptance Criteria
- [ ] Imports `.csv` and `.json` exports from Syslog Scout (`syslog-server`) accurately, converting `Received At` / `receivedAt` to microsecond timestamps.
- [ ] Renders severity-colored vertical marker lines on `TimelineSpikeScrubber` and inline clickable colored rows in `PacketTableView` sorted chronologically with packets.
- [ ] Clicking a syslog marker displays the full syslog message and metadata.
- [ ] Supports manual clock-offset adjustment (`± ms / s`) and one-click **"Align to Selected Packet"** synchronization, updating marker positions immediately.
- [ ] Clearing the capture or clearing the syslog overlay resets all overlay state cleanly.
- [ ] Covered by unit tests (CSV/JSON parsing + clock-offset calculation) and widget tests (inline row rendering, click-to-inspect, timeline markers), with `flutter analyze` and `flutter test` passing.
