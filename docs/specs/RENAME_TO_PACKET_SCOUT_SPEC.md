# Specification: Full Clean Rename — `Packet-Inspector` $\rightarrow$ `Packet-Scout` (Option 2)

> **Prerequisite:** Rename the GitHub repository in GitHub Settings (`Settings -> General -> Repository name`) from `Packet-Inspector` to `Packet-Scout`, and update the local git remote:
> ```bash
> git remote set-url origin git@github.com:Tom-McGuire/Packet-Scout.git
> ```

---

## 1. Naming Mapping

| Item | Old Value | New Value |
| :--- | :--- | :--- |
| **Display Name** | `Packet Inspector` | `Packet Scout` |
| **Top Bar Title** | `PACKET INSPECTOR` | `PACKET SCOUT` |
| **GitHub Repo** | `Tom-McGuire/Packet-Inspector` | `Tom-McGuire/Packet-Scout` |
| **Dart Package (`pubspec.yaml`)** | `packet_inspector` | `packet_scout` |
| **Executable / Binary Name** | `packet_inspector` | `packet_scout` |
| **App / Bundle ID** | `...packet_inspector` | `com.tommcguire.packet_scout` (match existing prefix) |
| **User Manual URL** | `.../Packet-Inspector/blob/main/USER_MANUAL.pdf` | `.../Packet-Scout/blob/main/USER_MANUAL.pdf` |

---

## 2. Implementation Checklist

1. **Dart Package & Imports**:
   - Update `name: packet_scout` in `pubspec.yaml` and update the description.
   - Replace all `package:packet_inspector/` imports across `lib/` and `test/` with `package:packet_scout/`.
   - Run `flutter pub get`.
2. **UI Branding & Documentation**:
   - Update `MaterialApp.title`, Top Control Bar title/subtitle, Demo Walkthrough copy, About/Help dialogs, and `USER_MANUAL.pdf` URL (`https://github.com/Tom-McGuire/Packet-Scout/blob/main/USER_MANUAL.pdf`).
   - Update `README.md` and `USER_MANUAL.pdf` (if already generated).
3. **Desktop Platform Packaging**:
   - **Linux**: `linux/CMakeLists.txt` (`BINARY_NAME`, `APPLICATION_ID`), `linux/my_application.cc` (window title), and any `.desktop` packaging scripts.
   - **Windows**: `windows/CMakeLists.txt`, `windows/runner/main.cpp` (window title), `windows/runner/Runner.rc` (`FileDescription`, `ProductName`, `InternalName`, `OriginalFilename`), and `windows/installer/*.iss` (Inno Setup app name, output filename, executable name).
   - **macOS**: `macos/Runner/Configs/AppInfo.xcconfig` (`PRODUCT_NAME`, `PRODUCT_BUNDLE_IDENTIFIER`).
4. **CI / Release Workflows**:
   - Update `.github/workflows/release.yml` (and `ci.yml` if applicable) so built Windows/Linux/macOS zip, `.deb`, and Inno Setup installer filenames use `packet_scout` / `Packet-Scout`.
5. **Verification**:
   - Search codebase for remaining `packet_inspector` / `Packet Inspector` strings (preserving intentional migration/legacy references if any).
   - Run `flutter analyze` and `flutter test` with zero errors.
