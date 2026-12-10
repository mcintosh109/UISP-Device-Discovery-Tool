# UISP Device Discovery Tool

Finds Ubiquiti devices on your network (airMAX, Wave, LTU, airFiber, EdgeRouter, EdgeSwitch, UFiber, UniFi, ...)
using Ubiquiti's discovery protocol on UDP port 10001 — the same one UISP, WiFiman and the old
Ubiquiti Device Discovery Tool use.

Runs on any Windows 10/11 PC with nothing to install: as one `.exe`, or as plain PowerShell 5.1 scripts.

![screenshot](docs/screenshot.png)

## Download the .exe (easiest)

**`UISP-Discovery.exe`** is a single file: no install, nothing else needed (uses .NET Framework 4.8, built into Windows 10/11).

1. On GitHub, open the **Actions** tab and click the newest green **Build EXE** run.
2. Under **Artifacts**, download **UISP-Discovery** (a zip) and unzip it.
3. Double-click `UISP-Discovery.exe`.

The .exe is a normal compiled C# program (source in `src/`), not a packed script. It is built automatically
by GitHub on every push (`.github/workflows/build.yml`). It is not code-signed, so Windows SmartScreen may
say "Windows protected your PC": click **More info** > **Run anyway**, or have IT allow/sign it.

## GUI (PowerShell version)

The same window, as a script: double-click **`UISP-Discovery.bat`**. The window scans as soon as it opens.

- **Scan** searches every network the PC is connected to (broadcast).
- **Extra subnets** (optional): routed ranges to probe address by address, e.g. `10.20.0.0/24, 10.30.0.0/23` (/16 to /32).
  Broadcasts don't cross routers, so use this for towers and sites behind a router.
- **Listen (s)**: how long to wait for replies.
- **Filter**: shows only rows containing the text.
- **Double-click** a device to open its web UI. **Right-click** for http/https, SSH, continuous ping, and copying the IP, MAC or rows.
- **Export CSV...** saves the results as CSV or JSON.

Your subnets and listen time (shared by the .exe and the script) are remembered in `%APPDATA%\UISP-Discovery\settings.json`.

## Command line

Run from the folder that holds the script:

```powershell
.\Find-UbntDevices.ps1                                          # broadcast on all local networks
.\Find-UbntDevices.ps1 -Subnet 10.20.0.0/24,10.30.0.0/23 -Timeout 5
.\Find-UbntDevices.ps1 -Csv devices.csv
.\Find-UbntDevices.ps1 -Json
.\Find-UbntDevices.ps1 -PassThru | Where-Object Model -like '*LTU*'
```

If scripts are blocked: `powershell -ExecutionPolicy Bypass -File .\Find-UbntDevices.ps1`

## Nothing found?

- The PC must be on the same layer-2 network as the devices, or use `-Subnet` / **Extra subnets**.
- Windows Firewall must let the program (`UISP-Discovery.exe` or PowerShell) receive UDP replies (allow it if Windows asks).
- Discovery must be enabled on the device (it is by default on most Ubiquiti firmware).

## Antivirus / EDR (SentinelOne, Defender, ...)

- Use the compiled `UISP-Discovery.exe` from GitHub Actions, or the `.ps1` scripts via `UISP-Discovery.bat`.
  **Don't pack the PowerShell scripts into an `.exe`** (e.g. with PS2EXE): security tools treat packed
  PowerShell executables as malware and will kill or quarantine them.
- The launcher starts PowerShell hidden with `-ExecutionPolicy Bypass`. That is harmless here, but some
  EDR policies flag it. If yours does, ask IT to allow this folder or sign the scripts.
- **Extra subnets** sends a probe to every address in the range, which a network monitor may report as a
  scan. Plain broadcast discovery (no extra subnets) is much quieter.
