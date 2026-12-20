# Installing Rob's DIODE Preflight (team)

You got a file named **RobsDiodePreflight-<version>.pkg** (an installer) or
**Rob's DIODE Preflight.app** (the app itself). Here's how to run it.

The app is **not signed by Apple** (it's an internal team tool), so macOS will warn
the first time. This is expected and safe — you just tell macOS to open it once.

## Install from the .pkg (recommended)

1. Double-click **RobsDiodePreflight-<version>.pkg**.
2. If macOS says *"cannot be opened because it is from an unidentified developer"*:
   - **Right-click** (or Control-click) the `.pkg` → choose **Open** → **Open** again
     in the dialog.
3. Follow the installer. The app lands in **/Applications**.
4. Launch **Rob's DIODE Preflight** from Launchpad or /Applications. The first launch
   may again need **right-click → Open**.

## Or run the .app directly (no install)

1. Drag **Rob's DIODE Preflight.app** to /Applications (or anywhere).
2. **Right-click → Open → Open.** Done — subsequent launches are normal.

## If it still won't open

macOS "quarantines" downloaded files. Clear it in Terminal (one line):

```bash
xattr -dr com.apple.quarantine "/Applications/Rob's DIODE Preflight.app"
```

or, for the installer:

```bash
xattr -dr com.apple.quarantine ~/Downloads/RobsDiodePreflight-*.pkg
```

Then open normally.

## What it does / notes

- Tabs: **Check** (validate a manifest + package), **Generate** (build a manifest),
  **Sign** (sign a TDF manifest via the AWS Diode SDK signer).
- **Virus scanning:** the in-app ClamAV option needs ClamAV installed on your Mac
  (`brew install clamav`). Everything else works without it.
- Questions → ping Rob.
