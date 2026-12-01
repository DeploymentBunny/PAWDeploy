# PAWWIM2VHDUI.ps1 - Graphical Image Conversion Tool

## What Is It?

PAWWIM2VHDUI.ps1 is a Windows Forms front-end for Convert-PAWWIM2VHD.ps1.

It gives you a point-and-click interface to build a conversion command, validates the input fields, and then starts conversion in a new PowerShell window.

In short: instead of manually typing all parameters for Convert-PAWWIM2VHD.ps1, you can fill in the form and click Convert.

> **Edition:** This tool is included in both editions.

---

## Why Use It?

The command-line converter has many options (layout, VHD type, index, SxS, packages, features, and more). The UI helps reduce mistakes by:

- Providing browse buttons for files and folders
- Highlighting invalid fields in orange
- Persisting your last-used values in a local settings file
- Letting you copy the exact generated command to clipboard
- Writing a dedicated UI log for troubleshooting

---

## Prerequisites

Before launching the UI:

1. Run PowerShell as an elevated local Administrator. Without elevation the UI
   reports an error and exits.
2. Ensure Convert-PAWWIM2VHD.ps1 exists beside the UI in Tools.
3. Have a valid source .wim file.
4. Ensure the destination folder exists, is writable, and has enough free space. The UI and converter require the destination parent folder to exist; they do not create it or check free space/write permissions.

If the converter script is missing, the UI exits with an error message.

---

## Launching the Tool

From an elevated PowerShell prompt:

```powershell
cd C:\PAWDeploy\PAWDeploy
.\Tools\PAWWIM2VHDUI.ps1
```

In both editions, **Tools > Convert WIM 2 VHDX** opens the converter in the menu;
the menu must itself be elevated. A standalone window displays the ribbon
**PAW WIM-2-VHDx**. Inputs use aligned label, Browse-link and
value columns. Small, underlined **Browse** links sit immediately to the left of
their file or folder fields. Convert remains aligned 20 pixels from the client
area's right edge. Starting a conversion from the menu returns to Home without
closing the menu. Conversion behavior is unchanged.

---

## Main Fields

| Field | Description | Required |
|---|---|---|
| Source WIM file | Path to source .wim image | Yes |
| Destination VHD/VHDX | Output .vhd/.vhdx path | Yes |
| Disk layout | UEFI, BIOS, or COMBO | Yes |
| VHD type | EXPANDABLE or FIXED | Yes |
| WIM index | Integer from 1 through 999 (same limits as the converter) | Yes |
| Size in MB | Integer from 1024 through 4,194,304 MB (same limits as the converter) | Yes |
| Remove old destination VHD | Allows replacement only after a Yes/No confirmation; adds `-Force` only after Yes | No |
| Copy SXS folder | Adds -SXSFolderCopy switch | No |
| Path to SXS folder | Used for SxS/features source | Conditional |
| Path to Extra folder | Passed as -PathtoExtraFolder | No |
| Path to Packages folder | Passed as -PathtoPackagesFolder | No |
| Features (comma separated) | Passed as -Features | Conditional |

Conditional rules:

- If Copy SXS folder is checked, Path to SXS folder is required.
- If Features is specified, Path to SXS folder is also required.

---

## Buttons

| Button | Action |
|---|---|
| Browse link (Source) | Select source WIM file |
| Browse link (Destination) | Select output VHD/VHDX path |
| Browse links (SXS/Extra/Packages) | Select respective folders |
| Copy CMD | Copies the generated command with the quoted absolute converter path; confirms any overwrite first |
| Convert | Validates and starts conversion in a new PowerShell window |
| Close | Closes the standalone UI; use the menu navigation to leave the hosted page |

---

## Validation Behavior

On Convert:

- Invalid or missing fields are highlighted in orange.
- A Fix validation errors label is shown.
- Conversion does not start until validation passes.

Validation includes:

- Source file exists
- Destination path identifies a file in an existing parent folder (write permissions/free space are not checked)
- An existing destination requires the Remove old destination VHD checkbox and a Yes/No overwrite confirmation
- Index is an integer from 1 through 999
- Size is an integer from 1024 through 4,194,304 MB
- Disk layout is BIOS, UEFI, or COMBO; VHD allocation type is EXPANDABLE or FIXED
- Selected folder paths exist when provided
- SxS rules for features and SXSFolderCopy are satisfied

> **Note:** The form enforces the same index/size ranges and layout/allocation choices as the converter.

---
## Command Generation

The UI builds a command equivalent to:

```powershell
& 'C:\PAWDeploy\PAWDeploy\Tools\Convert-PAWWIM2VHD.ps1' -Sourcefile '...' -DestinationFile '...' -Disklayout UEFI -Index 1 -SizeInMB 120000 -VHDType EXPANDABLE
```

The UI passes the displayed fields to the converter; it does not expose the converter's `-OSVersion` or `-DISMExe` parameters. It launches a new PowerShell process with `-NoExit` so you can review conversion output. If the destination exists, select **Remove old destination VHD** and answer **Yes** to the overwrite confirmation (default: No). Only then is `-Force` added. Answering No cancels command generation and conversion; this also applies to **Copy CMD**. If the destination does not exist, `-Force` is not added, so a subsequently created file is protected. The converter supports `-WhatIf` (no changes, including logs) and `-Confirm`; add either switch to the copied command for manual use. `-Force` does not suppress these safeguards. **Copy CMD** uses the same quoted absolute script path and call operator as the actual launch, independent of your current script folder.

---

## Saved State and Logging

Files and locations:

- UI settings: `%TEMP%\PAWDeploySettings\PAWWIM2VHDUI.settings` (last-used form values). Saved window geometry is ignored; the main window uses the shared centered 1344 x 756 pixel size.
- UI log: `%TEMP%\PAWDeploy\PAWWIM2VHDUI.log`.
- Converter log: timestamped entries in `%TEMP%\PAWDeploy\Convert-PAWWIM2VHD.log`.

The settings are loaded on startup and saved when the form closes (and before conversion).

## Example Workflow

1. Select Source WIM file.
2. Set Destination VHDX path.
3. Choose Disk layout UEFI.
4. Keep VHD type as EXPANDABLE.
5. Use WIM index 1 and size 120000.
6. Optionally set Extra folder / Packages folder / Features.
7. Click Convert.

---

## Troubleshooting

| Problem | Likely Cause | Fix |
|---|---|---|
| UI says script missing | Convert-PAWWIM2VHD.ps1 is missing from Tools | Restore the converter beside the UI in Tools |
| Convert does not start | Validation failed | Correct orange fields |
| Features rejected | SxS path missing | Provide Path to SXS folder |
| Nothing copied with Copy CMD | Clipboard blocked/session issue | Retry in interactive session |
| New PowerShell window errors | Parameter/path issue in generated command | Check UI log and console output |

---

## Related Documents

- [Convert-PAWWIM2VHD.md](Convert-PAWWIM2VHD.md)
- [Install-PAWDeploy.md](Install-PAWDeploy.md)
- [PAWDeployUI.md](PAWDeployUI.md)
