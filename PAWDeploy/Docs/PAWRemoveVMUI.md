# PAWRemoveVMUI.ps1 — Graphical VM Removal Tool

## What Is It?

`PAWRemoveVMUI.ps1` is a **graphical (point-and-click) tool** for removing Hyper-V virtual machines from your host. By default, it displays only virtual machines whose Notes contain the literal, case-sensitive marker `###PAW42###`. Check **Show all VMs** to also list and allow removal of unmarked VMs. The checkbox starts unchecked each time the tool opens.

The marker is checked again before removal. Without the checkbox enabled, a VM
whose marker has been removed is skipped even if it is still selected.

It is the companion removal tool to `PAWDeployUI.ps1` — the same easy-to-use approach, but for clean removal instead of deployment.

> **Edition:** This tool is included in both editions.

---

## Why Is It Needed?

Removing a Hyper-V virtual machine completely is more involved than it might appear. Simply deleting the VM from Hyper-V Manager leaves behind virtual disk files and configuration folders on the hard drive, wasting disk space. If the VM has snapshots (checkpoints), those need to be handled first, or files can be left in an unusable state. And a running VM must be stopped before it can be deleted.

`PAWRemoveVMUI.ps1` uses the same removal process for every selected VM:

- Stops a running VM with a forced turn-off.
- If checkpoints exist, restores checkpoint(s) with no parent checkpoint, then removes the checkpoints. This is not a merge that preserves the latest checkpoint state.
- Deletes all attached virtual hard disk files (`.vhd` / `.vhdx`).
- Removes the VM from Hyper-V and deletes its configuration folder.
- Refreshes the list and shows a `Done` dialog after deletion.
- Shows a **Yes/No** confirmation listing the selected VM names and warning that the VMs, disks, and configuration folders will be permanently deleted. **No** is the default; choosing it logs the cancellation and aborts before removal starts.

---

## Before You Start

| Requirement | Details |
|---|---|
| **Run as Administrator** | Run as an elevated local administrator from PowerShell or an elevated shortcut. The UI shows an error and does not open when not elevated; it does not self-elevate. |
| **Hyper-V is installed** | The tool reads the VM list directly from Hyper-V |
| **Understand what you are deleting** | Deletion is permanent. All VHD files and VM configuration are removed from disk and cannot be recovered. |

> **Warning:** This tool permanently deletes virtual machines and all their data. Make sure you have selected the correct VM(s) before clicking Delete.

---

## How to Open the Tool

**Option 1 — Use the Desktop Shortcut**

Double-click the **PAW Remove UI** shortcut that was placed on your desktop by `Install-PAWDeploy.ps1`. This opens the graphical tool directly.

**Option 2 — Run from PowerShell (as Administrator)**

```powershell
$params = @{
   FilePath     = 'powershell.exe'
   ArgumentList = '-File "C:\PAWDeploy\Tools\PAWRemoveVMUI.ps1"'
   Verb         = 'RunAs'
}

Start-Process @params
```

> The main window title is **"Priviliged Access Workstation - Remove VM"**. The completion dialog is titled **"Virtual Machine remover tool"**.

---

## The Removal Tool Window

In both editions, **Tools > Remove PAW** opens the removal page in the menu, which
must itself be elevated. The standalone tool uses a 1344 x 756-pixel window and
displays the **PAW Remove** ribbon. The VM list supports vertical and horizontal
scrolling in both layouts.

When the tool opens, you will see a simple window with three main areas:

### VM List

A scrollable list showing only marked VMs by default. Checking or unchecking
**Show all VMs** reloads the list immediately without deleting anything.

The columns show VM Name, State, Disk, VM Location (configuration folder), and
Creation Date (`yyyy-MM-dd HH:mm:ss`, from Hyper-V). Horizontal scrolling and
location tooltips allow long paths to be read. Refresh reloads these values.
VM Name is sorted ascending by default. Click any column header to sort by that
column; click again to reverse the direction. Refresh preserves the selected sort.
Disk shows the underlying Diff/Copy structure, not checkpoint AVHD layers or
historical deployment intent. Mixed/no disks are explicit; unavailable metadata
is shown as Unknown with a warning in the log.

You can select:

- **A single VM** — click once on its name
- **Multiple VMs** — hold **Ctrl** and click each VM you want to delete, or hold **Shift** to select a range

### Buttons

Refresh and Delete are grouped at the bottom right, with Delete rightmost and
10 pixels between them, matching the deployment UI's action-button spacing.

| Button | Colour | What It Does |
|---|---|---|
| **Delete** | Orange | Asks for confirmation before permanently deleting selected VMs, disks, and configuration folders |
| **Refresh** | Dark | Re-reads the VM list from Hyper-V and updates what is shown |
| **Close** | Dark | Closes the tool without doing anything |

---

## Step-by-Step: Removing a VM

1. **Open the tool** as Administrator (shortcut or PowerShell).
2. The VM list loads automatically with marked VMs on this host. Check **Show all VMs** if you need to select an unmarked VM.
3. **Click the VM(s)** you want to remove.
   - Hold **Ctrl** to select more than one.
   - Hold **Shift** to select a range of VMs.
4. Double-check your selection — the highlighted VMs will be permanently deleted.
5. Click **Delete**. Review the listed VM names and permanent-deletion warning, then choose **Yes** to proceed or **No** to cancel without removing anything.
6. The tool processes each selected VM in turn. For each one it:
   - Stops the VM if it is running
   - Restores checkpoint(s) with no parent checkpoint, then removes the checkpoints
   - Deletes all virtual disk files
   - Removes the VM from Hyper-V
   - Deletes the VM configuration folder
7. When all selected VMs have been removed, a **"Done"** dialog appears. Click **OK**.
8. The VM list refreshes automatically — the deleted VMs will no longer appear.

---

## What Exactly Gets Deleted?

For each VM you select and delete, the following is permanently removed:

| What | Details |
|---|---|
| **The virtual machine** | Removed from Hyper-V — it will no longer appear in Hyper-V Manager |
| **All virtual hard disks** | Every attached `.vhd` or `.vhdx` file is deleted from disk |
| **All snapshots/checkpoints** | The UI restores checkpoint(s) with no parent checkpoint, then removes the VM checkpoints before deleting the attached disks. It does not simply collapse snapshots while preserving the latest checkpoint state. |
| **The VM configuration folder** | The folder containing VM settings, memory state files, and other configuration data is deleted |

> Nothing about the **host machine** is changed. Only the selected virtual machines and their files are removed.

---

## Examples

### Example 1 — Remove a single VM

1. Open the tool as Administrator
2. In the list, click `PAW-T0-ABC1` (the VM you want to remove)
3. The VM name is highlighted in blue
4. Click **Delete**, review the VM name and deletion warning, then choose **Yes** (or **No** to cancel)
5. Wait for the tool to finish — a "Done" dialog appears
6. Click OK — the list refreshes and `PAW-T0-ABC1` is gone

---

### Example 2 — Remove multiple VMs at once

1. Open the tool as Administrator
2. Click `PAW-T0-ABC1` to select it
3. Hold **Ctrl** and click `PAW-T1-XYZ2` and `PAW-T0-TEST3`
4. All three VMs are highlighted
5. Click **Delete**
6. Review all selected VM names and the deletion warning in the confirmation dialog. Choose **Yes** to remove them in sequence, or **No** to cancel (the cancellation is logged)
7. Click OK on the "Done" dialog
8. The list refreshes showing only the remaining VMs

---

### Example 3 — Remove a range of VMs

1. Open the tool as Administrator
2. Click the first VM in the range (e.g. `PAW-OLD-001`)
3. Hold **Shift** and click the last VM in the range (e.g. `PAW-OLD-005`)
4. All VMs between them are selected
5. Click **Delete**
6. Review the confirmation dialog and choose **Yes** to proceed, or **No** to cancel. After Yes, wait for completion

---

### Example 4 — Refresh the list after changes outside the tool

If you have added or removed VMs using Hyper-V Manager or another tool while this window is open, the list may be out of date.

1. Click **Refresh**
2. The list updates to reflect the current state of VMs on the host

---

## Troubleshooting

| Problem | Likely Cause | Solution |
|---|---|---|
| VM list is empty | No VMs have ###PAW42### in Notes, or Hyper-V is unavailable | Verify Hyper-V access and Notes on the expected PAW; older unmarked VMs are excluded |
| VM list does not show recently deployed VMs | The list was not refreshed after deployment | Click **Refresh** to reload the current VM list |
| "Access denied" on launch | Script is not running as Administrator | Right-click the shortcut → **Run as Administrator** |
| Deletion seems to take a long time | The VM has checkpoints or large attached disks | Wait for checkpoint restoration/removal and disk cleanup to finish |
| A VM reappears after deletion | Another process recreated it, or a different VM has the same name | Verify the correct VM was deleted; click Refresh |
| The tool shows VMs that are not PAW VMs | **Show all VMs** is checked | Uncheck it to return to the marked-only view |

---

## Important Notes

- **Deletion requires confirmation and has no undo.** Clicking Delete lists the selected VM names and explains what is deleted for marked and unmarked VMs. Choose **Yes** to start; **No** (the default) logs cancellation and leaves the VMs untouched. With no VMs selected, Delete does nothing.
- If a VM is **currently running**, the tool stops it automatically before deleting.
- If a VM has **checkpoints/snapshots**, the tool restores checkpoint(s) with no parent checkpoint without prompting, then removes the checkpoints before deleting the VM files.
- UI state is saved in `%TEMP%\PAWDeploySettings\PAWRemoveVMUI.settings` when the form closes. Selected VM names are restored; saved window geometry is ignored in favor of the shared centered 1344 x 756 pixel size. UI events are logged to `%TEMP%\PAWDeploy\PAWRemoveVMUI.log`; removal operations are logged separately to `Remove-PAWVM.log` in the same folder.

---

## Related Documents

- [PAWDeployUI.md](PAWDeployUI.md) — Graphical tool for deploying PAW virtual machines
- [Remove-PAWVM.md](Remove-PAWVM.md) — Command-line version of VM removal (for scripting and automation)
- [Install-PAWDeploy.md](Install-PAWDeploy.md) — Setting up the solution for the first time
- [Config.json.md](Config.json.md) — How to configure templates and settings

---

## Quick Validation Checklist

After deletion in the UI, verify the following:

1. Removed VM names no longer appear in the UI list after refresh.
2. Removed VM names no longer appear in Hyper-V Manager.
3. Associated VM disk files are removed from storage.
4. Associated VM configuration folders are removed from storage.
5. No unintended non-PAW VMs were selected and deleted.
