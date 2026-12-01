<#
.SYNOPSIS
    Graphical tool for removing Hyper-V virtual machines on the local host.

.DESCRIPTION
    PAWRemoveVMUI.ps1 presents a Windows Forms interface that lists Hyper-V virtual
    machines containing ###PAW42### in Notes by default. Check Show all VMs to also
    list and allow removal of unmarked VMs. The operator can select one or more VMs
    and permanently remove them after approving a Yes/No confirmation listing the VM
    names and warning that their disks and configuration folders will also be deleted.
    Choosing No cancels removal and logs the cancellation; No is the default choice.
    Columns display VM name, current state, underlying Diff/Copy disk structure,
    configuration location and Hyper-V creation date. All columns can be sorted
    by clicking their headers; VM Name ascending is the default. Refresh retains
    the selected column and direction.

    For each selected VM, the tool:
      - Stops the VM if it is running.
      - Deletes all associated virtual hard disks (.vhd / .vhdx).
      - Removes the Hyper-V VM configuration.
      - Deletes the VM configuration folder from disk.

    The tool minimises any existing PowerShell console window it was launched from so only
    the form is visible. The marker is checked again immediately before removal,
    including when the list has not been refreshed.

    This script is the graphical equivalent of Remove-PAWVM.ps1 and is typically launched
    via the PAW Remove VM UI shortcut (or PAW Menu) that Install-PAWDeploy.ps1 creates in
    the install folder.

.EXAMPLE
    .\Tools\PAWRemoveVMUI.ps1

    Opens the PAW removal form. Run from an elevated PowerShell session.

.NOTES
    Version : 2.0.0.12
    Author  : The Fantastic PAWDeploy Team
    Requires: PowerShell 5.1+, Hyper-V module, local Administrator privileges.
    Purpose : Graphical companion to Remove-PAWVM.ps1.
    Data    : UI state is persisted in %TEMP%\PAWDeploySettings\PAWRemoveVMUI.settings.
    Log file: %TEMP%\PAWDeploy\PAWRemoveVMUI.log.
#>


[CmdletBinding()]
param(
    [int]$WindowX,
    [int]$WindowY,
    [object]$HostPanel
)

# Edition branding (logo); this tool ships in the Enterprise package only.
$script:PAWEdition = 'Community'

$RootFolder = Split-Path -Parent $PSScriptRoot
$SettingsRoot = Join-Path $env:TEMP 'PAWDeploySettings'
$SettingsFile = Join-Path $SettingsRoot 'PAWRemoveVMUI.settings'

Add-Type -AssemblyName System.Windows.Forms
if ($PSBoundParameters.ContainsKey('HostPanel') -and $HostPanel -isnot [System.Windows.Forms.Panel]) {
    throw 'HostPanel must be a Windows Forms panel.'
}
[System.Windows.Forms.Application]::EnableVisualStyles()

$WriteLogScript = Join-Path $RootFolder 'Functions\PAWUtility\public\Write-PAWLog.ps1'
if (Test-Path -LiteralPath $WriteLogScript) {
    . $WriteLogScript
}

$PawUtilityManifest = Join-Path $RootFolder 'Functions\PAWUtility\PAWUtility.psd1'
if (-not (Test-Path -LiteralPath $PawUtilityManifest -PathType Leaf)) {
    throw "Required module not found: $PawUtilityManifest"
}
Import-Module -Name $PawUtilityManifest -Force:($null -eq $HostPanel) -ErrorAction Stop
if (-not (Test-PAWIsElevated)) {
    if (-not $HostPanel) {
        [void][System.Windows.Forms.MessageBox]::Show(
            'Run this tool from an elevated PowerShell session as a local administrator.',
            'Remove PAW', [System.Windows.Forms.MessageBoxButtons]::OK, [System.Windows.Forms.MessageBoxIcon]::Error)
    }
    throw 'PAWRemoveVMUI.ps1 requires an elevated local administrator.'
}
$script:PAWToolTitle = if ($HostPanel) { '' } else { Set-PAWScriptTitle -ScriptPath $PSCommandPath }

$PawUiUtilityManifest = Join-Path $RootFolder 'Functions\PAWUIUtility\PAWUIUtility.psd1'
if (-not (Test-Path -LiteralPath $PawUiUtilityManifest -PathType Leaf)) {
    throw "Required module not found: $PawUiUtilityManifest"
}
Import-Module -Name $PawUiUtilityManifest -Force:($null -eq $HostPanel) -ErrorAction Stop

$FontData = 'Segoe UI,10'
$FontHeading1 = [System.Drawing.Font]::new('Segoe UI', 24, [System.Drawing.FontStyle]::Bold)
$Font1 = [System.Drawing.Font]::new("Segoe UI", 11, [System.Drawing.FontStyle]::Bold)
$FontHeading2 = [System.Drawing.Font]::new("Segoe UI", 14, [System.Drawing.FontStyle]::Bold)

$LogFolder = Resolve-PAWLogFolder
$script:LogPath = Join-Path $LogFolder 'PAWRemoveVMUI.log'

function Write-PAWRemoveLog {
    param(
        [string]$Message,
        [string]$Level = 'INFO'
    )

    Write-PAWLog -Message $Message -Level $Level -LogPath $script:LogPath
}

function Save-PAWRemoveUIState {
    try {
        $state = [PSCustomObject]@{
            WindowWidth = $Form.Width
            WindowHeight = $Form.Height
            LocationX = $Form.Location.X
            LocationY = $Form.Location.Y
            SelectedVMs = @($ListBox1.SelectedItems | ForEach-Object { [string]$_.Tag })
        }

        if (Get-Command -Name Save-PAWUiState -ErrorAction SilentlyContinue) {
            [void](Save-PAWUiState -SettingsRoot $SettingsRoot -SettingsFile $SettingsFile -State $state -Depth 3 -OnError {
                    param($errorRecord)
                    Write-PAWRemoveLog -Message ("Failed to save UI state: " + $errorRecord.Exception.Message) -Level 'WARN'
                })
        }
        else {
            if (-not (Test-Path -LiteralPath $SettingsRoot -PathType Container)) {
                New-Item -Path $SettingsRoot -ItemType Directory -Force | Out-Null
            }
            $state | ConvertTo-Json -Depth 3 | Set-Content -LiteralPath $SettingsFile -Encoding UTF8
        }
    }
    catch {
        Write-PAWRemoveLog -Message ("Failed to save UI state: " + $_.Exception.Message) -Level 'WARN'
    }
}

$script:RestoreVmSelection = @()
$script:UiState = Import-PAWUiState -SettingsFile $SettingsFile -OnError {
    param($errorRecord)
    Write-PAWRemoveLog -Message ("Failed to load UI state: " + $errorRecord.Exception.Message) -Level 'WARN'
}
if ($null -ne $script:UiState) {
    if ($script:UiState.PSObject.Properties['SelectedVMs']) {
        $script:RestoreVmSelection = @($script:UiState.SelectedVMs | ForEach-Object { [string]$_ })
    }
}

#region begin GUI{ 

if ($HostPanel) {
    $Form = $HostPanel.FindForm()
    if ($null -eq $Form) { throw 'The removal tool host must belong to a form.' }
    $container = $HostPanel
}
else {
    $Form = New-Object system.Windows.Forms.Form
    $Form.Size = New-Object System.Drawing.Size(1344, 756)
    $Form.MinimumSize = New-Object System.Drawing.Size(1344, 756)
    $Form.MaximumSize = New-Object System.Drawing.Size(1344, 756)
    $Form.MaximizeBox = $false
    $Form.TopMost = $false
    $Form.Text = 'Priviliged Access Workstation - Remove VM'
    $Form.StartPosition = "CenterScreen"
    $form.BackColor = (Get-PAWUiPalette).Background
    $container = $Form
}
 
$Close = New-Object system.Windows.Forms.Button
$Close.text = "Close"
$Close.width = 90
$Close.height = 30
$Close.location = New-Object System.Drawing.Point(1220, 665)
$Close.Font = $Font1
Set-PAWThemedButton -Button $Close
 
$Update = New-Object system.Windows.Forms.Button
$Update.text = "Refresh"
$Update.width = 200
$Update.height = 30
$Update.location = New-Object System.Drawing.Point(898, 665)
$Update.Font = $Font1
Set-PAWThemedButton -Button $Update

$Label2 = New-Object system.Windows.Forms.Label
$Label2.text = "Select virtual machine(s)"
$Label2.AutoSize = $true
$Label2.width = 25
$Label2.height = 10
$Label2.location = New-Object System.Drawing.Point(20, 90)
$Label2.Font = $Font1

$ShowAllVMsCheckBox = New-Object System.Windows.Forms.CheckBox
$ShowAllVMsCheckBox.Text = 'Show all VMs'
$ShowAllVMsCheckBox.AutoSize = $true
$ShowAllVMsCheckBox.Location = New-Object System.Drawing.Point(260, 89)
$ShowAllVMsCheckBox.Font = $Font1
$ShowAllVMsCheckBox.Checked = $false

$ListBox1 = New-Object system.Windows.Forms.ListView
$ListBox1.text = "listBox"
$ListBox1.width = 1290
$ListBox1.height = 530
$ListBox1.location = New-Object System.Drawing.Point(20, 120)
$ListBox1.View = 'Details'
$ListBox1.FullRowSelect = $true
$ListBox1.MultiSelect = $true
$ListBox1.HideSelection = $false
$ListBox1.ShowItemToolTips = $true
$ListBox1.Font = $FontData
foreach ($column in @(
    @{ Name = 'VM Name'; Width = 260 },
    @{ Name = 'State'; Width = 110 },
    @{ Name = 'Disk'; Width = 150 },
    @{ Name = 'VM Location'; Width = 540 },
    @{ Name = 'Creation Date'; Width = 200 }
)) { [void]$ListBox1.Columns.Add($column.Name, $column.Width) }
 
$Delete = New-Object system.Windows.Forms.Button
$Delete.text = "Delete"
$Delete.width = 200
$Delete.height = 30
$Delete.location = New-Object System.Drawing.Point(1108, 665)
$Delete.Font = $Font1
Set-PAWThemedButton -Button $Delete -Accent -DarkText

# Set the Icon for the GUI
if (-not $HostPanel) { $Form.Icon = Get-PAWWindowIcon }

$container.Controls.AddRange(@($Update, $Close, $Label2, $ShowAllVMsCheckBox, $ListBox1, $Delete))
if ($HostPanel) {
    $container.Add_Disposed({
        $FontHeading1.Dispose()
        $Font1.Dispose()
        $FontHeading2.Dispose()
    }.GetNewClosure())
}
if (-not $HostPanel) { Add-PAWUiRibbon -Form $Form -ScriptPath $PSCommandPath -CloseButton $Close }

#region gui events {
$Update.Add_Click({ Write-PAWRemoveLog -Message 'Refresh requested.'; Update-PAWUIList -ShowAllVMs:$ShowAllVMsCheckBox.Checked })
$ShowAllVMsCheckBox.Add_CheckedChanged({ Update-PAWUIList -ShowAllVMs:$ShowAllVMsCheckBox.Checked })
$Close.Add_Click({ Close-PAWUI })
$Delete.Add_Click({ Remove-PAWUISelectedVMs })
#endregion events }

#endregion GUI }

Function Remove-PAWUISelectedVM {
    [cmdletbinding()]
    Param(
        [Parameter(Mandatory = $true, ValueFromPipelineByPropertyName = $true, Position = 1)]
        [ValidateNotNullOrEmpty()]
        [string]
        $VMName,

        [switch]$ShowAllVMs
    )

    $literalName = [System.Management.Automation.WildcardPattern]::Escape($VMName)
    $Item = Hyper-V\Get-VM -Name $literalName -ErrorAction SilentlyContinue
    if ($null -eq $Item) {
        Write-Warning "VM '$VMName' not found."
        return
    }
    if (-not $ShowAllVMs -and -not ([string]$Item.Notes).Contains('###PAW42###')) {
        Write-PAWRemoveLog -Level 'WARN' -Message "VM '$VMName' does not contain ###PAW42### in Notes. Skipping."
        Write-Warning "VM '$VMName' does not contain ###PAW42### in Notes. Skipping."
        return
    }
        
    Write-Host "Working on $VMName"

    if ($Item.State -eq 'Running') {
        Write-Host "Stopping $VMName"
        Hyper-V\Get-VM -Id $Item.Id | Stop-VM -Force -TurnOff
    }
            
    If ((Hyper-V\Get-VM -Id $Item.Id | Hyper-V\Get-VMSnapshot).count -ne 0) {
        Write-Host "$VMName does have snapshots, restoring and removing..."
        Hyper-V\Get-VMSnapshot -VMName $literalName | Where-Object ParentCheckpointName -EQ $null | Hyper-V\Restore-VMSnapshot -Confirm:$false
        Hyper-V\Remove-VMSnapshot -VMName $literalName
        do { Start-Sleep -Seconds 1 }
        until((Hyper-V\Get-VM -Id $Item.Id | Hyper-V\Get-VMSnapshot).count -eq 0)
    }

    $Disks = Hyper-V\Get-VMHardDiskDrive -VM $Item
    foreach ($Disk in $Disks) {
        Write-Verbose "Removing $($Disk.Path)"
        Remove-Item -LiteralPath $Disk.Path -Force -ErrorAction Continue
    }
    $ItemLoc = (Hyper-V\Get-VM -Id $Item.Id).ConfigurationLocation
    Write-Verbose "Removing $Item"
    Remove-VM -VM $Item -Force
    Write-Verbose "Removing $ItemLoc"
    Remove-Item -LiteralPath $ItemLoc -Recurse -Force
}
function Register-PAWRemoveColumnSorting {
    param([Parameter(Mandatory)][System.Windows.Forms.ListView]$List)
    if (-not ('PAWDeploy.UI.RemovalColumnComparer' -as [type])) {
        Add-Type -ReferencedAssemblies System.Windows.Forms -TypeDefinition @'
using System;
using System.Collections;
using System.Windows.Forms;
namespace PAWDeploy.UI {
    public sealed class RemovalColumnComparer : IComparer {
        public int Column { get; set; }
        public bool Descending { get; set; }
        public int Compare(object x, object y) {
            ListViewItem left = (ListViewItem)x;
            ListViewItem right = (ListViewItem)y;
            // Creation dates use yyyy-MM-dd HH:mm:ss, which sorts chronologically as text.
            int result = StringComparer.CurrentCultureIgnoreCase.Compare(
                left.SubItems[Column].Text, right.SubItems[Column].Text);
            if (result == 0) result = StringComparer.CurrentCultureIgnoreCase.Compare(left.Text, right.Text);
            return Descending ? -result : result;
        }
    }
}
'@
    }
    $List.ListViewItemSorter = New-Object PAWDeploy.UI.RemovalColumnComparer
    $List.Add_ColumnClick({
        param($sender, $eventArgs)
        $sorter = $sender.ListViewItemSorter
        $sorter.Descending = if ($sorter.Column -eq $eventArgs.Column) { -not $sorter.Descending } else { $false }
        $sorter.Column = $eventArgs.Column
        $sender.Sort()
    })
}

Function Update-PAWUIList {
    param([switch]$ShowAllVMs)

    $ListBox1.Items.Clear()
    $VMs = Hyper-V\Get-VM -ErrorAction Stop |
        Where-Object { $ShowAllVMs -or ([string]$_.Notes).Contains('###PAW42###') } | Sort-Object Name

    foreach ($VM in $VMs) {
        $details = Get-PAWVMDetails -VM $VM -WarningVariable detailWarnings
        foreach ($warning in $detailWarnings) { Write-PAWRemoveLog -Level 'WARN' -Message ([string]$warning) }
        $row = New-Object System.Windows.Forms.ListViewItem($details.Name)
        $row.Tag = $VM.Name
        [void]$row.SubItems.Add($details.State)
        [void]$row.SubItems.Add($details.DiskMode)
        [void]$row.SubItems.Add($details.Location)
        $created = if ($null -ne $details.CreationTime) { ([datetime]$details.CreationTime).ToString('yyyy-MM-dd HH:mm:ss') } else { 'Unknown' }
        [void]$row.SubItems.Add($created)
        $row.ToolTipText = $details.Location
        [void]$ListBox1.Items.Add($row)
    }
    $ListBox1.Sort()

    if ($script:RestoreVmSelection.Count -gt 0) {
        foreach ($vmName in $script:RestoreVmSelection) {
            foreach ($row in $ListBox1.Items) {
                if ([string]$row.Tag -eq $vmName) { $row.Selected = $true }
            }
        }
        $script:RestoreVmSelection = @()
    }
}
Function Close-PAWUI {
    Write-PAWRemoveLog -Message 'UI closed by user.'
    $Form.Close()
}
Function Remove-PAWUISelectedVMs {
    $SelectedItems = @($ListBox1.SelectedItems | ForEach-Object { [string]$_.Tag })
    $deletedCount = $SelectedItems.Count

    Write-PAWRemoveLog -Message ("Delete requested for {0} VM(s)." -f $deletedCount)
    if ($deletedCount -eq 0) {
        return
    }

    $showAllVMs = $ShowAllVMsCheckBox.Checked
    $confirmationMessage = "Permanently delete the following virtual machines?`r`n`r`n{0}`r`n`r`nThe VMs, all attached virtual disks, and their configuration folders will be deleted. This cannot be undone." -f ($SelectedItems -join "`r`n")
    $confirmation = [System.Windows.Forms.MessageBox]::Show(
        $Form,
        $confirmationMessage,
        'Confirm virtual machine removal',
        [System.Windows.Forms.MessageBoxButtons]::YesNo,
        [System.Windows.Forms.MessageBoxIcon]::Warning,
        [System.Windows.Forms.MessageBoxDefaultButton]::Button2
    )
    if ($confirmation -ne [System.Windows.Forms.DialogResult]::Yes) {
        Write-PAWRemoveLog -Message ("Deletion cancelled by user for: {0}" -f ($SelectedItems -join ', '))
        return
    }

    foreach ($SelectedItem in $SelectedItems) {
        Write-Host "Deleting $SelectedItem"
        Remove-PAWUISelectedVM -VMName $SelectedItem -ShowAllVMs:$showAllVMs
    }

    Update-PAWUIList -ShowAllVMs:$showAllVMs

    if ($deletedCount -gt 0) {
        [void][System.Windows.Forms.MessageBox]::Show(
            $Form,
            'Done',
            'Virtual Machine remover tool',
            [System.Windows.Forms.MessageBoxButtons]::OK,
            [System.Windows.Forms.MessageBoxIcon]::Information
        )
    }
}


Register-PAWRemoveColumnSorting -List $ListBox1
Update-PAWUIList -ShowAllVMs:$ShowAllVMsCheckBox.Checked
Write-PAWRemoveLog -Message ("UI started. SettingsFile={0}; LogFile={1}" -f $SettingsFile, $script:LogPath)

if ($HostPanel) {
    $container.Controls.Remove($Close)
    $Close.Dispose()
    $Label2.Location = New-Object System.Drawing.Point(20, 10)
    $ShowAllVMsCheckBox.Location = New-Object System.Drawing.Point(260, 9)
    $ListBox1.Location = New-Object System.Drawing.Point(20, 40)
    $ListBox1.Size = New-Object System.Drawing.Size(995, 390)
    $Update.Location = New-Object System.Drawing.Point(605, 450)
    $Delete.Location = New-Object System.Drawing.Point(815, 450)
    Set-PAWUiTheme -Control $container
    $Form.Add_FormClosing({ Save-PAWRemoveUIState })
    return
}
$Form.Add_FormClosing({ Save-PAWRemoveUIState })
if ($PSBoundParameters.ContainsKey('WindowX') -and $PSBoundParameters.ContainsKey('WindowY')) {
    $Form.StartPosition = 'Manual'
    $Form.Location = New-Object System.Drawing.Point($WindowX, $WindowY)
}
$Form.Text = $script:PAWToolTitle
$Form.Add_Shown({ Set-PAWWindowForeground -Form $Form })
try { [void]$Form.ShowDialog() }
finally {
    $Form.Icon.Dispose()
    $Form.Dispose()
}
