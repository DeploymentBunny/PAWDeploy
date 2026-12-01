<#
.SYNOPSIS
    Graphical interface for converting a WIM image to a VHD or VHDX virtual disk.

.DESCRIPTION
    PAWWIM2VHDUI.ps1 is a Windows Forms front-end for Convert-PAWWIM2VHD.ps1.
    It exposes all conversion parameters as labelled input fields so operators can
    build and launch a conversion without constructing a command line manually.
    The destination folder must exist. Existing output requires the remove-old checkbox
    and a Yes/No confirmation before -Force is added, including for Copy CMD.
    The converter supports -WhatIf and -Confirm for manual command-line use.

    Fields presented in the UI:
      - Source WIM file            - Path to the source WIM image file. Browse link
                                     opens a file-open dialog filtered to *.wim.
      - Destination VHD/VHDX      - Path for the output virtual disk. Browse link opens
                                     a save-file dialog for *.vhd / *.vhdx.
      - Disk layout                - Partition scheme: BIOS, UEFI, COMBO (drop-down).
      - VHD type                   - Allocation type: EXPANDABLE or FIXED (drop-down).
      - WIM index                  - Index number of the image within the WIM to apply.
                                     Range 1-999; defaults to 1.
      - Size in MB                 - Maximum virtual disk size in megabytes.
                                     Range 1024-4194304; defaults to 120000 (approx. 117 GB).
      - Remove old destination VHD - When checked, deletes any existing file at the
                                     destination path only after a Yes/No overwrite confirmation; passes -Force.
      - Copy SXS folder            - When checked, copies a side-by-side component store
                                     into the image; enables the SXS path field.
      - Path to SXS folder         - Folder containing the WinSxS / sources\sxs content.
      - Path to Extra folder       - Optional folder copied verbatim into the image.
      - Path to Packages folder    - Optional folder of .cab / .msu packages to inject.
      - Features (comma separated) - Windows optional features to enable inside the image.

    Buttons:
      - Copy CMD  - Assembles the command line that would be executed and copies it to
                    the clipboard for review or manual use, using the quoted absolute converter path.
      - Convert   - Validates all required fields, saves the current UI state, minimises
                    the console window, and launches Convert-PAWWIM2VHD.ps1 in a new
                    elevated PowerShell window.
      - Cancel    - Closes the UI without running a conversion.

    UI state (all field values) is persisted to %TEMP%\PAWDeploySettings\PAWWIM2VHDUI.settings
    and restored automatically on the next launch.

    The script requires local administrator privileges and aborts with an error dialog if
    run without them. All events and errors are logged to
    %TEMP%\PAWDeploy\PAWWIM2VHDUI.log.

.EXAMPLE
    .\Tools\PAWWIM2VHDUI.ps1

    Opens the WIM-to-VHDX conversion form. Run from an elevated PowerShell session.

.NOTES
    Version : 2.0.0.14
    Author  : The Fantastic PAWDeploy Team
    Requires: PowerShell 5.1+, local Administrator privileges.
    Files   : Convert-PAWWIM2VHD.ps1 must exist beside this script in Tools.
    Data    : UI state is persisted in %TEMP%\PAWDeploySettings\PAWWIM2VHDUI.settings.
    Log file: %TEMP%\PAWDeploy\PAWWIM2VHDUI.log.
#>

[CmdletBinding()]
param(
    [int]$WindowX,
    [int]$WindowY,
    [object]$HostPanel
)

# Edition branding (logo); this tool ships in the Enterprise package only.
$script:PAWEdition = 'Community'

Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
if ($PSBoundParameters.ContainsKey('HostPanel') -and $HostPanel -isnot [System.Windows.Forms.Panel]) {
    throw 'HostPanel must be a Windows Forms panel.'
}
[System.Windows.Forms.Application]::EnableVisualStyles()

$RootFolder = Split-Path -Parent $PSScriptRoot
$ConvertScript = Join-Path -Path $PSScriptRoot -ChildPath 'Convert-PAWWIM2VHD.ps1'
$SettingsRoot = Join-Path -Path $env:TEMP -ChildPath 'PAWDeploySettings'
$UiStateFile = Join-Path -Path $SettingsRoot -ChildPath 'PAWWIM2VHDUI.settings'


$PawUtilityManifest = Join-Path -Path $RootFolder -ChildPath 'Functions\PAWUtility\PAWUtility.psd1'
if (-not (Test-Path -LiteralPath $PawUtilityManifest -PathType Leaf)) {
    throw "Required module not found: $PawUtilityManifest"
}
Import-Module -Name $PawUtilityManifest -Force:($null -eq $HostPanel) -ErrorAction Stop
$script:PAWToolTitle = if ($HostPanel) { '' } else { Set-PAWScriptTitle -ScriptPath $PSCommandPath }

$PawUiUtilityManifest = Join-Path -Path $RootFolder -ChildPath 'Functions\PAWUIUtility\PAWUIUtility.psd1'
if (-not (Test-Path -LiteralPath $PawUiUtilityManifest -PathType Leaf)) {
    throw "Required module not found: $PawUiUtilityManifest"
}
Import-Module -Name $PawUiUtilityManifest -Force:($null -eq $HostPanel) -ErrorAction Stop


$LogFolder = Resolve-PAWLogFolder
$script:LogPath = Join-Path -Path $LogFolder -ChildPath 'PAWWIM2VHDUI.log'
$LogFile = $script:LogPath

function Write-PAWWIMUILog {
    param(
        [string]$Message,
        [string]$Level = 'INFO'
    )

    Write-PAWLog -Message $Message -Level $Level -LogPath $script:LogPath
}

Write-PAWWIMUILog -Message "UI startup. RootFolder=$RootFolder"

if (-not (Test-PAWIsElevated)) {
    Write-PAWWIMUILog -Message 'Admin check failed. User is not local administrator.' -Level 'ERROR'
    if (-not $HostPanel) {
        [void][System.Windows.Forms.MessageBox]::Show(
            'Run this tool from an elevated PowerShell session as a local administrator.',
            'Convert WIM to VHD(X)',
            [System.Windows.Forms.MessageBoxButtons]::OK,
            [System.Windows.Forms.MessageBoxIcon]::Error
        )
    }
    throw 'PAWWIM2VHDUI.ps1 requires an elevated local administrator.'
}

if (-not (Test-Path -Path $ConvertScript)) {
    Write-PAWWIMUILog -Message "Converter script missing: $ConvertScript" -Level 'ERROR'
    if ($HostPanel) { throw "Unable to find converter script: $ConvertScript" }
    [void][System.Windows.Forms.MessageBox]::Show(
        "Unable to find converter script: $ConvertScript", 'Convert WIM to VHD(X)',
        [System.Windows.Forms.MessageBoxButtons]::OK, [System.Windows.Forms.MessageBoxIcon]::Error)
    return
}

$Font1 = [System.Drawing.Font]::new('Segoe UI', 10, [System.Drawing.FontStyle]::Bold)
$FontHeading1 = [System.Drawing.Font]::new('Segoe UI', 24, [System.Drawing.FontStyle]::Bold)
$FontHeading2 = [System.Drawing.Font]::new('Segoe UI', 14, [System.Drawing.FontStyle]::Bold)
$FontData = [System.Drawing.Font]::new('Segoe UI', 10)
$Palette = Get-PAWUiPalette

if ($HostPanel) {
    $Form = $HostPanel.FindForm()
    if ($null -eq $Form) { throw 'The WIM converter host must belong to a form.' }
    $container = $HostPanel
}
else {
    $Form = New-Object System.Windows.Forms.Form
    $Form.Size = New-Object System.Drawing.Size(1344, 756)
    $Form.MinimumSize = New-Object System.Drawing.Size(1344, 756)
    $Form.MaximumSize = New-Object System.Drawing.Size(1344, 756)
    $Form.MaximizeBox = $false
    $Form.Text = 'Truesec PAW Deployment Toolkit - Enterprise Edition'
    $Form.StartPosition = 'CenterScreen'
    $Form.TopMost = $false
    $Form.BackColor = $Palette.Background
    $container = $Form
}

$Heading2Label = New-Object System.Windows.Forms.Label
$Heading2Label.Text = 'Convert WIM to VHD'
$Heading2Label.AutoSize = $true
$Heading2Label.Location = [System.Drawing.Point]::new(328, 80)
$Heading2Label.Font = $FontHeading2

# Set the Icon for the GUI
if (-not $HostPanel) { $Form.Icon = Get-PAWWindowIcon }

$labelY = 155
$row = 32

$leftX = 328
$browseX = 528
$browseWidth = 45
$browseGap = 10
$valueX = $browseX + $browseWidth + $browseGap

$SourceLabel = New-PAWUiLabel -Text 'Source WIM file' -X $leftX -Y $labelY -Font $Font1
$SourceTextBox = New-PAWUiTextBox -X $valueX -Y ($labelY - 2) -Width 560 -Font $FontData
$SourceBrowseLink = New-Object System.Windows.Forms.LinkLabel
$SourceBrowseLink.Text = 'Browse'
$SourceBrowseLink.AccessibleName = 'Browse for source WIM file'
$SourceBrowseLink.Location = [System.Drawing.Point]::new($browseX, $labelY + 2)
$SourceBrowseLink.AutoSize = $true
$SourceBrowseLink.LinkBehavior = [System.Windows.Forms.LinkBehavior]::AlwaysUnderline
$SourceBrowseLink.LinkColor = $Palette.AccentForeground
$SourceBrowseLink.ActiveLinkColor = $Palette.AccentForeground

$DestinationLabel = New-PAWUiLabel -Text 'Destination VHD/VHDX' -X $leftX -Y ($labelY + $row) -Font $Font1
$DestinationTextBox = New-PAWUiTextBox -X $valueX -Y ($labelY + $row - 2) -Width 560 -Font $FontData
$DestinationBrowseLink = New-Object System.Windows.Forms.LinkLabel
$DestinationBrowseLink.Text = 'Browse'
$DestinationBrowseLink.AccessibleName = 'Browse for destination VHD or VHDX file'
$DestinationBrowseLink.Location = [System.Drawing.Point]::new($browseX, $labelY + $row + 2)
$DestinationBrowseLink.AutoSize = $true
$DestinationBrowseLink.LinkBehavior = [System.Windows.Forms.LinkBehavior]::AlwaysUnderline
$DestinationBrowseLink.LinkColor = $Palette.AccentForeground
$DestinationBrowseLink.ActiveLinkColor = $Palette.AccentForeground

$DiskLayoutLabel = New-PAWUiLabel -Text 'Disk layout' -X $leftX -Y ($labelY + ($row * 2)) -Font $Font1
$DiskLayoutCombo = New-Object System.Windows.Forms.ComboBox
$DiskLayoutCombo.Location = [System.Drawing.Point]::new($valueX, $labelY + ($row * 2) - 2)
$DiskLayoutCombo.Width = 140
$DiskLayoutCombo.Font = $FontData
[void]$DiskLayoutCombo.Items.AddRange(@('UEFI', 'BIOS', 'COMBO'))
$DiskLayoutCombo.SelectedItem = 'UEFI'

$VHDTypeLabel = New-PAWUiLabel -Text 'VHD type' -X 748 -Y ($labelY + ($row * 2)) -Font $Font1
$VHDTypeCombo = New-Object System.Windows.Forms.ComboBox
$VHDTypeCombo.Location = [System.Drawing.Point]::new(828, $labelY + ($row * 2) - 2)
$VHDTypeCombo.Width = 140
$VHDTypeCombo.Font = $FontData
[void]$VHDTypeCombo.Items.AddRange(@('EXPANDABLE', 'FIXED'))
$VHDTypeCombo.SelectedItem = 'EXPANDABLE'

$IndexLabel = New-PAWUiLabel -Text 'WIM index' -X $leftX -Y ($labelY + ($row * 3)) -Font $Font1
$IndexTextBox = New-PAWUiTextBox -X $valueX -Y ($labelY + ($row * 3) - 2) -Width 80 -Font $FontData -Text '1'

$SizeLabel = New-PAWUiLabel -Text 'Size in MB' -X 748 -Y ($labelY + ($row * 3)) -Font $Font1
$SizeTextBox = New-PAWUiTextBox -X 828 -Y ($labelY + ($row * 3) - 2) -Width 140 -Font $FontData -Text '120000'


$RemoveOldVHDCheckBox = New-Object System.Windows.Forms.CheckBox
$RemoveOldVHDCheckBox.Text = 'Remove old destination VHD'
$RemoveOldVHDCheckBox.Location = [System.Drawing.Point]::new($leftX, $labelY + ($row * 5))
$RemoveOldVHDCheckBox.AutoSize = $true
$RemoveOldVHDCheckBox.Font = $Font1

$SXSFolderCopyCheckBox = New-Object System.Windows.Forms.CheckBox
$SXSFolderCopyCheckBox.Text = 'Copy SXS folder'
$SXSFolderCopyCheckBox.Location = [System.Drawing.Point]::new(628, $labelY + ($row * 5))
$SXSFolderCopyCheckBox.AutoSize = $true
$SXSFolderCopyCheckBox.Font = $Font1

$SXSPathLabel = New-PAWUiLabel -Text 'Path to SXS folder' -X $leftX -Y ($labelY + ($row * 6)) -Font $Font1
$SXSPathTextBox = New-PAWUiTextBox -X $valueX -Y ($labelY + ($row * 6) - 2) -Width 560 -Font $FontData
$SXSBrowseLink = New-Object System.Windows.Forms.LinkLabel
$SXSBrowseLink.Text = 'Browse'
$SXSBrowseLink.AccessibleName = 'Browse for SXS folder'
$SXSBrowseLink.Location = [System.Drawing.Point]::new($browseX, $labelY + ($row * 6) + 2)
$SXSBrowseLink.AutoSize = $true
$SXSBrowseLink.LinkBehavior = [System.Windows.Forms.LinkBehavior]::AlwaysUnderline
$SXSBrowseLink.LinkColor = $Palette.AccentForeground
$SXSBrowseLink.ActiveLinkColor = $Palette.AccentForeground

$ExtraFolderLabel = New-PAWUiLabel -Text 'Path to Extra folder' -X $leftX -Y ($labelY + ($row * 7)) -Font $Font1
$ExtraFolderTextBox = New-PAWUiTextBox -X $valueX -Y ($labelY + ($row * 7) - 2) -Width 560 -Font $FontData
$ExtraFolderBrowseLink = New-Object System.Windows.Forms.LinkLabel
$ExtraFolderBrowseLink.Text = 'Browse'
$ExtraFolderBrowseLink.AccessibleName = 'Browse for extra folder'
$ExtraFolderBrowseLink.Location = [System.Drawing.Point]::new($browseX, $labelY + ($row * 7) + 2)
$ExtraFolderBrowseLink.AutoSize = $true
$ExtraFolderBrowseLink.LinkBehavior = [System.Windows.Forms.LinkBehavior]::AlwaysUnderline
$ExtraFolderBrowseLink.LinkColor = $Palette.AccentForeground
$ExtraFolderBrowseLink.ActiveLinkColor = $Palette.AccentForeground

$PackagesFolderLabel = New-PAWUiLabel -Text 'Path to Packages folder' -X $leftX -Y ($labelY + ($row * 8)) -Font $Font1
$PackagesFolderTextBox = New-PAWUiTextBox -X $valueX -Y ($labelY + ($row * 8) - 2) -Width 560 -Font $FontData
$PackagesFolderBrowseLink = New-Object System.Windows.Forms.LinkLabel
$PackagesFolderBrowseLink.Text = 'Browse'
$PackagesFolderBrowseLink.AccessibleName = 'Browse for packages folder'
$PackagesFolderBrowseLink.Location = [System.Drawing.Point]::new($browseX, $labelY + ($row * 8) + 2)
$PackagesFolderBrowseLink.AutoSize = $true
$PackagesFolderBrowseLink.LinkBehavior = [System.Windows.Forms.LinkBehavior]::AlwaysUnderline
$PackagesFolderBrowseLink.LinkColor = $Palette.AccentForeground
$PackagesFolderBrowseLink.ActiveLinkColor = $Palette.AccentForeground

$FeaturesLabel = New-PAWUiLabel -Text 'Features (comma separated)' -X $leftX -Y ($labelY + ($row * 9)) -Font $Font1
$FeaturesTextBox = New-Object System.Windows.Forms.TextBox
$FeaturesTextBox.Location = [System.Drawing.Point]::new($valueX, $labelY + ($row * 9) - 2)
$FeaturesTextBox.Width = 560
$FeaturesTextBox.Height = 70
$FeaturesTextBox.Multiline = $true
$FeaturesTextBox.Font = $FontData

$ValidationLabel = New-Object System.Windows.Forms.Label
$ValidationLabel.Text = 'Fix validation errors'
$ValidationLabel.AutoSize = $true
$ValidationLabel.Location = [System.Drawing.Point]::new(328, 585)
$ValidationLabel.Font = $Font1
$ValidationLabel.ForeColor = $Palette.AccentForeground
$ValidationLabel.Visible = $false

$CopyCMDButton = New-PAWUiButton -Text 'Copy CMD' -X 898 -Y 540 -Width 200 -Height 30
$ConvertButton = New-PAWUiButton -Text 'Convert' -X 1108 -Y 540 -Width 200 -Height 30 -Accent -DarkText
$CancelButton = New-PAWUiButton -Text 'Close' -X 880 -Y 540 -Width 80 -Height 30

function Save-PAWWIMUIState {
    $state = [ordered]@{
        SourceWimFile       = $SourceTextBox.Text
        DestinationVhd      = $DestinationTextBox.Text
        DiskLayout          = [string]$DiskLayoutCombo.SelectedItem
        VhdType             = [string]$VHDTypeCombo.SelectedItem
        WimIndex            = $IndexTextBox.Text
        SizeInMb            = $SizeTextBox.Text
        RemoveOldVhd        = $RemoveOldVHDCheckBox.Checked
        CopySxsFolder       = $SXSFolderCopyCheckBox.Checked
        SxsFolderPath       = $SXSPathTextBox.Text
        ExtraFolderPath     = $ExtraFolderTextBox.Text
        PackagesFolderPath  = $PackagesFolderTextBox.Text
        Features            = $FeaturesTextBox.Text
        WindowWidth         = $Form.Width
        WindowHeight        = $Form.Height
        LocationX           = $Form.Location.X
        LocationY           = $Form.Location.Y
    }

    try {
        if (Get-Command -Name Save-PAWUiState -ErrorAction SilentlyContinue) {
            $saved = Save-PAWUiState -SettingsRoot $SettingsRoot -SettingsFile $UiStateFile -State $state -Depth 4 -OnError {
                param($errorRecord)
                Write-PAWWIMUILog -Message ("Failed to save UI state to '$UiStateFile': " + $errorRecord.Exception.Message) -Level 'WARN'
            }
            if ($saved) {
                Write-PAWWIMUILog -Message "UI state saved to $UiStateFile"
            }
            return
        }

        if (-not (Test-Path -LiteralPath $SettingsRoot -PathType Container)) {
            New-Item -Path $SettingsRoot -ItemType Directory -Force | Out-Null
        }
        $state | ConvertTo-Json -Depth 4 | Set-Content -Path $UiStateFile -Encoding UTF8
        Write-PAWWIMUILog -Message "UI state saved to $UiStateFile"
    }
    catch {
        Write-PAWWIMUILog -Message ("Failed to save UI state to '$UiStateFile': " + $_.Exception.Message) -Level 'WARN'
    }
}

function Import-PAWWIMUIState {
    if (Get-Command -Name Import-PAWUiState -ErrorAction SilentlyContinue) {
        $state = Import-PAWUiState -SettingsFile $UiStateFile -OnError {
            param($errorRecord)
            Write-PAWWIMUILog -Message ("Failed to load UI state from '$UiStateFile': " + $errorRecord.Exception.Message) -Level 'WARN'
        }
        if ($null -eq $state) {
            return
        }

        if ($null -ne $state.SourceWimFile) { $SourceTextBox.Text = [string]$state.SourceWimFile }
        if ($null -ne $state.DestinationVhd) { $DestinationTextBox.Text = [string]$state.DestinationVhd }
        if ($null -ne $state.WimIndex) { $IndexTextBox.Text = [string]$state.WimIndex }
        if ($null -ne $state.SizeInMb) { $SizeTextBox.Text = [string]$state.SizeInMb }
        if ($null -ne $state.SxsFolderPath) { $SXSPathTextBox.Text = [string]$state.SxsFolderPath }
        if ($null -ne $state.ExtraFolderPath) { $ExtraFolderTextBox.Text = [string]$state.ExtraFolderPath }
        if ($null -ne $state.PackagesFolderPath) { $PackagesFolderTextBox.Text = [string]$state.PackagesFolderPath }
        if ($null -ne $state.Features) { $FeaturesTextBox.Text = [string]$state.Features }

        if ($null -ne $state.DiskLayout -and $DiskLayoutCombo.Items.Contains([string]$state.DiskLayout)) {
            $DiskLayoutCombo.SelectedItem = [string]$state.DiskLayout
        }

        if ($null -ne $state.VhdType -and $VHDTypeCombo.Items.Contains([string]$state.VhdType)) {
            $VHDTypeCombo.SelectedItem = [string]$state.VhdType
        }

        if ($state.PSObject.Properties.Name -contains 'RemoveOldVhd') {
            $RemoveOldVHDCheckBox.Checked = [bool]$state.RemoveOldVhd
        }

        if ($state.PSObject.Properties.Name -contains 'CopySxsFolder') {
            $SXSFolderCopyCheckBox.Checked = [bool]$state.CopySxsFolder
        }

        Write-PAWWIMUILog -Message "UI state loaded from $UiStateFile"
        return
    }

    if (-not (Test-Path -Path $UiStateFile)) {
        return
    }

    try {
        $state = Get-Content -Path $UiStateFile -Raw -Encoding UTF8 | ConvertFrom-Json

        if ($null -ne $state.SourceWimFile) { $SourceTextBox.Text = [string]$state.SourceWimFile }
        if ($null -ne $state.DestinationVhd) { $DestinationTextBox.Text = [string]$state.DestinationVhd }
        if ($null -ne $state.WimIndex) { $IndexTextBox.Text = [string]$state.WimIndex }
        if ($null -ne $state.SizeInMb) { $SizeTextBox.Text = [string]$state.SizeInMb }
        if ($null -ne $state.SxsFolderPath) { $SXSPathTextBox.Text = [string]$state.SxsFolderPath }
        if ($null -ne $state.ExtraFolderPath) { $ExtraFolderTextBox.Text = [string]$state.ExtraFolderPath }
        if ($null -ne $state.PackagesFolderPath) { $PackagesFolderTextBox.Text = [string]$state.PackagesFolderPath }
        if ($null -ne $state.Features) { $FeaturesTextBox.Text = [string]$state.Features }

        if ($null -ne $state.DiskLayout -and $DiskLayoutCombo.Items.Contains([string]$state.DiskLayout)) {
            $DiskLayoutCombo.SelectedItem = [string]$state.DiskLayout
        }

        if ($null -ne $state.VhdType -and $VHDTypeCombo.Items.Contains([string]$state.VhdType)) {
            $VHDTypeCombo.SelectedItem = [string]$state.VhdType
        }

        if ($state.PSObject.Properties.Name -contains 'RemoveOldVhd') {
            $RemoveOldVHDCheckBox.Checked = [bool]$state.RemoveOldVhd
        }

        if ($state.PSObject.Properties.Name -contains 'CopySxsFolder') {
            $SXSFolderCopyCheckBox.Checked = [bool]$state.CopySxsFolder
        }

        Write-PAWWIMUILog -Message "UI state loaded from $UiStateFile"
    }
    catch {
        Write-PAWWIMUILog -Message ("Failed to load UI state from '$UiStateFile': " + $_.Exception.Message) -Level 'WARN'
    }
}

Import-PAWWIMUIState

$SourceBrowseLink.Add_LinkClicked({
    $initialDirectory = $null
    if (-not [string]::IsNullOrWhiteSpace($SourceTextBox.Text)) {
        try {
            $candidate = Split-Path -Path $SourceTextBox.Text -Parent
            if (-not [string]::IsNullOrWhiteSpace($candidate)) {
                $initialDirectory = $candidate
            }
        }
        catch {
            Write-PAWWIMUILog -Message ("Unable to resolve source initial directory from '$($SourceTextBox.Text)': " + $_.Exception.Message) -Level 'WARN'
        }
    }

    $selected = Select-PAWFilePath -InitialPath $initialDirectory -Filter 'WIM files (*.wim)|*.wim|All files (*.*)|*.*'
    if ($selected) { $SourceTextBox.Text = $selected }
})

$DestinationBrowseLink.Add_LinkClicked({
    $selected = Select-PAWSaveFilePath -InitialPath $DestinationTextBox.Text -DefaultExtension 'vhdx' -Filter 'VHDX files (*.vhdx)|*.vhdx|VHD files (*.vhd)|*.vhd|All files (*.*)|*.*'
    if ($selected) {
        $DestinationTextBox.Text = $selected
    }
})

$SXSBrowseLink.Add_LinkClicked({
    $selected = Select-PAWFolderPath -InitialPath $SXSPathTextBox.Text
    if ($selected) { $SXSPathTextBox.Text = $selected }
})

$ExtraFolderBrowseLink.Add_LinkClicked({
    $selected = Select-PAWFolderPath -InitialPath $ExtraFolderTextBox.Text
    if ($selected) { $ExtraFolderTextBox.Text = $selected }
})

$PackagesFolderBrowseLink.Add_LinkClicked({
    $selected = Select-PAWFolderPath -InitialPath $PackagesFolderTextBox.Text
    if ($selected) { $PackagesFolderTextBox.Text = $selected }
})

$CancelButton.Add_Click({
    Write-PAWWIMUILog -Message 'User canceled and closed UI.'
    if ($HostPanel) { $Form.Controls['PAWOceanNavigation'].Controls['PAWOceanHomeNavigation'].PerformClick() }
    else { $Form.Close() }
})

if (-not $HostPanel) {
    $Form.Add_FormClosing({
        Save-PAWWIMUIState
    })
}

function ConvertTo-PAWQuotedString {
    param([string]$Value)
    return "'" + ($Value -replace "'", "''") + "'"
}

function Get-PAWConvertCommand {
    $source = $SourceTextBox.Text.Trim()
    $destination = $DestinationTextBox.Text.Trim()
    $diskLayout = [string]$DiskLayoutCombo.SelectedItem
    $vhdType = [string]$VHDTypeCombo.SelectedItem
    $sxsPath = $SXSPathTextBox.Text.Trim()
    $extraPath = $ExtraFolderTextBox.Text.Trim()
    $packagesPath = $PackagesFolderTextBox.Text.Trim()

    $features = @()
    if (-not [string]::IsNullOrWhiteSpace($FeaturesTextBox.Text)) {
        $features = $FeaturesTextBox.Text.Split(',') | ForEach-Object { $_.Trim() } | Where-Object { -not [string]::IsNullOrWhiteSpace($_) }
    }

    $indexValue = $IndexTextBox.Text.Trim()
    $sizeValue = $SizeTextBox.Text.Trim()

    if (-not [string]::IsNullOrWhiteSpace($destination)) {
        $destination = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($destination)
    }

    $scriptArgs = @()
    $scriptArgs += "-Sourcefile $(ConvertTo-PAWQuotedString $source)"
    $scriptArgs += "-DestinationFile $(ConvertTo-PAWQuotedString $destination)"
    $scriptArgs += "-Disklayout $diskLayout"
    $scriptArgs += "-Index $indexValue"
    $scriptArgs += "-SizeInMB $sizeValue"
    $scriptArgs += "-VHDType $vhdType"

    if (Test-Path -LiteralPath $destination -PathType Leaf) {
        if (-not $RemoveOldVHDCheckBox.Checked) {
            [void][System.Windows.Forms.MessageBox]::Show(
                'The destination already exists. Select Remove old destination VHD to allow replacement.',
                'Convert WIM to VHD(X)',
                [System.Windows.Forms.MessageBoxButtons]::OK,
                [System.Windows.Forms.MessageBoxIcon]::Warning
            )
            return $null
        }
        $overwriteResult = [System.Windows.Forms.MessageBox]::Show(
            "The destination '$destination' already exists. Permanently delete and replace it?",
            'Confirm overwrite',
            [System.Windows.Forms.MessageBoxButtons]::YesNo,
            [System.Windows.Forms.MessageBoxIcon]::Warning,
            [System.Windows.Forms.MessageBoxDefaultButton]::Button2
        )
        if ($overwriteResult -ne [System.Windows.Forms.DialogResult]::Yes) {
            Write-PAWWIMUILog -Message 'Overwrite declined; no converter command generated.'
            return $null
        }
        $scriptArgs += '-Force'
    }

    if ($SXSFolderCopyCheckBox.Checked) {
        $scriptArgs += '-SXSFolderCopy'
    }

    if (-not [string]::IsNullOrWhiteSpace($sxsPath)) {
        $scriptArgs += "-PathtoSXSFolder $(ConvertTo-PAWQuotedString $sxsPath)"
    }

    if (-not [string]::IsNullOrWhiteSpace($extraPath)) {
        $scriptArgs += "-PathtoExtraFolder $(ConvertTo-PAWQuotedString $extraPath)"
    }

    if (-not [string]::IsNullOrWhiteSpace($packagesPath)) {
        $scriptArgs += "-PathtoPackagesFolder $(ConvertTo-PAWQuotedString $packagesPath)"
    }

    if ($features.Count -gt 0) {
        $featureValues = $features | ForEach-Object { ConvertTo-PAWQuotedString $_ }
        $scriptArgs += "-Features $($featureValues -join ',')"
    }

    $command = "& $(ConvertTo-PAWQuotedString $ConvertScript) $($scriptArgs -join ' ')"
    $argument = "-NoExit -ExecutionPolicy Bypass -Command $command"

    return @{
        Command = $command
        Argument = $argument
        ScriptArgs = ($scriptArgs -join ' ')
    }
}

function Reset-PAWValidation {
    $ValidationLabel.Visible = $false
    $fieldColor = (Get-PAWUiPalette).Field
    foreach ($field in @($SourceTextBox, $DestinationTextBox, $DiskLayoutCombo, $VHDTypeCombo,
        $IndexTextBox, $SizeTextBox, $SXSPathTextBox, $FeaturesTextBox, $ExtraFolderTextBox, $PackagesFolderTextBox)) {
        $field.BackColor = $fieldColor
    }
}

$ConvertButton.Add_Click({
    Reset-PAWValidation
    Write-PAWWIMUILog -Message 'Convert button clicked.'
    Save-PAWWIMUIState

    $hasError = $false

    $source = $SourceTextBox.Text.Trim()
    $destination = $DestinationTextBox.Text.Trim()
    $diskLayout = [string]$DiskLayoutCombo.SelectedItem
    $vhdType = [string]$VHDTypeCombo.SelectedItem
    $sxsPath = $SXSPathTextBox.Text.Trim()
    $extraPath = $ExtraFolderTextBox.Text.Trim()
    $packagesPath = $PackagesFolderTextBox.Text.Trim()

    $features = @()
    if (-not [string]::IsNullOrWhiteSpace($FeaturesTextBox.Text)) {
        $features = $FeaturesTextBox.Text.Split(',') | ForEach-Object { $_.Trim() } | Where-Object { -not [string]::IsNullOrWhiteSpace($_) }
    }

    $indexValue = 0
    if (-not [int]::TryParse($IndexTextBox.Text.Trim(), [ref]$indexValue) -or $indexValue -lt 1 -or $indexValue -gt 999) {
        $IndexTextBox.BackColor = $Palette.Accent
        $hasError = $true
    }

    $sizeValue = 0
    if (-not [int]::TryParse($SizeTextBox.Text.Trim(), [ref]$sizeValue) -or $sizeValue -lt 1024 -or $sizeValue -gt 4194304) {
        $SizeTextBox.BackColor = $Palette.Accent
        $hasError = $true
    }

    if ([string]::IsNullOrWhiteSpace($source) -or -not (Test-Path -LiteralPath $source -PathType Leaf)) {
        $SourceTextBox.BackColor = $Palette.Accent
        $hasError = $true
    }

    try {
        if ([string]::IsNullOrWhiteSpace($destination)) {
            throw 'Destination path is required.'
        }
        $destinationPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($destination)
        $destinationFolder = Split-Path -Path $destinationPath -Parent
        if (-not (Test-Path -LiteralPath $destinationFolder -PathType Container) -or
            (Test-Path -LiteralPath $destinationPath -PathType Container)) {
            throw 'Destination must be a file in an existing folder.'
        }
        if ((Test-Path -LiteralPath $destinationPath) -and -not $RemoveOldVHDCheckBox.Checked) {
            throw 'Select Remove old destination VHD to allow replacement.'
        }
    }
    catch {
        $DestinationTextBox.BackColor = $Palette.Accent
        $hasError = $true
        Write-PAWWIMUILog -Message $_.Exception.Message -Level 'WARN'
    }

    if ($diskLayout -notin @('BIOS', 'UEFI', 'COMBO')) {
        $DiskLayoutCombo.BackColor = $Palette.Accent
        $hasError = $true
    }

    if ($vhdType -notin @('EXPANDABLE', 'FIXED')) {
        $VHDTypeCombo.BackColor = $Palette.Accent
        $hasError = $true
    }

    if ($SXSFolderCopyCheckBox.Checked -and [string]::IsNullOrWhiteSpace($sxsPath)) {
        $SXSPathTextBox.BackColor = $Palette.Accent
        $hasError = $true
    }

    if (($features.Count -gt 0) -and [string]::IsNullOrWhiteSpace($sxsPath)) {
        $SXSPathTextBox.BackColor = $Palette.Accent
        $FeaturesTextBox.BackColor = $Palette.Accent
        $hasError = $true
    }

    if ((-not [string]::IsNullOrWhiteSpace($sxsPath)) -and -not (Test-Path -Path $sxsPath)) {
        $SXSPathTextBox.BackColor = $Palette.Accent
        $hasError = $true
    }

    if ((-not [string]::IsNullOrWhiteSpace($extraPath)) -and -not (Test-Path -Path $extraPath)) {
        $ExtraFolderTextBox.BackColor = $Palette.Accent
        $hasError = $true
    }

    if ((-not [string]::IsNullOrWhiteSpace($packagesPath)) -and -not (Test-Path -Path $packagesPath)) {
        $PackagesFolderTextBox.BackColor = $Palette.Accent
        $hasError = $true
    }

    if ($hasError) {
        Write-PAWWIMUILog -Message 'Validation failed. Highlighted fields require correction.' -Level 'WARN'
        $ValidationLabel.Visible = $true
        return
    }

    $commandData = Get-PAWConvertCommand
    if ($null -eq $commandData) { return }
    $command = $commandData.Command
    $argument = $commandData.Argument

    Write-PAWWIMUILog -Message "Launch command prepared: $command"

    try {
        $PowerShellExecutable = Join-Path $PSHOME $(if ($PSVersionTable.PSEdition -eq 'Core') { 'pwsh.exe' } else { 'powershell.exe' })
        Start-Process -FilePath $PowerShellExecutable -ArgumentList "-NoProfile $argument" -WorkingDirectory $RootFolder -Verbose
        Write-PAWWIMUILog -Message 'Converter launched in a new PowerShell window.'
        if ($HostPanel) { $Form.Controls['PAWOceanNavigation'].Controls['PAWOceanHomeNavigation'].PerformClick() }
        else { $Form.Close() }
    }
    catch {
        Write-PAWWIMUILog -Message ("Failed to launch converter: " + $_.Exception.Message) -Level 'ERROR'
        [void][System.Windows.Forms.MessageBox]::Show(
            "Failed to start conversion process. Check log file: $LogFile",
            'Convert WIM to VHD(X)',
            [System.Windows.Forms.MessageBoxButtons]::OK,
            [System.Windows.Forms.MessageBoxIcon]::Error
        )
    }
})

$CopyCMDButton.Add_Click({
    $commandData = Get-PAWConvertCommand
    if ($null -eq $commandData) { return }
    $cmd = $commandData.Command
    $cmd | Set-Clipboard
    Write-PAWWIMUILog -Message 'Copied converter command to clipboard.'
})

$container.Controls.AddRange(@(
    $Heading2Label,
    $SourceLabel,
    $SourceTextBox,
    $SourceBrowseLink,
    $DestinationLabel,
    $DestinationTextBox,
    $DestinationBrowseLink,
    $DiskLayoutLabel,
    $DiskLayoutCombo,
    $VHDTypeLabel,
    $VHDTypeCombo,
    $IndexLabel,
    $IndexTextBox,
    $SizeLabel,
    $SizeTextBox,
    $RemoveOldVHDCheckBox,
    $SXSFolderCopyCheckBox,
    $SXSPathLabel,
    $SXSPathTextBox,
    $SXSBrowseLink,
    $ExtraFolderLabel,
    $ExtraFolderTextBox,
    $ExtraFolderBrowseLink,
    $PackagesFolderLabel,
    $PackagesFolderTextBox,
    $PackagesFolderBrowseLink,
    $FeaturesLabel,
    $FeaturesTextBox,
    $ValidationLabel,
    $CopyCMDButton,
    $ConvertButton,
    $CancelButton
))

if ($PSBoundParameters.ContainsKey('WindowX') -and $PSBoundParameters.ContainsKey('WindowY')) {
    $Form.StartPosition = 'Manual'
    $Form.Location = New-Object System.Drawing.Point($WindowX, $WindowY)
}
if ($HostPanel) {
    $container.Controls.Remove($CancelButton)
    $CancelButton.Dispose()
    foreach ($control in $container.Controls) {
        $control.Location = New-Object Drawing.Point(($control.Left - 300), ($control.Top - 110))
    }
    $Heading2Label.Location = New-Object Drawing.Point(28, 4)
    Set-PAWUiTheme -Control $container
    $container.Add_Disposed({
        $Font1.Dispose()
        $FontHeading1.Dispose()
        $FontHeading2.Dispose()
        $FontData.Dispose()
    }.GetNewClosure())
    $Form.Add_FormClosing({ Save-PAWWIMUIState })
    return
}
$Form.Text = $script:PAWToolTitle
Add-PAWUiRibbon -Form $Form -ScriptPath $PSCommandPath -CloseButton $CancelButton
$Form.Add_Shown({ Set-PAWWindowForeground -Form $Form })
try { [void]$Form.ShowDialog() }
finally {
    $Form.Icon.Dispose()
    $Form.Dispose()
}
