<#
.SYNOPSIS
    Edits the ASR master list using the ASR settings CLI.
.NOTES
    Version : 2.0.0.3
    Author  : The Fantastic PAWDeploy Team
#>
[CmdletBinding()]
param(
    [int]$WindowX,
    [int]$WindowY,
    [string]$Path,
    [switch]$CreateOnly,
    [object]$HostPanel
)
$ErrorActionPreference = 'Stop'
$script:PAWEdition = 'Community'
$root = Split-Path -Parent $PSScriptRoot
if (-not $PSBoundParameters.ContainsKey('Path')) {
    $Path = Join-Path $root 'Resources\ASR\MasterList.json'
}
Import-Module (Join-Path $root 'Functions\PAWUtility\PAWUtility.psd1') -ErrorAction Stop
Import-Module (Join-Path $root 'Functions\PAWUIUtility\PAWUIUtility.psd1') -ErrorAction Stop
Add-Type -AssemblyName System.Windows.Forms
if ($PSBoundParameters.ContainsKey('HostPanel') -and $HostPanel -isnot [System.Windows.Forms.Panel]) {
    throw 'HostPanel must be a Windows Forms panel.'
}
$logPath = Join-Path (Resolve-PAWLogFolder) 'PAWASRSettings.log'
$command = Join-Path $PSScriptRoot 'Invoke-PAWASRSettings.ps1'

if ($HostPanel -and $CreateOnly) { throw 'CreateOnly cannot be combined with HostPanel.' }
if ($HostPanel) {
    $form = $HostPanel.FindForm()
    if ($null -eq $form) { throw 'The ASR editor host must belong to a form.' }
    $container = $HostPanel
    $hostFont = New-Object Drawing.Font('Segoe UI', 10)
    $container.Font = $hostFont
    $container.Add_Disposed({ $hostFont.Dispose() }.GetNewClosure())
}
else {
    $form = New-Object Windows.Forms.Form
    $form.Text = Set-PAWScriptTitle -ScriptPath $PSCommandPath
    $form.Size = New-Object Drawing.Size(1344, 756)
    $form.MinimumSize = $form.Size
    $form.StartPosition = 'CenterScreen'
    if ($PSBoundParameters.ContainsKey('WindowX') -and $PSBoundParameters.ContainsKey('WindowY')) {
        $form.StartPosition = 'Manual'
        $form.Location = New-Object Drawing.Point($WindowX, $WindowY)
    }
    $form.Font = New-Object Drawing.Font('Segoe UI', 10)
    $form.Add_Disposed({ param($sender, $eventArgs) $sender.Font.Dispose() })
    $form.Icon = Get-PAWWindowIcon
    $form.Add_Disposed({ param($sender, $eventArgs) $sender.Icon.Dispose() })
    $container = $form
}

$list = New-Object Windows.Forms.ListView
$list.Name = 'Rules'
$list.Location = if ($HostPanel) { New-Object Drawing.Point(10, 55) } else { New-Object Drawing.Point(20, 125) }
$list.Size = if ($HostPanel) { New-Object Drawing.Size(570, 390) } else { New-Object Drawing.Size(800, 500) }
$list.View = 'Details'
$list.FullRowSelect = $true
$list.MultiSelect = $false
$list.Anchor = 'Top, Bottom, Left'
$columns = if ($HostPanel) {
    @(@('Name', 160), @('Rule ID', 240), @('Mode', 55), @('Client', 55), @('Server', 55))
} else { @(@('Name', 310), @('Rule ID', 300), @('Mode', 80), @('Client', 80), @('Server', 80)) }
foreach ($column in $columns) {
    $null = $list.Columns.Add($column[0], $column[1])
}
$fields = @{}
$fieldX = if ($HostPanel) { 600 } else { 850 }
$fieldWidth = if ($HostPanel) { 420 } else { 430 }
$labels = @(
    @{ Key = 'Id'; Text = 'Rule ID'; Y = $(if ($HostPanel) { 55 } else { 130 }) }
    @{ Key = 'Name'; Text = 'Name'; Y = $(if ($HostPanel) { 120 } else { 200 }) }
    @{ Key = 'ClientMinBuild'; Text = 'Client minimum build (0 = not applicable)'; Y = $(if ($HostPanel) { 185 } else { 270 }) }
    @{ Key = 'ServerMinBuild'; Text = 'Server minimum build (0 = not applicable)'; Y = $(if ($HostPanel) { 250 } else { 340 }) }
)
foreach ($field in $labels) {
    $label = New-PAWUiLabel -Text $field.Text -X $fieldX -Y $field.Y
    $box = New-Object Windows.Forms.TextBox
    $box.Name = $field.Key
    $box.Location = New-Object Drawing.Point($fieldX, ($field.Y + 27))
    $box.Width = $fieldWidth
    $fields[$field.Key] = $box
    $container.Controls.AddRange(@($label, $box))
}
$cloud = New-Object Windows.Forms.CheckBox
$cloud.Name = 'RequiresCloudProtection'
$cloud.Text = 'Requires cloud-delivered protection'
$cloud.AutoSize = $true
$cloud.Location = New-Object Drawing.Point($fieldX, $(if ($HostPanel) { 320 } else { 420 }))
$modeLabel = New-PAWUiLabel -Text 'Mode' -X $fieldX -Y $(if ($HostPanel) { 355 } else { 460 })
$modeLabel.Name = 'ModeLabel'
$mode = New-Object Windows.Forms.ComboBox
$mode.Name = 'Mode'
$mode.DropDownStyle = 'DropDownList'
$mode.Location = New-Object Drawing.Point($fieldX, $(if ($HostPanel) { 382 } else { 487 }))
$mode.Width = $fieldWidth
[void]$mode.Items.AddRange(@('Block', 'Audit', 'Disabled'))
$mode.SelectedItem = 'Block'
$versionLabel = New-PAWUiLabel -Text '' -X $(if ($HostPanel) { 10 } else { 20 }) -Y $(if ($HostPanel) { 460 } else { 635 })
$versionLabel.Name = 'ListVersion'
$versionLabel.Anchor = 'Bottom, Left'

$state = @{
    Form = $form; List = $list; Fields = $fields; Cloud = $cloud; Mode = $mode; Version = $versionLabel
    Command = $command; Path = $Path; SelectedId = $null; LogPath = $logPath
}
$state.Refresh = {
    param($s)
    $rules = @(& $s.Command -Action List -Path $s.Path)
    $s.List.BeginUpdate()
    try {
        $s.List.Items.Clear()
        foreach ($rule in $rules) {
            $item = New-Object Windows.Forms.ListViewItem([string]$rule.Name)
            foreach ($value in @($rule.Id, $rule.Mode, $rule.ClientMinBuild, $rule.ServerMinBuild)) {
                $null = $item.SubItems.Add([string]$value)
            }
            $item.Tag = $rule
            $null = $s.List.Items.Add($item)
        }
        $s.Version.Text = "Master list version: $($rules[0].ProfileVersion)"
    }
    finally { $s.List.EndUpdate() }
}
$state.Reset = {
    param($s)
    $s.List.SelectedItems.Clear()
    $s.SelectedId = $null
    foreach ($box in $s.Fields.Values) { $box.Clear() }
    $s.Cloud.Checked = $false
    $s.Mode.SelectedItem = 'Block'
    $s.Fields.Id.Focus()
}
$list.Tag = $state
$list.Add_SelectedIndexChanged({
    param($sender, $eventArgs)
    $s = $sender.Tag
    if ($sender.SelectedItems.Count -ne 1) { return }
    $rule = $sender.SelectedItems[0].Tag
    $s.SelectedId = $rule.Id
    foreach ($field in @('Id', 'Name', 'ClientMinBuild', 'ServerMinBuild')) {
        $s.Fields[$field].Text = [string]$rule.$field
    }
    $s.Cloud.Checked = $rule.RequiresCloudProtection
    $s.Mode.SelectedItem = $rule.Mode
})
$new = New-PAWUiButton -Text 'New' -X 20 -Y 80 -Accent
$new.Name = 'NewRule'
$new.Tag = $state
$new.Add_Click({ param($sender, $eventArgs) & $sender.Tag.Reset $sender.Tag })
$save = New-PAWUiButton -Text 'Save' -X 230 -Y 80
$save.Name = 'SaveRule'
$save.Tag = $state
$save.Add_Click({
    param($sender, $eventArgs)
    $s = $sender.Tag
    try {
        $client = 0; $server = 0
        if (-not [int]::TryParse($s.Fields.ClientMinBuild.Text, [ref]$client) -or $client -lt 0 -or
            -not [int]::TryParse($s.Fields.ServerMinBuild.Text, [ref]$server) -or $server -lt 0) {
            throw 'Both minimum builds must be non-negative integers; use 0 for not applicable.'
        }
        $parameters = @{
            Path = $s.Path; Name = $s.Fields.Name.Text; ClientMinBuild = $client
            ServerMinBuild = $server; RequiresCloudProtection = $s.Cloud.Checked; Mode = $s.Mode.SelectedItem; Confirm = $false
        }
        if ($s.SelectedId) {
            $parameters.Action = 'Edit'; $parameters.Id = $s.SelectedId
            $parameters.NewId = $s.Fields.Id.Text
        }
        else { $parameters.Action = 'Add'; $parameters.Id = $s.Fields.Id.Text }
        $null = & $s.Command @parameters
        & $s.Refresh $s
        & $s.Reset $s
    }
    catch { Show-PAWUiError -Title 'ASR Editor' -ErrorRecord $_ -Copyable -Owner $s.Form -LogPath $s.LogPath }
})
$delete = New-PAWUiButton -Text 'Delete' -X 440 -Y 80
$delete.Name = 'DeleteRule'
$delete.Tag = $state
$delete.Add_Click({
    param($sender, $eventArgs)
    $s = $sender.Tag
    try {
        if (-not $s.SelectedId) { throw 'Select a rule to delete.' }
        $answer = [Windows.Forms.MessageBox]::Show($s.Form, "Remove rule '$($s.Fields.Name.Text)' from the ASR master list?", 'Remove ASR rule', 'YesNo', 'Warning')
        if ($answer -ne 'Yes') { return }
        $null = & $s.Command -Action Remove -Id $s.SelectedId -Path $s.Path -Force -Confirm:$false
        & $s.Refresh $s
        & $s.Reset $s
    }
    catch { Show-PAWUiError -Title 'ASR Editor' -ErrorRecord $_ -Copyable -Owner $s.Form -LogPath $s.LogPath }
})
$refresh = New-PAWUiButton -Text 'Refresh' -X 650 -Y 80
$refresh.Name = 'RefreshRules'
$refresh.Tag = $state
$refresh.Add_Click({
    param($sender, $eventArgs)
    $s = $sender.Tag
    try { & $s.Refresh $s; & $s.Reset $s }
    catch { Show-PAWUiError -Title 'ASR Editor' -ErrorRecord $_ -Copyable -Owner $s.Form -LogPath $s.LogPath }
})
$container.Controls.AddRange(@($list, $cloud, $modeLabel, $mode, $versionLabel, $new, $save, $delete, $refresh))
if (-not $HostPanel) { $form.Tag = $state }
$returnForm = $false
try {
    if ($HostPanel) {
        Set-PAWUiTheme -Control $container
        $x = 10
        foreach ($button in @($new, $save, $delete, $refresh)) {
            $button.Location = New-Object Drawing.Point($x, 10)
            $button.Size = New-Object Drawing.Size(130, 30)
            $x += 140
        }
    }
    else {
        $close = New-PAWUiButton -Text 'Close'
        $close.Tag = $form
        $close.Add_Click({ param($sender, $eventArgs) $sender.Tag.Close() })
        Add-PAWUiRibbon -Form $form -ScriptPath $PSCommandPath -CloseButton $close
        Set-PAWUiTheme -Control $form
    }
    & $state.Refresh $state
    if ($HostPanel) { return }
    if ($CreateOnly) { $returnForm = $true; return $form }
    $null = $form.ShowDialog()
}
catch {
    if (-not $HostPanel) { Show-PAWUiError -Title 'ASR Editor' -ErrorRecord $_ -Copyable -LogPath $logPath }
    throw
}
finally { if (-not $HostPanel -and -not $returnForm) { $form.Dispose() } }
