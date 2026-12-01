# PAW Configuration Editor UI

`PAWConfigEditorUI.ps1` is the Windows Forms editor for `Config.json`. Template
files are managed separately in [PAWTemplateEditorUI.md](PAWTemplateEditorUI.md).

The editor allows you to update organization information, Hyper-V VM storage,
the installation and VHD folders and the UI
theme. Configuration changes are saved only to Config.json. The legacy
`Settings.HyperV.VMLocation` property is removed in favour of `VMFolder`.
Security baselines use the fixed `Resources\SecurityBaselines` folder.

The editor provides small, underlined **Browse** links immediately to the left
of the VM and VHD folder fields. Choose **Ocean**, **Incident**, **Calm** or
**Matrix** under UI Theme.
Changes affect newly opened toolkit windows; restart the current application to
apply them.

In both editions, Configuration opens as a page in the menu. Direct launches
use a separate 1344 x 756-pixel window.

Run from the PAWDeploy installation root:

```powershell
.\Tools\PAWConfigEditorUI.ps1
.\Tools\PAWConfigEditorUI.ps1 -ConfigPath 'C:\PAWDeploy\Config\Config.json'
```

The command-line equivalent is
[Invoke-PAWConfigurationSettings.md](Invoke-PAWConfigurationSettings.md).

Configuration mode logs to `%TEMP%\PAWDeploy\PAWConfigEditorUI.log`; Template
mode logs to `%TEMP%\PAWDeploy\PAWTemplateEditorUI.log`. Both paths are fixed
under the current user's TEMP folder.
