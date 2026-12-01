# PAWMenuCommunity.ps1 - Community Edition Menu

## Overview

Startup is logged to `%TEMP%\PAWDeploy\PAWMenuCommunity.log`,
including when this edition is installed as `PAWMenu.ps1`.

`PAWMenuCommunity.ps1` is the source script for the Community edition's Windows Forms launcher. The build process installs it as `PAWMenu.ps1`, so run the installed name from the PAWDeploy folder:

```powershell
.\PAWMenu.ps1
```

The Community menu hosts **Deploy**, **Templates**, **Applications**,
**Configuration**, **Edit ASR Rules**, **Convert WIM 2 VHDX**, **Remove PAW**,
**Logs** and **Help** as pages. Switching pages retains their state.
The Enterprise resource import menu is not shown in Community; template and
application import/export and the resource import CLI tools remain available.
Deploy, WIM conversion and VM removal require an elevated menu.

**PowerShell Prompt** is available under **Tools** in the sidebar.
It opens an administrator console using the menu's PowerShell installation (UAC approval may be required)
in the PAWDeploy installation root, imports `PAWUtility` and
`PAWApplicationManager`, and prints
`PAWDeploy Toolkit - <menu version>` in green. The console remains open for commands.
Launch failures appear in an error dialog; startup/import failures appear in the console.
The console overlays the menu's lower half at its current screen position, with
the same width and half the height. An explicit classic console host prevents
Windows Terminal tab placement. After successful import it also prints
`PAWUtility module loaded.` and `PAWApplicationManager module loaded.` in green.

The Ocean sidebar groups Configuration and Tools into expandable menus.
Home centers the toolkit logo, welcome message and Deploy action. The title
and version are at the upper left; DeploymentBunny and Community logos remain
at the lower left. **Logs**, **Help** and **Close** are in the footer.
Standalone tool windows remain available. Deployment and WIM conversion use
separate PowerShell consoles for their operations.

Titles use `PAWDeploy Toolkit - <version> - <script filename> - <script folder>`. In an installed
Community package the filename is `PAWMenu.ps1`.

## Requirements

- Windows with Windows PowerShell 5.1 or PowerShell 7.
- The Community edition of PAWDeploy installed.

The menu has no command-line parameters.

## Related documentation

- [Commandline Samples](CommandlineSamples.md) - Prepare resources and deploy a PAW from PowerShell in Community Edition.

- [PAWMenu.md](PAWMenu.md) - Enterprise edition launcher
- [PAWDeployUI.md](PAWDeployUI.md) - PAW VM deployment UI
- [Install-PAWDeploy.md](Install-PAWDeploy.md) - Installing the solution
- [PAWHelpUI.md](PAWHelpUI.md) - Local documentation reader
