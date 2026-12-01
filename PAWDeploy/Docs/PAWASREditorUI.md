# Edit ASR Rules

The ASR rule editor is available in Enterprise Edition. Open **Edit ASR Rules**
from either menu's Configuration section, or run it independently:

```powershell
.\Tools\PAWASREditorUI.ps1
```

Select a rule to edit its ID, name, mode, minimum builds or cloud-protection
requirement, then select **Save**. Use **New** to enter a new rule, **Delete**
to remove the selected rule after confirmation, and **Refresh** to reload the
list. A minimum build of `0` means the rule is not applicable to that OS type.
Choose **Block** (1), **Audit** (2), or **Disabled** (0) for each rule. Disabled
explicitly configures the rule as off; it does not remove other rules. New rules
default to Block. The final rule cannot be deleted.

The editor validates the complete list and increments its version on each
saved change. Review IDs, OS applicability and prerequisites against the
[Microsoft ASR rules reference](https://learn.microsoft.com/defender-endpoint/attack-surface-reduction-rules-reference)
before making changes. Edits affect future PAW deployments, not the host or
existing VMs. See [ASR and Windows Defender Application Control](New-PAWVM.md#asr-and-windows-defender-application-control)
for master-list and deployment behavior.

For Community Edition and automation, use the
[command-line editor](CommandlineSamples.md#manage-the-asr-master-list).
