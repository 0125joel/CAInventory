function Test-MpCaiEmergency06 {
    [MaesterTest(Id='MP.CAI.Emergency-06',Title='Break-glass procedure (manual)',Severity='High',Service='Graph',Product='entra',Mitre='None')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $accounts = @(Read-CaiEmergencyAccount)
        Complete-CaiTest -Investigate -Summary 'Manual evidence is required for credential vaulting, four-eyes access, privileged workstation use, physical access and the emergency runbook. Graph cannot approve these procedures; configured accounts are context only.' -Evidence $accounts
    }
    catch { Complete-CaiTest -Investigate -Summary "Emergency procedure remains manual; account context unavailable: $($_.Exception.Message)" }
}
