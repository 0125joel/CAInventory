function Test-MpCaiEvidence03 {
    [MaesterTest(Id='MP.CAI.Evidence-03',Title='CA change history',Severity='Info',Service='Graph',Product='entra',Mitre='None')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $license = Get-CaiLicense
        $days = [int](Get-MtSetting -Name 'CAInventory.LookbackDays' -Default 90)
        if ($days -lt 1 -or $days -gt 90) { throw 'CAInventory.LookbackDays must be between 1 and 90.' }
        $cap = if ($license.EntraIdP1 -or $license.EntraIdP2) { 30 } else { 7 }
        $window = [Math]::Min($days, $cap)
        $since = [datetimeoffset]::UtcNow.AddDays(-$window).ToString('yyyy-MM-ddTHH:mm:ssZ')
        $audits = @(Read-CaiGraph "auditLogs/directoryAudits?`$filter=activityDateTime ge $since and category eq 'Policy'&`$top=1000")
        $changes = @($audits | Where-Object {
            $activity = [string](Get-CaiProperty $_ 'activityDisplayName' '')
            $targets = @(Get-CaiProperty $_ 'targetResources' @())
            $activity -match '(?i)conditional access' -or
                ($activity -match '(?i)policy' -and @($targets | Where-Object {
                    (Get-CaiProperty $_ 'type' '') -match '(?i)conditionalAccess|policy'
                }).Count -gt 0)
        })
        if ($changes.Count -eq 0) {
            return Complete-CaiTest -Investigate -Summary "No CA changes were observed in the requested $window-day Graph audit window; this is not evidence of change-control effectiveness."
        }
        Complete-CaiTest -Passed $true -Summary "Inventoried $($changes.Count) CA-related changes from $($audits.Count) policy audit rows over a requested $window-day window. Review against the change process." -Evidence $changes
    }
    catch { Complete-CaiTest -Investigate -Summary "CA audit history could not be inventoried: $($_.Exception.Message)" }
}
