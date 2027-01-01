function Test-MpCAInvEvidence03 {
    [MaesterTest(Id='MP.CA.Inv.Evidence-03',Title='CA change history',Product='entra',Feature='monitoring',Area='logging-and-detection',ResourceType='ConditionalAccessPolicy',Severity='Info',Mitre='None',Service='Graph',Tag='Evidence',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/conditional-access/troubleshoot-policy-changes-audit-log',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $license = Get-CAInvLicense
        $days = [int](Get-MtSetting -Name 'CAInventory.LookbackDays' -Default 90)
        if ($days -lt 1 -or $days -gt 90) { throw 'CAInventory.LookbackDays must be between 1 and 90.' }
        $cap = if ($license.EntraIdP1 -or $license.EntraIdP2) { 30 } else { 7 }
        $window = [Math]::Min($days, $cap)
        $since = [datetimeoffset]::UtcNow.AddDays(-$window).ToString('yyyy-MM-ddTHH:mm:ssZ')
        $audits = @(Read-CAInvGraph "auditLogs/directoryAudits?`$filter=activityDateTime ge $since and category eq 'Policy'&`$top=1000")
        $changes = @($audits | Where-Object {
            # Learn lists policies, named locations, authentication contexts, security defaults and CAE under the service Conditional
            # Access. Core Directory logs each policy change a second time, as 'Update policy', and other policies as well.
            [string](Get-CAInvProperty $_ 'loggedByService' '') -eq 'Conditional Access' -or [string](Get-CAInvProperty $_ 'activityDisplayName' '') -match 'conditional access'
        })
        $next = 'Nothing to fix: this check only lists. Check that each change went through your change process.'
        if ($changes.Count -eq 0) {
            return Complete-CAInvTest -Skipped -SkipReason 'Inventory, not a control.' -Summary "No Conditional Access changes were made in the last $window days." -Evidence ([pscustomobject]@{ Since = $since; PolicyCategoryEntries = $audits.Count; ConditionalAccessChanges = @() }) -Fix 'Nothing to fix: this check only lists.'
        }
        $rows = @($changes | Sort-Object { ConvertTo-CAInvUtcDate (Get-CAInvProperty $_ 'activityDateTime') } -Descending | ForEach-Object {
            $by = [string](Get-CAInvProperty $_ 'initiatedBy.user.userPrincipalName' '')
            if (-not $by) { $by = [string](Get-CAInvProperty $_ 'initiatedBy.app.displayName' '') }
            $target = @(Get-CAInvProperty $_ 'targetResources' @()) | Select-Object -First 1
            $at = ConvertTo-CAInvUtcDate (Get-CAInvProperty $_ 'activityDateTime')
            [pscustomobject]@{
                'When (UTC)' = if ($at) { $at.ToString('yyyy-MM-dd HH:mm', [cultureinfo]::InvariantCulture) } else { '' }
                Change       = [string](Get-CAInvProperty $_ 'activityDisplayName' '')
                Name         = [string](Get-CAInvProperty $target 'displayName' '')
                By           = $by
            }
        })
        Complete-CAInvTest -Skipped -SkipReason 'Inventory, not a control.' -Summary "$(Format-CAInvCount $changes.Count 'Conditional Access change') in the last $window days." -Table $rows -Evidence $changes -Fix $next
    }
    catch { Complete-CAInvTest -Investigate -Summary "CA audit history could not be read: $($_.Exception.Message)" -Fix (Get-CAInvEmergencyCatchFix -Message $_.Exception.Message -Permission 'AuditLog.Read.All', 'Organization.Read.All') }
}
