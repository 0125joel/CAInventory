function Test-MpCAInvAuth13 {
    [MaesterTest(Id='MP.CA.Inv.Auth-13',Title='Every user meets the method minimum',Product='entra',Feature='authentication-methods',Area='authentication',ResourceType='User',Severity='Medium',UserImpact='Medium',ImplementationCost='Medium',Mitre='None',Service='Graph',Tag='Auth',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/authentication/concept-authentication-strengths',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $users = @(Read-CAInvRegistrationReadiness)
        if ($users.Count -eq 0) { return Complete-CAInvTest -Skipped -Summary 'No registration report rows remain after guest and synchronization-account filtering.' }
        $map = Read-CAInvConfig 'method-strength-map'
        if (-not $map.methods) { throw 'The method strength map is missing methods.' }
        $below = [System.Collections.Generic.List[object]]::new()
        $unknown = [System.Collections.Generic.List[object]]::new()
        foreach ($user in $users) {
            $measure = Measure-CAInvUserMethodMinimum -User $user -Map $map
            if ($null -eq $measure.MeetsMinimum) { $unknown.Add($user) }
            elseif ($measure.MeetsMinimum -eq $false) { $below.Add($user) }
        }
        $rows = @(foreach ($group in @(@{ Users = $below; Issue = $(if ($null -ne $map.defaultMinimumWeight) { 'Strongest method is below the minimum' } else { 'No registered method counts as MFA' }) }, @{ Users = $unknown; Issue = 'Has methods the strength map does not recognize' })) {
            foreach ($user in $group.Users) {
                $labels = @(foreach ($method in @($user.Methods)) {
                    $entry = $map.methods.PSObject.Properties[[string]$method]
                    if ($entry -and $entry.Value.label) { [string]$entry.Value.label } else { [string]$method }
                })
                [pscustomobject]@{
                    User    = [string]$user.UserPrincipalName
                    Issue   = $group.Issue
                    Methods = $(if ($labels.Count -gt 0) { $labels } else { 'none' })
                }
            }
        })
        $affected = @(@($below.ToArray()) + @($unknown.ToArray()) | ForEach-Object { [pscustomobject]@{ id = $_.Id; displayName = $_.UserPrincipalName } })
        $expected = 'Every user has at least one registered method that meets the minimum (by default a method that counts toward MFA).'
        if ($below.Count -gt 0) {
            $summary = if ($null -ne $map.defaultMinimumWeight) { "$(Format-CAInvCount $below.Count 'user') $(if ($below.Count -eq 1) { 'has' } else { 'have' }) no method that meets the configured minimum." }
                else { "$(Format-CAInvCount $below.Count 'user') $(if ($below.Count -eq 1) { 'has' } else { 'have' }) no registered method that counts as MFA, so they cannot meet an MFA requirement." }
            if ($unknown.Count -gt 0) { $summary += " $(Format-CAInvCount $unknown.Count 'other user') $(if ($unknown.Count -eq 1) { 'has' } else { 'have' }) methods that are not recognized." }
            return Complete-CAInvTest -Passed $false -Summary $summary -Table $rows -Expected $expected -AffectedObjects $affected -AffectedObjectType Users -Evidence ($below.ToArray() + $unknown.ToArray())
        }
        if ($unknown.Count -gt 0) {
            return Complete-CAInvTest -Skipped -SkipReason 'Unknown methods' -Summary "$(Format-CAInvCount $unknown.Count 'user') $(if ($unknown.Count -eq 1) { 'has' } else { 'have' }) methods that are not recognized, so it is unclear whether they meet the minimum." -Table $rows -AffectedObjects $affected -AffectedObjectType Users -Evidence $unknown.ToArray()
        }
        Complete-CAInvTest -Passed $true -Summary "Every user has a registered method that meets the minimum ($(Format-CAInvCount $users.Count 'user') checked)."
    }
    catch { Complete-CAInvTest -Investigate -Summary "The method minimum could not be checked: $($_.Exception.Message)" -Expected 'The registration report and the method strength map can be read.' }
}
