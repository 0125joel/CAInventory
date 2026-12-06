function Test-MpCAInvAuth13 {
    [MaesterTest(Id='MP.CA.Inv.Auth-13',Title='Method minimum level per user',Product='entra',Feature='authentication-methods',Area='authentication',ResourceType='User',Severity='Medium',UserImpact='Medium',ImplementationCost='Medium',Mitre='None',Service='Graph',Tag='Auth',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/authentication/concept-authentication-strengths',Author='0125joel')]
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
        if ($below.Count -gt 0) {
            return Complete-CAInvTest -Passed $false -Summary "$($below.Count) users are below the configured method minimum; $($unknown.Count) further users have unresolved methods." -Evidence ($below.ToArray() + $unknown.ToArray())
        }
        if ($unknown.Count -gt 0) {
            return Complete-CAInvTest -Investigate -Summary "$($unknown.Count) users have unrecognized or unresolved methods; the minimum is not proven." -Evidence $unknown.ToArray()
        }
        Complete-CAInvTest -Passed $true -Summary "All $($users.Count) registration rows meet the configured source method minimum; report latency applies."
    }
    catch { Complete-CAInvTest -Investigate -Summary "Method minimum could not be assessed: $($_.Exception.Message)" }
}
