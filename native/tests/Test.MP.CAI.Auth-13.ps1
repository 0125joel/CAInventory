function Test-MpCaiAuth13 {
    [MaesterTest(Id='MP.CAI.Auth-13',Title='Method minimum level per user',Severity='Medium',Service='Graph',Product='entra',Mitre='None')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $users = @(Read-CaiRegistrationReadiness)
        if ($users.Count -eq 0) { return Complete-CaiTest -Skipped -Summary 'No registration report rows remain after guest and synchronization-account filtering.' }
        $map = Read-CaiConfig 'method-strength-map'
        if (-not $map.methods) { throw 'The method strength map is missing methods.' }
        $below = [System.Collections.Generic.List[object]]::new()
        $unknown = [System.Collections.Generic.List[object]]::new()
        foreach ($user in $users) {
            $measure = Measure-CaiUserMethodMinimum -User $user -Map $map
            if ($null -eq $measure.MeetsMinimum) { $unknown.Add($user) }
            elseif ($measure.MeetsMinimum -eq $false) { $below.Add($user) }
        }
        if ($below.Count -gt 0) {
            return Complete-CaiTest -Passed $false -Summary "$($below.Count) users are below the configured method minimum; $($unknown.Count) further users have unresolved methods." -Evidence ($below.ToArray() + $unknown.ToArray())
        }
        if ($unknown.Count -gt 0) {
            return Complete-CaiTest -Investigate -Summary "$($unknown.Count) users have unrecognized or unresolved methods; the minimum is not proven." -Evidence $unknown.ToArray()
        }
        Complete-CaiTest -Passed $true -Summary "All $($users.Count) registration rows meet the configured source method minimum; report latency applies."
    }
    catch { Complete-CaiTest -Investigate -Summary "Method minimum could not be assessed: $($_.Exception.Message)" }
}
