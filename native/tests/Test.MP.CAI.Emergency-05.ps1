function Test-MpCaiEmergency05 {
    [MaesterTest(Id='MP.CAI.Emergency-05',Title='Recent test sign-in for break-glass',Severity='Medium',Service='Graph',Product='entra')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $accounts = @(Read-CaiEmergencyAccount)
        if ($accounts.Count -eq 0) { return Complete-CaiTest -Investigate -Summary 'Configure the emergency-account set before assessing recent sign-ins.' }
        $days = [int](Get-MtSetting -Name 'CAInventory.LookbackDays' -Default 90)
        if ($days -lt 1) { throw 'LookbackDays must be positive.' }
        $cutoff = [datetimeoffset]::UtcNow.AddDays(-$days)
        $evidence = @(foreach ($account in $accounts) {
            $users = @(Read-CaiGraph -Uri "users/$($account.id)?`$select=id,userPrincipalName,signInActivity" -ApiVersion v1.0)
            if ($users.Count -ne 1) { throw "Emergency user $($account.id) did not resolve." }
            $activity = Get-CaiProperty -InputObject $users[0] -Path 'signInActivity' -Default $null
            if ($null -eq $activity) { throw "Sign-in activity was not returned for $($account.id); missing data is not proof of no sign-in." }
            $last = Get-CaiProperty -InputObject $activity -Path 'lastSignInDateTime' -Default $null
            $recent = $false
            if ($last) {
                $parsed = [datetimeoffset]::MinValue
                if (-not [datetimeoffset]::TryParse([string]$last, [ref]$parsed)) { throw "Invalid last sign-in timestamp for $($account.id)." }
                $recent = $parsed -ge $cutoff
            }
            [pscustomobject]@{ User=$account.userPrincipalName; LastInteractiveSignIn=$last; Recent=$recent }
        })
        Complete-CaiTest -Passed (@($evidence | Where-Object { -not $_.Recent }).Count -eq 0) -Summary "Confirmed emergency accounts were checked for an interactive sign-in within $days days. A timestamp does not prove a successful or documented emergency test, nor any log-retention period." -Evidence $evidence
    }
    catch { Complete-CaiTest -Investigate -Summary "Emergency sign-in data unavailable: $($_.Exception.Message)" }
}
