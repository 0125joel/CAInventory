function Test-MpCAInvEmergency05 {
    [MaesterTest(Id='MP.CA.Inv.Emergency-05',Title='Recent test sign-in for break-glass',Product='entra',Feature='monitoring',Area='privileged-access',ResourceType='User',Severity='Medium',UserImpact='Low',ImplementationCost='Low',Mitre='None',Service='Graph',Tag=('Emergency','Wave-Emergency','Rollout'),HelpUrl='https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/security-emergency-access',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $accounts = @(Read-CAInvEmergencyAccount)
        if ($accounts.Count -eq 0) { return Complete-CAInvTest -Skipped -SkipReason 'No emergency accounts configured' -Summary 'Set CAInventory.EmergencyAccountId or CAInventory.EmergencyAccountUpn to assess recent sign-ins.' }
        $days = [int](Get-MtSetting -Name 'CAInventory.LookbackDays' -Default 90)
        if ($days -lt 1 -or $days -gt 90) { throw 'CAInventory.LookbackDays must be between 1 and 90.' }
        $cutoff = [datetimeoffset]::UtcNow.AddDays(-$days)
        $evidence = @(foreach ($account in $accounts) {
            $users = @(Read-CAInvGraph -Uri "users/$($account.id)?`$select=id,userPrincipalName,signInActivity" -ApiVersion v1.0)
            if ($users.Count -ne 1) { throw "Emergency user $($account.id) did not resolve." }
            $activity = Get-CAInvProperty -InputObject $users[0] -Path 'signInActivity' -Default $null
            # With the property selected, Graph omits signInActivity for an account that never signed in; a licensing or permission problem returns an error instead.
            $last = if ($null -eq $activity) { $null } else { Get-CAInvProperty -InputObject $activity -Path 'lastSignInDateTime' -Default $null }
            $recent = $false
            if ($null -ne $last -and -not [string]::IsNullOrWhiteSpace([string]$last)) {
                $parsed = [datetimeoffset]::MinValue
                if ($last -is [datetimeoffset]) { $parsed = $last }
                elseif ($last -is [datetime]) { $parsed = [datetimeoffset]::new($last.ToUniversalTime()) }
                elseif (-not [datetimeoffset]::TryParse([string]$last, [cultureinfo]::InvariantCulture,
                        [System.Globalization.DateTimeStyles]::AssumeUniversal, [ref]$parsed)) {
                    throw "Invalid last sign-in timestamp for $($account.id)."
                }
                $recent = $parsed -ge $cutoff
            }
            [pscustomobject]@{ User=$account.userPrincipalName; LastInteractiveSignIn=$last; Recent=$recent }
        })
        Complete-CAInvTest -Passed (@($evidence | Where-Object { -not $_.Recent }).Count -eq 0) -Summary "Confirmed emergency accounts were checked for an interactive sign-in within $days days. A timestamp does not prove a successful or documented emergency test, nor any log-retention period." -Evidence $evidence
    }
    catch { Complete-CAInvTest -Investigate -Summary "Emergency sign-in data unavailable: $($_.Exception.Message)" }
}
