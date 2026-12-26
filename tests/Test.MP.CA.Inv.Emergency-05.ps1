function Test-MpCAInvEmergency05 {
    [MaesterTest(Id='MP.CA.Inv.Emergency-05',Title='Recent test sign-in for break-glass',Product='entra',Feature='monitoring',Area='privileged-access',ResourceType='User',Severity='Medium',UserImpact='Low',ImplementationCost='Low',Mitre='None',Service='Graph',Tag=('Emergency','Wave-Emergency','Rollout'),HelpUrl='https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/security-emergency-access',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $accounts = @(Read-CAInvEmergencyAccount)
        if ($accounts.Count -eq 0) { return Complete-CAInvTest -Skipped -SkipReason 'No emergency accounts configured' -Summary 'No emergency accounts are configured.' -Fix (Get-CAInvEmergencyNoneFix) }
        # Microsoft Learn: validate the accounts at least every 90 days. Graph keeps the two dates longer than the sign-in logs.
        $days = 90
        $cutoff = [datetimeoffset]::UtcNow.AddDays(-$days)
        $rows = [System.Collections.Generic.List[object]]::new()
        # An item that could not be read never hides a gap in the others.
        $unread = [System.Collections.Generic.List[string]]::new()
        $evidence = @(foreach ($account in $accounts) {
            try {
                $users = @(Read-CAInvGraph -Uri "users/$($account.id)?`$select=id,userPrincipalName,signInActivity" -ApiVersion v1.0)
                if ($users.Count -ne 1) { throw "Emergency user $($account.id) did not resolve." }
                $activity = Get-CAInvProperty -InputObject $users[0] -Path 'signInActivity' -Default $null
                # With the property selected, Graph omits signInActivity for an account that never signed in; a licensing or permission problem returns an error instead.
                # lastSignInDateTime also counts a failed attempt, and lastSuccessfulSignInDateTime also a non-interactive sign-in
                # (Learn, signInActivity). A test needs both in the window.
                $recent = $true
                $shown = @{}
                foreach ($field in 'lastSignInDateTime', 'lastSuccessfulSignInDateTime') {
                    $last = if ($null -eq $activity) { $null } else { Get-CAInvProperty -InputObject $activity -Path $field -Default $null }
                    # Graph fills the last success only since December 2023 and not for earlier sign-ins (Learn, signInActivity).
                    $shown[$field] = if ($activity -and $field -eq 'lastSuccessfulSignInDateTime') { 'None since December 2023' } else { 'Never' }
                    if ($null -eq $last -or [string]::IsNullOrWhiteSpace([string]$last)) { $recent = $false; continue }
                    $parsed = [datetimeoffset]::MinValue
                    if ($last -is [datetimeoffset]) { $parsed = $last }
                    elseif ($last -is [datetime]) { $parsed = [datetimeoffset]::new($last.ToUniversalTime()) }
                    elseif (-not [datetimeoffset]::TryParse([string]$last, [cultureinfo]::InvariantCulture,
                            [System.Globalization.DateTimeStyles]::AssumeUniversal, [ref]$parsed)) {
                        throw "Invalid last sign-in timestamp for $($account.id)."
                    }
                    if ($parsed -lt $cutoff) { $recent = $false }
                    $shown[$field] = $parsed.UtcDateTime.ToString('yyyy-MM-dd')
                }
                $rows.Add([pscustomobject]@{ User = $account.userPrincipalName; 'Last interactive attempt' = $shown.lastSignInDateTime; 'Last successful sign-in' = $shown.lastSuccessfulSignInDateTime; "Both within $days days" = $recent })
                [pscustomobject]@{ User=$account.userPrincipalName; SignInActivity=$activity; Recent=$recent }
            }
            catch {
                if (-not (Test-CAInvReadError $_)) { throw }
                $unread.Add($_.Exception.Message)
            }
        })
        $stale = @($evidence | Where-Object { -not $_.Recent })
        $affected = @($accounts | Where-Object { $_.userPrincipalName -in @($stale.User) } | ForEach-Object { [pscustomobject]@{ id = $_.id; displayName = $_.userPrincipalName } })
        if ($stale.Count -gt 0) {
            $facts = [ordered]@{ Risk = 'You do not know whether an untested account still works.' }
            if ($unread.Count -gt 0) { $facts['Not checked'] = (Format-CAInvUnreadNote -Reasons $unread -Singular 'emergency account' -Plural 'emergency accounts').Trim() }
            $fix = Format-CAInvFix -Goal "test $(Format-CAInvFixName @($stale.User)) with an interactive sign-in." -Steps @(
                'Sign in with each account in the table from a browser, with the key or certificate you would use in an emergency.'
                'Check that you can open the Entra admin center and see the Conditional Access policies.'
                'Check that your alert for this account went off.'
                "Write down the date and who tested, put the key back, and repeat at least every $days days."
            ) -Link ([ordered]@{ 'Manage emergency access accounts' = 'https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/security-emergency-access' })
            return Complete-CAInvTest -Passed $false -Summary "$($stale.Count) of $(Format-CAInvCount $evidence.Count 'emergency account') did not sign in interactively and successfully in the last $days days." -Table $rows -Fact $facts -Expected "Every emergency account signs in interactively and successfully at least once every $days days, as a test that it works." -AffectedObjects $affected -AffectedObjectType Users -Evidence $evidence -Fix $fix
        }
        if ($unread.Count -gt 0) { throw $unread[0] }
        Complete-CAInvTest -Passed $true -Summary "Every emergency account has an interactive sign-in attempt and a successful sign-in in the last $days days." -Table $rows -Evidence $evidence -Fix 'Nothing to fix.'
    }
    catch { Complete-CAInvTest -Investigate -Summary "Emergency sign-in data unavailable: $($_.Exception.Message)" -Fix (Get-CAInvEmergencyCatchFix -Message $_.Exception.Message -Permission 'User.Read.All', 'AuditLog.Read.All') }
}
