function Test-MpCAInvIdentity02 {
    [MaesterTest(Id='MP.CA.Inv.Identity-02',Title='Possible service and shared accounts reviewed',Product='entra',Feature='conditional-access',Area='access-control',ResourceType='User',Severity='Medium',UserImpact='Low',ImplementationCost='Low',Mitre='None',Service='Graph',Tag='Identity',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $users = @(Read-CAInvIdentityUser)
        $candidates = @($users | Where-Object {
            $_.userType -eq 'Member' -and "$($_.userPrincipalName) $($_.displayName)" -match '(?i)\b(svc|service|sa-|admin-svc|shared|room|equip|test|automation|noreply|no-reply)\b'
        })
        # Package 5 (decision 2026-12-19): a name pattern never proves that there are none; a person must confirm it.
        if ($candidates.Count -eq 0) {
            $confirmation = Get-CAInvManualConfirmation -Id 'MP.CA.Inv.Identity-02'
            if ($confirmation.Valid) { return Complete-CAInvTest -Passed $true -Summary "No member account has a name that looks like a service, shared or test account, and a person confirmed on $($confirmation.Date) that there are none. The confirmation is valid until $($confirmation.Expires)." }
            return Complete-CAInvTest -Investigate -Summary "No member account has a name that looks like a service, shared or test account. A name does not prove that there are none. Confirm it.$($confirmation.Note)" -Expected 'A person confirmed that there are no service, shared or test accounts, recorded in CAInventory.ManualConfirmations.'
        }
        $activity = Get-CAInvIdentityActivity -Users $candidates
        $evidence = @(foreach ($row in $activity.Rows) {
            [pscustomobject]@{
                User=$row.User.userPrincipalName; Id=$row.User.id; LastSignIn=$row.LastSignIn
                ActivityClassification=(Get-CAInvUserActivityBucket -HasActivityData $activity.HasActivityData -LastSignIn $row.LastSignIn)
            }
        })
        $accepted = Get-CAInvAcceptedFinding -Id 'MP.CA.Inv.Identity-02'
        function Test-Accepted($user) { $accepted.Names.Contains([string]$user.id) -or $accepted.Names.Contains([string]$user.userPrincipalName) }
        $open = @($candidates | Where-Object { -not (Test-Accepted $_) })
        $acceptedCount = $candidates.Count - $open.Count
        $rows = @(foreach ($row in $activity.Rows) {
            $bucket = Get-CAInvUserActivityBucket -HasActivityData $activity.HasActivityData -LastSignIn $row.LastSignIn
            $line = [ordered]@{
                Account = $row.User.userPrincipalName
                'Last sign-in' = $(if ($row.LastSignIn) { $row.LastSignIn.ToString('yyyy-MM-dd') } else { 'None recorded' })
                Activity = $(switch ($bucket) { 'active' { 'Signed in during the last 90 days' } 'dormant/cleanup' { 'No sign-in in the last 90 days' } default { 'Not known' } })
            }
            if ($acceptedCount -gt 0) { $line['Accepted'] = if (Test-Accepted $row.User) { 'Yes' } else { 'No' } }
            [pscustomobject]$line
        })
        if ($open.Count -eq 0) {
            return Complete-CAInvTest -Passed $true -Summary "$(Format-CAInvCount $candidates.Count 'account') $(if ($candidates.Count -eq 1) { 'has' } else { 'have' }) a name that looks like a service, shared or test account, and you accepted $(if ($candidates.Count -eq 1) { 'it' } else { 'each of them' }) in CAInventory.AcceptedFindings.$($accepted.Note)" -Table $rows -Evidence $evidence
        }
        $verb = if ($open.Count -eq 1) { 'has' } else { 'have' }
        $acceptedNote = if ($acceptedCount -gt 0) { " $(Format-CAInvCount $acceptedCount 'other account') that you accepted in CAInventory.AcceptedFindings $(if ($acceptedCount -eq 1) { 'is' } else { 'are' }) not counted." } else { '' }
        Complete-CAInvTest -Investigate -Summary "$(Format-CAInvCount $open.Count 'account') $verb a name that looks like a service, shared or test account. Confirm what each one is used for, because these accounts need different Conditional Access treatment than people.$acceptedNote$($accepted.Note)" -Table $rows -Expected 'Each of these accounts is either a regular user, or is handled as a service or shared account outside the policies meant for people.' -AffectedObjects $open -AffectedObjectType Users -Evidence $evidence
    }
    catch { Complete-CAInvTest -Investigate -Summary "Service-account review data unavailable: $($_.Exception.Message)" }
}
