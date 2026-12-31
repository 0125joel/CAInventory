function Test-MpCAInvIdentity02 {
    [MaesterTest(Id='MP.CA.Inv.Identity-02',Title='Possible service and shared accounts',Product='entra',Feature='conditional-access',Area='access-control',ResourceType='User',Severity='Info',UserImpact='Low',ImplementationCost='Low',Mitre='None',Service='Graph',Tag='Identity',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        # E28: signInActivity needs Microsoft Entra ID P1 and AuditLog.Read.All. Refused, the list is read without it; only the activity column is lost.
        $signInRead = $true
        try { $users = @(Read-CAInvIdentityUser) }
        catch { if (-not (Test-CAInvReadError $_)) { throw }; $signInRead = $false; $users = @(Read-CAInvDirectoryUser) }
        # Learn: a policy for users does not apply to the user account of an agent.
        $agentUsers = Get-CAInvAgentUserId
        $candidates = @($users | Where-Object {
            # Only the name in front of the domain counts; an external member has the home domain in it (name_domain#EXT#).
            $_.userType -eq 'Member' -and -not $agentUsers.Contains([string]$_.id) -and ("$($_.userPrincipalName) $($_.displayName)" -replace '(_[^_\s]*#EXT#)?@\S*') -match '(?i)(?<!\p{L})(svc|sa-|(equip|equipment|service|shared|room|test|automation|noreply|no-reply)(?!\p{L}))'
        })
        # Inventory (decision 31 December 2026): a name proves nothing, so this test only lists the accounts and gives no verdict.
        $fixNothing = 'Nothing to fix: this check only lists. `MP.CA.Inv.Identity-04` asks whether a policy for all users fits these accounts.'
        $signInFact = if (-not $signInRead) { 'Not read. `signInActivity` needs Microsoft Entra ID P1 or P2 and the permission AuditLog.Read.All. The result does not depend on it.' }
        if ($candidates.Count -eq 0) {
            $members = @($users | Where-Object userType -eq Member)
            $raw = @([pscustomobject]@{ membersJudged = $members.Count; first500Members = @($members | Select-Object -First 500) })
            $facts = [ordered]@{ 'Accounts' = "None of the $(Format-CAInvCount $members.Count 'member account') has a matching name." }
            if ($signInFact) { $facts['Sign-in activity'] = $signInFact }
            return Complete-CAInvTest -Skipped -SkipReason 'Inventory, not a control.' -Summary 'No member account has a name that looks like a service, shared or test account. This check only lists; it does not judge.' -Fact $facts -Evidence $raw -Fix $fixNothing
        }
        $activity = Get-CAInvIdentityActivity -Users $candidates
        $evidence = @(foreach ($row in $activity.Rows) {
            [pscustomobject]@{
                User=$row.User.userPrincipalName; Id=$row.User.id; LastSignIn=$row.LastSignIn
                ActivityClassification=(Get-CAInvUserActivityBucket -HasActivityData $activity.HasActivityData -LastSignIn $row.LastSignIn)
            }
        })
        $rows = @(foreach ($row in $activity.Rows) {
            $bucket = Get-CAInvUserActivityBucket -HasActivityData $activity.HasActivityData -LastSignIn $row.LastSignIn
            [pscustomobject][ordered]@{
                Account = $row.User.userPrincipalName
                'Last sign-in' = $(if (-not $signInRead) { 'Not read' } elseif ($row.LastSignIn) { $row.LastSignIn.ToString('yyyy-MM-dd') } else { 'None recorded' })
                Activity = $(if (-not $signInRead) { 'Not read' } else { switch ($bucket) { 'active' { 'Signed in during the last 90 days' } 'dormant/cleanup' { 'No sign-in in the last 90 days' } default { 'Not known' } } })
            }
        })
        $facts = [ordered]@{}
        if ($signInFact) { $facts['Sign-in activity'] = $signInFact }
        Complete-CAInvTest -Skipped -SkipReason 'Inventory, not a control.' -Summary "$(Format-CAInvCount $candidates.Count 'account') $(if ($candidates.Count -eq 1) { 'has' } else { 'have' }) a name that looks like a service, shared or test account. This check only lists them; it does not judge." -Table $rows -Fact $facts -Evidence $evidence -Fix $fixNothing
    }
    catch { Complete-CAInvTest -Investigate -Summary "Service-account review data unavailable: $($_.Exception.Message)" -Fix (Get-CAInvReadFix -Permission 'User.Read.All', 'AuditLog.Read.All') }
}
