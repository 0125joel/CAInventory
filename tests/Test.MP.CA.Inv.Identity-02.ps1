function Test-MpCAInvIdentity02 {
    [MaesterTest(Id='MP.CA.Inv.Identity-02',Title='Possible service and shared accounts reviewed',Product='entra',Feature='conditional-access',Area='access-control',ResourceType='User',Severity='Medium',UserImpact='Low',ImplementationCost='Low',Mitre='None',Service='Graph',Tag='Identity',Author='0125joel')]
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
        # Package 5 (decision 2026-12-19): a name pattern never proves that there are none; a person must confirm it.
        if ($candidates.Count -eq 0) {
            $confirmation = Get-CAInvManualConfirmation -Id 'MP.CA.Inv.Identity-02'
            $members = @($users | Where-Object userType -eq Member)
            $raw = @([pscustomobject]@{ membersJudged = $members.Count; first500Members = @($members | Select-Object -First 500) })
            $facts = [ordered]@{ 'Accounts' = "None of the $(Format-CAInvCount $members.Count 'member account') has a matching name." }
            if ($confirmation.Valid) {
                $facts['Confirmation'] = "A person confirmed on $($confirmation.Date) that there are none. Valid until $($confirmation.Expires)."
                return Complete-CAInvTest -Passed $true -Summary "No member account looks like a service, shared or test account, and a person confirmed on $($confirmation.Date) that there are none." -Fact $facts -Evidence $raw -Fix 'Nothing to fix.'
            }
            if ($confirmation.Note) { $facts['Confirmation'] = $confirmation.Note.Trim() }
            $fix = Format-CAInvFix -Goal 'confirm that there are no service, shared or test accounts.' -Steps @(
                'Ask who signs in for scripts, applications, rooms, devices and shared mailboxes. A name check misses accounts with a normal name.'
                'Found one? Replace a script account with a managed identity or service principal, and give shared users their own account.'
                'None? Add `MP.CA.Inv.Identity-02=yyyy-MM-dd` (today) to `CAInventory.ManualConfirmations`. It is valid for 365 days.'
            )
            return Complete-CAInvTest -Investigate -Summary 'No member account name looks like a service, shared or test account. A name does not prove that there are none. Confirm it.' -Fact $facts -Expected 'A person confirmed that there are no service, shared or test accounts, recorded in CAInventory.ManualConfirmations.' -Evidence $raw -Fix $fix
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
                'Last sign-in' = $(if (-not $signInRead) { 'Not read' } elseif ($row.LastSignIn) { $row.LastSignIn.ToString('yyyy-MM-dd') } else { 'None recorded' })
                Activity = $(if (-not $signInRead) { 'Not read' } else { switch ($bucket) { 'active' { 'Signed in during the last 90 days' } 'dormant/cleanup' { 'No sign-in in the last 90 days' } default { 'Not known' } } })
            }
            if ($acceptedCount -gt 0) { $line['Accepted'] = if (Test-Accepted $row.User) { 'Yes' } else { 'No' } }
            [pscustomobject]$line
        })
        $facts = [ordered]@{}
        if (-not $signInRead) { $facts['Sign-in activity'] = 'Not read. `signInActivity` needs Microsoft Entra ID P1 or P2 and the permission AuditLog.Read.All. The result does not depend on it.' }
        if ($accepted.Note) { $facts['Accepted findings'] = $accepted.Note.Trim() }
        if ($open.Count -eq 0) { $facts['Accepted'] = 'You accepted each of them in CAInventory.AcceptedFindings.' }
        if ($open.Count -eq 0) {
            return Complete-CAInvTest -Passed $true -Summary "$(Format-CAInvCount $candidates.Count 'account') $(if ($candidates.Count -eq 1) { 'has' } else { 'have' }) a name that looks like a service, shared or test account, and you accepted $(if ($candidates.Count -eq 1) { 'it' } else { 'each of them' })." -Table $rows -Fact $facts -Evidence $evidence -Fix 'Nothing to fix.'
        }
        $verb = if ($open.Count -eq 1) { 'has' } else { 'have' }
        if ($acceptedCount -gt 0) { $facts['Not counted'] = "$(Format-CAInvCount $acceptedCount 'other account') that you accepted in CAInventory.AcceptedFindings $(if ($acceptedCount -eq 1) { 'is' } else { 'are' }) not counted." }
        $names = Format-CAInvFixName @($open | ForEach-Object userPrincipalName)
        $fix = Format-CAInvFix -Goal "find out what $names $(if ($open.Count -eq 1) { 'is' } else { 'are' }) used for." -Steps @(
            'A person uses it: give it a normal name, or accept it.'
            'A script or application uses it: replace it with a managed identity or service principal. Until then, give it its own policy and leave it out of the policies for people.'
            'Several people share it: give each their own account. For a room or device, use a resource account.'
            'Nobody uses it: disable it first, and delete it when nothing breaks. A disabled account stays in the list.'
            'To accept one, add `MP.CA.Inv.Identity-02|<user principal name>=yyyy-MM-dd` to `CAInventory.AcceptedFindings`. It is valid for 365 days.'
        ) -WatchOut 'Disabling or excluding an account that a script uses can break the script or leave it without a policy. Check its sign-ins first.'
        Complete-CAInvTest -Investigate -Summary "$(Format-CAInvCount $open.Count 'account') $verb a name that looks like a service, shared or test account. Confirm what each one is used for." -Table $rows -Fact $facts -Expected 'Each of these accounts is either a regular user, or is handled as a service or shared account outside the policies meant for people.' -AffectedObjects $open -AffectedObjectType Users -Evidence $evidence -Fix $fix
    }
    catch { Complete-CAInvTest -Investigate -Summary "Service-account review data unavailable: $($_.Exception.Message)" -Fix (Get-CAInvReadFix -Permission 'User.Read.All', 'AuditLog.Read.All') }
}
