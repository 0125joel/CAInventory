function Test-MpCAInvIdentity02 {
    [MaesterTest(Id='MP.CA.Inv.Identity-02',Title='Possible service or shared account',Product='entra',Feature='conditional-access',Area='access-control',ResourceType='User',Severity='Medium',UserImpact='Low',ImplementationCost='Low',Mitre='None',Service='Graph',Tag='Identity',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $users = @(Read-CAInvIdentityUser)
        $candidates = @($users | Where-Object {
            $_.userType -eq 'Member' -and "$($_.userPrincipalName) $($_.displayName)" -match '(?i)\b(svc|service|sa-|admin-svc|shared|room|equip|test|automation|noreply|no-reply)\b'
        })
        if ($candidates.Count -eq 0) {
            return Complete-CAInvTest -Passed $true -Summary 'No member account has a name that looks like a service, shared or test account.'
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
            [pscustomobject]@{
                Account = $row.User.userPrincipalName
                'Last sign-in' = $(if ($row.LastSignIn) { $row.LastSignIn.ToString('yyyy-MM-dd') } else { 'None recorded' })
                Activity = $(switch ($bucket) { 'active' { 'Signed in during the last 90 days' } 'dormant/cleanup' { 'No sign-in in the last 90 days' } default { 'Not known' } })
            }
        })
        $verb = if ($candidates.Count -eq 1) { 'has' } else { 'have' }
        Complete-CAInvTest -Investigate -Summary "$(Format-CAInvCount $candidates.Count 'account') $verb a name that looks like a service, shared or test account. Confirm what each one is used for, because these accounts need different Conditional Access treatment than people." -Table $rows -Expected 'Each of these accounts is either a regular user, or is handled as a service or shared account outside the policies meant for people.' -AffectedObjects $candidates -AffectedObjectType Users -Evidence $evidence
    }
    catch { Complete-CAInvTest -Investigate -Summary "Service-account review data unavailable: $($_.Exception.Message)" }
}
