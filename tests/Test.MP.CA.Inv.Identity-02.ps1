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
            return Complete-CAInvTest -Passed $true -Summary 'No service/shared/test-account name heuristic matches in the successfully read population. This does not prove that no service accounts exist.'
        }
        $activity = Get-CAInvIdentityActivity -Users $candidates
        $evidence = @(foreach ($row in $activity.Rows) {
            [pscustomobject]@{
                User=$row.User.userPrincipalName; Id=$row.User.id; LastSignIn=$row.LastSignIn
                ActivityClassification=(Get-CAInvUserActivityBucket -HasActivityData $activity.HasActivityData -LastSignIn $row.LastSignIn)
            }
        })
        Complete-CAInvTest -Investigate -Summary 'Confirm the purpose of these name-heuristic candidates. Activity uses the latest interactive, non-interactive or successful sign-in over 90 days; absent activity across the set is unknown, not dormancy.' -Evidence $evidence
    }
    catch { Complete-CAInvTest -Investigate -Summary "Service-account review data unavailable: $($_.Exception.Message)" }
}
