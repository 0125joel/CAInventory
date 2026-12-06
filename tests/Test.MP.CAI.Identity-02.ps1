function Test-MpCaiIdentity02 {
    [MaesterTest(Id='MP.CAI.Identity-02',Title='Possible service or shared account',Severity='Medium',Service='Graph',Product='entra',Mitre='None')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $users = @(Read-CaiIdentityUser)
        $candidates = @($users | Where-Object {
            $_.userType -eq 'Member' -and "$($_.userPrincipalName) $($_.displayName)" -match '(?i)\b(svc|service|sa-|admin-svc|shared|room|equip|test|automation|noreply|no-reply)\b'
        })
        if ($candidates.Count -eq 0) {
            return Complete-CaiTest -Passed $true -Summary 'No service/shared/test-account name heuristic matches in the successfully read population. This does not prove that no service accounts exist.'
        }
        $activity = Get-CaiIdentityActivity -Users $candidates
        $evidence = @(foreach ($row in $activity.Rows) {
            [pscustomobject]@{
                User=$row.User.userPrincipalName; Id=$row.User.id; LastSignIn=$row.LastSignIn
                ActivityClassification=(Get-CaiUserActivityBucket -HasActivityData $activity.HasActivityData -LastSignIn $row.LastSignIn)
            }
        })
        Complete-CaiTest -Investigate -Summary 'Confirm the purpose of these name-heuristic candidates. Activity uses the latest interactive, non-interactive or successful sign-in over 90 days; absent activity across the set is unknown, not dormancy.' -Evidence $evidence
    }
    catch { Complete-CaiTest -Investigate -Summary "Service-account review data unavailable: $($_.Exception.Message)" }
}
