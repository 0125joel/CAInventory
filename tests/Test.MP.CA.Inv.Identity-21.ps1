function Test-MpCAInvIdentity21 {
    [MaesterTest(Id='MP.CA.Inv.Identity-21',Title='Require MFA for B2B collaboration guests and other external users',Product='entra',Feature='conditional-access',Area='external-access',ResourceType='ConditionalAccessPolicy',Severity='High',UserImpact='Medium',ImplementationCost='Low',Mitre='T1078.004',Service='Graph',Tag='Identity',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-guests-mfa-strength',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $policies = @(Read-CAInvGraph -Uri 'identity/conditionalAccess/policies' -ApiVersion v1.0)
        # These two types include guests who sign in with a Microsoft account, Google, SAML/WS-Fed or an email
        # one-time passcode, or not through Entra ID at all. An authentication strength does not apply to them;
        # Microsoft names the 'Require MFA' grant control. Identity-23 covers the four Entra-backed types.
        $types = @('b2bCollaborationGuest', 'otherExternalUser')
        # B2B collaboration guests are user objects and are judged per user; other external users have no user
        # object, so that type is judged as a whole.
        $policyTypes = @('otherExternalUser')
        $entries = @(foreach ($entry in @(Get-CAInvGuestPolicyReach -Policies $policies -Types $policyTypes)) {
            $policy = $entry.Policy
            if (-not (Test-CAInvPolicyBlocks -Policy $policy)) {
                if (-not (Test-CAInvPolicyRequiresMfa -Policy $policy)) { continue }
                if (@(Get-CAInvProperty -InputObject $policy -Path 'grantControls.builtInControls' -Default @()) -notcontains 'mfa') {
                    $entry.Gaps = @($entry.Gaps) + 'authentication strength, which does not apply to users who do not sign in with Entra ID'
                }
            }
            $entry
        })
        $coverage = Get-CAInvGuestMfaCoverage -Entries $entries -Types $policyTypes

        # Per user: an enabled policy on all resources with 'Require multifactor authentication' or a block.
        $requiring = @($policies | Where-Object {
                (Test-CAInvPolicyEnabled -Policy $_) -and
                ((Test-CAInvPolicyBlocks -Policy $_) -or ((Test-CAInvPolicyRequiresMfa -Policy $_) -and @(Get-CAInvProperty -InputObject $_ -Path 'grantControls.builtInControls' -Default @()) -contains 'mfa')) -and
                @(Get-CAInvProperty -InputObject $_ -Path 'conditions.applications.includeApplications' -Default @()) -contains 'All' -and
                @(Get-CAInvProperty -InputObject $_ -Path 'conditions.applications.excludeApplications' -Default @()).Count -eq 0
            })
        $qualifying = @($requiring | Where-Object { @(Get-CAInvPolicyNarrowing -Policy $_).Count -eq 0 })
        $narrowed = @($requiring | Where-Object { $_ -notin $qualifying })
        $guests = @(Get-CAInvCoverageUser -GuestType 'b2bCollaborationGuest')
        $userCoverage = Get-CAInvUserCoverage -Policies $qualifying -Users $guests -Narrowed $narrowed -GuestTypeColumn

        $rows = @(Get-CAInvGuestTypeRow -Types $types -PolicyTypes $policyTypes -Coverage $coverage -UserCoverage $userCoverage -Users $guests) + @($userCoverage.Rows)
        $used = @(@($coverage.Used) + @($userCoverage.FirstCover.Values) | Where-Object { $_ } | Sort-Object { [string]$_.id } -Unique)
        $missing = @($policyTypes | Where-Object { $coverage.Full[$_].Count -eq 0 })
        $expected = 'Every enabled B2B collaboration guest user is included, and not excluded, by an enabled policy that requires MFA with the ''Require multifactor authentication'' grant control (or blocks) on all resources without a condition that narrows it, and other external users are covered the same way for all tenants. An authentication strength does not count for these types. Only configured emergency accounts and Directory Synchronization Accounts may be left out.'
        if ($missing.Count -eq 0 -and $userCoverage.Verdict -eq 'Passed') {
            return Complete-CAInvTest -Passed $true -Summary "B2B collaboration guest users and other external users have to do MFA on all resources, through $(Format-CAInvCount $used.Count 'policy' 'policies') with 'Require multifactor authentication' or a block.$($userCoverage.Note)" -Table $rows -MaxRows 60 -AffectedObjects $used -AffectedObjectType ConditionalAccess -Evidence $used
        }
        $parts = @(
            if ($missing.Count -gt 0) { "$(Format-CAInvGuestTypeList $missing) $(if ($missing.Count -eq 1) { 'is' } else { 'are' }) not fully required to do MFA, so those users can reach at least some resources without MFA." }
            if ($userCoverage.Verdict -ne 'Passed') { "B2B collaboration guest users: $($userCoverage.Summary)" }
        )
        $summary = "Not every B2B collaboration guest user and other external user has to do MFA. $($parts -join ' ')"
        $affected = @(@($used) + @($qualifying) | Where-Object { $_ } | Sort-Object { [string]$_.id } -Unique)
        $evidence = if ($userCoverage.Evidence.Count -gt 0) { $userCoverage.Evidence } else { $affected }
        if ($missing.Count -eq 0 -and $userCoverage.Verdict -eq 'Skipped') {
            return Complete-CAInvTest -Skipped -Summary "Coverage could not be fully measured. $($parts -join ' ')" -Table $rows -MaxRows 60 -Evidence $evidence
        }
        if ($missing.Count -eq 0 -and $userCoverage.Verdict -eq 'Investigate') {
            return Complete-CAInvTest -Investigate -Summary $summary -Table $rows -MaxRows 60 -Expected $expected -AffectedObjects $affected -AffectedObjectType ConditionalAccess -Evidence $evidence
        }
        Complete-CAInvTest -Passed $false -Summary $summary -Table $rows -MaxRows 60 -Expected $expected -AffectedObjects $affected -AffectedObjectType ConditionalAccess -Evidence $evidence
    }
    catch { Complete-CAInvTest -Investigate -Summary "Guest MFA coverage could not be assessed: $($_.Exception.Message)" }
}
