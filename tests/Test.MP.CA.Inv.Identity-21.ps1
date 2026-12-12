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
        $entries = @(foreach ($entry in @(Get-CAInvGuestPolicyReach -Policies $policies -Types $types -IncludeTargeted)) {
            $policy = $entry.Policy
            if (-not (Test-CAInvPolicyBlocks -Policy $policy)) {
                if (-not (Test-CAInvPolicyRequiresMfa -Policy $policy)) { continue }
                if (@(Get-CAInvProperty -InputObject $policy -Path 'grantControls.builtInControls' -Default @()) -notcontains 'mfa') {
                    $entry.Gaps = @($entry.Gaps) + $(if ($entry.Type -eq 'otherExternalUser') { 'authentication strength, which does not apply to users who do not sign in with Entra ID' }
                        else { 'authentication strength, which does not apply to guests who sign in with a Microsoft account, Google, SAML or an email one-time passcode' })
                }
            }
            $entry
        })
        # Targeted policies only cover principals that another policy excludes, not a guest type.
        $coverage = Get-CAInvGuestMfaCoverage -Entries @($entries | Where-Object { -not $_.Targeted }) -Types $types
        $rows = Get-CAInvGuestCoverageRows -Coverage $coverage -Types $types
        $used = $coverage.Used
        $missing = @($types | Where-Object { $coverage.Full[$_].Count -eq 0 })
        # Only the policies that cover a type fully; partly covering ones are in the table, not in the count.
        $covering = @($types | ForEach-Object { $coverage.Full[$_] } | Select-Object -Unique)
        $expected = 'Policies that are on require MFA with the ''Require multifactor authentication'' grant control (or block) for B2B collaboration guest users and other external users, on all resources, for all tenants and without a condition that narrows them. An authentication strength does not count for these types.'
        if ($missing.Count -eq 0) {
            $exclusions = Get-CAInvGuestExclusionCoverage -Entries $entries -Types $types
            if ($exclusions.Verdict -ne 'Passed') {
                return Complete-CAInvExclusionGap -Coverage $exclusions -Lead 'Not every B2B collaboration guest user and other external user has to do MFA.' -AffectedObjects $used
            }
            $rows = Add-CAInvGuestExclusionColumn -Rows $rows -Exclusions $exclusions -Types $types
            return Complete-CAInvTest -Passed $true -Summary "B2B collaboration guest users and other external users have to do MFA on all resources, through $(Format-CAInvCount $covering.Count 'policy' 'policies') with 'Require multifactor authentication' or a block.$($exclusions.Note)" -Table $rows -AffectedObjects $used -AffectedObjectType ConditionalAccess -Evidence $used
        }
        Complete-CAInvTest -Passed $false -Summary "$(Format-CAInvGuestTypeList $missing) $(if ($missing.Count -eq 1) { 'is' } else { 'are' }) not fully required to do MFA. Those users can reach at least some resources without MFA." -Table $rows -Expected $expected -AffectedObjects $used -AffectedObjectType ConditionalAccess -Evidence $used
    }
    catch { Complete-CAInvTest -Investigate -Summary "Guest MFA coverage could not be assessed: $($_.Exception.Message)" }
}
