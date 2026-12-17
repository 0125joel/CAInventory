function Test-MpCAInvCondition10 {
    [MaesterTest(Id='MP.CA.Inv.Condition-10',Title='CA policy blocks legacy authentication',Product='entra',Feature='conditional-access',Area='authentication',ResourceType='ConditionalAccessPolicy',Severity='High',UserImpact='Medium',ImplementationCost='Low',Mitre=('T1078.004','T1110.003'),Control=('cis-m365:5.2.2.3','cisa-scuba:MS.AAD.1.1'),Service='Graph',Tag='Condition',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-block-legacy-authentication',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $policies = @(Read-CAInvGraph 'identity/conditionalAccess/policies')
        $blocking = @($policies | Where-Object {
            $_.state -eq 'enabled' -and
            @(Get-CAInvProperty $_ 'conditions.users.includeUsers' @()) -contains 'All' -and
            @(@(Get-CAInvProperty $_ 'conditions.clientAppTypes' @()) | Where-Object { $_ -in @('exchangeActiveSync', 'other') }).Count -gt 0 -and
            @(Get-CAInvProperty $_ 'grantControls.builtInControls' @()) -contains 'block'
        })
        # A block for one authentication flow, location, platform or risk level leaves the other legacy sign-ins open.
        $narrowed = @($blocking | Where-Object { @(Get-CAInvPolicyNarrowing -Policy $_ -Allow 'ClientApps').Count -gt 0 })
        $blocking = @($blocking | Where-Object { $_ -notin $narrowed })
        if ($blocking.Count -eq 0) {
            $summary = 'No policy that is on blocks legacy authentication for all users, so legacy clients such as IMAP, POP and SMTP can still sign in without MFA.'
            $expected = 'A policy that is on blocks Exchange ActiveSync clients and other legacy clients for all users, without another condition. Exclude only your emergency accounts.'
            if ($narrowed.Count -eq 0) { return Complete-CAInvTest -Passed $false -Summary $summary -Expected $expected }
            $finding = Get-CAInvNarrowedFinding -Policies $narrowed -Allow 'ClientApps' -Singular 'blocks legacy clients' -Plural 'block legacy clients'
            return Complete-CAInvTest -Passed $false -Summary "$summary $($finding.Summary)" -Table $finding.Rows -Expected $expected -AffectedObjects $narrowed -AffectedObjectType ConditionalAccess -Evidence $narrowed
        }
        $policyRows = @($blocking | Sort-Object displayName | ForEach-Object {
            $row = Get-CAInvPolicyRow -Policy $_
            $types = @(Get-CAInvProperty $_ 'conditions.clientAppTypes' @())
            $covers = @(@(if ('exchangeActiveSync' -in $types) { 'Exchange ActiveSync' }; if ('other' -in $types) { 'Other legacy clients' }))
            [pscustomobject]@{ Policy = $row.Policy; State = $row.State; Blocks = $covers -join ', ' }
        })
        # Microsoft's template blocks both legacy client types; blocking only one leaves the other way in.
        $blockedTypes = @($blocking | ForEach-Object { @(Get-CAInvProperty $_ 'conditions.clientAppTypes' @()) } | Where-Object { $_ -in @('exchangeActiveSync', 'other') } | Sort-Object -Unique)
        if ($blockedTypes.Count -lt 2) {
            $missing = if ('other' -in $blockedTypes) { 'Exchange ActiveSync clients' } else { 'other legacy clients such as IMAP, POP and SMTP' }
            return Complete-CAInvTest -Passed $false -Summary "Legacy authentication is only partly blocked: no policy that is on blocks $missing for all users, so those clients can still sign in without MFA." -Table $policyRows -Expected 'Policies that are on block both Exchange ActiveSync clients and other legacy clients for all users. Exclude only your emergency accounts.' -AffectedObjects $blocking -AffectedObjectType ConditionalAccess -Evidence $blocking
        }
        $signins = @(Read-CAInvSignIn)
        if ($signins.Count -eq 0) {
            return Complete-CAInvTest -Skipped -SkipReason 'No sign-ins returned' -Summary 'A policy blocks legacy authentication, but no sign-ins were returned, so it is unclear whether legacy clients still get in.' -Table $policyRows -AffectedObjects $blocking -AffectedObjectType ConditionalAccess -Evidence $blocking
        }
        $legacy = @(Get-CAInvSuccessfulLegacySignIn -SignIn $signins)
        if ($legacy.Count -gt 0) {
            $rows = @($legacy | Group-Object { [string](Get-CAInvProperty $_ 'clientAppUsed' '') } | Sort-Object { Measure-CAInvSignIn $_.Group } -Descending | ForEach-Object {
                [pscustomobject]@{ 'Client app' = $_.Name; 'Sign-ins' = Measure-CAInvSignIn $_.Group }
            })
            # A sign-in after the last change of every blocking policy got past the block; an older one proves nothing about it.
            $enforced = @($blocking | Where-Object { -not (Get-CAInvProperty $_ 'caiInvPromoted' $false) })
            $changed = @($enforced | ForEach-Object { $stamp = Get-CAInvProperty $_ 'modifiedDateTime'; if (-not $stamp) { $stamp = Get-CAInvProperty $_ 'createdDateTime' }; if ($stamp) { ([datetimeoffset]$stamp).UtcDateTime } })
            $since = if ($enforced.Count -gt 0 -and $changed.Count -eq $enforced.Count) { @($changed | Sort-Object -Descending)[0] } else { $null }
            $total = "$(Format-CAInvCount (Measure-CAInvSignIn $legacy) 'successful sign-in') came from legacy clients"
            $evidence = @(ConvertTo-CAInvSignInEvidence $legacy)
            $enforcedTypes = @($enforced | ForEach-Object { Get-CAInvProperty $_ 'conditions.clientAppTypes' @() })
            if ($enforced.Count -lt $blocking.Count -and @('exchangeActiveSync', 'other' | Where-Object { $_ -notin $enforcedTypes }).Count -gt 0) {
                return Complete-CAInvTest -Passed $true -Summary "Policies block legacy authentication for all users. $total, because the block is not fully on yet: at least one policy is still in report-only." -Table $rows -Evidence $evidence
            }
            if ($since -and @($legacy | Where-Object { ([datetimeoffset]$_.createdDateTime).UtcDateTime -gt $since }).Count -eq 0) {
                return Complete-CAInvTest -Passed $true -Summary "Policies that are on block legacy authentication for all users. $total, all before the last change of the policy on $($since.ToString('yyyy-MM-dd'))." -Table $rows -Evidence $evidence
            }
            return Complete-CAInvTest -Passed $false -Summary "$total$(if ($since) { ", also after the last change of the policy on $($since.ToString('yyyy-MM-dd'))," }) even though a policy blocks them. Check the policy exclusions." -Table $rows -Expected 'No successful legacy sign-in after the blocking policy went on.' -AffectedObjects $blocking -AffectedObjectType ConditionalAccess -Evidence $evidence
        }
        Complete-CAInvTest -Passed $true -Summary "$(Format-CAInvCount $blocking.Count 'policy' 'policies') that $(if ($blocking.Count -eq 1) { 'is' } else { 'are' }) on $(if ($blocking.Count -eq 1) { 'blocks' } else { 'block' }) legacy authentication for all users, and no legacy client signed in successfully." -Table $policyRows -AffectedObjects $blocking -AffectedObjectType ConditionalAccess -Evidence $blocking
    }
    catch { Complete-CAInvTest -Investigate -Summary "Legacy blocking could not be assessed: $($_.Exception.Message)" }
}
