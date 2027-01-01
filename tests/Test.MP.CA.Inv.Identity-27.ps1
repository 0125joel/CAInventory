function Test-MpCAInvIdentity27 {
    [MaesterTest(Id='MP.CA.Inv.Identity-27',Title='Own apps are blocked at high risk',Product='entra',Feature='conditional-access',Area='applications',ResourceType='ConditionalAccessPolicy',Severity='Medium',UserImpact='Low',ImplementationCost='Medium',Mitre='T1078.004',Service='Graph',Tag='Identity',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/conditional-access/workload-identity',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    $permission = 'Policy.Read.All', 'Application.Read.All', 'Organization.Read.All'
    $expected = 'Every enabled single-tenant app of this tenant is in a policy that is on and blocks at service principal risk High for all resources, or blocks always.'
    $link = [ordered]@{
        'Workload identities in Conditional Access' = 'https://learn.microsoft.com/en-us/entra/identity/conditional-access/workload-identity'
        'Workload identity risk'                    = 'https://learn.microsoft.com/en-us/entra/id-protection/concept-workload-identity-risk'
    }
    $settings = [ordered]@{
        'Workload identities'                 = 'All owned service principals'
        'Target resources'                    = 'All resources'
        'Conditions > Service principal risk' = 'High'
        'Grant'                               = 'Block access'
    }
    # A blocked app stops working at once, so the sign-ins of the apps are read in report-only before the policy is on.
    $watch = 'Check the service principal sign-ins in Report-only first. A blocked app stops working.'

    # The service principal values of a policy (includeServicePrincipals, excludeServicePrincipals), without 'None'.
    function Get-SpValue($Policy, [string]$Name) {
        @(Get-CAInvScopeValue -Users (Get-CAInvProperty -InputObject $Policy -Path 'conditions.clientApplications' -Default $null) -Name $Name | Where-Object { $_ -ne 'None' })
    }
    # The text of a service principal filter, or '' without one. A filter cannot be matched to an app here.
    function Get-SpFilter($Policy) {
        Get-CAInvPolicyFilterText -Filter (Get-CAInvProperty -InputObject $Policy -Path 'conditions.clientApplications.servicePrincipalFilter' -Default $null)
    }
    # A policy for service principals names them or holds a filter for them. Policies for users only are not shown here.
    function Test-ForServicePrincipal($Policy) {
        (Get-SpValue $Policy 'includeServicePrincipals').Count -gt 0 -or [bool](Get-SpFilter $Policy)
    }
    # Split as Condition-21 does: Graph returns one string such as 'low,high', or a list.
    function Get-RiskLevel($Policy) {
        @(@(Get-CAInvProperty $Policy 'conditions.servicePrincipalRiskLevels' @()) -join ',' -split '[,\s]+' | Where-Object { $_ })
    }
    # The reasons a policy does not count, without its state. An empty list means it counts.
    # Only low or medium risk does not count: an empty risk list blocks always, which covers too.
    function Get-SpReason($Policy) {
        $target = Get-CAInvPolicyTarget -Policy $Policy
        $levels = @(Get-RiskLevel $Policy)
        @(
            if (Test-CAInvPolicyOnlyStepUp -Policy $Policy) { 'only for an authentication context' }
            if (Test-CAInvPolicyNoTarget -Policy $Policy) { 'applies to no sign-in' }
            if (-not (Test-CAInvPolicyBlocks -Policy $Policy)) { 'does not block' }
            if ($levels.Count -gt 0 -and 'high' -notin $levels) { 'not at high risk' }
            if (-not $target.All) { 'chosen resources' }
            if ($target.LeavesOut) { 'apps left out' }
            foreach ($label in @(Get-CAInvPolicyNarrowing -Policy $Policy -Allow ServicePrincipalRisk | ForEach-Object Label)) { "narrowed by $label" }
        )
    }

    try {
        $policies = @(Read-CAInvGraph 'identity/conditionalAccess/policies')
        $apps = @(Read-CAInvGraph -Uri 'servicePrincipals?$select=id,appId,displayName,servicePrincipalType,accountEnabled,signInAudience,appOwnerOrganizationId' -ApiVersion v1.0)

        # An app of this tenant has this tenant as its owner (as MP.CA.Inv.Identity-29 does). Without the id nothing can be judged.
        $tenantId = ''
        if ($apps.Count -gt 0) {
            $organization = @(Read-CAInvGraph -Uri 'organization?$select=id')
            if ($organization.Count -gt 0) { $tenantId = [string]$organization[0].id }
            if (-not $tenantId) {
                return Complete-CAInvTest -Investigate -Undecided -Summary 'The tenant id could not be read, so it is not known which apps belong to this tenant.' -Fix (Get-CAInvReadFix -Permission 'Organization.Read.All')
            }
        }

        # Own apps: an enabled single-tenant application of this tenant. Conditional Access covers only single-tenant apps (Learn).
        # An app of another audience is not judged. An empty sign-in audience is unknown, so that app is judged only when it is covered.
        $checked = [System.Collections.Generic.List[object]]::new()
        $notJudged = 0
        foreach ($app in $apps) {
            $owned = [string]$app.servicePrincipalType -eq 'Application' -and (Get-CAInvProperty -InputObject $app -Path 'accountEnabled' -Default $null) -eq $true -and
                [string](Get-CAInvProperty -InputObject $app -Path 'appOwnerOrganizationId' -Default '') -eq $tenantId
            if (-not $owned) { continue }
            $audience = [string](Get-CAInvProperty -InputObject $app -Path 'signInAudience' -Default '')
            if ($audience -eq 'AzureADMyOrg') { $checked.Add([pscustomobject]@{ App = $app; Judged = $true }) }
            elseif (-not $audience) { $checked.Add([pscustomobject]@{ App = $app; Judged = $false }) }
            else { $notJudged++ }
        }

        # Policies for service principals, as the table shows them.
        $shown = @($policies | Where-Object { Test-ForServicePrincipal $_ } | Sort-Object { [string]$_.displayName })
        $policyRows = [System.Collections.Generic.List[object]]::new()
        $cover = [System.Collections.Generic.List[object]]::new()
        $readyNames = [System.Collections.Generic.List[string]]::new()
        $narrowedNames = [System.Collections.Generic.List[string]]::new()
        foreach ($policy in $shown) {
            $row = Get-CAInvPolicyRow -Policy $policy
            $on = Test-CAInvPolicyEnabled -Policy $policy
            $reasons = @(Get-SpReason $policy)
            $levels = @(Get-RiskLevel $policy)
            $filter = [bool](Get-SpFilter $policy)
            $riskText = if ($levels.Count -eq 0) { 'None set' } else { $levels -join ', ' }
            if ($on -and $reasons.Count -eq 0) { $cover.Add($policy) }
            # Off or report-only, and it would count once on, for every owned service principal: named as the policy to switch on.
            if (-not $on -and $reasons.Count -eq 0 -and -not $filter -and (Get-SpValue $policy 'includeServicePrincipals') -contains 'ServicePrincipalsInMyTenant' -and (Get-SpValue $policy 'excludeServicePrincipals').Count -eq 0) {
                $readyNames.Add([string]$policy.displayName)
            }
            # On, blocks and high risk, but narrowed: the fix creates a policy next to it and does not remove the condition.
            if ($on -and $reasons.Count -gt 0 -and (Test-CAInvPolicyBlocks -Policy $policy) -and ($levels.Count -eq 0 -or 'high' -in $levels) -and -not (Test-CAInvPolicyOnlyStepUp -Policy $policy)) {
                $narrowedNames.Add([string]$policy.displayName)
            }
            $allReasons = @(if (-not $on) { $row.State.ToLowerInvariant() }) + $reasons
            $counted = if ($allReasons.Count -gt 0) { "No, $($allReasons -join '; ')" } elseif ($filter) { "Depends on the filter ($((Get-SpFilter $policy) -replace '^(\w+)\|', '$1: '))" } else { 'Yes' }
            $policyRows.Add([pscustomobject]@{ Policy = $row.Policy; State = $row.State; Risk = $riskText; Counted = $counted })
        }

        # Per app: covered by a policy that is on. A filter cannot be matched here, so a filter policy that does not exclude the app
        # may cover it: undecided. Excluded apps are not covered (excludeServicePrincipals wins).
        $results = [System.Collections.Generic.List[object]]::new()
        foreach ($item in $checked) {
            $appId = [string]$item.App.id
            $covered = $false
            $maybe = $false
            foreach ($policy in $cover) {
                if (Get-SpFilter $policy) {
                    if ($appId -notin (Get-SpValue $policy 'excludeServicePrincipals')) { $maybe = $true }
                    continue
                }
                $verdict = Test-CAInvWorkloadCovered -Other (Get-CAInvProperty -InputObject $policy -Path 'conditions.clientApplications' -Default $null) -Policy ([pscustomobject]@{ includeServicePrincipals = @($appId) })
                if ($verdict -eq 'Yes') { $covered = $true }
                elseif ($verdict -eq 'Unknown') { $maybe = $true }
            }
            $result = if ($covered) { 'Covered' } elseif ($maybe) { 'Depends on the filter' } elseif ($item.Judged) { 'Not covered' } else { 'Audience not read' }
            $results.Add([pscustomobject]@{
                    Judged = $item.Judged
                    Result = $result
                    Raw    = $item.App
                    Row    = [pscustomobject]@{ App = [string]$item.App.displayName; 'App id' = [string]$item.App.appId; Result = $result }
                })
        }
        $appRows = @($results | Sort-Object { $_.Row.Result }, { $_.Row.App } | ForEach-Object Row)
        $gaps = @($results | Where-Object { $_.Judged -and $_.Result -eq 'Not covered' })
        $filterOpen = @($results | Where-Object { $_.Result -eq 'Depends on the filter' })
        $audienceOpen = @($results | Where-Object { $_.Result -eq 'Audience not read' })
        $filterNames = @($cover | Where-Object { Get-SpFilter $_ } | ForEach-Object { [string]$_.displayName })

        $facts = [ordered]@{}
        if ($notJudged -gt 0) { $facts['Not judged'] = "$(Format-CAInvCount $notJudged 'own app' 'own apps') with another sign-in audience $(if ($notJudged -eq 1) { 'is' } else { 'are' }) not judged: Conditional Access for workload identities covers only single-tenant apps of this tenant." }
        $facts['Read'] = "$(Format-CAInvCount $policies.Count 'policy' 'policies') and $(Format-CAInvCount $apps.Count 'service principal' 'service principals') read, $(Format-CAInvCount $shown.Count 'policy for service principals' 'policies for service principals') among them."
        $evidence = @([pscustomobject]@{
                policiesRead = $policies.Count
                servicePrincipalsRead = $apps.Count
                apps = @($results | ForEach-Object Raw)
                policies = @(Get-CAInvPolicyEvidence $shown)
            })
        $common = @{ PolicyTable = @($policyRows); Table = $appRows; Fact = $facts; Evidence = $evidence; MaxRows = 60 }

        if ($results.Count -eq 0) {
            return Complete-CAInvTest -Passed $true -Summary 'No enabled app of this tenant is single-tenant, so there is no own app to block.' -Expected $expected -Fix 'Nothing to fix.' @common
        }
        if ($gaps.Count -gt 0) {
            # Own steps: Policy impact does not read the sign-ins of apps, and no emergency account is in such a policy.
            $look = 'Leave it in **Report-only** and check which apps it would block, under **Entra ID** > **Monitoring & health** > **Sign-in logs** > **Service principal sign-ins**.'
            if ($readyNames.Count -gt 0) {
                $fix = Format-CAInvFix -Goal "switch on a policy you already have: $(Format-CAInvFixName $readyNames)." -Steps @(
                    "Go to **Entra ID** > **Conditional Access** > **Policies** and open $(Format-CAInvFixName $readyNames). Set it to **Report-only** if it is off."
                    $look
                    'Set the policy to **On**.'
                ) -WatchOut $watch -Link $link
            }
            else {
                $fix = Format-CAInvFix -Goal 'block own apps at high service principal risk, for all resources.' -Steps @(
                    if ($narrowedNames.Count -gt 0) { "Leave $(Format-CAInvFixName $narrowedNames) as $(if ($narrowedNames.Count -eq 1) { 'it is' } else { 'they are' }): a change there stops apps at once." }
                    'Go to **Entra ID** > **Conditional Access** > **Policies** > **New policy** and set the values in the table.'
                    $look
                    'Set the policy to **On**.'
                ) -Settings $settings -WatchOut $watch -Link $link
            }
            $summary = if ($cover.Count -eq 0) { 'No policy that is on blocks own apps at high service principal risk.' }
                else { "$(Format-CAInvCount $gaps.Count 'own app' 'own apps') $(if ($gaps.Count -eq 1) { 'is' } else { 'are' }) not blocked at high service principal risk by a policy that is on." }
            return Complete-CAInvTest -Passed $false -Summary $summary -Expected $expected -Fix $fix @common
        }
        if ($filterOpen.Count -gt 0 -or $audienceOpen.Count -gt 0) {
            $sentences = [System.Collections.Generic.List[string]]::new()
            $steps = [System.Collections.Generic.List[string]]::new()
            if ($filterOpen.Count -gt 0) {
                $sentences.Add("Whether $(Format-CAInvCount $filterOpen.Count 'own app' 'own apps') $(if ($filterOpen.Count -eq 1) { 'is' } else { 'are' }) covered depends on a service principal filter, which this check cannot match to an app.")
                $steps.Add("Open $(Format-CAInvFixName $filterNames) under **Entra ID** > **Conditional Access** > **Policies** and read its filter.")
                $steps.Add('Check the apps in the table: an app that the filter matches is covered, an app that it leaves out is not.')
            }
            if ($audienceOpen.Count -gt 0) {
                $sentences.Add("$(Format-CAInvCount $audienceOpen.Count 'own app' 'own apps') $(if ($audienceOpen.Count -eq 1) { 'has' } else { 'have' }) no sign-in audience in Graph, so it is not known whether it is judged.")
                $steps.Add('Check the supported account types of the app registration under **Entra ID** > **App registrations**.')
            }
            $fix = Format-CAInvFix -Goal 'find out whether the own apps in the table are covered.' -Steps @($steps)
            return Complete-CAInvTest -Investigate -Undecided -Summary ($sentences -join ' ') -Expected $expected -Fix $fix @common
        }
        Complete-CAInvTest -Passed $true -Summary 'Every enabled own app is blocked at high service principal risk, for all resources.' -Expected $expected -Fix 'Nothing to fix.' @common
    }
    catch { Complete-CAInvTest -Investigate -Summary "Own apps and their Conditional Access policies could not be checked: $($_.Exception.Message)" -Fix (Get-CAInvReadFix -Permission $permission) }
}
