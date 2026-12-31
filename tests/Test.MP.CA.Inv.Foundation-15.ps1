function Test-MpCAInvFoundation15 {
    [MaesterTest(Id='MP.CA.Inv.Foundation-15',Title='Terms of Use and authentication context',Product='entra',Feature='conditional-access',Area='access-control',ResourceType='ConditionalAccessPolicy',Severity='Medium',UserImpact='Low',ImplementationCost='Low',Mitre='None',Service='Graph',Tag=('Foundation','Wave-Admins','Rollout'),HelpUrl='https://learn.microsoft.com/en-us/entra/identity/conditional-access/terms-of-use',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $policies = @(Read-CAInvGraph -Uri 'identity/conditionalAccess/policies' -ApiVersion v1.0)
        # A list that cannot be read only matters when a policy refers to something in it.
        $usesTerms = @($policies | Where-Object { @(Get-CAInvProperty -InputObject $_ -Path 'grantControls.termsOfUse' -Default @() | Where-Object { $_ }).Count -gt 0 }).Count -gt 0
        $usesContexts = @($policies | Where-Object { @(Get-CAInvProperty -InputObject $_ -Path 'conditions.applications.includeAuthenticationContextClassReferences' -Default @() | Where-Object { $_ }).Count -gt 0 }).Count -gt 0
        $unread = [System.Collections.Generic.List[string]]::new()
        $agreements = @()
        $contexts = @()
        $termsRead = $contextsRead = $true
        try { $agreements = @(Read-CAInvGraph -Uri 'identityGovernance/termsOfUse/agreements' -ApiVersion v1.0) }
        catch { if (-not (Test-CAInvReadError $_)) { throw }; $termsRead = $false; if ($usesTerms) { $unread.Add($_.Exception.Message) } }
        try { $contexts = @(Read-CAInvGraph -Uri 'identity/conditionalAccess/authenticationContextClassReferences' -ApiVersion v1.0) }
        catch { if (-not (Test-CAInvReadError $_)) { throw }; $contextsRead = $false; if ($usesContexts) { $unread.Add($_.Exception.Message) } }
        $agreementIds = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        foreach ($agreement in $agreements) {
            if ($null -ne $agreement -and $null -ne $agreement.id) { [void]$agreementIds.Add([string]$agreement.id) }
        }
        $contextIds = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        foreach ($context in $contexts) {
            if ($null -ne $context -and $null -ne $context.id) { [void]$contextIds.Add([string]$context.id) }
        }
        $missing = @(foreach ($policy in $policies) {
            foreach ($id in @(Get-CAInvProperty -InputObject $policy -Path 'grantControls.termsOfUse' -Default @())) {
                if ($termsRead -and $id -and -not $agreementIds.Contains([string]$id)) { [pscustomobject]@{ Policy=$policy.displayName; PolicyId=$policy.id; Reference=$id; Type='TermsOfUse' } }
            }
            foreach ($id in @(Get-CAInvProperty -InputObject $policy -Path 'conditions.applications.includeAuthenticationContextClassReferences' -Default @())) {
                if ($contextsRead -and $id -and -not $contextIds.Contains([string]$id)) { [pscustomobject]@{ Policy=$policy.displayName; PolicyId=$policy.id; Reference=$id; Type='AuthenticationContext' } }
            }
        })
        $evidence = @([pscustomobject]@{ Agreements=$agreements; AuthenticationContexts=$contexts; MissingReferences=$missing; Policies=@(Get-CAInvPolicyEvidence $policies) })
        $inventory = "$(if ($termsRead) { Format-CAInvCount $agreements.Count 'Terms of Use agreement' } else { "Terms of Use agreements not readable$(if (-not $usesTerms) { ' and not used by a policy' })" }) and $(if ($contextsRead) { Format-CAInvCount $contexts.Count 'authentication context' } else { "authentication contexts not readable$(if (-not $usesContexts) { ' and not used by a policy' })" })"
        $facts = [ordered]@{ 'In the tenant' = "$inventory." }
        # Shown, not judged: a context that is not published cannot be chosen for an app, a site or a role (Microsoft Learn).
        $inUse = @($policies | ForEach-Object { Get-CAInvProperty -InputObject $_ -Path 'conditions.applications.includeAuthenticationContextClassReferences' -Default @() } | Select-Object -Unique)
        $unpublished = @($contexts | Where-Object { $_ -and $_.id -in $inUse -and (Get-CAInvProperty -InputObject $_ -Path 'isAvailable' -Default $null) -eq $false } | ForEach-Object { "'$(Get-CAInvProperty -InputObject $_ -Path 'displayName' -Default $_.id)'" })
        if ($unpublished.Count -gt 0) { $facts['Not published'] = "$($unpublished -join ', ') $(if ($unpublished.Count -eq 1) { 'is' } else { 'are' }) used in a policy but not published to apps, so nothing can ask for $(if ($unpublished.Count -eq 1) { 'it' } else { 'them' })." }
        if ($missing.Count -eq 0 -and $unread.Count -gt 0) {
            # Each list has its own permission, and Terms of Use can be read only for a signed-in user (Graph: no application permission).
            $steps = @(
                if (-not $contextsRead -and $usesContexts) { 'Give the account or app that runs Maester the Microsoft Graph permission `AuthenticationContext.Read.All`.' }
                if (-not $termsRead -and $usesTerms) { 'Connect as a signed-in user with the Microsoft Graph permission `Agreement.Read.All`. Graph does not give Terms of Use agreements to an app.' }
                'Connect again and run the test again. If the permissions were already there, the read failed for another reason, such as throttling: try again later.'
            )
            return Complete-CAInvTest -Investigate -Undecided -Summary "Not measured: $(if ($unread.Count -eq 1) { 'a list that a policy refers to' } else { 'the lists that policies refer to' }) could not be read. $($unread[0])" -Fact $facts -Evidence $evidence -Fix (Format-CAInvFix -Goal 'let the check read what the policies refer to.' -Steps $steps)
        }
        if ($missing.Count -eq 0) {
            if (-not $usesTerms -and -not $usesContexts) { return Complete-CAInvTest -Passed $true -Summary 'No policy refers to a Terms of Use agreement or an authentication context, so there is nothing to check.' -Fact $facts -Evidence $evidence -Fix 'Nothing to fix: no policy refers to them.' }
            return Complete-CAInvTest -Passed $true -Summary 'Every Terms of Use agreement and authentication context that a policy refers to exists.' -Fact $facts -Evidence $evidence -Fix 'Nothing to fix.'
        }
        $rows = @($missing | Sort-Object Policy | ForEach-Object {
            [pscustomobject]@{
                Policy = $_.Policy
                'Refers to' = if ($_.Type -eq 'TermsOfUse') { 'Terms of Use agreement' } else { 'Authentication context' }
                Reference = "$($_.Reference) (does not exist)"
            }
        })
        $policyIds = @($missing | ForEach-Object { $_.PolicyId })
        $affected = @($policies | Where-Object { $_.id -in $policyIds })
        $unreadNote = Format-CAInvUnreadNote -Reasons $unread -Singular 'list'
        if ($unreadNote) { $facts['Not checked'] = $unreadNote.Trim() }
        $noTerms = @($missing | Where-Object Type -eq 'TermsOfUse')
        $noContext = @($missing | Where-Object Type -eq 'AuthenticationContext')
        $steps = @(
            if ($noTerms.Count -gt 0) {
                'Go to **Entra ID** > **Conditional Access** > **Terms of use** and create the agreement again.'
                "Open $(Format-CAInvFixName @($noTerms.Policy)) and select the new agreement under **Grant**, or remove the reference."
            }
            if ($noContext.Count -gt 0) {
                "Go to **Entra ID** > **Conditional Access** > **Authentication context** > **New authentication context** and create it again with the same id: $(Format-CAInvFixName @($noContext.Reference))."
                "Open $(Format-CAInvFixName @($noContext.Policy)) and check that **Target resources** selects it, or remove the reference."
                'Check the places that use the context too: PIM role settings, protected actions and SharePoint sites.'
            }
        )
        $link = [ordered]@{}
        if ($noTerms.Count -gt 0) { $link['Terms of use'] = 'https://learn.microsoft.com/en-us/entra/identity/conditional-access/terms-of-use' }
        if ($noContext.Count -gt 0) { $link['Authentication context'] = 'https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-conditional-access-cloud-apps#authentication-context' }
        $watch = if ($noTerms.Count -gt 0) { 'A new agreement with the same name does not take over the old reference: select it in the policy.' }
        $fix = Format-CAInvFix -Goal 'every policy refers only to items that exist.' -Steps $steps -WatchOut $watch -Link $link
        Complete-CAInvTest -Passed $false -Summary "$(Format-CAInvCount $affected.Count 'policy' 'policies') $(if ($affected.Count -eq 1) { 'refers' } else { 'refer' }) to a Terms of Use agreement or authentication context that does not exist." -Table $rows -Fact $facts -Expected 'Every Terms of Use agreement and authentication context that a policy refers to exists.' -AffectedObjects $affected -AffectedObjectType ConditionalAccess -Evidence $evidence -Fix $fix
    }
    catch { Complete-CAInvTest -Investigate -Summary "Agreement/context reference data unavailable: $($_.Exception.Message)" -Fix (Get-CAInvReadFix -Permission 'Policy.Read.All') }
}
