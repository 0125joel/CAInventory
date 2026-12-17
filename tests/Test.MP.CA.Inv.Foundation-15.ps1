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
        $evidence = @([pscustomobject]@{ Agreements=$agreements; AuthenticationContexts=$contexts; MissingReferences=$missing })
        $inventory = "$(if ($termsRead) { Format-CAInvCount $agreements.Count 'Terms of Use agreement' } else { 'Terms of Use agreements not readable and not used by a policy' }) and $(if ($contextsRead) { Format-CAInvCount $contexts.Count 'authentication context' } else { 'authentication contexts not readable and not used by a policy' })"
        if ($missing.Count -eq 0 -and $unread.Count -gt 0) { throw $unread[0] }
        if ($missing.Count -eq 0) {
            return Complete-CAInvTest -Passed $true -Summary "Every Terms of Use agreement and authentication context that a policy refers to exists (in the tenant: $inventory)." -Evidence $evidence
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
        Complete-CAInvTest -Passed $false -Summary "$(Format-CAInvCount $affected.Count 'policy' 'policies') $(if ($affected.Count -eq 1) { 'refers' } else { 'refer' }) to a Terms of Use agreement or authentication context that does not exist, so $(if ($affected.Count -eq 1) { 'it does' } else { 'they do' }) not do what you expect.$(Format-CAInvUnreadNote -Reasons $unread -Singular 'list')" -Table $rows -Expected 'Every Terms of Use agreement and authentication context that a policy refers to exists. Recreate the missing item or remove the reference from the policy.' -AffectedObjects $affected -AffectedObjectType ConditionalAccess -Evidence $evidence
    }
    catch { Complete-CAInvTest -Investigate -Summary "Agreement/context reference data unavailable: $($_.Exception.Message)" }
}
