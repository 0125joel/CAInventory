function Test-MpCAInvIdentity11 {
    [MaesterTest(Id='MP.CA.Inv.Identity-11',Title='PIM activation policy (MFA/justification)',Product='entra',Feature='privileged-identity-management',Area='privileged-access',ResourceType='DirectoryRole',Severity='High',UserImpact='Low',ImplementationCost='Low',Mitre='T1078.004',Control='mcsb-v2:IM-6',Service='Graph',Tag='Identity',HelpUrl='https://learn.microsoft.com/en-us/entra/id-governance/privileged-identity-management/pim-how-to-change-default-settings',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $license = Get-CAInvLicense
        if (-not $license.EntraIdP2 -and -not $license.EntraIdGovernance) { return Complete-CAInvTest -Skipped -Summary 'PIM activation policies require Entra ID P2 or Governance; neither capability is present.' }
        $config = Read-CAInvConfig -Name 'admin-roles'
        $names = @(Get-CAInvProperty -InputObject $config -Path 'phishingResistantRecommended' -Default @())
        $definitions = @(Read-CAInvGraph -Uri 'roleManagement/directory/roleDefinitions?$select=id,displayName,templateId' -ApiVersion v1.0)
        $targets = @($definitions | Where-Object { $_.displayName -in $names })
        if ($targets.Count -eq 0) { $targets = @([pscustomobject]@{ id='62e90394-69f5-4237-9190-012177145e10'; displayName='Global Administrator' }) }
        # An authentication context only protects activation when an enabled CA policy targets it with MFA or an authentication strength.
        $enforcedContexts = @(foreach ($policy in @(Read-CAInvGraph -Uri 'identity/conditionalAccess/policies' -ApiVersion v1.0)) {
            if ($policy.state -ne 'enabled') { continue }
            $mfa = @(Get-CAInvProperty -InputObject $policy -Path 'grantControls.builtInControls' -Default @()) -contains 'mfa'
            $strength = [bool](Get-CAInvProperty -InputObject $policy -Path 'grantControls.authenticationStrength.id' -Default '')
            if (-not ($mfa -or $strength)) { continue }
            @(Get-CAInvProperty -InputObject $policy -Path 'conditions.applications.includeAuthenticationContextClassReferences' -Default @())
        })
        $unreadable = [System.Collections.Generic.List[string]]::new()
        $firstError = $null
        $evidence = @(foreach ($target in $targets) {
            $filter = "scopeId eq '/' and scopeType eq 'DirectoryRole' and roleDefinitionId eq '$($target.id)'"
            try {
                $assignments = @(Read-CAInvGraph -Uri 'policies/roleManagementPolicyAssignments' -ApiVersion v1.0 -Filter $filter `
                        -QueryParameters @{ '$expand' = 'policy($expand=rules)' })
            }
            catch {
                $unreadable.Add([string]$target.displayName)
                if (-not $firstError) { $firstError = $_.Exception.Message }
                continue
            }
            $rules = @(Get-CAInvProperty -InputObject ($assignments | Select-Object -First 1) -Path 'policy.rules' -Default @())
            if ($rules.Count -eq 0) {
                $unreadable.Add([string]$target.displayName)
                continue
            }
            $enablement = $rules | Where-Object id -eq 'Enablement_EndUser_Assignment' | Select-Object -First 1
            $context = $rules | Where-Object id -eq 'AuthenticationContext_EndUser_Assignment' | Select-Object -First 1
            $enabled = @(Get-CAInvProperty -InputObject $enablement -Path 'enabledRules' -Default @())
            $contextOn = [bool](Get-CAInvProperty -InputObject $context -Path 'isEnabled' -Default $false)
            $claim = [string](Get-CAInvProperty -InputObject $context -Path 'claimValue' -Default '')
            [pscustomobject]@{
                Role=$target.displayName; Mfa=($enabled -contains 'MultiFactorAuthentication')
                AuthenticationContext=$contextOn
                ContextId=$claim
                ContextEnforcedByCa=($contextOn -and $claim -and $enforcedContexts -contains $claim)
                Justification=($enabled -contains 'Justification')
            }
        })
        $unreadableNote = if ($unreadable.Count -gt 0) { " $($unreadable.Count) of $($targets.Count) role policies could not be read ($($unreadable -join ', ')); first error: $firstError" } else { '' }
        if ($evidence.Count -eq 0) {
            return Complete-CAInvTest -Skipped -SkipReason 'No PIM role policy readable' -Summary "No role activation policy could be read.$unreadableNote"
        }
        $noStepUp = @($evidence | Where-Object { -not $_.Mfa -and -not $_.ContextEnforcedByCa })
        $noJustification = @($evidence | Where-Object { -not $_.Justification })
        if ($noStepUp.Count -gt 0 -or $noJustification.Count -gt 0) {
            $parts = @()
            if ($noStepUp.Count -gt 0) { $parts += "$($noStepUp.Count) role(s) require neither MFA nor an authentication context backed by an enabled CA policy with MFA or an authentication strength" }
            if ($noJustification.Count -gt 0) { $parts += "$($noJustification.Count) role(s) do not require a justification" }
            return Complete-CAInvTest -Passed $false -Summary "On PIM activation, $($parts -join '; ').$unreadableNote" -Evidence $evidence
        }
        if ($unreadable.Count -gt 0) {
            return Complete-CAInvTest -Investigate -Summary "Every readable role policy requires step-up and justification, but some role policies could not be read.$unreadableNote" -Evidence $evidence
        }
        Complete-CAInvTest -Passed $true -Summary 'Every assessed recommended privileged role requires MFA, or an authentication context enforced by an enabled CA policy, and a justification on activation.' -Evidence $evidence
    }
    catch { Complete-CAInvTest -Investigate -Summary "PIM activation-policy assessment incomplete: $($_.Exception.Message)" }
}
