function Test-MpCaiIdentity11 {
    [MaesterTest(Id='MP.CAI.Identity-11',Title='PIM activation policy (MFA/justification)',Severity='High',Service='Graph',Product='entra',Control='mcsb-v2:IM-6',Mitre='T1078.004')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $license = Get-CaiLicense
        if (-not $license.EntraIdP2 -and -not $license.EntraIdGovernance) { return Complete-CaiTest -Skipped -Summary 'PIM activation policies require Entra ID P2 or Governance; neither capability is present.' }
        $config = Read-CaiConfig -Name 'admin-roles'
        $names = @(Get-CaiProperty -InputObject $config -Path 'phishingResistantRecommended' -Default @())
        $definitions = @(Read-CaiGraph -Uri 'roleManagement/directory/roleDefinitions?$select=id,displayName,templateId' -ApiVersion v1.0)
        $targets = @($definitions | Where-Object { $_.displayName -in $names })
        if ($targets.Count -eq 0) { $targets = @([pscustomobject]@{ id='62e90394-69f5-4237-9190-012177145e10'; displayName='Global Administrator' }) }
        $unreadable = [System.Collections.Generic.List[string]]::new()
        $firstError = $null
        $evidence = @(foreach ($target in $targets) {
            $filter = "scopeId eq '/' and scopeType eq 'DirectoryRole' and roleDefinitionId eq '$($target.id)'"
            try {
                $assignments = @(Read-CaiGraph -Uri 'policies/roleManagementPolicyAssignments' -ApiVersion v1.0 -Filter $filter `
                        -QueryParameters @{ '$expand' = 'policy($expand=rules)' })
            }
            catch {
                $unreadable.Add([string]$target.displayName)
                if (-not $firstError) { $firstError = $_.Exception.Message }
                continue
            }
            $rules = @(Get-CaiProperty -InputObject ($assignments | Select-Object -First 1) -Path 'policy.rules' -Default @())
            if ($rules.Count -eq 0) {
                $unreadable.Add([string]$target.displayName)
                continue
            }
            $enablement = $rules | Where-Object id -eq 'Enablement_EndUser_Assignment' | Select-Object -First 1
            $context = $rules | Where-Object id -eq 'AuthenticationContext_EndUser_Assignment' | Select-Object -First 1
            $enabled = @(Get-CaiProperty -InputObject $enablement -Path 'enabledRules' -Default @())
            [pscustomobject]@{
                Role=$target.displayName; Mfa=($enabled -contains 'MultiFactorAuthentication')
                AuthenticationContext=[bool](Get-CaiProperty -InputObject $context -Path 'isEnabled' -Default $false)
                Justification=($enabled -contains 'Justification')
            }
        })
        $unreadableNote = if ($unreadable.Count -gt 0) { " $($unreadable.Count) of $($targets.Count) role policies could not be read ($($unreadable -join ', ')); first error: $firstError" } else { '' }
        if ($evidence.Count -eq 0) {
            return Complete-CaiTest -Investigate -Summary "No role activation policy could be read.$unreadableNote"
        }
        if (@($evidence | Where-Object { -not $_.Mfa -and -not $_.AuthenticationContext }).Count -gt 0) {
            return Complete-CaiTest -Passed $false -Summary "At least one recommended privileged role requires neither MFA nor an authentication context on PIM activation.$unreadableNote" -Evidence $evidence
        }
        if ($unreadable.Count -gt 0 -or @($evidence | Where-Object { -not $_.Mfa -or -not $_.Justification }).Count -gt 0) {
            return Complete-CaiTest -Investigate -Summary "Confirm authentication-context enforcement behind context-only activations, review missing justification requirements and any unreadable role policies.$unreadableNote" -Evidence $evidence
        }
        Complete-CaiTest -Passed $true -Summary 'Every assessed recommended privileged role requires MFA and justification on activation.' -Evidence $evidence
    }
    catch { Complete-CaiTest -Investigate -Summary "PIM activation-policy assessment incomplete: $($_.Exception.Message)" }
}
