BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '../CAInventory/CAInventory.psd1') -Force
}

Describe 'Identity-11 PIM activation policy' {
    BeforeEach {
        InModuleScope CAInventory {
            $script:records = [System.Collections.Generic.List[object]]::new()
            $script:CAInvContext = [PSCustomObject]@{
                Config               = [PSCustomObject]@{
                    AdminRoles = [PSCustomObject]@{ phishingResistantRecommended = @('Global Administrator', 'Security Administrator') }
                }
                PrivilegedPrincipals = @()
            }
            $script:policyAssignments = @()

            function script:New-Assignment($roleId, $enabledRules, $ctx = $false) {
                [PSCustomObject]@{
                    roleDefinitionId = $roleId
                    policy           = [PSCustomObject]@{ rules = @(
                            [PSCustomObject]@{ id = 'Enablement_EndUser_Assignment'; enabledRules = $enabledRules }
                            [PSCustomObject]@{ id = 'AuthenticationContext_EndUser_Assignment'; isEnabled = $ctx }) }
                }
            }

            Mock Write-CAInvLog {}
            Mock Write-CAInvRaw { 'raw' }
            Mock Test-CAInvLicensePrecondition { $true }
            Mock New-CAInvRecord { $script:records.Add($PSBoundParameters) }
            Mock Invoke-CAInvGraphOrNotAssessed { [PSCustomObject]@{ Failed = $false; Value = @(); Capped = $false } }
            Mock Invoke-CAInvGraph {
                if ($Uri -like '*roleDefinitions*') {
                    return [PSCustomObject]@{ Failed = $false; Capped = $false; Value = @(
                            [PSCustomObject]@{ id = 'ga'; displayName = 'Global Administrator' }
                            [PSCustomObject]@{ id = 'sec'; displayName = 'Security Administrator' }) }
                }
                if ($Uri -like '*roleManagementPolicyAssignments*') {
                    $match = @($script:policyAssignments | Where-Object { $Uri -like "*roleDefinitionId eq '$($_.roleDefinitionId)'*" })
                    return [PSCustomObject]@{ Failed = $false; Capped = $false; Value = $match }
                }
                [PSCustomObject]@{ Failed = $false; Value = @(); Capped = $false; ErrorMessage = $null }
            }
        }
    }

    It 'reads the policy of each recommended role and is Ready when all require MFA and justification' {
        InModuleScope CAInventory {
            $script:policyAssignments = @(
                (New-Assignment 'ga' @('MultiFactorAuthentication', 'Justification'))
                (New-Assignment 'sec' @('MultiFactorAuthentication', 'Justification')))
            Get-CAInvPrivilegedAccess
            Should -Invoke Invoke-CAInvGraph -Times 2 -ParameterFilter { $Uri -like '*roleManagementPolicyAssignments*' }
            ($script:records | Where-Object { $_.CheckId -eq 'Identity-11' }).Status | Should -Be 'Ready'
        }
    }

    It 'is a Gap when a role has neither MFA nor an authentication context' {
        InModuleScope CAInventory {
            $script:policyAssignments = @(
                (New-Assignment 'ga' @('Justification'))
                (New-Assignment 'sec' @('MultiFactorAuthentication', 'Justification')))
            Get-CAInvPrivilegedAccess
            ($script:records | Where-Object { $_.CheckId -eq 'Identity-11' }).Status | Should -Be 'Gap'
        }
    }

    It 'is Review required when only an authentication context replaces MFA' {
        InModuleScope CAInventory {
            $script:policyAssignments = @(
                (New-Assignment 'ga' @('Justification') $true)
                (New-Assignment 'sec' @('MultiFactorAuthentication', 'Justification')))
            Get-CAInvPrivilegedAccess
            ($script:records | Where-Object { $_.CheckId -eq 'Identity-11' }).Status | Should -Be 'Review required'
        }
    }

    It 'is Review required, not Ready, when one role policy is not readable' {
        InModuleScope CAInventory {
            $script:policyAssignments = @((New-Assignment 'ga' @('MultiFactorAuthentication', 'Justification')))
            Get-CAInvPrivilegedAccess
            ($script:records | Where-Object { $_.CheckId -eq 'Identity-11' }).Status | Should -Be 'Review required'
        }
    }
}
