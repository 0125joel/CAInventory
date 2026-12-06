BeforeAll {
    if (-not (Get-Module Maester)) { throw 'Import Maester 3 before running these tests.' }
    function Read-CaiGraph { param($Uri, $ApiVersion) throw "Unexpected Graph request: $Uri" }
    function Read-CaiEmergencyAccount { throw 'Mock required' }
    function Get-CaiLicense { throw 'Mock required' }
    function Read-CaiConfig { param($Name) throw 'Mock required' }
    function Get-MtSetting { param($Name, $Default) $Default }
    function Get-CaiProperty {
        param($InputObject, $Path, $Default)
        $value = $InputObject
        if ($value -is [System.Collections.IDictionary] -and $value.Contains($Path)) { return $value[$Path] }
        if ($null -ne $value -and $value.PSObject.Properties[$Path]) { return $value.PSObject.Properties[$Path].Value }
        foreach ($part in $Path.Split('.')) {
            if ($null -eq $value) { return $Default }
            if ($value -is [System.Collections.IDictionary]) {
                if (-not $value.Contains($part)) { return $Default }
                $value = $value[$part]
            }
            else {
                $property = $value.PSObject.Properties[$part]
                if (-not $property) { return $Default }
                $value = $property.Value
            }
        }
        if ($null -eq $value) { return $Default }
        return $value
    }
    function Complete-CaiTest {
        param([bool]$Passed, [switch]$Investigate, [switch]$Skipped, $Summary, $Evidence)
        $script:completion = [pscustomobject]@{
            Passed=$Passed; Investigate=[bool]$Investigate; Skipped=[bool]$Skipped; Summary=$Summary; Evidence=$Evidence
        }
        if (-not $Investigate -and -not $Skipped) { return $Passed }
    }
    . "$PSScriptRoot/../native/helpers/IdentityData.ps1"
    foreach ($id in @('Foundation-09','Foundation-11','Foundation-14','Identity-11','Emergency-03','Emergency-04','Emergency-05','Emergency-07')) {
        . "$PSScriptRoot/../native/tests/Test.MP.CAI.$id.ps1"
    }
}

Describe 'Native identity predicates' {
    BeforeEach { $script:completion = $null }

    It 'does not accept an OR device alternative as baseline MFA' {
        Mock Read-CaiGraph {
            [pscustomobject]@{
                state='enabled'; conditions=@{ users=@{ includeUsers=@('All') } }
                grantControls=@{ operator='OR'; builtInControls=@('mfa','compliantDevice') }
            }
        }
        Test-MpCaiFoundation09 | Should -BeFalse
        $script:completion.Investigate | Should -BeFalse
    }

    It 'accepts a single authentication strength baseline without a bypass' {
        Mock Read-CaiGraph {
            [pscustomobject]@{
                state='enabled'; conditions=@{ users=@{ includeUsers=@('All') } }
                grantControls=@{ operator='OR'; authenticationStrength=@{ id='strength' }; builtInControls=@() }
            }
        }
        Test-MpCaiFoundation09 | Should -BeTrue
    }

    It 'investigates failed reads rather than treating an empty policy set as compliance' {
        Mock Read-CaiGraph { throw '403 Forbidden' }
        Test-MpCaiFoundation09 | Should -BeNullOrEmpty
        $script:completion.Investigate | Should -BeTrue
    }

    It 'warns at exactly 192 policies regardless of disabled state' {
        Mock Read-CaiGraph { 1..192 | ForEach-Object { [pscustomobject]@{ id="$_"; state='disabled' } } }
        Test-MpCaiFoundation11 | Should -BeNullOrEmpty
        $script:completion.Investigate | Should -BeTrue
    }

    It 'fails at the 240 policy hard limit' {
        Mock Read-CaiGraph { 1..240 | ForEach-Object { [pscustomobject]@{ id="$_"; state='disabled' } } }
        Test-MpCaiFoundation11 | Should -BeFalse
    }

    It 'does not mistake an empty owner response for one owner' {
        Mock Read-CaiGraph {
            if ($Uri -eq 'identity/conditionalAccess/policies') { return [pscustomobject]@{ conditions=@{ applications=@{ excludeApplications=@('app') } } } }
            if ($Uri -like 'organization*') { return [pscustomobject]@{ id='tenant' } }
            if ($Uri -match '^servicePrincipals\?') { return [pscustomobject]@{ id='sp'; appOwnerOrganizationId='tenant'; displayName='Local' } }
            if ($Uri -like 'servicePrincipals/sp/owners*') { return }
            throw "Unexpected request $Uri"
        }
        Test-MpCaiFoundation14 | Should -BeFalse
        $script:completion.Evidence[0].OwnerCount | Should -Be 0
    }

    It 'exempts context-only step-up policies from emergency sign-in exclusions' {
        Mock Read-CaiEmergencyAccount { [pscustomobject]@{ id='bg'; userPrincipalName='bg@tenant.onmicrosoft.com' } }
        Mock Read-CaiGraph {
            [pscustomobject]@{
                state='enabled'; conditions=@{ applications=@{ includeApplications=@(); includeAuthenticationContextClassReferences=@('c1') } }
            }
        }
        Test-MpCaiEmergency03 | Should -BeNullOrEmpty
        $script:completion.Skipped | Should -BeTrue
    }

    It 'recognizes transitive emergency group exclusion' {
        Mock Read-CaiEmergencyAccount { [pscustomobject]@{ id='bg'; userPrincipalName='bg@tenant.onmicrosoft.com' } }
        Mock Read-CaiGraph {
            if ($Uri -eq 'identity/conditionalAccess/policies') {
                return [pscustomobject]@{
                    state='enabled'; conditions=@{ applications=@{ includeApplications=@('All') }; users=@{ excludeGroups=@('g') } }
                }
            }
            if ($Uri -eq 'groups/g/transitiveMembers?$select=id') { return [pscustomobject]@{ id='bg' } }
            throw "Unexpected request $Uri"
        }
        Test-MpCaiEmergency03 | Should -BeTrue
    }

    It 'never infers emergency identity confirmation from absent configuration' {
        Mock Read-CaiEmergencyAccount { }
        Test-MpCaiEmergency03 | Should -BeNullOrEmpty
        $script:completion.Investigate | Should -BeTrue
    }

    It 'does not pass emergency exclusions after a failed membership read' {
        Mock Read-CaiEmergencyAccount { [pscustomobject]@{ id='bg'; userPrincipalName='bg@tenant.onmicrosoft.com' } }
        Mock Read-CaiGraph {
            if ($Uri -eq 'identity/conditionalAccess/policies') {
                return [pscustomobject]@{
                    state='enabled'; conditions=@{ applications=@{ includeApplications=@('All') }; users=@{ excludeGroups=@('g') } }
                }
            }
            throw '403 Forbidden'
        }
        Test-MpCaiEmergency03 | Should -BeNullOrEmpty
        $script:completion.Investigate | Should -BeTrue
    }

    It 'preserves the literal Graph principal type annotation in role data' {
        Mock Read-CaiGraph {
            if ($Uri -like '*roleDefinitions*') {
                return [pscustomobject]@{ id='ga'; displayName='Global Administrator'; templateId='62e90394-69f5-4237-9190-012177145e10' }
            }
            [pscustomobject]@{
                roleDefinitionId='ga'; principalId='u'; assignmentType='Assigned'; endDateTime=$null
                principal=[pscustomobject]@{ id='u'; displayName='Admin'; '@odata.type'='#microsoft.graph.user' }
            }
        }
        $rows = @(Read-CaiIdentityRole)
        $rows[0].principalType | Should -Be '#microsoft.graph.user'
    }

    It 'investigates an unknown campaign state rather than treating it as disabled' {
        Mock Read-CaiEmergencyAccount { [pscustomobject]@{ id='bg' } }
        Mock Read-CaiGraph { [pscustomobject]@{ registrationEnforcement=@{ authenticationMethodsRegistrationCampaign=@{ state='futureState' } } } }
        Test-MpCaiEmergency04 | Should -BeNullOrEmpty
        $script:completion.Investigate | Should -BeTrue
    }

    It 'does not accept ambiguous CBA registration as proven phishing-resistant MFA' {
        Mock Read-CaiEmergencyAccount { [pscustomobject]@{ id='bg'; userPrincipalName='bg@tenant.onmicrosoft.com' } }
        Mock Read-CaiConfig {
            [pscustomobject]@{ methods=@{
                fido2SecurityKey=@{ weight=5; mfaStrength=$true }
                certificateBasedAuthentication=@{ weight=5; mfaStrength=$null }
            } }
        }
        Mock Read-CaiGraph { [pscustomobject]@{ methodsRegistered=@('certificateBasedAuthentication') } }
        Test-MpCaiEmergency07 | Should -BeNullOrEmpty
        $script:completion.Investigate | Should -BeTrue
    }

    It 'requires review of context-only PIM activation even with justification' {
        Mock Get-CaiLicense { @{ EntraIdP2=$true } }
        Mock Read-CaiConfig { @{ phishingResistantRecommended=@('Global Administrator') } }
        Mock Read-CaiGraph {
            if ($Uri -like 'roleManagement/directory/roleDefinitions*') {
                return [pscustomobject]@{ id='ga'; displayName='Global Administrator' }
            }
            [pscustomobject]@{ policy=@{ rules=@(
                [pscustomobject]@{ id='Enablement_EndUser_Assignment'; enabledRules=@('Justification') }
                [pscustomobject]@{ id='AuthenticationContext_EndUser_Assignment'; isEnabled=$true }
            ) } }
        }
        Test-MpCaiIdentity11 | Should -BeNullOrEmpty
        $script:completion.Investigate | Should -BeTrue
    }

    It 'fails Emergency-05 for an account that never signed in' {
        Mock Read-CaiEmergencyAccount { [pscustomobject]@{ id='bg'; userPrincipalName='bg@tenant.onmicrosoft.com' } }
        Mock Read-CaiGraph { [pscustomobject]@{ id='bg'; userPrincipalName='bg@tenant.onmicrosoft.com' } }
        Test-MpCaiEmergency05 | Should -BeFalse
    }
}
