BeforeAll {
    if (-not (Get-Module Maester)) { throw 'Import Maester 3 before running these tests.' }
    . (Join-Path $PSScriptRoot '../native/helpers/Read-CaiGraph.ps1')
    . (Join-Path $PSScriptRoot '../native/helpers/Complete-CaiTest.ps1')
    . (Join-Path $PSScriptRoot '../native/helpers/IdentityData.ps1')
    . (Join-Path $PSScriptRoot '../native/helpers/RegistrationCampaign.ps1')
    . (Join-Path $PSScriptRoot '../native/helpers/RegistrationReadiness.ps1')
    . (Join-Path $PSScriptRoot '../native/helpers/LegacyTraffic.ps1')
    . (Join-Path $PSScriptRoot '../native/helpers/Read-CaiArm.ps1')
    . (Join-Path $PSScriptRoot '../native/helpers/CaiTarget.ps1')
    . (Join-Path $PSScriptRoot '../native/helpers/Read-CaiLogAnalytics.ps1')
    . (Join-Path $PSScriptRoot '../native/helpers/ComplianceData.ps1')
    . (Join-Path $PSScriptRoot '../native/helpers/LogWindow.ps1')
    . (Join-Path $PSScriptRoot '../native/helpers/MethodMatrix.ps1')
    . (Join-Path $PSScriptRoot '../native/helpers/AppProtectionCoverage.ps1')
    . (Join-Path $PSScriptRoot '../native/tests/Test.MP.CAI.Evidence-09.ps1')
    . (Join-Path $PSScriptRoot '../native/tests/Test.MP.CAI.Condition-07.ps1')
    . (Join-Path $PSScriptRoot '../native/tests/Test.MP.CAI.Device-06.ps1')
    . (Join-Path $PSScriptRoot '../native/tests/Test.MP.CAI.Auth-02.ps1')
    . (Join-Path $PSScriptRoot '../native/tests/Test.MP.CAI.Auth-09.ps1')
    . (Join-Path $PSScriptRoot '../native/tests/Test.MP.CAI.Auth-12.ps1')
    . (Join-Path $PSScriptRoot '../native/tests/Test.MP.CAI.Auth-05.ps1')
    . (Join-Path $PSScriptRoot '../native/tests/Test.MP.CAI.Auth-06.ps1')
    . (Join-Path $PSScriptRoot '../native/tests/Test.MP.CAI.Auth-07.ps1')
    . (Join-Path $PSScriptRoot '../native/tests/Test.MP.CAI.Device-02.ps1')
    . (Join-Path $PSScriptRoot '../native/tests/Test.MP.CAI.Device-04.ps1')
    . (Join-Path $PSScriptRoot '../native/tests/Test.MP.CAI.Evidence-02.ps1')
    . (Join-Path $PSScriptRoot '../native/tests/Test.MP.CAI.Auth-14.ps1')
    . (Join-Path $PSScriptRoot '../native/tests/Test.MP.CAI.Condition-11.ps1')
    . (Join-Path $PSScriptRoot '../native/tests/Test.MP.CAI.Evidence-04.ps1')
    . (Join-Path $PSScriptRoot '../native/tests/Test.MP.CAI.Evidence-05.ps1')
    . (Join-Path $PSScriptRoot '../native/tests/Test.MP.CAI.Evidence-06.ps1')
    . (Join-Path $PSScriptRoot '../native/tests/Test.MP.CAI.Govern-01.ps1')
    . (Join-Path $PSScriptRoot '../native/tests/Test.MP.CAI.Govern-04.ps1')
    . (Join-Path $PSScriptRoot '../native/tests/Test.MP.CAI.Device-11.ps1')
}

Describe 'Native policy checks' {
    BeforeEach {
        Mock Add-MtTestResultDetail {}
        Mock Get-CaiLicense { @{ IntunePlan1 = $true } }
    }

    It 'counts enabled risk conditions without claiming a grant or audience' {
        Mock Read-CaiGraph {
            [pscustomobject]@{
                state = 'enabled'
                conditions = [pscustomobject]@{ userRiskLevels = @('high'); signInRiskLevels = @() }
            }
        }
        Test-MpCaiEvidence09 | Should -BeTrue
    }

    It 'does not treat an empty risk condition as a policy' {
        Mock Read-CaiGraph {
            [pscustomobject]@{
                state = 'enabled'
                conditions = [pscustomobject]@{ userRiskLevels = @(); signInRiskLevels = @() }
            }
        }
        Test-MpCaiEvidence09 | Should -BeFalse
    }

    It 'investigates a Graph failure rather than passing or failing' {
        Mock Read-CaiGraph { throw 'access denied' }
        Test-MpCaiEvidence09 | Should -BeNullOrEmpty
        Should -Invoke Add-MtTestResultDetail -ParameterFilter { $Investigate } -Times 1
    }

    It 'records an authentication flow even for a non-enabled policy without calling it a block' {
        Mock Read-CaiGraph {
            [pscustomobject]@{
                state = 'disabled'
                conditions = [pscustomobject]@{
                    authenticationFlows = [pscustomobject]@{ transferMethods = 'deviceCodeFlow' }
                }
            }
        }
        Test-MpCaiCondition07 | Should -BeTrue
        Should -Invoke Add-MtTestResultDetail -ParameterFilter { $Result -match 'not established' } -Times 1
    }

    It 'accepts the source 30-day compliance threshold, not a 7-day benchmark' {
        Mock Read-CaiGraph { [pscustomobject]@{ deviceComplianceCheckinThresholdDays = 30 } }
        Test-MpCaiDevice06 | Should -BeTrue
    }

    It 'investigates compliance validity over 30 days' {
        Mock Read-CaiGraph { [pscustomobject]@{ deviceComplianceCheckinThresholdDays = 31 } }
        Test-MpCaiDevice06 | Should -BeNullOrEmpty
        Should -Invoke Add-MtTestResultDetail -ParameterFilter { $Investigate } -Times 1
    }

    It 'fails migration in progress and skips unknown migration states' {
        Mock Read-CaiGraph { [pscustomobject]@{ policyMigrationState = 'migrationInProgress' } }
        Test-MpCaiAuth02 | Should -BeFalse
        Mock Read-CaiGraph { [pscustomobject]@{ policyMigrationState = 'futureValue' } }
        Test-MpCaiAuth02 | Should -BeNullOrEmpty
        Should -Invoke Add-MtTestResultDetail -ParameterFilter { $SkippedBecause -eq 'Custom' } -Times 1
    }

    It 'investigates nested campaign inclusion rather than passing' {
        Mock Read-CaiRegistrationCampaign {
            [pscustomobject]@{ State='enabled'; AllUsers=$false; Include=@(@{ targetType='group'; id='group1' }); Exclude=@() }
        }
        Mock Read-CaiIdentityUser {
            [pscustomobject]@{ id='user1'; userType='Member'; userPrincipalName='svc@example.com'; displayName='svc account' }
        }
        Mock Read-CaiIdentityMembership {
            if ($Direct) { return @{ group1=@() } }
            return @{ group1=@('user1') }
        }
        Test-MpCaiAuth09 | Should -BeNullOrEmpty
        Should -Invoke Add-MtTestResultDetail -ParameterFilter { $Investigate } -Times 1
    }

    It 'investigates unresolved group-based role assignments in registration readiness' {
        Mock Read-CaiGraph { [pscustomobject]@{ id='user1'; methodsRegistered=@() } }
        Mock Read-CaiIdentityRole { [pscustomobject]@{ principalId='group1'; principalType='#microsoft.graph.group' } }
        Test-MpCaiAuth12 | Should -BeNullOrEmpty
        Should -Invoke Add-MtTestResultDetail -ParameterFilter { $Investigate } -Times 1
    }

    It 'investigates missing registered methods rather than treating them as empty' {
        Mock Read-CaiGraph {
            [pscustomobject]@{ id='user1'; userType='member'; isMfaCapable=$true; isMfaRegistered=$true; isPasswordlessCapable=$true }
        }
        Mock Read-CaiIdentityRole { [pscustomobject]@{ principalId='user1'; principalType='#microsoft.graph.user' } }
        Test-MpCaiAuth12 | Should -BeNullOrEmpty
        Should -Invoke Add-MtTestResultDetail -ParameterFilter { $Investigate } -Times 1
    }

    It 'does not regard missing method usage as a phase-out candidate' {
        Mock Read-CaiMethodMatrix { throw 'No authentication method usage rows were returned.' }
        Test-MpCaiAuth06 | Should -BeNullOrEmpty
        Should -Invoke Add-MtTestResultDetail -ParameterFilter { $Investigate } -Times 1
    }

    It 'passes Evidence-02 when every sign-in had Conditional Access applied' {
        Mock Read-CaiSignIn {
            @(
                [pscustomobject]@{ conditionalAccessStatus='success'; createdDateTime=[datetime]::SpecifyKind([datetime]'2026-10-05T10:00:00', [System.DateTimeKind]::Utc); appliedConditionalAccessPolicies=@(@{ result='success' }) },
                [pscustomobject]@{ conditionalAccessStatus='success'; createdDateTime=[datetime]::SpecifyKind([datetime]'2026-09-20T08:00:00', [System.DateTimeKind]::Utc); appliedConditionalAccessPolicies=@(@{ result='success' }) }
            )
        }
        Mock Read-CaiGraph { [pscustomobject]@{ state='enabled' } }
        Test-MpCaiEvidence02 | Should -BeTrue
        Should -Invoke Add-MtTestResultDetail -ParameterFilter { $Result -match 'oldest: 2026-09-20T08:00:00Z' } -Times 1
    }

    It 'maps Graph registration and preferred-method names accurately in MethodMatrix' {
        Mock Get-CaiTarget { [pscustomobject]@{ WorkspaceId='ws-1'; TenantId='t-1' } }
        Mock Read-CaiLogWindow { [pscustomobject]@{ Source='Log Analytics'; Categories=@('SignInLogs', 'NonInteractiveUserSignInLogs'); Effective=30 } }
        Mock Read-CaiGraph {
            if ($Uri -eq 'policies/authenticationMethodsPolicy') {
                return [pscustomobject]@{
                    policyMigrationState = 'migrationComplete'
                    authenticationMethodConfigurations = @(
                        [pscustomobject]@{ id='fido2'; state='enabled' }
                        [pscustomobject]@{ id='sms'; state='enabled' }
                        [pscustomobject]@{ id='softwareOath'; state='enabled' }
                        [pscustomobject]@{ id='microsoftAuthenticator'; state='enabled' }
                    )
                }
            }
            if ($Uri -eq 'identity/conditionalAccess/authenticationStrength/policies') {
                return @([pscustomobject]@{ allowedCombinations=@('fido2', 'microsoftAuthenticatorPush', 'softwareOath', 'sms') })
            }
            @()
        }
        Mock Read-CaiRegistrationReadiness {
            @(
                [pscustomobject]@{ Id='u1'; Methods=@('passKeyDeviceBound', 'mobilePhone', 'softwareOneTimePasscode'); DefaultMethod='oath'; DefaultMethodKnown=$true }
                [pscustomobject]@{ Id='u2'; Methods=@('passKeySynced', 'microsoftAuthenticatorPush'); DefaultMethod='push'; DefaultMethodKnown=$true }
            )
        }
        Mock Read-CaiLogAnalytics {
            @([pscustomobject]@{ AuthMethod='FIDO2 security key'; Count=2; LastUse='2026-12-01T10:00:00Z' })
        }
        $matrix = Read-CaiMethodMatrix
        ($matrix.Rows | Where-Object Method -eq 'fido2').RegisteredUsers | Should -Be 2
        ($matrix.Rows | Where-Object Method -eq 'sms').RegisteredUsers | Should -Be 1
        ($matrix.Rows | Where-Object Method -eq 'softwareOath').RegisteredUsers | Should -Be 1
        ($matrix.Rows | Where-Object Method -eq 'softwareOath').DefaultUsers | Should -Be 1
        ($matrix.Rows | Where-Object Method -eq 'microsoftAuthenticator').RegisteredUsers | Should -Be 1
        ($matrix.Rows | Where-Object Method -eq 'microsoftAuthenticator').DefaultUsers | Should -Be 1
    }

    It 'investigates Auth-07 when zero mapped authentication methods were observed' {
        Mock Read-CaiMethodMatrix {
            [pscustomobject]@{
                Rows=@([pscustomobject]@{ Method='fido2'; Observed=0; StrengthEligible=$true; RegisteredUsers=1 })
                UnknownMethods=@(); MigrationState='migrationComplete'; UnmatchedUsage=@()
            }
        }
        Test-MpCaiAuth07 | Should -BeNullOrEmpty
        Should -Invoke Add-MtTestResultDetail -ParameterFilter { $Investigate } -Times 1
    }

    It 'investigates observed usage that has no policy row' {
        Mock Read-CaiMethodMatrix {
            [pscustomobject]@{
                Rows=@([pscustomobject]@{ Method='fido2'; Observed=0; StrengthEligible=$true; RegisteredUsers=1 })
                UnknownMethods=@(); MigrationState='migrationComplete'; Window=[pscustomobject]@{ Effective=30 }
                UnmatchedUsage=@([pscustomobject]@{ Method='sms'; Observed=4 }); UsersWithoutPreferredMethodField=0
            }
        }
        Test-MpCaiAuth05 | Should -BeNullOrEmpty
        Test-MpCaiAuth07 | Should -BeNullOrEmpty
        Should -Invoke Add-MtTestResultDetail -ParameterFilter { $Investigate } -Times 2
    }

    It 'investigates the matrix when users lack the preferred-method field' {
        Mock Read-CaiMethodMatrix {
            [pscustomobject]@{
                Rows=@([pscustomobject]@{ Method='fido2'; Observed=1; StrengthEligible=$true; RegisteredUsers=1 })
                UnknownMethods=@(); MigrationState='migrationComplete'; Window=[pscustomobject]@{ Effective=30 }
                UnmatchedUsage=@(); UsersWithoutPreferredMethodField=2
            }
        }
        Test-MpCaiAuth05 | Should -BeNullOrEmpty
        Should -Invoke Add-MtTestResultDetail -ParameterFilter { $Investigate } -Times 1
    }

    It 'keeps a missing preferred-method field distinct from an empty one' {
        Mock Read-CaiIdentityRole { [pscustomobject]@{ principalId='admin'; principalType='#microsoft.graph.user' } }
        Mock Read-CaiGraph {
            @(
                [pscustomobject]@{ id='a'; userType='member'; methodsRegistered=@('fido2'); isMfaCapable=$true; isMfaRegistered=$true; isPasswordlessCapable=$true; userPreferredMethodForSecondaryAuthentication='' },
                [pscustomobject]@{ id='b'; userType='member'; methodsRegistered=@('fido2'); isMfaCapable=$true; isMfaRegistered=$true; isPasswordlessCapable=$true }
            )
        }
        $rows = @(Read-CaiRegistrationReadiness)
        ($rows | Where-Object Id -eq 'a').DefaultMethodKnown | Should -BeTrue
        ($rows | Where-Object Id -eq 'b').DefaultMethodKnown | Should -BeFalse
        ($rows | Where-Object Id -eq 'b').DefaultMethod | Should -BeNullOrEmpty
    }

    It 'investigates mapped strength uncertainty for observed usage' {
        Mock Read-CaiMethodMatrix {
            [pscustomobject]@{
                Rows=@([pscustomobject]@{ Method='unknown'; Observed=3; StrengthEligible=$null })
                UnknownMethods=@(); MigrationState='migrationComplete'
            }
        }
        Test-MpCaiAuth07 | Should -BeNullOrEmpty
        Should -Invoke Add-MtTestResultDetail -ParameterFilter { $Investigate } -Times 1
    }

    It 'investigates a compliance assignment with no target type' {
        Mock Read-CaiGraph {
            [pscustomobject]@{ '@odata.type'='#microsoft.graph.windows10CompliancePolicy'; assignments=@(@{ target=@{} }) }
        }
        Test-MpCaiDevice02 | Should -BeNullOrEmpty
        Should -Invoke Add-MtTestResultDetail -ParameterFilter { $Investigate } -Times 1
    }

    It 'detects a required compliant-device grant for an uncovered platform' {
        Mock Read-CaiComplianceByPlatform { @{ Windows=$true; iOS=$false; Android=$true; macOS=$true } }
        Mock Read-CaiGraph {
            [pscustomobject]@{
                id='policy'; state='enabled'
                grantControls=@{ operator='AND'; builtInControls=@('compliantDevice') }
                conditions=@{ users=@{ includeUsers=@('All') }; platforms=@{ includePlatforms=@('iOS'); excludePlatforms=@() } }
            }
        }
        Test-MpCaiDevice04 | Should -BeFalse
    }

    It 'does not require a device when the OR grant has an alternative' {
        Mock Read-CaiComplianceByPlatform { @{ Windows=$false; iOS=$false; Android=$false; macOS=$false } }
        Mock Read-CaiGraph {
            [pscustomobject]@{
                state='enabled'
                grantControls=@{ operator='OR'; builtInControls=@('compliantDevice', 'mfa') }
                conditions=@{ users=@{ includeUsers=@('All') } }
            }
        }
        Test-MpCaiDevice04 | Should -BeTrue
    }

    It 'investigates sign-ins with missing Conditional Access status' {
        Mock Read-CaiSignIn { [pscustomobject]@{ appId='app'; appliedConditionalAccessPolicies=@() } }
        Mock Read-CaiGraph { [pscustomobject]@{ state='enabled' } }
        Test-MpCaiEvidence02 | Should -BeNullOrEmpty
        Should -Invoke Add-MtTestResultDetail -ParameterFilter { $Investigate } -Times 1
    }

    It 'does not read individual methods without opt-in' {
        Mock Get-MtSetting { $false }
        Mock Read-CaiIdentityUser { throw 'User inventory must not be read without opt-in.' }
        Test-MpCaiAuth14 | Should -BeNullOrEmpty
        Should -Invoke Read-CaiIdentityUser -Times 0
        Should -Invoke Add-MtTestResultDetail -ParameterFilter { $SkippedBecause -eq 'Custom' } -Times 1
    }

    It 'does not treat an empty legacy drilldown as evidence of no usage' {
        Mock Read-CaiSignIn { [pscustomobject]@{ clientAppUsed='IMAP'; status=@{ errorCode=0 } } }
        Mock Get-MtSetting { 30 }
        Mock Read-CaiLogAnalytics {}
        Test-MpCaiCondition11 | Should -BeNullOrEmpty
        Should -Invoke Add-MtTestResultDetail -ParameterFilter { $Investigate } -Times 1
    }

    It 'does not choose between multiple diagnostic workspaces' {
        Mock Read-CaiArm {
            if ($Path -eq '/providers/microsoft.aadiam/diagnosticSettings') {
                return [pscustomobject]@{ value=@(
                    @{ properties=@{ workspaceId='/subscriptions/a/resourceGroups/r/providers/Microsoft.OperationalInsights/workspaces/one'; logs=@() } },
                    @{ properties=@{ workspaceId='/subscriptions/a/resourceGroups/r/providers/Microsoft.OperationalInsights/workspaces/two'; logs=@() } }
                ) }
            }
            if ($Path -like '*/tables/SigninLogs') { return [pscustomobject]@{ properties=@{ retentionInDays=30 } } }
            [pscustomobject]@{ properties=@{ retentionInDays=30; customerId='workspace' } }
        }
        Test-MpCaiEvidence04 | Should -BeNullOrEmpty
        Should -Invoke Add-MtTestResultDetail -ParameterFilter { $Investigate } -Times 1
    }

    It 'investigates retention shorter than the requested window' {
        Mock Read-CaiLogWindow { [pscustomobject]@{ Source='Graph'; Effective=7; Retention=7; Desired=30 } }
        Test-MpCaiEvidence05 | Should -BeNullOrEmpty
        Should -Invoke Add-MtTestResultDetail -ParameterFilter { $Investigate } -Times 1
    }

    It 'does not substitute Graph retention for a configured but absent workspace' {
        Mock Get-MtSetting {
            if ($Name -eq 'CAInventory.LookbackDays') { return 30 }
            if ($Name -eq 'CAInventory.WorkspaceId') { return '11111111-1111-1111-1111-111111111111' }
            return $Default
        }
        Mock Read-CaiArm { [pscustomobject]@{ value=@() } }
        Mock Get-MtConnectionState { $null }
        { Read-CaiLogWindow } | Should -Throw '*configured workspace*'
        Should -Invoke Get-CaiLicense -Times 0
    }

    It 'does not treat retention alone as proof of collected evidence' {
        Mock Read-CaiLogWindow { [pscustomobject]@{ Source='Log Analytics'; Effective=90; Retention=90; Desired=90; Categories=@('SignInLogs') } }
        Test-MpCaiEvidence06 | Should -BeNullOrEmpty
        Should -Invoke Add-MtTestResultDetail -ParameterFilter { $Investigate } -Times 1
    }

    It 'reviews application exclusions even when there are no user exclusions' {
        Mock Read-CaiGraph {
            [pscustomobject]@{
                id='policy'; state='enabled'
                conditions=@{ users=@{ includeUsers=@('All') }; applications=@{ includeApplications=@('All'); excludeApplications=@('app') } }
            }
        }
        Test-MpCaiGovern01 | Should -BeNullOrEmpty
        Should -Invoke Add-MtTestResultDetail -ParameterFilter { $Investigate } -Times 1
    }

    It 'reviews all-users policies with no exclusions as a related signal' {
        Mock Read-CaiGraph {
            [pscustomobject]@{
                id='policy'; state='enabled'
                conditions=@{ users=@{ includeUsers=@('All') }; applications=@{ includeApplications=@('All') } }
            }
        }
        Test-MpCaiGovern01 | Should -BeNullOrEmpty
        Should -Invoke Add-MtTestResultDetail -ParameterFilter { $Investigate } -Times 1
    }

    It 'surfaces an expired lifecycle date for applicability review, not as a guessed gap' {
        Test-MpCaiGovern04 | Should -BeNullOrEmpty
        Should -Invoke Add-MtTestResultDetail -ParameterFilter { $Investigate -and $Result -match 'related-check applicability' } -Times 1
    }

    It 'fails a mandatory app-protection grant when no policy is assigned for the target platform' {
        Mock Read-CaiGraph {
            if ($Uri -eq 'identity/conditionalAccess/policies') {
                return [pscustomobject]@{
                    id='ca1'; displayName='Require MAM'; state='enabled'
                    grantControls=@{ operator='AND'; builtInControls=@('compliantApplication') }
                    conditions=@{ users=@{ includeUsers=@('All') }; platforms=@{ includePlatforms=@('iOS') } }
                }
            }
            if ($Uri -like 'users?*') { return [pscustomobject]@{ id='user1'; userType='Member'; assignedLicenses=@(@{ skuId='sku' }) } }
            return
        }
        Test-MpCaiDevice11 | Should -BeFalse
    }

    It 'investigates app-protection gaps in the approved-client-app migration pattern' {
        Mock Read-CaiGraph {
            if ($Uri -eq 'identity/conditionalAccess/policies') {
                return [pscustomobject]@{
                    id='ca1'; displayName='Migrate MAM'; state='enabled'
                    grantControls=@{ operator='OR'; builtInControls=@('compliantApplication', 'approvedApplication') }
                    conditions=@{ users=@{ includeUsers=@('All') }; platforms=@{ includePlatforms=@('iOS') } }
                }
            }
            if ($Uri -like 'users?*') { return [pscustomobject]@{ id='user1'; userType='Member'; assignedLicenses=@(@{ skuId='sku' }) } }
            return
        }
        Test-MpCaiDevice11 | Should -BeNullOrEmpty
        Should -Invoke Add-MtTestResultDetail -ParameterFilter { $Investigate -and $Result -match 'approvedApplication' } -Times 1
    }

    It 'does not treat an alternative OR control as requiring app protection' {
        Mock Read-CaiGraph {
            [pscustomobject]@{
                id='ca1'; state='enabled'
                grantControls=@{ operator='OR'; builtInControls=@('compliantApplication', 'mfa') }
                conditions=@{ users=@{ includeUsers=@('All') } }
            }
        }
        Test-MpCaiDevice11 | Should -BeTrue
    }
}
