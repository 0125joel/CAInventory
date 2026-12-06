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
    . (Join-Path $PSScriptRoot '../native/helpers/ReportData.ps1')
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
    . (Join-Path $PSScriptRoot '../native/tests/Test.MP.CAI.Auth-13.ps1')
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

Describe 'Method matrix characterization' {
    BeforeEach {
        Mock Get-CaiTarget { [pscustomobject]@{ WorkspaceId='ws-1'; TenantId='t-1' } }
        Mock Read-CaiLogWindow { [pscustomobject]@{ Source='Log Analytics'; Categories=@('SignInLogs', 'NonInteractiveUserSignInLogs'); Effective=30 } }
        Mock Read-CaiConfig {
            if ($Name -eq 'policy-method-mode-map') {
                return '{"methodModes":{"fido2":["fido2"],"sms":["sms"],"microsoftAuthenticator":["microsoftAuthenticatorPush","deviceBasedPush"],"voice":["voice"]},"registeredMethods":{"fido2":["fido2SecurityKey"],"sms":["sms","mobilePhone"],"microsoftAuthenticator":["microsoftAuthenticatorPush"]},"preferredMethods":{"fido2":["fido2"],"sms":["sms"],"microsoftAuthenticator":["push"]}}' | ConvertFrom-Json
            }
            '{"map":{"FIDO2 Security Key":"fido2","SMS":"sms","Voice call":"voice","Email":"email","Previously satisfied":""}}' | ConvertFrom-Json
        }
        Mock Read-CaiGraph {
            if ($Uri -eq 'policies/authenticationMethodsPolicy') {
                return [pscustomobject]@{
                    policyMigrationState = 'migrationComplete'
                    authenticationMethodConfigurations = @(
                        [pscustomobject]@{ id='fido2'; state='enabled' }
                        [pscustomobject]@{ id='sms'; state='enabled' }
                        [pscustomobject]@{ id='microsoftAuthenticator'; state='disabled' }
                        [pscustomobject]@{ id='voice'; state='enabled' }
                    )
                }
            }
            if ($Uri -eq 'identity/conditionalAccess/authenticationStrength/policies') {
                return @([pscustomobject]@{ allowedCombinations=@('fido2', 'sms') })
            }
            @()
        }
        Mock Read-CaiRegistrationReadiness {
            @(
                [pscustomobject]@{ Id='u1'; Methods=@('fido2SecurityKey', 'mobilePhone'); DefaultMethod='fido2'; DefaultMethodKnown=$true }
                [pscustomobject]@{ Id='u2'; Methods=@('mobilePhone', 'microsoftAuthenticatorPush'); DefaultMethod='push'; DefaultMethodKnown=$true }
                [pscustomobject]@{ Id='u3'; Methods=@('sms'); DefaultMethod=$null; DefaultMethodKnown=$false }
            )
        }
        Mock Read-CaiLogAnalytics {
            @(
                [pscustomobject]@{ AuthMethod='FIDO2 Security Key'; Count=5 }
                [pscustomobject]@{ AuthMethod='SMS'; Count=3 }
                [pscustomobject]@{ AuthMethod='Voice call'; Count=2 }
                [pscustomobject]@{ AuthMethod='Email'; Count=4 }
                [pscustomobject]@{ AuthMethod='Previously satisfied'; Count=9 }
                [pscustomobject]@{ AuthMethod='Mystery'; Count=1 }
            )
        }
    }

    It 'MM-0 returns the full matrix output for a fixed fixture' {
        $matrix = Read-CaiMethodMatrix
        $matrix.Rows.Count | Should -Be 4
        $expected = @(
            @{ Method='fido2'; State='enabled'; RegisteredUsers=1; DefaultUsers=1; StrengthEligible=$true; Observed=5 }
            @{ Method='sms'; State='enabled'; RegisteredUsers=3; DefaultUsers=0; StrengthEligible=$true; Observed=3 }
            @{ Method='microsoftAuthenticator'; State='disabled'; RegisteredUsers=1; DefaultUsers=1; StrengthEligible=$false; Observed=$null }
            @{ Method='voice'; State='enabled'; RegisteredUsers=0; DefaultUsers=0; StrengthEligible=$false; Observed=2 }
        )
        for ($i = 0; $i -lt 4; $i++) {
            foreach ($key in $expected[$i].Keys) {
                $matrix.Rows[$i].$key | Should -Be $expected[$i][$key] -Because "row $i $key"
            }
        }
        @($matrix.UnknownMethods) | Should -Be @('Mystery')
        @($matrix.UnmatchedUsage).Count | Should -Be 1
        $matrix.UnmatchedUsage[0].Method | Should -Be 'email'
        $matrix.UnmatchedUsage[0].Observed | Should -Be 4
        $matrix.UsersWithoutPreferredMethodField | Should -Be 1
        $matrix.MigrationState | Should -Be 'migrationComplete'
        $matrix.Window.Effective | Should -Be 30
    }

    It 'MM-0 reports zero observed use for an unused method when every usage row is mapped' {
        Mock Read-CaiLogAnalytics { @([pscustomobject]@{ AuthMethod='FIDO2 Security Key'; Count=5 }) }
        $matrix = Read-CaiMethodMatrix
        ($matrix.Rows | Where-Object Method -eq 'sms').Observed | Should -Be 0
        @($matrix.UnknownMethods).Count | Should -Be 0
    }

    It 'MM-0 throws without a Log Analytics window or sign-in categories' {
        Mock Read-CaiLogWindow { [pscustomobject]@{ Source='Graph'; Categories=@(); Effective=30 } }
        { Read-CaiMethodMatrix } | Should -Throw -ExpectedMessage 'A selected diagnostic workspace with interactive and noninteractive sign-in categories is required for measured usage.'
    }

    It 'MM-0 throws without an explicitly selected workspace' {
        Mock Get-CaiTarget { [pscustomobject]@{ WorkspaceId=$null; TenantId='t-1' } }
        { Read-CaiMethodMatrix } | Should -Throw -ExpectedMessage 'The workspace must be selected explicitly (CAInventory.WorkspaceId or the CAI.LogAnalytics connection) for the usage query.'
    }

    It 'MM-0 throws without usage rows' {
        Mock Read-CaiLogAnalytics { @() }
        { Read-CaiMethodMatrix } | Should -Throw -ExpectedMessage 'No authentication method usage rows were returned; zero use cannot be inferred.'
    }

    It 'MM-1 reports unmeasured usage with the literal message and does not throw' {
        Mock Read-CaiLogWindow { [pscustomobject]@{ Source='Graph'; Categories=@(); Effective=30 } }
        $usage = Read-CaiMethodUsage
        $usage.Measured | Should -BeFalse
        $usage.Reason | Should -Be 'A selected diagnostic workspace with interactive and noninteractive sign-in categories is required for measured usage.'
        Mock Get-CaiTarget { [pscustomobject]@{ WorkspaceId=$null } }
        Mock Read-CaiLogWindow { [pscustomobject]@{ Source='Log Analytics'; Categories=@('SignInLogs', 'NonInteractiveUserSignInLogs'); Effective=30 } }
        (Read-CaiMethodUsage).Reason | Should -Be 'The workspace must be selected explicitly (CAInventory.WorkspaceId or the CAI.LogAnalytics connection) for the usage query.'
        Mock Get-CaiTarget { [pscustomobject]@{ WorkspaceId='ws-1' } }
        Mock Read-CaiLogAnalytics { throw 'LAW unavailable' }
        $failed = Read-CaiMethodUsage
        $failed.Measured | Should -BeFalse
        $failed.Reason | Should -Be 'LAW unavailable'
    }

    It 'MM-1 returns mapped totals and unmapped names when usage is measured' {
        $usage = Read-CaiMethodUsage
        $usage.Measured | Should -BeTrue
        $usage.Totals['fido2'] | Should -Be 5
        $usage.Totals.ContainsKey('email') | Should -BeTrue
        $usage.Totals.ContainsKey('Previously satisfied') | Should -BeFalse
        @($usage.Unknown) | Should -Be @('Mystery')
        $usage.Window.Effective | Should -Be 30
    }

    It 'MM-1 keeps the registration matrix independent of Log Analytics' {
        Mock Read-CaiLogWindow { throw 'should not be called' }
        $registration = Get-CaiMethodRegistrationMatrix
        $registration.Rows.Count | Should -Be 4
        $registration.Rows[0].PSObject.Properties.Name | Should -Not -Contain 'Observed'
        $registration.MigrationState | Should -Be 'migrationComplete'
        $registration.UsersWithoutPreferredMethodField | Should -Be 1
    }

    It 'MM-2 never shows zero observed use without Log Analytics' {
        Mock Read-CaiLogWindow { [pscustomobject]@{ Source='Graph'; Categories=@(); Effective=30 } }
        $report = Get-CaiMethodReport
        $report.Usage.Measured | Should -BeFalse
        @($report.Rows).Count | Should -Be 4
        @($report.Rows | Where-Object { $null -ne $_.Observed }).Count | Should -Be 0
        ($report.Rows | Where-Object Method -eq 'sms').RegisteredUsers | Should -BeGreaterThan 0
        $report.UnmatchedUsage.Count | Should -Be 0
    }

    It 'MM-3 shows zero observed use for a mapped unused method without unknown usage' {
        Mock Read-CaiLogAnalytics { @([pscustomobject]@{ AuthMethod='FIDO2 Security Key'; Count=5 }) }
        $report = Get-CaiMethodReport
        $report.Usage.Measured | Should -BeTrue
        $report.Usage.WindowDays | Should -Be 30
        ($report.Rows | Where-Object Method -eq 'fido2').Observed | Should -Be 5
        ($report.Rows | Where-Object Method -eq 'sms').Observed | Should -Be 0
    }

    It 'MM-4 shows unknown observed use for a missing method when unmapped usage exists' {
        $report = Get-CaiMethodReport
        ($report.Rows | Where-Object Method -eq 'sms').Observed | Should -Be 3
        ($report.Rows | Where-Object Method -eq 'microsoftAuthenticator').Observed | Should -BeNullOrEmpty
        ($report.Rows | Where-Object Method -eq 'microsoftAuthenticator').Observed | Should -Not -Be 0
        @($report.UnknownMethods) | Should -Be @('Mystery')
        $report.UnmatchedUsage[0].Method | Should -Be 'email'
        $report.UsersWithoutPreferredMethodField | Should -Be 1
    }
}

Describe 'Method minimum characterization' {
    BeforeEach {
        Mock Add-MtTestResultDetail {}
        $script:A13Map = '{"defaultMinimumWeight":3,"methods":{"email":{"weight":0,"mfaStrength":false},"sms":{"weight":1,"mfaStrength":true},"fido2SecurityKey":{"weight":5,"mfaStrength":true},"softwareOneTimePasscode":{"weight":3,"mfaStrength":true},"certificateBasedAuthentication":{"weight":5,"mfaStrength":null}}}' | ConvertFrom-Json
        Mock Read-CaiConfig { $script:A13Map }
    }

    It 'A13-1 passes when every user meets the configured minimum' {
        Mock Read-CaiRegistrationReadiness {
            @(
                [pscustomobject]@{ Id='u1'; Methods=@('fido2SecurityKey'); MfaRegistered=$true }
                [pscustomobject]@{ Id='u2'; Methods=@('sms', 'softwareOneTimePasscode'); MfaRegistered=$true }
            )
        }
        Test-MpCaiAuth13 | Should -BeTrue
        Should -Invoke Add-MtTestResultDetail -ParameterFilter { $Result -match '^All 2 registration rows meet' } -Times 1
    }

    It 'A13-2 fails when one user is below the minimum' {
        Mock Read-CaiRegistrationReadiness {
            @(
                [pscustomobject]@{ Id='u1'; Methods=@('fido2SecurityKey'); MfaRegistered=$true }
                [pscustomobject]@{ Id='u2'; Methods=@('sms'); MfaRegistered=$true }
            )
        }
        Test-MpCaiAuth13 | Should -BeFalse
        Should -Invoke Add-MtTestResultDetail -ParameterFilter { $Result -match '^1 users are below the configured method minimum; 0 further users' } -Times 1
    }

    It 'A13-3 investigates when only unresolved methods are below the minimum' {
        Mock Read-CaiRegistrationReadiness {
            @(
                [pscustomobject]@{ Id='u1'; Methods=@('fido2SecurityKey'); MfaRegistered=$true }
                [pscustomobject]@{ Id='u2'; Methods=@('brandNewMethod'); MfaRegistered=$true }
            )
        }
        Test-MpCaiAuth13 | Should -BeNullOrEmpty
        Should -Invoke Add-MtTestResultDetail -ParameterFilter { $Investigate -and $Result -match '^1 users have unrecognized' } -Times 1
    }

    It 'A13-4 classifies users by an MFA method when defaultMinimumWeight is absent' {
        $script:A13Map.defaultMinimumWeight = $null
        Mock Read-CaiRegistrationReadiness {
            @(
                [pscustomobject]@{ Id='u1'; Methods=@('sms'); MfaRegistered=$true }
                [pscustomobject]@{ Id='u2'; Methods=@('email'); MfaRegistered=$false }
            )
        }
        Test-MpCaiAuth13 | Should -BeFalse
        Should -Invoke Add-MtTestResultDetail -ParameterFilter { $Result -match '^1 users are below the configured method minimum; 0 further' } -Times 1
    }

    It 'A13-4 passes without defaultMinimumWeight when every user has an MFA method' {
        $script:A13Map.defaultMinimumWeight = $null
        Mock Read-CaiRegistrationReadiness {
            @([pscustomobject]@{ Id='u1'; Methods=@('sms'); MfaRegistered=$true })
        }
        Test-MpCaiAuth13 | Should -BeTrue
    }

    It 'A13-4 investigates without defaultMinimumWeight for an unresolved MFA-registered user' {
        $script:A13Map.defaultMinimumWeight = $null
        Mock Read-CaiRegistrationReadiness {
            @([pscustomobject]@{ Id='u1'; Methods=@('brandNewMethod'); MfaRegistered=$true })
        }
        Test-MpCaiAuth13 | Should -BeNullOrEmpty
        Should -Invoke Add-MtTestResultDetail -ParameterFilter { $Investigate } -Times 1
    }

    It 'RD-5 classifies users like Auth-13 on the A13 fixtures' {
        $map = $script:A13Map
        $measure = { param($methods, $mfa) Measure-CaiUserMethodMinimum -User ([pscustomobject]@{ Methods=$methods; MfaRegistered=$mfa }) -Map $map }
        (& $measure @('fido2SecurityKey') $true).MeetsMinimum | Should -BeTrue
        (& $measure @('sms', 'softwareOneTimePasscode') $true).MeetsMinimum | Should -BeTrue
        (& $measure @('sms') $true).MeetsMinimum | Should -BeFalse
        (& $measure @('brandNewMethod') $true).MeetsMinimum | Should -BeNullOrEmpty
        (& $measure @('brandNewMethod') $true).Unresolved | Should -BeTrue
        $strongest = & $measure @('sms', 'softwareOneTimePasscode', 'fido2SecurityKey') $true
        $strongest.StrongestMethod | Should -Be 'fido2SecurityKey'
        $strongest.BestWeight | Should -Be 5
        $map.defaultMinimumWeight = $null
        (& $measure @('sms') $true).MeetsMinimum | Should -BeTrue
        (& $measure @('email') $false).MeetsMinimum | Should -BeFalse
        (& $measure @('brandNewMethod') $true).MeetsMinimum | Should -BeNullOrEmpty
        (& $measure @('brandNewMethod') $false).MeetsMinimum | Should -BeFalse
    }

    It 'RD-5 breaks a weight tie alphabetically' {
        $result = Measure-CaiUserMethodMinimum -User ([pscustomobject]@{ Methods=@('windowsHelloForBusiness', 'fido2SecurityKey'); MfaRegistered=$true }) -Map $script:A13Map
        $result.StrongestMethod | Should -Be 'fido2SecurityKey'
    }
}
