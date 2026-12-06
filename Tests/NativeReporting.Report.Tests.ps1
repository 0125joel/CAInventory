BeforeAll {
    if (-not (Get-Module Maester)) { throw 'Import Maester 3 before running these tests.' }
    foreach ($file in Get-ChildItem (Join-Path $PSScriptRoot '../native/helpers') -Filter '*.ps1') { . $file.FullName }
    foreach ($file in Get-ChildItem (Join-Path $PSScriptRoot '../native/tests') -Filter 'Test.MP.CAI.*.ps1') { . $file.FullName }
    $script:manifest = Get-Content (Join-Path $PSScriptRoot '../native/maester-pack.json') -Raw | ConvertFrom-Json

    function New-RtRegistration {
        [pscustomobject]@{
            Users = @([pscustomobject]@{ Id='u1'; UserPrincipalName='a@x.nl'; DisplayName='Alice'; IsAdmin=$true; MfaRegistered=$true; PhishingResistant=$false
                Methods=@('sms'); DefaultMethod='sms'; DefaultMethodKnown=$true; StrongestMethod='sms'; MeetsMinimum=$true
                LastSuccessfulSignIn=[datetime]'2026-12-01T10:00:00Z'; LastSuccessfulSignInKnown=$true })
            Readiness = @([pscustomobject]@{ Id='u1'; UserPrincipalName='a@x.nl'; IsAdmin=$true; MfaRegistered=$true; PhishingResistant=$false })
            UsersError = $null
            SignIn = @{ Read=$true; Reason='' }
            Matrix = [pscustomobject]@{ Rows=@(); Usage=@{ Measured=$false; Reason='CAI.LogAnalytics not connected'; WindowDays=$null }
                UnknownMethods=@(); UnmatchedUsage=@(); UsersWithoutPreferredMethodField=0; MigrationState='migrationComplete'; Error=$null }
        }
    }
}

Describe 'MP.CAI.Report-01' {
    BeforeEach {
        Mock Add-MtTestResultDetail {}
        Mock Add-MtReportAttachment {}
        Mock Get-MgContext { [pscustomobject]@{ TenantId = '11111111-2222-3333-4444-555555555555' } }
        Mock Get-CaiTarget { [pscustomobject]@{ TenantId = ''; WorkspaceId = '' } }
        Mock Get-MtSetting { $Default }
    }

    It 'RT-1 attaches nothing and reads nothing when CAInventory.AttachReport is false' {
        Mock Get-MtSetting { if ($Name -eq 'CAInventory.AttachReport') { $false } else { $Default } }
        Mock Read-CaiGraph { throw 'must not read' }
        $null = Test-MpCaiReport01
        Should -Invoke Add-MtReportAttachment -Times 0
        Should -Invoke Read-CaiGraph -Times 0
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $SkippedBecause -eq 'Custom' -and $SkippedCustomReason -like '*AttachReport is false*' }
    }

    It 'RT-2 investigates a non-boolean setting' {
        Mock Get-MtSetting { if ($Name -eq 'CAInventory.AttachReport') { 'yes' } else { $Default } }
        $null = Test-MpCaiReport01
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $Investigate -and $Result -like '*must be a boolean*' }
        Should -Invoke Add-MtReportAttachment -Times 0
    }

    It 'RT-3 attaches exactly the two pages named in Report.Navigation and skips with a short reason' {
        Mock Invoke-CaiCheckVerdict { [pscustomobject]@{ CheckId = $CheckId; Status = 'Ready'; Summary = "ok $CheckId" } }
        Mock Get-CaiRegistrationReport { New-RtRegistration }
        $null = Test-MpCaiReport01
        $navNames = @($script:manifest.Report.Navigation | ForEach-Object { $_; $_.Items } | Where-Object { $_.View -eq 'attachment' } | ForEach-Object { $_.Attachment })
        $navNames.Count | Should -Be 2
        Should -Invoke Add-MtReportAttachment -Times 2 -Exactly
        foreach ($expected in $navNames) { Should -Invoke Add-MtReportAttachment -Times 1 -Exactly -ParameterFilter { $Name -eq $expected -and $Content -like '<!doctype html>*' } }
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $SkippedCustomReason -eq 'Report attached (not a control).' -and $Result -like 'Rollout gates:*' }
    }

    It 'RT-4 investigates a builder failure and clears cache and capture state' {
        Mock Invoke-CaiCheckVerdict { [pscustomobject]@{ CheckId = $CheckId; Status = 'Ready'; Summary = 'ok' } }
        Mock Get-CaiRegistrationReport { New-RtRegistration }
        Mock New-CaiRolloutHtml { throw 'builder broke' }
        $null = Test-MpCaiReport01
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $Investigate -and $Result -like '*builder broke*' }
        $script:CaiReadCache | Should -BeNullOrEmpty
        $script:CaiCapture | Should -BeNullOrEmpty
    }

    It 'RT-5 keeps the default pack menu entries next to the two report pages' {
        $views = @($script:manifest.Report.Navigation | ForEach-Object { $_; $_.Items } | Where-Object { $_.View } | ForEach-Object { $_.View })
        foreach ($view in 'pack', 'tests', 'about') { $views | Should -Contain $view }
        @($views | Where-Object { $_ -eq 'attachment' }).Count | Should -Be 2
        $script:manifest.Settings.'CAInventory.AttachReport'.Default | Should -BeTrue
    }

    It 'RT-6 still attaches both pages when every Graph read is forbidden, and never shows Ready' {
        Mock Invoke-MtGraphRequest { throw 'Response status code does not indicate success: Forbidden (Forbidden).' }
        Mock Get-CaiLicense { throw 'Forbidden' }
        Mock Read-CaiLogWindow { throw 'Forbidden' }
        Mock New-CaiRolloutHtml { $script:plan = $Plan; '<!doctype html><p>rollout</p>' }
        $null = Test-MpCaiReport01
        $checks = @(@($script:plan.Waves) + @($script:plan.NonSequential) | ForEach-Object { $_.Conditions } | ForEach-Object { $_.Checks })
        @($checks.CheckId | Sort-Object -Unique).Count | Should -Be 22
        @($checks | Where-Object Status -EQ 'Ready').Count | Should -Be 0
        @($script:plan.Waves | Where-Object Gate -NE 'Closed').Count | Should -Be 0
        Should -Invoke Add-MtReportAttachment -Times 2 -Exactly
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $SkippedCustomReason -eq 'Report attached (not a control).' }
    }

    It 'RT-7 reads the registration report once during the whole report test' {
        $script:registrationCalls = 0
        Mock Invoke-MtGraphRequest {
            if ($RelativeUri -eq 'reports/authenticationMethods/userRegistrationDetails') {
                $script:registrationCalls++
                [pscustomobject]@{ id = 'u1'; userPrincipalName = 'a@x.nl'; userType = 'Member'; methodsRegistered = @('sms')
                    isMfaCapable = $true; isMfaRegistered = $true; isPasswordlessCapable = $false; userPreferredMethodForSecondaryAuthentication = 'sms' }
            }
            else { throw 'Forbidden' }
        }
        Mock Get-CaiLicense { throw 'Forbidden' }
        Mock Read-CaiLogWindow { throw 'Forbidden' }
        $null = Test-MpCaiReport01
        $script:registrationCalls | Should -Be 1
    }
}
