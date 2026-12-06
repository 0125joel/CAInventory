BeforeAll {
    if (-not (Get-Module Maester)) { throw 'Import Maester 3 before running these tests.' }
    foreach ($name in 'Read-CaiGraph', 'IdentityData', 'RegistrationReadiness', 'CaiTarget', 'Read-CaiLogAnalytics', 'LogWindow', 'MethodMatrix', 'ReportData') {
        . (Join-Path $PSScriptRoot "../native/helpers/$name.ps1")
    }
}

Describe 'Registration report data' {
    BeforeEach {
        Mock Get-CaiMethodReport { [pscustomobject]@{ Rows=@(); Usage=@{ Measured=$false }; Error=$null } }
        Mock Read-CaiRegistrationReadiness {
            @(
                [pscustomobject]@{ Id='u1'; UserPrincipalName='a@x.nl'; Methods=@('sms', 'fido2SecurityKey'); DefaultMethod='sms'; DefaultMethodKnown=$true; IsAdmin=$true; MfaRegistered=$true; PhishingResistant=$true }
                [pscustomobject]@{ Id='u2'; UserPrincipalName='b@x.nl'; Methods=@('email'); DefaultMethod=$null; DefaultMethodKnown=$false; IsAdmin=$false; MfaRegistered=$false; PhishingResistant=$false }
            )
        }
        Mock Read-CaiIdentityUser {
            @(
                [pscustomobject]@{ id='u1'; displayName='Alice'; signInActivity=[pscustomobject]@{ lastSuccessfulSignInDateTime='2026-12-01T10:30:00Z'; lastNonInteractiveSignInDateTime='2026-12-05T10:30:00Z' } }
                [pscustomobject]@{ id='u2'; displayName='Bob'; signInActivity=[pscustomobject]@{ lastNonInteractiveSignInDateTime='2026-12-05T10:30:00Z' } }
            )
        }
    }

    It 'RD-1 joins display name and last successful sign-in, parsed invariantly under nl-NL' {
        $previous = [cultureinfo]::CurrentCulture
        [cultureinfo]::CurrentCulture = [cultureinfo]::new('nl-NL')
        try { $report = Get-CaiRegistrationReport }
        finally { [cultureinfo]::CurrentCulture = $previous }
        $user = $report.Users | Where-Object Id -eq 'u1'
        $user.DisplayName | Should -Be 'Alice'
        $user.LastSuccessfulSignIn | Should -Be ([datetime]::SpecifyKind([datetime]'2026-12-01T10:30:00', [System.DateTimeKind]::Utc))
        $user.LastSuccessfulSignInKnown | Should -BeTrue
        $user.StrongestMethod | Should -Be 'fido2SecurityKey'
        $user.MeetsMinimum | Should -BeTrue
        $report.SignIn.Read | Should -BeTrue
        @($report.Readiness).Count | Should -Be 2
        $report.UsersError | Should -BeNullOrEmpty
    }

    It 'RD-2 never falls back to the non-interactive sign-in' {
        $user = (Get-CaiRegistrationReport).Users | Where-Object Id -eq 'u2'
        $user.LastSuccessfulSignInKnown | Should -BeFalse
        $user.LastSuccessfulSignIn | Should -BeNullOrEmpty
        $user.DisplayName | Should -Be 'Bob'
    }

    It 'RD-3 keeps the users when the identity read fails' {
        Mock Read-CaiIdentityUser { throw 'Forbidden' }
        $report = Get-CaiRegistrationReport
        $report.SignIn.Read | Should -BeFalse
        $report.SignIn.Reason | Should -Be 'Forbidden'
        @($report.Users).Count | Should -Be 2
        @($report.Users | Where-Object { $_.LastSuccessfulSignInKnown -or $null -ne $_.DisplayName }).Count | Should -Be 0
    }

    It 'RD-4 reports the registration failure while the matrix remains' {
        Mock Read-CaiRegistrationReadiness { throw 'No registration' }
        $report = Get-CaiRegistrationReport
        @($report.Users).Count | Should -Be 0
        $report.Readiness | Should -BeNullOrEmpty
        $report.UsersError | Should -Be 'No registration'
        $report.Matrix | Should -Not -BeNullOrEmpty
    }
}

Describe 'Registration report with the real readiness helper' {
    It 'RD-6 never lists guests or synchronization accounts' {
        Mock Get-CaiMethodReport { [pscustomobject]@{ Rows=@() } }
        Mock Read-CaiIdentityUser { @() }
        Mock Read-CaiIdentityRole {
            @(
                [pscustomobject]@{ principalId='admin'; principalType='#microsoft.graph.user'; roleName='Global Administrator'; roleTemplate='x' }
                [pscustomobject]@{ principalId='sync'; principalType='#microsoft.graph.user'; roleName='Directory Synchronization Accounts'; roleTemplate='d29b2b05-8046-44ba-8758-1e26182fcf32' }
            )
        }
        Mock Read-CaiGraph {
            @(
                [pscustomobject]@{ id='admin'; userPrincipalName='admin@x.nl'; userType='member'; methodsRegistered=@('fido2SecurityKey'); isMfaCapable=$true; isMfaRegistered=$true; isPasswordlessCapable=$true }
                [pscustomobject]@{ id='sync'; userPrincipalName='sync@x.nl'; userType='member'; methodsRegistered=@('sms'); isMfaCapable=$true; isMfaRegistered=$true; isPasswordlessCapable=$false }
                [pscustomobject]@{ id='guest'; userPrincipalName='g@y.com'; userType='guest'; methodsRegistered=@('sms'); isMfaCapable=$true; isMfaRegistered=$true; isPasswordlessCapable=$false }
                [pscustomobject]@{ id='user'; userPrincipalName='u@x.nl'; userType='member'; methodsRegistered=@('sms'); isMfaCapable=$true; isMfaRegistered=$true; isPasswordlessCapable=$false }
            )
        }
        $report = Get-CaiRegistrationReport
        @($report.Users | ForEach-Object Id | Sort-Object) | Should -Be @('admin', 'user')
        @($report.Readiness).Count | Should -Be 2
    }

    It 'RD-7 returns the pack version and never throws' {
        Get-CaiPackVersion | Should -Be ((Get-Content (Join-Path $PSScriptRoot '../native/maester-pack.json') -Raw | ConvertFrom-Json).Version)
        Mock Get-Content { throw 'unreadable' }
        Get-CaiPackVersion | Should -Be 'unknown'
    }

    It 'returns the Graph error with usage still filled when the registration matrix fails' {
        Mock Read-CaiMethodUsage { @{ Measured=$false; Reason='no LAW'; Window=$null; Totals=@{}; Unknown=@() } }
        Mock Get-CaiMethodRegistrationMatrix { throw 'No authentication method configurations were returned.' }
        $report = Get-CaiMethodReport
        $report.Error | Should -Be 'No authentication method configurations were returned.'
        @($report.Rows).Count | Should -Be 0
        $report.Usage.Reason | Should -Be 'no LAW'
    }
}
