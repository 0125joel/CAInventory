BeforeAll {
    if (-not (Get-Module Maester)) { throw 'Import Maester 3 before running these tests.' }
    function Read-CaiGraph { param($Uri, $ApiVersion) throw "Unexpected Graph request: $Uri" }
    function Get-MtSetting { param($Name, $Default) $Default }
    . "$PSScriptRoot/../native/helpers/Read-CaiGraph.ps1"
    . "$PSScriptRoot/../native/helpers/Complete-CaiTest.ps1"
    . "$PSScriptRoot/../native/helpers/IdentityData.ps1"
    . "$PSScriptRoot/../native/helpers/AppProtectionCoverage.ps1"

    function New-NotFoundError {
        $response = [pscustomobject]@{ StatusCode = 'NotFound' }
        $exception = [System.Exception]::new('Response status code does not indicate success: NotFound (Not Found).')
        $exception | Add-Member -NotePropertyName Response -NotePropertyValue $response
        [System.Management.Automation.ErrorRecord]::new($exception, 'NotFound', 'ObjectNotFound', $null)
    }
}

Describe 'Skip handling in test catch blocks' {
    It 're-raises a skip instead of reporting Investigate' {
        Mock Add-MtTestResultDetail {}
        function Test-Skipper {
            try {
                $skip = [System.Management.Automation.ErrorRecord]::new(
                    [System.Exception]::new('Skipped: n/a'), 'PesterTestSkipped', 'NotSpecified', $null)
                throw $skip
            }
            catch { Complete-CaiTest -Investigate -Summary 'unexpected error' }
        }
        { Test-Skipper } | Should -Throw -ErrorId 'PesterTestSkipped'
        Should -Invoke Add-MtTestResultDetail -Times 0
    }

    It 'still reports ordinary errors as Investigate' {
        Mock Add-MtTestResultDetail {}
        function Test-Failer {
            try { throw 'boom' }
            catch { Complete-CaiTest -Investigate -Summary "failed: $($_.Exception.Message)" }
        }
        { Test-Failer } | Should -Not -Throw
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $Investigate }
    }
}

Describe 'Native framework and ATT&CK mappings' {
    BeforeAll {
        $root = (Resolve-Path "$PSScriptRoot/../native/tests").Path
        $inventory = @(& (Get-Module Maester) {
            param($Path)
            Get-MtNativeTestInventory -Path $Path -Root $Path
        } $root)
    }

    It 'does not claim a control or technique from incomplete evidence for <Id>' -TestCases @(
        @{ Id = 'MP.CAI.Auth-13' }
        @{ Id = 'MP.CAI.Auth-16' }
        @{ Id = 'MP.CAI.Condition-07' }
        @{ Id = 'MP.CAI.Device-08' }
        @{ Id = 'MP.CAI.Evidence-09' }
        @{ Id = 'MP.CAI.Foundation-03' }
        @{ Id = 'MP.CAI.Identity-10' }
        @{ Id = 'MP.CAI.Identity-12' }
    ) {
        param($Id)
        $row = $inventory | Where-Object Id -eq $Id
        @($row.Control).Count | Should -Be 0
        @($row.Mitre) | Should -Be @('None')
    }

    It 'retains the direct migration benchmark and its framework crosswalk' {
        $row = $inventory | Where-Object Id -eq 'MP.CAI.Auth-02'
        $row.Benchmark.Requirement | Should -Be 'MS.AAD.3.4'
        $row.Control | Should -Contain 'nist-800-53-r5:CM-7'
        @($row.Mitre) | Should -Be @('None')
    }

    It 'does not treat emergency method registration as enforced MFA' {
        $row = $inventory | Where-Object Id -eq 'MP.CAI.Emergency-07'
        $row.Control | Should -Contain 'mcsb-v2:PA-5'
        $row.Control | Should -Not -Contain 'mcsb-v2:IM-6'
        @($row.Mitre) | Should -Be @('None')
    }

    It 'does not infer attack prevention from cloud-only emergency access' {
        $row = $inventory | Where-Object Id -eq 'MP.CAI.Emergency-02'
        $row.Control | Should -Contain 'cisa-scuba:MS.AAD.7.3'
        @($row.Mitre) | Should -Be @('None')
    }
}

Describe 'Group membership reads' {
    It 'treats a deleted group as empty and reports it' {
        Mock Read-CaiGraph {
            if ($Uri -like 'groups/gone/*') { throw (New-NotFoundError) }
            [pscustomobject]@{ id = 'u1' }
        }
        $missing = @()
        $members = Read-CaiIdentityMembership -GroupIds @('here', 'gone') -MissingGroupIds ([ref]$missing)
        $members['here'] | Should -Be @('u1')
        @($members['gone']).Count | Should -Be 0
        $missing | Should -Be @('gone')
    }

    It 'does not swallow other failures' {
        Mock Read-CaiGraph { throw 'Forbidden' }
        { Read-CaiIdentityMembership -GroupIds @('g') } | Should -Throw 'Forbidden'
    }
}

Describe 'Sign-in activity timestamps' {
    It 'parses ISO strings independent of the current culture' {
        $previous = [cultureinfo]::CurrentCulture
        try {
            [cultureinfo]::CurrentCulture = [cultureinfo]::GetCultureInfo('nl-NL')
            $user = [pscustomobject]@{ id = 'u'; signInActivity = [pscustomobject]@{ lastSignInDateTime = '2025-04-11T09:27:48Z' } }
            $row = (Get-CaiIdentityActivity -Users @($user)).Rows[0]
            $row.LastSignIn.UtcDateTime | Should -Be ([datetime]::new(2025, 4, 11, 9, 27, 48, [System.DateTimeKind]::Utc))
        }
        finally { [cultureinfo]::CurrentCulture = $previous }
    }
}

Describe 'App protection audience' {
    It 'treats a deleted exclude group as empty and reports it' {
        Mock Read-CaiGraph { throw (New-NotFoundError) }
        $users = @([pscustomobject]@{ id = 'u1'; userType = 'Member' })
        $missing = [System.Collections.Generic.List[string]]::new()
        $set = Get-CaiUserIdSet -TenantUsers $users -IncludeUsers @('All') -ExcludeGroups @('gone') -MissingGroups $missing
        @($set) | Should -Be @('u1')
        $missing | Should -Be @('gone')
    }
    It 'reports uncovered guests apart when guests are excluded' {
        $users = @([pscustomobject]@{ id = 'u1'; userType = 'Member' }, [pscustomobject]@{ id = 'g1'; userType = 'Guest' })
        $policy = [pscustomobject]@{ conditions = [pscustomobject]@{ users = [pscustomobject]@{
            includeUsers = @('All'); excludeGuestsOrExternalUsers = [pscustomobject]@{ guestOrExternalUserTypes = 'b2bCollaborationGuest' } } } }
        $result = Test-CaiAppProtectionAudience -Policy $policy -Protections @() -TenantUsers $users
        @($result.Uncovered) | Should -Be @('u1')
        $result.GuestAmbiguousCount | Should -Be 1
    }
}

Describe 'CAI.LogAnalytics connector' {
    BeforeAll {
        function Get-AzAccessToken { param($ResourceUrl, $ErrorAction) }
        function Get-AzContext { param($ErrorAction) }
        . "$PSScriptRoot/../native/helpers/CaiTarget.ps1"
        . "$PSScriptRoot/../native/connector/Connect-CaiLogAnalytics.ps1"
    }
    BeforeEach {
        $script:tenant = '11111111-1111-1111-1111-111111111111'
        Mock Get-AzContext { [pscustomobject]@{ Environment=@{ Name='AzureCloud' }; Tenant=@{ Id=$script:tenant }; Account=@{ Id='a@b' } } }
        Mock Get-MtConnectionState { [pscustomobject]@{ TenantId=$script:tenant; WorkspaceId='22222222-2222-2222-2222-222222222222'; ExpiresOn=[datetime]'2026-01-01' } }
        Mock Set-MtConnectionState { }
    }
    It 'renews with a new token and stores ExpiresOn as DateTime' {
        $expiry = [datetimeoffset]::UtcNow.AddHours(1)
        Mock Get-AzAccessToken { [pscustomobject]@{ Token='new'; ExpiresOn=$expiry } }
        Update-CaiLogAnalyticsToken
        Should -Invoke Set-MtConnectionState -Times 1 -ParameterFilter {
            $Value.Token -eq 'new' -and $Value.ExpiresOn -is [datetime] -and $Value.WorkspaceId -eq '22222222-2222-2222-2222-222222222222'
        }
    }
    It 'refuses to renew when the Azure tenant changed' {
        $script:tenant = '33333333-3333-3333-3333-333333333333'
        Mock Get-MtConnectionState { [pscustomobject]@{ TenantId='11111111-1111-1111-1111-111111111111'; WorkspaceId='x'; ExpiresOn=[datetime]'2026-01-01' } }
        Mock Get-AzAccessToken { throw 'must not be called' }
        { Update-CaiLogAnalyticsToken } | Should -Throw '*no longer matches*'
    }
    It 'falls back from settings to the connection state for the target' {
        (Get-CaiTarget).TenantId | Should -Be $script:tenant
        (Get-CaiTarget).WorkspaceId | Should -Be '22222222-2222-2222-2222-222222222222'
    }
}
