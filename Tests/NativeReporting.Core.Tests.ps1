BeforeAll {
    if (-not (Get-Module Maester)) { throw 'Import Maester 3 before running these tests.' }
    . (Join-Path $PSScriptRoot '../native/helpers/Read-CaiGraph.ps1')
    . (Join-Path $PSScriptRoot '../native/helpers/Complete-CaiTest.ps1')
    . (Join-Path $PSScriptRoot '../native/helpers/CaiTarget.ps1')
    . (Join-Path $PSScriptRoot '../native/helpers/Read-CaiLogAnalytics.ps1')

    function Test-MpCaiFake01 { try { return Complete-CaiTest -Passed $true -Summary 'all good' } catch { Complete-CaiTest -Investigate -Summary "x: $($_.Exception.Message)" } }
    function Test-MpCaiFake02 { try { Complete-CaiTest -Passed $false -Summary 'a gap' } catch { Complete-CaiTest -Investigate -Summary 'x' } }
    function Test-MpCaiFake03 { try { throw 'boom' } catch { Complete-CaiTest -Investigate -Summary "review: $($_.Exception.Message)" } }
    function Test-MpCaiFake04 { try { return Complete-CaiTest -Skipped -Summary 'not applicable' } catch { Complete-CaiTest -Investigate -Summary "caught: $($_.Exception.Message)" } }
    function Test-MpCaiFake05 { throw 'raw failure' }
}

Describe 'Capture mode in Complete-CaiTest' {
    BeforeEach {
        Mock Add-MtTestResultDetail {}
        # The real dispatcher is static; route the fake check IDs to the fake test functions here.
        Mock Invoke-CaiRolloutCheck {
            $name = 'Test-MpCai' + ($CheckId -replace '-', '')
            if (-not (Get-Command $name -ErrorAction Ignore)) {
                throw [System.Management.Automation.ErrorRecord]::new([System.Exception]::new('none'), 'CaiNoCheckFunction', 'ObjectNotFound', $null)
            }
            & $name
        }
        $script:CaiCapture = $null
    }

    It 'CAP-1 maps a passed verdict to Ready without writing a Maester result' {
        $v = Invoke-CaiCheckVerdict -CheckId 'Fake-01'
        $v.Status | Should -Be 'Ready'
        $v.Summary | Should -Be 'all good'
        Should -Invoke Add-MtTestResultDetail -Times 0
    }

    It 'CAP-2 maps a failed verdict to Gap' {
        (Invoke-CaiCheckVerdict -CheckId 'Fake-02').Status | Should -Be 'Gap'
    }

    It 'CAP-3 maps Investigate to Review required' {
        $v = Invoke-CaiCheckVerdict -CheckId 'Fake-03'
        $v.Status | Should -Be 'Review required'
        $v.Summary | Should -Be 'review: boom'
    }

    It 'CAP-4 keeps a skip inside try/catch a skip' {
        $v = Invoke-CaiCheckVerdict -CheckId 'Fake-04'
        $v.Status | Should -Be 'Not assessed'
        $v.Summary | Should -Be 'not applicable'
        Should -Invoke Add-MtTestResultDetail -Times 0
    }

    It 'CAP-5 reports an uncaught error as Not assessed' {
        $v = Invoke-CaiCheckVerdict -CheckId 'Fake-05'
        $v.Status | Should -Be 'Not assessed'
        $v.Summary | Should -BeLike 'Evaluation error: raw failure*'
    }

    It 'CAP-6 clears capture state, also after an error, so normal results are written again' {
        $null = Invoke-CaiCheckVerdict -CheckId 'Fake-05'
        $script:CaiCapture | Should -BeNullOrEmpty
        Complete-CaiTest -Passed $true -Summary 'normal' | Should -BeTrue
        Should -Invoke Add-MtTestResultDetail -Times 1
    }

    It 'CAP-7 treats an unknown check as Not assessed and rejects a malformed ID' {
        (Invoke-CaiCheckVerdict -CheckId 'Nothing-99').Status | Should -Be 'Not assessed'
        { Invoke-CaiCheckVerdict -CheckId 'MP.CAI.Auth-01' } | Should -Throw
    }

    It 'CAP-8 uses -SkipReason as the skip reason and the summary as the result' {
        Mock Add-MtTestResultDetail { throw [System.Management.Automation.ErrorRecord]::new([System.Exception]::new('skip'), 'MtSkip', 'NotSpecified', $null) }
        { Complete-CaiTest -Skipped -SkipReason 'short' -Summary 'long text' } | Should -Throw
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $SkippedCustomReason -eq 'short' -and $Result -like '*long text*' }
        { Complete-CaiTest -Skipped -Summary 'only summary' } | Should -Throw
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $SkippedCustomReason -eq 'only summary' -and $Result -eq 'only summary' }
    }
}

Describe 'Static rollout check dispatch' {
    It 'CAP-9 covers exactly the rollout CheckIds and calls functions that exist in native/tests' {
        . (Join-Path $PSScriptRoot '../native/helpers/RolloutEngine.ps1')
        $config = Get-Content (Join-Path $PSScriptRoot '../native/config/rollout-waves.json') -Raw | ConvertFrom-Json
        $ast = (Get-Command Invoke-CaiRolloutCheck).ScriptBlock.Ast
        $switch = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.SwitchStatementAst] }, $true)
        $map = @{}
        foreach ($clause in $switch.Clauses) { $map[$clause.Item1.Value] = $clause.Item2.Extent.Text.Trim('{', '}', ' ') }
        @($map.Keys | Sort-Object) | Should -Be @(Get-CaiRolloutCheckId -Config $config)
        $defined = @(Get-ChildItem (Join-Path $PSScriptRoot '../native/tests') -Filter 'Test.MP.CAI.*.ps1' | ForEach-Object {
            [System.Management.Automation.Language.Parser]::ParseFile($_.FullName, [ref]$null, [ref]$null).FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $false).Name
        })
        foreach ($id in $map.Keys) { $defined | Should -Contain $map[$id] -Because $id }
    }
}

Describe 'Read cache during the report test' {
    BeforeEach {
        $script:CaiReadCache = $null
        $script:calls = 0
        Mock Get-CaiTarget { [pscustomobject]@{ TenantId = ''; WorkspaceId = '' } }
        Mock Invoke-MtGraphRequest { $script:calls++; [pscustomobject]@{ id = "r$script:calls" } }
    }
    AfterEach { $script:CaiReadCache = $null }

    It 'R-CACHE-1 sends every request when no cache is set' {
        $null = Read-CaiGraph -Uri 'users'
        $null = Read-CaiGraph -Uri 'users'
        $script:calls | Should -Be 2
    }

    It 'R-CACHE-2 serves the same request from the cache and keys on the filter' {
        $script:CaiReadCache = @{}
        $a = @(Read-CaiGraph -Uri 'users' -Filter "userType eq 'Member'")
        $b = @(Read-CaiGraph -Uri 'users' -Filter "userType eq 'Member'")
        $script:calls | Should -Be 1
        $b[0].id | Should -Be $a[0].id
        $null = Read-CaiGraph -Uri 'users' -Filter "userType eq 'Guest'"
        $script:calls | Should -Be 2
        $null = Read-CaiGraph -Uri 'users' -QueryParameters @{ '$select' = 'id' }
        $null = Read-CaiGraph -Uri 'users' -QueryParameters @{ '$select' = 'id' }
        $script:calls | Should -Be 3
    }

    It 'R-CACHE-3 still refuses a tenant mismatch with a filled cache' {
        $script:CaiReadCache = @{}
        $null = Read-CaiGraph -Uri 'users'
        Mock Get-CaiTarget { [pscustomobject]@{ TenantId = '11111111-1111-1111-1111-111111111111'; WorkspaceId = '' } }
        Mock Get-MgContext { [pscustomobject]@{ TenantId = '22222222-2222-2222-2222-222222222222' } }
        { Read-CaiGraph -Uri 'users' } | Should -Throw '*does not match*'
    }

    It 'R-CACHE-4 caches Log Analytics per workspace and query' {
        function Test-CaiLogAnalyticsConnection { $false }
        Mock Test-CaiLogAnalyticsConnection { $true }
        Mock Get-MtConnectionState { [pscustomobject]@{ Token = 't'; WorkspaceId = 'w1' } }
        Mock Invoke-RestMethod { $script:calls++; [pscustomobject]@{ tables = @([pscustomobject]@{ columns = @([pscustomobject]@{ name = 'N' }); rows = @(, @(1)) }) } }
        $script:CaiReadCache = @{}
        $null = Read-CaiLogAnalytics -Query 'q'
        $r = @(Read-CaiLogAnalytics -Query 'q')
        $script:calls | Should -Be 1
        $r[0].N | Should -Be 1
    }
}
