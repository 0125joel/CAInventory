BeforeAll {
    if (-not (Get-Module Maester)) { throw 'Import Maester 3 before running these tests.' }
    . (Join-Path $PSScriptRoot '../native/helpers/Read-CaiGraph.ps1')
    . (Join-Path $PSScriptRoot '../native/helpers/RolloutEngine.ps1')

    function New-TestConfig { Read-CaiConfig -Name 'rollout-waves' }
    function New-TestVerdicts {
        param([hashtable] $Override = @{})
        $verdicts = @{}
        foreach ($id in (Get-CaiRolloutCheckId -Config (New-TestConfig))) {
            $verdicts[$id] = [pscustomobject]@{ CheckId = $id; Status = 'Ready'; Summary = "$id ok" }
        }
        foreach ($key in $Override.Keys) {
            if ($null -eq $Override[$key]) { $verdicts.Remove($key) }
            else { $verdicts[$key] = [pscustomobject]@{ CheckId = $key; Status = $Override[$key]; Summary = "$key is $($Override[$key])" } }
        }
        $verdicts
    }
    function New-TestUser {
        param($Upn, [bool] $Admin, [bool] $PhishingResistant, [bool] $Mfa)
        [pscustomobject]@{ UserPrincipalName = $Upn; IsAdmin = $Admin; PhishingResistant = $PhishingResistant; MfaRegistered = $Mfa }
    }
    function New-TestUsers {
        @(
            (New-TestUser 'zed@x.nl' $true $false $true)
            (New-TestUser 'amy@x.nl' $true $true $true)
            (New-TestUser 'bob@x.nl' $false $false $false)
            (New-TestUser 'zed@x.nl' $true $false $false)
            (New-TestUser 'cat@x.nl' $false $false $true)
        )
    }
    function Get-TestWave($Plan, $Id) { $Plan.Waves | Where-Object Id -eq $Id }
}

Describe 'Rollout engine' {
    It 'RE-1: lists the 22 unique CheckIds of the real config' {
        $ids = @(Get-CaiRolloutCheckId -Config (New-TestConfig))
        $ids.Count | Should -Be 22
        @($ids | Select-Object -Unique).Count | Should -Be 22
        ($ids -join ',') | Should -Be (($ids | Sort-Object) -join ',')
        $ids | Should -Contain 'Emergency-06'
        $ids | Should -Contain 'Condition-06'
    }

    It 'RE-2: all Ready opens all three waves' {
        $plan = Resolve-CaiRolloutPlan -Config (New-TestConfig) -Verdicts (New-TestVerdicts) -Users (New-TestUsers | Where-Object { $_.UserPrincipalName -eq 'amy@x.nl' })
        $plan.Waves.Count | Should -Be 3
        # Emergency-06 is manual by design, so Emergency is OpenPendingManual even when everything is Ready
        (Get-TestWave $plan 'admins').Gate | Should -Be 'Open'
        $plan.Waves | ForEach-Object { $_.Gate | Should -BeIn @('Open', 'OpenPendingManual') }
    }

    It 'RE-3: one Gap in Admins closes Admins, Emergency stays open' {
        $plan = Resolve-CaiRolloutPlan -Config (New-TestConfig) -Verdicts (New-TestVerdicts @{ 'Auth-03' = 'Gap' }) -Users @()
        (Get-TestWave $plan 'admins').Gate | Should -Be 'Closed'
        (Get-TestWave $plan 'emergency').Gate | Should -Not -Be 'Closed'
    }

    It 'RE-4: Not assessed or a missing verdict blocks the gate' {
        $plan = Resolve-CaiRolloutPlan -Config (New-TestConfig) -Verdicts (New-TestVerdicts @{ 'Auth-03' = 'Not assessed' }) -Users @()
        (Get-TestWave $plan 'admins').Gate | Should -Be 'Closed'
        $plan = Resolve-CaiRolloutPlan -Config (New-TestConfig) -Verdicts (New-TestVerdicts @{ 'Auth-03' = $null }) -Users @()
        $cond = (Get-TestWave $plan 'admins').Conditions | Where-Object { $_.Checks.CheckId -contains 'Auth-03' }
        $cond.Status | Should -Be 'Not assessed'
        $cond.Detail | Should -Be 'Not evaluated'
        (Get-TestWave $plan 'admins').Gate | Should -Be 'Closed'
    }

    It 'RE-5: Review required blocks the gate' {
        $plan = Resolve-CaiRolloutPlan -Config (New-TestConfig) -Verdicts (New-TestVerdicts @{ 'Foundation-15' = 'Review required' }) -Users @()
        (Get-TestWave $plan 'admins').Gate | Should -Be 'Closed'
    }

    It 'RE-6: a condition without checkIds is Manual and gives OpenPendingManual' {
        $config = (New-TestConfig | ConvertTo-Json -Depth 50) | ConvertFrom-Json -Depth 50
        $config.waves[1].conditions[3].checkIds = @()
        $plan = Resolve-CaiRolloutPlan -Config $config -Verdicts (New-TestVerdicts) -Users @()
        $admins = Get-TestWave $plan 'admins'
        $cond = $admins.Conditions[3]
        $cond.Manual | Should -BeTrue
        $cond.Status | Should -Be 'Not assessed'
        $admins.Gate | Should -Be 'OpenPendingManual'
    }

    It 'RE-7: Emergency Closed and Admins Open gives OutOfOrder on Admins' {
        $plan = Resolve-CaiRolloutPlan -Config (New-TestConfig) -Verdicts (New-TestVerdicts @{ 'Emergency-01' = 'Gap' }) -Users @()
        (Get-TestWave $plan 'emergency').Gate | Should -Be 'Closed'
        (Get-TestWave $plan 'admins').Gate | Should -Be 'Open'
        (Get-TestWave $plan 'admins').OutOfOrder | Should -BeTrue
        (Get-TestWave $plan 'emergency').OutOfOrder | Should -BeFalse
    }

    It 'RE-8: drilldowns are unique and sorted; an empty list gives 0 and no users' {
        $plan = Resolve-CaiRolloutPlan -Config (New-TestConfig) -Verdicts (New-TestVerdicts) -Users (New-TestUsers)
        $adminCond = (Get-TestWave $plan 'admins').Conditions | Where-Object { $_.Drilldown }
        $adminCond.Drilldown.Key | Should -Be 'adminsWithoutPhishingResistant'
        $adminCond.Drilldown.Title | Should -Be 'admins without a phishing-resistant method'
        @($adminCond.Drilldown.Users) | Should -Be @('zed@x.nl')
        $adminCond.Detail | Should -Be '1 admins without a phishing-resistant method'
        $userCond = (Get-TestWave $plan 'users').Conditions | Where-Object { $_.Drilldown }
        @($userCond.Drilldown.Users) | Should -Be @('bob@x.nl', 'zed@x.nl')

        $clean = @(New-TestUser 'amy@x.nl' $true $true $true)
        $plan = Resolve-CaiRolloutPlan -Config (New-TestConfig) -Verdicts (New-TestVerdicts) -Users $clean
        $adminCond = (Get-TestWave $plan 'admins').Conditions | Where-Object { $_.Drilldown }
        @($adminCond.Drilldown.Users).Count | Should -Be 0
        $adminCond.Detail | Should -Be '0 admins without a phishing-resistant method'
    }

    It 'RE-8b: an unknown userDrilldown key throws' {
        $config = (New-TestConfig | ConvertTo-Json -Depth 50) | ConvertFrom-Json -Depth 50
        $config.waves[1].conditions[1].userDrilldown = 'nope'
        { Resolve-CaiRolloutPlan -Config $config -Verdicts (New-TestVerdicts) -Users @() } | Should -Throw '*nope*'
    }

    It 'RE-9: Users null gives Drilldown.Error and never an empty-list outcome' {
        $plan = Resolve-CaiRolloutPlan -Config (New-TestConfig) -Verdicts (New-TestVerdicts) -Users $null -UsersError 'Forbidden'
        $cond = (Get-TestWave $plan 'users').Conditions | Where-Object { $_.Drilldown }
        $cond.Drilldown.Error | Should -Be 'Forbidden'
        @($cond.Drilldown.Users).Count | Should -Be 0
        $cond.Detail | Should -Not -Match '^0 '
    }

    It 'RE-10: requiresParameter with Not assessed gives the fixed RequiresSetting text' {
        $plan = Resolve-CaiRolloutPlan -Config (New-TestConfig) -Verdicts (New-TestVerdicts @{ 'Emergency-07' = 'Not assessed' }) -Users @()
        $cond = (Get-TestWave $plan 'emergency').Conditions | Where-Object { $_.Checks.CheckId -contains 'Emergency-07' }
        $cond.RequiresSetting | Should -Be 'Set CAInventory.EmergencyAccountUpn or CAInventory.EmergencyAccountId.'
        $ready = Resolve-CaiRolloutPlan -Config (New-TestConfig) -Verdicts (New-TestVerdicts) -Users @()
        ((Get-TestWave $ready 'emergency').Conditions | Where-Object { $_.Checks.CheckId -contains 'Emergency-07' }).RequiresSetting | Should -BeNullOrEmpty
    }

    It 'RE-11 (B6): Emergency-06 Review required is Manual and the wave is OpenPendingManual' {
        $plan = Resolve-CaiRolloutPlan -Config (New-TestConfig) -Verdicts (New-TestVerdicts @{ 'Emergency-06' = 'Review required' }) -Users @()
        $emergency = Get-TestWave $plan 'emergency'
        $cond = $emergency.Conditions | Where-Object { $_.Checks.CheckId -contains 'Emergency-06' }
        $cond.Manual | Should -BeTrue
        $cond.Status | Should -Be 'Not assessed'
        $cond.Detail | Should -Match 'Not measurable from the tenant'
        $cond.Checks[0].TestId | Should -Be 'MP.CAI.Emergency-06'
        $emergency.Gate | Should -Be 'OpenPendingManual'
    }

    It 'RE-12 (B6): a manual check plus a regular Gap check gives Gap' {
        $config = (New-TestConfig | ConvertTo-Json -Depth 50) | ConvertFrom-Json -Depth 50
        $config.waves[0].conditions[4].checkIds = @('Emergency-06', 'Emergency-03')
        $plan = Resolve-CaiRolloutPlan -Config $config -Verdicts (New-TestVerdicts @{ 'Emergency-06' = 'Review required'; 'Emergency-03' = 'Gap' }) -Users @()
        $cond = (Get-TestWave $plan 'emergency').Conditions[4]
        $cond.Status | Should -Be 'Gap'
        $cond.Manual | Should -BeFalse
        @($cond.Checks.CheckId) | Should -Contain 'Emergency-06'
    }

    It 'RE-13 (B7): the drilldown replaces Auth-12 per condition' {
        $users = @(
            (New-TestUser 'amy@x.nl' $true $true $true)
            (New-TestUser 'bob@x.nl' $false $false $false)
        )
        $plan = Resolve-CaiRolloutPlan -Config (New-TestConfig) -Verdicts (New-TestVerdicts @{ 'Auth-12' = 'Review required' }) -Users $users
        $adminCond = (Get-TestWave $plan 'admins').Conditions | Where-Object { $_.Drilldown }
        $adminCond.Status | Should -Be 'Ready'
        $replaced = $adminCond.Checks | Where-Object CheckId -eq 'Auth-12'
        $replaced.Status | Should -Be 'Review required'
        $replaced.StatusReplaced | Should -BeTrue
        $replaced.Note | Should -Be 'Status of this condition comes from the user list'
        $userCond = (Get-TestWave $plan 'users').Conditions | Where-Object { $_.Drilldown }
        $userCond.Status | Should -Be 'Review required'
        (Get-TestWave $plan 'admins').Gate | Should -Be 'Open'
        (Get-TestWave $plan 'users').Gate | Should -Be 'Closed'
    }

    It 'RE-14 (B7): Users null uses the Auth-12 verdict, with Drilldown.Error' {
        $plan = Resolve-CaiRolloutPlan -Config (New-TestConfig) -Verdicts (New-TestVerdicts @{ 'Auth-12' = 'Review required' }) -Users $null -UsersError 'No data'
        $adminCond = (Get-TestWave $plan 'admins').Conditions | Where-Object { $_.Drilldown }
        $adminCond.Status | Should -Be 'Review required'
        $adminCond.Drilldown.Error | Should -Be 'No data'
        ($adminCond.Checks | Where-Object CheckId -eq 'Auth-12').StatusReplaced | Should -BeNullOrEmpty
    }
}
