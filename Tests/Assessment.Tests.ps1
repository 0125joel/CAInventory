BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '../CAInventory/CAInventory.psd1') -Force
}

Describe 'Assessment contract and Maester conversion' {
    BeforeEach {
        InModuleScope CAInventory {
            $script:CAInvContext = [pscustomobject]@{
                RunId                 = '11111111-1111-1111-1111-111111111111'
                TenantId              = '22222222-2222-2222-2222-222222222222'
                CollectedAt           = '2026-01-01T00:00:00+00:00'
                LayersRun             = @('0', '2', '4')
                EffectiveLookbackDays = 30
                Config                = Get-CAInvConfig
                Records               = [System.Collections.Generic.List[object]]::new()
            }
            Mock Write-CAInvLog {}
            Mock Get-CAInvGoLiveStatus {
                [pscustomobject]@{
                    Ready = $false
                    Reasons = @('Two High gap records.')
                    HighGapCount = 2
                    AllConditionsMeasured = $false
                    Unmeasured = @([pscustomobject]@{ Key = 'wave-1'; Label = 'Manual condition' })
                }
            }
            New-CAInvRecord -Domain 'test' -CheckId 'Foundation-02' -Status Ready | Out-Null
            New-CAInvRecord -Domain 'test' -CheckId 'Device-05' -Status Ready | Out-Null
            New-CAInvRecord -Domain 'test' -CheckId 'Auth-13' -Status Ready | Out-Null
        }
    }

    It 'preserves all records, selected layers and the full existing gate in a JSON round trip' {
        InModuleScope CAInventory {
            New-CAInvRecord -Domain 'test' -CheckId 'Auth-13' -Status Gap -ObjectId 'user-1' | Out-Null
            New-CAInvRecord -Domain 'test' -CheckId 'Auth-13' -Status Gap -ObjectId 'user-2' | Out-Null
            $assessment = New-CAInvAssessmentResult
            $copy = $assessment | ConvertTo-Json -Depth 50 | ConvertFrom-Json -Depth 50
            $copy.Records.Count | Should -Be 5
            $copy.Checks.Count | Should -Be $script:CAInvContext.Config.CheckIds.checks.Count
            $copy.LayersRun | Should -Be @('0', '2', '4')
            $copy.GoLive.HighGapCount | Should -Be 2
            $copy.GoLive.AllConditionsMeasured | Should -BeFalse
            $copy.GoLive.Unmeasured[0].Key | Should -Be 'wave-1'
            $copy.ConfigHash | Should -Match '^[a-f0-9]{64}$'
            Should -Invoke Get-CAInvGoLiveStatus -Times 1 -Exactly -ParameterFilter { $Records.Count -eq 5 }
            $result = @(ConvertTo-CAInvMaesterResult -Assessment $copy -TenantId $copy.TenantId -CheckId Auth-13)
            $result[0].Data.Result | Should -Be 'Failed'
            $result[0].Data.Records.Count | Should -Be 3
            $result[0].Id | Should -Be 'Auth-13'
        }
    }

    It 'uses catalog severity for readiness and keeps collection-only inventory informational' {
        InModuleScope CAInventory {
            $assessment = New-CAInvAssessmentResult
            $result = @(ConvertTo-CAInvMaesterResult -Assessment $assessment -TenantId $assessment.TenantId)
            $inventory = $result | Where-Object Id -EQ Foundation-02
            $device = $result | Where-Object Id -EQ Device-05
            $inventory.Fields.Semantics | Should -Be Inventory
            $inventory.Severity | Should -Be Info
            $inventory.Data.ReasonCode | Should -Be InventoryCollected
            $device.Data.Result | Should -Be Passed
            $device.Severity | Should -Be (($assessment.Checks | Where-Object CheckId -EQ Device-05).DefaultSeverity)
            $device.Data.Records[0].Severity | Should -Be Info
        }
    }

    It 'does not pass a Ready aggregate when another source record was not assessed' {
        InModuleScope CAInventory {
            New-CAInvRecord -Domain 'test' -CheckId Auth-13 -Status 'Not assessed' -NotAssessedReason 'Registration read failed.' | Out-Null
            $assessment = New-CAInvAssessmentResult
            $result = @(ConvertTo-CAInvMaesterResult -Assessment $assessment -TenantId $assessment.TenantId -CheckId Auth-13)
            $result[0].Data.Result | Should -Be Skipped
            $result[0].Data.Reason | Should -Be 'Registration read failed.'
        }
    }

    It 'maps review to Investigate without discarding the Ready source record' {
        InModuleScope CAInventory {
            New-CAInvRecord -Domain 'test' -CheckId Auth-13 -Status 'Review required' | Out-Null
            $assessment = New-CAInvAssessmentResult
            $result = @(ConvertTo-CAInvMaesterResult -Assessment $assessment -TenantId $assessment.TenantId -CheckId Auth-13)
            $result[0].Data.Result | Should -Be Investigate
            $result[0].Data.Records.Count | Should -Be 2
        }
    }

    It 'distinguishes an empty selected check from an unselected layer and never passes either' {
        InModuleScope CAInventory {
            $script:CAInvContext.Records.Clear()
            $script:CAInvContext.LayersRun = @('0')
            $assessment = New-CAInvAssessmentResult
            $result = @(ConvertTo-CAInvMaesterResult -Assessment $assessment -TenantId $assessment.TenantId)
            ($result | Where-Object Id -EQ Foundation-02).Data.ReasonCode | Should -Be NoRecords
            ($result | Where-Object Id -EQ Device-05).Data.ReasonCode | Should -Be LayerNotSelected
            @($result | Where-Object { $_.Data.Result -ne 'Skipped' }).Count | Should -Be 0
        }
    }

    It 'records cross-layer output as present even when its catalog layer was not selected' {
        InModuleScope CAInventory {
            $script:CAInvContext.LayersRun = @('0')
            $assessment = New-CAInvAssessmentResult
            ($assessment.Checks | Where-Object CheckId -EQ Device-05).Coverage | Should -Be RecordsPresent
        }
    }

    It 'converts every catalog check and preserves inventory, manual and readiness semantics' {
        InModuleScope CAInventory {
            $script:CAInvContext.Records.Clear()
            $script:CAInvContext.LayersRun = @('0', '1', '2', '3', '4', '5', '6', '7')
            foreach ($check in $script:CAInvContext.Config.CheckIds.checks) {
                New-CAInvRecord -Domain 'test' -CheckId $check.checkId -Status Ready | Out-Null
            }
            $assessment = New-CAInvAssessmentResult
            $copy = $assessment | ConvertTo-Json -Depth 50 | ConvertFrom-Json -Depth 50
            $results = @(ConvertTo-CAInvMaesterResult -Assessment $copy -TenantId $copy.TenantId)
            $results.Count | Should -Be $script:CAInvContext.Config.CheckIds.checks.Count
            @($results.Id | Select-Object -Unique).Count | Should -Be $results.Count
            @($results.Id | Where-Object { $_ -notmatch '^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$' }).Count | Should -Be 0
            foreach ($result in $results) {
                $result.Data.Records.Count | Should -Be 1
                if ($result.Fields.Semantics -eq 'ManualReview') {
                    $result.Data.Result | Should -Be Investigate
                    $result.Data.ReasonCode | Should -Be ManualVerificationRequired
                }
                else {
                    $result.Data.Result | Should -Be Passed
                }
                if ($result.Fields.Semantics -eq 'Inventory') { $result.Severity | Should -Be Info }
            }
            ($results | Where-Object Id -EQ Condition-07).Data.Reason | Should -Match 'blocking grants'
            ($results | Where-Object Id -EQ Device-10).Data.Reason | Should -Match 'heartbeat'
            ($results | Where-Object Id -EQ Device-06).Data.Reason | Should -Match '30 days'
            ($results | Where-Object Id -EQ Govern-05).Fields.Semantics | Should -Be ModuleIntegrity
        }
    }

    It 'retains a Gap and an unassessed record together without turning partial coverage into a pass' {
        InModuleScope CAInventory {
            New-CAInvRecord -Domain 'test' -CheckId Device-09 -Status Gap | Out-Null
            New-CAInvRecord -Domain 'test' -CheckId Device-09 -Status 'Not assessed' -NotAssessedReason 'Android policy read failed.' | Out-Null
            $assessment = New-CAInvAssessmentResult
            $result = @(ConvertTo-CAInvMaesterResult -Assessment $assessment -TenantId $assessment.TenantId -CheckId Device-09)
            $result[0].Data.Result | Should -Be Failed
            $result[0].Data.HasUnassessedRecords | Should -BeTrue
            $result[0].Data.Records.Count | Should -Be 2
            $result[0].Data.Records[1].NotAssessedReason | Should -Be 'Android policy read failed.'
        }
    }

    It 'rejects a newly added catalog check until its semantics are explicitly mapped' {
        InModuleScope CAInventory {
            $script:CAInvContext.Config.CheckIds.checks += [pscustomobject]@{
                checkId = 'Future-01'; layer = 0; title = 'New check'; defaultSeverity = 'High'
            }
            { New-CAInvAssessmentResult } | Should -Throw '*Missing Maester semantics*'
        }
    }

    It 'supports an explicit subset without accepting unknown check IDs' {
        $assessment = InModuleScope CAInventory { New-CAInvAssessmentResult }
        $result = @(ConvertTo-CAInvMaesterResult -Assessment $assessment -TenantId $assessment.TenantId -CheckId Device-05)
        $result.Count | Should -Be 1
        $result[0].Id | Should -Be Device-05
        { ConvertTo-CAInvMaesterResult -Assessment $assessment -TenantId $assessment.TenantId -CheckId 'Future-01' } |
            Should -Throw
    }

    It 'rejects malformed or inconsistent imports: <Case>' -ForEach @(
        @{ Case = 'unknown status'; Change = { param($a) $a.Records[0].Status = 'Unknown' } }
        @{ Case = 'mixed tenant'; Change = { param($a) $a.Records[0].TenantId = 'another-tenant' } }
        @{ Case = 'mixed collection time'; Change = { param($a) $a.Records[0].CollectedAt = '2025-01-01T00:00:00Z' } }
        @{ Case = 'schema version'; Change = { param($a) $a.SchemaVersion = 2 } }
        @{ Case = 'mapping version'; Change = { param($a) $a.MaesterMappingVersion = 2 } }
        @{ Case = 'unfinished run'; Change = { param($a) $a.RunCompleted = $false } }
        @{ Case = 'catalog mismatch'; Change = { param($a) ($a.Checks | Where-Object CheckId -EQ Foundation-02).Title = 'Changed definition' } }
        @{ Case = 'semantics mismatch'; Change = { param($a) ($a.Checks | Where-Object CheckId -EQ Govern-02).Semantics = 'Readiness' } }
        @{ Case = 'record count mismatch'; Change = { param($a) ($a.Checks | Where-Object CheckId -EQ Device-05).RecordCount = 20 } }
        @{ Case = 'missing not-assessed reason'; Change = { param($a) $a.Records[0].Status = 'Not assessed'; $a.Records[0].NotAssessedReason = '' } }
    ) {
        $assessment = InModuleScope CAInventory { New-CAInvAssessmentResult }
        & $Change $assessment
        { ConvertTo-CAInvMaesterResult -Assessment $assessment -TenantId $assessment.TenantId } | Should -Throw
    }

    It 'rejects the wrong expected tenant' {
        $assessment = InModuleScope CAInventory { New-CAInvAssessmentResult }
        { ConvertTo-CAInvMaesterResult -Assessment $assessment -TenantId 'another-tenant' } | Should -Throw
    }
}
