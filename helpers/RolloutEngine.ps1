function Get-CAInvRolloutEngineRule {
    [CmdletBinding()]
    param()
    [pscustomobject]@{
        # Emergency-06 is a manual procedure and Investigate until a person confirms it; it must not keep the Emergency wave closed (B6).
        ManualByDesign   = @('Emergency-06')
        # Auth-12 judges the administrators, so for registration the user list decides (B7). For the administrators Auth-12
        # itself decides: it also knows guest administrators and administrators without a registration row.
        DrilldownReplaces = @{ notMfaRegistered = 'Auth-12' }
        DrilldownTitle   = @{
            adminsWithoutPhishingResistant = 'admins without a phishing-resistant method'
            notMfaRegistered               = 'users not MFA registered'
        }
        # Nothing to judge (V7) is not a fault and does not block a wave: it ranks with Ready.
        Rank             = @{ 'Gap' = 0; 'Review required' = 1; 'Not assessed' = 2; 'Nothing to judge' = 3; 'Ready' = 3 }
        RequiresSetting  = 'Set CAInventory.EmergencyAccountUpn or CAInventory.EmergencyAccountId.'
        ManualNote       = 'Not measurable from the tenant. Confirm it yourself before this wave opens; it does not block the gate on its own.'
        InventoryNote    = 'This check lists the facts and gives no verdict. Confirm it yourself before this wave opens; it does not block the gate on its own.'
        InventoryMark    = 'Inventory: facts only, no verdict'
        ReplacedNote     = 'Status of this condition comes from the user list'
    }
}

function Get-CAInvRolloutCheckId {
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Config)

    $ids = [System.Collections.Generic.List[string]]::new()
    $conditions = @()
    foreach ($wave in @($Config.waves)) { $conditions += @($wave.conditions) }
    if ($Config.nonSequentialConditions) { $conditions += @($Config.nonSequentialConditions.conditions) }
    foreach ($condition in $conditions) {
        foreach ($id in @($condition.checkIds)) { if ($id) { $ids.Add([string]$id) } }
    }
    return @($ids | Sort-Object -Unique)
}

function Get-CAInvRolloutDrilldown {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [string] $Key,
        [AllowNull()] [object[]] $Users,
        [string] $UsersError
    )

    $rule = Get-CAInvRolloutEngineRule
    if (-not $rule.DrilldownTitle.ContainsKey($Key)) {
        throw "Unknown userDrilldown key '$Key' in rollout-waves.json."
    }
    $title = $rule.DrilldownTitle[$Key]
    if ($null -eq $Users) {
        return [pscustomobject]@{ Key = $Key; Title = $title; Users = [string[]]@(); Error = $UsersError; Unknown = 0; UnknownNote = '' }
    }
    if ($Key -eq 'adminsWithoutPhishingResistant') {
        $proven = @($Users | Where-Object { $_.IsAdmin -and $false -eq $_.PhishingResistant })
        $notEstablished = @($Users | Where-Object { $_.IsAdmin -and $null -eq $_.PhishingResistant })
        # Without a proven gap, an administrator whose method is not established leaves the verdict to Auth-12 (as an unread user list does).
        if ($proven.Count -eq 0 -and $notEstablished.Count -gt 0) {
            return [pscustomobject]@{ Key = $Key; Title = $title; Users = [string[]]@(); Error = "The phishing-resistant method of $(Format-CAInvCount $notEstablished.Count 'administrator') could not be established."; Unknown = 0; UnknownNote = '' }
        }
    }
    $matched = switch ($Key) {
        'adminsWithoutPhishingResistant' { @($Users | Where-Object { $_.IsAdmin -and $false -eq $_.PhishingResistant }) }
        # A user whose external MFA could not be read is unknown: not a gap, and not registered either (E31).
        'notMfaRegistered' { @($Users | Where-Object { -not $_.MfaRegistered -and -not $_.IsGuest -and -not $_.NoRegistrationRow -and -not $_.ExternalMfaUnknown }) }
    }
    $unknown = @()
    $note = ''
    if ($Key -eq 'notMfaRegistered') {
        $unknown = @($Users | Where-Object { -not $_.MfaRegistered -and -not $_.IsGuest -and -not $_.NoRegistrationRow -and $_.ExternalMfaUnknown })
        if ($unknown.Count -gt 0) {
            $reason = [string]($unknown | Select-Object -First 1).ExternalMfaUnknown
            $note = "$(Format-CAInvCount $unknown.Count 'user') could not be checked for external MFA: $reason"
        }
    }
    $upns = [string[]]@($matched | ForEach-Object { if ($_.UserPrincipalName) { $_.UserPrincipalName } else { $_.Id } } | Where-Object { $_ } | Sort-Object -Unique)
    return [pscustomobject]@{ Key = $Key; Title = $title; Users = $upns; Error = $null; Unknown = $unknown.Count; UnknownNote = $note }
}

function Get-CAInvConditionStatus {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] $Condition,
        [Parameter(Mandatory)] [hashtable] $Verdicts,
        [AllowNull()] [object[]] $Users,
        [string] $UsersError
    )

    $rule = Get-CAInvRolloutEngineRule
    $checkIds = @($Condition.checkIds | Where-Object { $_ })
    $drilldown = $null
    $drilldownKey = $Condition.userDrilldown
    if ($drilldownKey) { $drilldown = Get-CAInvRolloutDrilldown -Key $drilldownKey -Users $Users -UsersError $UsersError }
    $replaced = if ($drilldown -and $null -eq $drilldown.Error) { $rule.DrilldownReplaces[$drilldownKey] } else { $null }

    $checks = foreach ($id in $checkIds) {
        $verdict = $Verdicts[$id]
        $status = if ($verdict) { [string]$verdict.Status } else { 'Not assessed' }
        $summary = if ($verdict) { [string]$verdict.Summary } else { 'Not evaluated' }
        $check = [ordered]@{ CheckId = $id; TestId = "MP.CA.Inv.$id"; Status = $status; Summary = $summary }
        if ($id -eq $replaced) {
            $check.StatusReplaced = $true
            $check.Note = $rule.ReplacedNote
        }
        elseif ($verdict -and $verdict.Inventory) {
            $check.Inventory = $true
            $check.Note = $rule.InventoryMark
        }
        [pscustomobject]$check
    }
    $checks = @($checks)

    # A manual check counts once a person confirmed it: then it is Ready, and otherwise it waits for that person.
    $contributors = @($checks | Where-Object { ($_.CheckId -notin $rule.ManualByDesign -or $_.Status -eq 'Ready') -and $_.CheckId -ne $replaced -and -not $_.Inventory } |
            ForEach-Object { [pscustomobject]@{ Status = $_.Status; Summary = $_.Summary } })
    if ($drilldown -and $null -eq $drilldown.Error) {
        $count = @($drilldown.Users).Count
        # An empty list proves nothing when the check decides; a listed user always counts.
        if ($replaced -or $count -gt 0) {
            $contributors += [pscustomobject]@{
                Status  = if ($count -eq 0) { 'Ready' } else { 'Review required' }
                Summary = "$count $($drilldown.Title)"
            }
        }
    }
    # Unknown users (E31) are never Ready. They rank with Not assessed, so a proven gap or a Review required still wins.
    if ($drilldown -and $drilldown.Unknown -gt 0) {
        $contributors += [pscustomobject]@{ Status = 'Not assessed'; Summary = $drilldown.UnknownNote }
    }

    $manual = $false
    $manualNote = $null
    if ($contributors.Count -eq 0) {
        $manual = $true
        $status = 'Not assessed'
        $observation = @($checks | ForEach-Object { $_.Summary } | Where-Object { $_ }) -join ' '
        $manualNote = if (@($checks | Where-Object { $_.Inventory }).Count -gt 0) { $rule.InventoryNote } else { $rule.ManualNote }
        $detail = (@($observation, $manualNote) | Where-Object { $_ }) -join ' '
    }
    else {
        $worst = $contributors | Sort-Object { $rule.Rank[$_.Status] } | Select-Object -First 1
        $status = $worst.Status
        $detail = $worst.Summary
    }

    $requiresSetting = $null
    if ($Condition.requiresParameter -and $status -eq 'Not assessed') { $requiresSetting = $rule.RequiresSetting }

    [pscustomobject]@{
        Label           = [string]$Condition.label
        Why             = [string]$Condition.why
        Status          = $status
        Manual          = $manual
        ManualNote      = $manualNote
        Detail          = $detail
        Checks          = $checks
        RequiresSetting = $requiresSetting
        Drilldown       = $drilldown
    }
}

function Get-CAInvWaveGate {
    [CmdletBinding()]
    param([Parameter(Mandatory)] [object[]] $Conditions)

    if (@($Conditions | Where-Object { $_.Status -notin @('Ready', 'Nothing to judge') -and -not $_.Manual }).Count -gt 0) { return 'Closed' }
    if (@($Conditions | Where-Object { $_.Manual }).Count -gt 0) { return 'OpenPendingManual' }
    return 'Open'
}

function Resolve-CAInvRolloutPlan {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] $Config,
        [Parameter(Mandatory)] [hashtable] $Verdicts,
        [AllowNull()] [object[]] $Users,
        [string] $UsersError
    )
    Write-CAInvTrace 'helper Resolve-CAInvRolloutPlan'

    $waves = foreach ($wave in @($Config.waves | Sort-Object { [int]$_.order })) {
        $conditions = @(foreach ($condition in @($wave.conditions)) {
                Get-CAInvConditionStatus -Condition $condition -Verdicts $Verdicts -Users $Users -UsersError $UsersError
            })
        [pscustomobject]@{
            Id         = [string]$wave.id
            Order      = [int]$wave.order
            Name       = [string]$wave.name
            Intro      = [string]$wave.intro
            Gate       = Get-CAInvWaveGate -Conditions $conditions
            OutOfOrder = $false
            Conditions = $conditions
        }
    }
    $waves = @($waves)
    foreach ($wave in $waves) {
        if ($wave.Gate -ne 'Closed' -and @($waves | Where-Object { $_.Order -lt $wave.Order -and $_.Gate -eq 'Closed' }).Count -gt 0) {
            $wave.OutOfOrder = $true
        }
    }

    $nonSequential = $Config.nonSequentialConditions
    [pscustomobject]@{
        Waves         = $waves
        NonSequential = [pscustomobject]@{
            Name       = [string]$nonSequential.name
            Intro      = [string]$nonSequential.intro
            Conditions = @(foreach ($condition in @($nonSequential.conditions)) {
                    Get-CAInvConditionStatus -Condition $condition -Verdicts $Verdicts -Users $Users -UsersError $UsersError
                })
        }
    }
}
