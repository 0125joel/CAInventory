function Read-CAInvPolicyPlanRule {
    <#
    .SYNOPSIS
    The rules of the Conditional Access policy plans (preview), each as a policy named 'Plan > Rule'.
    .DESCRIPTION
    A rule is not in the policy list, and every rule that applies has to be met next to the policies (Microsoft Learn).
    Read-CAInvGraph adds these to the policy list, so every check judges a rule as it judges a policy. A cloud without
    plans has no address for them: then there are none. Every other failed read is an error.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param()
    Write-CAInvTrace 'helper Read-CAInvPolicyPlanRule'
    # Without this header Graph returns options that it added later as unknownFutureValue.
    $headers = @{ Prefer = 'include-unknown-enum-members' }
    try { $plans = @(Read-CAInvGraph -Uri 'identity/conditionalAccess/plans' -ApiVersion beta -Headers $headers | Where-Object { $_ }) }
    catch {
        if (-not (Test-CAInvGraphNotFound $_) -and "$($_.Exception.Message) $($_.ErrorDetails.Message)" -notmatch "Resource not found for the segment 'plans'") { throw }
        return
    }
    # What a result and What If have to know about a rule, by its id.
    $known = Get-CAInvRunStore -Name PlanRule
    foreach ($plan in $plans) {
        foreach ($rule in @(Read-CAInvGraph -Uri "identity/conditionalAccess/plans/$($plan.id)/rules" -ApiVersion beta -Headers $headers | Where-Object { $_ })) {
            $policy = ConvertTo-CAInvPlanPolicy -Plan $plan -Rule $rule
            $known[[string]$policy.id] = $policy
            $policy
        }
    }
}

function ConvertTo-CAInvPlanPolicy {
    <#
    .SYNOPSIS
    One rule of a policy plan in the shape of a policy.
    .DESCRIPTION
    The conditions of the plan and of the rule add up, for what they include and for what they leave out (Microsoft Learn,
    policy plans). The state and the controls are those of the rule. A setting that holds one value, such as a device
    filter, and that both set differently, is listed in conditions.planConflict: a setting that this pack does not know,
    so it never counts as protection. A rule has no date; the date of the plan is the earliest moment since which the rule
    can be as it is now.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param([Parameter(Mandatory)] [object] $Plan, [Parameter(Mandatory)] [object] $Rule)
    $conflict = [System.Collections.Generic.List[string]]::new()
    $conditions = Merge-CAInvPlanValue -First (Get-CAInvProperty -InputObject $Plan -Path 'sharedConditions') -Second (Get-CAInvProperty -InputObject $Rule -Path 'conditions') -Path 'conditions' -Conflict $conflict
    if ($null -eq $conditions) { $conditions = [pscustomobject]@{} }
    # A policy always names its client apps; a rule that leaves them out gives an empty list, which means all.
    $clients = @(Get-CAInvProperty -InputObject $conditions -Path 'clientAppTypes' -Default @() | Where-Object { $_ })
    if ($clients.Count -eq 0 -or $clients -contains 'all') { $clients = @('all') }
    $conditions | Add-Member -NotePropertyName clientAppTypes -NotePropertyValue ([object[]]$clients) -Force
    if ($conflict.Count -gt 0) { $conditions | Add-Member -NotePropertyName planConflict -NotePropertyValue ([object[]]$conflict.ToArray()) -Force }
    $policy = [ordered]@{
        id               = [string]$Rule.id
        displayName      = "$($Plan.displayName) > $($Rule.displayName)"
        description      = Get-CAInvProperty -InputObject $Rule -Path 'description'
        state            = Get-CAInvProperty -InputObject $Rule -Path 'state'
        createdDateTime  = $null
        modifiedDateTime = Get-CAInvProperty -InputObject $Plan -Path 'modifiedDateTime'
        conditions       = $conditions
        grantControls    = $null
        sessionControls  = $null
        caiInvPlan       = [string]$Plan.displayName
    }
    # grantControls and sessionControls, and whatever Graph adds next to them, which the pack then does not know.
    $controls = Get-CAInvProperty -InputObject $Rule -Path 'controls'
    if ($controls) {
        foreach ($property in @($controls.PSObject.Properties | Where-Object { $_.Name -notlike '*@odata*' })) { $policy[$property.Name] = $property.Value }
    }
    [pscustomobject]$policy
}

function Merge-CAInvPlanValue {
    # One condition of a plan and of its rule together. Lists add up, objects are merged by property, and of two different
    # single values the one of the plan stays and the path goes into -Conflict.
    [CmdletBinding()]
    param(
        [AllowNull()] [object] $First,
        [AllowNull()] [object] $Second,
        [Parameter(Mandatory)] [string] $Path,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [System.Collections.Generic.List[string]] $Conflict
    )
    if ($null -eq $First -or ($First -is [string] -and -not $First)) { if ($Second -is [array]) { return , $Second } else { return $Second } }
    if ($null -eq $Second -or ($Second -is [string] -and -not $Second)) { if ($First -is [array]) { return , $First } else { return $First } }
    if ($First -is [array] -or $Second -is [array]) {
        $all = @(@($First) + @($Second) | Where-Object { $null -ne $_ } | Select-Object -Unique)
        # None next to anything else says nothing, in what is included or left out. Among the risk levels it is a level.
        if ($all.Count -gt 1 -and $Path -match '\.(include|exclude)\w+$') { $all = @($all | Where-Object { $_ -ne 'None' }) }
        return , [object[]]$all
    }
    if ($Path -match '\.(include|exclude)GuestsOrExternalUsers$') {
        $guest = Merge-CAInvPlanGuest -First $First -Second $Second -Path $Path -Conflict $Conflict
        if ($guest) { return $guest }
    }
    if ($First -is [System.Management.Automation.PSCustomObject] -and $Second -is [System.Management.Automation.PSCustomObject]) {
        $merged = [ordered]@{}
        foreach ($name in @(@($First.PSObject.Properties.Name) + @($Second.PSObject.Properties.Name) | Where-Object { $_ -notlike '*@odata*' } | Select-Object -Unique)) {
            $merged[$name] = Merge-CAInvPlanValue -First $First.$name -Second $Second.$name -Path "$Path.$name" -Conflict $Conflict
        }
        return [pscustomobject]$merged
    }
    # Graph gives these lists as one text with commas.
    if ($Path -match '\.(guestOrExternalUserTypes|transferMethods|insiderRiskLevels|agentIdRiskLevels)$') {
        $all = @("$First,$Second" -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ } | Select-Object -Unique)
        if ($all.Count -gt 1) { $all = @($all | Where-Object { $_ -ne 'none' }) }
        return $all -join ','
    }
    if ($First -ne $Second) { $Conflict.Add($Path) }
    $First
}

function Merge-CAInvPlanGuest {
    # The guests of a plan and of its rule when the two choose tenants differently. Tenants do not limit a local guest
    # (PolicyIdentity.ps1), so only the external types count. One choice can say it when one side names no external type,
    # when both name the same types, when both name the same tenants, or when a side for all organizations names every type
    # of the other one. Otherwise the difference goes into -Conflict and the narrowest tenants stay, so that nobody reads as
    # named who may not be; UnknownSetting.ps1 reads it with all organizations too. Nothing when the merge by property is
    # enough.
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [object] $First,
        [Parameter(Mandatory)] [object] $Second,
        [Parameter(Mandatory)] [string] $Path,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [System.Collections.Generic.List[string]] $Conflict
    )
    $sides = @(foreach ($side in $First, $Second) {
            $types = @("$($side.guestOrExternalUserTypes)" -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ -and $_ -ne 'none' } | Sort-Object -Unique)
            $all = "$($side.externalTenants.membershipKind)" -in 'all', ''
            [pscustomobject]@{
                Types    = $types
                External = @($types | Where-Object { $_ -ne 'internalGuest' })
                Tenants  = $side.externalTenants
                Members  = @(if (-not $all) { $side.externalTenants.members | Where-Object { $_ } | Sort-Object -Unique })
                All      = $all
            }
        })
    $one, $two = $sides
    $types = @($one.Types + $two.Types | Select-Object -Unique) -join ','
    if ($one.External.Count -eq 0) { $tenants = $two.Tenants }
    elseif ($two.External.Count -eq 0) { $tenants = $one.Tenants }
    elseif ($one.All -and $two.All) { return }
    elseif (-not $one.All -and -not $two.All) {
        # One side that holds every type and tenant of the other is the sum.
        if ("$($one.Members)" -eq "$($two.Members)") { $tenants = $one.Tenants }
        elseif (@($one.External | Where-Object { $_ -notin $two.External }).Count -eq 0 -and @($one.Members | Where-Object { $_ -notin $two.Members }).Count -eq 0) { $tenants = $two.Tenants }
        elseif (@($two.External | Where-Object { $_ -notin $one.External }).Count -eq 0 -and @($two.Members | Where-Object { $_ -notin $one.Members }).Count -eq 0) { $tenants = $one.Tenants }
        else {
            $tenants = $one.Tenants | Select-Object *
            if ("$($one.External)" -eq "$($two.External)") { $tenants.members = [object[]]@($one.Members + $two.Members | Select-Object -Unique) }
            else {
                $tenants.members = [object[]]@($one.Members | Where-Object { $_ -in $two.Members })
                $Conflict.Add("$Path.externalTenants")
            }
        }
    }
    else {
        $wide, $narrow = if ($one.All) { $one, $two } else { $two, $one }
        if (@($narrow.External | Where-Object { $_ -notin $wide.External }).Count -eq 0) { $tenants = $wide.Tenants }
        else {
            $tenants = $narrow.Tenants
            $Conflict.Add("$Path.externalTenants")
        }
    }
    [pscustomobject]@{ guestOrExternalUserTypes = $types; externalTenants = $tenants }
}
