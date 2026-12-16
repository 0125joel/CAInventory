function Format-CAInvCount {
    <#
    .SYNOPSIS
    Returns "1 policy" or "3 policies": a count with the right noun, so findings never read "1 policies".
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [int] $Count,
        [Parameter(Mandatory)] [string] $Singular,
        [string] $Plural
    )
    if (-not $Plural) {
        # policy -> policies, but day -> days.
        $Plural = if ($Singular -match '[^aeiou]y$') { $Singular.Substring(0, $Singular.Length - 1) + 'ies' } else { $Singular + 's' }
    }
    if ($Count -eq 1) { return "1 $Singular" }
    return "$Count $Plural"
}

function ConvertTo-CAInvMarkdownCell {
    # Tenant data can hold '|', newlines or markdown; escape it so a name cannot break the table.
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()] [object] $Value)
    if ($null -eq $Value) { return '' }
    if ($Value -is [bool]) { return $(if ($Value) { 'Yes' } else { 'No' }) }
    if ($Value -is [System.Collections.IEnumerable] -and $Value -isnot [string]) {
        $Value = (@($Value | ForEach-Object { [string]$_ }) -join ', ')
    }
    $text = ([string]$Value) -replace '\r?\n', ' '
    foreach ($character in '\', '|', '*', '_', '[', ']', '<', '>', '`') {
        $text = $text.Replace($character, '\' + $character)
    }
    return $text.Trim()
}

function ConvertTo-CAInvMarkdownTable {
    <#
    .SYNOPSIS
    Renders objects as a markdown table. The property order of the first row sets the columns.
    .DESCRIPTION
    Shows at most -MaxRows rows and then says how many more there are, so a large tenant does not bury the
    finding. Values are escaped; arrays become a comma-separated list.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowNull()] [object[]] $Rows,
        [int] $MaxRows = 20
    )
    $Rows = @($Rows | Where-Object { $null -ne $_ })
    if ($Rows.Count -eq 0) { return '' }
    $columns = @($Rows[0].PSObject.Properties.Name)
    $lines = [System.Collections.Generic.List[string]]::new()
    $lines.Add('| ' + (@($columns | ForEach-Object { ConvertTo-CAInvMarkdownCell $_ }) -join ' | ') + ' |')
    $lines.Add('|' + (@($columns | ForEach-Object { ' --- ' }) -join '|') + '|')
    foreach ($row in @($Rows | Select-Object -First $MaxRows)) {
        $cells = @(foreach ($column in $columns) { ConvertTo-CAInvMarkdownCell $row.$column })
        $lines.Add('| ' + ($cells -join ' | ') + ' |')
    }
    $text = $lines -join "`n"
    if ($Rows.Count -gt $MaxRows) {
        $text += "`n`n_And $($Rows.Count - $MaxRows) more. The raw data below lists every item._"
    }
    return $text
}

function Resolve-CAInvName {
    <#
    .SYNOPSIS
    Maps directory object ids to readable names: "Display name (upn)" for users, the display name otherwise.
    .DESCRIPTION
    Reads each id with a GET on directoryObjects/{id}; a deleted object is read from directory/deletedItems and
    gets "(deleted)". An id that cannot be read stays the id, so a lookup failure never hides an item.
    Results are cached for the session. Only the first -Max ids are looked up, because a finding shows at most
    that many rows; the rest map to themselves.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [AllowNull()] [string[]] $Id,
        [int] $Max = 20
    )
    if (-not $script:CAInvNameCache) { $script:CAInvNameCache = @{} }
    $names = @{}
    $unique = @($Id | Where-Object { $_ } | Select-Object -Unique)
    $lookup = 0
    foreach ($objectId in $unique) {
        if ($script:CAInvNameCache.ContainsKey($objectId)) { $names[$objectId] = $script:CAInvNameCache[$objectId]; continue }
        if ($lookup -ge $Max -or $objectId -notmatch '^[0-9a-fA-F-]{36}$') { $names[$objectId] = $objectId; continue }
        $lookup++
        $name = $null
        foreach ($path in "directoryObjects/$objectId", "directory/deletedItems/$objectId") {
            try {
                $object = @(Read-CAInvGraph -Uri $path -QueryParameters @{ '$select' = 'id,displayName,userPrincipalName' })[0]
                $display = [string](Get-CAInvProperty -InputObject $object -Path 'displayName' -Default '')
                $upn = [string](Get-CAInvProperty -InputObject $object -Path 'userPrincipalName' -Default '')
                $name = if ($display -and $upn -and $display -ne $upn) { "$display ($upn)" } elseif ($display) { $display } else { $upn }
                if ($name -and $path -like 'directory/deletedItems/*') { $name += ' (deleted)' }
                if ($name) { break }
            }
            catch { Write-Verbose "Name lookup for $objectId on $path failed: $($_.Exception.Message)" }
        }
        if (-not $name) { $name = $objectId }
        $script:CAInvNameCache[$objectId] = $name
        $names[$objectId] = $name
    }
    return $names
}

function Get-CAInvPolicyRow {
    <#
    .SYNOPSIS
    The readable columns of a Conditional Access policy for a finding table: name and state.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param([Parameter(Mandatory)] [AllowNull()] [object] $Policy)
    $state = switch ([string](Get-CAInvProperty -InputObject $Policy -Path 'state' -Default '')) {
        'enabled' { 'On' }
        'enabledForReportingButNotEnforced' { 'Report-only' }
        'disabled' { 'Off' }
        default { [string]$_ }
    }
    if (Get-CAInvProperty -InputObject $Policy -Path 'caiInvPromoted' -Default $false) { $state = 'On (report-only in tenant)' }
    [pscustomobject]@{ Policy = [string](Get-CAInvProperty -InputObject $Policy -Path 'displayName' -Default ''); State = $state }
}
