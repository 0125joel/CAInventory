function Read-CAInvComplianceByPlatform {
    [CmdletBinding()]
    # Receives the compliance policies as Graph returned them, for the raw data of a check.
    param([ref] $Policy)
    Write-CAInvTrace 'helper Read-CAInvComplianceByPlatform'
    $policies = @(Read-CAInvGraph 'deviceManagement/deviceCompliancePolicies?$expand=assignments')
    if ($Policy) { $Policy.Value = $policies }
    $coverage = @{ Windows=$false; iOS=$false; Android=$false; macOS=$false }
    # Not named $policy: that is the [ref] parameter, and PowerShell would wrap every item in it.
    foreach ($item in $policies) {
        $type = [string](Get-CAInvProperty $item '@odata.type' '')
        $name = [string](Get-CAInvProperty $item 'displayName' '')
        if (-not $type) { throw "Compliance policy '$name' has no platform type." }
        $platform = switch -Regex ($type) {
            'windows' { 'Windows'; break }
            'ios' { 'iOS'; break }
            'android|aosp' { 'Android'; break }
            'macos' { 'macOS'; break }
            default { $null }
        }
        if (-not $platform) { throw "Compliance policy '$name' has an unrecognized platform type '$type'." }
        $hasAssignments = if ($item -is [System.Collections.IDictionary]) {
            $item.Contains('assignments') -and $null -ne $item['assignments']
        }
        else {
            $property = $item.PSObject.Properties['assignments']
            $null -ne $property -and $null -ne $property.Value
        }
        if (-not $hasAssignments) { throw 'A compliance policy has no assignments field.' }
        foreach ($assignment in @(Get-CAInvProperty $item 'assignments' @())) {
            $target = [string](Get-CAInvProperty $assignment 'target.@odata.type' '')
            if ($target -eq '#microsoft.graph.exclusionGroupAssignmentTarget') { continue }
            if ($target -notin @('#microsoft.graph.groupAssignmentTarget', '#microsoft.graph.allDevicesAssignmentTarget',
                    '#microsoft.graph.allLicensedUsersAssignmentTarget')) {
                throw "A compliance assignment has missing or unrecognized target type '$target'."
            }
            $coverage[$platform] = $true
        }
    }
    return $coverage
}
