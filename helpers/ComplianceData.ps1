function Read-CAInvComplianceByPlatform {
    [CmdletBinding()]
    param()
    $policies = @(Read-CAInvGraph 'deviceManagement/deviceCompliancePolicies?$expand=assignments')
    $coverage = @{ Windows=$false; iOS=$false; Android=$false; macOS=$false }
    foreach ($policy in $policies) {
        $type = [string](Get-CAInvProperty $policy '@odata.type' '')
        if (-not $type) { throw 'A compliance policy has no platform type.' }
        $platform = switch -Regex ($type) {
            'windows' { 'Windows'; break }
            'ios' { 'iOS'; break }
            'android' { 'Android'; break }
            'macos' { 'macOS'; break }
            default { $null }
        }
        if (-not $platform) { throw "Unrecognized compliance policy platform type '$type'." }
        $hasAssignments = if ($policy -is [System.Collections.IDictionary]) {
            $policy.Contains('assignments') -and $null -ne $policy['assignments']
        }
        else {
            $property = $policy.PSObject.Properties['assignments']
            $null -ne $property -and $null -ne $property.Value
        }
        if (-not $hasAssignments) { throw 'A compliance policy has no assignments field.' }
        foreach ($assignment in @(Get-CAInvProperty $policy 'assignments' @())) {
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
