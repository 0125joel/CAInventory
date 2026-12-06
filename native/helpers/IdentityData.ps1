function Read-CaiIdentityUser {
    [CmdletBinding()]
    param()
    Read-CaiGraph -Uri 'users?$select=id,userPrincipalName,displayName,userType,accountEnabled,onPremisesSyncEnabled,signInActivity' -ApiVersion v1.0
}

function Read-CaiIdentityRole {
    [CmdletBinding()]
    param([switch] $IncludeEligible)
    $definitions = @{}
    foreach ($definition in @(Read-CaiGraph -Uri 'roleManagement/directory/roleDefinitions?$select=id,displayName,templateId' -ApiVersion v1.0)) {
        $definitions[[string]$definition.id] = $definition
    }
    $instances = @(Read-CaiGraph -Uri 'roleManagement/directory/roleAssignmentScheduleInstances?$expand=principal' -ApiVersion v1.0)
    if ($IncludeEligible) {
        foreach ($instance in @(Read-CaiGraph -Uri 'roleManagement/directory/roleEligibilityScheduleInstances?$expand=principal' -ApiVersion v1.0)) {
            $instances += [pscustomobject]@{
                principal = $instance.principal
                principalId = $instance.principalId
                roleDefinitionId = $instance.roleDefinitionId
                assignmentType = 'Eligible'
                endDateTime = $instance.endDateTime
            }
        }
    }
    foreach ($instance in $instances) {
        $definition = $definitions[[string]$instance.roleDefinitionId]
        if (-not $definition) { throw "Role definition $($instance.roleDefinitionId) could not be resolved." }
        $principal = Get-CaiProperty -InputObject $instance -Path 'principal' -Default $null
        [pscustomobject]@{
            principalId = Get-CaiProperty -InputObject $principal -Path 'id' -Default $instance.principalId
            principalType = Get-CaiProperty -InputObject $principal -Path '@odata.type' -Default ''
            principalName = Get-CaiProperty -InputObject $principal -Path 'displayName' -Default ''
            roleName = $definition.displayName
            roleTemplate = $definition.templateId
            assignmentType = $instance.assignmentType
            endDateTime = $instance.endDateTime
        }
    }
}

function Read-CaiIdentityMembership {
    [CmdletBinding()]
    param([string[]] $GroupIds, [switch] $Direct, [ref] $MissingGroupIds)
    $members = @{}
    $missing = [System.Collections.Generic.List[string]]::new()
    $relationship = if ($Direct) { 'members' } else { 'transitiveMembers' }
    foreach ($id in @($GroupIds | Where-Object { $_ } | Select-Object -Unique)) {
        try {
            $members[$id] = @(Read-CaiGraph -Uri "groups/$id/$relationship`?`$select=id" -ApiVersion v1.0 | ForEach-Object { $_.id })
        }
        catch {
            # A group that no longer exists has no members; other failures still abort the caller.
            if (-not (Test-CaiGraphNotFound $_)) { throw }
            $members[$id] = @()
            $missing.Add($id)
        }
    }
    if ($PSBoundParameters.ContainsKey('MissingGroupIds')) { $MissingGroupIds.Value = $missing.ToArray() }
    return $members
}

function Get-CaiIdentityActivity {
    [CmdletBinding()]
    param([AllowEmptyCollection()][object[]] $Users)
    $anyActivity = $false
    $rows = @(foreach ($user in $Users) {
        $last = $null
        foreach ($field in @('lastSignInDateTime', 'lastNonInteractiveSignInDateTime', 'lastSuccessfulSignInDateTime')) {
            $value = Get-CaiProperty -InputObject $user -Path "signInActivity.$field" -Default $null
            if ([string]::IsNullOrWhiteSpace([string]$value)) { continue }
            $anyActivity = $true
            $parsed = [datetimeoffset]::MinValue
            if ($value -is [datetimeoffset]) { $parsed = $value }
            elseif ($value -is [datetime]) { $parsed = [datetimeoffset]::new($value.ToUniversalTime()) }
            elseif (-not [datetimeoffset]::TryParse([string]$value, [cultureinfo]::InvariantCulture,
                    [System.Globalization.DateTimeStyles]::AssumeUniversal, [ref]$parsed)) {
                throw "Invalid sign-in activity timestamp for $($user.id)."
            }
            if ($null -eq $last -or $parsed -gt $last) { $last = $parsed }
        }
        [pscustomobject]@{ User = $user; LastSignIn = $last }
    })
    [pscustomobject]@{ HasActivityData = $anyActivity; Rows = $rows }
}
