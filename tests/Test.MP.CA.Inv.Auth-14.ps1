function Test-MpCAInvAuth14 {
    [MaesterTest(Id='MP.CA.Inv.Auth-14',Title='Individual authentication methods',Product='entra',Feature='authentication-methods',Area='authentication',ResourceType='User',Severity='Info',Mitre='None',Service='Graph',LongRunning=$true,Tag='Auth',HelpUrl='https://learn.microsoft.com/en-us/graph/api/resources/authenticationmethods-overview?view=graph-rest-1.0',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    $permission = 'User.Read.All', 'UserAuthenticationMethod.Read.All'
    try {
        $optIn = Get-MtSetting -Name 'CAInventory.IncludeSensitiveMethodDetails' -Default $false
        if ($optIn -isnot [bool]) { throw 'CAInventory.IncludeSensitiveMethodDetails must be a boolean.' }
        if (-not $optIn) { return Complete-CAInvTest -Skipped -SkipReason 'Inventory, not a control.' -Summary 'Reading each user''s methods is off, so no method types were listed.' -Fix 'Nothing to fix: this check only lists. `CAInventory.IncludeSensitiveMethodDetails` decides whether the method types are read.' }
        $users = @(Read-CAInvDirectoryUser | Where-Object { $_.userType -eq 'Member' })
        if ($users.Count -eq 0) { return Complete-CAInvTest -Skipped -SkipReason 'Inventory, not a control.' -Summary 'No member users were returned.' -Fix 'Nothing to fix: this check only lists. There is no user to list.' }
        $inventory = @(foreach ($user in $users) {
            $id = [string](Get-CAInvProperty $user 'id' '')
            if (-not $id) { throw 'A member user has no object ID.' }
            try { $methods = @(Read-CAInvGraph -Uri "users/$([uri]::EscapeDataString($id))/authentication/methods") }
            catch {
                # Deleted after the users were read: the others are still listed.
                if (Test-CAInvGraphNotFound -ErrorRecord $_) { continue }
                throw
            }
            $types = @(foreach ($method in $methods) {
                $type = [string](Get-CAInvProperty $method '@odata.type' '')
                if (-not $type) { throw "An authentication method for user '$id' has no type." }
                $type -replace '^#microsoft\.graph\.', '' -replace 'AuthenticationMethod$', ''
            })
            $types = @($types | Sort-Object -Unique)
            [pscustomobject]@{ UserId = $id; UserPrincipalName = $user.userPrincipalName; MethodTypes = $types }
        })
        $rows = @($inventory | ForEach-Object {
            $readable = @($_.MethodTypes | ForEach-Object {
                $text = ([string]$_ -creplace '([a-z0-9])([A-Z])', '$1 $2').ToLowerInvariant()
                $text.Substring(0, 1).ToUpperInvariant() + $text.Substring(1)
            })
            [pscustomobject]@{ User = [string]$_.UserPrincipalName; Methods = $(if ($readable.Count -gt 0) { $readable } else { 'none' }) }
        })
        $affected = @($inventory | ForEach-Object { [pscustomobject]@{ id = $_.UserId; displayName = $_.UserPrincipalName } })
        Complete-CAInvTest -Skipped -SkipReason 'Inventory, not a control.' -Summary "Listed the method types of $(Format-CAInvCount $inventory.Count 'member user'). Phone numbers and other method details are not collected." -Table $rows -AffectedObjects $affected -AffectedObjectType Users -Evidence $inventory -Fix 'Nothing to fix: this check only lists. `MP.CA.Inv.Auth-12` and `MP.CA.Inv.Auth-13` judge the methods.'
    }
    catch { Complete-CAInvTest -Investigate -Summary "The methods of individual users could not be listed: $($_.Exception.Message)" -Expected 'The setting is true or false, and each member user''s authentication methods can be read.' -Fix $(if ($_.Exception.Message -like 'CAInventory.IncludeSensitiveMethodDetails*') { Get-CAInvSettingFix -Name 'CAInventory.IncludeSensitiveMethodDetails' -Example 'true' -Goal 'set the value to true or false, without quotes.' } else { Get-CAInvReadFix -Permission $permission }) }
}
