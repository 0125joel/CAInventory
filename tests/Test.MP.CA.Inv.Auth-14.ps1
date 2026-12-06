function Test-MpCAInvAuth14 {
    [MaesterTest(Id='MP.CA.Inv.Auth-14',Title='Individual authentication methods',Product='entra',Feature='authentication-methods',Area='authentication',ResourceType='User',Severity='Info',Mitre='None',Service='Graph',LongRunning=$true,Tag='Auth',HelpUrl='https://learn.microsoft.com/en-us/graph/api/resources/authenticationmethods-overview?view=graph-rest-1.0',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $optIn = Get-MtSetting -Name 'CAInventory.IncludeSensitiveMethodDetails' -Default $false
        if ($optIn -isnot [bool]) { throw 'CAInventory.IncludeSensitiveMethodDetails must be a boolean.' }
        if (-not $optIn) { return Complete-CAInvTest -Skipped -Summary 'Individual authentication-method reads require explicit opt-in; registration readiness uses the reporting endpoint instead.' }
        $users = @(Read-CAInvIdentityUser | Where-Object { $_.userType -eq 'Member' })
        if ($users.Count -eq 0) { return Complete-CAInvTest -Skipped -Summary 'No member users were returned for individual method inventory.' }
        $inventory = @(foreach ($user in $users) {
            $id = [string](Get-CAInvProperty $user 'id' '')
            if (-not $id) { throw 'A member user has no object ID.' }
            $methods = @(Read-CAInvGraph -Uri "users/$([uri]::EscapeDataString($id))/authentication/methods")
            $types = @(foreach ($method in $methods) {
                $type = [string](Get-CAInvProperty $method '@odata.type' '')
                if (-not $type) { throw "An authentication method for user '$id' has no type." }
                $type -replace '^#microsoft\.graph\.', '' -replace 'AuthenticationMethod$', ''
            })
            $types = @($types | Sort-Object -Unique)
            [pscustomobject]@{ UserId = $id; UserPrincipalName = $user.userPrincipalName; MethodTypes = $types }
        })
        Complete-CAInvTest -Passed $true -Summary "Inventoried method types for $($inventory.Count) member users. Per-user method details are sensitive; phone numbers and other method data are not included." -Evidence $inventory
    }
    catch { Complete-CAInvTest -Investigate -Summary "Individual authentication methods could not be completely inventoried: $($_.Exception.Message)" }
}
