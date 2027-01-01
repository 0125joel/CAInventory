function Get-CAInvAuthMethodEvidence {
    <#
    .SYNOPSIS
    The raw data of the method checks: the method rows with what was measured, the unknown values and the window.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [object] $Matrix)
    Write-CAInvTrace 'helper Get-CAInvAuthMethodEvidence'
    [pscustomobject]@{
        methods             = @(Get-CAInvProperty $Matrix 'Rows' @())
        unmatchedUsage      = @(Get-CAInvProperty $Matrix 'UnmatchedUsage' @())
        unknownSignInValues = @(Get-CAInvProperty $Matrix 'UnknownMethods' @())
        window              = Get-CAInvProperty $Matrix 'Window' $null
        coverage            = Get-CAInvProperty $Matrix 'Coverage' $null
    }
}

function Get-CAInvAuthMatrixFix {
    <#
    .SYNOPSIS
    The How to fix text when the method matrix could not be built, for the cause that the error names.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] [System.Management.Automation.ErrorRecord] $ErrorRecord)
    Write-CAInvTrace 'helper Get-CAInvAuthMatrixFix'
    $id = [string]$ErrorRecord.FullyQualifiedErrorId
    $link = [ordered]@{ 'Configuration' = 'https://github.com/0125joel/CAInventory/blob/main/docs/configuration.md' }
    if ($id -like 'CAInvNotConnectedAzure*') {
        return Format-CAInvFix -Goal 'connect to Azure, so the check can read the sign-ins.' -Steps @(
            'Run `Connect-Maester -Service Graph, Azure` with an account of this tenant.'
            'Give that account read access to the Entra diagnostic settings and to the workspace, for example **Log Analytics Reader**.'
            'Run the test again.'
        ) -Link $link
    }
    if ($id -like 'CAInvNotConnectedLogAnalytics*') {
        return Format-CAInvFix -Goal 'make the Log Analytics workspace reachable.' -Steps @(
            'Run `Connect-Maester -Service Graph, Azure`, or configure the `CA.Inv.LogAnalytics` connection.'
            'Give that account **Log Analytics Reader** on the workspace.'
            'Run the test again.'
        ) -Link $link
    }
    if ($id -like 'CAInvNoUsageSource*') {
        return Format-CAInvFix -Goal 'send the sign-in logs to a Log Analytics workspace that the check can read.' -Steps @(
            'Go to **Entra ID** > **Monitoring & health** > **Diagnostic settings**.'
            'Send `SignInLogs` and `NonInteractiveUserSignInLogs` to a Log Analytics workspace.'
            'Do several workspaces receive them? Set `CAInventory.WorkspaceId` to the Workspace ID of one.'
            'Give the account **Log Analytics Reader** on that workspace and run the test again.'
        ) -Link $link
    }
    $message = [string]$ErrorRecord.Exception.Message
    if ($message -like 'CAInventory.LookbackDays must be*') {
        return Get-CAInvSettingFix -Name 'CAInventory.LookbackDays' -Example '90' -Goal 'set a lookback between 1 and 90 days.'
    }
    if ($message -like 'Several workspaces receive*' -or $message -like 'The configured workspace*') {
        return Get-CAInvSettingFix -Name 'CAInventory.WorkspaceId' -Example '"11111111-1111-1111-1111-111111111111"' -Goal 'point the check at one workspace that receives the Entra sign-in logs, with its Workspace ID.'
    }
    if ($message -like 'No authentication method usage rows*') {
        return Format-CAInvFix -Goal 'get sign-ins into the workspace.' -Steps @(
            'Go to **Entra ID** > **Monitoring & health** > **Diagnostic settings** and check that `SignInLogs` and `NonInteractiveUserSignInLogs` go to the workspace.'
            'Check that both log categories arrive: the tables `SigninLogs` and `AADNonInteractiveUserSignInLogs` of the workspace must hold recent rows.'
            'Run the test again.'
        ) -Link $link
    }
    Format-CAInvFix -Goal 'let the check read the data that the finding names.' -Steps @(
        'Give the account or app that runs Maester these Microsoft Graph permissions: `Policy.Read.All`, `AuditLog.Read.All`, `RoleManagement.Read.Directory`, `User.Read.All`, `Group.Read.All`.'
        'Give it **Log Analytics Reader** on the workspace with the sign-in logs.'
        'Connect with `Connect-Maester -Service Graph, Azure` and run the test again.'
    ) -Link $link
}

function Get-CAInvAuthGapFix {
    <#
    .SYNOPSIS
    The How to fix text when sign-ins can be missing: the gaps could not be checked, or Log Analytics misses periods.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()] [object] $Coverage)
    Write-CAInvTrace 'helper Get-CAInvAuthGapFix'
    if ([string](Get-CAInvProperty $Coverage 'GapError' '')) {
        return Format-CAInvFix -Goal 'let the check see whether sign-ins are missing.' -Steps @(
            'Give the account `AuditLog.Read.All` in Microsoft Graph and **Log Analytics Reader** on the workspace.'
            'Run the test again. If it fails again, the finding names the error.'
        )
    }
    Format-CAInvFix -Goal 'get a period without missing sign-ins.' -Steps @(
        'Go to **Entra ID** > **Monitoring & health** > **Diagnostic settings** and check that `SignInLogs` and `NonInteractiveUserSignInLogs` still go to the workspace.'
        $(if ([string](Get-CAInvProperty $Coverage 'FillError' '')) { 'Give the account `AuditLog.Read.All`, so the check can read the periods that Entra still keeps.' })
        'Run the test again once the missing periods that the finding names are older than the days it looks back.'
    )
}
