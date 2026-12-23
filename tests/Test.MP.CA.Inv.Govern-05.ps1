function Test-MpCAInvGovern05 {
    [MaesterTest(Id='MP.CA.Inv.Govern-05',Title='Check catalog of the pack is complete',Product='entra',Feature='conditional-access',Area='infrastructure',ResourceType='Tenant',Severity='Medium',UserImpact='Low',ImplementationCost='Low',Mitre='None',Service='None',Tag='Govern',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    $packFix = Format-CAInvFix -Goal 'restore the files of the pack. Nothing in your tenant is wrong.' -Steps @(
        'Released pack: install it again or update it to the latest version. If the result stays, report it at https://github.com/0125joel/CAInventory/issues.'
        'Changed pack: give test and `config/checkids.json` the same id, title and severity, and use only sections, categories and layers from `config/`.'
    )
    try {
        $catalog = @(Read-CAInvConfig 'checkids' | ForEach-Object { $_.checks })
        $sections = @((Read-CAInvConfig 'sections').sections | ForEach-Object { $_.prefix })
        $categories = @((Read-CAInvConfig 'categories').groups | ForEach-Object { $_.values })
        $layers = @((Read-CAInvConfig 'layers').layers | ForEach-Object { $_.index })
        if ($catalog.Count -eq 0 -or $sections.Count -eq 0 -or $categories.Count -eq 0 -or $layers.Count -eq 0) {
            return Complete-CAInvTest -Investigate -Summary 'A source catalog or taxonomy is empty, so pack integrity cannot be established.' -Fact ([ordered]@{ 'Entries read' = "$($catalog.Count) checks, $($sections.Count) sections, $($categories.Count) categories, $($layers.Count) layers." }) -Evidence @([pscustomobject]@{ checks = $catalog.Count; sections = $sections; categories = $categories; layers = $layers }) -Fix $packFix
        }
        $files = @(Get-ChildItem -LiteralPath $PSScriptRoot -Filter 'Test.MP.CA.Inv.*.ps1' -File -ErrorAction Stop)
        if ($files.Count -eq 0) { return Complete-CAInvTest -Investigate -Summary 'No native CAInventory tests were found.' -Fact ([ordered]@{ Folder = 'The tests folder of the pack holds no Test.MP.CA.Inv.*.ps1 file.' }) -Fix $packFix }
        $problems = [System.Collections.Generic.List[string]]::new()
        $checks = @{}
        foreach ($check in $catalog) {
            $id = [string]$check.checkId
            if (-not $id -or $checks.ContainsKey($id)) { $problems.Add("Missing or duplicate catalog ID '$id'."); continue }
            $checks[$id] = $check
            if (($id -split '-')[0] -cnotin $sections) { $problems.Add("$id has an unknown section prefix.") }
            if ($check.category -cnotin $categories) { $problems.Add("$id has an unknown category.") }
            if ($null -eq $check.layer -or $check.layer -notin $layers) { $problems.Add("$id has an unknown layer.") }
        }
        $seen = @{}
        foreach ($file in $files) {
            $tokens = $null
            $errors = $null
            $ast = [System.Management.Automation.Language.Parser]::ParseFile($file.FullName, [ref]$tokens, [ref]$errors)
            if ($errors.Count -gt 0) { $problems.Add("$($file.Name) contains PowerShell parse errors."); continue }
            $attributes = @($ast.FindAll({
                param($node)
                $node -is [System.Management.Automation.Language.AttributeAst] -and
                    $node.TypeName.Name -in @('MaesterTest', 'MaesterTestAttribute')
            }, $true))
            if ($attributes.Count -ne 1) { $problems.Add("$($file.Name) must contain exactly one native test attribute."); continue }
            $metadata = @{}
            foreach ($argument in $attributes[0].NamedArguments) {
                if ($argument.Argument -is [System.Management.Automation.Language.StringConstantExpressionAst]) {
                    $metadata[$argument.ArgumentName] = $argument.Argument.Value
                }
            }
            $id = [string]$metadata.Id
            if (-not $id.StartsWith('MP.CA.Inv.')) { $problems.Add("$($file.Name) has an invalid test ID."); continue }
            $checkId = $id.Substring('MP.CA.Inv.'.Length)
            # Report-01 attaches the report pages; it is not a control and has no catalog entry.
            if ($checkId -eq 'Report-01') { continue }
            if (-not $checks.ContainsKey($checkId)) { $problems.Add("$id has no source catalog entry."); continue }
            if ($seen.ContainsKey($checkId)) { $problems.Add("$id is implemented more than once."); continue }
            $seen[$checkId] = $true
            $check = $checks[$checkId]
            if ($file.Name -cne "Test.$id.ps1") { $problems.Add("$id has the wrong filename.") }
            if ($metadata.Title -cne $check.title) { $problems.Add("$id has a different title from its catalog entry.") }
            if ($metadata.Severity -cne $check.defaultSeverity) { $problems.Add("$id has a different severity from its catalog entry.") }
            if ($metadata.Product -cnotin @('entra', 'intune', 'azure', 'microsoft-365', 'defender', 'purview')) { $problems.Add("$id has an unexpected product.") }
            foreach ($field in 'Feature', 'Area', 'ResourceType') {
                if (-not $metadata[$field]) { $problems.Add("$id does not declare $field.") }
            }
            if (-not $metadata.Service) { $problems.Add("$id does not declare a service.") }
        }
        foreach ($checkId in $checks.Keys) {
            if (-not $seen.ContainsKey($checkId)) { $problems.Add("$checkId has no native test.") }
        }
        $evidence = @([pscustomobject]@{ catalogEntries = $catalog.Count; testFiles = @($files.Name); problems = $problems.ToArray() })
        if ($problems.Count -eq 0) {
            return Complete-CAInvTest -Passed $true -Summary 'Every test has a catalog entry with the same title and severity, and every catalog entry has a test.' -Evidence $evidence -Fix 'Nothing to fix.'
        }
        $rows = @($problems | ForEach-Object { [pscustomobject]@{ Problem = $_ } })
        Complete-CAInvTest -Passed $false -Summary "$(Format-CAInvCount $problems.Count 'problem') found in the pack's own check catalog." -Table $rows -Expected 'Every test and catalog entry match in title and severity, with known sections, categories and layers.' -Evidence $evidence -Fix $packFix
    }
    catch { Complete-CAInvTest -Investigate -KeepOnError -Summary "Native pack catalog integrity could not be assessed: $($_.Exception.Message)" -Fix $packFix }
}
