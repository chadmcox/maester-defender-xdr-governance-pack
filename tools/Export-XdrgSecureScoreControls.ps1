<#
.SYNOPSIS
    Lists every Microsoft Secure Score control profile so you can fill in helpers/securescore-map.json.
.EXAMPLE
    Connect-MgGraph -Scopes SecurityEvents.Read.All
    ./tools/Export-XdrgSecureScoreControls.ps1 | Export-Csv securescore-controls.csv -NoTypeInformation
#>
[CmdletBinding()]
param()

$uri = 'https://graph.microsoft.com/v1.0/security/secureScoreControlProfiles'
$map = @{}
$mapPath = Join-Path $PSScriptRoot '../helpers/securescore-map.json'
if (Test-Path $mapPath) {
    $json = Get-Content $mapPath -Raw | ConvertFrom-Json
    foreach ($p in $json.Mappings.PSObject.Properties) { $map[$p.Name] = $p.Value }
}

while ($uri) {
    $resp = Invoke-MgGraphRequest -Method GET -Uri $uri -OutputType Hashtable
    foreach ($p in $resp.value) {
        [pscustomobject]@{
            Id         = $p.id
            Title      = $p.title
            Service    = $p.service
            Category   = $p.controlCategory
            MaxScore   = $p.maxScore
            Tier       = $p.tier
            Deprecated = $p.deprecated
            MappedTo   = $map[$p.id]
        }
    }
    $uri = $resp['@odata.nextLink']
}
