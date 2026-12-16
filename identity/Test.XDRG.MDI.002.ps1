function Test-XdrgMdiSensorCoverage {
    [MaesterTest(
        Id = 'XDRG.MDI.002',
        Title = 'Defender for Identity sensors cover every domain controller, AD FS, AD CS and Entra Connect server',
        Product = 'Defender for Identity',
        Feature = 'sensor-coverage',
        Area = 'identity-threat-detection',
        ResourceType = 'Server',
        Severity = 'High',
        UserImpact = 'Low',
        ImplementationCost = 'Low',
        Mitre = ('T1003.006', 'T1558', 'T1606.002', 'T1649'),
        Control = ('xdrg:MDI-02'),
        Service = 'Graph',
        License = 'DEFENDER_XDR',
        Permission = ('Graph:Scope:SecurityIdentitiesSensors.Read.All', 'Graph:Scope:ThreatHunting.Read.All'),
        Tag = 'XDRG'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        # Identity servers that must have a sensor (host names or FQDNs), in addition to the ones discovered automatically.
        [MaesterParameter(Setting = 'Xdrg.IdentityServers')] [string[]] $IdentityServers = @(),

        # Discover domain controllers, AD FS, AD CS and Entra Connect servers from Defender for Endpoint and Exposure Management data.
        [bool] $DiscoverFromEndpoints = $true,

        # Days of endpoint data used for discovery.
        [ValidateRange(1, 30)] [int] $LookbackDays = 30,

        # Host names that are known not to need a sensor (for example decommissioned servers).
        [string[]] $ExcludedServers = @()
    )
    . "$PSScriptRoot/../helpers/Xdrg.Helpers.ps1"
    if (-not (Test-XdrgConnection Graph)) { return }

    try {
        # v1.0: GET /security/identities/sensors
        $sensors = @(Invoke-XdrgGraph -RelativeUri 'security/identities/sensors')
        $covered = @{}
        foreach ($s in $sensors) {
            foreach ($n in @($s.displayName, $s.domainName)) {
                $short = Get-XdrgShortName $n
                if ($short) { $covered[$short] = $s }
            }
        }

        # Servers that need a sensor: role -> host
        $expected = @{}
        foreach ($name in $IdentityServers) {
            $short = Get-XdrgShortName $name
            if ($short) { $expected[$short] = [pscustomobject]@{ Server = $name; Roles = 'Listed in configuration' } }
        }

        if ($DiscoverFromEndpoints) {
            $query = @"
let lookback = $($LookbackDays)d;
let kdc = DeviceNetworkEvents
| where Timestamp > ago(lookback)
| where ActionType in ("ListeningConnectionCreated", "InboundConnectionAccepted") and LocalPort == 88
| distinct DeviceName
| extend Role = "Domain controller";
let svc = DeviceProcessEvents
| where Timestamp > ago(lookback)
| where FileName in~ ("Microsoft.IdentityServer.ServiceHost.exe", "certsrv.exe", "miiserver.exe")
| extend Role = case(FileName =~ "certsrv.exe", "AD CS", FileName =~ "miiserver.exe", "Entra Connect", "AD FS")
| distinct DeviceName, Role;
let critical = ExposureGraphNodes
| where Categories has "device" and set_has_element(Categories, "device")
| mv-expand RuleName = NodeProperties.rawData.criticalityLevel.ruleNames to typeof(string)
| where RuleName in~ ("Domain Controller", "ADFS", "ADCS", "Microsoft Entra ID Connect")
| extend Role = case(RuleName =~ "Domain Controller", "Domain controller", RuleName =~ "ADCS", "AD CS", RuleName =~ "ADFS", "AD FS", "Entra Connect")
| project DeviceName = tolower(NodeName), Role;
union kdc, svc, critical
| where isnotempty(DeviceName)
| summarize Roles = make_set(Role) by DeviceName = tolower(DeviceName)
"@
            foreach ($row in @(Invoke-XdrgHunting -Query $query)) {
                $short = Get-XdrgShortName $row.DeviceName
                if (-not $short) { continue }
                $roles = (@($row.Roles) | Sort-Object -Unique) -join ', '
                if ($expected.ContainsKey($short)) { $expected[$short].Roles = "$($expected[$short].Roles), $roles" }
                else { $expected[$short] = [pscustomobject]@{ Server = $row.DeviceName; Roles = $roles } }
            }
        }

        $excluded = @($ExcludedServers | ForEach-Object { Get-XdrgShortName $_ })
        $rows = foreach ($key in ($expected.Keys | Sort-Object)) {
            if ($key -in $excluded) { continue }
            $e = $expected[$key]
            $s = $covered[$key]
            $state = if (-not $s) { 'No sensor' }
            elseif ([string]$s.serviceStatus -ne 'running') { "Sensor $($s.serviceStatus)" }
            else { 'Covered' }
            [pscustomobject]@{
                Server     = $e.Server
                Roles      = $e.Roles
                Coverage   = $state
                SensorType = if ($s) { $s.sensorType } else { '' }
                Health     = if ($s) { $s.healthStatus } else { '' }
                Version    = if ($s) { $s.version } else { '' }
            }
        }
        $rows = @($rows)

        if ($rows.Count -eq 0) {
            Add-MtTestResultDetail -Result 'No identity server inventory was found or configured, so sensor coverage cannot be measured. Supply Xdrg.IdentityServers and confirm discovery coverage before marking this test not applicable.' -Investigate
            return $false
        }

        $gaps = @($rows | Where-Object Coverage -NE 'Covered')
        $orphan = @($sensors | Where-Object { [string]$_.serviceStatus -in @('stopped', 'disabled') -and (Get-XdrgShortName $_.displayName) -notin $excluded -and -not $expected.ContainsKey((Get-XdrgShortName $_.displayName)) })
        $table = ConvertTo-XdrgMarkdownTable -InputObject @($rows | Sort-Object Coverage, Server) -Property Server, Roles, Coverage, SensorType, Health, Version -Top 50
        $types = ($sensors | Group-Object { [string]$_.sensorType } | ForEach-Object { "$($_.Name): $($_.Count)" }) -join ', '

        $result = if ($gaps.Count -eq 0) {
            "All $($rows.Count) identity server(s) found have a running sensor. Sensors deployed: $($sensors.Count) ($types)."
        }
        else {
            "**$($gaps.Count)** of $($rows.Count) identity server(s) have no running Defender for Identity sensor. Sensors deployed: $($sensors.Count) ($types)."
        }
        if ($orphan.Count) {
            $result += "`n`n$($orphan.Count) other sensor(s) are stopped or disabled: $((@($orphan | ForEach-Object { $_.displayName })) -join ', ')."
        }
        if (-not $DiscoverFromEndpoints) { $result += "`n`nAutomatic discovery is off; only servers in ``Xdrg.IdentityServers`` were checked." }
        Add-MtTestResultDetail -Result "$result`n`n$table"
        return (($gaps.Count + $orphan.Count) -eq 0)
    }
    catch {
        Assert-XdrgEvidenceError -ErrorRecord $_
        Add-MtTestResultDetail -Result 'Identity sensor coverage could not be collected completely. Check sensor permissions and the availability of each Advanced Hunting discovery table.' -Investigate
        return $false
    }
}
