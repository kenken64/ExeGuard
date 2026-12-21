$ErrorActionPreference = 'Stop'
$resolve = Join-Path $PSScriptRoot '..\installer\Get-ReleaseVersion.ps1'
function Confirm-Version([string]$Expected, [hashtable]$Options) {
    $version = & $resolve @Options
    if ($version -ne $Expected) { throw "Expected $Expected, got $version" }
    Write-Host "PASS $version"
}
Confirm-Version '0.6.1' @{ProjectVersion='0.6.1'}
Confirm-Version '0.6.1' @{ProjectVersion='0.6.1'; ExistingTags=@('v0.5.0')}
Confirm-Version '0.6.2' @{ProjectVersion='0.6.1'; ExistingTags=@('v0.6.1')}
Confirm-Version '0.6.11' @{ProjectVersion='0.6.1'; ExistingTags=@('v0.6.9','v0.6.10','unrelated')}
Confirm-Version '1.0.0' @{ProjectVersion='1.0.0'; ExistingTags=@('v0.6.10')}
Confirm-Version '0.6.1' @{ProjectVersion='0.6.1'; ExistingTags=@('v0.6.3'); CommitTags=@('v0.6.1')}
Confirm-Version '2.1.3' @{ProjectVersion='0.6.1'; RequestedTag='v2.1.3'}
