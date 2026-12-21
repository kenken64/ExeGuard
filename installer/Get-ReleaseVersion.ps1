param(
    [Parameter(Mandatory)][version]$ProjectVersion,
    [string[]]$ExistingTags = @(),
    [string[]]$CommitTags = @(),
    [string]$RequestedTag
)

$pattern = '^v(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$'
if ($RequestedTag) {
    if ($RequestedTag -cnotmatch $pattern) { throw "Expected a vMAJOR.MINOR.PATCH tag, got $RequestedTag" }
    return $RequestedTag.Substring(1)
}

function Get-HighestVersion([string[]]$Tags) {
    $Tags | Where-Object { $_ -cmatch $pattern } |
        ForEach-Object { [version]$_.Substring(1) } | Sort-Object -Descending | Select-Object -First 1
}

# Reruns must reuse the same tag even after newer versions have shipped.
$previous = Get-HighestVersion $CommitTags
if ($previous) { return $previous.ToString(3) }
$latest = Get-HighestVersion $ExistingTags
if (!$latest -or $ProjectVersion -gt $latest) { return $ProjectVersion.ToString(3) }
return "$($latest.Major).$($latest.Minor).$($latest.Build + 1)"
