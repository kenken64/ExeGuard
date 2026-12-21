# Isolated GitHub-hosted VM only. Never replace an existing installation.
$ErrorActionPreference = 'Stop'
if ($env:RUNNER_ENVIRONMENT -ne 'github-hosted' -or $env:GITHUB_ACTIONS -ne 'true') {
    throw 'This integration test requires a disposable GitHub-hosted Windows runner.'
}
if ((Test-Path -LiteralPath "$env:ProgramFiles\ExeGuard Startup") -or
    (Test-Path -LiteralPath 'HKLM:\SOFTWARE\ExeGuard') -or
    (Get-ScheduledTask -TaskName 'ExeGuard*' -ErrorAction SilentlyContinue)) {
    throw 'Existing ExeGuard configuration detected.'
}
$cli = (Resolve-Path -LiteralPath 'publish\ExeGuard.exe').Path
$folder = [IO.Directory]::CreateTempSubdirectory('ExeGuard integration ').FullName
$game = Join-Path $folder 'VALORANT-Win64-Shipping.exe'
$patch = Join-Path $folder 'patch.tmp'
function Invoke-ExeGuardOperation([string]$operation) {
    & $cli --internal-acl $operation $game
    if ($LASTEXITCODE) {
        Get-ScheduledTask -TaskName 'ExeGuard*' | Get-ScheduledTaskInfo | Format-List TaskName,LastTaskResult
        throw "$operation failed ($LASTEXITCODE)"
    }
    Write-Host "PASS $operation"
}
function Confirm-UpdateBlocked {
    try { [IO.File]::Move($patch, $game, $true) }
    catch [IO.IOException] { return }
    catch [UnauthorizedAccessException] { return }
    throw 'Patch escaped the file lock.'
}
try {
    [IO.File]::WriteAllText($game,'previous')
    [IO.File]::WriteAllText($patch,'updated')
    icacls.exe $game /deny '*S-1-5-32-545:(RX)'
    if ($LASTEXITCODE) { throw 'Could not reproduce a pre-0.6 lock.' }
    Invoke-ExeGuardOperation lock
    if ([IO.File]::ReadAllText($game) -ne 'previous') { throw 'Riot verification blocked.' }
    Confirm-UpdateBlocked
    Invoke-ExeGuardOperation timed-game
    Confirm-UpdateBlocked
    Invoke-ExeGuardOperation lock
    Invoke-ExeGuardOperation unlock
    [IO.File]::Move($patch, $game, $true)
    Invoke-ExeGuardOperation lock
    [IO.File]::WriteAllText($patch,'next')
    Confirm-UpdateBlocked
    Invoke-ExeGuardOperation unlock
    & $cli --relock-on-boot
    if ($LASTEXITCODE) { throw 'Startup recovery failed.' }
    Confirm-UpdateBlocked
    Invoke-ExeGuardOperation allow
    [IO.File]::Move($patch, $game, $true)
    Write-Host 'PASS background protection, approved updates and startup recovery'
} finally {
    & $cli --uninstall-startup-lock
    if ($LASTEXITCODE) { throw 'Startup worker cleanup failed.' }
    [IO.File]::Delete($game)
    [IO.File]::Delete($patch)
    [IO.Directory]::Delete($folder)
}
