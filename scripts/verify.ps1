param(
    [switch]$PublishPortable,
    [switch]$SelfContained
)

$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Parent $PSScriptRoot
Set-Location $repoRoot

Write-Host '=== 1. CleanSweep Restore & Build (Release) ===' -ForegroundColor Cyan
dotnet build CleanSweep.sln -c Release --nologo
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host '=== 2. CleanSweep Unit & Safety Tests ===' -ForegroundColor Cyan
dotnet test CleanSweep.sln -c Release --no-build --nologo --verbosity normal
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

if ($PublishPortable) {
    Write-Host '=== 3. Publish Portable Single-File EXE ===' -ForegroundColor Cyan
    $outDir = Join-Path $repoRoot 'publish\portable'
    if (Test-Path $outDir) { Remove-Item -Recurse -Force $outDir }
    $scFlag = if ($SelfContained) { 'true' } else { 'false' }
    dotnet publish src\CleanSweep.App\CleanSweep.App.csproj -c Release -r win-x64 --self-contained $scFlag -p:PublishSingleFile=true -p:DebugType=none -p:DebugSymbols=false -o $outDir --nologo
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    Get-ChildItem $outDir | Format-Table Name, Length, LastWriteTime

    Write-Host '=== 4. Live Portable Launch Smoke Check (--dry-run) ===' -ForegroundColor Cyan
    $exe = Join-Path $outDir 'CleanSweep.exe'
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $exe
    $psi.Arguments = '--dry-run'
    $psi.UseShellExecute = $false
    $psi.RedirectStandardError = $true
    $proc = [System.Diagnostics.Process]::Start($psi)
    $exitedEarly = $proc.WaitForExit(4000)
    if ($exitedEarly) {
        $errText = $proc.StandardError.ReadToEnd()
        Write-Error "CleanSweep.exe exited prematurely (code $($proc.ExitCode)):`n$errText"
        exit 1
    }
    $proc.Refresh()
    if ($proc.MainWindowHandle -eq 0) {
        $proc.Kill()
        Write-Error 'CleanSweep.exe failed to open a visible window.'
        exit 1
    }
    Write-Host "Live window verified: '$($proc.MainWindowTitle)' (HWND=$($proc.MainWindowHandle))"
    $proc.CloseMainWindow() | Out-Null
    if (-not $proc.WaitForExit(4000)) { $proc.Kill() }
}

Write-Host '=== VERIFY PASSED ===' -ForegroundColor Green
