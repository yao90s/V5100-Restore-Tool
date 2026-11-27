param(
    [string]$Python = "python",
    [string]$OutDir = (Join-Path $PSScriptRoot "out\windows")
)

$ErrorActionPreference = "Stop"
& $Python -c "import platform, struct, tkinter; assert platform.system() == 'Windows' and platform.machine().upper() in ('AMD64', 'X86_64') and struct.calcsize('P') == 8, 'Windows x64 Python is required'"
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

$OutDir = [IO.Path]::GetFullPath($OutDir)
$workDir = Join-Path $OutDir "build"
$distDir = Join-Path $OutDir "dist"
New-Item -ItemType Directory -Force -Path $workDir | Out-Null

$loaderDir = Join-Path $PSScriptRoot "loaders"
$buildArgs = @(
    "--noconfirm", "--onefile", "--windowed", "--noupx", "--icon", "NONE",
    "--name", "V5100-Restore-Windows-x64",
    "--distpath", $distDir, "--workpath", $workDir, "--specpath", $workDir,
    "--add-data", "$($loaderDir):loaders", "--collect-binaries", "libusb_package",
    "tools/v5100/restore_gui.py"
)
Push-Location $PSScriptRoot
try {
    & $Python -m PyInstaller @buildArgs
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
} finally {
    Pop-Location
}

Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $distDir "V5100-Restore-Windows-x64.exe")
