param(
    [string]$Target = $env:TARGET,
    [string]$Bundles = $env:BUNDLES
)

$ErrorActionPreference = "Stop"

$RootDir = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
Set-Location $RootDir

if ([string]::IsNullOrWhiteSpace($Target)) {
    if ($env:PROCESSOR_ARCHITECTURE -eq "ARM64") {
        $Target = "aarch64-pc-windows-msvc"
    } else {
        $Target = "x86_64-pc-windows-msvc"
    }
}

if ([string]::IsNullOrWhiteSpace($Bundles)) {
    $Bundles = "nsis,msi"
}

$BundleList = @($Bundles -split '[,\s]+' | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
if ($BundleList.Count -eq 0) {
    throw "No valid bundles specified."
}

Write-Host "==> Packaging Workport for Windows"
Write-Host "    Target:  $Target"
Write-Host "    Bundles: $($BundleList -join ',')"

$BundleDir = Join-Path $RootDir "target\$Target\release\bundle"
foreach ($sub in @("nsis", "msi")) {
    $subPath = Join-Path $BundleDir $sub
    if (Test-Path $subPath) {
        Remove-Item -Recurse -Force $subPath
    }
}

& pnpm tauri build --bundles @BundleList --target $Target
if ($LASTEXITCODE -ne 0) {
    throw "pnpm tauri build failed with exit code $LASTEXITCODE"
}

Write-Host "==> Packaging complete"
$artifacts = @()
foreach ($sub in @("nsis", "msi")) {
    $subPath = Join-Path $BundleDir $sub
    if (Test-Path $subPath) {
        $artifacts += Get-ChildItem -Path $subPath -File | Where-Object { $_.Extension -in @(".exe", ".msi") }
    }
}

if ($artifacts.Count -eq 0) {
    throw "No Windows installer artifacts (.exe / .msi) found under $BundleDir"
}

foreach ($item in $artifacts) {
    $sizeMb = [math]::Round($item.Length / 1MB, 2)
    $hash = (Get-FileHash -Path $item.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
    Write-Host "    Artifact: $($item.FullName)"
    Write-Host "      Size:   $sizeMb MB"
    Write-Host "      SHA256: $hash"
}
