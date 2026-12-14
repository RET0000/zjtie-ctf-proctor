$ErrorActionPreference = "Stop"

# Auto-locate Rust cargo & Visual Studio MSVC linker + Windows SDK
$cargoBin = Join-Path $env:USERPROFILE ".cargo\bin"
if (Test-Path $cargoBin) {
    $env:PATH = "$cargoBin;$env:PATH"
}

if (-not (Get-Command link.exe -ErrorAction SilentlyContinue)) {
    $vsRoots = @(
        "D:\Tools\Microsoft Visual Studio\18\Community",
        "C:\Program Files\Microsoft Visual Studio\2022\Community",
        "C:\Program Files\Microsoft Visual Studio\2022\BuildTools"
    )
    $vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
    if (Test-Path $vswhere) {
        $detected = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath 2>$null
        if ($detected) { $vsRoots = @($detected) + $vsRoots }
    }

    $msvcDir = $null
    foreach ($root in $vsRoots) {
        $toolsRoot = Join-Path $root "VC\Tools\MSVC"
        if (Test-Path $toolsRoot) {
            $latest = Get-ChildItem $toolsRoot -Directory | Sort-Object Name -Descending | Select-Object -First 1
            if ($latest) {
                $msvcDir = $latest.FullName
                break
            }
        }
    }

    $sdkRoot = "C:\Program Files (x86)\Windows Kits\10"
    $sdkVer = (Get-ChildItem (Join-Path $sdkRoot "Lib") -Directory -ErrorAction SilentlyContinue | Sort-Object Name -Descending | Select-Object -First 1).Name

    if ($msvcDir -and $sdkVer) {
        $env:PATH = "$msvcDir\bin\Hostx64\x64;$sdkRoot\bin\$sdkVer\x64;$env:PATH"
        $env:LIB = "$msvcDir\lib\x64;$sdkRoot\Lib\$sdkVer\ucrt\x64;$sdkRoot\Lib\$sdkVer\um\x64"
        $env:INCLUDE = "$msvcDir\include;$sdkRoot\Include\$sdkVer\ucrt;$sdkRoot\Include\$sdkVer\um;$sdkRoot\Include\$sdkVer\shared"
    }
}

$distWin = Join-Path $PSScriptRoot "dist\windows"
$distLinux = Join-Path $PSScriptRoot "dist\linux"
$distMac = Join-Path $PSScriptRoot "dist\macos"
New-Item -ItemType Directory -Force -Path $distWin | Out-Null

if (Get-Command node -ErrorAction SilentlyContinue) {
    node --check "$PSScriptRoot\exam-server-rs\public\admin\app.js"
    if ($LASTEXITCODE -ne 0) { throw "admin app.js syntax check failed" }
}

Write-Host "=== [1/3 Windows] Running exam-server-rs clippy, tests & release build ===" -ForegroundColor Cyan
cargo clippy --all-targets --manifest-path "$PSScriptRoot\exam-server-rs\Cargo.toml"
if ($LASTEXITCODE -ne 0) { throw "exam-server-rs clippy failed" }
cargo test --manifest-path "$PSScriptRoot\exam-server-rs\Cargo.toml"
if ($LASTEXITCODE -ne 0) { throw "exam-server-rs tests failed" }
cargo build --release --manifest-path "$PSScriptRoot\exam-server-rs\Cargo.toml"
if ($LASTEXITCODE -ne 0) { throw "exam-server-rs release build failed" }

Write-Host "=== [1/3 Windows] Running exam-client-rs clippy, tests & release build ===" -ForegroundColor Cyan
cargo clippy --all-targets --manifest-path "$PSScriptRoot\exam-client-rs\Cargo.toml"
if ($LASTEXITCODE -ne 0) { throw "exam-client-rs clippy failed" }
cargo test --manifest-path "$PSScriptRoot\exam-client-rs\Cargo.toml"
if ($LASTEXITCODE -ne 0) { throw "exam-client-rs tests failed" }
cargo build --release --manifest-path "$PSScriptRoot\exam-client-rs\Cargo.toml"
if ($LASTEXITCODE -ne 0) { throw "exam-client-rs release build failed" }

Copy-Item "$PSScriptRoot\exam-server-rs\target\release\exam-server-rs.exe" "$distWin\exam-server-rs.exe" -Force
Copy-Item "$PSScriptRoot\exam-client-rs\target\release\exam-client-rs.exe" "$distWin\exam-client-rs.exe" -Force
Copy-Item "$PSScriptRoot\exam-client-rs\config.default.json" "$distWin\config.json" -Force

# Generate SHA256SUMS.txt for Windows binaries (paste directly into Admin UI -> Checksum Whitelist)
$winSumLines = @(
    "$((Get-FileHash "$distWin\exam-server-rs.exe" -Algorithm SHA256).Hash.ToLower())  exam-server-rs.exe",
    "$((Get-FileHash "$distWin\exam-client-rs.exe" -Algorithm SHA256).Hash.ToLower())  exam-client-rs.exe"
)
Set-Content -Path "$distWin\SHA256SUMS.txt" -Value $winSumLines -Encoding UTF8

Write-Host "`n=== [2/3 Linux & Debian] Attempting Debian server (.deb) + Linux client release build ===" -ForegroundColor Cyan
$linuxBuilt = $false
$dockerReady = $false
if (Get-Command docker -ErrorAction SilentlyContinue) {
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        $null = & docker info 2>&1
        if ($LASTEXITCODE -eq 0) { $dockerReady = $true }
    } catch {}
    $ErrorActionPreference = $prevEap
}

if ($dockerReady) {
    Write-Host "Using Docker container (rust:bookworm / Debian 12) to build Debian server (.deb) + Linux client..." -ForegroundColor Yellow
    New-Item -ItemType Directory -Force -Path $distLinux | Out-Null
    & docker run --rm -v "${PSScriptRoot}:/work" -w /work rust:bookworm bash -lc "apt-get update -qq && apt-get install -y -qq pkg-config libgtk-3-dev libxcb-render0-dev libxcb-shape0-dev libxcb-xfixes0-dev libxkbcommon-dev libssl-dev libgl1-mesa-dev dpkg-dev >/dev/null && chmod +x ./build-linux.sh ./build-debian.sh && ./build-linux.sh"
    if ($LASTEXITCODE -eq 0) { $linuxBuilt = $true }
} elseif ((Get-Command cargo-zigbuild -ErrorAction SilentlyContinue) -and (Get-Command zig -ErrorAction SilentlyContinue)) {
    Write-Host "Using cargo-zigbuild to cross-compile exam-server-rs for x86_64-unknown-linux-gnu..." -ForegroundColor Yellow
    New-Item -ItemType Directory -Force -Path $distLinux | Out-Null
    cargo zigbuild --release --target x86_64-unknown-linux-gnu --manifest-path "$PSScriptRoot\exam-server-rs\Cargo.toml"
    if ($LASTEXITCODE -eq 0) {
        Copy-Item "$PSScriptRoot\exam-server-rs\target\x86_64-unknown-linux-gnu\release\exam-server-rs" "$distLinux\exam-server-rs" -Force
        $linuxBuilt = $true
    }
}

if (-not $linuxBuilt) {
    Write-Host "[Skipped Debian/Linux] 启动 Docker Desktop 后重跑本脚本即可自动产出 Debian 服务端 (.deb + ELF) 与 Linux 考生端，或在 Debian/Linux 上执行 ./build-linux.sh，或通过 GitHub Actions (.github/workflows/build-release.yml) 云端自动构建。" -ForegroundColor DarkYellow
}

Write-Host "`n=== [3/3 macOS] Attempting macOS (arm64/x86_64) release build ===" -ForegroundColor Cyan
$macBuilt = $false
if ((Get-Command cargo-zigbuild -ErrorAction SilentlyContinue) -and (Get-Command zig -ErrorAction SilentlyContinue) -and $env:SDKROOT -and (Test-Path $env:SDKROOT)) {
    Write-Host "Using cargo-zigbuild + SDKROOT=$($env:SDKROOT) to cross-compile macOS..." -ForegroundColor Yellow
    New-Item -ItemType Directory -Force -Path $distMac | Out-Null
    cargo zigbuild --release --target aarch64-apple-darwin --manifest-path "$PSScriptRoot\exam-server-rs\Cargo.toml"
    if ($LASTEXITCODE -eq 0) {
        Copy-Item "$PSScriptRoot\exam-server-rs\target\aarch64-apple-darwin\release\exam-server-rs" "$distMac\exam-server-rs-arm64" -Force
        $macBuilt = $true
    }
}

if (-not $macBuilt) {
    Write-Host "[Skipped macOS] Windows 本机缺少 Apple macOS SDK / Xcode 链接器；请在 Mac 上执行 ./build-macos.sh，或推送代码至 GitHub 自动运行 .github/workflows/build-release.yml 同时产出 macOS (arm64+x86_64) 与 Linux 成品。" -ForegroundColor DarkYellow
}

Write-Host "`nBuild summary:" -ForegroundColor Green
Get-ChildItem "$PSScriptRoot\dist" -Recurse -File |
    Select-Object FullName, @{Name="SizeMB";Expression={[math]::Round($_.Length / 1MB, 2)}} |
    Format-Table -AutoSize

Write-Host "SHA-256 Checksums (dist/windows/SHA256SUMS.txt):" -ForegroundColor Cyan
Get-Content "$distWin\SHA256SUMS.txt" | ForEach-Object { Write-Host "  $_" }
