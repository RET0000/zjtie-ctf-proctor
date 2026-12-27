param([switch]$WindowsOnly)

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

$targetDir = if ($env:CARGO_TARGET_DIR) {
    $env:CARGO_TARGET_DIR
} elseif ($PSScriptRoot -match '[^\x00-\x7F]' -and $env:TEMP -and $env:TEMP -notmatch '[^\x00-\x7F]') {
    # MSVC may fail to write debug records (D8050) for native crates in non-ASCII paths.
    # Separate the cache of each checkout, including copies built at the same time.
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        $key = [BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($PSScriptRoot))).Replace("-", "").Substring(0, 12)
        Join-Path $env:TEMP "zjtie-exam-$key"
    } finally {
        $sha.Dispose()
    }
} else {
    Join-Path $PSScriptRoot "target"
}
Write-Host "Cargo target directory: $targetDir"
$manifest = Join-Path $PSScriptRoot "Cargo.toml"
$config = Join-Path $PSScriptRoot "exam-client-rs\config.default.json"
$names = @("exam-server-rs.exe", "exam-client-rs.exe")
$extras = @("start-local.cmd", "README.txt")
$expected = $names + $extras + @("config.json", "SHA256SUMS.txt")

# A previously launched server can leave private records in a release directory.
if (Test-Path -LiteralPath $distWin) {
    if ((Get-Item -LiteralPath $distWin -Force).LinkType) { throw "Refusing to package a linked directory: $distWin" }
    foreach ($file in Get-ChildItem -LiteralPath $distWin -Force) {
        if ($file.PSIsContainer -or $file.LinkType -or $file.Name -notin $expected) {
            throw "Unexpected files in $distWin. Save runtime data elsewhere before packaging."
        }
        if ($file.Name -eq "config.json" -and (Get-FileHash -LiteralPath $file.FullName).Hash -ne (Get-FileHash -LiteralPath $config).Hash) {
            throw "Preserve your customized config.json outside $distWin before packaging."
        }
        if ($file.Name -in $extras -and (Get-FileHash -LiteralPath $file.FullName).Hash -ne (Get-FileHash -LiteralPath "$PSScriptRoot\scripts\windows\$($file.Name)").Hash) {
            throw "Preserve your customized $($file.Name) outside $distWin before packaging."
        }
    }
}

if (Get-Command node -ErrorAction SilentlyContinue) {
    node "$PSScriptRoot\scripts\check-js.cjs"
    if ($LASTEXITCODE -ne 0) { throw "JavaScript syntax check failed" }
}

Write-Host "=== Windows workspace checks and release build ===" -ForegroundColor Cyan
$options = @("--locked", "--workspace", "--manifest-path", $manifest, "--target-dir", $targetDir)
cargo clippy --all-targets @options
if ($LASTEXITCODE -ne 0) { throw "Clippy failed" }
cargo test @options
if ($LASTEXITCODE -ne 0) { throw "Tests failed" }
cargo build --release @options
if ($LASTEXITCODE -ne 0) { throw "Release build failed" }

New-Item -ItemType Directory -Force -Path $distWin | Out-Null
$hashes = foreach ($name in $names) {
    Copy-Item -LiteralPath "$targetDir\release\$name" -Destination $distWin -Force
    "$((Get-FileHash -LiteralPath "$distWin\$name").Hash.ToLowerInvariant())  $name"
}
Copy-Item -LiteralPath $config -Destination "$distWin\config.json" -Force
foreach ($name in $extras) {
    Copy-Item -LiteralPath "$PSScriptRoot\scripts\windows\$name" -Destination $distWin -Force
}
Set-Content -LiteralPath "$distWin\SHA256SUMS.txt" -Value $hashes -Encoding ascii
Write-Host "Windows release in $distWin"
$hashes
$zip = Join-Path $PSScriptRoot "dist\zjtie-exam-windows-x86_64.zip"
$files = $expected | ForEach-Object { Join-Path $distWin $_ }
Compress-Archive -LiteralPath $files -DestinationPath $zip -Force
Write-Host "Windows ZIP: $zip"
Write-Host "SHA-256: $((Get-FileHash -LiteralPath $zip).Hash.ToLowerInvariant())"
if ($WindowsOnly) { return }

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
    & docker run --rm -e CARGO_TARGET_DIR=/tmp/target -v "${PSScriptRoot}:/work" -w /work rust:bookworm bash -lc "apt-get update -qq && apt-get install -y -qq pkg-config libgtk-3-dev libxcb-render0-dev libxcb-shape0-dev libxcb-xfixes0-dev libxkbcommon-dev libssl-dev libgl1-mesa-dev dpkg-dev >/dev/null && bash ./build-linux.sh"
    if ($LASTEXITCODE -eq 0) { $linuxBuilt = $true }
} elseif ((Get-Command cargo-zigbuild -ErrorAction SilentlyContinue) -and (Get-Command zig -ErrorAction SilentlyContinue)) {
    Write-Host "Using cargo-zigbuild to cross-compile exam-server-rs for x86_64-unknown-linux-gnu..." -ForegroundColor Yellow
    New-Item -ItemType Directory -Force -Path $distLinux | Out-Null
    cargo zigbuild --locked --target-dir $targetDir --release --target x86_64-unknown-linux-gnu --manifest-path "$PSScriptRoot\exam-server-rs\Cargo.toml"
    if ($LASTEXITCODE -eq 0) {
        Copy-Item "$targetDir\x86_64-unknown-linux-gnu\release\exam-server-rs" "$distLinux\exam-server-rs" -Force
        $linuxBuilt = $true
    }
}

if (-not $linuxBuilt) {
    Write-Host "[Skipped Debian/Linux] 启动 Docker Desktop 后重跑本脚本即可自动产出 Debian 服务端 (.deb + ELF) 与 Linux 考生端，或在 Debian/Linux 上执行 ./build-linux.sh，或通过 GitHub Actions (.github/workflows/build-release.yml) 云端自动构建。" -ForegroundColor DarkYellow
}

Write-Host "`n=== [3/3 macOS] Attempting macOS (arm64) release build ===" -ForegroundColor Cyan
$macBuilt = $false
if ((Get-Command cargo-zigbuild -ErrorAction SilentlyContinue) -and (Get-Command zig -ErrorAction SilentlyContinue) -and $env:SDKROOT -and (Test-Path $env:SDKROOT)) {
    Write-Host "Using cargo-zigbuild + SDKROOT=$($env:SDKROOT) to cross-compile macOS..." -ForegroundColor Yellow
    New-Item -ItemType Directory -Force -Path $distMac | Out-Null
    cargo zigbuild --locked --target-dir $targetDir --release --target aarch64-apple-darwin --manifest-path "$PSScriptRoot\exam-server-rs\Cargo.toml"
    if ($LASTEXITCODE -eq 0) {
        Copy-Item "$targetDir\aarch64-apple-darwin\release\exam-server-rs" "$distMac\exam-server-rs-arm64" -Force
        $macBuilt = $true
    }
}

if (-not $macBuilt) {
    Write-Host "[Skipped macOS] Windows 本机缺少 Apple macOS SDK / Xcode 链接器；请在 Mac 上执行 ./build-macos.sh，或推送代码至 GitHub 自动运行 .github/workflows/build-release.yml 同时产出 macOS (arm64) 与 Linux 成品。" -ForegroundColor DarkYellow
}
