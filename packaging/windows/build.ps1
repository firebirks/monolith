# Builds the Windows archive of the desktop client (packaging/README.md):
# the release binary, a README, the licences and the notices of the crates
# in the binary, in one zip that unpacks into a folder of its own. Run it
# from anywhere in the repository with PowerShell 7; it needs git, cargo
# and Python 3 as `python`. It writes to target\package\.
$ErrorActionPreference = 'Stop'

$root = git -C $PSScriptRoot rev-parse --show-toplevel
Set-Location $root
$version = (Select-String -Path Cargo.toml -Pattern '^version = "(.*)"$' |
    Select-Object -First 1).Matches.Groups[1].Value
$name = "monolith-desktop-$version-windows-x86_64"
$package = Join-Path $root 'target\package'
$out = Join-Path $package $name
$zip = Join-Path $package "$name.zip"
foreach ($path in @($out, $zip, "$zip.sha256")) {
    if (Test-Path $path) { Remove-Item $path -Recurse -Force }
}
New-Item -ItemType Directory -Path (Join-Path $out 'licenses') | Out-Null

# The commit the archive is made from, shown in Settings > About; marked
# when tracked files differ from it.
$commit = git rev-parse --short=12 HEAD
if (git status --porcelain --untracked-files=no) { $commit = "$commit-modified" }

# No symbols in the binary. The C runtime is linked in: Windows does not
# include VCRUNTIME140.dll, and without it the program would not start on a
# machine where no other program installed the Visual C++ runtime. Nothing
# else differs from a release build.
$rustflags = $env:RUSTFLAGS
try {
    $env:MONOLITH_COMMIT = $commit
    $env:CARGO_PROFILE_RELEASE_STRIP = 'symbols'
    $env:RUSTFLAGS = (@($rustflags, '-C target-feature=+crt-static') -ne $null) -join ' '
    cargo build --release --locked -p monolith-desktop
    if ($LASTEXITCODE -ne 0) { throw 'cargo build failed' }
} finally {
    Remove-Item Env:MONOLITH_COMMIT
    Remove-Item Env:CARGO_PROFILE_RELEASE_STRIP
    if ($null -eq $rustflags) { Remove-Item Env:RUSTFLAGS } else { $env:RUSTFLAGS = $rustflags }
}
# Where cargo built it, CARGO_TARGET_DIR included.
$built = (cargo metadata --format-version 1 --no-deps --locked | ConvertFrom-Json).target_directory
if ($LASTEXITCODE -ne 0) { throw 'cargo metadata failed' }
$hostTriple = (rustc -vV | Select-String '^host: (.*)$').Matches.Groups[1].Value

$program = Join-Path $built 'release\monolith-desktop.exe'
python packaging\windows\check_imports.py $program | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'the program needs a C runtime DLL' }
Copy-Item $program $out
Copy-Item 'packaging\windows\README.txt' $out
Copy-Item 'LICENSE' $out
Copy-Item 'crates\monolith-ui-kit\assets\licenses\*' (Join-Path $out 'licenses')
python packaging\notices.py $hostTriple (Join-Path $out 'THIRD-PARTY-NOTICES.txt')
if ($LASTEXITCODE -ne 0) { throw 'notices.py failed' }

Compress-Archive -Path $out -DestinationPath $zip
$hash = (Get-FileHash -Algorithm SHA256 $zip).Hash.ToLowerInvariant()
# LF, as sha256sum -c on Linux expects it.
[System.IO.File]::WriteAllText("$zip.sha256", "$hash  $name.zip`n", [System.Text.Encoding]::ASCII)
Get-Content "$zip.sha256"
