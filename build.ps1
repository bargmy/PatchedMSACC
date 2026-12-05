[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$source = Join-Path $PSScriptRoot 'src'
$adapter = Join-Path $source 'adapter'
$output = Join-Path $PSScriptRoot 'build'
New-Item -ItemType Directory -Path $output -Force | Out-Null

$compilerOptions = @(
    '-nostdlib', '-Os', '-fno-stack-protector', '-fno-builtin',
    '-fms-extensions', '-Wall', '-Wextra', '-Werror',
    '-Wl,--subsystem,windows:6.1'
)
$adapterSources = @(
    'fiv_adapter.c', 'fiv_response.c', 'fiv_request.c', 'fiv_xml_response.c',
    'fiv_integration.c', 'fiv_management.c', 'fiv_keys_response.c',
    'fiv_connected_account.c', 'fiv_device_proof.c', 'fiv_device_enroll.c',
    'fiv_pic_setter.c', 'fiv_avatar_launcher.c', 'fiv_service_uri.c'
) | ForEach-Object { Join-Path $adapter $_ }
$adapterLibraries = @(
    '-lwinhttp', '-lwindowscodecs', '-lkernel32', '-lbcrypt', '-lncrypt',
    '-lxmllite', '-lshlwapi', '-ladvapi32', '-lole32', '-lshcore',
    '-luserenv', '-lwtsapi32', '-lnetapi32'
)

function Build-Arch {
    param([string]$Compiler, [string]$ArchOut)
    $archOutput = Join-Path $output $ArchOut
    New-Item -ItemType Directory -Path $archOutput -Force | Out-Null
    & $Compiler @compilerOptions -shared @adapterSources '-Wl,--entry,FivDllMain' -o (Join-Path $archOutput 'fiv_adapter.dll') @adapterLibraries
    if ($LASTEXITCODE -ne 0) { throw "Adapter build failed for $ArchOut" }
    $workerSource = Join-Path $source 'worker/fiv_avatar_worker.c'
    $workerLibraries = @('-lkernel32', '-ladvapi32', '-lole32', '-lwindowscodecs', '-lshell32')
    & $Compiler @compilerOptions $workerSource '-Wl,--entry,FivAvatarMain' -o (Join-Path $archOutput 'FireFiveAvatar.exe') @workerLibraries
    if ($LASTEXITCODE -ne 0) { throw "Avatar worker build failed for $ArchOut" }
}

$compiler64 = (Get-Command x86_64-w64-mingw32-clang -CommandType Application).Source
Build-Arch $compiler64 'x64'

$compiler86 = (Get-Command i686-w64-mingw32-clang -CommandType Application).Source
Build-Arch $compiler86 'x86'

Write-Output "Built the x64 and x86 adapter and avatar worker in $output"
