<#
.SYNOPSIS
    Builds openfortivpn for Windows, with MinGW-w64 and OpenSSL from MSYS2.

.DESCRIPTION
    The result is build\windows\openfortivpn.exe. It does not depend on any DLL
    other than wintun.dll, which is downloaded next to it.

.PARAMETER MsysRoot
    Where MSYS2 is installed. Detected by default.

.PARAMETER Environment
    MSYS2 environment to use: mingw64, ucrt64... By default, the first one that
    has both gcc and OpenSSL.

.PARAMETER Test
    Also build and run the tests, which need Python. They require neither
    administrator rights nor a VPN gateway.
#>
[CmdletBinding()]
param(
    [string] $MsysRoot,
    [ValidateSet('ucrt64', 'mingw64')]
    [string] $Environment,
    [switch] $Test
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$WintunVersion = '0.14.1'
$WintunSha256 = '07C256185D6EE3652E09FA55C0B673E2624B565E02C4B9091C79CA7D2F24EF51'

$root = $PSScriptRoot
$out = Join-Path $root 'build\windows'
$obj = Join-Path $out 'obj'

function Find-Toolchain {
    $roots = if ($MsysRoot) { @($MsysRoot) } else {
        @($env:MSYS2_ROOT, 'C:\msys64', 'C:\tools\msys64') | Where-Object { $_ }
    }
    $names = if ($Environment) { @($Environment) } else { @('ucrt64', 'mingw64') }
    foreach ($r in $roots) {
        foreach ($name in $names) {
            $prefix = Join-Path $r $name
            if ((Test-Path "$prefix\bin\gcc.exe") -and (Test-Path "$prefix\lib\libssl.a")) {
                return $prefix
            }
        }
    }
    throw @'
Could not find gcc and OpenSSL. Install MSYS2 from https://www.msys2.org, then run
in its terminal:
    pacman -S mingw-w64-ucrt-x86_64-gcc mingw-w64-ucrt-x86_64-openssl
'@
}

function Invoke-Tool([string] $Tool, [string[]] $Arguments) {
    & $Tool @Arguments
    if ($LASTEXITCODE -ne 0) {
        throw "$(Split-Path -Leaf $Tool) failed with exit code $LASTEXITCODE"
    }
}

# Compiles files in parallel and returns the paths of the objects.
function Invoke-Compile([string[]] $Sources, [string[]] $Flags) {
    $jobs = @()
    foreach ($source in $Sources) {
        while (@($jobs | Where-Object { -not $_.HasExited }).Count -ge [Environment]::ProcessorCount) {
            Start-Sleep -Milliseconds 20
        }
        $object = Join-Path $obj (($source -replace '[\\/]', '_') + '.o')
        Write-Host "  CC      $source"
        $job = Start-Process -FilePath $gcc -NoNewWindow -PassThru -WorkingDirectory $root `
            -ArgumentList ($Flags + @('-c', $source, '-o', "`"$object`""))
        $null = $job.Handle # or else ExitCode is not available
        $jobs += $job
        $object
    }
    $jobs | ForEach-Object { $_.WaitForExit() }
    if (@($jobs | Where-Object { $_.ExitCode -ne 0 }).Count) { throw 'Compilation failed' }
}

function Get-Wintun {
    $dll = Join-Path $out 'wintun.dll'
    if (Test-Path $dll) { return }

    Write-Host "  GET     wintun.dll"
    $zip = Join-Path $obj 'wintun.zip'
    $dir = Join-Path $obj 'wintun'
    Invoke-WebRequest -UseBasicParsing -OutFile $zip `
        "https://www.wintun.net/builds/wintun-$WintunVersion.zip"
    if ((Get-FileHash -Algorithm SHA256 $zip).Hash -ne $WintunSha256) {
        Remove-Item $zip
        throw 'The checksum of the Wintun archive is wrong'
    }
    Expand-Archive -Force $zip $dir
    Copy-Item "$dir\wintun\LICENSE.txt" (Join-Path $out 'wintun-LICENSE.txt')
    Copy-Item "$dir\wintun\bin\amd64\wintun.dll" $dll
}

$prefix = Find-Toolchain
$gcc = "$prefix\bin\gcc.exe"
$savedPath = $env:PATH
Push-Location $root
try {
    # gcc needs its own DLLs, and not the ones of another toolchain
    $env:PATH = "$prefix\bin;$env:SystemRoot\System32;$env:SystemRoot"
    New-Item -ItemType Directory -Force $obj | Out-Null
    Write-Host "Using $prefix"

    $configure = Get-Content -Raw configure.ac
    if ($configure -notmatch 'AC_INIT\(\[openfortivpn\], \[([\d.]+)\]\)') {
        throw 'Could not find the version in configure.ac'
    }
    $version = $Matches[1]
    $numbers = (($version -split '\.') + @('0', '0', '0', '0'))[0..3] -join ','

    $cflags = @(
        '-std=gnu11', '-O2', '-g', '-Wall', '-Wno-sign-compare'
        '-fstack-protector-strong'
        '-D_GNU_SOURCE', '-D_WIN32_WINNT=0x0A00', '-DNTDDI_VERSION=0x0A000000'
        '-DWIN32_LEAN_AND_MEAN', '-DNOMINMAX', '-D__USE_MINGW_ANSI_STDIO=1'
        '-DHAVE_USR_SBIN_PPP=0', '-DHAVE_USR_SBIN_PPPD=0', '-DHAVE_RESOLVCONF=0'
        '-DHAVE_PROC_NET_ROUTE=0'
        ('-DVERSION=\"{0}\"' -f $version), ('-DREVISION=\"v{0}\"' -f $version)
        '-DSYSCONFDIR=\"%APPDATA%\"'
        '-Isrc/windows/include', '-include', 'src/windows/compat.h'
    )
    $ldflags = @('-static', '-Wl,--dynamicbase,--nxcompat,--high-entropy-va')
    $libs = @('-lssl', '-lcrypto', '-lws2_32', '-liphlpapi', '-lcrypt32',
        '-lbcrypt', '-ladvapi32', '-luser32', '-lgdi32', '-lpthread')

    $common = @(
        'src/config.c', 'src/http.c', 'src/http_server.c', 'src/io.c', 'src/log.c'
        'src/main.c', 'src/tunnel.c', 'src/userinput.c', 'src/xml.c'
        'src/windows/cert.c', 'src/windows/compat.c', 'src/windows/ipv4.c'
        'src/windows/ppp.c', 'src/windows/pppd.c'
    )
    $objects = @(Invoke-Compile $common $cflags)
    $adapter = @(Invoke-Compile 'src/windows/adapter.c' $cflags)

    Write-Host '  RC      src/windows/openfortivpn.rc'
    $resource = Join-Path $obj 'openfortivpn.res.o'
    Invoke-Tool "$prefix\bin\windres.exe" @('-Isrc/windows',
        "-DVERSION_NUMBERS=$numbers", 'src/windows/openfortivpn.rc', $resource)

    Write-Host '  LD      openfortivpn.exe'
    Invoke-Tool $gcc ($ldflags + $objects + $adapter + @($resource, '-o',
            "$out\openfortivpn.exe") + $libs)
    Get-Wintun

    if ($Test) {
        # Same program, with a simulated network interface
        $fake = @(Invoke-Compile 'tests/windows/fake_adapter.c' $cflags)
        Invoke-Tool $gcc ($ldflags + $objects + $fake + @($resource, '-o',
                "$obj\openfortivpn-test.exe") + $libs)
        Invoke-Tool $gcc @('-static', '-o', "$obj\pinentry-test.exe",
            'tests/windows/fake_pinentry.c')
        Write-Host '  LD      fuzz_ppp.exe'
        Invoke-Tool $gcc ($cflags.Replace('\"', '"') + $ldflags + @(
                '-fsanitize=undefined', '-fsanitize-undefined-trap-on-error'
                'tests/windows/fuzz_ppp.c', 'src/windows/ppp.c'
                "$obj\src_windows_compat.c.o", "$obj\src_windows_cert.c.o"
                "$obj\src_log.c.o", '-o', "$obj\fuzz_ppp.exe") + $libs)
        $env:PATH = $savedPath
        Invoke-Tool "$obj\fuzz_ppp.exe" @((Get-Random -Maximum 1000000), '5')
        $env:OPENSSL = "$prefix\bin\openssl.exe"
        Invoke-Tool 'python' @('tests/windows/test_tunnel.py',
            "$obj\openfortivpn-test.exe")
    }
    Write-Host "Built $out\openfortivpn.exe"
} finally {
    $env:PATH = $savedPath
    Pop-Location
}
