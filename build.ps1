param([switch]$Test,[switch]$Ui,[switch]$Live)
$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot
New-Item -ItemType Directory -Force -Path cache,dist,build | Out-Null
function Get-PackageArchive($Name,$Url,$Hash) {
    $file = "cache/$Name.zip"
    if (!(Test-Path $file)) { Invoke-WebRequest -UseBasicParsing $Url -OutFile $file }
    if ((Get-FileHash $file).Hash -ne $Hash) { throw "SHA256 mismatch: $Name" }
    Expand-Archive $file -DestinationPath "cache/$Name" -Force
}
Get-PackageArchive core 'https://github.com/SagerNet/sing-box/releases/download/v1.14.8/sing-box-1.14.8-windows-amd64.zip' '2D92EEBBFE43CBA7830EABAC506309A97BF7BA6B2E8BA54543DC49BAF3FB84F6'
Get-PackageArchive tun 'https://www.wintun.net/builds/wintun-0.14.1.zip' '07C256185D6EE3652E09FA55C0B673E2624B565E02C4B9091C79CA7D2F24EF51'
Get-PackageArchive yaml 'https://api.nuget.org/v3-flatcontainer/yamldotnet/16.3.0/yamldotnet.16.3.0.nupkg' 'E068BCC1243C46C8BFDFE2F27A026BFFF03CDE7C67D9F37C2CDD70BD24A9DFD4'
Get-PackageArchive web 'https://api.nuget.org/v3-flatcontainer/microsoft.web.webview2/1.0.3650.58/microsoft.web.webview2.1.0.3650.58.nupkg' '911A472128C82AC8BAA0C486C23342CC9DD6E7DC50D754E676726642CA065C60'
Copy-Item cache/web/lib/net462/Microsoft.Web.WebView2.Core.dll,cache/web/lib/net462/Microsoft.Web.WebView2.WinForms.dll,cache/web/runtimes/win-x64/native/WebView2Loader.dll dist -Force
Copy-Item cache/web/LICENSE.txt dist/WEBVIEW2-LICENSE.txt -Force
Copy-Item src/ui/*.txt dist -Force
$core='cache/core/sing-box-1.14.8-windows-amd64'
Copy-Item "$core/sing-box.exe",cache/tun/wintun/bin/amd64/wintun.dll,cache/yaml/lib/net47/YamlDotNet.dll dist -Force
Copy-Item "$core/LICENSE" dist/SING-BOX-LICENSE.txt -Force
Copy-Item cache/tun/wintun/LICENSE.txt dist/WINTUN-LICENSE.txt -Force
Copy-Item README.md,THIRD-PARTY.md dist -Force
$fx="$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319"
$opts=@('/nologo','/optimize+','/platform:x64','/codepage:65001','/r:dist/Microsoft.Web.WebView2.Core.dll,dist/Microsoft.Web.WebView2.WinForms.dll,System.Web.Extensions.dll,System.Web.dll,System.Security.dll,System.Net.Http.dll,System.Drawing.dll,System.Windows.Forms.dll,dist/YamlDotNet.dll','/resource:src/presets.json,presets','/resource:src/direct.json,direct')
foreach ($item in (Get-ChildItem src/ui/* -File -Exclude *.txt)) { $opts+="/resource:$($item.FullName),$($item.Name)" }
& "$fx\csc.exe" @opts /target:winexe /out:dist/PlusClient.exe /win32icon:src/plus.ico /win32manifest:src/app.manifest src\*.cs
if ($LASTEXITCODE) {throw 'Build failed'}
if ($Test) {
    & "$fx\csc.exe" @opts /target:exe /main:Tests /out:dist/Tests.exe src\*.cs tests\*.cs
    if ($LASTEXITCODE) {throw 'Test build failed'}
    try { if ($Live) { & .\dist\Tests.exe --live } elseif ($Ui) { & .\dist\Tests.exe --ui } else { & .\dist\Tests.exe }; if ($LASTEXITCODE) {throw 'Tests failed'} }
    finally { Remove-Item -LiteralPath dist/Tests.exe -ErrorAction SilentlyContinue }
}
if ($Live) { return }
$files=@('PlusClient.exe','sing-box.exe','wintun.dll','WebView2Loader.dll','Microsoft.Web.WebView2.Core.dll','Microsoft.Web.WebView2.WinForms.dll','YamlDotNet.dll','README.md','THIRD-PARTY.md','GEIST-OFL.txt','GPL-3.0.txt','NOTO-EMOJI-LICENSE.txt','SING-BOX-LICENSE.txt','WEBVIEW2-LICENSE.txt','WINTUN-LICENSE.txt')
$files | ForEach-Object { "$((Get-FileHash -LiteralPath "dist/$_").Hash) $_" } | Set-Content -Encoding ascii build/manifest.txt
Compress-Archive -LiteralPath @($files | ForEach-Object {"dist/$_"}) -DestinationPath build/runtime.zip -Force
& "$fx\csc.exe" /nologo /optimize+ /platform:x64 /codepage:65001 /target:winexe /out:build/PlusInternet.exe /win32icon:src/plus.ico /win32manifest:src/app.manifest /r:System.IO.Compression.dll,System.Windows.Forms.dll /resource:build/runtime.zip,bundle /resource:build/manifest.txt,manifest launcher\Launcher.cs src\Version.cs
if ($LASTEXITCODE) {throw 'Single file build failed'}
if ($Test) {
    $testRun=Start-Process -FilePath "$PSScriptRoot\build\PlusInternet.exe" -ArgumentList '--probe' -PassThru -Wait -WindowStyle Hidden
    if ($testRun.ExitCode) {throw 'Single file startup failed'}
}
"$((Get-FileHash build/PlusInternet.exe).Hash.ToLowerInvariant())  PlusInternet.exe" | Set-Content -Encoding ascii build/SHA256SUMS.txt
Get-Content build/SHA256SUMS.txt
