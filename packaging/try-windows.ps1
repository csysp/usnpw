# Installs the package in dist/, tries it, and removes it again.
$ErrorActionPreference = "Stop"
$PSNativeCommandUseErrorActionPreference = $true

function Assert($condition, $message) { if (-not $condition) { throw $message } }
# The entries in order. Empty ones, such as after a last semicolon, mean nothing and the installer drops them.
function UserPath {
    $path = (Get-Item HKCU:\Environment).GetValue("Path", "", "DoNotExpandEnvironmentNames")
    ($path -split ";" | Where-Object { $_ }) -join ";"
}

$version = [regex]::Match((Get-Content Cargo.toml -Raw), '(?m)^version = "(.*)"').Groups[1].Value
$bin = "$env:LOCALAPPDATA\usnpw\bin"
$before = UserPath

$setup = Start-Process (Get-Item dist\*-setup.exe) "/VERYSILENT /SUPPRESSMSGBOXES /NORESTART" -Wait -PassThru
Assert ($setup.ExitCode -eq 0) "The installer failed: $($setup.ExitCode)"
Assert ((UserPath) -eq (($bin, $before | Where-Object { $_ }) -join ";")) "PATH is wrong: $(UserPath)"
Assert ((& "$bin\usnpw.exe" --version) -eq "usnpw $version") "The command does not work"
Assert ((& "$bin\usnpw.exe" -l 40).Length -eq 40) "The command does not generate"
Assert (Test-Path "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\USnPw.lnk") "No Start menu entry"

$app = Start-Process "$bin\usnpw-app.exe" -PassThru
Start-Sleep 5
Assert (-not $app.HasExited) "The app stopped by itself: $($app.ExitCode)"
Stop-Process $app
$app.WaitForExit()

# The uninstaller hands over to a copy of itself, so wait for the folder to go.
Start-Process "$env:LOCALAPPDATA\usnpw\unins000.exe" "/VERYSILENT /SUPPRESSMSGBOXES" -Wait
for ($i = 0; (Test-Path $bin) -and $i -lt 30; $i++) { Start-Sleep 1 }
Assert (-not (Test-Path $bin)) "Files were left behind"
for ($i = 0; ((UserPath) -ne $before) -and $i -lt 10; $i++) { Start-Sleep 1 }
Assert ((UserPath) -eq $before) "PATH was not restored: $(UserPath)"
Write-Output "The packages work."
