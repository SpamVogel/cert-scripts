<#
.SYNOPSIS
KB5062710 Windows Secure Boot Certificates 2023

.DESCRIPTION
Checks wether the system has been updated to use the new Windows Secure Boot Certificates 2023.
Optional: Use after Update-WinSecBootUEFI2023.ps1 for verification. 

.NOTES
https://learn.microsoft.com/en-us/powershell/module/secureboot/?view=windowsserver2016-ps

.LINK
https://support.microsoft.com/en-us/topic/windows-secure-boot-certificate-expiration-and-ca-updates-7ff40d33-95dc-4c3c-8725-a9b95457578e
https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/windows-secure-boot-key-creation-and-management-guidance?view=windows-10#14-signature-databases-db-and-dbx
https://support.microsoft.com/en-us/topic/registry-key-updates-for-secure-boot-windows-devices-with-it-managed-updates-a7be69c9-4634-42e1-9ca1-df06f43f360d
https://techcommunity.microsoft.com/blog/windows-itpro-blog/updating-microsoft-secure-boot-keys/4055324
#>
param (
    [switch]$checkMountvolS = $false
)

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Host "Restarting with Administrator privileges..."
    Start-Process powershell.exe -Verb RunAs -ArgumentList "-ExecutionPolicy Bypass -File `"$PSCommandPath`""
    exit
}

# At this point the script runs with admin privileges
Write-Host "Running as Administrator"

Write-Host "SecureBoot is enabled: $(Confirm-SecureBootUEFI)"

$testSecBootEntry = {
    param($uefiVar, $cert) 
    $check = ([System.Text.Encoding]::ASCII.GetString((Get-SecureBootUEFI $uefiVar).bytes) -match $cert)
    if($check){
        Write-Host "$uefiVar does contain $cert" -ForegroundColor Green
    }else{
        Write-Host "$uefiVar doesn't contain $cert" -ForegroundColor Red
    }
}
Write-Host "Verifying active system: "
&$testSecBootEntry "KEK" "Microsoft Corporation KEK 2K CA 2023"
&$testSecBootEntry "db" "Windows UEFI CA 2023"
&$testSecBootEntry "db" "Microsoft UEFI CA 2023"
&$testSecBootEntry "db" "Microsoft Option ROM UEFI CA 2023"

Write-Host "Verifying bios default variables: "
&$testSecBootEntry "KEKdefault" "Microsoft Corporation KEK 2K CA 2023"
&$testSecBootEntry "dbdefault" "Windows UEFI CA 2023"
&$testSecBootEntry "dbdefault" "Microsoft UEFI CA 2023"
&$testSecBootEntry "dbdefault" "Microsoft Option ROM UEFI CA 2023"

if($checkMountvolS){
    Write-Host "Verifying Certificate with which the Boot-Manager is signed: "
    mountvol S: /s
    Write-Host "Expected Boot-Manager Issuer: CN=Windows UEFI CA 2023, O=Microsoft Corporation, C=US"
    Get-PfxCertificate -FilePath "S:\EFI\Microsoft\Boot\bootmgfw.efi" | Format-List Issuer, Subject, NotBefore, NotAfter
    Write-Host "Information: Certificate chain remains 2010/2011 for backwards compatability"
    $sig = Get-AuthenticodeSignature "S:\EFI\Microsoft\Boot\bootmgfw.efi"
    $chain = New-Object System.Security.Cryptography.X509Certificates.X509Chain
    $chain.Build($sig.SignerCertificate)
    $chain.ChainElements |
    ForEach-Object {
        $_.Certificate | Format-List Subject,Issuer,NotBefore,NotAfter
    }
    mountvol S: /d
}

Write-Host "Verifying registry values:"
$getSecBootRegKey = {
    param($dic, $regKey, $expectedValue) 
    $value = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\$dic" -Name $regKey).$regKey
    Write-Host "$regKey`: $value " -NoNewline
    if($value -eq $expectedValue){
        Write-Host "as expected" -ForegroundColor Green
    }else{
        Write-Host "not as expected: $expectedValue" -ForegroundColor Red
    }
}
&$getSecBootRegKey "SBAT\" "UpdateStatus" 3
&$getSecBootRegKey "Servicing\" "WindowsUEFICA2023Capable" 2
&$getSecBootRegKey "Servicing\" "UEFICA2023Status" "Updated"
&$getSecBootRegKey "State\" "UEFISecureBootEnabled" 1

&$getSecBootRegKey "" "AvailableUpdates" 0
$availableUpdates = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\" -Name AvailableUpdates).AvailableUpdates
if($availableUpdates -ne 0){
    $completed = 0x5944 - $availableUpdates
    Write-Host "AvailableUpdates: $("0x{0:X4}" -f $availableUpdates)"
    Write-Host "Complete: $("0x{0:X4}" -f $completed)"
    
    $flags = @{
        0x0040 = 'Windows UEFI CA 2023'
        0x0800 = 'Microsoft UEFI CA 2023'
        0x1000 = 'Microsoft Option ROM UEFI CA 2023'
        0x0004 = 'Microsoft Corporation KEK 2K CA 2023'
        0x0100 = 'Activate Windows UEFI CA 2023 signed Boot-Manager'
        0x4000 = 'Info: Check registry-key UEFICA2023Status equals "Updated"'
    }
    foreach ($flag in $flags.Keys) {
        if (($completed -band $flag) -eq $flag) {
            Write-Host ("{0,-9} {1,-6} - {2}" -f "[OK]", ("0x{0:X4}" -f $flag), $flags[$flag]) -ForegroundColor Green
        }else {
            Write-Host ("{0,-9} {1,-6} - {2}" -f "[MISSING]", ("0x{0:X4}" -f $flag), $flags[$flag]) -ForegroundColor Red
        }
    }
}

Get-WinEvent -ProviderName Microsoft-Windows-TPM-WMI -MaxEvents 10 | Format-List TimeCreated, LevelDisplayName, Id, Message

reg query "HKLM\SYSTEM\CurrentControlSet\Control\SecureBoot\" /S

$shell = New-Object -ComObject WScript.Shell
$shell.SendKeys("^{HOME}")
pause