# Creates a Hyper-V generation 1 VM from vm/out/bgprouter.vhdx. Run in an elevated PowerShell.
#   .\vm\make-vm.ps1 [-Name bgprouter] [-Switch "Default Switch"] [-Start]
param(
  [string]$Name = "bgprouter",
  [string]$Switch = "Default Switch",
  [string]$Disk = (Join-Path $PSScriptRoot "out\bgprouter.vhdx"),
  [int]$Cpus = 2,
  [int64]$Memory = 1GB,
  [switch]$Start
)
$ErrorActionPreference = "Stop"
if (-not (Test-Path $Disk)) { throw "Disk image not found: $Disk (run vm/build.sh first)" }
$dir = Join-Path (Get-VMHost).VirtualMachinePath $Name
New-Item -ItemType Directory -Force $dir | Out-Null
$vhd = Join-Path $dir "$Name.vhdx"
Copy-Item $Disk $vhd -Force
$vm = New-VM -Name $Name -Generation 1 -MemoryStartupBytes $Memory -VHDPath $vhd -SwitchName $Switch
Set-VMProcessor $vm -Count $Cpus
Set-VMMemory $vm -DynamicMemoryEnabled $false
Set-VM $vm -AutomaticCheckpointsEnabled $false
if ($Start) { Start-VM $vm }
"Created VM '$Name'. Connect with: vmconnect localhost $Name  (root / bgprouter)"
