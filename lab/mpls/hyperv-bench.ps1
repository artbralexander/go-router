# Runs the MPLS dataplane equivalence tests and the benchmark of the MPLS backends
# (lab/mpls/bench-vm.sh) in a throwaway Hyper-V VM booted from the router image. Unlike
# run.sh --bench (QEMU without KVM), the CPU is not emulated, so the rates are absolute
# for this host, and the image's kernel has MPLS, so "linux" is measured too.
#
#   .\lab\mpls\hyperv-bench.ps1 [-Image vm\out\bgprouter.vhdx] [-Cpus 10] [-Quick]
#
# Not elevated, it builds the test binary and a data disk with Docker (unnamed --rm
# containers). Then it asks for elevation (Hyper-V needs it) and, elevated, creates the VM
# "bgprouter-mpls-bench" with no network adapter, drives its serial console through a
# named pipe, and removes the VM. The console log is vm/stage/mpls-hyperv/console.log and
# the report vm/stage/mpls/bench-hyperv.md. The bench uses up to 8 cores and needs one
# more vCPU for itself.
param(
  [string]$Image = "",
  [int]$Cpus = 10,
  [int64]$Memory = 4GB,
  [switch]$Quick,
  [switch]$VMPhase,
  [string]$Work = ""
)
$ErrorActionPreference = "Stop"
$root = Split-Path (Split-Path $PSScriptRoot)
if (-not $Image) { $Image = Join-Path $root "vm\out\bgprouter.vhdx" }
if (-not $Work) { $Work = Join-Path $root "vm\stage\mpls-hyperv" }
$name = "bgprouter-mpls-bench"

if (-not $VMPhase) {
  if (-not (Test-Path $Image)) { throw "Image not found: $Image (build it with vm/build.sh)" }
  New-Item -ItemType Directory -Force $Work | Out-Null
  $files = Join-Path $Work "files"
  Remove-Item -Recurse -Force $files -ErrorAction SilentlyContinue
  New-Item -ItemType Directory -Force $files | Out-Null
  Copy-Item (Join-Path $PSScriptRoot "bench-vm.sh") $files
  if (-not $Quick) { New-Item -ItemType File (Join-Path $files "full") | Out-Null }
  Remove-Item -Force (Join-Path $Work "*") -Include data.img, data.vhdx, done, console.log, transcript.txt -ErrorAction SilentlyContinue
  "building the test binary"
  docker run --rm -v "${root}:/src:ro" -v "${files}:/o" -w /src -e CGO_ENABLED=0 golang:1.24-alpine go test -c -o /o/bgprouter.test .
  if ($LASTEXITCODE) { throw "go test -c failed" }
  "building the data disk"
  docker run --rm -v "${Work}:/work" alpine:3.21 sh -c "apk add -q e2fsprogs qemu-img >/dev/null && truncate -s 96M /work/data.img && mkfs.ext4 -q -F -L mplsbench -d /work/files /work/data.img && qemu-img convert -f raw -O vhdx -o subformat=dynamic /work/data.img /work/data.vhdx && rm /work/data.img"
  if ($LASTEXITCODE) { throw "data disk failed" }
  Copy-Item $Image (Join-Path $Work "boot.vhdx") -Force
  "starting the elevated part; its console log is $Work\console.log"
  $a = @("-NoProfile", "-ExecutionPolicy", "Bypass", "-File", "`"$PSCommandPath`"", "-VMPhase", "-Work", "`"$Work`"", "-Cpus", $Cpus, "-Memory", $Memory)
  Start-Process powershell -Verb RunAs -ArgumentList $a
  return
}

# ---- elevated: the VM ----
$log = Join-Path $Work "console.log"
$done = Join-Path $Work "done"
# opened once, shared, so that a reader following the log cannot make a write fail
$logW = New-Object System.IO.StreamWriter([System.IO.File]::Open($log, "Append", "Write", "ReadWrite"))
$logW.AutoFlush = $true
function Note([string]$m) { $logW.Write("`r`n### $(Get-Date -Format s) $m`r`n") }
Start-Transcript -Path (Join-Path $Work "transcript.txt") -Force | Out-Null
try {
  $old = Get-VM -Name $name -ErrorAction SilentlyContinue
  if ($old) { Stop-VM $old -TurnOff -Force -ErrorAction SilentlyContinue; Remove-VM $old -Force }
  $vm = New-VM -Name $name -Generation 1 -MemoryStartupBytes $Memory -VHDPath (Join-Path $Work "boot.vhdx") -Path $Work
  Get-VMNetworkAdapter -VMName $name | Remove-VMNetworkAdapter
  Set-VMProcessor $vm -Count $Cpus
  Set-VMMemory $vm -DynamicMemoryEnabled $false
  Set-VM $vm -AutomaticCheckpointsEnabled $false -CheckpointType Disabled
  Add-VMScsiController -VMName $name -ErrorAction SilentlyContinue
  Add-VMHardDiskDrive -VMName $name -ControllerType SCSI -Path (Join-Path $Work "data.vhdx")
  $pipeName = "bgprouter-mpls-bench-$PID"
  Set-VMComPort -VMName $name -Number 1 -Path "\\.\pipe\$pipeName"
  Note "VM created: $Cpus vCPU, $($Memory / 1MB) MiB"
  Start-VM $vm

  $pipe = New-Object System.IO.Pipes.NamedPipeClientStream(".", $pipeName, [System.IO.Pipes.PipeDirection]::InOut, [System.IO.Pipes.PipeOptions]::Asynchronous)
  $pipe.Connect(30000)
  $buf = New-Object byte[] 65536
  $script:seen = New-Object System.Text.StringBuilder
  $pending = $null
  function Send([string]$s) { $b = [Text.Encoding]::ASCII.GetBytes($s); $pipe.Write($b, 0, $b.Length); $pipe.Flush() }
  # reads until $pattern appears after the last match, or $secs pass; returns $true on a match
  function Expect([string]$pattern, [int]$secs, [string]$poke = "") {
    $deadline = (Get-Date).AddSeconds($secs)
    $nextPoke = (Get-Date).AddSeconds(30)
    while ((Get-Date) -lt $deadline) {
      if (-not $script:pending) { $script:pending = $pipe.ReadAsync($buf, 0, $buf.Length) }
      if ($script:pending.Wait(1000)) {
        $n = $script:pending.Result; $script:pending = $null
        if ($n -le 0) { throw "console closed" }
        $t = [Text.Encoding]::ASCII.GetString($buf, 0, $n)
        $logW.Write($t)
        [void]$script:seen.Append($t)
        $i = $script:seen.ToString().IndexOf($pattern)
        if ($i -ge 0) { [void]$script:seen.Remove(0, $i + $pattern.Length); return $true }
      }
      if ($poke -and (Get-Date) -gt $nextPoke) { Send $poke; $nextPoke = (Get-Date).AddSeconds(30) }
    }
    return $false
  }
  if (-not (Expect "login:" 300 "`r")) { throw "no login prompt" }
  Send "linux`r"
  if (-not (Expect "assword:" 30)) { throw "no password prompt" }
  Send "bgprouter`r"
  if (-not (Expect "# " 60)) { throw "no shell" }
  Send "stty -echo; mkdir -p /mnt && mount `$(findfs LABEL=mplsbench 2>/dev/null || echo /dev/sdb) /mnt && sh /mnt/bench-vm.sh; echo '=== RUNNER' 'EXIT'`r"
  if (-not (Expect "=== RUNNER EXIT" 14400)) { throw "benchmark did not finish in 4 hours" }
  Send "poweroff`r"
  Note "finished"
} catch {
  $err = "ERROR: $($_.Exception.Message)`r`n$($_.ScriptStackTrace)"
  $err
  try { Note $err } catch { "cannot write the log: $($_.Exception.Message)" }
} finally {
  if ($pipe) { $pipe.Dispose() }
  $vm = Get-VM -Name $name -ErrorAction SilentlyContinue
  if ($vm) {
    Start-Sleep 10
    Stop-VM $vm -TurnOff -Force -ErrorAction SilentlyContinue
    Remove-VM $vm -Force
  }
  Remove-Item -Recurse -Force (Join-Path $Work $name) -ErrorAction SilentlyContinue
  $logW.Dispose()
  $text = (Get-Content $log -Raw) -replace "`r", ""
  $m = [regex]::Match($text, "(?s)=== BENCH REPORT START\n(.*?)=== BENCH REPORT END")
  if ($m.Success) {
    $out = Join-Path (Split-Path $Work) "mpls\bench-hyperv.md"
    New-Item -ItemType Directory -Force (Split-Path $out) | Out-Null
    Set-Content -Path $out -Value $m.Groups[1].Value -Encoding utf8
    Add-Content -Path $log -Value "### report: $out"
  }
  Set-Content -Path $done -Value "done"
  Stop-Transcript | Out-Null
}
