# run-ait-1201.ps1 - Module A on the labelled AIT-ADS sample (alerts_ait.jsonl), three local models. 1 Dec 2026.
# Waits until run-1201.ps1 has finished. ASCII only. Resumable: rerun to fill gaps.
Set-Location $PSScriptRoot
$log = "run-ait-1201.log"
function Note($s) { Add-Content -Path $log -Encoding ascii -Value ("{0} {1}" -f (Get-Date -Format s), $s) }
function MemGB() { [math]::Round((Get-CimInstance Win32_OperatingSystem).FreePhysicalMemory / 1MB, 1) }
function FreeGB() { [math]::Round((Get-PSDrive C).Free / 1GB, 1) }
function PrevDone() {
  if (Select-String -Path "run-1201.log" -Pattern "=== end run-1201" -Quiet) { return $true }
  $p = $null
  if (Test-Path "run-1201.pid") { $p = Get-Process -Id ([int](Get-Content "run-1201.pid" | Select-Object -First 1)) -ErrorAction SilentlyContinue }
  return ($null -eq $p)
}
function Tri($model, $out, $first) {
  $a = "node triage_v2.mjs --alerts alerts_ait.jsonl --model $model --out $out --tag main --seed 42"
  if ($first) { $a += " --first $first" }
  Note "BEGIN $a | RAM avail GB $(MemGB)"
  cmd /c "$a >> $log 2>&1"
  Note "END $a | exit $LASTEXITCODE"
}
$models = @(
  @{ name = "llama3.1:8b"; out = "results_ait_llama31-8b.jsonl" },
  @{ name = "qwen2.5:7b"; out = "results_ait_qwen25-7b.jsonl" },
  @{ name = "llama3.2:3b"; out = "results_ait_llama32-3b.jsonl" }
)
Note "=== waiting for run-1201 | disk free GB $(FreeGB) ==="
$waited = 0
while (-not (PrevDone)) { Start-Sleep -Seconds 60; $waited++; if ($waited -gt 480) { Note "ABORT: run-1201 still running after 8 h"; exit 1 } }
Start-Sleep -Seconds 20
Note "=== start run-ait-1201 | waited min $waited | RAM avail GB $(MemGB) | disk free GB $(FreeGB) ==="
# Pass 1: the first 160 alerts of the seeded order for every model (a random half of the sample).
# Pass 2: the rest. Pass 3: retry of anything that failed.
foreach ($first in @(160, $null, $null)) {
  foreach ($m in $models) {
    Tri $m.name $m.out $first
    cmd /c "ollama stop $($m.name) >> $log 2>&1"
  }
}
Note "=== end run-ait-1201 | RAM avail GB $(MemGB) | disk free GB $(FreeGB) ==="
