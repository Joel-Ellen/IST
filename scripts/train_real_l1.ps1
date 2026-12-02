param(
    [Parameter(Mandatory=$true)][string]$ModelOut,
    [string]$Dataset = "datasets/prepared/unsw2016-full-device-heldout-v1"
)
$ErrorActionPreference = "Stop"
$projectRoot = Split-Path -Parent $PSScriptRoot
$python = Join-Path $projectRoot ".venv/Scripts/python.exe"
$dataPath = if ([IO.Path]::IsPathRooted($Dataset)) { $Dataset } else { Join-Path $projectRoot $Dataset }
$modelPath = if ([IO.Path]::IsPathRooted($ModelOut)) { $ModelOut } else { Join-Path $projectRoot $ModelOut }
$reportPath = Join-Path $dataPath "preparation_report.json"
if (-not (Test-Path -LiteralPath $reportPath)) { throw "Missing verified preparation report" }
$report = Get-Content -LiteralPath $reportPath -Raw | ConvertFrom-Json
if (-not $report.readiness.exploratory_m1_training) { throw "Dataset is not prepared for training" }
& $python -m campus_aegis.training.validate --dataset $dataPath
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
Write-Output "Exploratory real-data M1 only; this is not ten-class campus acceptance."
& $python -m campus_aegis.cli model train --dataset $dataPath --out $modelPath --balanced
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
foreach ($partition in @("dev", "test")) {
    $reportDir = Join-Path $modelPath ("evaluation-" + $partition)
    & $python -m campus_aegis.cli eval run --dataset $dataPath --model-path $modelPath --predictors trained,fusion --metrics M1 --split $partition --no-record --report-dir $reportDir
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}
