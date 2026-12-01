#requires -Version 7.4
param([string]$Application = 'go', [string]$Python = 'python', [string]$PlaywrightModules)
$ErrorActionPreference='Stop'
$base = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$bundle = Join-Path $base 'stage4-source.bundle'
if (!(Test-Path -LiteralPath $bundle)) { throw 'stage4-source.bundle missing' }
$container = [IO.Directory]::CreateTempSubdirectory('lr10-reproduce-').FullName
$checkout = Join-Path $container 'src'
$stamp = [DateTime]::UtcNow.ToString('yyyyMMddTHHmmssfffffffZ')
$out = Join-Path $base "evidence/reproduction/$stamp"
New-Item $out -Type Directory | Out-Null
$report = [ordered]@{status='FAIL';actor='assistant or operator of this run';started_utc=[DateTime]::UtcNow.ToString('o'); shell=$PSVersionTable.PSVersion.ToString();steps=@()}
$vars=@('GOCACHE','GOMODCACHE','GOTOOLCHAIN','NODE_PATH','GOWORK')
$previous=@{}
foreach($name in $vars){$previous[$name]=[Environment]::GetEnvironmentVariable($name)}
try {
    & git -c core.autocrlf=false clone --quiet --branch lr10-stage4 -- $bundle $checkout
    if ($LASTEXITCODE -ne 0) {throw 'Git clone failed'}
    Push-Location $checkout
    try {
        $report.revision=(& git rev-parse HEAD)
        $report.initialExePresent=Test-Path filecrypt.exe
        $report.initialTestResults=@(Get-ChildItem evidence -File -Recurse | Where-Object Name -ne 'load-plan.json').Count
        $report.initialGitStatus=((& git status --porcelain) -join '')
        if ($report.initialExePresent -or $report.initialTestResults -or $report.initialGitStatus){throw 'Unclean checkout'}
        $env:GOCACHE=Join-Path $container 'go-cache'
        $env:GOMODCACHE=Join-Path $container 'go-modules'
        $report.initialGoCachePresent=Test-Path $env:GOCACHE
        $report.initialModuleCachePresent=Test-Path $env:GOMODCACHE
        $env:GOTOOLCHAIN='local'
        $env:GOWORK='off'
        if ($PlaywrightModules) {$env:NODE_PATH=$PlaywrightModules}
        $report.go=(& $Application version); if ($LASTEXITCODE -ne 0){throw 'Go unavailable'}
        $report.python=(& $Python --version); if ($LASTEXITCODE -ne 0){throw 'Python unavailable'}
        $report.node=(& node -v); if ($LASTEXITCODE -ne 0){throw 'Node unavailable'}
        $report.playwright=(& node -p "require('playwright/package.json').version"); if ($LASTEXITCODE -ne 0){throw 'Supply the directory containing the installed playwright package with -PlaywrightModules'}
        $report.git=(& git --version)
        & ./scripts/test-functional.ps1 -Suite all -Go $Application *> (Join-Path $out 'functional-console.txt')
        if($LASTEXITCODE -ne 0){throw 'Functional checks failed'}
        $report.steps += 'functional-all PASS'
        $report.executableSHA256=(Get-FileHash filecrypt.exe).Hash.ToLowerInvariant()
        $plan=Get-Content evidence/load-plan.json -Raw | ConvertFrom-Json
        if($report.executableSHA256 -ne $plan.app_sha256){throw 'Built executable hash differs'}
        $report.steps += 'binary SHA-256 matched'
        & $Python scripts/test-load.py *> (Join-Path $out 'load-console.txt')
        if($LASTEXITCODE -ne 0){throw 'Clean load suite failed'}
        $report.steps += 'load suite PASS'
        $report.status='PASS'
    } finally {
        if(Test-Path evidence){Copy-Item -LiteralPath evidence -Destination (Join-Path $out 'evidence') -Recurse}
        Pop-Location
    }
} catch {
    $report.error=$_.Exception.Message
    throw
} finally {
    $report.ended_utc=[DateTime]::UtcNow.ToString('o')
    $report | ConvertTo-Json -Depth 6 | Set-Content -Encoding utf8 (Join-Path $out 'clean-run.json')
    foreach($name in $vars){[Environment]::SetEnvironmentVariable($name,$previous[$name])}
    $tmp=[IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd('\','/')
    $actual=(Resolve-Path -LiteralPath $container).Path
    if ((Split-Path $actual) -eq $tmp -and (Split-Path $actual -Leaf) -like 'lr10-reproduce-*'){Remove-Item -LiteralPath $actual -Recurse -Force}
    Write-Host $out
}

