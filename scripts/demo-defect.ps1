param([string]$Go = 'go', [string]$OutputDirectory = 'evidence')
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$evidence = [IO.Path]::GetFullPath((Join-Path $root $OutputDirectory))
[IO.Directory]::CreateDirectory($evidence) | Out-Null
$temporary = [IO.Directory]::CreateTempSubdirectory('lr10-defect-').FullName
$sourceFile = Join-Path $temporary 'internal/web/server.go'
$pattern = '^TestLiteralFileLimit$/^20971520$'
try {
    foreach ($name in 'go.mod','internal') {
        Copy-Item -LiteralPath (Join-Path $root $name) -Destination $temporary -Recurse
    }
    Push-Location $temporary
    try {
        $before = (Get-FileHash -LiteralPath $sourceFile).Hash
        $original = [IO.File]::ReadAllBytes($sourceFile)
        $text = [IO.File]::ReadAllText($sourceFile)
        $correct = 'if len(file) > a.cfg.MaxFile {'
        $incorrect = 'if len(file) >= a.cfg.MaxFile {'
        if (($text.Split($correct, [StringSplitOptions]::None)).Length -ne 2) { throw 'Expected one exact boundary check' }
        & $Go test -count=1 -timeout 1m -json -run $pattern ./internal/web > (Join-Path $evidence 'defect-before.jsonl')
        if ($LASTEXITCODE -ne 0) { throw 'Healthy baseline failed' }
        try {
            [IO.File]::WriteAllText($sourceFile, $text.Replace($correct,$incorrect),[Text.UTF8Encoding]::new($false))
            & $Go test -count=1 -timeout 1m -json -run $pattern ./internal/web > (Join-Path $evidence 'defect-fail.jsonl')
            if ($LASTEXITCODE -eq 0 -or -not (Select-String -Quiet -SimpleMatch 'source bytes=20971520: got 413, want 200' -Path (Join-Path $evidence 'defect-fail.jsonl'))) {
                throw 'The specific boundary failure was not observed'
            }
        } finally { [IO.File]::WriteAllBytes($sourceFile,$original) }
        & $Go test -count=1 -timeout 1m -json -run $pattern ./internal/web > (Join-Path $evidence 'defect-restored.jsonl')
        if ($LASTEXITCODE -ne 0) { throw 'Restored implementation failed' }
        $after=(Get-FileHash -LiteralPath $sourceFile).Hash
        if ($before -ne $after -or $after -ne (Get-FileHash (Join-Path $root 'internal/web/server.go')).Hash) {throw 'Restoration mismatch'}
        [ordered]@{test=$pattern; healthy='PASS'; mutation='FAIL: HTTP 413 at 20971520 bytes'; restored='PASS'; originalLine=$correct; changedLine=$incorrect; beforeSHA256=$before; afterSHA256=$after} | ConvertTo-Json | Set-Content -Encoding utf8 (Join-Path $evidence 'controlled-defect.json')
    } finally { Pop-Location }
} finally {
    $base = [IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd('\','/')
    $resolved=(Resolve-Path -LiteralPath $temporary).Path
    if ((Split-Path $resolved) -eq $base -and (Split-Path $resolved -Leaf) -like 'lr10-defect-*') {Remove-Item -LiteralPath $resolved -Recurse -Force}
}
