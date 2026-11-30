#requires -Version 7.4
param([ValidateSet('unit','integration','browser','defect','all')][string]$Suite='all',[string]$Go='go')
$ErrorActionPreference='Stop'
Push-Location (Join-Path $PSScriptRoot '..')
try {
    New-Item -ItemType Directory -Force evidence | Out-Null
    if ($Suite -in 'unit','all') {
        & $Go test -count=1 -timeout 3m -json ./internal/cryptobox > evidence/unit.jsonl
        if ($LASTEXITCODE -ne 0) { throw 'Unit tests failed. See evidence/unit.jsonl' }
    }
    if ($Suite -in 'integration','browser','all') {
        & $Go build -trimpath -buildvcs=false -o filecrypt.exe ./cmd/server
        if ($LASTEXITCODE -ne 0) { throw 'Build failed' }
    }
    if ($Suite -in 'integration','all') {
        & $Go test -count=1 -timeout 3m -json ./internal/web > evidence/http.jsonl
        if ($LASTEXITCODE -ne 0) { throw 'HTTP tests failed. See evidence/http.jsonl' }
        & node scripts/test-config.cjs filecrypt.exe evidence/config-after.json
        if ($LASTEXITCODE -ne 0) { throw 'Configured limits failed' }
        & node scripts/test-process.cjs filecrypt.exe
        if ($LASTEXITCODE -ne 0) { throw 'Process tests failed' }
    }
    if ($Suite -in 'browser','all') {
        & node scripts/test-browser.cjs filecrypt.exe
        if ($LASTEXITCODE -ne 0) { throw 'Browser tests failed' }
    }
    if ($Suite -in 'defect','all') {
        & ./scripts/demo-defect.ps1 -Go $Go
    }
    if ($Suite -eq 'all') {
        & $Go test -count=1 -timeout 3m -shuffle=on -json '-coverprofile=evidence/functional.out' ./... > evidence/functional.jsonl
        if ($LASTEXITCODE -ne 0) { throw 'Go test failed' }
        & $Go tool cover '-func=evidence/functional.out' > evidence/go-coverage.txt
        if ($LASTEXITCODE -ne 0) { throw 'Go coverage export failed' }
    }
} finally { Pop-Location }

