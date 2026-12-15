# Windows wrapper: .\run-public.ps1 --root D:\project
$py = (Get-Command python -ErrorAction SilentlyContinue).Source
if (-not $py) { $py = (Get-Command py -ErrorAction SilentlyContinue).Source }
if (-not $py) { throw "python not found on PATH" }
& $py "$PSScriptRoot\run_public.py" @args
