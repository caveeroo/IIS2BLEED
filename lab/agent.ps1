# Lab job channel (isolated NemesIIS-Lab guest only).
# Watches W:\job.ps1, runs it elevated-in-place, writes W:\job.out, then waits again.
# Stop by creating W:\stop.
$ErrorActionPreference = 'Continue'
$share = 'W:\'
Write-Host "iis2bleed lab agent watching $share (create W:\stop to exit)"
while (-not (Test-Path (Join-Path $share 'stop'))) {
    $job = Join-Path $share 'job.ps1'
    if (Test-Path $job) {
        $stamp = Get-Date -Format 'HH:mm:ss'
        Write-Host "[$stamp] running job"
        $local = 'C:\Windows\Temp\job.ps1'
        Copy-Item $job $local -Force
        Remove-Item $job -Force
        $out = Join-Path $share 'job.out'
        try {
            $text = & powershell -NoProfile -ExecutionPolicy Bypass -File $local 2>&1 | Out-String
        } catch {
            $text = "AGENT-ERROR: $_"
        }
        Set-Content -Path $out -Value $text -Encoding UTF8
        Write-Host "[$stamp] done -> job.out ($($text.Length) chars)"
    }
    Start-Sleep -Milliseconds 700
}
Write-Host 'agent stopped'
