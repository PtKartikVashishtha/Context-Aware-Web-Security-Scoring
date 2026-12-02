$pptPath = (Resolve-Path "docs/CAQ_WSRA_Minor_Project_Presentation_Final.pptx").Path
$outDir = (Join-Path (Get-Location) "scratch/slide_renders")
if (-not (Test-Path $outDir)) { New-Item -ItemType Directory -Path $outDir }

$ppApp = New-Object -ComObject PowerPoint.Application
try {
    $presentation = $ppApp.Presentations.Open($pptPath, [Microsoft.Office.Core.MsoTriState]::msoTrue, [Microsoft.Office.Core.MsoTriState]::msoFalse, [Microsoft.Office.Core.MsoTriState]::msoFalse)
    $slideCount = $presentation.Slides.Count
    Write-Host "Opened presentation with $slideCount slides."
    for ($i = 1; $i -le $slideCount; $i++) {
        $outFile = Join-Path $outDir ("slide_{0:D2}.png" -f $i)
        $presentation.Slides.Item($i).Export($outFile, "PNG", 1920, 1080)
        Write-Host "Exported slide $i to $outFile"
    }
    $presentation.Close()
} finally {
    $ppApp.Quit()
    [System.Runtime.Interopservices.Marshal]::ReleaseComObject($ppApp) | Out-Null
}
