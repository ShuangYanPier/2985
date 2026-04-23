$ErrorActionPreference = "Continue"

$scriptPath = Split-Path -Parent $MyInvocation.MyCommand.Path
$testResultsFile = Join-Path $scriptPath "test_results.json"
$logFile = Join-Path $scriptPath "test_execution.log"

$emailFrom = "your-jenkins-email@example.com"
$emailTo = "fionachufifi@gmail.com"
$smtpServer = "smtp.example.com"
$smtpPort = 587
$smtpUser = "your-username"
$smtpPass = "your-password"

function Get-TestResults {
    param([string]$jsonPath)
    
    if (Test-Path $jsonPath) {
        $jsonContent = Get-Content $jsonPath -Raw | ConvertFrom-Json
        return $jsonContent
    }
    return $null
}

function Build-HtmlReport {
    param([PSObject]$testResults, [string]$buildStatus, [string]$buildNumber)
    
    $statusClass = if ($buildStatus -eq "SUCCESS") { "success" } elseif ($buildStatus -eq "UNSTABLE") { "unstable" } else { "failure" }
    $statusText = if ($buildStatus -eq "SUCCESS") { "SUCCESS" } elseif ($buildStatus -eq "UNSTABLE") { "UNSTABLE (with failures)" } else { "FAILURE" }
    
    $total = if ($testResults) { $testResults.summary.total } else { 0 }
    $passed = if ($testResults) { $testResults.summary.passed } else { 0 }
    $failed = if ($testResults) { $testResults.summary.failed } else { 0 }
    $warning = if ($testResults) { $testResults.summary.warning } else { 0 }
    $error = if ($testResults) { $testResults.summary.error } else { 0 }
    
    $passRate = if ($total -gt 0) { [math]::Round(($passed * 100 / $total), 2) } else { 0 }
    
    $detailsHtml = ""
    if ($testResults -and $testResults.test_cases) {
        foreach ($tc in $testResults.test_cases) {
            $statusIcon = if ($tc.status -eq "Pass") { "✅" } elseif ($tc.status -eq "Fail") { "❌" } else { "⚠️" }
            $rowClass = if ($tc.status -eq "Pass") { "pass" } elseif ($tc.status -eq "Fail") { "fail" } else { "warning" }
            
            $findingsHtml = ""
            if ($tc.findings -and $tc.findings.Count -gt 0) {
                $findingsHtml = "<div style='margin-top: 5px; padding-left: 20px; color: #FF6600;'>"
                $findingsHtml += "<strong>Findings:</strong><ul>"
                foreach ($f in $tc.findings) {
                    if ($f) { $findingsHtml += "<li>$f</li>" }
                }
                $findingsHtml += "</ul></div>"
            }
            
            $recommendationsHtml = ""
            if ($tc.recommendations -and $tc.recommendations.Count -gt 0) {
                $recommendationsHtml = "<div style='margin-top: 5px; padding-left: 20px; color: #0066CC;'>"
                $recommendationsHtml += "<strong>Recommendations:</strong><ul>"
                foreach ($r in $tc.recommendations) {
                    if ($r) { $recommendationsHtml += "<li>$r</li>" }
                }
                $recommendationsHtml += "</ul></div>"
            }
            
            $detailsHtml += @"
<div class="detail-item $rowClass">
    <div style="font-weight: bold;">$statusIcon $($tc.case_id) - $($tc.case_name): $($tc.status)</div>
    <div style="margin-top: 5px; color: #666;"><strong>Risk Level:</strong> $($tc.risk_level)</div>
$findingsHtml
$recommendationsHtml
</div>
"@
        }
    }
    
    $testDate = if ($testResults) { $testResults.test_date } else { "N/A" }
    $targetHostname = if ($testResults) { $testResults.target_hostname } else { "N/A" }
    $targetSystem = if ($testResults) { $testResults.target_system } else { "N/A" }
    
    $html = @"
<!DOCTYPE html>
<html>
<head>
    <meta charset="UTF-8">
    <style>
        body { font-family: Arial, sans-serif; line-height: 1.6; color: #333; padding: 20px; }
        .header { background: #f4f4f4; padding: 20px; border-radius: 5px; margin-bottom: 20px; }
        .success { color: #00AA00; font-weight: bold; }
        .unstable { color: #FFAA00; font-weight: bold; }
        .failure { color: #FF0000; font-weight: bold; }
        .summary { background: #e9e9e9; padding: 15px; border-radius: 5px; margin: 20px 0; }
        .detail-item { margin: 10px 0; padding: 10px; background: #f9f9f9; border-left: 4px solid #ccc; }
        .pass { border-left-color: #00AA00; }
        .fail { border-left-color: #FF0000; }
        .warning { border-left-color: #FFAA00; }
        .footer { margin-top: 30px; padding-top: 20px; border-top: 1px solid #ddd; color: #666; font-size: 12px; }
        table { border-collapse: collapse; width: 100%; margin-top: 15px; }
        th, td { border: 1px solid #ccc; padding: 8px; text-align: center; }
        th { background: #ddd; }
        .passed-cell { color: #00AA00; font-weight: bold; }
        .failed-cell { color: #FF0000; font-weight: bold; }
    </style>
</head>
<body>
    <div class="header">
        <h2>Security Test Execution Report</h2>
        <p><strong>Build Status:</strong> <span class="$statusClass">$statusText</span></p>
        <p><strong>Build Number:</strong> #$buildNumber</p>
        <p><strong>Test Date:</strong> $testDate</p>
    </div>

    <div class="summary">
        <h3>Test Summary</h3>
        <p><strong>Target Hostname:</strong> $targetHostname</p>
        <p><strong>Target System:</strong> $targetSystem</p>
        <table>
            <tr>
                <th>Total</th>
                <th>Passed</th>
                <th>Failed</th>
                <th>Warning</th>
                <th>Error</th>
                <th>Pass Rate</th>
            </tr>
            <tr>
                <td>$total</td>
                <td class="passed-cell">$passed</td>
                <td class="failed-cell">$failed</td>
                <td>$warning</td>
                <td>$error</td>
                <td><strong>$passRate%</strong></td>
            </tr>
        </table>
    </div>

    <div>
        <h3>Test Details</h3>
        $detailsHtml
    </div>

    <div class="footer">
        <p><strong>Important Notes:</strong></p>
        <ul>
            <li>This email is sent automatically by Jenkins CI/CD pipeline.</li>
            <li>Test failures or warnings may indicate security vulnerabilities that require attention.</li>
            <li>Please review the full test report for detailed information about any findings.</li>
            <li>For questions about this test, contact your DevOps or Security team.</li>
        </ul>
    </div>
</body>
</html>
"@
    
    return $html
}

function Send-EmailNotification {
    param(
        [string]$htmlBody,
        [string]$buildStatus,
        [string]$buildNumber,
        [string[]]$attachments = @()
    )
    
    $statusText = if ($buildStatus -eq "SUCCESS") { "SUCCESS" } elseif ($buildStatus -eq "UNSTABLE") { "UNSTABLE (with failures)" } else { "FAILURE" }
    
    $message = New-Object System.Net.Mail.MailMessage
    $message.From = $emailFrom
    $message.To.Add($emailTo)
    $message.Subject = "[Jenkins] Security Test $statusText - Build #$buildNumber"
    $message.IsBodyHtml = $true
    $message.Body = $htmlBody
    
    foreach ($attachmentPath in $attachments) {
        if (Test-Path $attachmentPath) {
            $attachment = New-Object System.Net.Mail.Attachment($attachmentPath)
            $message.Attachments.Add($attachment)
        }
    }
    
    $smtpClient = New-Object System.Net.Mail.SmtpClient($smtpServer, $smtpPort)
    $smtpClient.EnableSsl = $true
    $smtpClient.Credentials = New-Object System.Net.NetworkCredential($smtpUser, $smtpPass)
    
    try {
        $smtpClient.Send($message)
        Write-Host "Email sent successfully to: $emailTo"
    } catch {
        Write-Host "Failed to send email: $_"
    } finally {
        $message.Dispose()
        $smtpClient.Dispose()
    }
}

Write-Host "=== Security Test Report Email Script ==="
Write-Host "Script Path: $scriptPath"
Write-Host "Results File: $testResultsFile"

$testResults = Get-TestResults -jsonPath $testResultsFile

if ($testResults) {
    Write-Host "Test results loaded successfully."
    Write-Host "Total Tests: $($testResults.summary.total)"
    Write-Host "Passed: $($testResults.summary.passed)"
    Write-Host "Failed: $($testResults.summary.failed)"
} else {
    Write-Host "No test results found at: $testResultsFile"
}

Write-Host ""
Write-Host "Note: This script is a fallback option if Jenkins Email Extension Plugin is not available."
Write-Host "For production use, please configure the SMTP settings at the top of this script."
Write-Host ""
Write-Host "SMTP Configuration Required:"
Write-Host "  - emailFrom: Sender email address"
Write-Host "  - smtpServer: SMTP server address (e.g., smtp.gmail.com, smtp.office365.com)"
Write-Host "  - smtpPort: SMTP port (usually 587 for TLS)"
Write-Host "  - smtpUser: SMTP authentication username"
Write-Host "  - smtpPass: SMTP authentication password or app token"
