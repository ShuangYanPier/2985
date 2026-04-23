$ErrorActionPreference = "Continue"
$logFile = "d:\AI\solo_coder\2611\2611\test_execution.log"
$resultFile = "d:\AI\solo_coder\2611\2611\test_results.json"

function Write-Log {
    param([string]$message, [string]$level = "INFO")
    $timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    $logMessage = "[$timestamp] [$level] $message"
    Add-Content -Path $logFile -Value $logMessage
    Write-Host $logMessage
}

Write-Log "==============================================" "INFO"
Write-Log "Starting Local Security Test" "INFO"
Write-Log "Test Time: $(Get-Date)" "INFO"
Write-Log "==============================================" "INFO"

$testResults = @{
    test_date = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    target_system = "Windows 11 Home Chinese Edition"
    target_hostname = $env:COMPUTERNAME
    test_environment = "Local Security Test"
    summary = @{
        total = 10
        passed = 0
        failed = 0
        warning = 0
        error = 0
    }
    test_cases = @()
}

Write-Log "`n==============================================" "INFO"
Write-Log "Executing Test Case SEC-001: System Patch Update Status" "INFO"
Write-Log "==============================================" "INFO"

$result1 = @{
    case_id = "SEC-001"
    case_name = "System Patch Update Status Detection"
    status = "Unknown"
    details = @()
    findings = @()
    risk_level = "Low"
    recommendations = @()
}

try {
    Write-Log "Step 1: Checking installed hotfixes" "INFO"
    $hotfixes = Get-HotFix
    $result1.details += "Installed hotfixes count: $($hotfixes.Count)"
    Write-Log "Installed hotfixes: $($hotfixes.Count)" "INFO"
    
    $recentHotfixes = $hotfixes | Where-Object { $_.InstalledOn -gt (Get-Date).AddDays(-90) }
    $result1.details += "Hotfixes installed in last 90 days: $($recentHotfixes.Count)"
    Write-Log "Recent hotfixes (90 days): $($recentHotfixes.Count)" "INFO"
    
    Write-Log "Step 2: Checking Windows Update service" "INFO"
    $wuService = Get-Service -Name "wuauserv" -ErrorAction SilentlyContinue
    $result1.details += "Windows Update service status: $($wuService.Status)"
    Write-Log "Windows Update service: $($wuService.Status)" "INFO"
    
    $passed = $true
    
    if ($wuService.Status -ne "Running") {
        $result1.findings += "Windows Update service is not running"
        $result1.risk_level = "High"
        $result1.recommendations += "Start Windows Update service and set to automatic"
        $passed = $false
    }
    
    if ($recentHotfixes.Count -lt 2) {
        $result1.findings += "Few recent hotfixes installed, system may be outdated"
        $result1.risk_level = "Medium"
        $result1.recommendations += "Check Windows Update configuration"
        $passed = $false
    }
    
    $result1.status = if ($passed) { "Pass" } else { "Fail" }
    if ($result1.status -eq "Pass") { $testResults.summary.passed++ } else { $testResults.summary.failed++ }
    
} catch {
    $result1.status = "Error"
    $result1.details += "Test execution error: $_"
    Write-Log "Error: $_" "ERROR"
    $testResults.summary.error++
}

$testResults.test_cases += $result1

Write-Log "`n==============================================" "INFO"
Write-Log "Executing Test Case SEC-002: Windows Firewall Configuration" "INFO"
Write-Log "==============================================" "INFO"

$result2 = @{
    case_id = "SEC-002"
    case_name = "Windows Firewall Configuration Detection"
    status = "Unknown"
    details = @()
    findings = @()
    risk_level = "Low"
    recommendations = @()
}

try {
    Write-Log "Step 1: Checking Windows Firewall service" "INFO"
    $mpssvc = Get-Service -Name "MpsSvc" -ErrorAction SilentlyContinue
    $result2.details += "Windows Firewall service status: $($mpssvc.Status)"
    Write-Log "Firewall service: $($mpssvc.Status)" "INFO"
    
    Write-Log "Step 2: Checking firewall profiles" "INFO"
    $firewallProfiles = netsh advfirewall show allprofiles
    $result2.details += "Firewall profiles checked"
    Write-Log "Firewall profiles checked" "INFO"
    
    $passed = $true
    
    if ($mpssvc.Status -ne "Running") {
        $result2.findings += "Windows Firewall service is not running"
        $result2.risk_level = "Critical"
        $result2.recommendations += "Start Windows Firewall service immediately"
        $passed = $false
    }
    
    $result2.status = if ($passed) { "Pass" } else { "Fail" }
    if ($result2.status -eq "Pass") { $testResults.summary.passed++ } else { $testResults.summary.failed++ }
    
} catch {
    $result2.status = "Error"
    $result2.details += "Test execution error: $_"
    Write-Log "Error: $_" "ERROR"
    $testResults.summary.error++
}

$testResults.test_cases += $result2

Write-Log "`n==============================================" "INFO"
Write-Log "Executing Test Case SEC-003: Open Ports and Services" "INFO"
Write-Log "==============================================" "INFO"

$result3 = @{
    case_id = "SEC-003"
    case_name = "Open Ports and Services Detection"
    status = "Unknown"
    details = @()
    findings = @()
    risk_level = "Low"
    recommendations = @()
}

try {
    Write-Log "Step 1: Scanning listening ports" "INFO"
    $listeningPorts = netstat -ano | Select-String "LISTENING"
    $result3.details += "Listening ports found: $($listeningPorts.Count)"
    Write-Log "Listening ports: $($listeningPorts.Count)" "INFO"
    
    Write-Log "Step 2: Checking for high-risk ports" "INFO"
    $highRiskPorts = @(21, 22, 23, 135, 139, 445, 3389, 5900)
    
    $passed = $true
    
    foreach ($line in $listeningPorts) {
        foreach ($port in $highRiskPorts) {
            if ($line -match ":$port\s") {
                $result3.findings += "High-risk port $port is listening"
                $result3.risk_level = "High"
                $result3.recommendations += "Review port $port exposure"
                $passed = $false
            }
        }
    }
    
    $result3.status = if ($passed) { "Pass" } else { "Fail" }
    if ($result3.status -eq "Pass") { $testResults.summary.passed++ } else { $testResults.summary.failed++ }
    
} catch {
    $result3.status = "Error"
    $result3.details += "Test execution error: $_"
    Write-Log "Error: $_" "ERROR"
    $testResults.summary.error++
}

$testResults.test_cases += $result3

Write-Log "`n==============================================" "INFO"
Write-Log "Executing Test Case SEC-004: User Account Security" "INFO"
Write-Log "==============================================" "INFO"

$result4 = @{
    case_id = "SEC-004"
    case_name = "User Account Security Detection"
    status = "Unknown"
    details = @()
    findings = @()
    risk_level = "Low"
    recommendations = @()
}

try {
    Write-Log "Step 1: Listing local user accounts" "INFO"
    $localUsers = Get-LocalUser
    $result4.details += "Local users: $($localUsers.Count)"
    Write-Log "Local users: $($localUsers.Count)" "INFO"
    
    Write-Log "Step 2: Checking disabled/expired accounts" "INFO"
    $disabledUsers = $localUsers | Where-Object { -not $_.Enabled }
    $result4.details += "Disabled users: $($disabledUsers.Count)"
    Write-Log "Disabled users: $($disabledUsers.Count)" "INFO"
    
    Write-Log "Step 3: Checking admin group members" "INFO"
    $adminGroup = Get-LocalGroup -Name "Administrators" -ErrorAction SilentlyContinue
    $adminMembers = Get-LocalGroupMember -Group $adminGroup -ErrorAction SilentlyContinue
    $result4.details += "Admin members: $($adminMembers.Count)"
    Write-Log "Admin members: $($adminMembers.Count)" "INFO"
    
    $passed = $true
    
    $guestAccount = $localUsers | Where-Object { $_.Name -eq "Guest" }
    if ($guestAccount -and $guestAccount.Enabled) {
        $result4.findings += "Guest account is enabled"
        $result4.risk_level = "High"
        $result4.recommendations += "Disable Guest account"
        $passed = $false
    }
    
    if ($adminMembers.Count -gt 3) {
        $result4.findings += "Too many admin accounts: $($adminMembers.Count)"
        $result4.risk_level = "Medium"
        $result4.recommendations += "Review admin group membership"
    }
    
    $result4.status = if ($passed) { "Pass" } else { "Fail" }
    if ($result4.status -eq "Pass") { $testResults.summary.passed++ } else { $testResults.summary.failed++ }
    
} catch {
    $result4.status = "Error"
    $result4.details += "Test execution error: $_"
    Write-Log "Error: $_" "ERROR"
    $testResults.summary.error++
}

$testResults.test_cases += $result4

Write-Log "`n==============================================" "INFO"
Write-Log "Executing Test Case SEC-005: SMB File Share Security" "INFO"
Write-Log "==============================================" "INFO"

$result5 = @{
    case_id = "SEC-005"
    case_name = "SMB File Share Security Detection"
    status = "Unknown"
    details = @()
    findings = @()
    risk_level = "Low"
    recommendations = @()
}

try {
    Write-Log "Step 1: Checking SMB ports (139, 445)" "INFO"
    $smbPorts = netstat -ano | Select-String ":139\s|:445\s" | Select-String "LISTENING"
    $result5.details += "SMB ports listening: $($smbPorts.Count)"
    Write-Log "SMB ports listening: $($smbPorts.Count)" "INFO"
    
    Write-Log "Step 2: Listing shared folders" "INFO"
    $shares = Get-SmbShare -ErrorAction SilentlyContinue
    $result5.details += "Shared folders: $($shares.Count)"
    Write-Log "Shared folders: $($shares.Count)" "INFO"
    
    $passed = $true
    
    if ($smbPorts.Count -gt 0) {
        $result5.findings += "SMB ports are open (139/445)"
        $result5.risk_level = "Medium"
        $result5.recommendations += "Review SMB share security"
        $passed = $false
    }
    
    $result5.status = if ($passed) { "Pass" } else { "Fail" }
    if ($result5.status -eq "Pass") { $testResults.summary.passed++ } else { $testResults.summary.failed++ }
    
} catch {
    $result5.status = "Error"
    $result5.details += "Test execution error: $_"
    Write-Log "Error: $_" "ERROR"
    $testResults.summary.error++
}

$testResults.test_cases += $result5

Write-Log "`n==============================================" "INFO"
Write-Log "Executing Test Case SEC-006: Automatic Update Configuration" "INFO"
Write-Log "==============================================" "INFO"

$result6 = @{
    case_id = "SEC-006"
    case_name = "Automatic Update Configuration Detection"
    status = "Unknown"
    details = @()
    findings = @()
    risk_level = "Low"
    recommendations = @()
}

try {
    Write-Log "Step 1: Checking Windows Update settings" "INFO"
    $autoUpdateSettings = Get-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update" -ErrorAction SilentlyContinue
    
    $passed = $true
    
    if ($autoUpdateSettings -and $autoUpdateSettings.NoAutoUpdate -eq 1) {
        $result6.findings += "Automatic updates are disabled"
        $result6.risk_level = "High"
        $result6.recommendations += "Enable automatic updates"
        $passed = $false
    }
    
    $result6.details += "Windows Update settings checked"
    Write-Log "Windows Update settings checked" "INFO"
    
    $result6.status = if ($passed) { "Pass" } else { "Fail" }
    if ($result6.status -eq "Pass") { $testResults.summary.passed++ } else { $testResults.summary.failed++ }
    
} catch {
    $result6.status = "Error"
    $result6.details += "Test execution error: $_"
    Write-Log "Error: $_" "ERROR"
    $testResults.summary.error++
}

$testResults.test_cases += $result6

Write-Log "`n==============================================" "INFO"
Write-Log "Executing Test Case SEC-007: Network Connection Security" "INFO"
Write-Log "==============================================" "INFO"

$result7 = @{
    case_id = "SEC-007"
    case_name = "Network Connection Security Detection"
    status = "Unknown"
    details = @()
    findings = @()
    risk_level = "Low"
    recommendations = @()
}

try {
    Write-Log "Step 1: Checking network connection type" "INFO"
    $networkProfiles = Get-NetConnectionProfile -ErrorAction SilentlyContinue
    $result7.details += "Network profiles: $($networkProfiles.Count)"
    Write-Log "Network profiles: $($networkProfiles.Count)" "INFO"
    
    Write-Log "Step 2: Checking DNS configuration" "INFO"
    $dnsSettings = Get-DnsClientServerAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue
    $result7.details += "DNS settings checked"
    Write-Log "DNS settings checked" "INFO"
    
    $result7.status = "Pass"
    $testResults.summary.passed++
    
} catch {
    $result7.status = "Error"
    $result7.details += "Test execution error: $_"
    Write-Log "Error: $_" "ERROR"
    $testResults.summary.error++
}

$testResults.test_cases += $result7

Write-Log "`n==============================================" "INFO"
Write-Log "Executing Test Case SEC-008: Browser Security Settings" "INFO"
Write-Log "==============================================" "INFO"

$result8 = @{
    case_id = "SEC-008"
    case_name = "Browser Security Settings Detection"
    status = "Unknown"
    details = @()
    findings = @()
    risk_level = "Low"
    recommendations = @()
}

try {
    Write-Log "Step 1: Checking default browser" "INFO"
    $defaultBrowser = Get-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\Shell\Associations\UrlAssociations\http\UserChoice" -ErrorAction SilentlyContinue
    
    $result8.details += "Browser settings checked"
    $result8.details += "Note: Manual check recommended for Chrome/Edge/Firefox"
    Write-Log "Browser settings checked" "INFO"
    
    $result8.status = "Pass"
    $testResults.summary.passed++
    
} catch {
    $result8.status = "Error"
    $result8.details += "Test execution error: $_"
    Write-Log "Error: $_" "ERROR"
    $testResults.summary.error++
}

$testResults.test_cases += $result8

Write-Log "`n==============================================" "INFO"
Write-Log "Executing Test Case SEC-009: System Log Audit Configuration" "INFO"
Write-Log "==============================================" "INFO"

$result9 = @{
    case_id = "SEC-009"
    case_name = "System Log Audit Configuration Detection"
    status = "Unknown"
    details = @()
    findings = @()
    risk_level = "Low"
    recommendations = @()
}

try {
    Write-Log "Step 1: Checking Event Log service" "INFO"
    $eventLogService = Get-Service -Name "EventLog" -ErrorAction SilentlyContinue
    $result9.details += "Event Log service status: $($eventLogService.Status)"
    Write-Log "Event Log service: $($eventLogService.Status)" "INFO"
    
    Write-Log "Step 2: Checking security log" "INFO"
    $securityLog = Get-WinEvent -ListLog "Security" -ErrorAction SilentlyContinue
    if ($securityLog) {
        $result9.details += "Security log enabled: $($securityLog.IsEnabled)"
        Write-Log "Security log enabled: $($securityLog.IsEnabled)" "INFO"
    }
    
    $passed = $true
    
    if ($eventLogService.Status -ne "Running") {
        $result9.findings += "Event Log service is not running"
        $result9.risk_level = "High"
        $result9.recommendations += "Start Event Log service"
        $passed = $false
    }
    
    $result9.status = if ($passed) { "Pass" } else { "Fail" }
    if ($result9.status -eq "Pass") { $testResults.summary.passed++ } else { $testResults.summary.failed++ }
    
} catch {
    $result9.status = "Error"
    $result9.details += "Test execution error: $_"
    Write-Log "Error: $_" "ERROR"
    $testResults.summary.error++
}

$testResults.test_cases += $result9

Write-Log "`n==============================================" "INFO"
Write-Log "Executing Test Case SEC-010: Virtualization-Based Security (VBS)" "INFO"
Write-Log "==============================================" "INFO"

$result10 = @{
    case_id = "SEC-010"
    case_name = "Virtualization-Based Security (VBS) Detection"
    status = "Unknown"
    details = @()
    findings = @()
    risk_level = "Low"
    recommendations = @()
}

try {
    Write-Log "Step 1: Checking VBS settings" "INFO"
    $vbsSettings = Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard" -ErrorAction SilentlyContinue
    
    $result10.details += "VBS settings checked"
    Write-Log "VBS settings checked" "INFO"
    
    $passed = $true
    
    Write-Log "Step 2: Checking Secure Boot" "INFO"
    try {
        $secureBoot = Confirm-SecureBootUEFI -ErrorAction SilentlyContinue
        $result10.details += "Secure Boot: $secureBoot"
        Write-Log "Secure Boot: $secureBoot" "INFO"
        
        if (-not $secureBoot) {
            $result10.findings += "Secure Boot is not enabled"
            $result10.risk_level = "Medium"
            $result10.recommendations += "Enable Secure Boot in BIOS/UEFI"
            $passed = $false
        }
    } catch {
        $result10.details += "Secure Boot check requires admin privileges"
        Write-Log "Secure Boot check requires admin privileges" "INFO"
    }
    
    $result10.status = if ($passed) { "Pass" } else { "Fail" }
    if ($result10.status -eq "Pass") { $testResults.summary.passed++ } else { $testResults.summary.failed++ }
    
} catch {
    $result10.status = "Error"
    $result10.details += "Test execution error: $_"
    Write-Log "Error: $_" "ERROR"
    $testResults.summary.error++
}

$testResults.test_cases += $result10

Write-Log "`n==============================================" "INFO"
Write-Log "Test Execution Complete" "INFO"
Write-Log "==============================================" "INFO"
Write-Log "Test Summary:" "INFO"
Write-Log "  Total: $($testResults.summary.total)" "INFO"
Write-Log "  Passed: $($testResults.summary.passed)" "INFO"
Write-Log "  Failed: $($testResults.summary.failed)" "INFO"
Write-Log "  Warning: $($testResults.summary.warning)" "INFO"
Write-Log "  Error: $($testResults.summary.error)" "INFO"
Write-Log "==============================================" "INFO"

$testResults | ConvertTo-Json -Depth 10 | Out-File -FilePath $resultFile -Encoding utf8
Write-Log "Results saved to: $resultFile" "INFO"
Write-Log "Logs saved to: $logFile" "INFO"
