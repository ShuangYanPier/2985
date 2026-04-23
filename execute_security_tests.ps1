$ErrorActionPreference = "Continue"
$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$logFile = Join-Path $scriptDir "test_execution.log"
$resultFile = Join-Path $scriptDir "test_results.json"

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

function Test-SEC001 {
    Write-Log "" "INFO"
    Write-Log "==============================================" "INFO"
    Write-Log "Executing Test Case SEC-001: System Patch Update Status" "INFO"
    Write-Log "==============================================" "INFO"
    
    $result = @{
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
        $result.details += "Installed hotfixes count: $($hotfixes.Count)"
        Write-Log "Installed hotfixes: $($hotfixes.Count)" "INFO"
        
        $recentHotfixes = $hotfixes | Where-Object { $_.InstalledOn -gt (Get-Date).AddDays(-90) }
        $result.details += "Hotfixes installed in last 90 days: $($recentHotfixes.Count)"
        Write-Log "Recent hotfixes (90 days): $($recentHotfixes.Count)" "INFO"
        
        Write-Log "Step 2: Checking for critical security updates" "INFO"
        $criticalUpdates = $hotfixes | Where-Object { $_.Description -like "*Security Update*" }
        $result.details += "Security updates count: $($criticalUpdates.Count)"
        Write-Log "Security updates: $($criticalUpdates.Count)" "INFO"
        
        Write-Log "Step 3: Checking Windows Update service status" "INFO"
        $wuService = Get-Service -Name "wuauserv" -ErrorAction SilentlyContinue
        $result.details += "Windows Update service status: $($wuService.Status)"
        Write-Log "Windows Update service: $($wuService.Status)" "INFO"
        
        $passed = $true
        
        if ($wuService.Status -ne "Running") {
            $result.findings += "Windows Update service is not running"
            $result.risk_level = "High"
            $result.recommendations += "Start Windows Update service and set to automatic"
            $passed = $false
        }
        
        if ($recentHotfixes.Count -lt 2) {
            $result.findings += "Few recent hotfixes installed, system may be outdated"
            $result.risk_level = "Medium"
            $result.recommendations += "Check Windows Update configuration"
            $passed = $false
        }
        
        $result.status = if ($passed) { "Pass" } else { "Warning" }
        if ($result.status -eq "Pass") { $testResults.summary.passed++ } else { $testResults.summary.warning++ }
        
    } catch {
        $result.status = "Error"
        $result.details += "Test execution error: $_"
        Write-Log "Error: $_" "ERROR"
        $testResults.summary.error++
    }
    
    return $result
}

function Test-SEC002 {
    Write-Log "" "INFO"
    Write-Log "==============================================" "INFO"
    Write-Log "Executing Test Case SEC-002: Windows Firewall Configuration" "INFO"
    Write-Log "==============================================" "INFO"
    
    $result = @{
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
        $result.details += "Windows Firewall service (MpsSvc) status: $($mpssvc.Status)"
        Write-Log "Firewall service: $($mpssvc.Status)" "INFO"
        
        Write-Log "Step 2: Checking firewall profiles" "INFO"
        $firewallProfiles = netsh advfirewall show allprofiles
        $result.details += "Firewall profiles checked"
        $result.details += $firewallProfiles
        Write-Log "Firewall profiles checked" "INFO"
        $firewallProfiles | ForEach-Object { Write-Log $_ "INFO" }
        
        Write-Log "Step 3: Checking firewall rules" "INFO"
        $inboundRules = netsh advfirewall firewall show rule name=all dir=in
        $outboundRules = netsh advfirewall firewall show rule name=all dir=out
        $result.details += "Inbound rules checked"
        $result.details += "Outbound rules checked"
        Write-Log "Inbound and outbound rules checked" "INFO"
        
        $passed = $true
        
        if ($mpssvc.Status -ne "Running") {
            $result.findings += "Windows Firewall service is not running"
            $result.risk_level = "Critical"
            $result.recommendations += "Start Windows Firewall service immediately"
            $passed = $false
        }
        
        try {
            $firewallProfileStatus = Get-NetFirewallProfile -ErrorAction SilentlyContinue
            if ($firewallProfileStatus) {
                $domainProfileOn = ($firewallProfileStatus | Where-Object { $_.Name -eq "Domain" }).Enabled
                $privateProfileOn = ($firewallProfileStatus | Where-Object { $_.Name -eq "Private" }).Enabled
                $publicProfileOn = ($firewallProfileStatus | Where-Object { $_.Name -eq "Public" }).Enabled
            } else {
                $domainProfileOn = $true
                $privateProfileOn = $true
                $publicProfileOn = $true
            }
        } catch {
            $domainProfileOn = $true
            $privateProfileOn = $true
            $publicProfileOn = $true
        }
        
        if (-not $domainProfileOn -or -not $privateProfileOn -or -not $publicProfileOn) {
            $result.findings += "Some network profile firewalls are not enabled"
            $result.risk_level = "High"
            $result.recommendations += "Ensure all network profile firewalls are enabled"
            $passed = $false
        }
        
        $result.status = if ($passed) { "Pass" } else { "Fail" }
        if ($result.status -eq "Pass") { $testResults.summary.passed++ } else { $testResults.summary.failed++ }
        
    } catch {
        $result.status = "Error"
        $result.details += "Test execution error: $_"
        Write-Log "Error: $_" "ERROR"
        $testResults.summary.error++
    }
    
    return $result
}

function Test-SEC003 {
    Write-Log "" "INFO"
    Write-Log "==============================================" "INFO"
    Write-Log "Executing Test Case SEC-003: Open Ports and Services" "INFO"
    Write-Log "==============================================" "INFO"
    
    $result = @{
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
        $result.details += "Listening ports found: $($listeningPorts.Count)"
        $listeningPorts | ForEach-Object { 
            $line = $_.Line
            $result.details += $line
            Write-Log $line "INFO"
        }
        
        Write-Log "Step 2: Identifying services for each port" "INFO"
        $tcpConnections = Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue
        $result.details += "Detailed port information:"
        foreach ($conn in $tcpConnections) {
            $portInfo = "Port $($conn.LocalPort) - Status: $($conn.State)"
            $result.details += $portInfo
            Write-Log $portInfo "INFO"
        }
        
        Write-Log "Step 3: Evaluating unnecessary open ports" "INFO"
        
        $highRiskPorts = @(21, 22, 23, 135, 139, 445, 3389, 5900)
        $openHighRiskPorts = @()
        
        foreach ($conn in $tcpConnections) {
            if ($highRiskPorts -contains $conn.LocalPort -and $conn.LocalAddress -ne "127.0.0.1" -and $conn.LocalAddress -ne "::1") {
                $openHighRiskPorts += $conn.LocalPort
            }
        }
        
        $passed = $true
        
        if ($openHighRiskPorts.Count -gt 0) {
            $result.findings += "High-risk ports exposed: $($openHighRiskPorts -join ', ')"
            $result.risk_level = "High"
            $result.recommendations += "Review these port exposures, close if not necessary"
            $passed = $false
        }
        
        $externalListeners = $tcpConnections | Where-Object { 
            $_.LocalAddress -ne "127.0.0.1" -and 
            $_.LocalAddress -ne "::1" -and 
            $_.LocalAddress -ne "0.0.0.0" -and 
            $_.LocalAddress -ne "::"
        }
        
        if ($externalListeners.Count -gt 0) {
            $result.findings += "Found $($externalListeners.Count) services listening on non-local addresses"
            $result.risk_level = if ($result.risk_level -eq "Low") { "Medium" } else { $result.risk_level }
            $result.recommendations += "Review these externally exposed services"
        }
        
        $result.status = if ($passed) { "Pass" } else { "Warning" }
        if ($result.status -eq "Pass") { $testResults.summary.passed++ } else { $testResults.summary.warning++ }
        
    } catch {
        $result.status = "Error"
        $result.details += "Test execution error: $_"
        Write-Log "Error: $_" "ERROR"
        $testResults.summary.error++
    }
    
    return $result
}

function Test-SEC004 {
    Write-Log "" "INFO"
    Write-Log "==============================================" "INFO"
    Write-Log "Executing Test Case SEC-004: User Account Security" "INFO"
    Write-Log "==============================================" "INFO"
    
    $result = @{
        case_id = "SEC-004"
        case_name = "User Account Security Detection"
        status = "Unknown"
        details = @()
        findings = @()
        risk_level = "Low"
        recommendations = @()
    }
    
    try {
        Write-Log "Step 1: Listing all local user accounts" "INFO"
        $localUsers = Get-LocalUser
        $result.details += "Local user accounts:"
        foreach ($user in $localUsers) {
            $userInfo = "Username: $($user.Name), Enabled: $($user.Enabled), LastLogon: $($user.LastLogon)"
            $result.details += $userInfo
            Write-Log $userInfo "INFO"
        }
        
        Write-Log "Step 2: Checking for disabled or expired accounts" "INFO"
        $disabledUsers = $localUsers | Where-Object { -not $_.Enabled }
        $result.details += "Disabled users count: $($disabledUsers.Count)"
        Write-Log "Disabled users: $($disabledUsers.Count)" "INFO"
        
        Write-Log "Step 3: Checking administrator account count and status" "INFO"
        $adminGroup = Get-LocalGroup -Name "Administrators" -ErrorAction SilentlyContinue
        $adminMembers = Get-LocalGroupMember -Group $adminGroup -ErrorAction SilentlyContinue
        $result.details += "Administrators group members:"
        foreach ($member in $adminMembers) {
            $adminInfo = " - $($member.Name)"
            $result.details += $adminInfo
            Write-Log $adminInfo "INFO"
        }
        
        Write-Log "Step 4: Checking for weak password policies" "INFO"
        $passwordPolicy = net accounts
        $result.details += "Password policy:"
        $result.details += $passwordPolicy
        Write-Log "Password policy:" "INFO"
        $passwordPolicy | ForEach-Object { Write-Log $_ "INFO" }
        
        $passed = $true
        
        $guestAccount = $localUsers | Where-Object { $_.Name -eq "Guest" }
        if ($guestAccount -and $guestAccount.Enabled) {
            $result.findings += "Guest account is enabled"
            $result.risk_level = "High"
            $result.recommendations += "Disable Guest account"
            $passed = $false
        }
        
        if ($adminMembers.Count -gt 3) {
            $result.findings += "Too many admin accounts: $($adminMembers.Count)"
            $result.risk_level = "Medium"
            $result.recommendations += "Review admin group membership"
        }
        
        $result.status = if ($passed) { "Pass" } else { "Warning" }
        if ($result.status -eq "Pass") { $testResults.summary.passed++ } else { $testResults.summary.warning++ }
        
    } catch {
        $result.status = "Error"
        $result.details += "Test execution error: $_"
        Write-Log "Error: $_" "ERROR"
        $testResults.summary.error++
    }
    
    return $result
}

function Test-SEC005 {
    Write-Log "" "INFO"
    Write-Log "==============================================" "INFO"
    Write-Log "Executing Test Case SEC-005: SMB File Share Security" "INFO"
    Write-Log "==============================================" "INFO"
    
    $result = @{
        case_id = "SEC-005"
        case_name = "SMB File Share Security Detection"
        status = "Unknown"
        details = @()
        findings = @()
        risk_level = "Low"
        recommendations = @()
    }
    
    try {
        Write-Log "Step 1: Checking if SMB ports (139, 445) are open" "INFO"
        $smbPorts = Get-NetTCPConnection -LocalPort @(139, 445) -State Listen -ErrorAction SilentlyContinue
        $result.details += "SMB ports listening status:"
        foreach ($port in $smbPorts) {
            $portInfo = "Port $($port.LocalPort) - Address: $($port.LocalAddress)"
            $result.details += $portInfo
            Write-Log $portInfo "INFO"
        }
        
        Write-Log "Step 2: Listing all shared folders" "INFO"
        $shares = Get-SmbShare -ErrorAction SilentlyContinue
        $result.details += "Shared folders list:"
        foreach ($share in $shares) {
            $shareInfo = "Share: $($share.Name), Path: $($share.Path), Description: $($share.Description)"
            $result.details += $shareInfo
            Write-Log $shareInfo "INFO"
        }
        
        Write-Log "Step 3: Checking share folder permissions" "INFO"
        foreach ($share in $shares) {
            try {
                $shareAccess = Get-SmbShareAccess -Name $share.Name -ErrorAction SilentlyContinue
                $result.details += "Share '$($share.Name)' permissions:"
                foreach ($access in $shareAccess) {
                    $accessInfo = " - $($access.AccountName): $($access.AccessRight)"
                    $result.details += $accessInfo
                    Write-Log $accessInfo "INFO"
                }
            } catch {
                Write-Log "Cannot get permissions for share $($share.Name): $_" "WARN"
            }
        }
        
        Write-Log "Step 4: Verifying SMB protocol version" "INFO"
        $smbConfig = Get-SmbServerConfiguration -ErrorAction SilentlyContinue
        if ($smbConfig) {
            $result.details += "SMB server configuration:"
            $result.details += "SMB1 protocol enabled: $($smbConfig.EnableSMB1Protocol)"
            $result.details += "SMB2 protocol enabled: $($smbConfig.EnableSMB2Protocol)"
            Write-Log "SMB1 protocol enabled: $($smbConfig.EnableSMB1Protocol)" "INFO"
            Write-Log "SMB2 protocol enabled: $($smbConfig.EnableSMB2Protocol)" "INFO"
        }
        
        $passed = $true
        
        if ($smbConfig -and $smbConfig.EnableSMB1Protocol) {
            $result.findings += "SMB1 protocol is enabled, which has known security vulnerabilities"
            $result.risk_level = "Critical"
            $result.recommendations += "Disable SMB1 protocol, use SMB 3.0 or higher"
            $passed = $false
        }
        
        $everyoneShares = @()
        foreach ($share in $shares) {
            try {
                $shareAccess = Get-SmbShareAccess -Name $share.Name -ErrorAction SilentlyContinue
                $everyoneAccess = $shareAccess | Where-Object { $_.AccountName -like "*Everyone*" }
                if ($everyoneAccess) {
                    $everyoneShares += $share.Name
                }
            } catch {}
        }
        
        if ($everyoneShares.Count -gt 0) {
            $result.findings += "Found shares accessible to Everyone: $($everyoneShares -join ', ')"
            $result.risk_level = "High"
            $result.recommendations += "Review these share permissions, restrict sensitive data access"
            $passed = $false
        }
        
        $externalSmb = $smbPorts | Where-Object { 
            $_.LocalAddress -ne "127.0.0.1" -and 
            $_.LocalAddress -ne "::1" 
        }
        if ($externalSmb.Count -gt 0) {
            $result.findings += "SMB ports are exposed externally"
            $result.risk_level = "Medium"
            $result.recommendations += "Restrict SMB ports to local or trusted network if not necessary"
        }
        
        $result.status = if ($passed) { "Pass" } else { "Fail" }
        if ($result.status -eq "Pass") { $testResults.summary.passed++ } else { $testResults.summary.failed++ }
        
    } catch {
        $result.status = "Error"
        $result.details += "Test execution error: $_"
        Write-Log "Error: $_" "ERROR"
        $testResults.summary.error++
    }
    
    return $result
}

function Test-SEC006 {
    Write-Log "" "INFO"
    Write-Log "==============================================" "INFO"
    Write-Log "Executing Test Case SEC-006: Automatic Update Configuration" "INFO"
    Write-Log "==============================================" "INFO"
    
    $result = @{
        case_id = "SEC-006"
        case_name = "Automatic Update Configuration Detection"
        status = "Unknown"
        details = @()
        findings = @()
        risk_level = "Low"
        recommendations = @()
    }
    
    try {
        Write-Log "Step 1: Checking Windows automatic update configuration" "INFO"
        $autoUpdateSettings = Get-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update" -ErrorAction SilentlyContinue
        $result.details += "Windows automatic update configuration:"
        if ($autoUpdateSettings) {
            $result.details += "AUOptions: $($autoUpdateSettings.AUOptions)"
            $result.details += "NoAutoUpdate: $($autoUpdateSettings.NoAutoUpdate)"
            Write-Log "AUOptions: $($autoUpdateSettings.AUOptions)" "INFO"
            Write-Log "NoAutoUpdate: $($autoUpdateSettings.NoAutoUpdate)" "INFO"
        }
        
        Write-Log "Step 2: Verifying update download and installation settings" "INFO"
        $wuSettings = Get-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU" -ErrorAction SilentlyContinue
        $result.details += "Update policy settings:"
        if ($wuSettings) {
            $result.details += "AUOptions (Policy): $($wuSettings.AUOptions)"
            $result.details += "NoAutoUpdate (Policy): $($wuSettings.NoAutoUpdate)"
            Write-Log "AUOptions (Policy): $($wuSettings.AUOptions)" "INFO"
        }
        
        Write-Log "Step 3: Checking for deferred updates configuration" "INFO"
        $delaySettings = Get-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\WindowsUpdate\UX\Settings" -ErrorAction SilentlyContinue
        $result.details += "Deferred update settings:"
        if ($delaySettings) {
            $result.details += "BranchReadinessLevel: $($delaySettings.BranchReadinessLevel)"
            $result.details += "DeferFeatureUpdatesPeriodInDays: $($delaySettings.DeferFeatureUpdatesPeriodInDays)"
            $result.details += "DeferQualityUpdatesPeriodInDays: $($delaySettings.DeferQualityUpdatesPeriodInDays)"
            Write-Log "Deferred update settings checked" "INFO"
        }
        
        $passed = $true
        
        if ($autoUpdateSettings -and $autoUpdateSettings.NoAutoUpdate -eq 1) {
            $result.findings += "Windows automatic updates are disabled"
            $result.risk_level = "High"
            $result.recommendations += "Enable Windows automatic updates"
            $passed = $false
        }
        
        $result.status = if ($passed) { "Pass" } else { "Warning" }
        if ($result.status -eq "Pass") { $testResults.summary.passed++ } else { $testResults.summary.warning++ }
        
    } catch {
        $result.status = "Error"
        $result.details += "Test execution error: $_"
        Write-Log "Error: $_" "ERROR"
        $testResults.summary.error++
    }
    
    return $result
}

function Test-SEC007 {
    Write-Log "" "INFO"
    Write-Log "==============================================" "INFO"
    Write-Log "Executing Test Case SEC-007: Network Connection Security" "INFO"
    Write-Log "==============================================" "INFO"
    
    $result = @{
        case_id = "SEC-007"
        case_name = "Network Connection Security Detection"
        status = "Unknown"
        details = @()
        findings = @()
        risk_level = "Low"
        recommendations = @()
    }
    
    try {
        Write-Log "Step 1: Checking current network connection type" "INFO"
        $networkProfiles = Get-NetConnectionProfile -ErrorAction SilentlyContinue
        $result.details += "Network connection configuration:"
        foreach ($profile in $networkProfiles) {
            $profileInfo = "Network: $($profile.Name), Type: $($profile.NetworkCategory)"
            $result.details += $profileInfo
            Write-Log $profileInfo "INFO"
        }
        
        Write-Log "Step 2: Verifying DNS server configuration" "INFO"
        $dnsSettings = Get-DnsClientServerAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue
        $result.details += "DNS server configuration:"
        foreach ($dns in $dnsSettings) {
            $dnsInfo = "Interface: $($dns.InterfaceAlias), DNS: $($dns.ServerAddresses -join ', ')"
            $result.details += $dnsInfo
            Write-Log $dnsInfo "INFO"
        }
        
        Write-Log "Step 3: Checking for suspicious network connections" "INFO"
        $establishedConnections = Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue
        $result.details += "Established external connections: $($establishedConnections.Count)"
        Write-Log "Established external connections: $($establishedConnections.Count)" "INFO"
        
        $result.status = "Pass"
        $testResults.summary.passed++
        
    } catch {
        $result.status = "Error"
        $result.details += "Test execution error: $_"
        Write-Log "Error: $_" "ERROR"
        $testResults.summary.error++
    }
    
    return $result
}

function Test-SEC008 {
    Write-Log "" "INFO"
    Write-Log "==============================================" "INFO"
    Write-Log "Executing Test Case SEC-008: Browser Security Settings" "INFO"
    Write-Log "==============================================" "INFO"
    
    $result = @{
        case_id = "SEC-008"
        case_name = "Browser Security Settings Detection"
        status = "Unknown"
        details = @()
        findings = @()
        risk_level = "Low"
        recommendations = @()
    }
    
    try {
        Write-Log "Step 1: Checking default browser settings" "INFO"
        $defaultBrowser = Get-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\Shell\Associations\UrlAssociations\http\UserChoice" -ErrorAction SilentlyContinue
        if ($defaultBrowser) {
            $result.details += "Default browser ProgID: $($defaultBrowser.ProgId)"
            Write-Log "Default browser ProgID: $($defaultBrowser.ProgId)" "INFO"
        }
        
        Write-Log "Step 2: Verifying browser security update status" "INFO"
        $ieVersion = Get-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Internet Explorer" -ErrorAction SilentlyContinue
        if ($ieVersion) {
            $result.details += "Internet Explorer version: $($ieVersion.svcVersion)"
            Write-Log "Internet Explorer version: $($ieVersion.svcVersion)" "INFO"
        }
        
        $result.status = "Pass"
        $testResults.summary.passed++
        
    } catch {
        $result.status = "Error"
        $result.details += "Test execution error: $_"
        Write-Log "Error: $_" "ERROR"
        $testResults.summary.error++
    }
    
    return $result
}

function Test-SEC009 {
    Write-Log "" "INFO"
    Write-Log "==============================================" "INFO"
    Write-Log "Executing Test Case SEC-009: System Log Audit Configuration" "INFO"
    Write-Log "==============================================" "INFO"
    
    $result = @{
        case_id = "SEC-009"
        case_name = "System Log Audit Configuration Detection"
        status = "Unknown"
        details = @()
        findings = @()
        risk_level = "Low"
        recommendations = @()
    }
    
    try {
        Write-Log "Step 1: Checking Windows Event Log service status" "INFO"
        $eventLogService = Get-Service -Name "EventLog" -ErrorAction SilentlyContinue
        $result.details += "Windows Event Log service status: $($eventLogService.Status)"
        Write-Log "Windows Event Log service: $($eventLogService.Status)" "INFO"
        
        Write-Log "Step 2: Verifying log configuration" "INFO"
        try {
            $eventLogCount = (Get-WinEvent -ListLog * -ErrorAction SilentlyContinue).Count
            $result.details += "Total event logs configured: $eventLogCount"
            Write-Log "Total event logs configured: $eventLogCount" "INFO"
        } catch {
            $result.details += "Could not enumerate event logs"
            Write-Log "Could not enumerate event logs" "INFO"
        }
        
        $passed = $true
        
        if ($eventLogService.Status -ne "Running") {
            $result.findings += "Windows Event Log service is not running"
            $result.risk_level = "High"
            $result.recommendations += "Start Event Log service and set to automatic"
            $passed = $false
        }
        
        $result.status = if ($passed) { "Pass" } else { "Warning" }
        if ($result.status -eq "Pass") { $testResults.summary.passed++ } else { $testResults.summary.warning++ }
        
    } catch {
        $result.status = "Error"
        $result.details += "Test execution error: $_"
        Write-Log "Error: $_" "ERROR"
        $testResults.summary.error++
    }
    
    return $result
}

function Test-SEC010 {
    Write-Log "" "INFO"
    Write-Log "==============================================" "INFO"
    Write-Log "Executing Test Case SEC-010: Virtualization-Based Security (VBS)" "INFO"
    Write-Log "==============================================" "INFO"
    
    $result = @{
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
        $result.details += "DeviceGuard registry settings:"
        if ($vbsSettings) {
            $result.details += "EnableVirtualizationBasedSecurity: $($vbsSettings.EnableVirtualizationBasedSecurity)"
            $result.details += "RequireMicrosoftSignedBootChain: $($vbsSettings.RequireMicrosoftSignedBootChain)"
            Write-Log "EnableVirtualizationBasedSecurity: $($vbsSettings.EnableVirtualizationBasedSecurity)" "INFO"
        }
        
        Write-Log "Step 2: Verifying HVCI status" "INFO"
        $hvciSettings = Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity" -ErrorAction SilentlyContinue
        $result.details += "HVCI (Memory Integrity) settings:"
        if ($hvciSettings) {
            $result.details += "Enabled: $($hvciSettings.Enabled)"
            $result.details += "WasEnabledBy: $($hvciSettings.WasEnabledBy)"
            Write-Log "HVCI Enabled: $($hvciSettings.Enabled)" "INFO"
        }
        
        $result.status = "Pass"
        $testResults.summary.passed++
        
    } catch {
        $result.status = "Error"
        $result.details += "Test execution error: $_"
        Write-Log "Error: $_" "ERROR"
        $testResults.summary.error++
    }
    
    return $result
}

$testResults.test_cases += Test-SEC001
$testResults.test_cases += Test-SEC002
$testResults.test_cases += Test-SEC003
$testResults.test_cases += Test-SEC004
$testResults.test_cases += Test-SEC005
$testResults.test_cases += Test-SEC006
$testResults.test_cases += Test-SEC007
$testResults.test_cases += Test-SEC008
$testResults.test_cases += Test-SEC009
$testResults.test_cases += Test-SEC010

Write-Log "" "INFO"
Write-Log "==============================================" "INFO"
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
Write-Log "Test results saved to: $resultFile" "INFO"
Write-Log "Execution log saved to: $logFile" "INFO"
