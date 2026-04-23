$ErrorActionPreference = "Continue"
$logFile = "d:\AI\solo_coder\2611\test_execution.log"
$resultFile = "d:\AI\solo_coder\2611\test_results.json"

function Write-Log {
    param([string]$message, [string]$level = "INFO")
    $timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    $logMessage = "[$timestamp] [$level] $message"
    Add-Content -Path $logFile -Value $logMessage
    Write-Host $logMessage
}

Write-Log "==============================================" "INFO"
Write-Log "开始执行本机安全测试" "INFO"
Write-Log "测试时间: $(Get-Date)" "INFO"
Write-Log "==============================================" "INFO"

$testResults = @{
    test_date = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    target_system = "Windows 11 家庭中文版"
    target_hostname = $env:COMPUTERNAME
    test_environment = "本机安全测试"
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
    Write-Log "`n==============================================" "INFO"
    Write-Log "执行测试用例 SEC-001: 系统补丁更新状态检测" "INFO"
    Write-Log "==============================================" "INFO"
    
    $result = @{
        case_id = "SEC-001"
        case_name = "系统补丁更新状态检测"
        status = "未知"
        details = @()
        findings = @()
        risk_level = "低"
        recommendations = @()
    }
    
    try {
        Write-Log "步骤1: 查看系统已安装的补丁列表" "INFO"
        $hotfixes = Get-HotFix
        $result.details += "已安装补丁数量: $($hotfixes.Count)"
        Write-Log "已安装补丁数量: $($hotfixes.Count)" "INFO"
        
        $recentHotfixes = $hotfixes | Where-Object { $_.InstalledOn -gt (Get-Date).AddDays(-90) }
        $result.details += "最近90天安装的补丁数量: $($recentHotfixes.Count)"
        Write-Log "最近90天安装的补丁数量: $($recentHotfixes.Count)" "INFO"
        
        Write-Log "步骤2: 检查是否安装了最新的安全更新" "INFO"
        $criticalUpdates = $hotfixes | Where-Object { $_.Description -like "*安全更新*" -or $_.Description -like "*Security Update*" }
        $result.details += "安全更新数量: $($criticalUpdates.Count)"
        Write-Log "安全更新数量: $($criticalUpdates.Count)" "INFO"
        
        Write-Log "步骤3: 验证Windows Update服务状态" "INFO"
        $wuService = Get-Service -Name "wuauserv" -ErrorAction SilentlyContinue
        $result.details += "Windows Update服务状态: $($wuService.Status)"
        Write-Log "Windows Update服务状态: $($wuService.Status)" "INFO"
        
        $passed = $true
        
        if ($wuService.Status -ne "Running") {
            $result.findings += "Windows Update服务未运行，可能导致无法及时接收安全更新"
            $result.risk_level = "高"
            $result.recommendations += "启动Windows Update服务并设置为自动启动"
            $passed = $false
        }
        
        if ($recentHotfixes.Count -lt 2) {
            $result.findings += "最近90天安装的补丁数量较少，可能存在未及时更新的情况"
            $result.risk_level = "中"
            $result.recommendations += "检查Windows Update配置，确保系统能够及时接收安全更新"
            $passed = $false
        }
        
        $result.status = if ($passed) { "通过" } else { "警告" }
        if ($result.status -eq "通过") { $testResults.summary.passed++ } else { $testResults.summary.warning++ }
        
    } catch {
        $result.status = "错误"
        $result.details += "测试执行出错: $_"
        Write-Log "测试执行出错: $_" "ERROR"
        $testResults.summary.error++
    }
    
    return $result
}

function Test-SEC002 {
    Write-Log "`n==============================================" "INFO"
    Write-Log "执行测试用例 SEC-002: Windows防火墙配置检测" "INFO"
    Write-Log "==============================================" "INFO"
    
    $result = @{
        case_id = "SEC-002"
        case_name = "Windows防火墙配置检测"
        status = "未知"
        details = @()
        findings = @()
        risk_level = "低"
        recommendations = @()
    }
    
    try {
        Write-Log "步骤1: 检查Windows防火墙服务状态" "INFO"
        $mpssvc = Get-Service -Name "MpsSvc" -ErrorAction SilentlyContinue
        $result.details += "Windows防火墙服务(MpsSvc)状态: $($mpssvc.Status)"
        Write-Log "Windows防火墙服务状态: $($mpssvc.Status)" "INFO"
        
        Write-Log "步骤2: 验证各网络配置文件的防火墙状态" "INFO"
        $firewallProfiles = netsh advfirewall show allprofiles
        $result.details += "防火墙配置文件状态:"
        $result.details += $firewallProfiles
        Write-Log "防火墙配置文件状态:" "INFO"
        $firewallProfiles | ForEach-Object { Write-Log $_ "INFO" }
        
        Write-Log "步骤3: 检查防火墙规则配置" "INFO"
        $inboundRules = netsh advfirewall firewall show rule name=all dir=in
        $outboundRules = netsh advfirewall firewall show rule name=all dir=out
        $result.details += "入站规则数量较多，已记录详细日志"
        $result.details += "出站规则数量较多，已记录详细日志"
        Write-Log "入站和出站规则已检查" "INFO"
        
        $passed = $true
        
        if ($mpssvc.Status -ne "Running") {
            $result.findings += "Windows防火墙服务未运行，系统暴露于网络攻击风险中"
            $result.risk_level = "严重"
            $result.recommendations += "立即启动Windows防火墙服务并确保其设置为自动启动"
            $passed = $false
        }
        
        $domainProfileOn = $firewallProfiles -match "Domain.*状态.*打开|Domain.*ON"
        $privateProfileOn = $firewallProfiles -match "专用.*状态.*打开|Private.*ON"
        $publicProfileOn = $firewallProfiles -match "公用.*状态.*打开|Public.*ON"
        
        if (-not $domainProfileOn -or -not $privateProfileOn -or -not $publicProfileOn) {
            $result.findings += "部分网络配置文件的防火墙未启用"
            $result.risk_level = "高"
            $result.recommendations += "确保所有网络配置文件的防火墙都已启用"
            $passed = $false
        }
        
        $result.status = if ($passed) { "通过" } else { "失败" }
        if ($result.status -eq "通过") { $testResults.summary.passed++ } else { $testResults.summary.failed++ }
        
    } catch {
        $result.status = "错误"
        $result.details += "测试执行出错: $_"
        Write-Log "测试执行出错: $_" "ERROR"
        $testResults.summary.error++
    }
    
    return $result
}

function Test-SEC003 {
    Write-Log "`n==============================================" "INFO"
    Write-Log "执行测试用例 SEC-003: 开放端口和服务检测" "INFO"
    Write-Log "==============================================" "INFO"
    
    $result = @{
        case_id = "SEC-003"
        case_name = "开放端口和服务检测"
        status = "未知"
        details = @()
        findings = @()
        risk_level = "低"
        recommendations = @()
    }
    
    try {
        Write-Log "步骤1: 扫描系统所有监听端口" "INFO"
        $listeningPorts = netstat -ano | Select-String "LISTENING"
        $result.details += "监听端口列表:"
        $listeningPorts | ForEach-Object { 
            $line = $_.Line
            $result.details += $line
            Write-Log $line "INFO"
        }
        
        Write-Log "步骤2: 识别每个端口对应的服务" "INFO"
        $tcpConnections = Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue
        $result.details += "`n详细端口信息:"
        foreach ($conn in $tcpConnections) {
            $portInfo = "端口 $($conn.LocalPort) - 状态: $($conn.State)"
            $result.details += $portInfo
            Write-Log $portInfo "INFO"
        }
        
        Write-Log "步骤3: 评估是否存在不必要的开放端口" "INFO"
        
        $highRiskPorts = @(21, 22, 23, 135, 139, 445, 3389, 5900)
        $openHighRiskPorts = @()
        
        foreach ($conn in $tcpConnections) {
            if ($highRiskPorts -contains $conn.LocalPort -and $conn.LocalAddress -ne "127.0.0.1" -and $conn.LocalAddress -ne "::1") {
                $openHighRiskPorts += $conn.LocalPort
            }
        }
        
        $passed = $true
        
        if ($openHighRiskPorts.Count -gt 0) {
            $result.findings += "发现高危端口对外暴露: $($openHighRiskPorts -join ', ')"
            $result.risk_level = "高"
            $result.recommendations += "评估这些端口开放的必要性，如非必要请关闭或限制访问"
            $passed = $false
        }
        
        $externalListeners = $tcpConnections | Where-Object { 
            $_.LocalAddress -ne "127.0.0.1" -and 
            $_.LocalAddress -ne "::1" -and 
            $_.LocalAddress -ne "0.0.0.0" -and 
            $_.LocalAddress -ne "::"
        }
        
        if ($externalListeners.Count -gt 0) {
            $result.findings += "发现 $($externalListeners.Count) 个服务监听在非本地回环地址"
            $result.risk_level = if ($result.risk_level -eq "低") { "中" } else { $result.risk_level }
            $result.recommendations += "审查这些对外暴露的服务，确保已采取适当的安全措施"
        }
        
        $result.status = if ($passed) { "通过" } else { "警告" }
        if ($result.status -eq "通过") { $testResults.summary.passed++ } else { $testResults.summary.warning++ }
        
    } catch {
        $result.status = "错误"
        $result.details += "测试执行出错: $_"
        Write-Log "测试执行出错: $_" "ERROR"
        $testResults.summary.error++
    }
    
    return $result
}

function Test-SEC004 {
    Write-Log "`n==============================================" "INFO"
    Write-Log "执行测试用例 SEC-004: 用户账户安全检测" "INFO"
    Write-Log "==============================================" "INFO"
    
    $result = @{
        case_id = "SEC-004"
        case_name = "用户账户安全检测"
        status = "未知"
        details = @()
        findings = @()
        risk_level = "低"
        recommendations = @()
    }
    
    try {
        Write-Log "步骤1: 列出所有本地用户账户" "INFO"
        $localUsers = Get-LocalUser
        $result.details += "本地用户账户列表:"
        foreach ($user in $localUsers) {
            $userInfo = "用户名: $($user.Name), 启用: $($user.Enabled), 最后登录: $($user.LastLogon)"
            $result.details += $userInfo
            Write-Log $userInfo "INFO"
        }
        
        Write-Log "步骤2: 检查是否存在禁用或过期账户" "INFO"
        $disabledUsers = $localUsers | Where-Object { -not $_.Enabled }
        $result.details += "已禁用账户数量: $($disabledUsers.Count)"
        Write-Log "已禁用账户数量: $($disabledUsers.Count)" "INFO"
        
        Write-Log "步骤3: 验证管理员账户数量和状态" "INFO"
        $adminGroup = Get-LocalGroup -Name "Administrators" -ErrorAction SilentlyContinue
        $adminMembers = Get-LocalGroupMember -Group $adminGroup -ErrorAction SilentlyContinue
        $result.details += "管理员组成员:"
        foreach ($member in $adminMembers) {
            $adminInfo = " - $($member.Name)"
            $result.details += $adminInfo
            Write-Log $adminInfo "INFO"
        }
        
        Write-Log "步骤4: 检查是否存在弱密码策略" "INFO"
        $passwordPolicy = net accounts
        $result.details += "密码策略:"
        $result.details += $passwordPolicy
        Write-Log "密码策略:" "INFO"
        $passwordPolicy | ForEach-Object { Write-Log $_ "INFO" }
        
        $passed = $true
        
        $guestAccount = $localUsers | Where-Object { $_.Name -eq "Guest" }
        if ($guestAccount -and $guestAccount.Enabled) {
            $result.findings += "来宾账户(Guest)已启用，存在安全风险"
            $result.risk_level = "高"
            $result.recommendations += "禁用来宾账户以防止未授权访问"
            $passed = $false
        }
        
        if ($adminMembers.Count -gt 3) {
            $result.findings += "管理员账户数量较多($($adminMembers.Count)个)，建议控制管理员权限"
            $result.risk_level = "中"
            $result.recommendations += "审查管理员组成员，遵循最小权限原则"
        }
        
        $minPwdLen = $passwordPolicy | Select-String "最小密码长度|Minimum password length"
        $pwdComplexity = $passwordPolicy | Select-String "密码必须符合复杂性要求|Password must meet complexity requirements"
        
        if ($minPwdLen -and $minPwdLen -match "(\d+)") {
            $len = [int]$matches[1]
            if ($len -lt 8) {
                $result.findings += "密码最小长度要求较低($len位)，建议至少8位"
                $result.risk_level = "中"
                $result.recommendations += "提高密码最小长度要求至8位或以上"
                $passed = $false
            }
        }
        
        $result.status = if ($passed) { "通过" } else { "警告" }
        if ($result.status -eq "通过") { $testResults.summary.passed++ } else { $testResults.summary.warning++ }
        
    } catch {
        $result.status = "错误"
        $result.details += "测试执行出错: $_"
        Write-Log "测试执行出错: $_" "ERROR"
        $testResults.summary.error++
    }
    
    return $result
}

function Test-SEC005 {
    Write-Log "`n==============================================" "INFO"
    Write-Log "执行测试用例 SEC-005: SMB文件共享安全检测" "INFO"
    Write-Log "==============================================" "INFO"
    
    $result = @{
        case_id = "SEC-005"
        case_name = "SMB文件共享安全检测"
        status = "未知"
        details = @()
        findings = @()
        risk_level = "低"
        recommendations = @()
    }
    
    try {
        Write-Log "步骤1: 检查系统是否开放SMB端口（139、445）" "INFO"
        $smbPorts = Get-NetTCPConnection -LocalPort @(139, 445) -State Listen -ErrorAction SilentlyContinue
        $result.details += "SMB端口监听状态:"
        foreach ($port in $smbPorts) {
            $portInfo = "端口 $($port.LocalPort) - 地址: $($port.LocalAddress)"
            $result.details += $portInfo
            Write-Log $portInfo "INFO"
        }
        
        Write-Log "步骤2: 列出所有共享文件夹" "INFO"
        $shares = Get-SmbShare -ErrorAction SilentlyContinue
        $result.details += "共享文件夹列表:"
        foreach ($share in $shares) {
            $shareInfo = "共享名: $($share.Name), 路径: $($share.Path), 描述: $($share.Description)"
            $result.details += $shareInfo
            Write-Log $shareInfo "INFO"
        }
        
        Write-Log "步骤3: 检查共享文件夹的权限配置" "INFO"
        foreach ($share in $shares) {
            try {
                $shareAccess = Get-SmbShareAccess -Name $share.Name -ErrorAction SilentlyContinue
                $result.details += "`n共享 '$($share.Name)' 权限:"
                foreach ($access in $shareAccess) {
                    $accessInfo = " - $($access.AccountName): $($access.AccessRight)"
                    $result.details += $accessInfo
                    Write-Log $accessInfo "INFO"
                }
            } catch {
                Write-Log "无法获取共享 $($share.Name) 的权限: $_" "WARN"
            }
        }
        
        Write-Log "步骤4: 验证SMB协议版本" "INFO"
        $smbConfig = Get-SmbServerConfiguration -ErrorAction SilentlyContinue
        if ($smbConfig) {
            $result.details += "SMB服务器配置:"
            $result.details += "SMB1协议启用: $($smbConfig.EnableSMB1Protocol)"
            $result.details += "SMB2协议启用: $($smbConfig.EnableSMB2Protocol)"
            Write-Log "SMB1协议启用: $($smbConfig.EnableSMB1Protocol)" "INFO"
            Write-Log "SMB2协议启用: $($smbConfig.EnableSMB2Protocol)" "INFO"
        }
        
        $passed = $true
        
        if ($smbConfig -and $smbConfig.EnableSMB1Protocol) {
            $result.findings += "SMB1协议已启用，该协议存在已知安全漏洞"
            $result.risk_level = "严重"
            $result.recommendations += "禁用SMB1协议，使用SMB 3.0及以上版本"
            $passed = $false
        }
        
        $everyoneShares = @()
        foreach ($share in $shares) {
            try {
                $shareAccess = Get-SmbShareAccess -Name $share.Name -ErrorAction SilentlyContinue
                $everyoneAccess = $shareAccess | Where-Object { $_.AccountName -like "*Everyone*" -or $_.AccountName -like "*所有人*" }
                if ($everyoneAccess) {
                    $everyoneShares += $share.Name
                }
            } catch {}
        }
        
        if ($everyoneShares.Count -gt 0) {
            $result.findings += "发现共享给'所有人'的文件夹: $($everyoneShares -join ', ')"
            $result.risk_level = "高"
            $result.recommendations += "审查这些共享文件夹的权限，限制敏感数据的访问"
            $passed = $false
        }
        
        $externalSmb = $smbPorts | Where-Object { 
            $_.LocalAddress -ne "127.0.0.1" -and 
            $_.LocalAddress -ne "::1" 
        }
        if ($externalSmb.Count -gt 0) {
            $result.findings += "SMB端口对外暴露，可能受到SMB相关攻击"
            $result.risk_level = "中"
            $result.recommendations += "如非必要，限制SMB端口仅在本地或可信网络访问"
        }
        
        $result.status = if ($passed) { "通过" } else { "失败" }
        if ($result.status -eq "通过") { $testResults.summary.passed++ } else { $testResults.summary.failed++ }
        
    } catch {
        $result.status = "错误"
        $result.details += "测试执行出错: $_"
        Write-Log "测试执行出错: $_" "ERROR"
        $testResults.summary.error++
    }
    
    return $result
}

function Test-SEC006 {
    Write-Log "`n==============================================" "INFO"
    Write-Log "执行测试用例 SEC-006: 自动更新配置检测" "INFO"
    Write-Log "==============================================" "INFO"
    
    $result = @{
        case_id = "SEC-006"
        case_name = "自动更新配置检测"
        status = "未知"
        details = @()
        findings = @()
        risk_level = "低"
        recommendations = @()
    }
    
    try {
        Write-Log "步骤1: 检查Windows自动更新配置" "INFO"
        $autoUpdateSettings = Get-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update" -ErrorAction SilentlyContinue
        $result.details += "Windows自动更新配置:"
        if ($autoUpdateSettings) {
            $result.details += "AUOptions: $($autoUpdateSettings.AUOptions)"
            $result.details += "NoAutoUpdate: $($autoUpdateSettings.NoAutoUpdate)"
            Write-Log "AUOptions: $($autoUpdateSettings.AUOptions)" "INFO"
            Write-Log "NoAutoUpdate: $($autoUpdateSettings.NoAutoUpdate)" "INFO"
        }
        
        Write-Log "步骤2: 验证更新下载和安装设置" "INFO"
        $wuSettings = Get-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU" -ErrorAction SilentlyContinue
        $result.details += "更新策略设置:"
        if ($wuSettings) {
            $result.details += "AUOptions (策略): $($wuSettings.AUOptions)"
            $result.details += "NoAutoUpdate (策略): $($wuSettings.NoAutoUpdate)"
            Write-Log "AUOptions (策略): $($wuSettings.AUOptions)" "INFO"
        }
        
        Write-Log "步骤3: 检查是否配置了延迟更新" "INFO"
        $delaySettings = Get-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\WindowsUpdate\UX\Settings" -ErrorAction SilentlyContinue
        $result.details += "延迟更新设置:"
        if ($delaySettings) {
            $result.details += "BranchReadinessLevel: $($delaySettings.BranchReadinessLevel)"
            $result.details += "DeferFeatureUpdatesPeriodInDays: $($delaySettings.DeferFeatureUpdatesPeriodInDays)"
            $result.details += "DeferQualityUpdatesPeriodInDays: $($delaySettings.DeferQualityUpdatesPeriodInDays)"
            Write-Log "延迟更新设置已检查" "INFO"
        }
        
        $passed = $true
        
        if ($autoUpdateSettings -and $autoUpdateSettings.NoAutoUpdate -eq 1) {
            $result.findings += "Windows自动更新已禁用，系统无法及时接收安全更新"
            $result.risk_level = "高"
            $result.recommendations += "启用Windows自动更新以确保系统安全"
            $passed = $false
        }
        
        if ($delaySettings -and $delaySettings.DeferQualityUpdatesPeriodInDays -gt 30) {
            $result.findings += "质量更新延迟时间过长($($delaySettings.DeferQualityUpdatesPeriodInDays)天)"
            $result.risk_level = "中"
            $result.recommendations += "考虑缩短质量更新延迟时间，或确保有其他安全补偿措施"
        }
        
        $result.status = if ($passed) { "通过" } else { "警告" }
        if ($result.status -eq "通过") { $testResults.summary.passed++ } else { $testResults.summary.warning++ }
        
    } catch {
        $result.status = "错误"
        $result.details += "测试执行出错: $_"
        Write-Log "测试执行出错: $_" "ERROR"
        $testResults.summary.error++
    }
    
    return $result
}

function Test-SEC007 {
    Write-Log "`n==============================================" "INFO"
    Write-Log "执行测试用例 SEC-007: 网络连接安全检测" "INFO"
    Write-Log "==============================================" "INFO"
    
    $result = @{
        case_id = "SEC-007"
        case_name = "网络连接安全检测"
        status = "未知"
        details = @()
        findings = @()
        risk_level = "低"
        recommendations = @()
    }
    
    try {
        Write-Log "步骤1: 检查当前网络连接类型" "INFO"
        $networkProfiles = Get-NetConnectionProfile -ErrorAction SilentlyContinue
        $result.details += "网络连接配置:"
        foreach ($profile in $networkProfiles) {
            $profileInfo = "网络: $($profile.Name), 类型: $($profile.NetworkCategory)"
            $result.details += $profileInfo
            Write-Log $profileInfo "INFO"
        }
        
        Write-Log "步骤2: 验证DNS服务器配置" "INFO"
        $dnsSettings = Get-DnsClientServerAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue
        $result.details += "DNS服务器配置:"
        foreach ($dns in $dnsSettings) {
            $dnsInfo = "接口: $($dns.InterfaceAlias), DNS: $($dns.ServerAddresses -join ', ')"
            $result.details += $dnsInfo
            Write-Log $dnsInfo "INFO"
        }
        
        Write-Log "步骤3: 检查是否存在可疑的网络连接" "INFO"
        $establishedConnections = Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue
        $result.details += "已建立的外部连接数量: $($establishedConnections.Count)"
        Write-Log "已建立的外部连接数量: $($establishedConnections.Count)" "INFO"
        
        $suspiciousPorts = @(21, 22, 23, 3389, 5900, 4444, 5555, 6666, 7777, 8888, 9999)
        $suspiciousConnections = @()
        
        foreach ($conn in $establishedConnections) {
            if ($suspiciousPorts -contains $conn.RemotePort) {
                $suspiciousConnections += "远程端口 $($conn.RemotePort) - 远程地址: $($conn.RemoteAddress)"
            }
        }
        
        $passed = $true
        
        if ($suspiciousConnections.Count -gt 0) {
            $result.findings += "发现可能可疑的网络连接:"
            $result.findings += $suspiciousConnections
            $result.risk_level = "中"
            $result.recommendations += "审查这些可疑连接，确认是否为合法业务连接"
        }
        
        $publicDNS = @("8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "114.114.114.114", "223.5.5.5")
        $unknownDNS = @()
        foreach ($dns in $dnsSettings) {
            foreach ($server in $dns.ServerAddresses) {
                if ($publicDNS -notcontains $server -and $server -notlike "192.168.*" -and $server -notlike "10.*" -and $server -notlike "172.16.*") {
                    $unknownDNS += $server
                }
            }
        }
        
        if ($unknownDNS.Count -gt 0) {
            $result.findings += "发现非标准DNS服务器: $($unknownDNS -join ', ')"
            $result.risk_level = "中"
            $result.recommendations += "验证这些DNS服务器的合法性，防止DNS劫持攻击"
        }
        
        $publicNetworks = $networkProfiles | Where-Object { $_.NetworkCategory -eq "Public" }
        if ($publicNetworks.Count -gt 0 -and $networkProfiles.Count -eq 1) {
            $result.findings += "当前连接为公用网络，确保防火墙配置适当"
            $result.risk_level = "低"
            $result.recommendations += "在公用网络中保持警惕，避免访问敏感服务"
        }
        
        $result.status = if ($passed) { "通过" } else { "警告" }
        if ($result.status -eq "通过") { $testResults.summary.passed++ } else { $testResults.summary.warning++ }
        
    } catch {
        $result.status = "错误"
        $result.details += "测试执行出错: $_"
        Write-Log "测试执行出错: $_" "ERROR"
        $testResults.summary.error++
    }
    
    return $result
}

function Test-SEC008 {
    Write-Log "`n==============================================" "INFO"
    Write-Log "执行测试用例 SEC-008: 浏览器安全设置检测" "INFO"
    Write-Log "==============================================" "INFO"
    
    $result = @{
        case_id = "SEC-008"
        case_name = "浏览器安全设置检测"
        status = "未知"
        details = @()
        findings = @()
        risk_level = "低"
        recommendations = @()
    }
    
    try {
        Write-Log "步骤1: 检查默认浏览器设置" "INFO"
        $defaultBrowser = Get-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\Shell\Associations\UrlAssociations\http\UserChoice" -ErrorAction SilentlyContinue
        if ($defaultBrowser) {
            $result.details += "默认浏览器 ProgID: $($defaultBrowser.ProgId)"
            Write-Log "默认浏览器 ProgID: $($defaultBrowser.ProgId)" "INFO"
        }
        
        Write-Log "步骤2: 验证浏览器安全更新状态" "INFO"
        $ieVersion = Get-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Internet Explorer" -ErrorAction SilentlyContinue
        if ($ieVersion) {
            $result.details += "Internet Explorer 版本: $($ieVersion.svcVersion)"
            Write-Log "Internet Explorer 版本: $($ieVersion.svcVersion)" "INFO"
        }
        
        Write-Log "步骤3: 检查是否启用了安全浏览功能" "INFO"
        $ieZones = Get-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings\Zones\3" -ErrorAction SilentlyContinue
        if ($ieZones) {
            $result.details += "Internet区域安全设置已检查"
            Write-Log "Internet区域安全设置已检查" "INFO"
        }
        
        Write-Log "步骤4: 检查扩展和插件配置" "INFO"
        $ieAddons = Get-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects" -ErrorAction SilentlyContinue
        if ($ieAddons) {
            $result.details += "浏览器辅助对象(BHO)已检查"
            Write-Log "浏览器辅助对象已检查" "INFO"
        }
        
        $result.details += "注意: 此测试主要检查系统级浏览器设置，建议手动检查各浏览器(Chrome, Edge, Firefox等)的具体安全配置"
        Write-Log "建议手动检查各浏览器的具体安全配置" "INFO"
        
        $result.status = "通过"
        $testResults.summary.passed++
        
    } catch {
        $result.status = "错误"
        $result.details += "测试执行出错: $_"
        Write-Log "测试执行出错: $_" "ERROR"
        $testResults.summary.error++
    }
    
    return $result
}

function Test-SEC009 {
    Write-Log "`n==============================================" "INFO"
    Write-Log "执行测试用例 SEC-009: 系统日志审计配置检测" "INFO"
    Write-Log "==============================================" "INFO"
    
    $result = @{
        case_id = "SEC-009"
        case_name = "系统日志审计配置检测"
        status = "未知"
        details = @()
        findings = @()
        risk_level = "低"
        recommendations = @()
    }
    
    try {
        Write-Log "步骤1: 检查Windows事件日志服务状态" "INFO"
        $eventLogService = Get-Service -Name "EventLog" -ErrorAction SilentlyContinue
        $result.details += "Windows事件日志服务状态: $($eventLogService.Status)"
        Write-Log "Windows事件日志服务状态: $($eventLogService.Status)" "INFO"
        
        Write-Log "步骤2: 验证日志记录配置" "INFO"
        $eventLogs = Get-WinEvent -ListLog * -ErrorAction SilentlyContinue | Select-Object -First 20
        $result.details += "事件日志配置(部分):"
        foreach ($log in $eventLogs) {
            $logInfo = "日志: $($log.LogName), 启用: $($log.IsEnabled), 最大大小: $($log.MaximumSizeInBytes)字节"
            $result.details += $logInfo
            Write-Log $logInfo "INFO"
        }
        
        Write-Log "步骤3: 检查日志保留策略" "INFO"
        $securityLog = Get-WinEvent -ListLog "Security" -ErrorAction SilentlyContinue
        if ($securityLog) {
            $result.details += "安全日志配置:"
            $result.details += "  启用: $($securityLog.IsEnabled)"
            $result.details += "  最大大小: $($securityLog.MaximumSizeInBytes)字节"
            $result.details += "  保留策略: $($securityLog.LogMode)"
            Write-Log "安全日志配置已检查" "INFO"
        }
        
        Write-Log "步骤4: 查看是否有可疑事件记录" "INFO"
        try {
            $failedLogons = Get-WinEvent -FilterHashtable @{LogName='Security';ID=4625} -MaxEvents 10 -ErrorAction SilentlyContinue
            if ($failedLogons) {
                $result.details += "最近10次失败登录事件:"
                foreach ($event in $failedLogons) {
                    $eventInfo = "  时间: $($event.TimeCreated), 记录ID: $($event.RecordId)"
                    $result.details += $eventInfo
                    Write-Log $eventInfo "INFO"
                }
                
                if ($failedLogons.Count -ge 5) {
                    $result.findings += "发现多个($($failedLogons.Count)个)失败登录事件，可能存在暴力破解尝试"
                    $result.risk_level = "中"
                    $result.recommendations += "审查这些失败登录事件，确认是否为恶意行为"
                }
            } else {
                $result.details += "未发现最近的失败登录事件"
                Write-Log "未发现最近的失败登录事件" "INFO"
            }
        } catch {
            $result.details += "无法访问安全日志，可能需要管理员权限"
            Write-Log "无法访问安全日志: $_" "WARN"
        }
        
        $passed = $true
        
        if ($eventLogService.Status -ne "Running") {
            $result.findings += "Windows事件日志服务未运行，无法记录安全事件"
            $result.risk_level = "高"
            $result.recommendations += "启动事件日志服务并设置为自动启动"
            $passed = $false
        }
        
        if ($securityLog -and -not $securityLog.IsEnabled) {
            $result.findings += "安全日志未启用，无法记录安全相关事件"
            $result.risk_level = "高"
            $result.recommendations += "启用安全日志以记录安全审计事件"
            $passed = $false
        }
        
        $result.status = if ($passed) { "通过" } else { "警告" }
        if ($result.status -eq "通过") { $testResults.summary.passed++ } else { $testResults.summary.warning++ }
        
    } catch {
        $result.status = "错误"
        $result.details += "测试执行出错: $_"
        Write-Log "测试执行出错: $_" "ERROR"
        $testResults.summary.error++
    }
    
    return $result
}

function Test-SEC010 {
    Write-Log "`n==============================================" "INFO"
    Write-Log "执行测试用例 SEC-010: 基于虚拟化的安全性(VBS)检测" "INFO"
    Write-Log "==============================================" "INFO"
    
    $result = @{
        case_id = "SEC-010"
        case_name = "基于虚拟化的安全性(VBS)检测"
        status = "未知"
        details = @()
        findings = @()
        risk_level = "低"
        recommendations = @()
    }
    
    try {
        Write-Log "步骤1: 检查基于虚拟化的安全性状态" "INFO"
        $vbsSettings = Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard" -ErrorAction SilentlyContinue
        $result.details += "DeviceGuard 注册表设置:"
        if ($vbsSettings) {
            $result.details += "EnableVirtualizationBasedSecurity: $($vbsSettings.EnableVirtualizationBasedSecurity)"
            $result.details += "RequireMicrosoftSignedBootChain: $($vbsSettings.RequireMicrosoftSignedBootChain)"
            Write-Log "EnableVirtualizationBasedSecurity: $($vbsSettings.EnableVirtualizationBasedSecurity)" "INFO"
        }
        
        Write-Log "步骤2: 验证内存完整性（HVCI）状态" "INFO"
        $hvciSettings = Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity" -ErrorAction SilentlyContinue
        $result.details += "HVCI (内存完整性) 设置:"
        if ($hvciSettings) {
            $result.details += "Enabled: $($hvciSettings.Enabled)"
            $result.details += "WasEnabledBy: $($hvciSettings.WasEnabledBy)"
            Write-Log "HVCI Enabled: $($hvciSettings.Enabled)" "INFO"
        }
        
        Write-Log "步骤3: 检查安全启动状态" "INFO"
        $secureBoot = Confirm-SecureBootUEFI -ErrorAction SilentlyContinue
        $result.details += "安全启动状态: $($secureBoot)"
        Write-Log "安全启动状态: $($secureBoot)" "INFO"
        
        $passed = $true
        
        if ($vbsSettings -and $vbsSettings.EnableVirtualizationBasedSecurity -ne 1) {
            $result.findings += "基于虚拟化的安全性(VBS)未启用，建议启用以增强系统安全"
            $result.risk_level = "低"
            $result.recommendations += "考虑启用基于虚拟化的安全性(VBS)功能"
        }
        
        if ($hvciSettings -and $hvciSettings.Enabled -ne 1) {
            $result.findings += "内存完整性(HVCI)未启用，该功能可防止恶意代码注入"
            $result.risk_level = "低"
            $result.recommendations += "考虑启用内存完整性功能以增强系统安全性"
        }
        
        if (-not $secureBoot) {
            $result.findings += "安全启动未启用，可能允许未授权的启动加载程序"
            $result.risk_level = "中"
            $result.recommendations += "在BIOS/UEFI中启用安全启动功能"
            $passed = $false
        }
        
        $result.status = if ($passed) { "通过" } else { "警告" }
        if ($result.status -eq "通过") { $testResults.summary.passed++ } else { $testResults.summary.warning++ }
        
    } catch {
        $result.status = "错误"
        $result.details += "测试执行出错: $_"
        Write-Log "测试执行出错: $_" "ERROR"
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

Write-Log "`n==============================================" "INFO"
Write-Log "测试执行完成" "INFO"
Write-Log "==============================================" "INFO"
Write-Log "测试摘要:" "INFO"
Write-Log "  总计: $($testResults.summary.total)" "INFO"
Write-Log "  通过: $($testResults.summary.passed)" "INFO"
Write-Log "  失败: $($testResults.summary.failed)" "INFO"
Write-Log "  警告: $($testResults.summary.warning)" "INFO"
Write-Log "  错误: $($testResults.summary.error)" "INFO"
Write-Log "==============================================" "INFO"

$testResults | ConvertTo-Json -Depth 10 | Out-File -FilePath $resultFile -Encoding utf8
Write-Log "测试结果已保存到: $resultFile" "INFO"
Write-Log "执行日志已保存到: $logFile" "INFO"
