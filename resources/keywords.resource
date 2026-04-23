*** Settings ***
Library    collections
Library    ${CURDIR}/../libraries/SystemSecurityLibrary.py
Library    ${CURDIR}/../libraries/NetworkSecurityLibrary.py
Library    ${CURDIR}/../libraries/UserAccountLibrary.py
Library    ${CURDIR}/../libraries/BrowserSecurityLibrary.py
Library    ${CURDIR}/../libraries/AuditMonitoringLibrary.py
Resource    ${CURDIR}/variables.resource

*** Keywords ***
系统补丁更新状态检测
    [Documentation]    检测系统补丁更新状态，包括已安装补丁数量和Windows Update服务状态
    [Tags]    SEC-001    系统安全    高优先级
    ${result}=    Check System Patch Update Status
    RETURN    ${result}

Windows防火墙配置检测
    [Documentation]    检测Windows防火墙服务状态和配置
    [Tags]    SEC-002    网络安全    高优先级
    ${result}=    Check Windows Firewall Configuration
    RETURN    ${result}

开放端口和服务检测
    [Documentation]    检测系统开放的监听端口，重点检查高危端口
    [Tags]    SEC-003    网络安全    高优先级
    ${result}=    Check Open Ports And Services
    RETURN    ${result}

用户账户安全检测
    [Documentation]    检测本地用户账户安全，包括来宾账户状态和管理员账户数量
    [Tags]    SEC-004    身份认证    高优先级
    ${result}=    Check User Account Security
    RETURN    ${result}

SMB文件共享安全检测
    [Documentation]    检测SMB端口和文件共享配置
    [Tags]    SEC-005    数据安全    高优先级
    ${result}=    Check Smb File Share Security
    RETURN    ${result}

自动更新配置检测
    [Documentation]    检测Windows自动更新配置
    [Tags]    SEC-006    系统安全    中优先级
    ${result}=    Check Automatic Update Configuration
    RETURN    ${result}

网络连接安全检测
    [Documentation]    检测网络连接类型和DNS配置
    [Tags]    SEC-007    网络安全    中优先级
    ${result}=    Check Network Connection Security
    RETURN    ${result}

浏览器安全设置检测
    [Documentation]    检测浏览器安全设置（默认浏览器、安全浏览等）
    [Tags]    SEC-008    应用安全    中优先级
    ${result}=    Check Browser Security Settings
    RETURN    ${result}

系统日志审计配置检测
    [Documentation]    检测事件日志服务状态和安全日志配置
    [Tags]    SEC-009    审计与监控    中优先级
    ${result}=    Check System Log Audit Configuration
    RETURN    ${result}

基于虚拟化的安全性检测
    [Documentation]    检测VBS和安全启动状态
    [Tags]    SEC-010    系统安全    中优先级
    ${result}=    Check Virtualization Based Security
    RETURN    ${result}

验证测试结果状态
    [Arguments]    ${result}    ${expected_status}=Pass
    [Documentation]    验证测试结果的状态是否符合预期
    ${actual_status}=    Get From Dictionary    ${result}    status
    Should Be Equal    ${actual_status}    ${expected_status}
    ...    测试用例 ${result}[case_name] 状态为 ${actual_status}，期望为 ${expected_status}

获取测试结果详细信息
    [Arguments]    ${result}
    [Documentation]    返回测试结果的详细信息字符串
    ${details}=    Catenate    SEPARATOR=\n
    ...    测试用例ID: ${result}[case_id]
    ...    测试用例名称: ${result}[case_name]
    ...    测试状态: ${result}[status]
    ...    风险等级: ${result}[risk_level]
    ...    详细信息:
    ...    @{result}[details]
    RETURN    ${details}
