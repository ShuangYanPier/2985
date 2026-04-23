*** Settings ***
Documentation    Windows系统安全测试主套件
...              该套件包含所有系统安全测试用例
...
...              测试日期: ${EXEC_DATE}
...              目标系统: ${TARGET_SYSTEM}
...              测试环境: 本地Windows系统

Resource    ${CURDIR}/resources/keywords.resource
Resource    ${CURDIR}/resources/variables.resource

Suite Setup    初始化测试环境
Suite Teardown    清理测试环境

*** Variables ***
${EXEC_DATE}    ${EMPTY}

*** Keywords ***
初始化测试环境
    [Documentation]    测试套件初始化
    ${EXEC_DATE}=    Get Current Date    result_format=%Y-%m-%d %H:%M:%S
    Set Suite Variable    ${EXEC_DATE}
    Log    测试套件初始化完成 - ${EXEC_DATE}

清理测试环境
    [Documentation]    测试套件清理
    Log    测试套件执行完成

*** Test Cases ***
运行所有系统安全测试
    [Documentation]    执行系统安全相关测试用例
    [Tags]    系统安全    主测试
    Log    开始执行系统安全测试...

运行所有网络安全测试
    [Documentation]    执行网络安全相关测试用例
    [Tags]    网络安全    主测试
    Log    开始执行网络安全测试...

运行所有用户和应用安全测试
    [Documentation]    执行用户账户和应用安全相关测试用例
    [Tags]    身份认证    应用安全    主测试
    Log    开始执行用户和应用安全测试...
