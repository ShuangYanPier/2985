*** Settings ***
Documentation    测试环境变量和Tag定义
...
...              本文件定义了测试所需的所有变量和Tag分类说明。
...              Tag用于测试用例的分类、筛选和报告展示。
...
...              ============================================================
...              Tag分类说明
...              ============================================================
...
...              【用例ID类Tag】
...              格式: SEC-001 ~ SEC-010
...              说明: 每个测试用例的唯一标识符，用于精确定位和追踪
...
...              【测试类别类Tag】
...              系统安全     - 操作系统核心安全配置检测
...              网络安全     - 网络配置、端口、连接安全检测
...              身份认证     - 用户账户、权限、密码策略检测
...              数据安全     - 文件共享、数据保护检测
...              应用安全     - 浏览器、第三方应用安全检测
...              审计与监控   - 系统日志、审计配置检测
...
...              【优先级类Tag】
...              高优先级     - 必须立即执行，影响系统核心安全
...              中优先级     - 建议执行，提升系统安全性
...
...              【严重程度类Tag】
...              严重         - 可能导致系统被入侵或数据泄露
...              高           - 存在明显安全隐患，需尽快修复
...              中           - 存在潜在风险，建议改进
...
...              【筛选使用示例】
...              只运行高优先级测试: robot --include 高优先级 testcases/
...              排除系统安全测试: robot --exclude 系统安全 testcases/
...              组合筛选: robot --include "高优先级AND网络安全" testcases/

*** Variables ***
${TEST_DATE}    ${EMPTY}
${TARGET_SYSTEM}    Windows 11 Home Chinese Edition
${TARGET_HOSTNAME}    ${EMPTY}
${TEST_ENVIRONMENT}    Local Security Test

${HIGH_RISK_PORTS}    21, 22, 23, 135, 139, 445, 3389, 5900
${MAX_ADMIN_ACCOUNTS}    3
${RECENT_HOTFIX_DAYS}    90
${MIN_RECENT_HOTFIXES}    2

${OUTPUT_DIR}    ${CURDIR}/../output
${REPORT_DIR}    ${CURDIR}/../output/reports
${LOG_DIR}    ${CURDIR}/../output/logs
