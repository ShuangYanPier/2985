import subprocess
import json
import os
from datetime import datetime


class AuditMonitoringLibrary:
    ROBOT_LIBRARY_SCOPE = 'GLOBAL'
    ROBOT_LIBRARY_VERSION = '1.0.0'

    def __init__(self):
        self.test_results = []
        self.summary = {
            'total': 0,
            'passed': 0,
            'failed': 0,
            'error': 0,
            'warning': 0
        }

    def _run_powershell_command(self, command):
        try:
            result = subprocess.run(
                ['powershell', '-Command', command],
                capture_output=True,
                text=True,
                encoding='utf-8',
                errors='ignore'
            )
            return {
                'success': result.returncode == 0,
                'stdout': result.stdout.strip(),
                'stderr': result.stderr.strip(),
                'returncode': result.returncode
            }
        except Exception as e:
            return {
                'success': False,
                'stdout': '',
                'stderr': str(e),
                'returncode': -1
            }

    def _get_service_status(self, service_name):
        command = f'Get-Service -Name "{service_name}" -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Status'
        result = self._run_powershell_command(command)
        if result['success'] and result['stdout']:
            return result['stdout']
        return 'Unknown'

    def check_system_log_audit_configuration(self):
        case_info = {
            'case_id': 'SEC-009',
            'case_name': '系统日志审计配置检测',
            'category': '审计与监控',
            'priority': '中',
            'severity': '中',
            'status': 'Unknown',
            'details': [],
            'findings': [],
            'risk_level': 'Low',
            'recommendations': []
        }
        
        self.summary['total'] += 1
        
        try:
            event_log_status = self._get_service_status('EventLog')
            case_info['details'].append(f'事件日志服务状态: {event_log_status}')
            
            command = 'Get-WinEvent -ListLog "Security" -ErrorAction SilentlyContinue | Select-Object LogName, IsEnabled, MaximumSizeInBytes | ConvertTo-Json -Depth 2'
            result = self._run_powershell_command(command)
            
            security_log_enabled = False
            if result['success'] and result['stdout']:
                try:
                    log_info = json.loads(result['stdout'])
                    security_log_enabled = log_info.get('IsEnabled', False)
                    case_info['details'].append(f'安全日志已启用: {security_log_enabled}')
                except:
                    pass
            
            passed = True
            
            if event_log_status != 'Running':
                case_info['findings'].append('事件日志服务未运行')
                case_info['risk_level'] = 'High'
                case_info['recommendations'].append('启动事件日志服务')
                passed = False
            
            case_info['status'] = 'Pass' if passed else 'Fail'
            if passed:
                self.summary['passed'] += 1
            else:
                self.summary['failed'] += 1
            
        except Exception as e:
            case_info['status'] = 'Error'
            case_info['details'].append(f'测试执行错误: {str(e)}')
            self.summary['error'] += 1
        
        self.test_results.append(case_info)
        
        if case_info['status'] == 'Fail':
            raise AssertionError(f"[{case_info['case_id']}] {case_info['case_name']} 失败: {case_info['findings']}")
        
        return case_info

    def get_test_results(self):
        return {
            'test_date': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
            'target_system': 'Windows 11 Home Chinese Edition',
            'target_hostname': os.environ.get('COMPUTERNAME', 'Unknown'),
            'test_environment': 'Local Security Test',
            'summary': self.summary,
            'test_cases': self.test_results
        }
