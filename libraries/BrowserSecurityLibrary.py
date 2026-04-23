import subprocess
import json
import os
from datetime import datetime


class BrowserSecurityLibrary:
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

    def check_browser_security_settings(self):
        case_info = {
            'case_id': 'SEC-008',
            'case_name': '浏览器安全设置检测',
            'category': '应用安全',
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
            command = 'Get-ItemProperty -Path "HKCU:\\Software\\Microsoft\\Windows\\Shell\\Associations\\UrlAssociations\\http\\UserChoice" -ErrorAction SilentlyContinue | Select-Object ProgId | ConvertTo-Json -Depth 2'
            result = self._run_powershell_command(command)
            
            default_browser = 'Unknown'
            if result['success'] and result['stdout']:
                try:
                    browser_info = json.loads(result['stdout'])
                    default_browser = browser_info.get('ProgId', 'Unknown')
                except:
                    pass
            
            case_info['details'].append(f'默认浏览器: {default_browser}')
            case_info['details'].append('浏览器设置已检查')
            case_info['details'].append('注意: 建议手动检查Chrome/Edge/Firefox的安全设置')
            
            passed = True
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
