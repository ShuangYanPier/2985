import subprocess
import json
import os
from datetime import datetime


class UserAccountLibrary:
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

    def check_user_account_security(self):
        case_info = {
            'case_id': 'SEC-004',
            'case_name': '用户账户安全检测',
            'category': '身份认证',
            'priority': '高',
            'severity': '高',
            'status': 'Unknown',
            'details': [],
            'findings': [],
            'risk_level': 'Low',
            'recommendations': []
        }
        
        self.summary['total'] += 1
        
        try:
            command = 'Get-LocalUser | Select-Object Name, Enabled, LastLogon | ConvertTo-Json -Depth 2'
            result = self._run_powershell_command(command)
            
            local_users = []
            if result['success'] and result['stdout']:
                try:
                    users = json.loads(result['stdout'])
                    if isinstance(users, dict):
                        users = [users]
                    local_users = users
                except:
                    pass
            
            case_info['details'].append(f'本地用户数量: {len(local_users)}')
            
            disabled_users = [u for u in local_users if not u.get('Enabled', True)]
            case_info['details'].append(f'已禁用用户数量: {len(disabled_users)}')
            
            command = 'Get-LocalGroupMember -Group "Administrators" -ErrorAction SilentlyContinue | Select-Object Name | ConvertTo-Json -Depth 2'
            result = self._run_powershell_command(command)
            
            admin_members = []
            if result['success'] and result['stdout']:
                try:
                    members = json.loads(result['stdout'])
                    if isinstance(members, dict):
                        members = [members]
                    admin_members = members
                except:
                    pass
            
            case_info['details'].append(f'管理员组成员数量: {len(admin_members)}')
            
            passed = True
            
            guest_account = next((u for u in local_users if u.get('Name', '').lower() == 'guest'), None)
            if guest_account and guest_account.get('Enabled', False):
                case_info['findings'].append('来宾账户已启用')
                case_info['risk_level'] = 'High'
                case_info['recommendations'].append('禁用来宾账户')
                passed = False
            
            if len(admin_members) > 3:
                case_info['findings'].append(f'管理员账户数量过多: {len(admin_members)}')
                if case_info['risk_level'] != 'High':
                    case_info['risk_level'] = 'Medium'
                case_info['recommendations'].append('审查管理员组成员资格')
            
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
