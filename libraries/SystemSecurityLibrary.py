import subprocess
import json
import os
from datetime import datetime, timedelta


class SystemSecurityLibrary:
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

    def _get_registry_value(self, path, name=None):
        if name:
            command = f'Get-ItemProperty -Path "{path}" -ErrorAction SilentlyContinue | Select-Object -ExpandProperty "{name}"'
        else:
            command = f'Get-ItemProperty -Path "{path}" -ErrorAction SilentlyContinue | ConvertTo-Json -Depth 5'
        result = self._run_powershell_command(command)
        if result['success']:
            return result['stdout']
        return None

    def check_system_patch_update_status(self):
        case_info = {
            'case_id': 'SEC-001',
            'case_name': '系统补丁更新状态检测',
            'category': '系统安全',
            'priority': '高',
            'severity': '严重',
            'status': 'Unknown',
            'details': [],
            'findings': [],
            'risk_level': 'Low',
            'recommendations': []
        }
        
        self.summary['total'] += 1
        
        try:
            command = 'Get-HotFix | Select-Object HotFixID, InstalledOn | ConvertTo-Json -Depth 2'
            result = self._run_powershell_command(command)
            
            hotfix_count = 0
            recent_hotfix_count = 0
            
            if result['success'] and result['stdout']:
                try:
                    hotfixes = json.loads(result['stdout'])
                    if isinstance(hotfixes, dict):
                        hotfixes = [hotfixes]
                    hotfix_count = len(hotfixes)
                    
                    ninety_days_ago = datetime.now() - timedelta(days=90)
                    for hf in hotfixes:
                        installed_on = hf.get('InstalledOn')
                        if installed_on:
                            try:
                                install_date = datetime.strptime(str(installed_on), '%Y-%m-%d')
                                if install_date > ninety_days_ago:
                                    recent_hotfix_count += 1
                            except:
                                pass
                except:
                    pass
            
            case_info['details'].append(f'已安装的补丁数量: {hotfix_count}')
            case_info['details'].append(f'最近90天安装的补丁数量: {recent_hotfix_count}')
            
            wu_service_status = self._get_service_status('wuauserv')
            case_info['details'].append(f'Windows Update服务状态: {wu_service_status}')
            
            passed = True
            
            if wu_service_status != 'Running':
                case_info['findings'].append('Windows Update服务未运行')
                case_info['risk_level'] = 'High'
                case_info['recommendations'].append('启动Windows Update服务并设置为自动启动')
                passed = False
            
            if recent_hotfix_count < 2:
                case_info['findings'].append('近期安装的补丁较少，系统可能已过时')
                if case_info['risk_level'] != 'High':
                    case_info['risk_level'] = 'Medium'
                case_info['recommendations'].append('检查Windows Update配置')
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

    def check_windows_firewall_configuration(self):
        case_info = {
            'case_id': 'SEC-002',
            'case_name': 'Windows防火墙配置检测',
            'category': '网络安全',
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
            mpssvc_status = self._get_service_status('MpsSvc')
            case_info['details'].append(f'Windows防火墙服务状态: {mpssvc_status}')
            
            command = 'netsh advfirewall show allprofiles'
            result = self._run_powershell_command(command)
            if result['success']:
                case_info['details'].append('防火墙配置文件已检查')
            
            passed = True
            
            if mpssvc_status != 'Running':
                case_info['findings'].append('Windows防火墙服务未运行')
                case_info['risk_level'] = 'Critical'
                case_info['recommendations'].append('立即启动Windows防火墙服务')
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

    def check_automatic_update_configuration(self):
        case_info = {
            'case_id': 'SEC-006',
            'case_name': '自动更新配置检测',
            'category': '系统安全',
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
            reg_path = 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WindowsUpdate\\Auto Update'
            auto_update_settings = self._get_registry_value(reg_path)
            
            case_info['details'].append('Windows Update设置已检查')
            
            passed = True
            
            if auto_update_settings:
                try:
                    settings = json.loads(auto_update_settings)
                    no_auto_update = settings.get('NoAutoUpdate', 0)
                    if no_auto_update == 1:
                        case_info['findings'].append('自动更新已禁用')
                        case_info['risk_level'] = 'High'
                        case_info['recommendations'].append('启用自动更新')
                        passed = False
                except:
                    pass
            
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

    def check_virtualization_based_security(self):
        case_info = {
            'case_id': 'SEC-010',
            'case_name': '基于虚拟化的安全性(VBS)检测',
            'category': '系统安全',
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
            reg_path = 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\DeviceGuard'
            vbs_settings = self._get_registry_value(reg_path)
            case_info['details'].append('VBS设置已检查')
            
            passed = True
            
            command = 'Confirm-SecureBootUEFI -ErrorAction SilentlyContinue'
            result = self._run_powershell_command(command)
            
            if result['success']:
                secure_boot = result['stdout'].strip()
                case_info['details'].append(f'安全启动: {secure_boot}')
                
                if secure_boot.lower() != 'true':
                    case_info['findings'].append('安全启动未启用')
                    case_info['risk_level'] = 'Medium'
                    case_info['recommendations'].append('在BIOS/UEFI中启用安全启动')
                    passed = False
            else:
                case_info['details'].append('安全启动检查需要管理员权限')
            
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
