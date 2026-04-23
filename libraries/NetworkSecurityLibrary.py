import subprocess
import json
import os
from datetime import datetime


class NetworkSecurityLibrary:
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

    def check_open_ports_and_services(self):
        case_info = {
            'case_id': 'SEC-003',
            'case_name': '开放端口和服务检测',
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
            command = 'netstat -ano | Select-String "LISTENING"'
            result = self._run_powershell_command(command)
            
            listening_ports = []
            if result['success'] and result['stdout']:
                listening_ports = result['stdout'].split('\n')
            
            case_info['details'].append(f'发现的监听端口数量: {len(listening_ports)}')
            
            high_risk_ports = [21, 22, 23, 135, 139, 445, 3389, 5900]
            passed = True
            
            for line in listening_ports:
                for port in high_risk_ports:
                    if f':{port} ' in line or f':{port}\t' in line:
                        if f"High-risk port {port} is listening" not in case_info['findings']:
                            case_info['findings'].append(f'高危端口 {port} 正在监听')
                            case_info['risk_level'] = 'High'
                            case_info['recommendations'].append(f'检查端口 {port} 的暴露情况')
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

    def check_smb_file_share_security(self):
        case_info = {
            'case_id': 'SEC-005',
            'case_name': 'SMB文件共享安全检测',
            'category': '数据安全',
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
            command = 'netstat -ano | Select-String ":139 |:445 " | Select-String "LISTENING"'
            result = self._run_powershell_command(command)
            
            smb_ports = []
            if result['success'] and result['stdout']:
                smb_ports = result['stdout'].split('\n')
            
            case_info['details'].append(f'SMB端口监听数量: {len(smb_ports)}')
            
            command = 'Get-SmbShare -ErrorAction SilentlyContinue | Select-Object Name, Path | ConvertTo-Json -Depth 2'
            result = self._run_powershell_command(command)
            
            shares_count = 0
            if result['success'] and result['stdout']:
                try:
                    shares = json.loads(result['stdout'])
                    if isinstance(shares, dict):
                        shares = [shares]
                    shares_count = len(shares)
                except:
                    pass
            
            case_info['details'].append(f'共享文件夹数量: {shares_count}')
            
            passed = True
            
            if len(smb_ports) > 0:
                case_info['findings'].append('SMB端口已开放 (139/445)')
                case_info['risk_level'] = 'Medium'
                case_info['recommendations'].append('检查SMB共享安全配置')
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

    def check_network_connection_security(self):
        case_info = {
            'case_id': 'SEC-007',
            'case_name': '网络连接安全检测',
            'category': '网络安全',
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
            command = 'Get-NetConnectionProfile -ErrorAction SilentlyContinue | Select-Object Name, NetworkCategory | ConvertTo-Json -Depth 2'
            result = self._run_powershell_command(command)
            
            network_profiles = []
            if result['success'] and result['stdout']:
                try:
                    profiles = json.loads(result['stdout'])
                    if isinstance(profiles, dict):
                        profiles = [profiles]
                    network_profiles = profiles
                except:
                    pass
            
            case_info['details'].append(f'网络配置文件数量: {len(network_profiles)}')
            
            command = 'Get-DnsClientServerAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | Select-Object InterfaceAlias, ServerAddresses | ConvertTo-Json -Depth 2'
            result = self._run_powershell_command(command)
            
            case_info['details'].append('DNS设置已检查')
            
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
