import json
import os
from datetime import datetime
from libraries.SystemSecurityLibrary import SystemSecurityLibrary
from libraries.NetworkSecurityLibrary import NetworkSecurityLibrary
from libraries.UserAccountLibrary import UserAccountLibrary
from libraries.BrowserSecurityLibrary import BrowserSecurityLibrary
from libraries.AuditMonitoringLibrary import AuditMonitoringLibrary


class TestResultLibrary:
    ROBOT_LIBRARY_SCOPE = 'GLOBAL'
    ROBOT_LIBRARY_VERSION = '1.0.0'

    def __init__(self):
        self.system_security = SystemSecurityLibrary()
        self.network_security = NetworkSecurityLibrary()
        self.user_account = UserAccountLibrary()
        self.browser_security = BrowserSecurityLibrary()
        self.audit_monitoring = AuditMonitoringLibrary()

    def run_all_security_tests(self):
        results = []
        
        results.append(self.system_security.check_system_patch_update_status())
        results.append(self.system_security.check_windows_firewall_configuration())
        results.append(self.network_security.check_open_ports_and_services())
        results.append(self.user_account.check_user_account_security())
        results.append(self.network_security.check_smb_file_share_security())
        results.append(self.system_security.check_automatic_update_configuration())
        results.append(self.network_security.check_network_connection_security())
        results.append(self.browser_security.check_browser_security_settings())
        results.append(self.audit_monitoring.check_system_log_audit_configuration())
        results.append(self.system_security.check_virtualization_based_security())
        
        return results

    def get_combined_results(self):
        total = 0
        passed = 0
        failed = 0
        error = 0
        warning = 0
        
        test_cases = []
        
        for lib in [self.system_security, self.network_security, self.user_account,
                   self.browser_security, self.audit_monitoring]:
            results = lib.get_test_results()
            test_cases.extend(results['test_cases'])
            total += results['summary']['total']
            passed += results['summary']['passed']
            failed += results['summary']['failed']
            error += results['summary']['error']
            warning += results['summary']['warning']
        
        return {
            'test_date': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
            'target_system': 'Windows 11 Home Chinese Edition',
            'target_hostname': os.environ.get('COMPUTERNAME', 'Unknown'),
            'test_environment': 'Local Security Test',
            'summary': {
                'total': total,
                'passed': passed,
                'failed': failed,
                'error': error,
                'warning': warning
            },
            'test_cases': test_cases
        }

    def save_results_to_json(self, file_path):
        results = self.get_combined_results()
        with open(file_path, 'w', encoding='utf-8') as f:
            json.dump(results, f, ensure_ascii=False, indent=4)
        return f"Results saved to: {file_path}"
