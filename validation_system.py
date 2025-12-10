"""
Microsoft Email & Password Validation System
Main orchestration script for comprehensive email, password, and access validation
"""
import argparse
import json
import csv
from datetime import datetime
from typing import List, Dict, Any
import os
import sys
from pathlib import Path

# Import our validation modules
from email_validator import EmailValidator, EmailValidationResult
from password_validator import PasswordValidator, PasswordValidationResult
from email_access_checker import EmailSectionAccessChecker, AccessCheckResult, UserAccessInfo, AccessLevel

class ValidationOrchestrator:
    """Main orchestrator for email and password validation system"""
    
    def __init__(self, config_file: str = None):
        self.config = self._load_config(config_file)
        
        # Initialize validators with configuration
        self.email_validator = EmailValidator(
            check_mx_records=self.config.get('check_mx_records', True),
            check_domain_exists=self.config.get('check_domain_exists', True)
        )
        
        self.password_validator = PasswordValidator(
            min_length=self.config.get('min_password_length', 8),
            max_length=self.config.get('max_password_length', 128),
            require_uppercase=self.config.get('require_uppercase', True),
            require_lowercase=self.config.get('require_lowercase', True),
            require_digits=self.config.get('require_digits', True),
            require_special=self.config.get('require_special', True),
            min_special_chars=self.config.get('min_special_chars', 1),
            check_breach_database=self.config.get('check_breach_database', False)
        )
        
        self.access_checker = EmailSectionAccessChecker(
            database_path=self.config.get('access_database_path'),
            api_endpoint=self.config.get('access_api_endpoint'),
            csv_file_path=self.config.get('access_csv_file'),
            cache_timeout=self.config.get('cache_timeout', 300)
        )
        
        # Results storage
        self.validation_results = []
    
    def _load_config(self, config_file: str = None) -> Dict[str, Any]:
        """Load configuration from file or use defaults"""
        default_config = {
            'check_mx_records': True,
            'check_domain_exists': True,
            'min_password_length': 8,
            'max_password_length': 128,
            'require_uppercase': True,
            'require_lowercase': True,
            'require_digits': True,
            'require_special': True,
            'min_special_chars': 1,
            'check_breach_database': False,
            'access_database_path': 'email_access.db',
            'access_api_endpoint': None,
            'access_csv_file': None,
            'cache_timeout': 300,
            'output_format': 'json',
            'log_level': 'INFO'
        }
        
        if config_file and os.path.exists(config_file):
            try:
                with open(config_file, 'r') as f:
                    file_config = json.load(f)
                    default_config.update(file_config)
            except Exception as e:
                print(f"Warning: Could not load config file {config_file}: {e}")
        
        return default_config
    
    def validate_single_user(self, email: str, password: str = None, check_access: bool = True) -> Dict[str, Any]:
        """Validate a single user's email, password, and access"""
        result = {
            'email': email,
            'timestamp': datetime.now().isoformat(),
            'email_validation': None,
            'password_validation': None,
            'access_validation': None,
            'overall_status': 'unknown'
        }
        
        # Email validation
        email_result = self.email_validator.validate_email(email)
        result['email_validation'] = {
            'is_valid': email_result.is_valid,
            'errors': email_result.errors,
            'warnings': email_result.warnings,
            'domain_info': email_result.domain_info
        }
        
        # Password validation (if provided)
        if password:
            password_result = self.password_validator.validate_password(password)
            result['password_validation'] = {
                'is_valid': password_result.is_valid,
                'strength_score': password_result.strength_score,
                'strength_level': password_result.strength_level,
                'errors': password_result.errors,
                'warnings': password_result.warnings,
                'recommendations': password_result.recommendations,
                'policy_compliance': password_result.policy_compliance
            }
        
        # Access validation (if requested)
        if check_access:
            access_result = self.access_checker.check_email_section_access(email)
            result['access_validation'] = {
                'has_access': access_result.has_access,
                'errors': access_result.errors,
                'warnings': access_result.warnings,
                'recommendations': access_result.recommendations,
                'access_info': {
                    'access_level': access_result.access_info.access_level.value if access_result.access_info else None,
                    'departments': access_result.access_info.departments if access_result.access_info else [],
                    'account_status': access_result.access_info.account_status if access_result.access_info else None,
                    'last_login': access_result.access_info.last_login.isoformat() if access_result.access_info and access_result.access_info.last_login else None
                } if access_result.access_info else None
            }
        
        # Determine overall status
        overall_valid = True
        if not email_result.is_valid:
            overall_valid = False
        if password and not result['password_validation']['is_valid']:
            overall_valid = False
        if check_access and not result['access_validation']['has_access']:
            overall_valid = False
        
        result['overall_status'] = 'valid' if overall_valid else 'invalid'
        
        return result
    
    def validate_from_csv(self, csv_file: str, email_column: str = 'email', 
                         password_column: str = 'password', check_access: bool = True) -> List[Dict[str, Any]]:
        """Validate users from CSV file"""
        results = []
        
        try:
            with open(csv_file, 'r', newline='', encoding='utf-8') as file:
                reader = csv.DictReader(file)
                
                for row_num, row in enumerate(reader, 1):
                    try:
                        email = row.get(email_column, '').strip()
                        password = row.get(password_column, '').strip() if password_column in row else None
                        
                        if not email:
                            print(f"Warning: Empty email in row {row_num}")
                            continue
                        
                        result = self.validate_single_user(email, password, check_access)
                        result['source_row'] = row_num
                        results.append(result)
                        
                        print(f"Processed {email} (row {row_num})")
                        
                    except Exception as e:
                        print(f"Error processing row {row_num}: {e}")
                        
        except FileNotFoundError:
            print(f"Error: CSV file '{csv_file}' not found")
        except Exception as e:
            print(f"Error reading CSV file: {e}")
        
        return results
    
    def validate_from_list(self, user_data: List[Dict[str, str]], check_access: bool = True) -> List[Dict[str, Any]]:
        """Validate users from list of dictionaries"""
        results = []
        
        for i, user in enumerate(user_data, 1):
            try:
                email = user.get('email', '').strip()
                password = user.get('password', '').strip() if 'password' in user else None
                
                if not email:
                    print(f"Warning: Empty email in entry {i}")
                    continue
                
                result = self.validate_single_user(email, password, check_access)
                result['source_index'] = i
                results.append(result)
                
                print(f"Processed {email} (entry {i})")
                
            except Exception as e:
                print(f"Error processing entry {i}: {e}")
        
        return results
    
    def generate_summary_report(self, results: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Generate summary statistics from validation results"""
        total_users = len(results)
        
        if total_users == 0:
            return {'error': 'No results to summarize'}
        
        # Email validation stats
        email_valid = sum(1 for r in results if r['email_validation']['is_valid'])
        email_errors = {}
        email_categories = {}
        
        for result in results:
            # Count email errors
            for error in result['email_validation']['errors']:
                email_errors[error] = email_errors.get(error, 0) + 1
            
            # Count email categories
            category = result['email_validation']['domain_info'].get('category', 'unknown')
            email_categories[category] = email_categories.get(category, 0) + 1
        
        # Password validation stats (if available)
        password_results = [r for r in results if r['password_validation']]
        password_valid = sum(1 for r in password_results if r['password_validation']['is_valid'])
        
        strength_levels = {}
        for result in password_results:
            level = result['password_validation']['strength_level']
            strength_levels[level] = strength_levels.get(level, 0) + 1
        
        # Access validation stats (if available)
        access_results = [r for r in results if r['access_validation']]
        access_granted = sum(1 for r in access_results if r['access_validation']['has_access'])
        
        access_levels = {}
        for result in access_results:
            if result['access_validation']['access_info']:
                level = result['access_validation']['access_info']['access_level']
                if level:
                    access_levels[level] = access_levels.get(level, 0) + 1
        
        # Overall stats
        overall_valid = sum(1 for r in results if r['overall_status'] == 'valid')
        
        summary = {
            'total_users': total_users,
            'validation_timestamp': datetime.now().isoformat(),
            'email_validation': {
                'valid_emails': email_valid,
                'invalid_emails': total_users - email_valid,
                'success_rate': round((email_valid / total_users) * 100, 2),
                'common_errors': dict(sorted(email_errors.items(), key=lambda x: x[1], reverse=True)[:5]),
                'domain_categories': email_categories
            },
            'password_validation': {
                'total_checked': len(password_results),
                'valid_passwords': password_valid,
                'invalid_passwords': len(password_results) - password_valid,
                'success_rate': round((password_valid / len(password_results)) * 100, 2) if password_results else 0,
                'strength_distribution': strength_levels
            } if password_results else None,
            'access_validation': {
                'total_checked': len(access_results),
                'access_granted': access_granted,
                'access_denied': len(access_results) - access_granted,
                'success_rate': round((access_granted / len(access_results)) * 100, 2) if access_results else 0,
                'access_level_distribution': access_levels
            } if access_results else None,
            'overall_validation': {
                'fully_valid_users': overall_valid,
                'success_rate': round((overall_valid / total_users) * 100, 2)
            }
        }
        
        return summary
    
    def export_results(self, results: List[Dict[str, Any]], output_file: str, format_type: str = 'json'):
        """Export validation results to file"""
        try:
            if format_type.lower() == 'json':
                with open(output_file, 'w', encoding='utf-8') as f:
                    json.dump(results, f, indent=2, default=str)
            
            elif format_type.lower() == 'csv':
                with open(output_file, 'w', newline='', encoding='utf-8') as f:
                    if not results:
                        return
                    
                    writer = csv.writer(f)
                    
                    # Write headers
                    headers = [
                        'Email', 'Overall_Status', 'Email_Valid', 'Email_Errors', 'Domain_Category',
                        'Password_Valid', 'Password_Strength', 'Password_Score',
                        'Access_Granted', 'Access_Level', 'Access_Errors'
                    ]
                    writer.writerow(headers)
                    
                    # Write data
                    for result in results:
                        row = [
                            result['email'],
                            result['overall_status'],
                            result['email_validation']['is_valid'],
                            '; '.join(result['email_validation']['errors']),
                            result['email_validation']['domain_info'].get('category', 'unknown'),
                            result['password_validation']['is_valid'] if result['password_validation'] else 'N/A',
                            result['password_validation']['strength_level'] if result['password_validation'] else 'N/A',
                            result['password_validation']['strength_score'] if result['password_validation'] else 'N/A',
                            result['access_validation']['has_access'] if result['access_validation'] else 'N/A',
                            result['access_validation']['access_info']['access_level'] if result['access_validation'] and result['access_validation']['access_info'] else 'N/A',
                            '; '.join(result['access_validation']['errors']) if result['access_validation'] else 'N/A'
                        ]
                        writer.writerow(row)
            
            else:
                raise ValueError(f"Unsupported format: {format_type}")
            
            print(f"Results exported to {output_file}")
            return True
            
        except Exception as e:
            print(f"Error exporting results: {e}")
            return False
    
    def create_sample_data(self, output_file: str = "sample_users.csv"):
        """Create sample data file for testing"""
        sample_data = [
            {'email': 'john.doe@microsoft.com', 'password': 'SecurePass123!'},
            {'email': 'jane.smith@outlook.com', 'password': 'MyPassword2024'},
            {'email': 'invalid.email', 'password': '12345'},
            {'email': 'admin@company.com', 'password': 'AdminP@ssw0rd!'},
            {'email': 'user@nonexistent.domain', 'password': 'password'},
        ]
        
        try:
            with open(output_file, 'w', newline='', encoding='utf-8') as f:
                writer = csv.DictWriter(f, fieldnames=['email', 'password'])
                writer.writeheader()
                writer.writerows(sample_data)
            
            print(f"Sample data created: {output_file}")
            return True
        except Exception as e:
            print(f"Error creating sample data: {e}")
            return False

def main():
    """Main function for command line interface"""
    parser = argparse.ArgumentParser(description='Microsoft Email & Password Validation System')
    
    # Input options
    parser.add_argument('--email', type=str, help='Single email to validate')
    parser.add_argument('--password', type=str, help='Password for single email validation')
    parser.add_argument('--csv-file', type=str, help='CSV file containing emails/passwords to validate')
    parser.add_argument('--email-column', type=str, default='email', help='Email column name in CSV')
    parser.add_argument('--password-column', type=str, default='password', help='Password column name in CSV')
    
    # Options
    parser.add_argument('--no-access-check', action='store_true', help='Skip email access validation')
    parser.add_argument('--config', type=str, help='Configuration file path')
    parser.add_argument('--output', type=str, help='Output file for results')
    parser.add_argument('--format', type=str, choices=['json', 'csv'], default='json', help='Output format')
    parser.add_argument('--create-sample', type=str, help='Create sample CSV file')
    parser.add_argument('--summary-only', action='store_true', help='Show only summary statistics')
    
    args = parser.parse_args()
    
    # Create sample data if requested
    if args.create_sample:
        orchestrator = ValidationOrchestrator()
        orchestrator.create_sample_data(args.create_sample)
        return
    
    # Initialize orchestrator
    orchestrator = ValidationOrchestrator(args.config)
    
    results = []
    
    try:
        # Single email validation
        if args.email:
            result = orchestrator.validate_single_user(
                args.email, 
                args.password, 
                check_access=not args.no_access_check
            )
            results = [result]
            
            if not args.summary_only:
                print(f"\nValidation Results for {args.email}:")
                print("=" * 50)
                print(f"Overall Status: {result['overall_status'].upper()}")
                print(f"Email Valid: {result['email_validation']['is_valid']}")
                if result['password_validation']:
                    print(f"Password Valid: {result['password_validation']['is_valid']}")
                    print(f"Password Strength: {result['password_validation']['strength_level']}")
                if result['access_validation']:
                    print(f"Access Granted: {result['access_validation']['has_access']}")
        
        # CSV file validation
        elif args.csv_file:
            results = orchestrator.validate_from_csv(
                args.csv_file,
                args.email_column,
                args.password_column,
                check_access=not args.no_access_check
            )
            
            print(f"\nProcessed {len(results)} users from {args.csv_file}")
        
        else:
            print("Error: Please provide --email or --csv-file option")
            parser.print_help()
            return
        
        # Generate and display summary
        if results:
            summary = orchestrator.generate_summary_report(results)
            
            print(f"\n📊 VALIDATION SUMMARY")
            print("=" * 60)
            print(f"Total Users Processed: {summary['total_users']}")
            print(f"Overall Success Rate: {summary['overall_validation']['success_rate']}%")
            print(f"✅ Fully Valid Users: {summary['overall_validation']['fully_valid_users']}")
            
            # Email stats
            email_stats = summary['email_validation']
            print(f"\n📧 EMAIL VALIDATION:")
            print(f"  Valid: {email_stats['valid_emails']} ({email_stats['success_rate']}%)")
            print(f"  Invalid: {email_stats['invalid_emails']}")
            
            # Password stats
            if summary['password_validation']:
                pwd_stats = summary['password_validation']
                print(f"\n🔐 PASSWORD VALIDATION:")
                print(f"  Checked: {pwd_stats['total_checked']}")
                print(f"  Valid: {pwd_stats['valid_passwords']} ({pwd_stats['success_rate']}%)")
            
            # Access stats
            if summary['access_validation']:
                access_stats = summary['access_validation']
                print(f"\n🔑 ACCESS VALIDATION:")
                print(f"  Checked: {access_stats['total_checked']}")
                print(f"  Granted: {access_stats['access_granted']} ({access_stats['success_rate']}%)")
        
        # Export results
        if args.output and results:
            orchestrator.export_results(results, args.output, args.format)
        
    except KeyboardInterrupt:
        print("\nValidation interrupted by user")
    except Exception as e:
        print(f"Error during validation: {e}")

if __name__ == "__main__":
    main()