"""
Email Section Access Checker Module
Checks email section access permissions and validates user access levels
"""
import json
import csv
import sqlite3
import requests
from typing import List, Dict, Optional, Tuple
from dataclasses import dataclass, asdict
from datetime import datetime, timedelta
from enum import Enum
import os
import logging

class AccessLevel(Enum):
    """Email access levels"""
    NO_ACCESS = "no_access"
    READ_ONLY = "read_only" 
    READ_WRITE = "read_write"
    ADMIN = "admin"
    SUPER_ADMIN = "super_admin"

@dataclass
class UserAccessInfo:
    """User access information"""
    email: str
    user_id: Optional[str]
    access_level: AccessLevel
    departments: List[str]
    permissions: List[str]
    last_login: Optional[datetime]
    account_status: str
    expiry_date: Optional[datetime]
    created_date: datetime
    modified_date: datetime

@dataclass
class AccessCheckResult:
    """Result of access check"""
    email: str
    has_access: bool
    access_info: Optional[UserAccessInfo]
    errors: List[str]
    warnings: List[str]
    recommendations: List[str]

class EmailSectionAccessChecker:
    """Comprehensive email section access checker for Microsoft environment"""
    
    def __init__(self, 
                 database_path: Optional[str] = None,
                 api_endpoint: Optional[str] = None,
                 csv_file_path: Optional[str] = None,
                 cache_timeout: int = 300):  # 5 minutes cache
        
        self.database_path = database_path or "email_access.db"
        self.api_endpoint = api_endpoint
        self.csv_file_path = csv_file_path
        self.cache_timeout = cache_timeout
        self.cache = {}
        self.logger = self._setup_logging()
        
        # Initialize database if it doesn't exist
        self._initialize_database()
        
        # Microsoft department mappings
        self.department_access_map = {
            'IT': [AccessLevel.ADMIN, AccessLevel.SUPER_ADMIN],
            'Security': [AccessLevel.ADMIN, AccessLevel.SUPER_ADMIN],
            'Management': [AccessLevel.READ_WRITE, AccessLevel.ADMIN],
            'HR': [AccessLevel.READ_WRITE],
            'Finance': [AccessLevel.READ_WRITE],
            'Marketing': [AccessLevel.READ_ONLY, AccessLevel.READ_WRITE],
            'Sales': [AccessLevel.READ_ONLY],
            'Support': [AccessLevel.READ_ONLY],
            'Engineering': [AccessLevel.READ_WRITE],
            'Operations': [AccessLevel.READ_WRITE]
        }
        
        # Permission mappings
        self.permission_hierarchy = {
            AccessLevel.NO_ACCESS: [],
            AccessLevel.READ_ONLY: ['view_emails', 'search_emails'],
            AccessLevel.READ_WRITE: ['view_emails', 'search_emails', 'send_emails', 'modify_emails'],
            AccessLevel.ADMIN: ['view_emails', 'search_emails', 'send_emails', 'modify_emails', 'manage_users', 'view_reports'],
            AccessLevel.SUPER_ADMIN: ['view_emails', 'search_emails', 'send_emails', 'modify_emails', 'manage_users', 'view_reports', 'system_config', 'audit_access']
        }
    
    def _setup_logging(self) -> logging.Logger:
        """Setup logging for access checker"""
        logger = logging.getLogger('EmailAccessChecker')
        logger.setLevel(logging.INFO)
        
        if not logger.handlers:
            handler = logging.FileHandler('email_access_check.log')
            formatter = logging.Formatter('%(asctime)s - %(name)s - %(levelname)s - %(message)s')
            handler.setFormatter(formatter)
            logger.addHandler(handler)
        
        return logger
    
    def _initialize_database(self):
        """Initialize SQLite database for user access"""
        try:
            conn = sqlite3.connect(self.database_path)
            cursor = conn.cursor()
            
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS user_access (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    email TEXT UNIQUE NOT NULL,
                    user_id TEXT,
                    access_level TEXT NOT NULL,
                    departments TEXT,  -- JSON array
                    permissions TEXT,  -- JSON array
                    last_login TEXT,   -- ISO datetime
                    account_status TEXT DEFAULT 'active',
                    expiry_date TEXT,  -- ISO datetime
                    created_date TEXT NOT NULL,
                    modified_date TEXT NOT NULL
                )
            ''')
            
            cursor.execute('''
                CREATE INDEX IF NOT EXISTS idx_email ON user_access(email)
            ''')
            
            cursor.execute('''
                CREATE INDEX IF NOT EXISTS idx_access_level ON user_access(access_level)
            ''')
            
            conn.commit()
            conn.close()
            
        except Exception as e:
            self.logger.error(f"Database initialization failed: {e}")
    
    def add_user_access(self, user_info: UserAccessInfo) -> bool:
        """Add or update user access information"""
        try:
            conn = sqlite3.connect(self.database_path)
            cursor = conn.cursor()
            
            cursor.execute('''
                INSERT OR REPLACE INTO user_access 
                (email, user_id, access_level, departments, permissions, 
                 last_login, account_status, expiry_date, created_date, modified_date)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ''', (
                user_info.email,
                user_info.user_id,
                user_info.access_level.value,
                json.dumps(user_info.departments),
                json.dumps(user_info.permissions),
                user_info.last_login.isoformat() if user_info.last_login else None,
                user_info.account_status,
                user_info.expiry_date.isoformat() if user_info.expiry_date else None,
                user_info.created_date.isoformat(),
                user_info.modified_date.isoformat()
            ))
            
            conn.commit()
            conn.close()
            
            # Clear cache for this email
            if user_info.email in self.cache:
                del self.cache[user_info.email]
            
            self.logger.info(f"Added/updated access for {user_info.email}")
            return True
            
        except Exception as e:
            self.logger.error(f"Failed to add user access: {e}")
            return False
    
    def get_user_access_from_database(self, email: str) -> Optional[UserAccessInfo]:
        """Get user access information from database"""
        try:
            conn = sqlite3.connect(self.database_path)
            cursor = conn.cursor()
            
            cursor.execute('''
                SELECT email, user_id, access_level, departments, permissions,
                       last_login, account_status, expiry_date, created_date, modified_date
                FROM user_access WHERE email = ?
            ''', (email.lower(),))
            
            row = cursor.fetchone()
            conn.close()
            
            if not row:
                return None
            
            return UserAccessInfo(
                email=row[0],
                user_id=row[1],
                access_level=AccessLevel(row[2]),
                departments=json.loads(row[3]) if row[3] else [],
                permissions=json.loads(row[4]) if row[4] else [],
                last_login=datetime.fromisoformat(row[5]) if row[5] else None,
                account_status=row[6],
                expiry_date=datetime.fromisoformat(row[7]) if row[7] else None,
                created_date=datetime.fromisoformat(row[8]),
                modified_date=datetime.fromisoformat(row[9])
            )
            
        except Exception as e:
            self.logger.error(f"Database query failed for {email}: {e}")
            return None
    
    def get_user_access_from_api(self, email: str) -> Optional[UserAccessInfo]:
        """Get user access information from API"""
        if not self.api_endpoint:
            return None
        
        try:
            response = requests.get(
                f"{self.api_endpoint}/user/{email}",
                timeout=10,
                headers={'Content-Type': 'application/json'}
            )
            
            if response.status_code == 200:
                data = response.json()
                return UserAccessInfo(
                    email=data['email'],
                    user_id=data.get('user_id'),
                    access_level=AccessLevel(data['access_level']),
                    departments=data.get('departments', []),
                    permissions=data.get('permissions', []),
                    last_login=datetime.fromisoformat(data['last_login']) if data.get('last_login') else None,
                    account_status=data.get('account_status', 'active'),
                    expiry_date=datetime.fromisoformat(data['expiry_date']) if data.get('expiry_date') else None,
                    created_date=datetime.fromisoformat(data['created_date']),
                    modified_date=datetime.fromisoformat(data['modified_date'])
                )
            elif response.status_code == 404:
                return None
            else:
                self.logger.error(f"API error for {email}: {response.status_code}")
                return None
                
        except Exception as e:
            self.logger.error(f"API request failed for {email}: {e}")
            return None
    
    def get_user_access_from_csv(self, email: str) -> Optional[UserAccessInfo]:
        """Get user access information from CSV file"""
        if not self.csv_file_path or not os.path.exists(self.csv_file_path):
            return None
        
        try:
            with open(self.csv_file_path, 'r', newline='', encoding='utf-8') as file:
                reader = csv.DictReader(file)
                for row in reader:
                    if row['email'].lower() == email.lower():
                        return UserAccessInfo(
                            email=row['email'],
                            user_id=row.get('user_id'),
                            access_level=AccessLevel(row['access_level']),
                            departments=json.loads(row.get('departments', '[]')),
                            permissions=json.loads(row.get('permissions', '[]')),
                            last_login=datetime.fromisoformat(row['last_login']) if row.get('last_login') else None,
                            account_status=row.get('account_status', 'active'),
                            expiry_date=datetime.fromisoformat(row['expiry_date']) if row.get('expiry_date') else None,
                            created_date=datetime.fromisoformat(row['created_date']),
                            modified_date=datetime.fromisoformat(row['modified_date'])
                        )
            return None
            
        except Exception as e:
            self.logger.error(f"CSV lookup failed for {email}: {e}")
            return None
    
    def get_user_access(self, email: str) -> Optional[UserAccessInfo]:
        """Get user access information from all sources"""
        email = email.lower().strip()
        
        # Check cache first
        cache_key = f"access_{email}"
        if cache_key in self.cache:
            cached_time, cached_data = self.cache[cache_key]
            if datetime.now() - cached_time < timedelta(seconds=self.cache_timeout):
                return cached_data
        
        # Try database first
        user_access = self.get_user_access_from_database(email)
        
        # If not found, try API
        if not user_access:
            user_access = self.get_user_access_from_api(email)
        
        # If still not found, try CSV
        if not user_access:
            user_access = self.get_user_access_from_csv(email)
        
        # Cache the result
        self.cache[cache_key] = (datetime.now(), user_access)
        
        return user_access
    
    def check_account_status(self, user_info: UserAccessInfo) -> Tuple[bool, List[str], List[str]]:
        """Check account status and validity"""
        errors = []
        warnings = []
        
        # Check if account is active
        if user_info.account_status.lower() != 'active':
            errors.append(f"Account status is '{user_info.account_status}' (not active)")
        
        # Check expiry date
        if user_info.expiry_date:
            if datetime.now() > user_info.expiry_date:
                errors.append("Account has expired")
            elif datetime.now() + timedelta(days=30) > user_info.expiry_date:
                warnings.append("Account expires within 30 days")
        
        # Check last login (warn if more than 90 days)
        if user_info.last_login:
            days_since_login = (datetime.now() - user_info.last_login).days
            if days_since_login > 90:
                warnings.append(f"No login activity for {days_since_login} days")
        
        return len(errors) == 0, errors, warnings
    
    def check_access_permissions(self, user_info: UserAccessInfo, required_permission: str = None) -> Tuple[bool, List[str]]:
        """Check if user has required permissions"""
        errors = []
        
        # Get permissions for access level
        level_permissions = self.permission_hierarchy.get(user_info.access_level, [])
        
        # Combine with explicit permissions
        all_permissions = set(level_permissions + user_info.permissions)
        
        # Check specific permission if required
        if required_permission and required_permission not in all_permissions:
            errors.append(f"Missing required permission: {required_permission}")
        
        # Check if user has any meaningful access
        if user_info.access_level == AccessLevel.NO_ACCESS:
            errors.append("User has no access permissions")
        
        return len(errors) == 0, errors
    
    def generate_access_recommendations(self, email: str, user_info: Optional[UserAccessInfo]) -> List[str]:
        """Generate recommendations for access management"""
        recommendations = []
        
        if not user_info:
            recommendations.append("User not found in access system - consider adding them")
            recommendations.append("Verify email address and check with system administrator")
            return recommendations
        
        # Check for department-based access recommendations
        for dept in user_info.departments:
            if dept in self.department_access_map:
                expected_levels = self.department_access_map[dept]
                if user_info.access_level not in expected_levels:
                    recommendations.append(f"Consider reviewing access level for {dept} department member")
        
        # Check for security improvements
        if user_info.access_level in [AccessLevel.ADMIN, AccessLevel.SUPER_ADMIN]:
            recommendations.append("High-privilege account - ensure regular access reviews")
            recommendations.append("Consider implementing multi-factor authentication")
        
        # Check activity patterns
        if user_info.last_login:
            days_since_login = (datetime.now() - user_info.last_login).days
            if days_since_login > 30:
                recommendations.append("Consider reviewing inactive account access")
        
        return recommendations
    
    def check_email_section_access(self, email: str, required_permission: str = None) -> AccessCheckResult:
        """Comprehensive email section access check"""
        errors = []
        warnings = []
        
        # Get user access information
        user_info = self.get_user_access(email)
        
        if not user_info:
            errors.append("User not found in access control system")
            return AccessCheckResult(
                email=email,
                has_access=False,
                access_info=None,
                errors=errors,
                warnings=warnings,
                recommendations=self.generate_access_recommendations(email, None)
            )
        
        # Check account status
        status_valid, status_errors, status_warnings = self.check_account_status(user_info)
        errors.extend(status_errors)
        warnings.extend(status_warnings)
        
        # Check permissions
        perm_valid, perm_errors = self.check_access_permissions(user_info, required_permission)
        errors.extend(perm_errors)
        
        # Determine overall access
        has_access = len(errors) == 0
        
        # Generate recommendations
        recommendations = self.generate_access_recommendations(email, user_info)
        
        # Log the access check
        self.logger.info(f"Access check for {email}: {'GRANTED' if has_access else 'DENIED'}")
        
        return AccessCheckResult(
            email=email,
            has_access=has_access,
            access_info=user_info,
            errors=errors,
            warnings=warnings,
            recommendations=recommendations
        )
    
    def bulk_access_check(self, emails: List[str], required_permission: str = None) -> List[AccessCheckResult]:
        """Check access for multiple emails"""
        results = []
        for email in emails:
            result = self.check_email_section_access(email, required_permission)
            results.append(result)
        return results
    
    def export_access_report(self, results: List[AccessCheckResult], output_file: str):
        """Export access check results to CSV"""
        try:
            with open(output_file, 'w', newline='', encoding='utf-8') as file:
                writer = csv.writer(file)
                
                # Write headers
                writer.writerow([
                    'Email', 'Has_Access', 'Access_Level', 'Departments', 'Account_Status',
                    'Last_Login', 'Expiry_Date', 'Errors', 'Warnings', 'Recommendations'
                ])
                
                # Write data
                for result in results:
                    writer.writerow([
                        result.email,
                        'YES' if result.has_access else 'NO',
                        result.access_info.access_level.value if result.access_info else 'N/A',
                        ', '.join(result.access_info.departments) if result.access_info else 'N/A',
                        result.access_info.account_status if result.access_info else 'N/A',
                        result.access_info.last_login.strftime('%Y-%m-%d') if result.access_info and result.access_info.last_login else 'N/A',
                        result.access_info.expiry_date.strftime('%Y-%m-%d') if result.access_info and result.access_info.expiry_date else 'N/A',
                        '; '.join(result.errors),
                        '; '.join(result.warnings),
                        '; '.join(result.recommendations[:3])  # Limit to first 3 recommendations
                    ])
            
            self.logger.info(f"Access report exported to {output_file}")
            return True
            
        except Exception as e:
            self.logger.error(f"Failed to export report: {e}")
            return False

# Example usage
if __name__ == "__main__":
    # Initialize access checker
    checker = EmailSectionAccessChecker()
    
    # Add some sample users for testing
    sample_users = [
        UserAccessInfo(
            email="admin@microsoft.com",
            user_id="ADM001",
            access_level=AccessLevel.ADMIN,
            departments=["IT", "Security"],
            permissions=["manage_users", "view_reports"],
            last_login=datetime.now() - timedelta(days=1),
            account_status="active",
            expiry_date=datetime.now() + timedelta(days=365),
            created_date=datetime.now() - timedelta(days=100),
            modified_date=datetime.now()
        ),
        UserAccessInfo(
            email="user@microsoft.com",
            user_id="USR001",
            access_level=AccessLevel.READ_ONLY,
            departments=["Sales"],
            permissions=[],
            last_login=datetime.now() - timedelta(days=5),
            account_status="active",
            expiry_date=None,
            created_date=datetime.now() - timedelta(days=50),
            modified_date=datetime.now()
        )
    ]
    
    # Add users to database
    for user in sample_users:
        checker.add_user_access(user)
    
    # Test access checks
    test_emails = ["admin@microsoft.com", "user@microsoft.com", "unknown@test.com"]
    
    print("Email Section Access Check Results:")
    print("=" * 60)
    
    for email in test_emails:
        result = checker.check_email_section_access(email)
        print(f"\nEmail: {result.email}")
        print(f"Has Access: {result.has_access}")
        
        if result.access_info:
            print(f"Access Level: {result.access_info.access_level.value}")
            print(f"Departments: {', '.join(result.access_info.departments)}")
            print(f"Status: {result.access_info.account_status}")
        
        if result.errors:
            print(f"Errors: {', '.join(result.errors)}")
        
        if result.warnings:
            print(f"Warnings: {', '.join(result.warnings)}")
        
        if result.recommendations:
            print(f"Recommendations: {', '.join(result.recommendations[:2])}...")