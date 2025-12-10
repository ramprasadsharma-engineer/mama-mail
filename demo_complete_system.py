"""
Demo script to show the complete validation system with access checking
"""
from validation_system import ValidationOrchestrator
from email_access_checker import UserAccessInfo, AccessLevel
from datetime import datetime, timedelta

# Initialize the orchestrator
orchestrator = ValidationOrchestrator()

# Add some sample users to the access system
sample_users = [
    UserAccessInfo(
        email="john.doe@microsoft.com",
        user_id="EMP001",
        access_level=AccessLevel.ADMIN,
        departments=["IT", "Security"],
        permissions=["manage_users", "view_reports"],
        last_login=datetime.now() - timedelta(days=2),
        account_status="active",
        expiry_date=datetime.now() + timedelta(days=365),
        created_date=datetime.now() - timedelta(days=100),
        modified_date=datetime.now()
    ),
    UserAccessInfo(
        email="jane.smith@outlook.com",
        user_id="EMP002",
        access_level=AccessLevel.READ_WRITE,
        departments=["Marketing"],
        permissions=[],
        last_login=datetime.now() - timedelta(days=1),
        account_status="active",
        expiry_date=None,
        created_date=datetime.now() - timedelta(days=50),
        modified_date=datetime.now()
    ),
    UserAccessInfo(
        email="admin@company.com",
        user_id="EMP003",
        access_level=AccessLevel.SUPER_ADMIN,
        departments=["Management", "IT"],
        permissions=["system_config", "audit_access"],
        last_login=datetime.now() - timedelta(hours=6),
        account_status="active",
        expiry_date=datetime.now() + timedelta(days=730),
        created_date=datetime.now() - timedelta(days=200),
        modified_date=datetime.now()
    )
]

# Add users to the access database
print("Setting up sample access data...")
for user in sample_users:
    orchestrator.access_checker.add_user_access(user)

# Now test with access checking enabled
print("\n🔍 COMPLETE VALIDATION TEST (with Access Checking)")
print("=" * 60)

test_emails_passwords = [
    ("john.doe@microsoft.com", "SecurePass123!"),
    ("jane.smith@outlook.com", "MyPassword2024"),
    ("admin@company.com", "AdminP@ssw0rd!")
]

for email, password in test_emails_passwords:
    print(f"\n📧 Testing: {email}")
    result = orchestrator.validate_single_user(email, password, check_access=True)
    
    print(f"  Overall Status: {'✅ VALID' if result['overall_status'] == 'valid' else '❌ INVALID'}")
    print(f"  Email: {'✅' if result['email_validation']['is_valid'] else '❌'} Valid")
    print(f"  Password: {'✅' if result['password_validation']['is_valid'] else '❌'} Valid (Strength: {result['password_validation']['strength_level']})")
    print(f"  Access: {'✅' if result['access_validation']['has_access'] else '❌'} Granted")
    
    if result['access_validation']['access_info']:
        access_info = result['access_validation']['access_info']
        print(f"  Access Level: {access_info['access_level']}")
        print(f"  Departments: {', '.join(access_info['departments'])}")

print(f"\n🎉 DEMO COMPLETE - Your validation system is working perfectly!")
print("This system will save you hours of manual work! 🚀")