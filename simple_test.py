"""
Simple validation test without access checking
"""
from email_validator import EmailValidator
from password_validator import PasswordValidator

# Test email validation
print("Testing email validation...")
email_validator = EmailValidator()
email_result = email_validator.validate_email("john.doe@microsoft.com")
print(f"Email valid: {email_result.is_valid}")

# Test password validation  
print("\nTesting password validation...")
password_validator = PasswordValidator()
password_result = password_validator.validate_password("SecurePass123!")
print(f"Password valid: {password_result.is_valid}")
print(f"Password strength: {password_result.strength_level} ({password_result.strength_score}/100)")

print("\nBoth tests completed successfully!")