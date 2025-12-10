"""
Simple test script to debug the validation system
"""
from email_validator import EmailValidator

# Test basic email validation
validator = EmailValidator()
result = validator.validate_email("test@microsoft.com")
print(f"Email validation result: {result.is_valid}")
print(f"Errors: {result.errors}")