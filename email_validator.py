"""
Email Validator Module
Validates email addresses with comprehensive checks including format, domain, and Microsoft-specific validations
"""
import re
import dns.resolver
import socket
from typing import List, Dict, Tuple, Optional
from dataclasses import dataclass

@dataclass
class EmailValidationResult:
    """Result of email validation"""
    email: str
    is_valid: bool
    errors: List[str]
    warnings: List[str]
    domain_info: Dict[str, any]

class EmailValidator:
    """Comprehensive email validator for Microsoft environment"""
    
    # Microsoft domains and common enterprise patterns
    MICROSOFT_DOMAINS = {
        'microsoft.com', 'outlook.com', 'hotmail.com', 'live.com', 
        'msn.com', 'xbox.com', 'skype.com', 'office.com'
    }
    
    # Common business domains
    BUSINESS_DOMAINS = {
        'gmail.com', 'yahoo.com', 'company.com', 'corp.com', 'enterprise.com'
    }
    
    def __init__(self, check_mx_records: bool = True, check_domain_exists: bool = True):
        self.check_mx_records = check_mx_records
        self.check_domain_exists = check_domain_exists
        
        # Email regex pattern (RFC 5322 compliant)
        self.email_pattern = re.compile(
            r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$'
        )
        
        # More strict business email pattern
        self.business_pattern = re.compile(
            r'^[a-zA-Z0-9][a-zA-Z0-9._%+-]*[a-zA-Z0-9]@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$'
        )
    
    def validate_email_format(self, email: str) -> Tuple[bool, List[str]]:
        """Validate email format"""
        errors = []
        
        if not email or not isinstance(email, str):
            errors.append("Email is empty or not a string")
            return False, errors
        
        email = email.strip().lower()
        
        # Basic format check
        if not self.email_pattern.match(email):
            errors.append("Invalid email format")
            return False, errors
        
        # Split email into local and domain parts
        try:
            local, domain = email.split('@')
        except ValueError:
            errors.append("Invalid email structure")
            return False, errors
        
        # Local part validation
        if len(local) > 64:
            errors.append("Local part too long (max 64 characters)")
        
        if len(local) < 1:
            errors.append("Local part is empty")
        
        if local.startswith('.') or local.endswith('.'):
            errors.append("Local part cannot start or end with a dot")
        
        if '..' in local:
            errors.append("Local part cannot contain consecutive dots")
        
        # Domain part validation
        if len(domain) > 253:
            errors.append("Domain too long (max 253 characters)")
        
        if len(domain) < 1:
            errors.append("Domain is empty")
        
        if domain.startswith('.') or domain.endswith('.'):
            errors.append("Domain cannot start or end with a dot")
        
        if '..' in domain:
            errors.append("Domain cannot contain consecutive dots")
        
        # Check for valid domain format
        domain_parts = domain.split('.')
        if len(domain_parts) < 2:
            errors.append("Domain must have at least one dot")
        
        for part in domain_parts:
            if not part:
                errors.append("Domain has empty parts")
            elif len(part) > 63:
                errors.append("Domain part too long (max 63 characters)")
        
        return len(errors) == 0, errors
    
    def check_domain_mx_records(self, domain: str) -> Tuple[bool, List[str], Dict]:
        """Check if domain has MX records"""
        info = {"mx_records": [], "has_mx": False}
        errors = []
        
        if not self.check_mx_records:
            return True, errors, info
        
        try:
            mx_records = dns.resolver.resolve(domain, 'MX')
            info["mx_records"] = [str(mx) for mx in mx_records]
            info["has_mx"] = len(info["mx_records"]) > 0
            
            if not info["has_mx"]:
                errors.append("Domain has no MX records")
                return False, errors, info
                
        except dns.resolver.NXDOMAIN:
            errors.append("Domain does not exist")
            return False, errors, info
        except dns.resolver.NoAnswer:
            errors.append("Domain has no MX records")
            return False, errors, info
        except Exception as e:
            errors.append(f"DNS lookup failed: {str(e)}")
            return False, errors, info
        
        return True, errors, info
    
    def check_domain_exists_method(self, domain: str) -> Tuple[bool, List[str]]:
        """Check if domain exists"""
        errors = []
        
        if not self.check_domain_exists:
            return True, errors
        
        try:
            socket.gethostbyname(domain)
            return True, errors
        except socket.gaierror:
            errors.append("Domain does not resolve")
            return False, errors
        except Exception as e:
            errors.append(f"Domain check failed: {str(e)}")
            return False, errors
    
    def get_email_category(self, email: str) -> str:
        """Categorize email by domain"""
        domain = email.split('@')[1].lower()
        
        if domain in self.MICROSOFT_DOMAINS:
            return "microsoft"
        elif domain in self.BUSINESS_DOMAINS:
            return "business"
        elif domain.endswith('.gov'):
            return "government"
        elif domain.endswith('.edu'):
            return "education"
        elif domain.endswith('.org'):
            return "organization"
        else:
            return "other"
    
    def validate_email(self, email: str) -> EmailValidationResult:
        """Comprehensive email validation"""
        all_errors = []
        all_warnings = []
        domain_info = {}
        
        # Format validation
        format_valid, format_errors = self.validate_email_format(email)
        all_errors.extend(format_errors)
        
        if not format_valid:
            return EmailValidationResult(
                email=email,
                is_valid=False,
                errors=all_errors,
                warnings=all_warnings,
                domain_info=domain_info
            )
        
        # Extract domain for further checks
        domain = email.split('@')[1].lower()
        domain_info["domain"] = domain
        domain_info["category"] = self.get_email_category(email)
        
        # Domain existence check
        domain_exists_result, domain_errors = self.check_domain_exists_method(domain)
        all_errors.extend(domain_errors)
        
        # MX record check
        mx_valid, mx_errors, mx_info = self.check_domain_mx_records(domain)
        all_errors.extend(mx_errors)
        domain_info.update(mx_info)
        
        # Business email warnings
        if not self.business_pattern.match(email):
            all_warnings.append("Email may not follow business format standards")
        
        # Microsoft domain warnings
        if domain_info["category"] == "microsoft":
            all_warnings.append("Microsoft domain detected - ensure proper access permissions")
        
        is_valid = len(all_errors) == 0
        
        return EmailValidationResult(
            email=email,
            is_valid=is_valid,
            errors=all_errors,
            warnings=all_warnings,
            domain_info=domain_info
        )
    
    def validate_emails_batch(self, emails: List[str]) -> List[EmailValidationResult]:
        """Validate multiple emails"""
        results = []
        for email in emails:
            result = self.validate_email(email)
            results.append(result)
        return results

# Example usage
if __name__ == "__main__":
    validator = EmailValidator()
    
    test_emails = [
        "john.doe@microsoft.com",
        "invalid.email",
        "test@nonexistentdomain12345.com",
        "user@gmail.com",
        "admin@company.corp"
    ]
    
    print("Email Validation Results:")
    print("=" * 50)
    
    for email in test_emails:
        result = validator.validate_email(email)
        print(f"\nEmail: {result.email}")
        print(f"Valid: {result.is_valid}")
        if result.errors:
            print(f"Errors: {', '.join(result.errors)}")
        if result.warnings:
            print(f"Warnings: {', '.join(result.warnings)}")
        print(f"Category: {result.domain_info.get('category', 'unknown')}")