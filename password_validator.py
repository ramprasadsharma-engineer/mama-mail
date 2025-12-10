"""
Password Validator Module
Validates passwords according to Microsoft security standards and enterprise policies
"""
import re
import hashlib
import string
from typing import List, Dict, Tuple, Optional
from dataclasses import dataclass
import requests
from datetime import datetime

@dataclass
class PasswordValidationResult:
    """Result of password validation"""
    is_valid: bool
    strength_score: int  # 0-100
    strength_level: str  # weak, fair, good, strong, excellent
    errors: List[str]
    warnings: List[str]
    recommendations: List[str]
    policy_compliance: Dict[str, bool]

class PasswordValidator:
    """Comprehensive password validator for enterprise environment"""
    
    # Common weak passwords and patterns
    COMMON_PASSWORDS = {
        'password', '123456', 'password123', 'admin', 'welcome', 'qwerty',
        'abc123', 'Password1', 'microsoft', 'windows', 'office', '12345678',
        'letmein', 'monkey', 'dragon', 'master', 'shadow', 'superman'
    }
    
    # Common patterns to avoid
    KEYBOARD_PATTERNS = ['qwerty', 'asdf', 'zxcv', '1234', 'abcd']
    REPETITIVE_PATTERNS = ['aaa', 'bbb', 'ccc', '111', '222', '333']
    
    def __init__(self, 
                 min_length: int = 8, 
                 max_length: int = 128,
                 require_uppercase: bool = True,
                 require_lowercase: bool = True, 
                 require_digits: bool = True,
                 require_special: bool = True,
                 min_special_chars: int = 1,
                 check_breach_database: bool = False):
        
        self.min_length = min_length
        self.max_length = max_length
        self.require_uppercase = require_uppercase
        self.require_lowercase = require_lowercase
        self.require_digits = require_digits
        self.require_special = require_special
        self.min_special_chars = min_special_chars
        self.check_breach_database = check_breach_database
        
        # Special characters allowed
        self.special_chars = "!@#$%^&*()_+-=[]{}|;:,.<>?"
        
        # Compile regex patterns for efficiency
        self.patterns = {
            'uppercase': re.compile(r'[A-Z]'),
            'lowercase': re.compile(r'[a-z]'),
            'digits': re.compile(r'[0-9]'),
            'special': re.compile(f'[{re.escape(self.special_chars)}]'),
            'repeated': re.compile(r'(.)\1{2,}'),  # 3+ repeated chars
            'sequential': re.compile(r'(012|123|234|345|456|567|678|789|890|abc|bcd|cde|def|efg|fgh|ghi|hij|ijk|jkl|klm|lmn|mno|nop|opq|pqr|qrs|rst|stu|tuv|uvw|vwx|wxy|xyz)', re.IGNORECASE)
        }
    
    def check_length_requirements(self, password: str) -> Tuple[bool, List[str]]:
        """Check password length requirements"""
        errors = []
        
        if len(password) < self.min_length:
            errors.append(f"Password must be at least {self.min_length} characters long")
        
        if len(password) > self.max_length:
            errors.append(f"Password must be no more than {self.max_length} characters long")
        
        return len(errors) == 0, errors
    
    def check_character_requirements(self, password: str) -> Tuple[bool, List[str], Dict[str, bool]]:
        """Check character composition requirements"""
        errors = []
        compliance = {}
        
        # Check uppercase
        has_uppercase = bool(self.patterns['uppercase'].search(password))
        compliance['uppercase'] = has_uppercase
        if self.require_uppercase and not has_uppercase:
            errors.append("Password must contain at least one uppercase letter")
        
        # Check lowercase  
        has_lowercase = bool(self.patterns['lowercase'].search(password))
        compliance['lowercase'] = has_lowercase
        if self.require_lowercase and not has_lowercase:
            errors.append("Password must contain at least one lowercase letter")
        
        # Check digits
        has_digits = bool(self.patterns['digits'].search(password))
        compliance['digits'] = has_digits
        if self.require_digits and not has_digits:
            errors.append("Password must contain at least one number")
        
        # Check special characters
        special_matches = self.patterns['special'].findall(password)
        has_special = len(special_matches) >= self.min_special_chars
        compliance['special'] = has_special
        if self.require_special and not has_special:
            errors.append(f"Password must contain at least {self.min_special_chars} special character(s)")
        
        return len(errors) == 0, errors, compliance
    
    def check_common_passwords(self, password: str) -> Tuple[bool, List[str]]:
        """Check against common weak passwords"""
        errors = []
        password_lower = password.lower()
        
        if password_lower in self.COMMON_PASSWORDS:
            errors.append("Password is too common and easily guessable")
        
        # Check for keyboard patterns
        for pattern in self.KEYBOARD_PATTERNS:
            if pattern in password_lower:
                errors.append("Password contains keyboard patterns")
                break
        
        return len(errors) == 0, errors
    
    def check_repetitive_patterns(self, password: str) -> Tuple[bool, List[str]]:
        """Check for repetitive patterns"""
        errors = []
        warnings = []
        
        # Check for repeated characters
        if self.patterns['repeated'].search(password):
            warnings.append("Password contains repeated characters")
        
        # Check for sequential patterns
        if self.patterns['sequential'].search(password):
            warnings.append("Password contains sequential characters")
        
        # Check for repetitive patterns
        for pattern in self.REPETITIVE_PATTERNS:
            if pattern in password.lower():
                warnings.append("Password contains repetitive patterns")
                break
        
        return True, warnings  # These are warnings, not errors
    
    def calculate_entropy(self, password: str) -> float:
        """Calculate password entropy"""
        charset_size = 0
        
        if any(c.islower() for c in password):
            charset_size += 26
        if any(c.isupper() for c in password):
            charset_size += 26
        if any(c.isdigit() for c in password):
            charset_size += 10
        if any(c in self.special_chars for c in password):
            charset_size += len(self.special_chars)
        
        import math
        if charset_size > 0:
            entropy = len(password) * math.log2(charset_size)
        else:
            entropy = 0
        
        return entropy
    
    def calculate_strength_score(self, password: str) -> Tuple[int, str]:
        """Calculate overall password strength score (0-100)"""
        score = 0
        
        # Length scoring (0-30 points)
        length_score = min(30, len(password) * 2)
        score += length_score
        
        # Character diversity (0-25 points)
        diversity = 0
        if any(c.islower() for c in password):
            diversity += 1
        if any(c.isupper() for c in password):
            diversity += 1
        if any(c.isdigit() for c in password):
            diversity += 1
        if any(c in self.special_chars for c in password):
            diversity += 1
        
        score += diversity * 6  # max 24 points
        
        # Entropy bonus (0-25 points)
        entropy = self.calculate_entropy(password)
        entropy_score = min(25, entropy / 3)
        score += entropy_score
        
        # Uniqueness bonus (0-20 points)
        unique_chars = len(set(password))
        uniqueness_score = min(20, unique_chars * 2)
        score += uniqueness_score
        
        # Penalties
        password_lower = password.lower()
        
        # Common password penalty
        if password_lower in self.COMMON_PASSWORDS:
            score -= 30
        
        # Repetitive pattern penalty
        if self.patterns['repeated'].search(password):
            score -= 15
        
        # Sequential pattern penalty
        if self.patterns['sequential'].search(password):
            score -= 10
        
        # Keyboard pattern penalty
        for pattern in self.KEYBOARD_PATTERNS:
            if pattern in password_lower:
                score -= 10
                break
        
        # Ensure score is between 0-100
        score = max(0, min(100, score))
        
        # Determine strength level
        if score < 30:
            level = "weak"
        elif score < 50:
            level = "fair"
        elif score < 70:
            level = "good"
        elif score < 85:
            level = "strong"
        else:
            level = "excellent"
        
        return score, level
    
    def check_breach_database_method(self, password: str) -> Tuple[bool, List[str]]:
        """Check password against known breaches using HaveIBeenPwned API"""
        errors = []
        
        if not self.check_breach_database:
            return True, errors
        
        try:
            # Hash the password using SHA-1
            sha1_hash = hashlib.sha1(password.encode('utf-8')).hexdigest().upper()
            
            # Use k-anonymity: send only first 5 characters
            prefix = sha1_hash[:5]
            suffix = sha1_hash[5:]
            
            # Query HaveIBeenPwned API
            url = f"https://api.pwnedpasswords.com/range/{prefix}"
            response = requests.get(url, timeout=5)
            
            if response.status_code == 200:
                # Check if our hash suffix is in the response
                for line in response.text.split('\n'):
                    if line.startswith(suffix):
                        count = line.split(':')[1]
                        errors.append(f"Password found in breach database ({count} times)")
                        break
            
        except requests.RequestException:
            # If API is unavailable, don't fail validation
            pass
        except Exception as e:
            # Log error but don't fail validation
            pass
        
        return len(errors) == 0, errors
    
    def generate_recommendations(self, password: str, validation_result: 'PasswordValidationResult') -> List[str]:
        """Generate recommendations for improving password"""
        recommendations = []
        
        if len(password) < 12:
            recommendations.append("Consider using at least 12 characters for better security")
        
        if not any(c.isupper() for c in password):
            recommendations.append("Add uppercase letters for better security")
        
        if not any(c.islower() for c in password):
            recommendations.append("Add lowercase letters for better security")
        
        if not any(c.isdigit() for c in password):
            recommendations.append("Add numbers for better security")
        
        if not any(c in self.special_chars for c in password):
            recommendations.append("Add special characters (!@#$%^&*) for better security")
        
        if validation_result.strength_score < 70:
            recommendations.append("Consider using a passphrase with multiple words")
            recommendations.append("Avoid personal information (names, dates, etc.)")
            recommendations.append("Use a unique password not used elsewhere")
        
        unique_chars = len(set(password))
        if unique_chars < len(password) * 0.7:
            recommendations.append("Reduce repeated characters for better security")
        
        return recommendations
    
    def validate_password(self, password: str) -> PasswordValidationResult:
        """Comprehensive password validation"""
        all_errors = []
        all_warnings = []
        policy_compliance = {}
        
        # Length validation
        length_valid, length_errors = self.check_length_requirements(password)
        all_errors.extend(length_errors)
        policy_compliance['length'] = length_valid
        
        # Character requirements
        char_valid, char_errors, char_compliance = self.check_character_requirements(password)
        all_errors.extend(char_errors)
        policy_compliance.update(char_compliance)
        
        # Common password check
        common_valid, common_errors = self.check_common_passwords(password)
        all_errors.extend(common_errors)
        policy_compliance['not_common'] = common_valid
        
        # Repetitive pattern check (warnings only)
        _, pattern_warnings = self.check_repetitive_patterns(password)
        all_warnings.extend(pattern_warnings)
        
        # Breach database check
        breach_valid, breach_errors = self.check_breach_database_method(password)
        all_errors.extend(breach_errors)
        policy_compliance['not_breached'] = breach_valid
        
        # Calculate strength
        strength_score, strength_level = self.calculate_strength_score(password)
        
        # Overall validity
        is_valid = len(all_errors) == 0
        
        # Create result
        result = PasswordValidationResult(
            is_valid=is_valid,
            strength_score=strength_score,
            strength_level=strength_level,
            errors=all_errors,
            warnings=all_warnings,
            recommendations=[],
            policy_compliance=policy_compliance
        )
        
        # Generate recommendations
        result.recommendations = self.generate_recommendations(password, result)
        
        return result

# Example usage
if __name__ == "__main__":
    validator = PasswordValidator()
    
    test_passwords = [
        "password",
        "Password123!",
        "MyS3cur3P@ssw0rd!",
        "12345678",
        "ComplexP@ssw0rd2024!"
    ]
    
    print("Password Validation Results:")
    print("=" * 60)
    
    for pwd in test_passwords:
        result = validator.validate_password(pwd)
        print(f"\nPassword: {'*' * len(pwd)}")
        print(f"Valid: {result.is_valid}")
        print(f"Strength: {result.strength_level} ({result.strength_score}/100)")
        
        if result.errors:
            print(f"Errors: {', '.join(result.errors)}")
        
        if result.warnings:
            print(f"Warnings: {', '.join(result.warnings)}")
        
        if result.recommendations:
            print(f"Recommendations: {', '.join(result.recommendations[:2])}...")