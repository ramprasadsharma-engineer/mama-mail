# Microsoft Email & Password Validation System

A comprehensive Python-based validation system designed for Microsoft employees to automate email, password, and access validation processes. This system will save you significant time by automating what would otherwise be manual validation tasks.

## 🚀 Features

### Email Validation
- **Format Validation**: RFC 5322 compliant email format checking
- **Domain Verification**: DNS/MX record validation and domain existence checks
- **Microsoft Domain Detection**: Special handling for Microsoft-specific domains
- **Business Email Standards**: Validation against enterprise email patterns
- **Breach Database Check**: Optional integration with HaveIBeenPwned API

### Password Security
- **Comprehensive Strength Analysis**: Multi-factor password strength scoring (0-100)
- **Policy Compliance**: Configurable enterprise password policies
- **Common Password Detection**: Protection against widely-used weak passwords
- **Pattern Recognition**: Detection of keyboard patterns and repetitive sequences
- **Breach Database Integration**: Check passwords against known breaches
- **Strength Recommendations**: Actionable suggestions for password improvement

### Access Control Management
- **Multi-Source Integration**: Database, API, and CSV file support
- **Role-Based Access**: Support for different access levels (read-only, read-write, admin, super-admin)
- **Department-Based Permissions**: Automatic access level suggestions based on department
- **Account Status Validation**: Active status and expiry date checking
- **Audit Trail**: Comprehensive logging of all access checks

### System Capabilities
- **Batch Processing**: Handle thousands of users efficiently
- **Multiple Input Formats**: CSV files, JSON, individual entries
- **Flexible Output**: JSON and CSV export formats
- **Detailed Reporting**: Summary statistics and detailed validation reports
- **Configurable Settings**: Extensive configuration options via JSON config file
- **Caching System**: Intelligent caching for improved performance

## 📋 Requirements

### System Requirements
- Python 3.8 or higher
- Windows, macOS, or Linux
- Internet connection (for DNS/API checks)

### Python Dependencies
Install dependencies using pip:

```bash
pip install -r requirements.txt
```

Core dependencies:
- `dnspython` - DNS/MX record validation
- `requests` - API calls and web requests

Optional dependencies:
- `pandas` - Advanced data processing
- `openpyxl` - Excel file support

## 🛠️ Installation & Setup

### Quick Start
1. **Clone or download the system files**
2. **Install dependencies:**
   ```bash
   pip install -r requirements.txt
   ```
3. **Configure the system:**
   ```bash
   # Use the provided config.json or create your own
   cp config.json my_config.json
   ```
4. **Create sample data for testing:**
   ```bash
   python validation_system.py --create-sample sample_users.csv
   ```

### Database Setup (Optional)
The system automatically creates a SQLite database for access management. For enterprise environments, you can configure external APIs or CSV files in the config.json.

## 💻 Usage Examples

### Command Line Interface

#### Validate a Single User
```bash
# Email only
python validation_system.py --email "john.doe@microsoft.com"

# Email with password
python validation_system.py --email "john.doe@microsoft.com" --password "MySecurePassword123!"

# Skip access validation
python validation_system.py --email "test@example.com" --no-access-check
```

#### Batch Validation from CSV
```bash
# Basic CSV processing
python validation_system.py --csv-file users.csv

# Custom column names
python validation_system.py --csv-file data.csv --email-column "email_address" --password-column "pwd"

# Export results
python validation_system.py --csv-file users.csv --output results.json --format json
```

#### Advanced Options
```bash
# Use custom configuration
python validation_system.py --csv-file users.csv --config my_config.json

# Summary statistics only
python validation_system.py --csv-file users.csv --summary-only

# Export to CSV format
python validation_system.py --csv-file input.csv --output report.csv --format csv
```

### Python API Usage

```python
from validation_system import ValidationOrchestrator

# Initialize with default config
orchestrator = ValidationOrchestrator()

# Validate single user
result = orchestrator.validate_single_user(
    email="user@microsoft.com",
    password="SecurePass123!",
    check_access=True
)

print(f"Overall Status: {result['overall_status']}")
print(f"Email Valid: {result['email_validation']['is_valid']}")
print(f"Password Strength: {result['password_validation']['strength_level']}")

# Batch validation
user_list = [
    {"email": "user1@microsoft.com", "password": "Pass123!"},
    {"email": "user2@outlook.com", "password": "SecureP@ss"}
]

results = orchestrator.validate_from_list(user_list)

# Generate summary report
summary = orchestrator.generate_summary_report(results)
print(f"Success Rate: {summary['overall_validation']['success_rate']}%")

# Export results
orchestrator.export_results(results, "validation_report.json", "json")
```

### Individual Module Usage

#### Email Validator
```python
from email_validator import EmailValidator

validator = EmailValidator()
result = validator.validate_email("test@microsoft.com")

print(f"Valid: {result.is_valid}")
print(f"Domain Category: {result.domain_info['category']}")
print(f"Errors: {result.errors}")
```

#### Password Validator
```python
from password_validator import PasswordValidator

validator = PasswordValidator(min_length=8, require_special=True)
result = validator.validate_password("MySecurePassword123!")

print(f"Valid: {result.is_valid}")
print(f"Strength: {result.strength_level} ({result.strength_score}/100)")
print(f"Recommendations: {result.recommendations}")
```

#### Access Checker
```python
from email_access_checker import EmailSectionAccessChecker

checker = EmailSectionAccessChecker()
result = checker.check_email_section_access("admin@microsoft.com")

print(f"Has Access: {result.has_access}")
if result.access_info:
    print(f"Access Level: {result.access_info.access_level}")
    print(f"Departments: {result.access_info.departments}")
```

## ⚙️ Configuration

The system uses a JSON configuration file (`config.json`) for customization:

### Key Configuration Sections

#### Email Validation Settings
```json
{
  "email_validation": {
    "check_mx_records": true,
    "check_domain_exists": true,
    "allowed_domains": ["microsoft.com", "outlook.com"],
    "blocked_domains": ["tempmail.com"]
  }
}
```

#### Password Policy Settings
```json
{
  "password_validation": {
    "min_password_length": 8,
    "require_uppercase": true,
    "require_lowercase": true,
    "require_digits": true,
    "require_special": true,
    "check_breach_database": false
  }
}
```

#### Access Control Settings
```json
{
  "access_validation": {
    "access_database_path": "email_access.db",
    "access_api_endpoint": "https://api.company.com/access",
    "cache_timeout": 300,
    "default_access_level": "read_only"
  }
}
```

## 📊 Sample Output

### Validation Summary
```
📊 VALIDATION SUMMARY
============================================================
Total Users Processed: 1,234
Overall Success Rate: 87.5%
✅ Fully Valid Users: 1,080

📧 EMAIL VALIDATION:
  Valid: 1,200 (97.2%)
  Invalid: 34

🔐 PASSWORD VALIDATION:
  Checked: 1,234
  Valid: 1,050 (85.1%)

🔑 ACCESS VALIDATION:
  Checked: 1,234
  Granted: 1,100 (89.1%)
```

### Individual Result Structure
```json
{
  "email": "john.doe@microsoft.com",
  "overall_status": "valid",
  "email_validation": {
    "is_valid": true,
    "errors": [],
    "warnings": ["Microsoft domain detected - ensure proper access permissions"],
    "domain_info": {
      "category": "microsoft",
      "has_mx": true
    }
  },
  "password_validation": {
    "is_valid": true,
    "strength_score": 85,
    "strength_level": "strong",
    "errors": [],
    "warnings": [],
    "recommendations": ["Consider using at least 12 characters for better security"]
  },
  "access_validation": {
    "has_access": true,
    "access_info": {
      "access_level": "read_write",
      "departments": ["IT", "Security"],
      "account_status": "active"
    }
  }
}
```

## 🏗️ System Architecture

The validation system consists of four main modules:

1. **EmailValidator** (`email_validator.py`)
   - Format validation using regex patterns
   - DNS/MX record verification
   - Domain categorization and business rules

2. **PasswordValidator** (`password_validator.py`)
   - Multi-criteria strength analysis
   - Policy compliance checking
   - Breach database integration

3. **EmailSectionAccessChecker** (`email_access_checker.py`)
   - Multi-source access verification
   - Role-based permission management
   - Account status and expiry validation

4. **ValidationOrchestrator** (`validation_system.py`)
   - Coordinates all validation modules
   - Handles batch processing and reporting
   - Provides CLI and API interfaces

## 🔧 Advanced Features

### Custom Access Management
```python
# Add users to access system
from email_access_checker import UserAccessInfo, AccessLevel
from datetime import datetime, timedelta

user_info = UserAccessInfo(
    email="newuser@microsoft.com",
    user_id="EMP001",
    access_level=AccessLevel.READ_WRITE,
    departments=["Engineering", "Security"],
    permissions=["view_emails", "send_emails"],
    account_status="active",
    expiry_date=datetime.now() + timedelta(days=365),
    created_date=datetime.now(),
    modified_date=datetime.now()
)

checker.add_user_access(user_info)
```

### Custom Validation Rules
```python
# Create custom password validator
validator = PasswordValidator(
    min_length=12,
    require_uppercase=True,
    require_special=True,
    min_special_chars=2,
    check_breach_database=True
)

# Custom email validator
email_validator = EmailValidator(
    check_mx_records=True,
    check_domain_exists=True
)
```

## 📈 Performance & Scalability

### Batch Processing
- Efficiently handles thousands of users
- Memory-optimized processing
- Progress tracking and error recovery
- Configurable batch sizes

### Caching System
- Intelligent caching for repeated queries
- Configurable cache timeout
- Automatic cache invalidation
- Reduced API calls and improved performance

### Database Integration
- SQLite for local storage
- API integration for enterprise systems
- CSV file support for legacy systems
- Extensible architecture for custom sources

## 🔍 Troubleshooting

### Common Issues

#### DNS Resolution Errors
```bash
# If DNS checks fail, disable them in config:
{
  "email_validation": {
    "check_mx_records": false,
    "check_domain_exists": false
  }
}
```

#### API Connection Issues
```bash
# Check network connectivity and API endpoints
# Verify API credentials and permissions
# Review firewall and proxy settings
```

#### Performance Issues
```bash
# Reduce batch sizes in config
# Enable caching for repeated operations
# Use local database instead of API calls
# Disable optional checks like breach database
```

## 📋 Best Practices

### Security Recommendations
1. **Never log passwords in plain text**
2. **Use secure API endpoints (HTTPS)**
3. **Implement rate limiting for API calls**
4. **Regular security updates and dependency checks**
5. **Encrypt sensitive configuration data**

### Performance Optimization
1. **Use caching for repeated validations**
2. **Process in batches for large datasets**
3. **Disable unnecessary checks for performance**
4. **Use local databases for frequently accessed data**

### Operational Guidelines
1. **Regular backup of access databases**
2. **Monitor system logs for errors**
3. **Update configuration for policy changes**
4. **Test with sample data before production use**

## 🤝 Support & Maintenance

### Logging
The system maintains detailed logs in `validation_system.log`:
- All validation attempts
- Error conditions and warnings
- Performance metrics
- Access check audit trails

### Monitoring
Key metrics to monitor:
- Success rates for each validation type
- Processing times and performance
- Error frequencies and patterns
- Cache hit rates and effectiveness

## 🚀 Ready to Use!

This comprehensive validation system will dramatically reduce the time you spend on manual email and password validation. The modular design allows you to use individual components or the complete orchestrated solution based on your needs.

**Time Savings Estimate**: Based on typical validation tasks, this system can reduce validation time from hours/days to minutes for large datasets!

Good luck with your Microsoft promotion contest! 🏆