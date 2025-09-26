#!/usr/bin/env python3
"""
Generate secure secrets for production deployment
Usage: python generate_secrets.py > .env.secrets
"""

import secrets
import string
import sys
from datetime import datetime


def generate_secure_password(length=24):
    """Generate a secure random password"""
    # Include all character types for maximum entropy
    chars = string.ascii_letters + string.digits + "!@#$%^&*()_+-=[]{}|;:,.<>?"
    
    # Ensure at least one of each type
    password = [
        secrets.choice(string.ascii_uppercase),
        secrets.choice(string.ascii_lowercase),
        secrets.choice(string.digits),
        secrets.choice("!@#$%^&*()_+-=[]{}|;:,.<>?")
    ]
    
    # Fill the rest randomly
    for _ in range(length - 4):
        password.append(secrets.choice(chars))
    
    # Shuffle to avoid predictable patterns
    secrets.SystemRandom().shuffle(password)
    return ''.join(password)


def generate_secret_key(length=64):
    """Generate a secure secret key"""
    return secrets.token_hex(length)


def generate_env_file():
    """Generate complete .env file with secure values"""
    
    print("# ===================================")
    print("# Nawi Admin Dashboard - Secure Configuration")
    print(f"# Generated: {datetime.utcnow().isoformat()}")
    print("# ===================================")
    print()
    
    print("# Environment")
    print("FLASK_ENV=production")
    print("FLASK_DEBUG=False")
    print()
    
    print("# Security Keys (KEEP THESE SECRET!)")
    print(f"SECRET_KEY={generate_secret_key(64)}")
    print(f"JWT_SECRET_KEY={generate_secret_key(64)}")
    print(f"JWT_REFRESH_SECRET_KEY={generate_secret_key(64)}")
    print()
    
    print("# Admin Configuration")
    print("ADMIN_EMAIL=nawycompany@gmail.com")
    print(f"ADMIN_PASSWORD={generate_secure_password(24)}")
    print("# WARNING: Change this password immediately after first login!")
    print()
    
    print("# Database (Update for production)")
    print("DATABASE_URL=postgresql://user:password@localhost/nawi_db")
    print("# For PythonAnywhere MySQL:")
    print("# DATABASE_URL=mysql://username:password@username.mysql.pythonanywhere-services.com/username$dbname")
    print()
    
    print("# Session Security")
    print("SESSION_COOKIE_SECURE=True")
    print("SESSION_COOKIE_HTTPONLY=True")
    print("SESSION_COOKIE_SAMESITE=Lax")
    print("REMEMBER_COOKIE_SECURE=True")
    print("PERMANENT_SESSION_LIFETIME=604800  # 7 days in seconds")
    print()
    
    print("# JWT Configuration")
    print("JWT_COOKIE_SECURE=True")
    print("JWT_COOKIE_CSRF_PROTECT=True")
    print("JWT_ACCESS_TOKEN_EXPIRES=3600  # 1 hour in seconds")
    print("JWT_REFRESH_TOKEN_EXPIRES=2592000  # 30 days in seconds")
    print()
    
    print("# Rate Limiting")
    print("RATELIMIT_ENABLED=True")
    print('RATE_LIMIT_DEFAULT="200 per day;50 per hour"')
    print('RATE_LIMIT_LOGIN="5 per minute;20 per hour"')
    print('RATE_LIMIT_REGISTER="3 per hour;10 per day"')
    print('RATE_LIMIT_API="1000 per day;100 per hour"')
    print("RATELIMIT_STORAGE_BACKEND=memory  # Change to 'redis' in production")
    print()
    
    print("# Google OAuth (Update with your credentials)")
    print("GOOGLE_CLIENT_ID=your_google_client_id")
    print("GOOGLE_CLIENT_SECRET=your_google_client_secret")
    print("GOOGLE_REDIRECT_URI=https://yourdomain.com/auth/google/callback")
    print()
    
    print("# Email Configuration (Gmail example)")
    print("MAIL_SERVER=smtp.gmail.com")
    print("MAIL_PORT=587")
    print("MAIL_USE_TLS=True")
    print("MAIL_USE_SSL=False")
    print("MAIL_USERNAME=your_email@gmail.com")
    print("MAIL_PASSWORD=your_app_specific_password")
    print("MAIL_DEFAULT_SENDER=noreply@yourdomain.com")
    print()
    
    print("# File Upload Security")
    print("MAX_CONTENT_LENGTH=52428800  # 50MB max")
    print('ALLOWED_EXTENSIONS="jpg,jpeg,png,gif,webp,mp4,pdf"')
    print("UPLOAD_FOLDER=uploads")
    print("SECURE_UPLOAD_FOLDER=/var/www/uploads  # For production")
    print()
    
    print("# Storage Configuration")
    print("STORAGE_PROVIDER=local  # or 's3' for AWS")
    print("# S3 Configuration (if using AWS)")
    print("S3_BUCKET=your-bucket-name")
    print("S3_ACCESS_KEY=your_access_key")
    print("S3_SECRET_KEY=your_secret_key")
    print("S3_REGION=us-east-1")
    print()
    
    print("# CORS Configuration")
    print("CORS_ORIGINS=https://yourdomain.com,https://www.yourdomain.com")
    print("CORS_ALLOW_CREDENTIALS=True")
    print()
    
    print("# Frontend URL")
    print("FRONTEND_URL=https://yourdomain.com")
    print()
    
    print("# 2FA Configuration")
    print(f"TOTP_SECRET_KEY={generate_secret_key(32)}")
    print("TOTP_ISSUER_NAME=Nawi Admin Dashboard")
    print()
    
    print("# Security Headers")
    print("FORCE_HTTPS=True")
    print("CONTENT_SECURITY_POLICY_REPORT_ONLY=False")
    print()
    
    print("# Backup Configuration")
    print("BACKUP_FOLDER=backups")
    print("BACKUP_RETENTION_DAYS=30")
    print(f"BACKUP_ENCRYPTION_KEY={generate_secret_key(32)}")
    print()
    
    print("# Monitoring")
    print("LOG_RETENTION_DAYS=90")
    print("ENABLE_PERFORMANCE_MONITORING=True")
    print("ALERT_EMAIL=security@yourdomain.com")
    print()
    
    print("# Redis Configuration (for production)")
    print("REDIS_URL=redis://localhost:6379/0")
    print("CELERY_BROKER_URL=redis://localhost:6379/0")
    print("CELERY_RESULT_BACKEND=redis://localhost:6379/0")
    print()
    
    print("# Virus Scanning (Optional)")
    print("CLAMAV_HOST=localhost")
    print("CLAMAV_PORT=3310")
    print("ENABLE_VIRUS_SCAN=False")


def main():
    """Main entry point"""
    if len(sys.argv) > 1 and sys.argv[1] == '--help':
        print(__doc__)
        sys.exit(0)
    
    generate_env_file()
    
    # Print to stderr so it doesn't get redirected
    print("\n# ===================================", file=sys.stderr)
    print("# Configuration generated successfully!", file=sys.stderr)
    print("# Save this output to .env or .env.production", file=sys.stderr)
    print("# NEVER commit .env files to version control!", file=sys.stderr)
    print("# ===================================", file=sys.stderr)


if __name__ == "__main__":
    main()