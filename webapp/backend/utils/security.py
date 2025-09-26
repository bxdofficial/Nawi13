"""
Advanced security utilities for Nawi Admin Dashboard
"""

import os
import re
import secrets
import pyotp
import qrcode
import io
import base64
import hashlib
import bleach
import magic
from datetime import datetime, timedelta
from typing import List, Optional, Tuple
from flask import current_app, request
from cryptography.fernet import Fernet
from werkzeug.utils import secure_filename
from werkzeug.datastructures import FileStorage
from passlib.hash import bcrypt

# Initialize file type detector
try:
    mime_detector = magic.Magic(mime=True)
except Exception:
    mime_detector = None


class SecurityManager:
    """Central security management class"""
    
    def __init__(self, app=None):
        self.app = app
        self.fernet = None
        if app:
            self.init_app(app)
    
    def init_app(self, app):
        """Initialize security manager with Flask app"""
        self.app = app
        # Initialize encryption
        key = app.config.get('SECRET_KEY', '').encode()[:32].ljust(32, b'0')
        self.fernet = Fernet(base64.urlsafe_b64encode(key))


# Password Security
def hash_password(password: str) -> str:
    """Hash password using bcrypt"""
    return bcrypt.hash(password)


def verify_password(password: str, password_hash: str) -> bool:
    """Verify password against bcrypt hash"""
    try:
        return bcrypt.verify(password, password_hash)
    except Exception:
        return False


def generate_secure_password(length: int = 16) -> str:
    """Generate a secure random password"""
    chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!@#$%^&*"
    password = [
        secrets.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZ"),
        secrets.choice("abcdefghijklmnopqrstuvwxyz"),
        secrets.choice("0123456789"),
        secrets.choice("!@#$%^&*")
    ]
    for _ in range(length - 4):
        password.append(secrets.choice(chars))
    secrets.SystemRandom().shuffle(password)
    return ''.join(password)


# Two-Factor Authentication
class TOTPManager:
    """TOTP (Time-based One-Time Password) manager for 2FA"""
    
    @staticmethod
    def generate_secret() -> str:
        """Generate a new TOTP secret"""
        return pyotp.random_base32()
    
    @staticmethod
    def generate_qr_code(secret: str, email: str, issuer: str = None) -> str:
        """Generate QR code for TOTP setup"""
        issuer = issuer or current_app.config.get('TOTP_ISSUER_NAME', 'Nawi Admin')
        totp_uri = pyotp.totp.TOTP(secret).provisioning_uri(
            name=email,
            issuer_name=issuer
        )
        
        # Generate QR code
        qr = qrcode.QRCode(version=1, box_size=10, border=5)
        qr.add_data(totp_uri)
        qr.make(fit=True)
        
        # Convert to base64 string
        img = qr.make_image(fill_color="black", back_color="white")
        buffer = io.BytesIO()
        img.save(buffer, format='PNG')
        img_str = base64.b64encode(buffer.getvalue()).decode()
        
        return f"data:image/png;base64,{img_str}"
    
    @staticmethod
    def verify_token(secret: str, token: str, window: int = 1) -> bool:
        """Verify TOTP token"""
        totp = pyotp.TOTP(secret)
        return totp.verify(token, valid_window=window)
    
    @staticmethod
    def generate_backup_codes(count: int = 10) -> List[str]:
        """Generate backup codes for 2FA recovery"""
        return [secrets.token_hex(4).upper() for _ in range(count)]


# File Upload Security
class FileUploadValidator:
    """Secure file upload validation"""
    
    # Dangerous file extensions
    DANGEROUS_EXTENSIONS = {
        'exe', 'bat', 'cmd', 'com', 'pif', 'scr', 'vbs', 'js',
        'jar', 'msi', 'dll', 'app', 'deb', 'rpm', 'dmg', 'pkg',
        'sh', 'bash', 'ps1', 'psm1', 'reg', 'inf'
    }
    
    # MIME type mapping
    ALLOWED_MIME_TYPES = {
        'image/jpeg': {'jpg', 'jpeg'},
        'image/png': {'png'},
        'image/gif': {'gif'},
        'image/webp': {'webp'},
        'video/mp4': {'mp4'},
        'video/quicktime': {'mov'},
        'video/x-msvideo': {'avi'},
        'video/webm': {'webm'},
        'application/pdf': {'pdf'},
        'application/msword': {'doc'},
        'application/vnd.openxmlformats-officedocument.wordprocessingml.document': {'docx'}
    }
    
    @classmethod
    def validate_file(cls, file: FileStorage, 
                     allowed_extensions: set = None,
                     max_size: int = None) -> Tuple[bool, str]:
        """
        Validate uploaded file for security
        Returns: (is_valid, error_message)
        """
        if not file or not file.filename:
            return False, "No file provided"
        
        filename = secure_filename(file.filename)
        if not filename:
            return False, "Invalid filename"
        
        # Check extension
        ext = filename.rsplit('.', 1)[1].lower() if '.' in filename else ''
        
        # Block dangerous extensions
        if ext in cls.DANGEROUS_EXTENSIONS:
            return False, f"File type .{ext} is not allowed for security reasons"
        
        # Check allowed extensions
        if allowed_extensions and ext not in allowed_extensions:
            return False, f"File type .{ext} is not allowed"
        
        # Check file size
        if max_size:
            file.seek(0, os.SEEK_END)
            file_size = file.tell()
            file.seek(0)
            if file_size > max_size:
                return False, f"File size exceeds maximum allowed size of {max_size/1024/1024:.1f}MB"
        
        # Validate MIME type
        if mime_detector:
            file.seek(0)
            file_header = file.read(2048)
            file.seek(0)
            
            try:
                mime_type = mime_detector.from_buffer(file_header)
                
                # Check if MIME type matches extension
                valid_mime = False
                for allowed_mime, extensions in cls.ALLOWED_MIME_TYPES.items():
                    if mime_type == allowed_mime and ext in extensions:
                        valid_mime = True
                        break
                
                if not valid_mime and allowed_extensions:
                    return False, f"File content does not match extension .{ext}"
            except Exception as e:
                current_app.logger.warning(f"MIME type detection failed: {str(e)}")
        
        return True, "File is valid"
    
    @staticmethod
    def generate_safe_filename(original_filename: str) -> str:
        """Generate a safe filename with timestamp"""
        timestamp = datetime.utcnow().strftime('%Y%m%d_%H%M%S')
        filename = secure_filename(original_filename)
        name, ext = os.path.splitext(filename)
        random_suffix = secrets.token_hex(4)
        return f"{name}_{timestamp}_{random_suffix}{ext}"


# XSS Protection
def sanitize_html(html_content: str, 
                 allowed_tags: List[str] = None,
                 allowed_attributes: dict = None) -> str:
    """Sanitize HTML content to prevent XSS attacks"""
    if allowed_tags is None:
        allowed_tags = [
            'p', 'br', 'strong', 'b', 'em', 'i', 'u', 'a', 'ul', 'ol', 'li',
            'blockquote', 'h1', 'h2', 'h3', 'h4', 'h5', 'h6', 'pre', 'code'
        ]
    
    if allowed_attributes is None:
        allowed_attributes = {
            'a': ['href', 'title', 'target'],
            'img': ['src', 'alt', 'width', 'height']
        }
    
    return bleach.clean(
        html_content,
        tags=allowed_tags,
        attributes=allowed_attributes,
        strip=True
    )


def sanitize_input(text: str) -> str:
    """Sanitize text input to prevent injection attacks"""
    # Remove null bytes
    text = text.replace('\x00', '')
    
    # Escape HTML entities
    text = bleach.clean(text, tags=[], strip=True)
    
    return text.strip()


# JWT Token Security
class JWTBlacklist:
    """JWT token blacklist for logout and revocation"""
    
    def __init__(self):
        self.blacklisted_tokens = set()
        self.cleanup_interval = timedelta(hours=1)
        self.last_cleanup = datetime.utcnow()
    
    def add_token(self, jti: str, expires_at: datetime):
        """Add token to blacklist"""
        self.blacklisted_tokens.add((jti, expires_at))
        self._cleanup_if_needed()
    
    def is_blacklisted(self, jti: str) -> bool:
        """Check if token is blacklisted"""
        self._cleanup_if_needed()
        return any(token[0] == jti for token in self.blacklisted_tokens)
    
    def _cleanup_if_needed(self):
        """Remove expired tokens from blacklist"""
        now = datetime.utcnow()
        if now - self.last_cleanup > self.cleanup_interval:
            self.blacklisted_tokens = {
                (jti, exp) for jti, exp in self.blacklisted_tokens
                if exp > now
            }
            self.last_cleanup = now


# Rate Limiting Helpers
def get_rate_limit_key() -> str:
    """Generate rate limit key based on user/IP"""
    from flask_jwt_extended import get_jwt_identity
    try:
        identity = get_jwt_identity()
        if identity:
            return f"user:{identity}"
    except:
        pass
    
    # Fall back to IP address
    return f"ip:{request.remote_addr}"


# Security Headers
def apply_security_headers(response):
    """Apply security headers to response"""
    # Prevent clickjacking
    response.headers['X-Frame-Options'] = 'SAMEORIGIN'
    
    # Prevent MIME type sniffing
    response.headers['X-Content-Type-Options'] = 'nosniff'
    
    # Enable XSS protection
    response.headers['X-XSS-Protection'] = '1; mode=block'
    
    # Referrer policy
    response.headers['Referrer-Policy'] = 'strict-origin-when-cross-origin'
    
    # Permissions policy
    response.headers['Permissions-Policy'] = 'geolocation=(), microphone=(), camera=()'
    
    # Content Security Policy (adjust as needed)
    if current_app.config.get('ENV') == 'production':
        csp = (
            "default-src 'self'; "
            "script-src 'self' 'unsafe-inline' https://apis.google.com; "
            "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
            "font-src 'self' https://fonts.gstatic.com; "
            "img-src 'self' data: https:; "
            "connect-src 'self' https://accounts.google.com"
        )
        response.headers['Content-Security-Policy'] = csp
    
    return response


# Initialize components
jwt_blacklist = JWTBlacklist()
security_manager = SecurityManager()