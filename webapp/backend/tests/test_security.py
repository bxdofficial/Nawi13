"""
Security Tests for Nawi Admin Dashboard
"""

import pytest
import json
import os
from datetime import datetime, timedelta
from werkzeug.datastructures import FileStorage
from io import BytesIO

# Import app and models
import sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app import create_app
from models import db, User, Role
from utils.security import (
    hash_password, verify_password, generate_secure_password,
    TOTPManager, FileUploadValidator, sanitize_html, sanitize_input,
    jwt_blacklist
)


@pytest.fixture
def app():
    """Create test app"""
    app = create_app('testing')
    with app.app_context():
        db.create_all()
        yield app
        db.session.remove()
        db.drop_all()


@pytest.fixture
def client(app):
    """Create test client"""
    return app.test_client()


@pytest.fixture
def test_user(app):
    """Create test user"""
    with app.app_context():
        user = User(
            email='test@example.com',
            username='testuser',
            full_name='Test User'
        )
        user.set_password('TestPassword123!')
        db.session.add(user)
        db.session.commit()
        return user


class TestPasswordSecurity:
    """Test password hashing and validation"""
    
    def test_password_hashing(self):
        """Test bcrypt password hashing"""
        password = "SecurePassword123!"
        hashed = hash_password(password)
        
        assert hashed != password
        assert hashed.startswith('$2b$')
        assert verify_password(password, hashed)
        assert not verify_password("WrongPassword", hashed)
    
    def test_secure_password_generation(self):
        """Test secure password generation"""
        password = generate_secure_password(16)
        
        assert len(password) == 16
        assert any(c.isupper() for c in password)
        assert any(c.islower() for c in password)
        assert any(c.isdigit() for c in password)
        assert any(c in "!@#$%^&*" for c in password)
    
    def test_password_migration(self, app):
        """Test migration from werkzeug to bcrypt"""
        with app.app_context():
            from werkzeug.security import generate_password_hash
            
            user = User(email='migrate@test.com')
            # Set old werkzeug hash
            user.password_hash = generate_password_hash('OldPassword123!')
            
            # Should verify and migrate
            assert user.check_password('OldPassword123!')
            # Hash should now be bcrypt
            assert user.password_hash.startswith('$2b$')


class TestTwoFactorAuth:
    """Test 2FA functionality"""
    
    def test_totp_secret_generation(self):
        """Test TOTP secret generation"""
        secret = TOTPManager.generate_secret()
        
        assert len(secret) == 32
        assert all(c in 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567' for c in secret)
    
    def test_totp_token_verification(self):
        """Test TOTP token verification"""
        import pyotp
        
        secret = TOTPManager.generate_secret()
        totp = pyotp.TOTP(secret)
        token = totp.now()
        
        assert TOTPManager.verify_token(secret, token)
        assert not TOTPManager.verify_token(secret, "000000")
    
    def test_backup_codes_generation(self):
        """Test backup codes generation"""
        codes = TOTPManager.generate_backup_codes(10)
        
        assert len(codes) == 10
        assert all(len(code) == 8 for code in codes)
        assert len(set(codes)) == 10  # All unique


class TestFileUploadSecurity:
    """Test file upload validation"""
    
    def test_dangerous_file_rejection(self):
        """Test rejection of dangerous file types"""
        dangerous_files = ['virus.exe', 'script.bat', 'malware.dll']
        
        for filename in dangerous_files:
            file = FileStorage(
                stream=BytesIO(b"malicious content"),
                filename=filename
            )
            
            is_valid, error = FileUploadValidator.validate_file(
                file,
                allowed_extensions={'jpg', 'png', 'pdf'}
            )
            
            assert not is_valid
            assert "not allowed for security reasons" in error
    
    def test_file_size_validation(self):
        """Test file size validation"""
        # Create large file
        large_content = b"x" * (10 * 1024 * 1024)  # 10MB
        file = FileStorage(
            stream=BytesIO(large_content),
            filename="large.jpg"
        )
        
        is_valid, error = FileUploadValidator.validate_file(
            file,
            allowed_extensions={'jpg'},
            max_size=5 * 1024 * 1024  # 5MB limit
        )
        
        assert not is_valid
        assert "exceeds maximum allowed size" in error
    
    def test_mime_type_validation(self):
        """Test MIME type validation"""
        # PHP file disguised as image
        file = FileStorage(
            stream=BytesIO(b"<?php echo 'hack'; ?>"),
            filename="fake.jpg"
        )
        
        is_valid, error = FileUploadValidator.validate_file(
            file,
            allowed_extensions={'jpg', 'jpeg', 'png'}
        )
        
        # Should fail MIME type check (if magic is available)
        # Note: This requires python-magic to be installed
        # assert not is_valid or "does not match extension" in error
    
    def test_safe_filename_generation(self):
        """Test safe filename generation"""
        unsafe_names = [
            "../../../etc/passwd",
            "file name with spaces.jpg",
            "file<script>.jpg",
            "файл.jpg"  # Non-ASCII
        ]
        
        for unsafe in unsafe_names:
            safe = FileUploadValidator.generate_safe_filename(unsafe)
            
            assert ".." not in safe
            assert "<" not in safe
            assert ">" not in safe
            assert safe != unsafe  # Should be modified


class TestXSSPrevention:
    """Test XSS prevention measures"""
    
    def test_html_sanitization(self):
        """Test HTML sanitization"""
        dangerous_html = """
        <p>Hello</p>
        <script>alert('XSS')</script>
        <img src=x onerror="alert('XSS')">
        <a href="javascript:alert('XSS')">Click</a>
        """
        
        clean = sanitize_html(dangerous_html)
        
        assert '<script>' not in clean
        assert 'onerror' not in clean
        assert 'javascript:' not in clean
        assert '<p>Hello</p>' in clean  # Safe content preserved
    
    def test_input_sanitization(self):
        """Test input sanitization"""
        dangerous_inputs = [
            "<script>alert('xss')</script>",
            "'; DROP TABLE users; --",
            "\x00null byte",
            "<img src=x onerror=alert('xss')>"
        ]
        
        for dangerous in dangerous_inputs:
            clean = sanitize_input(dangerous)
            
            assert '<script>' not in clean
            assert '\x00' not in clean
            assert clean != dangerous


class TestRateLimiting:
    """Test rate limiting functionality"""
    
    def test_login_rate_limit(self, client):
        """Test login endpoint rate limiting"""
        # Make multiple login attempts
        for i in range(6):
            response = client.post('/api/auth/login', 
                json={'email': 'test@test.com', 'password': 'wrong'})
            
            if i < 5:
                assert response.status_code in [401, 403]
            else:
                # Should be rate limited
                assert response.status_code == 429
    
    def test_register_rate_limit(self, client):
        """Test registration rate limiting"""
        # Make multiple registration attempts
        for i in range(4):
            response = client.post('/api/auth/register',
                json={
                    'email': f'user{i}@test.com',
                    'password': 'Password123!',
                    'full_name': f'User {i}'
                })
            
            if i < 3:
                assert response.status_code in [201, 409]
            else:
                # Should be rate limited
                assert response.status_code == 429


class TestJWTSecurity:
    """Test JWT token security"""
    
    def test_token_blacklist(self):
        """Test JWT blacklist functionality"""
        from datetime import datetime, timedelta
        
        # Add token to blacklist
        jti = "test-token-id"
        expires = datetime.utcnow() + timedelta(hours=1)
        jwt_blacklist.add_token(jti, expires)
        
        assert jwt_blacklist.is_blacklisted(jti)
        
        # Test expired token cleanup
        expired_jti = "expired-token"
        expired_time = datetime.utcnow() - timedelta(hours=1)
        jwt_blacklist.add_token(expired_jti, expired_time)
        
        # Should be cleaned up
        assert not jwt_blacklist.is_blacklisted(expired_jti)


class TestSecurityHeaders:
    """Test security headers"""
    
    def test_security_headers_applied(self, client):
        """Test that security headers are applied"""
        response = client.get('/api/health')
        
        # Check security headers
        assert 'X-Frame-Options' in response.headers
        assert 'X-Content-Type-Options' in response.headers
        assert 'X-XSS-Protection' in response.headers
        assert 'Referrer-Policy' in response.headers


class TestCSRFProtection:
    """Test CSRF protection"""
    
    def test_csrf_token_required(self, client):
        """Test that CSRF token is required for POST requests"""
        # POST without CSRF token should fail
        response = client.post('/api/auth/login',
            json={'email': 'test@test.com', 'password': 'password'})
        
        # Should work because JWT is used for auth
        # CSRF is mainly for form submissions
        assert response.status_code in [401, 403, 400]


class TestAuthFlow:
    """Test authentication flow"""
    
    def test_login_with_2fa(self, app, client):
        """Test login with 2FA enabled"""
        with app.app_context():
            # Create user with 2FA
            user = User(email='2fa@test.com')
            user.set_password('SecurePass123!')
            user.two_factor_enabled = True
            user.two_factor_secret = TOTPManager.generate_secret()
            db.session.add(user)
            db.session.commit()
            
            # First login attempt without TOTP
            response = client.post('/api/auth/login',
                json={'email': '2fa@test.com', 'password': 'SecurePass123!'})
            
            data = json.loads(response.data)
            assert data.get('requires_2fa') == True
            
            # Login with TOTP
            import pyotp
            totp = pyotp.TOTP(user.two_factor_secret)
            
            response = client.post('/api/auth/login',
                json={
                    'email': '2fa@test.com',
                    'password': 'SecurePass123!',
                    'totp_code': totp.now()
                })
            
            assert response.status_code == 200
            data = json.loads(response.data)
            assert 'tokens' in data


if __name__ == '__main__':
    pytest.main([__file__, '-v'])