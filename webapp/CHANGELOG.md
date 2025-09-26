# Changelog - Nawi Admin Dashboard

## [2.0.0] - 2025-09-25 - SECURITY RELEASE 🔒

### 🚨 Breaking Changes
- **Password Storage**: Migrated from Werkzeug to bcrypt for enhanced security
- **JWT Tokens**: New token structure with separate refresh secrets
- **Rate Limiting**: Stricter limits on authentication endpoints
- **File Upload**: Enhanced validation and MIME type checking

### ✨ New Features
- **Two-Factor Authentication (2FA)**: Complete TOTP-based 2FA implementation
  - QR code generation for easy setup
  - Backup codes for recovery
  - Enable/disable through API
- **Security Headers**: Comprehensive security headers via Flask-Talisman
- **CSRF Protection**: Added Flask-WTF for CSRF token validation
- **Password Policy**: Enforced strong password requirements
- **File Security**: Advanced file upload validation with MIME type checking
- **JWT Blacklist**: Token revocation support
- **XSS Prevention**: HTML sanitization with bleach
- **Security Utilities**: New `utils/security.py` module

### 🔒 Security Improvements
- **Passwords**:
  - Migrated to bcrypt hashing (automatic migration for existing users)
  - Forced password change for admin on first login
  - Strong password generation utility
- **Authentication**:
  - Rate limiting: 5 attempts/minute for login
  - Account lockout after 5 failed attempts
  - Session management improvements
- **File Upload**:
  - Blocked dangerous file extensions
  - MIME type validation
  - Secure filename generation with timestamps
  - File size limits enforcement
- **Headers & Protection**:
  - X-Frame-Options: SAMEORIGIN
  - X-Content-Type-Options: nosniff
  - X-XSS-Protection: 1; mode=block
  - Strict Referrer Policy
  - Content Security Policy (production only)

### 🛠 Technical Changes
- **Dependencies Added**:
  - Flask-Talisman==1.1.0
  - Flask-WTF==1.2.1
  - passlib[bcrypt]==1.7.4
  - bleach==6.1.0
  - pyotp==2.9.0
  - qrcode==7.4.2
  - cryptography==41.0.7
  - pytest==7.4.3
- **Configuration**:
  - New environment variables for security settings
  - Separate JWT refresh secret
  - Configurable rate limits
  - 2FA configuration options
- **API Endpoints Added**:
  - POST `/api/auth/2fa/setup` - Setup 2FA
  - POST `/api/auth/2fa/verify` - Verify and enable 2FA
  - POST `/api/auth/2fa/disable` - Disable 2FA
  - POST `/api/auth/change-password` - Change password

### 📝 Documentation
- Added `SECURITY_AUDIT_REPORT.md` with vulnerability analysis
- Created `generate_secrets.py` for secure configuration
- Added `.env.example` template
- Comprehensive security tests in `tests/test_security.py`

### 🐛 Bug Fixes
- Fixed insecure default passwords
- Fixed missing MIME type validation
- Fixed JWT token expiration handling
- Fixed XSS vulnerabilities in user inputs

### ⚡ Performance
- Optimized password hashing rounds
- Improved rate limiting with memory backend
- Efficient JWT blacklist cleanup

### 🔄 Migration Notes
1. **REQUIRED**: Run `python generate_secrets.py > .env` to generate secure configuration
2. **REQUIRED**: Admin must change password on first login
3. **RECOMMENDED**: Enable 2FA for admin accounts
4. **OPTIONAL**: Existing passwords will auto-migrate to bcrypt on next login

### ⚠️ Deployment Checklist
- [ ] Generate new secrets using `generate_secrets.py`
- [ ] Update `.env` with production values
- [ ] Set `FLASK_ENV=production`
- [ ] Enable HTTPS (`SESSION_COOKIE_SECURE=True`)
- [ ] Configure proper CORS origins
- [ ] Set up Redis for rate limiting (optional)
- [ ] Enable email verification
- [ ] Test 2FA setup
- [ ] Review and adjust rate limits
- [ ] Verify all security headers

---

## [1.0.0] - Previous Version
- Initial release with basic admin dashboard
- User management
- Media upload
- Google OAuth integration
- Role-based access control