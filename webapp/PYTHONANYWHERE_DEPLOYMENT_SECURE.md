# 🔒 دليل النشر الآمن على PythonAnywhere

## ⚡ خطوات سريعة للنشر الآمن

### 1️⃣ تحضير الملفات محلياً

```bash
# توليد ملف .env آمن
cd backend
python generate_secrets.py > .env.production

# تثبيت المتطلبات وتشغيل الاختبارات
pip install -r requirements.txt
pytest tests/test_security.py
```

### 2️⃣ رفع المشروع على PythonAnywhere

1. ارفع كل الملفات **ما عدا** `.env` و `instance/`
2. لا ترفع `__pycache__` أو `*.pyc`

### 3️⃣ إعداد البيئة على PythonAnywhere

#### في Bash Console:

```bash
# تثبيت المتطلبات
cd ~/mysite/backend
pip3.10 install --user -r requirements.txt

# توليد ملف .env جديد
python3.10 generate_secrets.py > .env

# تعديل .env (استخدم nano أو vim)
nano .env
```

#### قيم مهمة في .env:

```env
FLASK_ENV=production
SESSION_COOKIE_SECURE=True
JWT_COOKIE_SECURE=True
FORCE_HTTPS=True
DATABASE_URL=mysql://username:password@username.mysql.pythonanywhere-services.com/username$dbname
ADMIN_PASSWORD=<كلمة-سر-قوية-جداً>
```

### 4️⃣ إعداد قاعدة البيانات

```bash
# إنشاء الجداول
python3.10
>>> from app import app
>>> from models import db
>>> with app.app_context():
...     db.create_all()
>>> exit()
```

### 5️⃣ تكوين Web App

في صفحة Web apps:

#### WSGI Configuration file:
```python
import sys
import os

# Add project to path
project_home = '/home/username/mysite'
if project_home not in sys.path:
    sys.path.insert(0, project_home)

# Load environment variables
from dotenv import load_dotenv
env_path = os.path.join(project_home, 'backend', '.env')
load_dotenv(env_path)

# Set Flask env
os.environ['FLASK_ENV'] = 'production'

# Import app
from backend.app import app as application
```

#### Environment Variables (في Web app settings):
- `FLASK_ENV` = `production`
- `FORCE_HTTPS` = `True`

### 6️⃣ Static Files Mapping

| URL | Directory |
|-----|-----------|
| `/static/` | `/home/username/mysite/frontend/build/static` |
| `/uploads/` | `/home/username/mysite/backend/uploads` |

### 7️⃣ الأمان الإضافي

#### Force HTTPS:
✅ Enable "Force HTTPS" في إعدادات Web app

#### Password Protection (اختياري):
في Web app settings، أضف password protection للـ admin routes

### 8️⃣ الاختبار النهائي

```bash
# اختبار الصحة
curl https://yourusername.pythonanywhere.com/api/health

# اختبار الأمان
curl -I https://yourusername.pythonanywhere.com
# تحقق من وجود Security Headers
```

## ✅ قائمة التحقق النهائية

- [ ] تم توليد مفاتيح آمنة جديدة
- [ ] تم تغيير كلمة مرور الأدمن الافتراضية
- [ ] HTTPS مُفعّل وإجباري
- [ ] قاعدة البيانات MySQL مُعدّة
- [ ] Static files mapped correctly
- [ ] Security headers ظاهرة في الـ response
- [ ] Rate limiting يعمل
- [ ] 2FA مُفعّل للأدمن
- [ ] لا توجد أخطاء في error log

## 🚨 مشاكل شائعة وحلولها

### مشكلة: ImportError
**الحل**: تأكد من تثبيت كل المكتبات بـ `pip3.10 install --user`

### مشكلة: 500 Internal Server Error
**الحل**: راجع error log وتأكد من `.env` file path

### مشكلة: Database connection error
**الحل**: استخدم MySQL connection string الصحيح من PythonAnywhere

### مشكلة: Static files not loading
**الحل**: تحقق من Static files mapping في Web app settings

## 📝 الصيانة الدورية

### يومياً:
- راجع error logs
- تحقق من failed login attempts

### أسبوعياً:
- راجع activity logs
- تحقق من حجم قاعدة البيانات

### شهرياً:
- حدّث المكتبات الأمنية
- راجع تقرير الأمان
- اعمل backup

## 🆘 الدعم

في حالة وجود مشاكل:
1. راجع Error log في PythonAnywhere
2. تأكد من environment variables
3. اختبر locally أولاً
4. راجع [PythonAnywhere Help](https://help.pythonanywhere.com)

---

**تم إعداد هذا الدليل خصيصاً لـ Nawi Admin Dashboard v2.0.0 (Security Release)**  
**آخر تحديث**: 2025-09-25