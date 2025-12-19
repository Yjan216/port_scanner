import os
from datetime import timedelta

class Config:
    SECRET_KEY = os.environ.get('SECRET_KEY') or 'your-secret-key-here-2026'
    SQLALCHEMY_DATABASE_URI = 'sqlite:///database.sqlite'
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    JWT_SECRET_KEY = os.environ.get('JWT_SECRET_KEY') or 'jwt-secret-key-for-port-scanner-2026'
    JWT_ACCESS_TOKEN_EXPIRES = timedelta(hours=1)  # 1小时
    JWT_REFRESH_TOKEN_EXPIRES = timedelta(days=30)  # 30天
    JWT_TOKEN_LOCATION = ['cookies', 'headers']
    JWT_COOKIE_SECURE = False  # 开发环境设为False，生产环境设为True
    JWT_COOKIE_CSRF_PROTECT = False  # 开发环境设为False
    JWT_COOKIE_SAMESITE = 'Lax'
    ADMIN_EMAIL = 'admin@example.com'
    ADMIN_PASSWORD = 'admin123'