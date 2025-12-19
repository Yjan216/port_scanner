from flask_sqlalchemy import SQLAlchemy
from datetime import datetime
from werkzeug.security import generate_password_hash, check_password_hash

# 创建 SQLAlchemy 实例
db = SQLAlchemy()


class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(120), unique=True, nullable=False)
    password_hash = db.Column(db.String(256), nullable=False)
    role = db.Column(db.String(20), default='user')  # user, admin
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    last_login = db.Column(db.DateTime)

    def set_password(self, password):
        self.password_hash = generate_password_hash(password)

    def check_password(self, password):
        return check_password_hash(self.password_hash, password)

    def is_admin(self):
        return self.role == 'admin'

    def can_manage_user(self, target_user):
        """检查是否可以管理目标用户"""
        return self.is_admin() and target_user.role != 'admin'

    def can_view_scan(self, scan):
        """检查是否可以查看特定扫描记录"""
        if self.is_admin():
            return True
        return scan.user_id == self.id


class ScanTarget(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    target_ip = db.Column(db.String(50), nullable=False)
    target_name = db.Column(db.String(100))
    description = db.Column(db.Text)
    created_by = db.Column(db.Integer, db.ForeignKey('user.id'))
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    is_active = db.Column(db.Boolean, default=True)

    scans = db.relationship('ScanResult', backref='target', lazy=True)


class ScanResult(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    scan_target_id = db.Column(db.Integer, db.ForeignKey('scan_target.id'), nullable=False)
    scan_time = db.Column(db.DateTime, default=datetime.utcnow)
    scan_type = db.Column(db.String(20), default='TCP')  # TCP, UDP, SYN
    port_range = db.Column(db.String(50))
    open_ports = db.Column(db.Text)  # JSON格式存储
    closed_ports = db.Column(db.Text)  # JSON格式存储
    scan_duration = db.Column(db.Float)
    status = db.Column(db.String(20), default='completed')  # completed, failed, running

    alerts = db.relationship('SecurityAlert', backref='scan_result', lazy=True)


class SecurityAlert(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    scan_result_id = db.Column(db.Integer, db.ForeignKey('scan_result.id'))
    alert_type = db.Column(db.String(50))  # port_scan, brute_force, etc.
    alert_level = db.Column(db.String(20))  # low, medium, high, critical
    description = db.Column(db.Text)
    detected_at = db.Column(db.DateTime, default=datetime.utcnow)
    source_ip = db.Column(db.String(50))
    target_ip = db.Column(db.String(50))
    port_count = db.Column(db.Integer)
    is_resolved = db.Column(db.Boolean, default=False)


class ScanHistory(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'))
    target_ip = db.Column(db.String(50))
    scan_time = db.Column(db.DateTime, default=datetime.utcnow)
    scan_type = db.Column(db.String(20))
    port_range = db.Column(db.String(50))
    result_summary = db.Column(db.Text)


class Report(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    title = db.Column(db.String(200), nullable=False)
    content = db.Column(db.Text)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    file_path = db.Column(db.String(255))

    user = db.relationship('User', backref=db.backref('reports', lazy=True))