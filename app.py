from flask import Flask, render_template, request, jsonify, redirect, url_for, send_from_directory
from flask_jwt_extended import JWTManager, jwt_required, get_jwt_identity
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import generate_password_hash, check_password_hash
from functools import wraps
from datetime import datetime, timedelta
from decorators import role_required, admin_required
import json
import os
import socket
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from collections import defaultdict
from config import Config
from models import db, User, ScanTarget, ScanResult, SecurityAlert, ScanHistory, Report
from utils import generate_pdf_report, detect_anomalous_behavior, utc_to_local, format_local_time, get_local_datetime

# 创建Flask应用
app = Flask(__name__)
app.config.from_object(Config)

# 初始化扩展
db.init_app(app)
jwt = JWTManager(app)

# 配置JWT
app.config['JWT_TOKEN_LOCATION'] = ['cookies', 'headers']
app.config['JWT_COOKIE_SECURE'] = False
app.config['JWT_COOKIE_CSRF_PROTECT'] = False
app.config['JWT_ACCESS_TOKEN_EXPIRES'] = timedelta(hours=1)
app.config['JWT_COOKIE_SAMESITE'] = 'Lax'
app.config['SQLALCHEMY_ENGINE_OPTIONS'] = {
    'connect_args': {
        'timeout': 30.0  # 增加超时时间到30秒
    }
}


# 端口扫描器类
class PortScanner:
    def __init__(self, max_threads=50):
        self.max_threads = max_threads
        self.scan_history = defaultdict(list)

    def tcp_connect_scan(self, target_ip, port, timeout=1.0):
        """TCP全连接扫描"""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            result = sock.connect_ex((target_ip, port))
            sock.close()
            return port, result == 0
        except Exception:
            return port, False

    def scan_ports(self, target_ip, port_range, scan_type='TCP', max_threads=None):
        """多线程端口扫描"""
        if max_threads is None:
            max_threads = self.max_threads

        start_time = time.time()

        # 解析端口范围
        ports = self.parse_port_range(port_range)

        open_ports = []
        closed_ports = []

        # 使用线程池进行并发扫描
        with ThreadPoolExecutor(max_workers=max_threads) as executor:
            futures = []
            for port in ports:
                if scan_type == 'TCP':
                    futures.append(executor.submit(self.tcp_connect_scan, target_ip, port))

            for future in as_completed(futures):
                port, is_open = future.result()
                if is_open:
                    open_ports.append(port)
                else:
                    closed_ports.append(port)

        duration = time.time() - start_time

        # 检测异常扫描行为
        self.detect_port_scan(target_ip, len(ports), duration)

        return {
            'target_ip': target_ip,
            'port_range': port_range,
            'scan_type': scan_type,
            'open_ports': open_ports,
            'closed_ports': closed_ports,
            'scan_duration': duration,
            'timestamp': datetime.now().isoformat(),
            'port_count': len(ports)
        }

    def parse_port_range(self, port_range_str):
        """解析端口范围字符串"""
        ports = []
        if not port_range_str:
            port_range_str = '1-1024'

        if ',' in port_range_str:
            port_parts = port_range_str.split(',')
            for part in port_parts:
                if '-' in part:
                    start, end = map(int, part.split('-'))
                    ports.extend(range(start, end + 1))
                else:
                    ports.append(int(part))
        elif '-' in port_range_str:
            start, end = map(int, port_range_str.split('-'))
            ports = list(range(start, end + 1))
        else:
            ports = [int(port_range_str)]

        return sorted(list(set(ports)))  # 去重并排序

    def detect_port_scan(self, target_ip, port_count, scan_duration):
        """检测端口扫描行为"""
        current_time = time.time()

        # 记录扫描行为，包含精确的时间戳
        self.scan_history[target_ip].append({
            'timestamp': current_time,
            'port_count': port_count,
            'duration': scan_duration,
            'scan_time': datetime.utcnow() + timedelta(hours=8)  # 保存精确的UTC时间
        })

        # 清理过期记录（1分钟前的）
        self.scan_history[target_ip] = [
            record for record in self.scan_history[target_ip]
            if current_time - record['timestamp'] <= 60
        ]

        # 检测逻辑：在1分钟内扫描超过2048个端口
        total_ports_scanned = sum(record['port_count'] for record in self.scan_history[target_ip])

        if total_ports_scanned > 2048:
            self.create_security_alert(
                target_ip=target_ip,
                alert_type='port_scan',
                alert_level='high',
                description=f'检测到端口扫描行为，在1分钟内扫描了{total_ports_scanned}个端口',
                port_count = total_ports_scanned
            )

    def create_security_alert(self, target_ip, alert_type, alert_level, description, port_count=0):
        """创建安全告警"""
        try:
            with app.app_context():
                # 防止重复告警（相同IP在5分钟内）
                recent_alert = SecurityAlert.query.filter_by(
                    target_ip=target_ip,
                    alert_type='port_scan'
                ).filter(
                    SecurityAlert.detected_at > datetime.utcnow() - timedelta(minutes=5)
                ).first()

                if recent_alert:
                    # 更新现有告警
                    recent_alert.port_count = max(recent_alert.port_count)
                    recent_alert.description = f"{description} (更新于 {datetime.utcnow().strftime('%H:%M:%S')})"
                    db.session.commit()
                    return recent_alert

                # 创建新告警
                alert = SecurityAlert(
                    alert_type=alert_type,
                    alert_level=alert_level,
                    description=description,
                    detected_at=datetime.utcnow(),  # 使用UTC时间
                    source_ip='system',  # 系统生成
                    target_ip=target_ip,
                    port_count = port_count,
                    is_resolved=False
                )
                db.session.add(alert)
                db.session.commit()

                # 添加到事件总线，通知所有连接的客户端
                self.notify_alert_created(alert)
                return alert
        except Exception as e:
            print(f"创建安全告警失败: {str(e)}")
            import traceback
            traceback.print_exc()
            return None


# 创建全局扫描器实例
port_scanner = PortScanner(max_threads=50)

# 注册蓝图
from auth import auth_bp

app.register_blueprint(auth_bp, url_prefix='')


@app.context_processor
def inject_current_user():
    """为所有模板注入当前用户信息"""
    try:
        from flask_jwt_extended import get_jwt_identity
        from models import User

        current_user_id = get_jwt_identity()
        if current_user_id:
            current_user = User.query.get(current_user_id)
            return {'current_user': current_user}
        return {'current_user': None}
    except Exception as e:
        # 如果 JWT 无效或用户不存在，返回 None
        return {'current_user': None}


@app.context_processor
def inject_datetime():
    """为所有模板注入当前时间"""
    from datetime import datetime
    return {'current_time': datetime.now()}

# 初始化数据库函数
def initialize_database():
    """初始化数据库，创建表和默认数据"""
    with app.app_context():
        # 确保所有表都创建
        db.create_all()

        # 检查是否已有管理员账号
        if not User.query.filter_by(email=Config.ADMIN_EMAIL).first():
            admin = User(
                email=Config.ADMIN_EMAIL,
                role='admin'
            )
            admin.set_password(Config.ADMIN_PASSWORD)
            db.session.add(admin)

            # 创建测试用户
            test_user = User(
                email='user@example.com',
                role='user'
            )
            test_user.set_password('user123')
            db.session.add(test_user)

            db.session.commit()

            # 创建测试扫描目标
            test_target = ScanTarget(
                target_ip='127.0.0.1',
                target_name='本地测试',
                description='本地回环地址测试',
                created_by=admin.id,
                is_active=True
            )
            db.session.add(test_target)

            db.session.commit()
            print("✅ 数据库初始化完成，创建了管理员账号和测试数据")
        else:
            print("✅ 数据库已存在，跳过初始化")


# 路由定义
@app.route('/')
def index():
    """首页"""
    return render_template('index.html')


@app.route('/login')
def login_page():
    """登录页面"""
    return render_template('login.html')

@auth_bp.route('/logout')
@jwt_required()
def logout_page():
    """登出确认页面"""
    current_user_id = get_jwt_identity()
    user = User.query.get(current_user_id)
    return render_template('logout.html', current_user=user)

@app.route('/dashboard')
@jwt_required()
def dashboard():
    """仪表盘"""
    current_user_id = get_jwt_identity()
    current_user = User.query.get(current_user_id)

    # 获取统计数据
    stats = {
        'total_scans': ScanResult.query.count(),
        'open_ports': sum(len(json.loads(r.open_ports)) for r in ScanResult.query.all() if r.open_ports),
        'alerts_count': SecurityAlert.query.count(),
        'active_targets': ScanTarget.query.filter_by(is_active=True).count()
    }

    # 获取最近7天的图表数据
    today = datetime.now().date()
    chart_data = {
        'dates': [],
        'open_ports': [],
        'closed_ports': [],
        'alerts': []
    }

    for i in range(7):
        date = today - timedelta(days=6 - i)
        date_str = date.strftime('%m-%d')
        chart_data['dates'].append(date_str)

        # 获取该天的扫描结果
        day_start = datetime.combine(date, datetime.min.time())
        day_end = datetime.combine(date, datetime.max.time())

        day_scans = ScanResult.query.filter(
            ScanResult.scan_time.between(day_start, day_end)
        ).all()

        open_count = 0
        closed_count = 0
        for scan in day_scans:
            if scan.open_ports:
                open_count += len(json.loads(scan.open_ports))
            if scan.closed_ports:
                closed_count += len(json.loads(scan.closed_ports))

        chart_data['open_ports'].append(open_count)
        chart_data['closed_ports'].append(closed_count)

        # 获取该天的告警
        day_alerts = SecurityAlert.query.filter(
            SecurityAlert.detected_at.between(day_start, day_end)
        ).count()
        chart_data['alerts'].append(day_alerts)

    # 获取最新告警
    latest_alerts = SecurityAlert.query.filter_by(is_resolved=False).order_by(
        SecurityAlert.detected_at.desc()
    ).limit(5).all()

    # 转换告警数据，确保时间格式正确
    for alert in latest_alerts:
        # 确保时间字段是datetime对象
        if alert.detected_at:
            alert.detected_at = utc_to_local(alert.detected_at)

    # 获取最近扫描
    recent_scans = ScanResult.query.order_by(
        ScanResult.scan_time.desc()
    ).limit(10).all()

    # 处理扫描结果，添加端口数量
    for scan in recent_scans:
        if scan.scan_time:
            scan.scan_time = utc_to_local(scan.scan_time)
        scan.open_ports_count = len(json.loads(scan.open_ports)) if scan.open_ports else 0
        scan.closed_ports_count = len(json.loads(scan.closed_ports)) if scan.closed_ports else 0

    return render_template('dashboard.html',
                           current_user=current_user,
                           stats=stats,
                           chart_data=chart_data,
                           latest_alerts=latest_alerts,
                           recent_scans=recent_scans)


@app.route('/scan', methods=['GET', 'POST'])
@jwt_required()
def scan():
    """扫描页面和执行扫描"""
    current_user_id = get_jwt_identity()
    current_user = User.query.get(current_user_id)

    if request.method == 'POST':
        try:
            data = request.get_json()
            if not data:
                return jsonify({'error': '无效的请求数据'}), 400

            target_ip = data.get('target_ip')
            port_range = data.get('port_range', '1-1024')
            scan_type = data.get('scan_type', 'TCP')
            scan_speed = data.get('scan_speed', '50')

            if not target_ip:
                return jsonify({'error': '目标IP地址不能为空'}), 400

            # 验证IP地址或域名
            try:
                socket.gethostbyname(target_ip)
            except socket.gaierror:
                return jsonify({'error': '无效的目标地址，请检查IP或域名'}), 400

            # 执行扫描
            max_threads = min(int(scan_speed), 100)
            scan_result = port_scanner.scan_ports(target_ip, port_range, scan_type, max_threads)

            open_ports = scan_result.get('open_ports', [])
            closed_ports = scan_result.get('closed_ports', [])
            total_ports = len(open_ports) + len(closed_ports)

            # 保存到数据库
            target = ScanTarget.query.filter_by(target_ip=target_ip).first()
            if not target:
                target = ScanTarget(
                    target_ip=target_ip,
                    target_name=target_ip,
                    description=f'自动创建的目标 - {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}',
                    created_by=current_user_id,
                    is_active=True
                )
                db.session.add(target)
                db.session.commit()

            # 保存扫描结果
            result = ScanResult(
                scan_target_id=target.id,
                scan_type=scan_type,
                port_range=port_range,
                open_ports=json.dumps(scan_result['open_ports']),
                closed_ports=json.dumps(scan_result['closed_ports']),
                scan_duration=scan_result['scan_duration'],
                status='completed'
            )
            db.session.add(result)

            # 保存扫描历史
            history = ScanHistory(
                user_id=current_user_id,
                target_ip=target_ip,
                scan_type=scan_type,
                port_range=port_range,
                result_summary=f"开放端口: {len(scan_result['open_ports'])}, 关闭端口: {len(scan_result['closed_ports'])}"
            )
            db.session.add(history)

            db.session.commit()

            # 检测异常行为
            anomaly_result = detect_anomalous_behavior(target_ip, scan_result['open_ports'])

            return jsonify({
                'success': True,
                'message': '扫描完成',
                'result': {
                    'target_ip': target_ip,
                    'port_range': port_range,
                    'scan_type': scan_type,
                    'open_ports': scan_result['open_ports'],
                    'closed_ports': scan_result['closed_ports'],
                    'scan_duration': round(scan_result['scan_duration'], 2),
                    'open_ports_count': len(scan_result['open_ports']),
                    'closed_ports_count': len(scan_result['closed_ports'])
                },
                'anomaly': anomaly_result
            })

        except Exception as e:
            print(f"扫描过程中出错: {str(e)}")
            return jsonify({
                'success': False,
                'error': str(e)
            }), 500

    # GET请求 - 显示扫描页面
    targets = ScanTarget.query.filter_by(is_active=True).all()
    return render_template('scan.html', current_user=current_user, targets=targets)


@app.route('/api/scan_statistics')
@jwt_required()
def get_scan_statistics():
    """获取扫描统计数据"""
    current_user_id = get_jwt_identity()
    current_user = User.query.get(current_user_id)

    try:
        # 获取总扫描次数
        total_scans = ScanHistory.query.filter_by(user_id=current_user_id).count()

        # 获取今日扫描次数
        today = datetime.now().date()
        today_start = datetime.combine(today, datetime.min.time())
        today_end = datetime.combine(today, datetime.max.time())
        today_scans = ScanHistory.query.filter(
            ScanHistory.user_id == current_user_id,
            ScanHistory.scan_time.between(today_start, today_end)
        ).count()

        # 获取开放端口总数
        open_ports_total = 0
        scan_results = ScanResult.query.join(ScanTarget).filter(
            ScanTarget.created_by == current_user_id
        ).all()

        for result in scan_results:
            if result.open_ports:
                try:
                    open_ports = json.loads(result.open_ports)
                    open_ports_total += len(open_ports)
                except:
                    # 兼容旧数据格式
                    if isinstance(result.open_ports, str):
                        ports = [p for p in result.open_ports.split(',') if p.strip().isdigit()]
                        open_ports_total += len(ports)

        # 获取告警数量
        alerts_count = SecurityAlert.query.filter(
            SecurityAlert.target_ip.in_(
                db.session.query(ScanTarget.target_ip).filter_by(created_by=current_user_id)
            )
        ).count()

        # 获取系统负载（模拟值，可以根据实际需求调整）
        system_load = min(100, max(0, int((total_scans % 10) * 10)))

        return jsonify({
            'success': True,
            'statistics': {
                'total_scans': total_scans,
                'today_scans': today_scans,
                'open_ports_total': open_ports_total,
                'alerts_count': alerts_count,
                'system_load': system_load
            }
        })
    except Exception as e:
        import traceback
        traceback.print_exc()
        return jsonify({
            'success': False,
            'error': f'获取统计数据失败: {str(e)}'
        }), 500

@app.route('/reports')
@jwt_required()
def reports():
    """报告页面"""
    current_user_id = get_jwt_identity()
    current_user = User.query.get(current_user_id)

    # 获取用户报告
    user_reports = Report.query.filter_by(user_id=current_user_id).order_by(
        Report.created_at.desc()
    ).limit(10).all()

    # 转换报告时间为本地时间
    # for report in user_reports:
    #     if report.created_at:
    #         report.created_at = utc_to_local(report.created_at)

    # 获取扫描结果用于生成报告
    recent_scans = ScanResult.query.order_by(
        ScanResult.scan_time.desc()
    ).limit(5).all()

    current_time = get_local_datetime()

    # 为每个扫描结果添加时区信息
    for scan in recent_scans:
        if scan.scan_time and scan.scan_time.tzinfo is None:
            # 如果存储的时间没有时区信息，假设为UTC并转换为本地时间
            scan.scan_time = scan.scan_time + timedelta(hours=8)

    return render_template('reports.html',
                           current_user=current_user,
                           reports=user_reports,
                           recent_scans=recent_scans,
                           current_time=current_time)

@app.route('/api/reports')
@jwt_required()
def get_reports():
    """获取用户报告列表"""
    current_user_id = get_jwt_identity()
    current_user = User.query.get(current_user_id)
    page = request.args.get('page', 1, type=int)
    per_page = request.args.get('per_page', 10, type=int)

    if current_user.role == 'admin':
        # 管理员查看所有报告
        reports = Report.query.order_by(
            Report.created_at.desc()
        ).paginate(page=page, per_page=per_page, error_out=False)
    else:
        # 普通用户只查看自己的报告
        reports = Report.query.filter_by(user_id=current_user_id).order_by(
            Report.created_at.desc()
        ).paginate(page=page, per_page=per_page, error_out=False)

    results = []
    for report in reports.items:
        # 确保用户只能访问自己的报告文件（除非是管理员）
        if current_user.role != 'admin' and report.user_id != current_user_id:
            continue

        file_exists = os.path.exists(report.file_path) if report.file_path else False
        size = os.path.getsize(report.file_path) if file_exists and report.file_path else 0
        user = User.query.get(report.user_id)

        # 修复时间转换
        created_at_local = report.created_at + timedelta(hours=8) if report.created_at else datetime.now()

        results.append({
            'id': report.id,
            'title': report.title,
            'created_at': created_at_local.strftime('%Y-%m-%d %H:%M:%S'),
            'content': report.content,
            'file_path': report.file_path,
            'filename': os.path.basename(report.file_path) if report.file_path else '',
            'size': size,
            'download_url': f'/download_report/{report.id}',
            'user_email': user.email if user else '未知用户',
            'user_id': report.user_id
        })

    return jsonify({
        'items': results,
        'total': reports.total,
        'pages': reports.pages,
        'current_page': reports.page
    })


# 管理员仪表盘
@app.route('/admin/dashboard')
@jwt_required()
@role_required('admin')
def admin_dashboard():
    """管理员仪表盘"""
    current_user_id = get_jwt_identity()
    current_user = User.query.get(current_user_id)

    # 获取统计数据
    stats = {
        'total_users': User.query.count(),
        'active_users': User.query.filter(User.last_login.isnot(None)).count(),
        'total_scans': ScanResult.query.count(),
        'total_reports': Report.query.count(),
        'security_alerts': SecurityAlert.query.filter_by(is_resolved=False).count()
    }

    # 获取用户列表
    users = User.query.order_by(User.created_at.desc()).limit(10).all()

    # 转换用户登录时间为本地时间
    for user in users:
        if user.last_login:
            user.last_login = utc_to_local(user.last_login)
        if user.created_at:
            user.created_at = utc_to_local(user.created_at)

    # 获取最近告警
    alerts = SecurityAlert.query.order_by(
        SecurityAlert.detected_at.desc()
    ).limit(10).all()

    # 确保告警数据正确
    for alert in alerts:
        if not hasattr(alert, 'port_count'):
            alert.port_count = 0
        if alert.detected_at:
            alert.detected_at = utc_to_local(alert.detected_at)

    return render_template('admin/dashboard.html',
                           current_user=current_user,
                           stats=stats,
                           users=users,
                           alerts=alerts)


@app.route('/api/users', methods=['GET'])
@jwt_required()
@admin_required
def get_users():
    """获取用户列表"""
    try:
        page = request.args.get('page', 1, type=int)
        per_page = request.args.get('per_page', 10, type=int)
        search = request.args.get('search', '')

        query = User.query
        if search:
            query = query.filter(User.email.ilike(f'%{search}%'))

        users = query.order_by(User.created_at.desc()).paginate(
            page=page, per_page=per_page, error_out=False
        )

        results = []
        for user in users.items:
            results.append({
                'id': user.id,
                'email': user.email,
                'role': user.role,
                'created_at': format_local_time(user.created_at),
                'last_login': format_local_time(user.last_login) if user.last_login else '从未登录'
            })

        return jsonify({
            'success': True,
            'items': results,
            'total': users.total,
            'pages': users.pages,
            'current_page': users.page
        })
    except Exception as e:
        import traceback
        traceback.print_exc()
        return jsonify({
            'success': False,
            'error': f'获取用户列表失败: {str(e)}'
        }), 500


@app.route('/api/users', methods=['POST'])
@jwt_required()
@admin_required
def create_user():
    """创建新用户"""
    try:
        data = request.get_json()
        if not data:
            return jsonify({'success': False, 'error': '请求数据格式错误'}), 400

        email = data.get('email')
        password = data.get('password')
        role = data.get('role', 'user')

        if not email or not password:
            return jsonify({'success': False, 'error': '邮箱和密码不能为空'}), 400

        if len(password) < 6:
            return jsonify({'success': False, 'error': '密码长度至少需要6位'}), 400

        if User.query.filter_by(email=email).first():
            return jsonify({'success': False, 'error': '邮箱已被注册'}), 400

        # 验证角色
        if role not in ['user', 'admin']:
            return jsonify({'success': False, 'error': '无效的用户角色'}), 400

        user = User(email=email, role=role)
        user.set_password(password)
        db.session.add(user)
        db.session.commit()

        return jsonify({
            'success': True,
            'message': '用户创建成功',
            'user': {
                'id': user.id,
                'email': user.email,
                'role': user.role,
                'created_at': user.created_at.strftime('%Y-%m-%d %H:%M:%S')
            }
        }), 201
    except Exception as e:
        import traceback
        traceback.print_exc()
        db.session.rollback()
        return jsonify({
            'success': False,
            'error': f'创建用户失败: {str(e)}'
        }), 500


@app.route('/api/users/<int:user_id>', methods=['DELETE'])
@jwt_required()
@admin_required
def delete_user(user_id):
    """删除用户"""
    try:
        current_user_id = get_jwt_identity()

        # 不能删除自己
        if user_id == current_user_id:
            return jsonify({
                'success': False,
                'error': '不能删除当前登录的账号'
            }), 400

        user = User.query.get(user_id)
        if not user:
            return jsonify({
                'success': False,
                'error': '用户不存在'
            }), 404

        # 不能删除其他管理员
        if user.role == 'admin':
            return jsonify({
                'success': False,
                'error': '不能删除管理员账号'
            }), 400

        # 删除用户相关的所有数据
        ScanTarget.query.filter_by(created_by=user_id).delete()
        ScanHistory.query.filter_by(user_id=user_id).delete()
        Report.query.filter_by(user_id=user_id).delete()

        db.session.delete(user)
        db.session.commit()

        return jsonify({
            'success': True,
            'message': f'用户 {user.email} 已成功删除'
        })
    except Exception as e:
        import traceback
        traceback.print_exc()
        db.session.rollback()
        return jsonify({
            'success': False,
            'error': f'删除用户失败: {str(e)}'
        }), 500


@app.route('/api/users/<int:user_id>', methods=['PUT'])
@jwt_required()
@role_required('admin')
def update_user(user_id):
    """更新用户信息"""
    user = User.query.get(user_id)

    if not user:
        return jsonify({'error': '用户不存在'}), 404

    data = request.get_json()
    email = data.get('email')
    role = data.get('role')
    password = data.get('password')

    if email and email != user.email:
        if User.query.filter_by(email=email).first():
            return jsonify({'error': '邮箱已被其他用户使用'}), 400
        user.email = email

    if role and role != user.role:
        if role == 'admin' and user.id == get_jwt_identity():
            return jsonify({'error': '不能更改自己的管理员角色'}), 400
        user.role = role

    if password:
        if len(password) < 6:
            return jsonify({'error': '密码长度至少需要6位'}), 400
        user.set_password(password)

    db.session.commit()
    created_at_local = user.last_login + timedelta(hours=8)
    return jsonify({
        'success': True,
        'message': '用户信息更新成功',
        'user': {
            'id': user.id,
            'email': user.email,
            'role': user.role,
            'last_login': created_at_local.strftime('%Y-%m-%d %H:%M:%S') if user.last_login else None
        }
    })


@app.route('/api/delete_scan/<int:scan_id>', methods=['DELETE'])
@jwt_required()
def delete_scan(scan_id):
    """删除扫描记录"""
    try:
        current_user_id = get_jwt_identity()
        current_user = User.query.get(current_user_id)

        scan = ScanResult.query.get(scan_id)
        if not scan:
            return jsonify({
                'success': False,
                'error': '扫描记录不存在'
            }), 404

        # 检查权限：管理员或记录所有者
        # target = ScanTarget.query.get(scan.scan_target_id)
        # if not current_user.role == 'admin' and (not target or target.created_by != current_user_id):
        #     return jsonify({
        #         'success': False,
        #         'error': '权限不足，只能删除自己的扫描记录'
        #     }), 403

        # 删除相关告警
        SecurityAlert.query.filter_by(scan_result_id=scan_id).delete()

        # 删除扫描结果
        db.session.delete(scan)
        db.session.commit()

        return jsonify({
            'success': True,
            'message': '扫描记录已成功删除'
        })

    except Exception as e:
        db.session.rollback()
        print(f"删除扫描记录失败: {str(e)}")
        return jsonify({
            'success': False,
            'error': f'删除失败: {str(e)}'
        }), 500

@app.route('/api/generate_report', methods=['POST'])
@jwt_required()
def generate_report():
    """生成报告"""
    try:
        current_user_id = get_jwt_identity()
        data = request.get_json()

        if not data:
            return jsonify({
                'success': False,
                'error': '无效的请求数据，需要JSON格式'
            }), 400

        scan_ids = data.get('scan_ids', [])
        report_title = data.get('title', '').strip()

        if not scan_ids:
            return jsonify({
                'success': False,
                'error': '请选择要生成报告的扫描结果'
            }), 400

        local_time = datetime.now() + timedelta(hours=8)

        if not report_title:
            report_title = f'扫描报告 - {local_time.strftime("%Y-%m-%d %H:%M:%S")}'

        # 获取扫描结果
        scans = ScanResult.query.filter(ScanResult.id.in_(scan_ids)).all()

        if not scans:
            return jsonify({
                'success': False,
                'error': '未找到指定的扫描结果'
            }), 404

        # 检查ReportLab是否可用
        try:
            from reportlab.lib.pagesizes import A4
        except ImportError as e:
            return jsonify({
                'success': False,
                'error': f'ReportLab库未安装或配置错误: {str(e)}'
            }), 500

        # 生成PDF报告
        result = generate_pdf_report(scans, current_user_id, report_title)

        if result['success']:
            # 保存报告记录
            report = Report(
                user_id=current_user_id,
                title=report_title,
                content=f'包含{len(scans)}个扫描结果',
                file_path=result['file_path']
            )
            db.session.add(report)
            db.session.commit()

            return jsonify({
                'success': True,
                'message': '报告生成成功',
                'report': {
                    'id': report.id,
                    'title': report.title,
                    'created_at': report.created_at.strftime('%Y-%m-%d %H:%M:%S'),
                    'file_path': report.file_path,
                    'filename': result['filename'],
                    'size': result['size'],
                    'download_url': f'/download_report/{report.id}'
                }
            })
        else:
            error_msg = result.get('error', '未知错误')
            return jsonify({
                'success': False,
                'error': f'生成PDF报告失败: {error_msg}'
            }), 500

    except Exception as e:
        import traceback
        traceback.print_exc()
        return jsonify({
            'success': False,
            'error': f'服务器内部错误: {str(e)}'
        }), 500


@app.route('/download_report/<int:report_id>')
@jwt_required()
def download_report(report_id):
    """下载报告"""
    current_user_id = get_jwt_identity()
    report = Report.query.filter_by(id=report_id, user_id=current_user_id).first()

    if not report or not os.path.exists(report.file_path):
        return jsonify({'error': '报告不存在或文件丢失'}), 404

    # 安全地获取文件名
    filename = os.path.basename(report.file_path)
    directory = os.path.dirname(report.file_path)

    return send_from_directory(directory, filename, as_attachment=True)

@app.route('/api/delete_report/<int:report_id>', methods=['DELETE'])
@jwt_required()
def delete_report(report_id):
    """删除报告"""
    current_user_id = get_jwt_identity()
    report = Report.query.filter_by(id=report_id, user_id=current_user_id).first()

    if not report:
        return jsonify({'error': '报告不存在'}), 404

    try:
        # 删除文件
        if report.file_path and os.path.exists(report.file_path):
            os.remove(report.file_path)

        # 删除数据库记录
        db.session.delete(report)
        db.session.commit()

        return jsonify({'success': True, 'message': '报告删除成功'})
    except Exception as e:
        return jsonify({'error': f'删除失败: {str(e)}'}), 500


@app.route('/api/alerts')
@jwt_required()
def get_alerts():
    """获取告警信息"""
    current_user_id = get_jwt_identity()
    page = request.args.get('page', 1, type=int)
    per_page = request.args.get('per_page', 10, type=int)

    alerts = SecurityAlert.query.order_by(
        SecurityAlert.detected_at.desc()
    ).paginate(page=page, per_page=per_page, error_out=False)

    results = []
    for alert in alerts.items:
        results.append({
            'id': alert.id,
            'alert_type': alert.alert_type,
            'alert_level': alert.alert_level,
            'description': alert.description,
            'detected_at': alert.detected_at.strftime('%Y-%m-%d %H:%M:%S'),
            'source_ip': alert.source_ip,
            'target_ip': alert.target_ip,
            'is_resolved': alert.is_resolved
        })

    return jsonify({
        'items': results,
        'total': alerts.total,
        'pages': alerts.pages,
        'current_page': alerts.page
    })


@app.route('/api/resolve_alert/<int:alert_id>', methods=['POST'])
@jwt_required()
def resolve_alert(alert_id):
    """解决告警"""
    current_user_id = get_jwt_identity()
    current_user = User.query.get(current_user_id)

    if current_user.role != 'admin':
        return jsonify({'success': False, 'error': '只有管理员可以解决告警'}), 403

    alert = SecurityAlert.query.get(alert_id)
    if not alert:
        return jsonify({'success': False, 'error': '告警不存在'}), 404

    alert.is_resolved = True
    alert.resolved_at = datetime.utcnow()
    alert.resolved_by = current_user_id
    db.session.commit()

    # 返回更新后的告警信息
    return jsonify({
        'success': True,
        'message': '告警已标记为已处理',
        'alert': {
            'id': alert.id,
            'is_resolved': alert.is_resolved,
            'resolved_at': alert.resolved_at.strftime('%Y-%m-%d %H:%M:%S') if alert.resolved_at else None,
            'detected_at': alert.detected_at.strftime('%Y-%m-%d %H:%M:%S'),
            'alert_type': alert.alert_type,
            'alert_level': alert.alert_level,
            'description': alert.description,
            'target_ip': alert.target_ip
        }
    })


@app.route('/api/delete_alert/<int:alert_id>', methods=['DELETE'])
@jwt_required()
@admin_required
def delete_alert(alert_id):
    """删除告警"""
    try:
        alert = SecurityAlert.query.get(alert_id)
        if not alert:
            return jsonify({'success': False, 'error': '告警不存在'}), 404

        db.session.delete(alert)
        db.session.commit()

        return jsonify({
            'success': True,
            'message': '告警已成功删除',
            'alert_id': alert_id
        })
    except Exception as e:
        db.session.rollback()
        return jsonify({
            'success': False,
            'error': f'删除告警失败: {str(e)}'
        }), 500


@app.route('/api/get_unresolved_alerts')
@jwt_required()
def get_unresolved_alerts():
    """获取未处理的告警"""
    try:
        alerts = SecurityAlert.query.filter_by(is_resolved=False).order_by(
            SecurityAlert.detected_at.desc()
        ).limit(10).all()

        results = []
        for alert in alerts:
            results.append({
                'id': alert.id,
                'alert_type': alert.alert_type,
                'alert_level': alert.alert_level,
                'description': alert.description,
                'detected_at': alert.detected_at.strftime('%Y-%m-%d %H:%M:%S'),  # 24小时制
                'source_ip': alert.source_ip,
                'target_ip': alert.target_ip,
                'is_resolved': alert.is_resolved
            })

        return jsonify({
            'success': True,
            'alerts': results
        })
    except Exception as e:
        return jsonify({
            'success': False,
            'error': f'获取告警失败: {str(e)}'
        }), 500

if __name__ == '__main__':
    # 确保上传目录存在
    if not os.path.exists('reports'):
        os.makedirs('reports')

    # 初始化数据库
    initialize_database()

    app.run(debug=True, host='0.0.0.0', port=5000)