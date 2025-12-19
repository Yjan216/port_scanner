from flask import Blueprint, request, jsonify, current_app, make_response, render_template
from flask_jwt_extended import (
    create_access_token, jwt_required, get_jwt_identity,
    get_jwt, unset_jwt_cookies
)
from models import User, db
from werkzeug.security import check_password_hash
from datetime import datetime

auth_bp = Blueprint('auth', __name__)


@auth_bp.route('/api/login', methods=['POST'])
def login():
    """登录接口 - 不需要JWT认证"""
    data = request.get_json()
    if not data:
        return jsonify({'error': '请求数据格式错误'}), 400

    email = data.get('email')
    password = data.get('password')

    if not email or not password:
        return jsonify({'error': '邮箱和密码不能为空'}), 400

    user = User.query.filter_by(email=email).first()

    if user and check_password_hash(user.password_hash, password):
        # 更新最后登录时间
        user.last_login = datetime.utcnow()
        db.session.commit()

        # 创建访问令牌 (设置较短有效期)
        access_token = create_access_token(
            identity=user.id,
            expires_delta=current_app.config.get('JWT_ACCESS_TOKEN_EXPIRES')
        )

        # 创建响应
        response = make_response(jsonify({
            'message': '登录成功',
            'user': {
                'id': user.id,
                'email': user.email,
                'role': user.role
            },
            'access_token': access_token  # 也返回token供API使用
        }), 200)

        # 设置HTTP-only cookie
        response.set_cookie(
            'access_token_cookie',
            access_token,
            httponly=True,
            secure=False,  # 开发环境设为False，生产环境设为True
            samesite='Lax',
            max_age=3600  # 1小时
        )

        return response

    return jsonify({'error': '邮箱或密码错误'}), 401


@auth_bp.route('/api/logout', methods=['POST'])
def logout():
    """登出接口 - 需要JWT认证"""
    response = jsonify({'message': '登出成功'})
    unset_jwt_cookies(response)
    return response, 200

@auth_bp.route('/api/protected', methods=['GET'])
@jwt_required()
def protected():
    """测试保护路由"""
    current_user_id = get_jwt_identity()
    user = User.query.get(current_user_id)

    return jsonify({
        'message': '受保护的路由访问成功',
        'user': {
            'id': user.id,
            'email': user.email,
            'role': user.role
        }
    }), 200