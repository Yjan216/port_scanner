from functools import wraps
from flask import abort, jsonify, request
from flask_jwt_extended import get_jwt_identity
from models import User


def role_required(role):
    """角色权限装饰器"""

    def decorator(f):
        @wraps(f)
        def decorated_function(*args, **kwargs):
            current_user_id = get_jwt_identity()
            user = User.query.get(current_user_id)

            if not user:
                abort(401, description="用户未认证")

            if user.role != role:
                if request.is_json:
                    return jsonify({
                        'success': False,
                        'error': '权限不足，需要管理员权限'
                    }), 403
                abort(403, description="权限不足")

            return f(*args, **kwargs)

        return decorated_function

    return decorator


# 用户管理API
def admin_required(f):
    """管理员权限装饰器"""

    @wraps(f)
    def decorated_function(*args, **kwargs):
        current_user_id = get_jwt_identity()
        user = User.query.get(current_user_id)

        if not user or user.role != 'admin':
            if request.path.startswith('/api/'):
                return jsonify({
                    'success': False,
                    'error': '权限不足，需要管理员权限'
                }), 403
        return f(*args, **kwargs)

    return decorated_function
