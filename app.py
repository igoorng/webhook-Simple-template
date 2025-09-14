from flask import Flask, request, render_template, redirect, url_for, flash, session, jsonify
from werkzeug.security import generate_password_hash, check_password_hash
from datetime import datetime
import hmac
import hashlib
import json
import os
from pathlib import Path

app = Flask(__name__)
app.secret_key = '65597'

# 默认管理员账号
ADMIN_USERNAME = 'admin'
ADMIN_PASSWORD_HASH = generate_password_hash('admin123')

# 文件存储配置
DATA_DIR = Path('webhook_data')
MESSAGES_FILE = DATA_DIR / 'messages.json'
SETTINGS_FILE = DATA_DIR / 'settings.json'

# 确保数据目录存在
DATA_DIR.mkdir(exist_ok=True)

# 默认设置
DEFAULT_SETTINGS = {
    'secret': '',
    'enabled': True,
    'event_filter': ''
}

def load_messages():
    """从文件加载消息"""
    try:
        if MESSAGES_FILE.exists():
            with open(MESSAGES_FILE, 'r', encoding='utf-8') as f:
                return json.load(f)
    except Exception as e:
        print(f"加载消息失败: {e}")
    return []

def save_messages(messages):
    """保存消息到文件"""
    try:
        with open(MESSAGES_FILE, 'w', encoding='utf-8') as f:
            json.dump(messages, f, ensure_ascii=False, indent=2)
        return True
    except Exception as e:
        print(f"保存消息失败: {e}")
        return False

def load_settings():
    """从文件加载设置"""
    try:
        if SETTINGS_FILE.exists():
            with open(SETTINGS_FILE, 'r', encoding='utf-8') as f:
                settings = json.load(f)
                # 确保所有必需的键都存在
                for key, value in DEFAULT_SETTINGS.items():
                    if key not in settings:
                        settings[key] = value
                return settings
    except Exception as e:
        print(f"加载设置失败: {e}")
    return DEFAULT_SETTINGS.copy()

def save_settings(settings):
    """保存设置到文件"""
    try:
        with open(SETTINGS_FILE, 'w', encoding='utf-8') as f:
            json.dump(settings, f, ensure_ascii=False, indent=2)
        return True
    except Exception as e:
        print(f"保存设置失败: {e}")
        return False

# 加载数据
webhook_messages = load_messages()
webhook_settings = load_settings()

def verify_webhook_signature(payload, signature, secret):
    """验证Webhook签名"""
    if not signature:
        return False
    
    expected_signature = hmac.new(
        secret.encode('utf-8'), 
        payload, 
        hashlib.sha256
    ).hexdigest()
    
    # 支持GitHub风格的签名格式 sha256=xxxxx
    if signature.startswith('sha256='):
        signature = signature[7:]
    
    return hmac.compare_digest(expected_signature, signature)

@app.route('/')
def index():
    """首页重定向到登录页面"""
    if 'logged_in' in session:
        return redirect(url_for('dashboard'))
    return redirect(url_for('login'))

@app.route('/login', methods=['GET', 'POST'])
def login():
    """登录页面"""
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        
        if username == ADMIN_USERNAME and check_password_hash(ADMIN_PASSWORD_HASH, password):
            session['logged_in'] = True
            session['username'] = username
            flash('登录成功！', 'success')
            return redirect(url_for('dashboard'))
        else:
            flash('用户名或密码错误！', 'error')
    
    return render_template('login.html')

@app.route('/logout')
def logout():
    """登出"""
    session.clear()
    flash('已成功登出！', 'info')
    return redirect(url_for('login'))

@app.route('/dashboard')
def dashboard():
    """消息dashboard"""
    if 'logged_in' not in session:
        return redirect(url_for('login'))
    
    return render_template('dashboard.html', 
                         messages=webhook_messages, 
                         message_count=len(webhook_messages))

@app.route('/settings', methods=['GET', 'POST'])
def settings():
    """设置页面"""
    if 'logged_in' not in session:
        return redirect(url_for('login'))
    
    if request.method == 'POST':
        webhook_settings['secret'] = request.form.get('secret', '')
        webhook_settings['enabled'] = 'enabled' in request.form
        webhook_settings['event_filter'] = request.form.get('event_filter', '')
        
        # 保存设置到文件
        if save_settings(webhook_settings):
            flash('设置已保存！', 'success')
        else:
            flash('保存设置失败！', 'error')
    
    return render_template('settings.html', settings=webhook_settings)

@app.route('/webhook', methods=['POST'])
def webhook_endpoint():
    """Webhook接收端点"""
    if not webhook_settings['enabled']:
        return jsonify({'error': 'Webhook disabled'}), 403
    
    # 获取原始数据
    payload = request.get_data()
    signature = request.headers.get('X-Hub-Signature-256') or request.headers.get('X-Signature')
    
    # 验证签名（如果设置了secret）
    if webhook_settings['secret']:
        if not verify_webhook_signature(payload, signature, webhook_settings['secret']):
            return jsonify({'error': 'Invalid signature'}), 401
    
    try:
        # 解析JSON数据
        data = request.get_json() or {}
        
        # 事件过滤（如果设置了过滤器）
        if webhook_settings['event_filter']:
            event_type = data.get('event', '') or request.headers.get('X-Event-Type', '')
            if webhook_settings['event_filter'] not in event_type:
                return jsonify({'message': 'Event filtered'}), 200
        
        # 保存消息（只保存data数据，不保存请求头）
        message = {
            'id': len(webhook_messages) + 1,
            'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
            'data': data,
            'source_ip': request.remote_addr
        }
        
        webhook_messages.insert(0, message)  # 最新消息在前
        
        # 限制消息数量（保留最近1000条）
        if len(webhook_messages) > 1000:
            webhook_messages.pop()
        
        # 保存到文件
        save_messages(webhook_messages)
        
        return jsonify({'message': 'Webhook received successfully', 'id': message['id']}), 200
        
    except Exception as e:
        error_message = {
            'id': len(webhook_messages) + 1,
            'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
            'error': str(e),
            'data': payload.decode('utf-8', errors='ignore'),
            'source_ip': request.remote_addr
        }
        webhook_messages.insert(0, error_message)
        
        # 保存到文件
        save_messages(webhook_messages)
        
        return jsonify({'error': 'Failed to process webhook', 'details': str(e)}), 400

@app.route('/api/messages')
def api_messages():
    """API接口获取消息（AJAX用）"""
    if 'logged_in' not in session:
        return jsonify({'error': 'Unauthorized'}), 401
    
    return jsonify({'messages': webhook_messages[:50]})  # 返回最近50条

@app.route('/api/clear_messages', methods=['POST'])
def clear_messages():
    """清空消息"""
    if 'logged_in' not in session:
        return jsonify({'error': 'Unauthorized'}), 401
    
    global webhook_messages
    webhook_messages = []
    
    # 保存到文件
    if save_messages(webhook_messages):
        return jsonify({'message': 'Messages cleared'})
    else:
        return jsonify({'error': 'Failed to clear messages'}), 500

if __name__ == '__main__':
    # 创建templates目录
    if not os.path.exists('templates'):
        os.makedirs('templates')
    
    print("Webhook服务启动中...")
    print(f"管理员账号: {ADMIN_USERNAME}")
    print("管理员密码: admin123")
    print("Webhook端点: http://localhost:5000/webhook")
    print("管理界面: http://localhost:5000")
    
    app.run(debug=True, host='0.0.0.0', port=5000)