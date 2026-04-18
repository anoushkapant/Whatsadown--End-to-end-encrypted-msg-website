from flask import Flask, request, jsonify
from flask_socketio import SocketIO, emit
import sqlite3
import threading
from datetime import datetime, timedelta
import os
from crypto_utils import deserialize_public_key, hash_password, verify_signature
import ssl

app = Flask(__name__)
socketio = SocketIO(app, cors_allowed_origins="*")

# DB Setup
conn = sqlite3.connect('server.db', check_same_thread=False)
cursor = conn.cursor()
cursor.execute('''
CREATE TABLE IF NOT EXISTS users (
    username TEXT PRIMARY KEY,
    password_hash BLOB,
    salt BLOB,
    public_key BLOB,
    otp_secret TEXT
)
''')
cursor.execute('''
CREATE TABLE IF NOT EXISTS friend_requests (
    sender TEXT,
    receiver TEXT,
    status TEXT DEFAULT 'pending'  # pending, accepted, declined
)
''')
cursor.execute('''
CREATE TABLE IF NOT EXISTS blocks (
    blocker TEXT,
    blocked TEXT
)
''')
cursor.execute('''
CREATE TABLE IF NOT EXISTS offline_messages (
    sender TEXT,
    receiver TEXT,
    ciphertext TEXT,
    associated_data TEXT,
    timestamp TEXT,
    ttl INTEGER,  # seconds
    nonce TEXT UNIQUE
)
''')
conn.commit()

# In-memory sessions and queues
online_users = {}  # sid: username
offline_queues = {}  # username: list of messages
lock = threading.Lock()

# Rate limiting (simple in-memory)
rate_limits = {}  # username: (count, last_time)

def cleanup_expired_messages():
    while True:
        with lock:
            now = datetime.now()
            cursor.execute('DELETE FROM offline_messages WHERE timestamp < ? AND ttl > 0',
                           ((now - timedelta(seconds=1)).isoformat(),))
            conn.commit()
        threading.Event().wait(60)  # Run every minute

threading.Thread(target=cleanup_expired_messages, daemon=True).start()

@app.route('/register', methods=['POST'])
def register():
    data = request.json
    username, password, otp_secret = data['username'], data['password'], data['otp_secret']
    with lock:
        if rate_limits.get(username, (0, datetime.min))[0] > 5 and (datetime.now() - rate_limits[username][1]) < timedelta(minutes=1):
            return jsonify({'error': 'Rate limit exceeded'}), 429
        rate_limits[username] = (rate_limits.get(username, (0, datetime.now()))[0] + 1, datetime.now())
    
    password_hash, salt = hash_password(password)
    cursor.execute('INSERT OR IGNORE INTO users (username, password_hash, salt, otp_secret) VALUES (?, ?, ?, ?)',
                   (username, password_hash, salt, otp_secret))
    conn.commit()
    return jsonify({'success': True})

@app.route('/login', methods=['POST'])
def login():
    data = request.json
    username, password, otp = data['username'], data['password'], data['otp']
    cursor.execute('SELECT password_hash, salt, otp_secret FROM users WHERE username = ?', (username,))
    row = cursor.fetchone()
    if row:
        stored_hash, salt, otp_secret = row
        computed_hash, _ = hash_password(password, salt)
        import pyotp
        totp = pyotp.TOTP(otp_secret)
        if computed_hash == stored_hash and totp.verify(otp):
            token = secrets.token_hex(32)  # Simple session token
            return jsonify({'token': token})
    return jsonify({'error': 'Invalid credentials'}), 401

@app.route('/upload_public_key', methods=['POST'])
def upload_public_key():
    data = request.json
    username, public_key_bytes = data['username'], base64.b64decode(data['public_key'])
    cursor.execute('UPDATE users SET public_key = ? WHERE username = ?', (public_key_bytes, username))
    conn.commit()
    return jsonify({'success': True})

@app.route('/get_public_key/<username>', methods=['GET'])
def get_public_key(username):
    cursor.execute('SELECT public_key FROM users WHERE username = ?', (username,))
    row = cursor.fetchone()
    if row:
        return jsonify({'public_key': base64.b64encode(row[0]).decode()})
    return jsonify({'error': 'User not found'}), 404

# Friend requests endpoints (similar for accept/decline/block)
@app.route('/send_friend_request', methods=['POST'])
def send_friend_request():
    data = request.json
    sender, receiver = data['sender'], data['receiver']
    cursor.execute('INSERT INTO friend_requests (sender, receiver) VALUES (?, ?)', (sender, receiver))
    conn.commit()
    if receiver in online_users:
        emit('friend_request', {'sender': sender}, to=online_users[receiver])
    return jsonify({'success': True})

# ... Add similar endpoints for accept, decline, block, etc.

@socketio.on('connect')
def handle_connect():
    token = request.args.get('token')  # Validate token in real impl
    username = request.args.get('username')  # Assume validated
    online_users[request.sid] = username
    # Deliver offline messages
    cursor.execute('SELECT * FROM offline_messages WHERE receiver = ?', (username,))
    messages = cursor.fetchall()
    for msg in messages:
        emit('message', {'sender': msg[0], 'ciphertext': msg[2], 'ad': msg[3], 'ttl': msg[5]})
    cursor.execute('DELETE FROM offline_messages WHERE receiver = ?', (username,))
    conn.commit()

@socketio.on('disconnect')
def handle_disconnect():
    del online_users[request.sid]

@socketio.on('send_message')
def handle_message(data):
    sender, receiver, ciphertext, ad, ttl, nonce = data['sender'], data['receiver'], data['ciphertext'], data['ad'], data['ttl'], data['nonce']
    # Check if friends and not blocked
    cursor.execute('SELECT status FROM friend_requests WHERE (sender=? AND receiver=?) OR (sender=? AND receiver=?)', (sender, receiver, receiver, sender))
    if cursor.fetchone()[0] != 'accepted':
        return
    cursor.execute('SELECT * FROM blocks WHERE blocker=? AND blocked=?', (receiver, sender))
    if cursor.fetchone():
        return
    
    timestamp = datetime.now().isoformat()
    if receiver in online_users:
        emit('message', {'sender': sender, 'ciphertext': ciphertext, 'ad': ad, 'ttl': ttl}, to=online_users[receiver])
        emit('delivery_status', {'status': 'Delivered', 'message_id': nonce}, to=request.sid)  # Option B: Wait for ack, but simplified
    else:
        cursor.execute('INSERT INTO offline_messages VALUES (?, ?, ?, ?, ?, ?, ?)',
                       (sender, receiver, ciphertext, ad, timestamp, ttl, nonce))
        conn.commit()
    emit('delivery_status', {'status': 'Sent', 'message_id': nonce}, to=request.sid)

# Run server with TLS
if __name__ == '__main__':
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain('cert.pem', 'key.pem')
    socketio.run(app, host='0.0.0.0', port=5000, ssl_context=context)