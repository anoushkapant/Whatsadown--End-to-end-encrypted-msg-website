import requests
import socketio
import sqlite3
import threading
from datetime import datetime, timedelta
import json
import pyotp
import secrets
from crypto_utils import *

# Local DB for conversations, unreads, verified contacts
local_conn = sqlite3.connect('client.db')
local_cursor = local_conn.cursor()
local_cursor.execute('''
CREATE TABLE IF NOT EXISTS conversations (
    contact TEXT,
    message TEXT,
    timestamp TEXT,
    is_sent INTEGER,
    status TEXT,
    ttl INTEGER,
    nonce TEXT UNIQUE
)
''')
local_cursor.execute('CREATE TABLE IF NOT EXISTS verified_contacts (contact TEXT, fingerprint TEXT)')
local_cursor.execute('CREATE TABLE IF NOT EXISTS session_keys (contact TEXT, key BLOB)')
local_cursor.execute('CREATE TABLE IF NOT EXISTS seen_nonces (nonce TEXT UNIQUE)')
local_conn.commit()

# Globals
username = None
private_key = None
sio = socketio.Client()
server_url = 'https://localhost:5000'  # Change to your server
sessions = {}  # contact: session_key
unread_counts = {}  # contact: count

def login():
    global username, private_key
    username = input("Username: ")
    password = input("Password: ")
    otp_secret = pyotp.random_base32() if input("New user? (y/n): ") == 'y' else input("OTP Secret: ")
    otp = pyotp.TOTP(otp_secret).now()
    print(f"OTP: {otp}")
    response = requests.post(f'{server_url}/login', json={'username': username, 'password': password, 'otp': otp}, verify=False)
    if response.status_code == 200:
        # Load or generate identity key
        private_key = load_private_key(username)
        if not private_key:
            private_key, public_key = generate_identity_keypair()
            store_private_key(username, private_key)
            pub_bytes = serialize_public_key(public_key)
            requests.post(f'{server_url}/upload_public_key', json={'username': username, 'public_key': base64.b64encode(pub_bytes).decode()}, verify=False)
        connect_socket(response.json()['token'])
    else:
        print("Login failed")

def connect_socket(token):
    sio.connect(f'{server_url}?token={token}&username={username}', transports=['websocket'], socketio_path='/socket.io')

@sio.on('message')
def on_message(data):
    sender = data['sender']
    ciphertext = data['ciphertext']
    ad_dict = json.loads(data['ad'])  # e.g., {'sender': sender, 'receiver': username, 'counter': 1, 'ttl': data['ttl']}
    ad = json.dumps(ad_dict).encode()
    nonce = ad_dict['nonce']
    
    # Check replay
    local_cursor.execute('SELECT * FROM seen_nonces WHERE nonce = ?', (nonce,))
    if local_cursor.fetchone():
        return  # Ignore replay
    
    if sender not in sessions:
        establish_session(sender)
    
    session_key = sessions[sender]
    try:
        plaintext = decrypt_message(session_key, ciphertext, ad)
        print(f"Message from {sender}: {plaintext}")
        local_cursor.execute('INSERT INTO conversations VALUES (?, ?, ?, 0, "Delivered", ?, ?)',
                             (sender, plaintext, datetime.now().isoformat(), ad_dict['ttl'], nonce))
        local_cursor.execute('INSERT INTO seen_nonces VALUES (?)', (nonce,))
        local_conn.commit()
        unread_counts[sender] = unread_counts.get(sender, 0) + 1
        # Send E2EE ack for Delivered (Option B)
        ack_ad = json.dumps({'type': 'ack', 'message_id': nonce}).encode()
        ack_cipher = encrypt_message(session_key, "ACK", ack_ad)
        sio.emit('send_message', {'sender': username, 'receiver': sender, 'ciphertext': ack_cipher, 'ad': ack_ad.decode(), 'ttl': 0, 'nonce': secrets.token_hex(16)})
    except Exception as e:
        print("Decryption failed")

@sio.on('delivery_status')
def on_status(data):
    print(f"Message {data['message_id']}: {data['status']}")

@sio.on('friend_request')
def on_friend_request(data):
    print(f"Friend request from {data['sender']}")
    # Handle accept/decline in UI loop

def establish_session(contact):
    # Fetch peer public key
    response = requests.get(f'{server_url}/get_public_key/{contact}', verify=False)
    peer_pub_bytes = base64.b64decode(response.json()['public_key'])
    peer_pub = deserialize_public_key(peer_pub_bytes)
    
    # Check key change
    local_cursor.execute('SELECT fingerprint FROM verified_contacts WHERE contact = ?', (contact,))
    stored_fp = local_cursor.fetchone()
    new_fp = generate_fingerprint(peer_pub)
    if stored_fp and stored_fp[0] != new_fp:
        print(f"Warning: {contact}'s key changed! Old FP: {stored_fp[0]}, New: {new_fp}. Block until re-verified?")
        if input("Continue? (y/n): ") != 'y':
            return
    
    # ECDH exchange (simplified: assume signed exchange)
    my_ephem_priv, my_ephem_pub = generate_ecdh_keypair()
    exchange_data = serialize_public_key(my_ephem_pub)
    signature = sign_data(private_key, exchange_data)
    # Send to server or via message (here, assume via initial message)
    # For simplicity, derive directly (in real, exchange ephem keys signed)
    # Peer would do same
    shared_secret = derive_shared_secret(my_ephem_priv, peer_pub)  # Use identity pub for simplicity; better use ephem
    sessions[contact] = shared_secret
    
    # Store if verified
    if input(f"Verify {contact}'s FP {new_fp}? (y/n): ") == 'y':
        local_cursor.execute('INSERT OR REPLACE INTO verified_contacts VALUES (?, ?)', (contact, new_fp))
        local_conn.commit()

def send_message(contact, plaintext, ttl=0):
    if contact not in sessions:
        establish_session(contact)
    session_key = sessions[contact]
    nonce = secrets.token_hex(16)
    counter = len([m for m in get_conversation(contact) if m['is_sent']]) + 1  # Simple counter
    ad_dict = {'sender': username, 'receiver': contact, 'counter': counter, 'ttl': ttl, 'nonce': nonce}
    ad = json.dumps(ad_dict).encode()
    ciphertext = encrypt_message(session_key, plaintext, ad)
    sio.emit('send_message', {'sender': username, 'receiver': contact, 'ciphertext': ciphertext, 'ad': json.dumps(ad_dict), 'ttl': ttl, 'nonce': nonce})
    local_cursor.execute('INSERT INTO conversations VALUES (?, ?, ?, 1, "Sent", ?, ?)',
                         (contact, plaintext, datetime.now().isoformat(), ttl, nonce))
    local_conn.commit()

def get_conversation(contact):
    local_cursor.execute('SELECT * FROM conversations WHERE contact = ? ORDER BY timestamp DESC LIMIT 50', (contact,))  # Paging
    return [{'message': row[1], 'timestamp': row[2], 'is_sent': row[3], 'status': row[4]} for row in local_cursor.fetchall()]

def show_conversation_list():
    local_cursor.execute('SELECT contact, COUNT(*) FROM conversations WHERE status != "Read" GROUP BY contact')
    unread = {row[0]: row[1] for row in local_cursor.fetchall()}
    print("Conversations:")
    for contact in set([row[0] for row in local_cursor.execute('SELECT DISTINCT contact FROM conversations')]):
        print(f"{contact} (Unread: {unread.get(contact, 0)})")

def cleanup_expired():
    while True:
        now = datetime.now()
        local_cursor.execute('DELETE FROM conversations WHERE ttl > 0 AND timestamp < ?', ((now - timedelta(seconds=1)).isoformat(),))
        local_conn.commit()
        threading.Event().wait(60)

threading.Thread(target=cleanup_expired, daemon=True).start()

# Main CLI loop
if __name__ == '__main__':
    login()
    while True:
        cmd = input("> ")
        if cmd == 'list':
            show_conversation_list()
        elif cmd.startswith('chat '):
            contact = cmd.split()[1]
            for msg in get_conversation(contact):
                print(f"[{msg['timestamp']}] {'You' if msg['is_sent'] else contact}: {msg['message']} ({msg['status']})")
            while (msg := input(f"To {contact}: ")) != '/exit':
                ttl = int(input("TTL seconds (0 for none): "))
                send_message(contact, msg, ttl)
        elif cmd.startswith('request '):
            contact = cmd.split()[1]
            requests.post(f'{server_url}/send_friend_request', json={'sender': username, 'receiver': contact}, verify=False)
        # Add more commands for logout, block, etc.