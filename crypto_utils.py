import os
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, ec
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidSignature
import base64
import json
import keyring  # For secure local storage
import secrets

# Generate long-term identity keypair (Ed25519 for signing)
def generate_identity_keypair():
    private_key = ed25519.Ed25519PrivateKey.generate()
    public_key = private_key.public_key()
    return private_key, public_key

# Serialize public key to bytes
def serialize_public_key(public_key):
    return public_key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )

# Deserialize public key
def deserialize_public_key(public_bytes):
    return serialization.load_der_public_key(public_bytes)

# Generate ephemeral ECDH keypair for session
def generate_ecdh_keypair():
    private_key = ec.generate_private_key(ec.SECP384R1())
    public_key = private_key.public_key()
    return private_key, public_key

# Derive shared secret via ECDH
def derive_shared_secret(private_key, peer_public_key):
    shared_key = private_key.exchange(ec.ECDH(), peer_public_key)
    # Derive session key using HKDF
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=b"e2ee_session"
    )
    return hkdf.derive(shared_key)

# Sign data with Ed25519
def sign_data(private_key, data):
    return private_key.sign(data)

# Verify signature
def verify_signature(public_key, signature, data):
    try:
        public_key.verify(signature, data)
        return True
    except InvalidSignature:
        return False

# Encrypt message with AES-GCM
def encrypt_message(session_key, plaintext, associated_data=b''):
    nonce = secrets.token_bytes(12)  # Secure RNG
    aead = AESGCM(session_key)
    ciphertext = aead.encrypt(nonce, plaintext.encode(), associated_data)
    return base64.b64encode(nonce + ciphertext).decode()

# Decrypt message
def decrypt_message(session_key, encrypted, associated_data=b''):
    data = base64.b64decode(encrypted)
    nonce, ciphertext = data[:12], data[12:]
    aead = AESGCM(session_key)
    return aead.decrypt(nonce, ciphertext, associated_data).decode()

# Hash password with Argon2
def hash_password(password, salt=None):
    from cryptography.hazmat.primitives.kdf.argon2 import Argon2
    if not salt:
        salt = secrets.token_bytes(16)
    kdf = Argon2(salt=salt, time_cost=2, memory_cost=1024*50, parallelism=8, hash_len=32)
    return kdf.derive(password.encode()), salt

# Generate fingerprint (safety number)
def generate_fingerprint(public_key):
    digest = hashes.Hash(hashes.SHA256())
    digest.update(serialize_public_key(public_key))
    return base64.b64encode(digest.finalize()).decode()[:16]  # Shortened for UI

# Secure local storage for private keys
def store_private_key(username, private_key):
    key_bytes = private_key.private_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption()
    )
    keyring.set_password("im_app", username, base64.b64encode(key_bytes).decode())

def load_private_key(username):
    key_str = keyring.get_password("im_app", username)
    if not key_str:
        return None
    key_bytes = base64.b64decode(key_str)
    return serialization.load_der_private_key(key_bytes, password=None)