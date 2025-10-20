
import socket
import threading
import base64
import os
import json
import time
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend

def generate_rsa_keypair():
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_key = private_key.public_key()
    return private_key, public_key

def public_key_to_pem_b64(public_key):
    pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return base64.b64encode(pem).decode('utf-8')

def pem_b64_to_public_key(pem_b64):
    pem_bytes = base64.b64decode(pem_b64)
    return serialization.load_pem_public_key(pem_bytes, backend=default_backend())

def generate_session_key():
    return os.urandom(32)

def pad_pkcs7(data):
    pad_len = 16 - (len(data) % 16)
    return data + bytes([pad_len] * pad_len)

def unpad_pkcs7(padded_data):
    if not padded_data:
        return b''
    pad_len = padded_data[-1]
    if pad_len < 1 or pad_len > 16:
        raise ValueError("Invalid padding")
    return padded_data[:-pad_len]

def encrypt_aes(plaintext, key):
    iv = os.urandom(16)
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    encryptor = cipher.encryptor()
    padded = pad_pkcs7(plaintext.encode('utf-8'))
    ct = encryptor.update(padded) + encryptor.finalize()
    iv_b64 = base64.b64encode(iv).decode('utf-8')
    ct_b64 = base64.b64encode(ct).decode('utf-8')
    return iv_b64, ct_b64

def decrypt_aes(iv_b64, ct_b64, key):
    iv = base64.b64decode(iv_b64)
    ct = base64.b64decode(ct_b64)
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    decryptor = cipher.decryptor()
    padded_plain = decryptor.update(ct) + decryptor.finalize()
    plain_bytes = unpad_pkcs7(padded_plain)
    return plain_bytes.decode('utf-8')

def encrypt_session_key(key_bytes, public_key):
    encrypted = public_key.encrypt(
        key_bytes,
        padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
    )
    return base64.b64encode(encrypted).decode('utf-8')

def decrypt_session_key(enc_b64, private_key):
    encrypted = base64.b64decode(enc_b64)
    decrypted = private_key.decrypt(
        encrypted,
        padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
    )
    return decrypted

def append_to_messages(entry, filename='messages.json'):
    try:
        with open(filename, 'r') as f:
            messages = json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        messages = []
    messages.append(entry)
    with open(filename, 'w') as f:
        json.dump(messages, f, indent=4)

USERNAME = "alice"
TARGET = "bob"
private_key, public_key = generate_rsa_keypair()
pub_b64 = public_key_to_pem_b64(public_key)
session_key = None

sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
sock.connect(('localhost', 12345))
f_out = sock.makefile('w')
f_in = sock.makefile('r')

def send(line):
    f_out.write(line + '\n')
    f_out.flush()

def recv():
    return f_in.readline().strip()

send(f"REGISTER:{USERNAME}:{pub_b64}")
response = recv()
print(f"Registration response: {response}")

send(f"GET_PUBLIC:{TARGET}")
line = recv()
if line.startswith("PUBLIC:"):
    bob_pub_b64 = line.split(':', 1)[1]
    bob_public_key = pem_b64_to_public_key(bob_pub_b64)
    session_key = generate_session_key()
    enc_session = encrypt_session_key(session_key, bob_public_key)
    send(f"SESSION:{TARGET}:{enc_session}")
    print(f"Session key sent to {TARGET}")
else:
    print("Failed to get public key for Bob")
    exit(1)

session_keys = {TARGET: session_key}

def receive_loop():
    while True:
        try:
            line = recv()
            parts = line.split(':')
            if len(parts) >= 4 and parts[0] == "MSG_FROM":
                from_user = parts[1]
                iv_b64 = parts[2]
                ct_b64 = parts[3]
                key = session_keys.get(from_user)
                if key:
                    print(f"Received encrypted from {from_user}: {ct_b64}")
                    plain = decrypt_aes(iv_b64, ct_b64, key)
                    print(f"Decrypted: {plain}")
                    append_to_messages({
                        "type": "received",
                        "from": from_user,
                        "plaintext": plain,
                        "iv_b64": iv_b64,
                        "ciphertext_b64": ct_b64,
                        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S")
                    })
        except Exception as e:
            print(f"Receive error: {e}")
            break

threading.Thread(target=receive_loop, daemon=True).start()

print("Alice ready. Type messages (or 'quit'):")
while True:
    msg = input("Enter message: ").strip()
    if msg.lower() == 'quit':
        break
    if not msg:
        continue
    if session_key:
        iv_b64, ct_b64 = encrypt_aes(msg, session_key)
        send(f"MSG:{TARGET}:{iv_b64}:{ct_b64}")
        print(f"Sent encrypted to {TARGET}: {ct_b64}")
        append_to_messages({
            "type": "sent",
            "to": TARGET,
            "plaintext": msg,
            "iv_b64": iv_b64,
            "ciphertext_b64": ct_b64,
            "timestamp": time.strftime("%Y-%m-%d %H:%M:%S")
        })
    else:
        print("No session key")

sock.close()