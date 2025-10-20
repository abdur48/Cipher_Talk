
import socket
import threading
import base64
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.backends import default_backend

public_keys = {}
connected_clients = {}
sock_to_user = {}

def pem_b64_to_public_key(pem_b64):
    pem_bytes = base64.b64decode(pem_b64)
    return serialization.load_pem_public_key(pem_bytes, backend=default_backend())

def public_key_to_pem_b64(public_key):
    pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return base64.b64encode(pem).decode('utf-8')

server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
server_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
server_sock.bind(('localhost', 12345))
server_sock.listen(5)
print("Server listening on localhost:12345...")

def handle_client(client_sock, addr):
    print(f"New connection from {addr}")
    f_in = client_sock.makefile('r')
    
    while True:
        line = f_in.readline().strip()
        if not line:
            break
        
        parts = line.split(':')
        cmd = parts[0]
        
        if cmd == "REGISTER" and len(parts) == 3:
            username = parts[1]
            pub_b64 = parts[2]
            try:
                public_keys[username] = pem_b64_to_public_key(pub_b64)
                connected_clients[username] = client_sock
                sock_to_user[client_sock] = username
                print(f"Registered {username}")
                client_sock.send(b"OK\n")
            except Exception as e:
                print(f"Error registering {username}: {e}")
                client_sock.send(b"ERROR\n")
                
        elif cmd == "GET_PUBLIC" and len(parts) == 2:
            target = parts[1]
            if target in public_keys:
                pub_b64 = public_key_to_pem_b64(public_keys[target])
                client_sock.send(f"PUBLIC:{pub_b64}\n".encode())
                print(f"Sent {target}'s public key")
            else:
                client_sock.send(b"NOPUBLIC\n")
                
        elif cmd == "SESSION" and len(parts) == 3:
            target = parts[1]
            enc_b64 = parts[2]
            sender = sock_to_user.get(client_sock)
            if sender and target in connected_clients:
                target_sock = connected_clients[target]
                msg = f"SESSION_FROM:{sender}:{enc_b64}\n"
                target_sock.send(msg.encode())
                print(f"Forwarded session from {sender} to {target}")
                
        elif cmd == "MSG" and len(parts) == 4:
            target = parts[1]
            iv_b64 = parts[2]
            ct_b64 = parts[3]
            sender = sock_to_user.get(client_sock)
            if sender:
                print(f"Server logged message from {sender} to {target}: {ct_b64[:50]}...")
                if target in connected_clients:
                    target_sock = connected_clients[target]
                    msg = f"MSG_FROM:{sender}:{iv_b64}:{ct_b64}\n"
                    target_sock.send(msg.encode())
                    print(f"Forwarded message from {sender} to {target}")
    
    client_sock.close()
    print(f"Connection closed from {addr}")

while True:
    sock, addr = server_sock.accept()
    client_thread = threading.Thread(target=handle_client, args=(sock, addr))
    client_thread.daemon = True
    client_thread.start()