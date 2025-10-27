"""
Client for E2EE chat assignment.
Usage:
  Terminal 1 (Bob):   python client.py --name Bob
  Terminal 2 (Alice): python client.py --name Alice --peer Bob

Each client:
- Registers public key at the server
- Exchanges AES session key using RSA
- Sends and receives AES-encrypted messages

Dependencies: pip install cryptography
"""

import socket
import threading
import argparse
import json
import os
import base64
import secrets
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

SERVER_HOST = "127.0.0.1"
SERVER_PORT = 6000


def save_pem(name, priv_key):
    priv_pem = priv_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_pem = priv_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    with open(f"{name}_private.pem", "wb") as f:
        f.write(priv_pem)
    with open(f"{name}_public.pem", "wb") as f:
        f.write(pub_pem)


def load_or_create_rsa(name):
    priv_file = f"{name}_private.pem"
    if os.path.exists(priv_file):
        with open(priv_file, "rb") as f:
            return serialization.load_pem_private_key(f.read(), password=None)
    else:
        priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        save_pem(name, priv)
        return priv


def rsa_encrypt(pub_pem_bytes, plaintext):
    pub = serialization.load_pem_public_key(pub_pem_bytes)
    return pub.encrypt(
        plaintext,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )


def rsa_decrypt(priv, ciphertext):
    return priv.decrypt(
        ciphertext,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )


def aes_encrypt(aes_key, plaintext):
    aesgcm = AESGCM(aes_key)
    nonce = secrets.token_bytes(12)
    ciphertext = aesgcm.encrypt(nonce, plaintext.encode(), None)
    return base64.b64encode(nonce + ciphertext).decode()


def aes_decrypt(aes_key, blob_b64):
    aesgcm = AESGCM(aes_key)
    blob = base64.b64decode(blob_b64)
    nonce, ct = blob[:12], blob[12:]
    return aesgcm.decrypt(nonce, ct, None).decode()


def save_message_log(name, entry):
    fn = f"{name}_messages.json"
    data = []
    if os.path.exists(fn):
        with open(fn, "r") as f:
            data = json.load(f)
    data.append(entry)
    with open(fn, "w") as f:
        json.dump(data, f, indent=2)


class Client:
    def __init__(self, name, peer=None):
        self.name = name
        self.peer = peer
        self.priv = load_or_create_rsa(name)
        with open(f"{name}_public.pem", "rb") as f:
            self.pub_pem = f.read()
        self.aes_key = None
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.connect((SERVER_HOST, SERVER_PORT))
        reg = {"type": "register", "from": self.name, "public_key": self.pub_pem.decode()}
        self.sock.sendall(json.dumps(reg).encode())
        threading.Thread(target=self.listen_thread, daemon=True).start()

    def listen_thread(self):
        while True:
            data = self.sock.recv(65536)
            if not data:
                break
            msg = json.loads(data.decode())
            mtype = msg.get("type")
            if mtype == "session":
                enc_b64 = msg["payload"]
                enc = base64.b64decode(enc_b64)
                aes_key = rsa_decrypt(self.priv, enc)
                self.aes_key = aes_key
                print("\n[SESSION KEY RECEIVED]")
                print("(encrypted):", enc_b64)
                print("(decrypted AES key hex):", aes_key.hex())
                save_message_log(self.name, {"type": "session", "from": msg["from"], "payload_encrypted": enc_b64, "payload_plain_hex": aes_key.hex()})
            elif mtype == "message":
                enc_b64 = msg["payload"]
                print("\n[RECEIVED MESSAGE - ciphertext]:", enc_b64)
                if self.aes_key:
                    pt = aes_decrypt(self.aes_key, enc_b64)
                    print("[DECRYPTED MESSAGE]:", pt)
                    save_message_log(self.name, {"type": "message", "from": msg["from"], "payload_encrypted": enc_b64, "payload_plaintext": pt})
                else:
                    print("[WARN] No AES session key yet.")

    def send_session_key(self):
        if not self.peer:
            print("No peer specified.")
            return
        peer_pub_file = f"{self.peer}_public.pem"
        if not os.path.exists(peer_pub_file):
            print(f"Peer public key {peer_pub_file} not found.")
            return
        with open(peer_pub_file, "rb") as f:
            peer_pub = f.read()
        aes_key = secrets.token_bytes(32)
        enc = rsa_encrypt(peer_pub, aes_key)
        enc_b64 = base64.b64encode(enc).decode()
        msg = {"type": "session", "from": self.name, "to": self.peer, "payload": enc_b64}
        self.sock.sendall(json.dumps(msg).encode())
        self.aes_key = aes_key
        print("[SESSION KEY SENT to", self.peer, "]")
        save_message_log(self.name, {"type": "session_sent", "to": self.peer, "payload_encrypted": enc_b64, "payload_plain_hex": aes_key.hex()})

    def send_message(self, plaintext):
        if not self.aes_key:
            print("No AES session key yet. Use /session first.")
            return
        enc_b64 = aes_encrypt(self.aes_key, plaintext)
        msg = {"type": "message", "from": self.name, "to": self.peer, "payload": enc_b64}
        self.sock.sendall(json.dumps(msg).encode())
        print("[SENT ENCRYPTED MESSAGE]:", plaintext)
        save_message_log(self.name, {"type": "message_sent", "to": self.peer, "payload_encrypted": enc_b64, "payload_plaintext": plaintext})


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--name", required=True, help="Your username (Alice/Bob)")
    parser.add_argument("--peer", help="Peer username")
    args = parser.parse_args()

    client = Client(args.name, args.peer)
    print(f"Client started as {args.name}. Peer: {args.peer}")
    print("Commands:\n  /session -> send AES session key\n  /quit -> exit\n  [text] -> send encrypted message\n")

    try:
        while True:
            line = input("> ")
            if line.strip() == "/session":
                client.send_session_key()
            elif line.strip() == "/quit":
                break
            elif line.strip():
                client.send_message(line)
    except KeyboardInterrupt:
        pass

    print("Exiting...")
    client.sock.close()
