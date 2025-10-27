"""
Simple routing server for E2EE chat assignment.
Run: python server.py
"""

import socket
import threading
import json

HOST = '127.0.0.1'
PORT = 6000

clients = {}      # username -> connection
public_keys = {}  # username -> public_key
lock = threading.Lock()


def handle_client(conn, addr):
    try:
        with conn:
            while True:
                data = conn.recv(65536)
                if not data:
                    break

                try:
                    msg = json.loads(data.decode())
                except Exception as e:
                    print("Invalid message from", addr, e)
                    continue

                mtype = msg.get("type")

                if mtype == "register":
                    username = msg["from"]
                    with lock:
                        clients[username] = conn
                        public_keys[username] = msg["public_key"]
                    print(f"[REGISTER] {username} registered from {addr}")

                elif mtype in ("session", "message"):
                    print(f"[INCOMING - {mtype}] from {msg.get('from')} to {msg.get('to')}: (encrypted) {msg.get('payload')}")
                    recipient = msg.get("to")
                    with lock:
                        rconn = clients.get(recipient)

                    if rconn:
                        try:
                            rconn.sendall(json.dumps(msg).encode())
                            print(f"[FORWARDED] to {recipient}")
                        except Exception as e:
                            print("Forward error:", e)
                    else:
                        print(f"[WARN] Recipient {recipient} not connected.")
                else:
                    print("Unknown message type:", mtype)

    except Exception as e:
        print("Connection handler error:", e)


def main():
    print(f"Server listening on {HOST}:{PORT}")
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    # This line can be removed if you get an AttributeError on Windows
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((HOST, PORT))
    s.listen()

    try:
        while True:
            conn, addr = s.accept()
            threading.Thread(target=handle_client, args=(conn, addr), daemon=True).start()
    finally:
        s.close()


if __name__ == "__main__":
    main()
