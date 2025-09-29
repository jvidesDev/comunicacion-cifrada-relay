# Servidor relay con validaciones criptográficas
# --------------------------------------------------
# Este servidor permite que múltiples clientes se conecten (Gerente, Subgerente, etc.),
# establece un handshake inicial para derivar una clave de sesión por cliente,
# valida cada mensaje recibido (timestamp, nonce, HMAC),
# y reenvía los mensajes al destinatario correcto cifrados con la clave de sesión de éste.
#
# También envía ACKs al emisor confirmando la entrega.

import socket, struct, json, hmac, hashlib, time, threading

# Dirección y puerto del servidor
HOST = '127.0.0.1'
PORT = 9001
# Clave maestra compartida
SHARED_KEY = b'secretkey'

# Parámetros de seguridad
MAX_DELAY_SECONDS = 300           # Ventana de tiempo máxima permitida
NONCE_RETENTION_SECONDS = 600     # Tiempo de retención de nonces (no usado en detalle aquí)

# Estado global de conexiones
clients = {}        # client_id -> {"conn": conn, "session_key": b..., "addr": addr}
seen_nonces = {}    # client_id -> set(nonce)
lock = threading.Lock()

# --------------------------------------------------
# Implementación RC4
# --------------------------------------------------
def rc4(key: bytes, data: bytes) -> bytes:
    S = list(range(256))
    j = 0
    for i in range(256):
        j = (j + S[i] + key[i % len(key)]) & 0xFF
        S[i], S[j] = S[j], S[i]
    i = j = 0
    out = bytearray()
    for b in data:
        i = (i + 1) & 0xFF
        j = (j + S[i]) & 0xFF
        S[i], S[j] = S[j], S[i]
        K = S[(S[i] + S[j]) & 0xFF]
        out.append(b ^ K)
    return bytes(out)

# --------------------------------------------------
# Funciones de framing
# --------------------------------------------------
def send_message(sock, data: bytes):
    sock.sendall(struct.pack('!I', len(data)) + data)

def recvall(sock, n):
    data = b''
    while len(data) < n:
        packet = sock.recv(n - len(data))
        if not packet:
            return None
        data += packet
    return data

def recv_message(sock):
    hdr = recvall(sock, 4)
    if not hdr:
        return None
    length = struct.unpack('!I', hdr)[0]
    return recvall(sock, length)

# --------------------------------------------------
# Funciones auxiliares
# --------------------------------------------------
def verify_hmac(payload: str, provided_hmac: str) -> bool:
    expected = hmac.new(SHARED_KEY, payload.encode('utf-8'), hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, provided_hmac)

def register_nonce(client_id, nonce):
    with lock:
        s = seen_nonces.setdefault(client_id, set())
        if nonce in s:
            return False
        s.add(nonce)
        return True

# Limpieza periódica de nonces antiguos
def cleanup_nonces_loop():
    while True:
        time.sleep(60)
        with lock:
            for cid, s in list(seen_nonces.items()):
                if len(s) > 5000:
                    seen_nonces[cid] = set(list(s)[-1000:])

# --------------------------------------------------
# Manejo de cada cliente
# --------------------------------------------------
def handle_client(conn, addr):
    try:
        # 1) Handshake inicial (cifrado con clave compartida)
        enc = recv_message(conn)
        if not enc:
            conn.close(); return
        try:
            plain = rc4(SHARED_KEY, enc).decode('utf-8')
            hs = json.loads(plain)
            if hs.get('type') != 'handshake' or 'nonce_session' not in hs or 'sender_id' not in hs:
                send_message(conn, rc4(SHARED_KEY, json.dumps({"status":"error","msg":"handshake inválido"}).encode()))
                conn.close(); return
        except Exception:
            send_message(conn, rc4(SHARED_KEY, json.dumps({"status":"error","msg":"error parseando handshake"}).encode()))
            conn.close(); return

        client_id = hs['sender_id']
        nonce_session = bytes.fromhex(hs['nonce_session'])

        # Derivar clave de sesión
        session_key = hmac.new(SHARED_KEY, nonce_session, hashlib.sha256).digest()

        # Registrar cliente
        with lock:
            clients[client_id] = {"conn": conn, "session_key": session_key, "addr": addr}
            seen_nonces.setdefault(client_id, set())

        print(f"[+] Handshake OK - cliente registrado: {client_id} desde {addr}")

        # 2) Bucle de recepción de mensajes
        while True:
            enc_msg = recv_message(conn)
            if enc_msg is None:
                break
            try:
                plain_msg = rc4(session_key, enc_msg).decode('utf-8')
                packet = json.loads(plain_msg)
            except Exception:
                reply = {"status":"error","msg":"formato inválido"}
                send_message(conn, rc4(session_key, json.dumps(reply).encode()))
                continue

            # Campos esperados
            to = packet.get('to')
            nonce = packet.get('nonce')
            ts = packet.get('timestamp', 0)
            payload = packet.get('payload', '')
            provided_hmac = packet.get('hmac', '')

            # Validación de timestamp
            now = time.time()
            if abs(now - ts) > MAX_DELAY_SECONDS:
                reply = {"status":"error","msg":"timestamp fuera de ventana"}
                send_message(conn, rc4(session_key, json.dumps(reply).encode()))
                print(f"[!] {client_id}: timestamp fuera de ventana")
                continue

            # Validación de nonce
            if nonce is None or not register_nonce(client_id, nonce):
                reply = {"status":"error","msg":"replay detectado"}
                send_message(conn, rc4(session_key, json.dumps(reply).encode()))
                print(f"[!] {client_id}: nonce repetido")
                continue

            # Validación de HMAC
            if not verify_hmac(payload, provided_hmac):
                reply = {"status":"error","msg":"HMAC inválido"}
                send_message(conn, rc4(session_key, json.dumps(reply).encode()))
                print(f"[!] {client_id}: HMAC inválido")
                continue

            # Reenvío al destinatario
            with lock:
                recipient = clients.get(to)

            if recipient is None:
                reply = {"status":"error","msg":"destinatario no conectado"}
                send_message(conn, rc4(session_key, json.dumps(reply).encode()))
                print(f"[!] {client_id}: intento enviar a {to} pero no está conectado")
                continue

            forward_packet = {
                "from": client_id,
                "timestamp": ts,
                "nonce": nonce,
                "payload": payload,
                "hmac": provided_hmac
            }
            forward_json = json.dumps(forward_packet).encode('utf-8')
            enc_forward = rc4(recipient['session_key'], forward_json)

            try:
                # Reenviar al destinatario
                send_message(recipient['conn'], enc_forward)
                # Responder ACK al emisor
                reply = {"status":"ok","msg":"entregado","to": to, "nonce": nonce}
                send_message(conn, rc4(session_key, json.dumps(reply).encode()))
                print(f"[>] Relay: {client_id} -> {to} (nonce {nonce})")
            except Exception as e:
                reply = {"status":"error","msg":"falló la entrega"}
                send_message(conn, rc4(session_key, json.dumps(reply).encode()))
                print(f"[!] Error al reenviar a {to}: {e}")

    finally:
        # Limpieza al desconectar
        with lock:
            to_remove = None
            for cid, info in list(clients.items()):
                if info['conn'] is conn:
                    to_remove = cid
                    break
            if to_remove:
                del clients[to_remove]
                seen_nonces.pop(to_remove, None)
                print(f"[-] Cliente desconectado y eliminado: {to_remove}")
        try:
            conn.close()
        except:
            pass

# --------------------------------------------------
# Punto de entrada del servidor
# --------------------------------------------------
def run_server():
    threading.Thread(target=cleanup_nonces_loop, daemon=True).start()
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((HOST, PORT))
    srv.listen(10)
    print(f"[+] Servidor escuchando en {HOST}:{PORT}")
    try:
        while True:
            conn, addr = srv.accept()
            threading.Thread(target=handle_client, args=(conn,addr), daemon=True).start()
    except KeyboardInterrupt:
        print("\n[!] Servidor detenido manualmente")
    finally:
        srv.close()

if __name__ == '__main__':
    run_server()
