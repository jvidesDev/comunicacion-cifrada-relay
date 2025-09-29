# Cliente interactivo con recepción en segundo plano
# --------------------------------------------------
# Este cliente permite a un usuario (ej. Gerente o Subgerente) conectarse al
# servidor relay. Una vez conectado, establece un handshake seguro, deriva
# una clave de sesión y queda listo para enviar mensajes cifrados a otros
# clientes registrados en el servidor. 
#
# Además, mantiene un hilo de escucha en segundo plano que recibe y muestra
# mensajes entrantes en tiempo real, como en un chat.

import socket, struct, json, time, os, hmac, hashlib, random, threading, sys

# Dirección y puerto del servidor
HOST = '127.0.0.1'
PORT = 9001

# Clave maestra compartida entre todos los clientes y el servidor
SHARED_KEY = b'secretkey'

# --------------------------------------------------
# Implementación del algoritmo RC4 (cifrado en flujo)
# --------------------------------------------------
def rc4(key: bytes, data: bytes) -> bytes:
    # Inicialización del estado (KSA)
    S = list(range(256)); j = 0
    for i in range(256):
        j = (j + S[i] + key[i % len(key)]) & 0xFF
        S[i], S[j] = S[j], S[i]
    # Generación del flujo de clave (PRGA)
    i = j = 0; out = bytearray()
    for b in data:
        i = (i + 1) & 0xFF; j = (j + S[i]) & 0xFF
        S[i], S[j] = S[j], S[i]; K = S[(S[i] + S[j]) & 0xFF]
        out.append(b ^ K)
    return bytes(out)

# --------------------------------------------------
# Funciones de envío y recepción con framing
# --------------------------------------------------
def send_message(sock, data: bytes):
    # Enviar primero 4 bytes con la longitud, luego el mensaje
    sock.sendall(struct.pack('!I', len(data)) + data)

def recvall(sock, n):
    # Recibir exactamente n bytes
    data = b''
    while len(data) < n:
        packet = sock.recv(n - len(data))
        if not packet:
            return None
        data += packet
    return data

def recv_message(sock):
    # Recibir un mensaje completo (longitud + contenido)
    hdr = recvall(sock, 4)
    if not hdr:
        return None
    length = struct.unpack('!I', hdr)[0]
    return recvall(sock, length)

# --------------------------------------------------
# Derivación de clave de sesión a partir del nonce de handshake
# --------------------------------------------------
def derive_session_key(nonce_session_bytes):
    return hmac.new(SHARED_KEY, nonce_session_bytes, hashlib.sha256).digest()

# --------------------------------------------------
# Hilo de escucha para mensajes entrantes en segundo plano
# --------------------------------------------------
def listener(sock, session_key):
    while True:
        enc = recv_message(sock)
        if enc is None:
            print("\n[!] Conexión cerrada por el servidor.")
            os._exit(0)  # terminar proceso
        try:
            msg = json.loads(rc4(session_key, enc).decode())
        except:
            print("\n[!] Mensaje inválido recibido.")
            continue

        # Si tiene campo "from", es un mensaje reenviado de otro cliente
        if "from" in msg:
            print(f"\n[Mensaje recibido de {msg['from']}]: {msg['payload']}")
        else:
            # En caso contrario, es un ACK u otro mensaje de estado del servidor
            print(f"\n< {msg}")

        # Mostrar nuevamente el prompt
        sys.stdout.write("> ")
        sys.stdout.flush()

# --------------------------------------------------
# Función principal del cliente
# --------------------------------------------------
def main():
    sender_id = input("Tu ID (ej: Gerente, Subgerente): ").strip()
    if not sender_id:
        print("ID requerido.")
        return

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.connect((HOST, PORT))

    # --- Handshake inicial ---
    nonce_session = os.urandom(16)
    handshake = {"type":"handshake","nonce_session":nonce_session.hex(),
                 "sender_id":sender_id,"timestamp":time.time()}
    enc_hs = rc4(SHARED_KEY, json.dumps(handshake).encode())
    send_message(sock, enc_hs)
    session_key = derive_session_key(nonce_session)
    print("[+] Handshake enviado. Clave de sesión derivada.")

    print("Formato para enviar: destinatario|mensaje")
    print("Escribe 'salir' para terminar.")

    # Lanzar hilo de escucha
    threading.Thread(target=listener, args=(sock,session_key), daemon=True).start()

    # Bucle principal de envío de mensajes
    while True:
        line = input("> ").strip()
        if not line:
            continue
        if line.lower() == "salir":
            print("[*] Cerrando cliente.")
            sock.close()
            break

        if "|" not in line:
            print("Formato inválido. Usa destinatario|mensaje")
            continue
        recipient, message = line.split("|", 1)
        recipient = recipient.strip(); message = message.strip()

        # Construcción del paquete a enviar
        nonce = random.randint(0,1_000_000_000)
        ts = time.time()
        mac = hmac.new(SHARED_KEY, message.encode(), hashlib.sha256).hexdigest()
        packet = {
            "to": recipient,
            "nonce": nonce,
            "timestamp": ts,
            "payload": message,
            "hmac": mac
        }
        enc = rc4(session_key, json.dumps(packet).encode())
        send_message(sock, enc)
        print(f"[>] Enviado a {recipient} (nonce {nonce})")

if __name__ == "__main__":
    main()