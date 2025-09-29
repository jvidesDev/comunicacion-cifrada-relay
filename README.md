# Comunicacion-Cifrada

Repositorio con un prototipo de chat cliente-servidor (relay) en consola.
Permite comunicación segura entre clientes (ej. "Gerente" y "Subgerente") a través de:
- Handshake y derivación de clave por sesión.
- Cifrado en flujo (RC4 simulado) por enlace.
- Integridad con HMAC-SHA256.
- Protección anti-replay (nonce + timestamp).

## Archivos incluidos
- `server_relay.py` — servidor relay multicliente.
- `client_relay_chat.py` — cliente interactivo con hilo receptor.

## Requisitos
- Python 3.8+ (no requiere librerías externas).
- Conexión local (localhost). Si ejecutas en red, ajustar HOST/PUERTO en los scripts.

## Cómo ejecutar (prueba local rápida)
1. En una terminal, arrancar el servidor:
    ```bash
     python server_relay.py
    ```
2. En otra terminal, iniciar el cliente A (ej. Gerente):
    ```bash
     python client_relay_chat.py
    ```
    # cuando pida: Tu ID (ej: Gerente, Subgerente): Gerente

3. En una tercera terminal, iniciar el cliente B (ej. Subgerente):
    ```bash
     python client_relay_chat.py
    ```
    # cuando pida: Tu ID (ej: Gerente, Subgerente): Subgerente

4. En el cliente A, enviar mensaje con el formato `Destinatario|Mensaje`, por ejemplo:
    ```
    Subgerente|Hola, ¿cómo estás?
    ```
    El cliente B deberá mostrar:
    ```
    [Mensaje recibido de Gerente]: Hola, ¿recibiste el informe?
    ```
