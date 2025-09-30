# 🛡️ Comunicación Cifrada – Prototipo Cliente-Servidor Relay

Repositorio con un **prototipo académico de chat seguro en consola**, basado en un modelo cliente-servidor relay.  
Permite la comunicación entre múltiples clientes (ejemplo: _Gerente_ y _Subgerente_) con los siguientes mecanismos de seguridad:

- 🔑 **Handshake** inicial con derivación de clave de sesión.
- 🔒 **Cifrado en flujo (RC4 simulado)** para mensajes en tránsito.
- ✅ **Integridad** mediante HMAC-SHA256.
- 🕒 **Protección anti-replay** usando `nonce` + `timestamp`.


## 📂 Estructura del proyecto

```
comunicacion-cifrada-relay/
├─ server_relay.py         # Servidor relay con handshake, verificación HMAC y reenvío
├─ client_relay_chat.py    # Cliente interactivo con recepción en segundo plano
└─ README.md               # Este archivo (instrucciones y guía)
```


## ⚙️ Requisitos y configuración

### Requisitos mínimos

- **Python 3.8+**
- Solo módulos estándar (`socket`, `struct`, `json`, `hmac`, `hashlib`, `os`, `time`, `threading`, `random`).

### Configuración

1. Clona el repositorio:
   ```bash
   git clone https://github.com/jvidesDev/comunicacion-cifrada-relay.git
   cd comunicacion-cifrada-relay
   ```

2. Define la clave maestra compartida en una variable de entorno (no la subas a repositorios públicos):

   - **Linux/macOS:**
     ```bash
     export SHARED_KEY='secretkey'
     ```
   - **Windows (PowerShell):**
     ```powershell
     $env:SHARED_KEY='secretkey'
     ```

   > Si no defines `SHARED_KEY`, los scripts usarán un valor por defecto (solo recomendable para pruebas locales).

## ▶️ Ejecución (prueba local rápida)

### 1. Iniciar el servidor

En una terminal:
```bash
python server_relay.py
```

Ejemplo de salida:
```
[+] Servidor escuchando en 127.0.0.1:9001
[+] Handshake OK - cliente registrado: Gerente desde ('127.0.0.1', 33318)
[+] Handshake OK - cliente registrado: Subgerente desde ('127.0.0.1', 56798)
[>] Relay: Gerente -> Subgerente (nonce 252673839)
```

### 2. Iniciar cliente A (ejemplo: Gerente)

En otra terminal:
```bash
python client_relay_chat.py
```
Cuando lo pida, introduce:
```
Tu ID (ej: Gerente, Subgerente): Gerente
```
Verás:
```
[+] Handshake enviado. Clave de sesión derivada.
Formato para enviar: destinatario|mensaje
```

### 3. Iniciar cliente B (ejemplo: Subgerente)

En una tercera terminal, repite:
```bash
python client_relay_chat.py
```
Cuando lo pida, introduce:
```
Tu ID (ej: Gerente, Subgerente): Subgerente
```

### 4. Enviar y recibir mensajes

En el cliente A (Gerente), envía un mensaje a B:
```
Subgerente|Hola, ¿recibiste el informe?
```
En el cliente B verás:
```
[Mensaje recibido de Gerente]: Hola, ¿recibiste el informe?
```
Y en el cliente A, recibirás el ACK:
```
< {'status': 'ok', 'msg': 'entregado', 'to': 'Subgerente', 'nonce': 252673839}
```

## 📝 Formato de mensajes

Antes de cifrarse, cada mensaje se estructura como JSON:
```json
{
  "to": "Subgerente",
  "nonce": 123456789,
  "timestamp": 1695925500,
  "payload": "Texto del mensaje",
  "hmac": "..."
}
```
- El cliente arma el paquete, calcula el HMAC-SHA256 sobre el payload, lo cifra con `RC4(session_key)` y lo envía con _framing_ TCP (4 bytes de longitud + mensaje).
- El servidor descifra, valida HMAC, `nonce` y `timestamp`. Si todo es válido, reenvía el mensaje cifrado con la `session_key` del destinatario.


## ℹ️ Notas

- Las pruebas se realizan en localhost. Para usar en red, ajusta `HOST` y `PORT` en ambos scripts.
- No se requieren librerías externas.
- No incluyas claves reales en repositorios públicos.
