# WiFi Scanner

Escanea las redes WiFi cercanas y muestra cómo están conformadas (SSID, BSSID, fabricante, banda, canal,
señal, protocolo, autenticación, cifrado) con una **puntuación de seguridad y un veredicto** antes de conectarte.

Sin dependencias: solo Python 3.8+.

```bash
cd wifi-scanner
python3 wifiscan.py            # interfaz web en http://127.0.0.1:8765
python3 wifiscan.py --cli      # tabla en terminal
python3 wifiscan.py --json     # salida JSON
python3 wifiscan.py --demo     # datos de ejemplo (sin adaptador WiFi)
python3 -m unittest            # pruebas
```

| Sistema | Requisito |
|---|---|
| Linux | NetworkManager (`nmcli`) |
| Windows | `netsh` (WiFi y servicios de ubicación activos) |
| macOS | `system_profiler` (no expone BSSID en versiones recientes) |

## En Android (Termux)
1. Instala **Termux** y **Termux:API** desde F-Droid (las versiones de Play Store están desactualizadas).
2. En Ajustes de Android: activa **Ubicación** y concede el permiso de ubicación a *Termux:API* (Android lo exige para escanear WiFi).
3. En Termux:
   ```bash
   pkg install python termux-api git
   git clone https://github.com/davidla22/tecnomultimedia && cd tecnomultimedia
   git checkout ccr-76f49cd6-l0e3bl && cd wifi-scanner
   python wifiscan.py
   ```
   Se abre el navegador del teléfono en `http://127.0.0.1:8765`. Android limita los escaneos (~4 cada 2 min).

## Qué detecta
- Red abierta, WEP, WPA/TKIP, WPA2, WPA3, Enterprise (802.1X) y OWE.
- **Posible gemelo malicioso**: mismo nombre con distinta seguridad (p. ej. abierta + protegida) o fabricantes distintos.
- Nombres de fábrica del router/módem, WiFi público abierto, hotspots de teléfono, redes ocultas, MAC virtual.
- Canales congestionados y solapamiento en 2.4 GHz.

## Límites y ética
Es escaneo **pasivo**: solo lee lo que las redes anuncian; no se conecta, no captura tráfico ni descifra claves.
No puede saber si la contraseña es débil, si WPS está activo o si el firmware está desactualizado.
El servidor escucha solo en `127.0.0.1` por defecto.
