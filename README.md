# WiFi Sentinel

App Android de **auditoría defensiva** de redes WiFi. Pensada para usarse
únicamente sobre redes propias o con autorización explícita del propietario
(pentesting contratado). La app fuerza este encuadre con una pantalla de
autorización obligatoria al arrancar.

## Estado actual

Implementado y con tests unitarios pasando (10/10):

- **`analysis/PasswordAnalyzer.kt`** — análisis de fortaleza de contraseña
  100% local (nunca se transmite ni se persiste): entropía, detección de
  contraseñas comunes/filtradas, patrones secuenciales/repetidos, estimación
  de tiempo de crackeo, y generador de sugerencias de passphrase fuerte.
- **`analysis/NetworkRisk.kt`** — clasificación de riesgo de una red a partir
  de sus capacidades anunciadas (abierta, WEP, WPA/WPA2/WPA3, WPS), de forma
  puramente pasiva (solo interpreta beacons públicos, sin intentos de conexión).
- **`wifi/WifiScanner.kt`** — wrapper sobre `WifiManager` para listar redes
  visibles (escaneo pasivo, requiere permiso de ubicación por requisito de
  Android, no por diseño de la app).
- **`MainActivity.kt`** — UI en Jetpack Compose: gate de autorización →
  dashboard → escáner de redes → verificador de contraseña.
- Tests unitarios de la lógica de dominio en `app/src/test/.../analysis/`.

## Pendiente / próximos módulos (ver diseño original)

- Fingerprinting de router por OUI de la MAC + comprobación de credenciales
  admin por defecto conocidas (todo contra TU propio router).
- Generación de reporte exportable (HTML/PDF).
- Integración opcional con herramientas de captura de handshake (aircrack-ng
  vía Termux/root) para dispositivos compatibles — no viable sin root ni modo
  monitor en la gran mayoría de terminales Android.

## Compilar

Este proyecto requiere el **Android SDK** (no solo el JDK) para compilar la
app completa — no fue posible compilarla en el entorno donde se generó este
código porque no tenía el SDK instalado ni acceso a `dl.google.com` (host
del repositorio del Android Gradle Plugin). Para compilarlo tú:

```bash
./gradlew assembleDebug
```

Lo que **sí se verificó** en ese entorno fue la lógica de dominio pura
(`PasswordAnalyzer` y `NetworkRiskClassifier`), compilándola y testeándola
como módulo Kotlin/JVM independiente de Android — los 10 tests unitarios
pasan.

## Permisos

- `ACCESS_FINE_LOCATION`: exigido por Android para leer resultados de
  escaneo WiFi (el SSID puede usarse para geolocalizar). Se solicita en
  runtime solo al abrir el módulo de escaneo.
- Nada se envía a ningún servidor: no hay dependencias de red en el proyecto.

## Nota legal

Analizar o intentar acceder a redes ajenas sin autorización explícita es
ilegal en la mayoría de jurisdicciones. Usa esta app solo en redes propias o
con contrato de pentesting.
