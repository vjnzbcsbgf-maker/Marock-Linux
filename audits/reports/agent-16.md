# Agente 16 — Anti-Chupón Engineer: reporte

## Archivos cambiados (solo rutas propias)
- `docs/anti-chupon.md` — diseño, reglas, limitaciones honestas.
- `firewall/anti-chupon/anti_chupon.py` — herramienta (stdlib, sin red/telemetría).
- `firewall/anti-chupon/anti-chupon-counters.nft` — contadores nftables (no dropea nada).
- `firewall/anti-chupon/anti-chupon-enforce.nft` — default-deny opcional, NO cargado por defecto.
- `firewall/anti-chupon/{README.md,config.example.json,samples/*,tests/test_anti_chupon.py}`.
- `audits/reports/agent-16.md` — este reporte.
Sin git commit/push, sin apt, sin tocar rutas de otros agentes.

## Implementación
Anti-Chupón = capa transparente anti-drenaje sobre la imposición Tor de Tails
(intacta). Contabilidad por interfaz (`/proc/net/dev`), contadores nftables
nombrados (`nft -j list counters`, incl. `ac_blocked_*` con delta vía
`--state`), flujos conntrack (bytes orig+reply) y atribución a proceso vía
`ss -tunap`. Detección: `CLEARTEXT_DNS` y `NON_TOR_EGRESS` (críticas),
`IPV6_EGRESS`, `BACKGROUND_DRAIN` (proceso desconocido ≥1 MB/ventana) y
`BLOCKED_TRAFFIC`. Indicador claro `[OK]/[ALERT]/[BLOCKED]` en stdout +
`status.json` (p. ej. `/run/marock/anti-chupon/`), exit 0/2/1. Destinos
hasheados SHA-256 por defecto. Explícito: sin datos gratis, sin circunvenir
facturación ni controles de operadora, sin bypass de Tor.

## Pruebas ejecutadas y resultados reales
- `python3 -m unittest discover -s tests -v` → **12 tests, OK** (0.012 s):
  parsers (proc/nft/conntrack/ss), alertas de la muestra, Tor-only=OK,
  BLOCKED solo, delta sin paquetes nuevos=OK, IPv6, tráfico local/SOCKS
  ignorado, destinos hasheados, contabilidad por proceso.
- CLI con `samples/` (IPs TEST-NET de documentación) → `[ALERT]`, exit 2,
  4 alertas (DNS de `telemetryd`, egress desconocido :8443 2.5 MB,
  BACKGROUND_DRAIN, BLOCKED 12 pkts/840 B); por proceso: tor=12 000 000 B,
  unknown=2 500 000 B. `status.json` escrito correctamente.
- CLI con flujo limpio solo-Tor → `[OK]`, exit 0.
- `nft -c -f` sobre ambos `.nft` → **no ejecutable en esta VM**:
  `Unable to initialize Netlink socket: Operation not permitted`.

## Limitaciones
- Bytes por proceso best-effort (conntrack sin PID; join con `ss` al momento
  del snapshot; flujos cortos caen en `unknown`). Exacto por UID requiere
  contadores `meta skuid`/eBPF: trabajo futuro, no reclamado.
- Contadores a prioridad −10 cuentan también lo que Tails dropea después
  (intencionado: el intento es visible); la verdad de cable es la interfaz.
- `anti-chupon-enforce.nft` sin validar en Tails real; un `TOR_UID` erróneo
  rompería Tor. Requiere sustitución en vivo (`id -u debian-tor`, verificar
  cuenta), `nft -c` en host privilegiado y revisión Agentes 17/18 + boot test.
- DoH en 443 indistinguible de HTTPS en esta capa; el control es Tor.

## Riesgos restantes
- Falsos positivos si la lista de procesos Tor/conocidos difiere en Tails
  7.19 real (validar nombres/UID en boot). Widget de escritorio aún no
  existe: solo se publica `status.json`. Retención de reportes debe ser
  solo-sesión (tmpfs) para no crear historial de navegación.
