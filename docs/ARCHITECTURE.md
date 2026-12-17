# Guardian Code-Shield (ST CORE) — Arquitectura Técnica

**Software Technologies • Dirección de Ciberseguridad Defensiva**  
**Folio Oficial:** `ST-PRD-02-GUARDIAN`  
**Versión:** 0.1.0 (Base Core PHP 8.2+)

---

## 🛡️ Flujo Secuencial del Perímetro (`GuardianKernel`)

```text
Request ──▶ [1. G-Rate Throttle] ──(429)──▶ [5. G-Audit Ledger]
                  │
                  ▼ (Allow)
            [2. G-Shield WAF Filter] ──(403 + Penalización)──▶ [5. G-Audit Ledger]
                  │
                  ▼ (Clean)
            [3. G-Auth Sentinel / 4. G-Crypto Vault] (en capa Auth/Datos)
                  │
                  ▼
            [5. G-Audit Ledger (SHA-256 Chain)] ──▶ Aplicación
```

---

## 🔐 Garantías de Diseño

1. **Zero-Trust en Inputs (`WafFilter`):** Decodifica URL encoding multicapa (`rawurldecode`) y entidades HTML antes de aplicar firmas SQLi, XSS/SVG y LFI/RFI, controlando además profundidad máxima de anidamiento.
2. **Comparación en Tiempo Constante (`AuthSentinel`):** Todas las validaciones TOTP, HMAC-SHA256 y huellas de sesión usan `hash_equals` para prevenir ataques de temporización.
3. **Cifrado Autenticado (`CryptoVault`):** Utiliza exclusivamente `aes-256-gcm` con IV aleatorio de 12 bytes (`random_bytes`), etiqueta de autenticación de 16 bytes y rotación sin caídas mediante `rotateEnvelope()`.
4. **Inmutabilidad Verificable (`AuditLedger`):** Cada evento sella un hash SHA-256 sobre los metadatos del actor, timestamp UTC con microsegundos, payload JSON canónico (llaves ordenadas recursivamente) y `previousHash`.
