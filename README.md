# Guardian Code-Shield (ST CORE)

**Software Technologies • Ecosistema Propietario de Ciberseguridad Defensiva**

> Paquete modular de ciberseguridad defensiva para **PHP 8.2+** que blinda aplicaciones web empresariales mediante inspección heurística WAF, throttling adaptativo por reputación, autenticación TOTP/HMAC, cifrado autenticado AES-256-GCM y bitácora criptográfica inmutable.

---

## 🛡️ Los 5 Subsistemas de Guardian (`ST-PRD-02-GUARDIAN`)

| Módulo | Clase Principal | Capacidad Central |
| :--- | :--- | :--- |
| **G-Shield WAF Filter** | `SoftwareTech\Guardian\Waf\WafFilter` | Inspección recursiva de payloads (`query`, `body`, `headers`, `cookies`) contra SQLi, XSS/SVG malicioso y Path Traversal / LFI / RFI con decodificación multicapa. |
| **G-Rate Throttle** | `SoftwareTech\Guardian\Throttle\RateThrottle` | Limitador por ventana deslizante con penalización adaptativa por reputación e interfaz `RateStoreInterface` para memoria o Redis. |
| **G-Auth Sentinel** | `SoftwareTech\Guardian\Auth\AuthSentinel` | Generación/verificación **TOTP RFC 6238** en tiempo constante, firma/validación **HMAC-SHA256** de webhooks y huella digital de sesión anti-hijacking. |
| **G-Crypto Vault** | `SoftwareTech\Guardian\Crypto\CryptoVault` | Cifrado autenticado **AES-256-GCM** con IV CSPRNG de 96 bits, soporte AAD y rotación de llaves mediante `keyId` (`enc:v1:<kid>:...`). |
| **G-Audit Ledger** | `SoftwareTech\Guardian\Audit\AuditLedger` | Registro de auditoría encadenado con hashes **SHA-256** (`prev_hash` + payload canónico) y verificación criptográfica de integridad (`verifyIntegrity()`). |

---

## 📁 Estructura del Paquete

```text
Guardian-Code-Shield/
├── .github/workflows/ci.yml        # Matriz PHP 8.2 / 8.3 / 8.4 con PHPUnit
├── docs/ARCHITECTURE.md            # Arquitectura técnica ST-PRD-02-GUARDIAN
├── src/
│   ├── Audit/                      # G-Audit Ledger (SHA-256 hash chain)
│   ├── Auth/                       # G-Auth Sentinel (TOTP RFC 6238, HMAC, Fingerprint)
│   ├── Crypto/                     # G-Crypto Vault (AES-256-GCM + rotación)
│   ├── Exceptions/                 # SecurityException & CryptoException
│   ├── Throttle/                   # G-Rate Throttle & RateStoreInterface
│   ├── Waf/                        # G-Shield WAF Filter & ThreatFinding
│   └── GuardianKernel.php          # Orquestador secuencial del perímetro
├── tests/                          # Suite PHPUnit 11
├── composer.json
└── phpunit.xml.dist
```

---

## 🚀 Instalación y Pruebas

```bash
composer install
composer test
```

### Ejemplo rápido con `GuardianKernel`

```php
use SoftwareTech\Guardian\GuardianKernel;
use SoftwareTech\Guardian\InspectionRequest;

$kernel = new GuardianKernel();
$result = $kernel->handle(new InspectionRequest(
    ipAddress: '203.0.113.10',
    userAgent: 'Mozilla/5.0',
    userId: 'usr_101',
    role: 'client_b2b',
    route: '/portal/milestones/approve',
    body: ['notes' => 'Entrega aprobada'],
));

if (!$result->allowed) {
    http_response_code($result->httpStatus);
}
```
