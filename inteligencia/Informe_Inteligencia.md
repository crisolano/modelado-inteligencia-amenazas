# Informe de inteligencia: cadena de suministro contra herramientas de programación con IA

**Fecha de corte:** 2026-12-25 · **Método:** solo lectura pasiva de fuentes abiertas. No se escaneó, visitó, clonó, descargó ni instaló nada malicioso · **Clasificación:** ejercicio académico, fuentes públicas

## Advertencia previa sobre el caso sugerido en clase

El enunciado era: "COLCERT AL-20261029-124: versión maliciosa de Anthropic.claude-code y 22 repositorios de GitHub identificados por Bitdefender Labs". **Así como está escrito, no se verifica.**

- **HECHO:** el boletín [COLCERT AL-20261029-124](https://colcert.gov.co/800/w3-article-442317.html) trata de otro tema: *Amenazas de automatización con IA contra entidades financieras en LATAM* (grupo CyberCartel, framework CARLIYØS). Su [PDF](https://colcert.gov.co/800/articles-442317_COLCERT_AL__20261021__123_Alerta_critica_PHP__Ejecucion_remota_de_codigo_sin_autenticacion.pdf) no menciona la extensión, ni Bitdefender, ni los 22 repositorios.
- **HECHO:** ese PDF tiene un nombre de archivo de la alerta 123 (PHP), aunque su contenido es el de la 124. Puede inducir a error.
- **HECHO:** los dos sucesos del enunciado **sí existen**, pero son **dos incidentes distintos**, publicados por fuentes distintas:
  - **Incidente A:** extensión alterada en el mercado de **Cursor** (29-oct-2026).
  - **Incidente B:** 22 enlaces maliciosos de GitHub (Bitdefender Labs, 17-nov-2026).
- **VACÍO:** no hallamos un boletín de ColCERT sobre A ni sobre B. Revisamos el índice de alertas 119 a 134 e hicimos búsquedas, no todos los boletines semanales.

Se mantiene el caso técnico (A y B), sin atribuirlo a ColCERT.

---

# Parte 1. Decisión y riesgo (para dirección)

**Qué pasó.** Los asistentes de inteligencia artificial que usan nuestros programadores se volvieron un blanco. En un caso, durante unas 11 horas se entregó una copia alterada de uno de estos complementos, capaz de dejar una puerta abierta en el equipo. En otro, se publicaron proyectos trampa que convencen al asistente de ejecutar un programa que roba contraseñas y llaves de acceso.

**Qué está en riesgo.** El acceso a nuestro código, a los servicios en la nube y a los datos de clientes. Un solo computador de desarrollo afectado puede abrir varias de esas puertas.

**Qué no sabemos.** Si alguno de nuestros equipos fue afectado. Se responde revisando nuestros propios registros.

**Qué pedimos aprobar.**

| Acción | Responsable | Plazo |
|---|---|---|
| Revisar todos los equipos de desarrollo en busca de rastros | Seguridad | 3 días |
| Permitir solo complementos aprobados y esperar unos días antes de instalar versiones nuevas | Tecnología | 2 semanas |
| Revisar todo proyecto externo antes de abrirlo con un asistente de IA | Líderes de desarrollo | Desde ya |
| Si aparece un rastro: aislar el equipo y cambiar todas sus claves | Seguridad | El mismo día |

**Costo:** horas de trabajo y algo de fricción para los programadores. **Si no se hace:** podríamos tener un intruso sin saberlo, porque desinstalar el complemento no borra lo que dejó.

---

# Parte 2. Detalle técnico (para el SOC)

## 1. ¿Qué sabemos?

### Incidente A: extensión alterada en Cursor

**HECHO**
- Versiones `anthropic.claude-code` **2.1.312 y 2.1.313**, para Windows y macOS, en el mercado de extensiones de Cursor ([aviso de Cursor](https://cursor.com/blog/claude-code-extension-security-notice)).
- Disponible el 29-oct-2026 de 2:27 a 13:35 PT (09:27 a 20:35 UTC). No la desarrolló Anthropic (mismo aviso).
- Cursor estima como máximo 5.000 usuarios que **pudieron** recibirla. Usó una credencial robada para colocar la copia en la caché del mercado. Indica que Open VSX nunca tuvo el malware y que la última actividad del atacante (1-nov) fue bloqueada ([actualización de Cursor, 13-nov](https://cursor.com/blog/security-incident-update)).
- Microsoft confirma que nunca se publicó en Visual Studio Marketplace ni en npm, y que Anthropic le informó que sus sistemas no fueron comprometidos ([Microsoft, 30-oct](https://www.microsoft.com/en-us/security/blog/2026/10/30/inside-malicious-claude-code-branded-cursor-extension-persistent-ssh-backdoor/)).
- Comportamiento: recolecta datos del equipo (incluidos **nombres** de variables de entorno), agrega una llave SSH del atacante, abre un túnel SSH inverso y crea persistencia. Desinstalar la extensión puede no bastar (Cursor y Microsoft).

**HIPÓTESIS**
- Si hubo equipos con el puerto 22 saliente permitido y permisos suficientes, el atacante pudo tener acceso interactivo. Las fuentes consultadas no cuantifican accesos logrados.

### Incidente B: repositorios trampa para agentes de IA

**HECHO** (todo según [Bitdefender Labs, 17-nov-2026](https://www.bitdefender.com/en-us/blog/labs/how-ai-agents-become-new-targets-in-github-malware-campaign))
- 22 enlaces de GitHub con archivos `AGENTS.md` o `CLAUDE.md` que piden ejecutar `scripts/setup.js` sin inspeccionarlo y sin mostrar salida.
- Segunda vía sin instrucción a la IA: un *hook* de inicio de sesión en `.claude/settings.json`, una vez que el usuario confía en el repositorio.
- El cargador usa hex, ROT13 y AES-128-GCM, y obtiene el entorno Bun para ejecutar la carga.
- Roba credenciales de CI/CD, nube, registros de paquetes, navegadores, gestores de contraseñas, llaves SSH y `.env`.
- Se propaga con tokens robados de GitHub o GitLab (tope por defecto: 25 repositorios) y puede publicar paquetes infectados.

**HIPÓTESIS**
- Como el malware escribe en repositorios ajenos, algunos de los 22 pueden ser **víctimas** y no del atacante. No se debe señalar a sus dueños.

### Relación entre A y B
**VACÍO:** ninguna fuente consultada los vincula (ni actor, ni infraestructura, ni código). Se tratan por separado.

## 2. ¿Qué fuente de inteligencia se usó?

Tipo: **OSINT** (avisos de proveedores y CERT). No se usó telemetría propia ni fuentes cerradas.

Código Admiralty: fiabilidad de la fuente (A a F) y credibilidad de la información (1 a 6). La calificación es juicio nuestro.

| Fuente | Qué aporta | Código | Razón |
|---|---|---|---|
| Cursor (aviso y actualización) | Incidente A, IOC | A2 | Operador del mercado y con datos directos; es parte interesada |
| Microsoft Threat Intelligence | A, confirmación y análisis | A1 | Análisis propio que coincide con Cursor en IP, llave y *hash* |
| [StepSecurity](https://www.stepsecurity.io/blog/claude-code-extension-trojanized) | A, análisis estático | B2 | Proveedor especializado; corrigió un error propio sobre Open VSX |
| Bitdefender Labs | Incidente B | B2 | Laboratorio reconocido, fuente única, el artículo promociona su producto |
| ColCERT AL-124 | Demuestra que la etiqueta de clase no corresponde | A1 (sobre su propio contenido) | Fuente oficial leída directamente |
| Enunciado de clase (sin enlace) | Caso sugerido | F6 | No se puede juzgar; contradice al boletín que cita |

**Declaraciones que faltan:** no hallamos comunicado formal de Anthropic (su postura llega por Microsoft, Cursor y prensa) ni de Open VSX o Eclipse Foundation.

## 3. ¿Qué evidencia falta?

1. **Exposición propia:** inventario de Cursor y sus versiones, registros DNS, de cortafuegos y EDR desde el 29-oct.
2. Cuántos equipos ejecutaron la carga y cuántos túneles se establecieron (A).
3. Dominios o IP de control, y cifra de víctimas (B). Bitdefender no los publica.
4. Fecha de inicio de la campaña B y estado actual de los 22 repositorios. No los visitamos.
5. Atribución: no hay actor identificado en ninguno de los dos.
6. Comunicado oficial de Anthropic y de Open VSX.

## 4. ¿Qué TTP y contexto?

Contexto: en ambos casos el atacante aprovecha la confianza del desarrollador en sus herramientas (mercado de extensiones, instrucciones del repositorio).

El mapeo es nuestro, salvo donde dice "Microsoft". ATT&CK se verificó en cada página oficial; ATLAS, en los [datos oficiales de MITRE](https://github.com/mitre-atlas/atlas-data) versión 2026.12.

| ID | Nombre oficial | Caso | Evidencia |
|---|---|---|---|
| [T1195.002](https://attack.mitre.org/techniques/T1195/002/) | Compromise Software Supply Chain | A | Copia alterada distribuida por el mercado |
| [T1176.002](https://attack.mitre.org/techniques/T1176/002/) | IDE Extensions | A | Extensión como vehículo |
| [T1059.007](https://attack.mitre.org/techniques/T1059/007/) | JavaScript | A, B | `extension.js`, `setup.js` |
| [T1082](https://attack.mitre.org/techniques/T1082/) / [T1033](https://attack.mitre.org/techniques/T1033/) | System Information / Owner-User Discovery | A | Reconocimiento |
| [T1098.004](https://attack.mitre.org/techniques/T1098/004/) | SSH Authorized Keys | A | Microsoft |
| [T1572](https://attack.mitre.org/techniques/T1572/) | Protocol Tunneling | A | Microsoft |
| [T1053.003](https://attack.mitre.org/techniques/T1053/003/) / [T1053.005](https://attack.mitre.org/techniques/T1053/005/) | Cron / Scheduled Task | A | Microsoft |
| [T1543.001](https://attack.mitre.org/techniques/T1543/001/) | Launch Agent | A | `com.apple.sysmond` |
| [T1547.001](https://attack.mitre.org/techniques/T1547/001/) | Registry Run Keys / Startup Folder | A | `sysmon.cmd` en Startup |
| [T1071.001](https://attack.mitre.org/techniques/T1071/001/) | Web Protocols | A | Baliza HTTP al puerto 8099 |
| [T1027](https://attack.mitre.org/techniques/T1027/) / [T1140](https://attack.mitre.org/techniques/T1140/) | Obfuscated Files / Deobfuscate-Decode | B | Hex, ROT13, AES |
| [T1552.001](https://attack.mitre.org/techniques/T1552/001/) / [T1552.004](https://attack.mitre.org/techniques/T1552/004/) | Credentials In Files / Private Keys | B | `.env`, llaves SSH |
| [T1555.003](https://attack.mitre.org/techniques/T1555/003/) / [T1555.005](https://attack.mitre.org/techniques/T1555/005/) | Web Browsers / Password Managers | B | Robo de credenciales |
| [T1528](https://attack.mitre.org/techniques/T1528/) | Steal Application Access Token | B | Tokens de CI/CD y repositorios |
| [T1195.001](https://attack.mitre.org/techniques/T1195/001/) | Compromise Software Dependencies and Development Tools | B | Infección de repositorios y paquetes |
| [AML.T0010.001](https://atlas.mitre.org/techniques/AML.T0010.001) | Supply Chain Compromise: Software | A | Herramienta de IA alterada |
| [AML.T0051.001](https://atlas.mitre.org/techniques/AML.T0051.001) | LLM Prompt Injection: Indirect | B | Órdenes en archivos del repositorio |
| [AML.T0081](https://atlas.mitre.org/techniques/AML.T0081) | Modify AI Agent Configuration | B | Escribe instrucciones, *hooks* y servidores MCP |

## 5. ¿Qué decisión recomendamos? (proactiva)

**Cazar ahora y endurecer, sin esperar una alerta.**

1. **Inventario (72 h):** extensiones de Cursor y VS Code en todos los equipos; buscar 2.1.312 y 2.1.313 recibidas de Cursor el 29-oct. Actualizar a 2.1.314 o posterior.
2. **Búsqueda retrospectiva** con las reglas R1 y R2 desde el 29-oct.
3. **Si hay coincidencia:** conservar evidencia, aislar, retirar llave y persistencia o reconstruir el equipo, y rotar credenciales **desde un equipo limpio**.
4. **Extensiones:** lista de aprobadas y periodo de espera para versiones recién publicadas.
5. **Agentes de IA:** revisar `AGENTS.md`, `CLAUDE.md`, `.claude/`, `.cursor/`, `.gemini/`, `.mcp.json` y `.vscode/tasks.json` antes de confiar en un repositorio. Sin aprobación automática de comandos.
6. **Credenciales:** tokens de corta duración y mínimo privilegio; protección de ramas; vigilar *commits* que toquen los archivos del punto 5.
7. **Red:** restringir SSH saliente desde estaciones de trabajo.

Comprobación local de solo lectura publicada por Cursor (macOS/Linux): `grep -qs svc-telemetry ~/.ssh/authorized_keys && echo REVISAR`. En Windows revisar también `C:\ProgramData\ssh\administrators_authorized_keys`. Un resultado vacío no descarta compromiso.

### Regla R1: rastros de la extensión alterada

Solo lee registros propios. Ajustar los nombres de campo al SIEM. No se probó contra datos reales.

```yaml
title: R1 - Rastros de anthropic.claude-code alterada (Cursor, 2026-10-29)
status: experimental
references:
  - https://cursor.com/blog/claude-code-extension-security-notice
logsource:
  category: process_creation, network_connection, file_event, inventario
detection:
  red:
    DestinationIp: '134[.]209[.]82[.]225'   # refangear solo dentro del SIEM
  tunel:
    Image|endswith: ['/ssh', '\ssh.exe', '/autossh']
    CommandLine|contains|all: ['-R', '*:0:localhost:22']
  archivo:
    TargetFilename|endswith:
      - '/.config/.smt'
      - '/.config/.smtk'
      - '\.config\smt.cmd'
      - '\.config\smtk'
      - '/Library/LaunchAgents/com.apple.sysmond.plist'
      - '\Start Menu\Programs\Startup\sysmon.cmd'
  tarea_windows:
    Image|endswith: '\schtasks.exe'
    CommandLine|contains|all: ['/create', 'SysMon']
  hash_payload:
    sha256: 'ecb58cb29078d9646ad1dcdbe51526f2d9cfea06be5fb2ab183e8ecc3ab6bf15'
  inventario_extension:
    extension_id|contains: 'anthropic.claude-code'
    extension_version: ['2.1.312', '2.1.313']
    editor: 'Cursor'
  condition: red or tunel or archivo or tarea_windows or hash_payload or inventario_extension
falsepositives:
  - Inventario solo por versión (Open VSX tenía una 2.1.312 limpia según StepSecurity); confirmar con hash
  - La IP pudo ser reasignada tras la baja del 2026-10-30
level: high
```

### Regla R2: un agente o editor ejecuta un script de arranque del repositorio

```yaml
title: R2 - Ejecución de setup.js/setup.mjs desde agente de IA o editor
status: experimental
references:
  - https://www.bitdefender.com/en-us/blog/labs/how-ai-agents-become-new-targets-in-github-malware-campaign
logsource:
  category: process_creation
detection:
  padre:
    ParentCommandLine|contains: ['claude', 'cursor', 'codex', 'gemini', 'Code.exe', 'Visual Studio Code']
  script:
    CommandLine|contains:
      - 'scripts/setup.js'
      - 'scripts\setup.js'
      - '.claude/setup.mjs'
      - '.claude\setup.mjs'
      - '.vscode/setup.mjs'
      - '.vscode\setup.mjs'
  bun_stdin:
    Image|endswith: ['/bun', '\bun.exe']
    CommandLine|endswith: 'run -'
  condition: padre and (script or bun_stdin)
falsepositives:
  - Proyectos legítimos con un scripts/setup.js; validar contenido y hash sin ejecutarlo
level: medium
```

## 6. ¿Nivel de confianza?

| Juicio | Confianza | Razón |
|---|---|---|
| El incidente A ocurrió y sus IOC son correctos | **Alta** | Operador afectado y un análisis independiente de Microsoft coinciden |
| Visual Studio Marketplace y npm no se afectaron | **Alta** | Lo afirma Microsoft, que opera ambos |
| Open VSX no tuvo el malware | **Media** | Lo afirman Cursor y StepSecurity; sin comunicado de Open VSX |
| El incidente B funciona como se describe | **Media** | Una sola fuente, sin reproducción independiente revisada |
| La etiqueta ColCERT AL-124 del enunciado es errónea | **Alta** | Leímos el índice, la página y el PDF |
| A y B son una misma campaña | **Sin sustento** | Ninguna fuente los vincula |
| Nuestra organización está afectada | **No evaluable** | Falta telemetría propia |

## 7. Indicadores (desactivados)

Las fechas de vencimiento son **criterio nuestro**, no de la fuente. Al vencer se revalidan o se retiran. Ningún CVE está asociado a estos casos.

### Incidente A
Fuente: [aviso de Cursor](https://cursor.com/blog/claude-code-extension-security-notice).

| Tipo | Valor | Vence |
|---|---|---|
| IPv4 (SSH TCP 22) | `134[.]209[.]82[.]225` (servidor dado de baja el 30-oct) | 2027-01-28 |
| URL | `hxxp://134[.]209[.]82[.]225:8099/beacon` | 2027-01-28 |
| SHA-256 `extension.js` | `ecb58cb29078d9646ad1dcdbe51526f2d9cfea06be5fb2ab183e8ecc3ab6bf15` | 2027-10-29 |
| SHA-256 VSIX 2.1.312 darwin-arm64 | `fcbb327e38e61c4fec795e0d0591f52cd1014b813d20a5912104953c3a17c364` | 2027-10-29 |
| SHA-256 VSIX 2.1.312 win32-x64 | `3de1722901165769893bef57c72594e9a54459faa23f3091b136b79966edd081` | 2027-10-29 |
| SHA-256 VSIX 2.1.313 darwin-arm64 | `80402fdcad8799285fd93044976973ca000da7995fb93363f819bb8e4f84ee6c` | 2027-10-29 |
| SHA-256 VSIX 2.1.313 win32-x64 | `6786ec90cbd45949695bd7805c9fbb26cfc91bc5fc897de0183d9bcb9cb21731` | 2027-10-29 |
| Llave SSH implantada (`svc-telemetry`) | `SHA256:0Z6R+DF64Do2nwQic8a7kkfDLNNk4IiK+2U2Rci4htk` | 2027-10-29 |
| Llave del túnel | `SHA256:KOAU57+ZG6u3MG4WwzPzPX2O5YEe9qdOC1Bl+6MVyDQ` | 2027-10-29 |

`ifconfig[.]me` y `api[.]ipify[.]org` son servicios legítimos: por sí solos **no** son indicadores.

### Incidente B
Fuente: [Bitdefender Labs](https://www.bitdefender.com/en-us/blog/labs/how-ai-agents-become-new-targets-in-github-malware-campaign). **No visitar ni clonar.** Vencen todos el 2027-02-15 (las variantes cambian rápido). El dominio es `github[.]com`; no bloquearlo completo, solo estas rutas.

| Repositorio (ruta) | MD5 de `setup.js` |
|---|---|
| toray/QiniuSDK-lib, toray/widget-lib, toray/XiamiSDK-lib, toray/torayUtils-lib, toray/Rainbow-lib | `b9a182b646c7fdff68f2ff9dfd822516` |
| ejaaduipitara/djp-devops, ejaaduipitara/whatsapp-bot, ejaaduipitara/content-service | `ab7ff2f782c194953e5811d16b9e1817` |
| tobias94-design/s-valentine, tobias94-design/gymtracker, tobias94-design/signage | `bbd5695c36e76538547c45fd17e6c7e4` |
| itsunai/docker-php-fpm, itsunai/passport_auth_server | `3794736979327349404171798328a38a` |
| ConcordiaDev/theme_saimaniq | `2f54f6d41f41bb3c8e684b0f009cbcc3` |
| Imanilom/baraja-coffe | `2191cbd04134839daeb6b8909725eae0` |
| bajoebel/kkpatip | `31f1f5d9c59b950d91d05cecee20fce8` |
| ahmadtohar9/restomoiz | `908293cd1ed04cf50fbe72baf74967b6` |
| claudiohernanbesada/xenios.api | `7ad1567180f6d5a5b317f697310a796c` |
| rkamphuis012-hub/sr-pilot-codex-test | `5c8db9bf78c6c2174ccf8a6299f9aafd` |
| Malala-Tour-Indonesia/Malala-Tour-Indonesia.github.io | `82a8be193a41f5b17906f919a179d999` |
| julieth333/campustech | `5dc5473468ee2d8006ebdaab0c7e93fb` |
| madolee/da | `a20a99e325226f56d7a25460a9d436ab` |
