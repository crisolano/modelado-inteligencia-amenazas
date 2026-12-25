# Modelado de amenaza: Kali365 (phishing como servicio contra Microsoft 365)

**TLP:CLEAR** · Ejercicio académico defensivo · Verificación de fuentes: 25-dic-2026 · Artefacto: `Kali365_AttackFlow_v4.json`

## 1. Ficha del caso

| Etiqueta | Afirmación | Fuente |
|---|---|---|
| HECHO | Plataforma de phishing como servicio vista por primera vez en abril de 2026 y distribuida principalmente por Telegram. | FBI, MITRE |
| HECHO | Entrega señuelos generados con IA, plantillas de campaña, panel de seguimiento y captura de tokens OAuth. | FBI |
| HECHO | La víctima introduce un código de dispositivo en la página real de Microsoft y completa su MFA; el atacante recibe tokens de acceso y renovación para Outlook, Teams y OneDrive. | FBI |
| HECHO | Variante adversario en el medio que captura cookies de sesión; proxy inverso en Cloudflare Workers. | MITRE S9044 |
| HECHO | Borra notificaciones con reglas de buzón, enumera buzones por Graph (User-Agent `kali365-live/1.0.0`) y busca frases semilla y llaves de API. | MITRE S9044 |
| HECHO | MITRE registra también las marcas Octopi365 y Freedom365. | MITRE S9044 |
| HIPÓTESIS | Las llaves halladas en el buzón se usan contra servicios de IA (AML.T0012, AML.T0034). Ninguna fuente lo afirma. | Nuestra |
| HIPÓTESIS | Con la identidad robada se consulta al asistente o agente de IA conectado (AML.T0085). | Nuestra |
| SUPOSICIÓN | La organización modelada usa Microsoft 365 con Entra ID, tiene auditoría unificada activa y puede consultar los registros de inicio de sesión. | Nuestra |
| SUPOSICIÓN | Los pagos a terceros se gestionan, al menos en parte, por correo. | Nuestra |

T1657 (robo financiero) es inferencia nuestra: la ficha S9044 no lista la técnica.

## 2. Alcance y activos

**Dentro:** identidad y tokens OAuth de Microsoft 365, sesiones de navegador, buzones, secretos guardados en correo, llaves y asistentes de IA, decisiones de pago y relación con terceros.

**Fuera:** endpoints comprometidos por otra vía, infraestructura del operador del kit, pruebas contra sistemas de terceros, atribución.

## 3. Cadena F0-F5

| Fase | Qué pasa | Técnicas | Ventana |
|---|---|---|---|
| F0 Preparación | Alquiler del kit y señuelos con IA | T1683.001 | Abierta: solo inteligencia |
| F1 Contacto | Correo que suplanta documentos compartidos; código de dispositivo | T1566.002, T1204.004 | Abierta |
| F2 Entrada | Tokens OAuth o, en la variante, cookies | T1528, T1550.001, T1539 | Abierta |
| F3 Consolidación | Reglas de buzón que ocultan alertas | T1564.008 | Abierta |
| F4 Expansión y uso | Enumeración, secretos, BEC redactado con IA; [HIPÓTESIS] abuso de IA | T1087.003, T1552.001, T1683.001, AML.T0012, AML.T0085 | Última oportunidad |
| F5 Impacto | Fraude; [HIPÓTESIS] costos de IA | T1657, AML.T0034 | Cerrada |

## 4. Matriz de cobertura

Las mitigaciones M/AML.M y las estrategias DET son publicadas por MITRE; lo marcado "Propuesta nuestra" no lo es. Los nombres de logs y operaciones son propuesta nuestra y deben confirmarse en cada tenant. D3FEND se eligió de la lista entregada en clase; la asignación a cada técnica es juicio nuestro, no un mapeo oficial.

| # | Técnica | Mitigación | Detección y log | D3FEND | Prueba defensiva | Brecha |
|---|---|---|---|---|---|---|
| F0 | T1683.001 | **M1056**: Pre-compromise: no hay control preventivo directo. Propuesta nuestra: asignar responsable a las alertas FBI/CERT y vigilar dominios y marcas suplantadas. | **DET0917**. Fuentes externas: alertas FBI/CERT, registros de transparencia de certificados y de dominios nuevos parecidos a la marca. MITRE advierte que casi todo ocurre fuera de nuestra visibilidad. FP: Dominios legítimos de proveedores o campañas propias de marketing. | **D3-DNRA**: Reputación de nombres de dominio para bloquear infraestructura señalada por inteligencia. | Ejercicio de mesa: entregar la alerta del FBI y medir los días hasta una decisión con responsable. | Sin telemetría propia; la detección real empieza en F1. |
| F1 | T1566.002 | **M1054 M1021 M1017**: SPF, DKIM y DMARC; filtrado de enlaces; entrenamiento sobre correos de documentos compartidos. | **DET0107**. Defender for Office 365: EmailEvents, EmailUrlInfo y UrlClickEvents (correo con enlace seguido de clic). FP: Avisos reales de SharePoint, DocuSign o Adobe Sign. | **D3-EF D3-UA**: Filtrado de correo y análisis de URL. | Simulación de concienciación autorizada con dominio propio; medir tasa de reporte. | Enlaces alojados en servicios legítimos (p. ej. Cloudflare Workers) evaden la reputación. |
| F1 | T1204.004 | **M1021**: Restrict Web-Based Content. M1031 y M1038, también publicadas, apuntan a descargas y ejecución local y no frenan pegar un código en una web. Propuesta nuestra: regla 'nadie legítimo te pide pegar un código'. | **DET0340**. DET0340 está orientada a pegar comandos en una consola. Propuesta nuestra: Entra ID SigninLogs con AuthenticationProtocol == 'deviceCode', correlacionado en el tiempo con UrlClickEvents del mismo usuario. FP: Salas de reuniones, televisores, Azure CLI y otros usos legítimos del código de dispositivo. | **D3-MA**: Análisis del mensaje: marcar correos que traen un código y piden introducirlo en otra página. | Enviar a un buzón de prueba un correo inofensivo con un código ficticio y comprobar que se marca y se reporta. | Si el usuario usa un dispositivo personal no hay clic registrado. |
| F2 | T1528 | **M1047 M1017**: Auditar aplicaciones y permisos OAuth; entrenamiento. Propuesta nuestra (según FBI): Acceso condicional que bloquee el flujo de código de dispositivo y la transferencia de autenticación. | **DET0515**. Entra ID sign-in logs: authenticationProtocol = deviceCode (SigninLogs y AADNonInteractiveUserSignInLogs), con IP, país o aplicación no habituales. FP: Usos legítimos inventariados del flujo; viajes; salida por VPN. | **D3-APA D3-ANET**: Administración de políticas de acceso y umbrales sobre eventos de autenticación. | Con una cuenta de prueba propia, iniciar 'az login --use-device-code' y verificar que la política lo bloquea y queda en el log. | Cuentas excluidas de la política (excepciones y emergencia). |
| F2 | T1550.001 | **M1036 M1047 M1013**: Restringir tokens fuera del contexto esperado, auditar y ligar tokens (token protection). Análisis nuestro: ligar el token no ayuda si se emitió al dispositivo del atacante. | **DET0185**. AADNonInteractiveUserSignInLogs y MicrosoftGraphActivityLogs: misma sesión desde IP o cliente nuevo; User-Agent kali365-live/1.0.0 (publicado por MITRE). FP: Cambios de red móvil, proxies corporativos; el User-Agent es trivial de cambiar. | **D3-CR D3-ST**: Revocación de credenciales y cierre de sesiones. | En cuenta de prueba: revokeSignInSessions y medir cuánto tarda en fallar el acceso. | El access token ya emitido puede seguir válido hasta expirar si no hay Continuous Access Evaluation. |
| F2 | T1539 | **M1032 M1054 M1047**: MFA resistente a phishing (FIDO2/passkeys), sesiones cortas y auditoría de inicios. | **DET0509**. Entra ID SigninLogs y Identity Protection (riskDetections, p. ej. anomalousToken, unfamiliarFeatures): sesión reutilizada desde otra IP, ASN o User-Agent. FP: VPN, CGNAT, cambio entre wifi y datos. | **D3-MFA D3-TB D3-WSAA**: MFA, ligado de token y análisis de actividad de sesión web. | Inventariar métodos de MFA phishables; probar que una cuenta piloto solo admite FIDO2. | FIDO2 no protege el flujo de código de dispositivo; son dos controles distintos. |
| F3 | T1564.008 | **M1047**: Auditar reglas de buzón (Get-InboxRule) de forma periódica. | **DET0192**. Microsoft 365 Unified Audit Log: New-InboxRule, Set-InboxRule, UpdateInboxRules con borrar, mover o marcar como leído. FP: Reglas personales de orden de correo. | **D3-UBA D3-RC**: Análisis de comportamiento del usuario y restauración de la configuración. | Crear en un buzón de prueba una regla inofensiva sobre un asunto ficticio y medir el tiempo hasta la alerta. | Requiere auditoría activa y alguien que atienda la alerta. |
| F4 | T1087.003 | **sin mitigación publicada**: Sin mitigación publicada. Propuesta nuestra: mínimo privilegio en roles de Exchange y consentimiento de administrador para permisos Graph de correo. | **DET0229**. DET0229 cubre GAL y PowerShell. Propuesta nuestra: MicrosoftGraphActivityLogs (ráfagas sobre /users y buzones) y UAL MailItemsAccessed. FP: Herramientas de migración, respaldo y eDiscovery. | **D3-RAPA D3-AZET**: Análisis de patrones de acceso a recursos y umbrales de autorización. | Con una app de prueba propia, listar usuarios del tenant de laboratorio y confirmar que aparece en el log. | Los logs de Graph deben habilitarse y tienen costo. |
| F4 | T1552.001 | **M1047 M1027 M1017**: Buscar secretos expuestos, prohibir guardarlos en correo o archivos y entrenar. | **DET0307**. DET0307 cubre archivos en equipos, no buzones. Propuesta nuestra: UAL SearchQueryInitiatedExchange y MailItemsAccessed con términos como seed, api key; DLP de Purview. FP: Auditorías y eDiscovery legítimos. | **D3-CS D3-CRO**: Depuración de credenciales expuestas y rotación. | Sembrar una llave falsa (canario) en un buzón de prueba y verificar que DLP la detecta. | La búsqueda con token robado puede no registrar el texto consultado. |
| F4 | T1683.001 | **M1056**: Pre-compromise. Propuesta nuestra: verificar fuera de banda toda solicitud de pago o de datos, sin importar lo bien escrita que esté. | **DET0917**. DET0917 no ve el texto generado. Propuesta nuestra: EmailEvents y MailItemsAccessed: respuesta a un hilo financiero desde IP o sesión nueva. FP: Usuario legítimo escribiendo desde un equipo nuevo o usando asistentes de redacción. | **D3-MA D3-SRA**: Análisis de mensajes y reputación del remitente. | Ejercicio con hilo ficticio de proveedor: comprobar que Finanzas llama al número ya registrado. | El correo sale de la cuenta legítima: SPF, DKIM y DMARC pasan. |
| F4 | AML.T0012 | **AML.M0019 AML.M0005**: Controlar el acceso a modelos y datos en producción y en reposo; llaves de vida corta. | **sin estrategia de detección publicada en ATLAS (propuesta nuestra)**. Logs de auditoría y uso del proveedor de IA: llamadas con la llave desde IP, región o modelo no habituales. FP: Despliegues nuevos, cambios de IP de salida, pruebas de carga. | **D3-CR D3-CRO**: Revocación y rotación de llaves. | Revocar una llave de laboratorio y verificar que la siguiente llamada falla y queda registrada. | Hipótesis: ninguna fuente dice que Kali365 use llaves de IA. |
| F4 | AML.T0085 | **AML.M0024 AML.M0026 AML.M0027 AML.M0028 AML.M0032**: Telemetría de IA, gestión del acceso del agente (propio y delegado), control de acceso por herramienta y segmentación. | **sin estrategia de detección publicada en ATLAS (propuesta nuestra)**. Logs del asistente (UAL CopilotInteraction si es Microsoft 365 Copilot; trazas de herramientas y RAG): volumen o temas atípicos tras un inicio riesgoso. FP: Cierres de mes, incorporaciones, usuarios intensivos. | **D3-RAPA D3-UAP**: Análisis de acceso a recursos y permisos de cuenta. | Pedir al asistente, con usuario de prueba, un documento canario fuera de su rol y verificar negación y registro. | Hipótesis; con identidad robada las consultas parecen del usuario. |
| F5 | T1657 | **M1018 M1017**: Limitar quién aprueba pagos, doble aprobación fuera del correo y entrenamiento. | **DET0495**. ERP o banca: alta o cambio de cuenta beneficiaria; correlacionar con inicio riesgoso y regla de buzón del solicitante. FP: Cambios legítimos de cuenta de proveedores. | **D3-UBA**: Análisis de comportamiento sobre quien solicita y aprueba (cobertura parcial: D3FEND no modela el control de negocio). | Simulacro con proveedor ficticio: cambio de cuenta que debe rechazarse sin confirmación telefónica. | Depende de personas; la urgencia y la jerarquía lo saltan. |
| F5 | AML.T0034 | **AML.M0004 AML.M0019 AML.M0036**: Límites de volumen y tasa, control de acceso y topes de consumo por carga de trabajo. | **sin estrategia de detección publicada en ATLAS (propuesta nuestra)**. Facturación y métricas del proveedor de IA: tokens y costo por llave e identidad, alerta de presupuesto. FP: Lanzamientos o trabajos por lotes. | **D3-ISVA D3-CR**: Análisis de volumen de sesiones entrantes y revocación de la llave. | Fijar un presupuesto mínimo en el proyecto de laboratorio y comprobar que la alerta llega. | Hipótesis; las alertas de costo llegan con retraso. |

## 5. Tres puntos de ruptura

1. **R1 (F2): bloquear el flujo de código de dispositivo y la transferencia de autenticación** con Acceso condicional, auditando antes el uso legítimo y excluyendo las cuentas de emergencia (FBI). Evita los tokens (T1528). No cubre la variante de cookies, que requiere MFA resistente a phishing.
2. **R2 (F3): alerta de reglas de buzón más revocación de sesiones y tokens.** Cubre las dos vías de entrada. Evidencia exigida: tiempos de detección y revocación medidos en cuenta de prueba.
3. **R3 (F4): verificación fuera de banda de pagos y cambios bancarios.** Funciona aunque el correo sea convincente y salga de una cuenta legítima.

## 6. Ángulo de IA

- **La IA del lado atacante** baja el esfuerzo de crear señuelos (FBI) y, según MITRE, apoya la redacción para fraude. La buena redacción deja de ser señal fiable: hay que defender el proceso (código, sesión, pago), no el estilo del texto.
- **La IA de la organización como objetivo** (HIPÓTESIS): un asistente con acceso delegado amplía lo que alcanza una identidad robada. Controles ATLAS: AML.M0024, M0026, M0027, M0028 y M0032.
- **ATLAS no publica estrategias de detección**: las detecciones de las acciones AML son propuestas nuestras. AML.T0055 y AML.T0048.000 (equivalentes citados en v3) no tienen mitigación ATLAS publicada.

## 7. Riesgo residual

- Las excepciones al bloqueo del código de dispositivo siguen expuestas.
- Revocar sesiones invalida tokens de renovación; un token de acceso ya emitido puede durar hasta expirar si no hay Continuous Access Evaluation.
- El ligado de token no protege cuando el token se emite directamente al dispositivo del atacante (análisis nuestro).
- El correo enviado desde la cuenta comprometida supera SPF, DKIM y DMARC.
- F0 queda casi fuera de nuestra visibilidad y F5 depende de personas.
- Las tres hipótesis de IA no tienen evidencia; no justifican gasto sin revisar antes qué IA y qué llaves existen.
- Ninguna prueba defensiva de la matriz se ha ejecutado: la cobertura es de diseño, no demostrada.

## 8. Notas de verificación sobre v3

v3 se conserva sin cambios en v4. Los identificadores de técnica revisados existen y sus nombres coinciden. Diferencias con las fuentes vigentes:

- **TA0005** hoy se llama **Stealth**, no "Defense Evasion" (ATT&CK v20.2).
- **T1550.001** figura solo bajo Lateral Movement (TA0008); v3 le asigna `tactic_id` TA0005.
- **AML.M0024** hoy es "AI Telemetry Logging and Monitoring" y **AML.M0028** "Enforce Access Controls for AI Agent Tools" (ATLAS 2026.12; v3 usó 2026.07).

## 9. Fuentes

| Fuente | Enlace | Confianza |
|---|---|---|
| FBI IC3, PSA I-052126-PSA, 21-may-2026 | https://www.ic3.gov/PSA/2026/PSA260521 | Primaria, leída |
| MITRE ATT&CK, Kali365 (S9044), v1.0, modificada 31-jul-2026 | https://attack.mitre.org/software/S9044/ | Primaria, leída |
| MITRE ATT&CK v20.2, páginas de técnica (mitigaciones y estrategias DET) | https://attack.mitre.org/techniques/enterprise/ | Primaria, leída |
| MITRE ATLAS data 2026.12 | https://github.com/mitre-atlas/atlas-data/tree/main/dist/v6 | Primaria, leída |
| D3FEND, lista entregada en clase (CSV) | https://d3fend.mitre.org/ | Archivo de clase; no contrastado con el sitio |

**TLP:CLEAR**
