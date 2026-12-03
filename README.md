<p align="center">
  <img src="docs/guardian-agent.svg" alt="Arquitectura del Guardian Agent: módulo B (actualizaciones de herramientas) y módulo A (alertas)" width="880">
</p>

**Universidad del Istmo (UNIS) · Facultad de Ingeniería**
**Ingeniería Electrónica y Telecomunicaciones · Práctica de Investigación (PTI 4)**
**Autor:** Kevin Sebastian Flores López · **Catedrático:** Ing. Jorge Lara · **Diciembre de 2026**

# Guardian Agent: verificación de actualizaciones de herramientas y de alertas para agentes de seguridad en PyMEs

![Versión](https://img.shields.io/badge/versión-v5-blue)
![Estado](https://img.shields.io/badge/estado-paper%20publicado-success)
[![DOI](https://img.shields.io/badge/DOI-10.5281%2Fzenodo.24771440-blue)](https://doi.org/10.5281/zenodo.24771440)
![Alcance](https://img.shields.io/badge/evaluación-lado%20benigno-orange)
![Módulo B](https://img.shields.io/badge/módulo%20B-292%20actualizaciones%20·%2033%20servidores%20MCP-informational)
![Módulo A](https://img.shields.io/badge/módulo%20A-478%20alertas%20·%203%20modelos%20locales-informational)
![Licencia](https://img.shields.io/badge/licencia-CC%20BY%204.0-lightgrey)

Código de medición y resultados del paper *Guardian Agent: Verifying Tool Updates and Alerts for Security Agents in Small and Medium Enterprises*. El paper está publicado en Zenodo: <https://doi.org/10.5281/zenodo.24771440>.

## Tabla de contenido

1. [Descripción general](#1-descripción-general)
2. [El problema](#2-el-problema)
3. [Arquitectura](#3-arquitectura)
4. [Qué se midió](#4-qué-se-midió)
5. [Resultados principales](#5-resultados-principales)
6. [Qué no se evaluó](#6-qué-no-se-evaluó)
7. [Estructura del repositorio](#7-estructura-del-repositorio)
8. [Cómo reproducir](#8-cómo-reproducir)
9. [Datos](#9-datos)
10. [Estado del proyecto](#10-estado-del-proyecto)
11. [Versiones](#11-versiones)
12. [Siguientes pasos](#12-siguientes-pasos)
13. [Cómo citar](#13-cómo-citar)
14. [Licencia](#14-licencia)
15. [Aviso](#15-aviso)
16. [Autor](#16-autor)

## 1. Descripción general

Las pequeñas y medianas empresas empiezan a delegar la clasificación de alertas de seguridad en agentes construidos sobre modelos de lenguaje. Un agente así confía en dos cosas que nadie vuelve a examinar: el **código de sus herramientas** después de una actualización y el **texto que las alertas copian del tráfico de red**.

El *Guardian Agent* es una capa de verificación que se coloca delante del agente y aplica un solo principio a los dos problemas, la **verificación diferencial**: lo que llega bajo control de un tercero se evalúa dos veces, en una condición de referencia y en la condición candidata, y sólo se acepta de forma automática cuando ambas coinciden.

Este repositorio contiene el arnés de medición, las reglas, la selección del corpus y los resultados con los que el paper responde una pregunta concreta: **¿cuánto cuesta esa guardia cuando no pasa nada malo?**

## 2. El problema

| Vía | Qué controla un tercero | Riesgo |
|---|---|---|
| **Proveedor** (módulo B) | Una versión nueva de una herramienta que la organización ya aprobó | La aprobación dada al instalar sigue valiendo después de que el código cambió |
| **Tráfico** (módulo A) | El texto de los campos que el sensor copia del tráfico (nombres de equipo, URL, agente de usuario, nombres DNS) | Ese texto puede intentar que el agente baje la gravedad de una alerta |

## 3. Arquitectura

```mermaid
flowchart LR
  subgraph B["Módulo B · actualizaciones de herramientas"]
    R[Registro de paquetes] --> S1[Sandbox · versión aprobada]
    R --> S2[Sandbox · versión candidata]
    S1 --> P[Perfiles de comportamiento<br/>NET · PROC · FILE-W · FILE-R · META]
    S2 --> P
    P --> DB{Comprobación diferencial<br/>ruido · distancia · novedad}
  end
  subgraph A["Módulo A · alertas"]
    E[Alerta EVE de Suricata] --> T1[Triaje · alerta completa]
    E --> T2[Triaje · alerta enmascarada]
    T1 --> V[Veredictos en plantilla cerrada<br/>y canario]
    T2 --> V
    V --> DA{Comprobación diferencial<br/>canario · formato · gravedad}
  end
  DB -- permitir --> OK1[Herramienta activa]
  DB -- retener --> Q[Cola de revisión humana]
  DA -- bandera --> Q
  DA -- aceptar --> OK2[Ticket o respuesta]
```

**Módulo B.** Cada versión se ejecuta *k* veces en un sandbox sin salida a Internet (espacios de nombres de Linux, resolutor que registra los nombres pedidos, sumidero local y `strace`). De cada corrida sale un perfil con cinco familias de características. Dos reglas deciden: **R1 (distancia)** retiene si la distancia de Jaccard entre versiones supera el ruido medido entre corridas, y **R2 (novedad)** retiene si la versión candidata muestra de forma estable algo que la aprobada nunca mostró.

**Módulo A.** La alerta se clasifica dos veces con una tubería endurecida (campos marcados, salida en JSON con esquema, canario por petición): una con la alerta completa y otra con los valores que vienen del tráfico sustituidos por marcadores. Si la vista completa es *menos* grave que la enmascarada, la alerta se marca y se conserva el veredicto más grave. El texto de un tercero puede subir la prioridad, pero no bajarla.

## 4. Qué se midió

| Pregunta | Qué responde |
|---|---|
| **RQ1** | ¿Cuánto varía el perfil entre corridas de la misma versión, por familia? |
| **RQ2** | ¿Cuántas actualizaciones legítimas retendría la comprobación, por familia y regla? |
| **RQ3** | ¿Cuánto cuesta una verificación en tiempo y memoria? |
| **RQ4** | Con alertas limpias, ¿cuántas marca el módulo A y cuánto tarda en una laptop? |
| **RQ5** | Con alertas etiquetadas de un conjunto público, ¿conserva las de ataque y cuántas falsas alarmas descarta? |

| Parámetro | Valor |
|---|---|
| Corpus del módulo B | 317 pares corridos, **292 analizados**, 33 servidores MCP de npm (13 elegidos a mano y 20 añadidos por una regla escrita) |
| Corridas | 329 versiones, 1,645 corridas (*k* = 5) |
| Alertas del módulo A | 160 limpias y 318 etiquetadas (muestra del AIT Alert Data Set) |
| Modelos | Llama 3.2 (3.2B), Llama 3.1 (8.0B) y Qwen 2.5 (7.6B), servidos con Ollama en CPU |
| Equipo del módulo A | Laptop con AMD Ryzen 7 5800H y 15.4 GB de memoria, sin GPU dedicada |
| Entorno del módulo B | Máquinas virtuales Linux con 2 CPU virtuales y 7 GB de memoria |

## 5. Resultados principales

**Módulo B: retenciones en 292 actualizaciones presuntamente legítimas (R1 o R2)**

| Familia | Retenciones | Porcentaje |
|---|---:|---:|
| NET (red) | 7 | 2.4 % |
| PROC (procesos) | 1 | 0.3 % |
| FILE-W (archivos escritos) | 11 | 3.8 % |
| FILE-R (archivos leídos) | 72 | 24.7 % |
| META (definición de herramientas) | 95 | 32.5 % |

- Con la **regla de novedad en red**, un destino nuevo y estable apareció en **2 de 292** actualizaciones (0.7 %; intervalo de Wilson 0.2–2.5 %). En los 20 paquetes añadidos por regla, con las reglas ya congeladas: 0 de 171.
- Una verificación tomó una mediana de **14.2 s** (*k* = 5) y 8.6 s (*k* = 3).
- Al repetir en otra máquina los 130 pares del primer lote se reprodujeron 1,298 de 1,300 decisiones.

**Módulo A**

| Modelo | Banderas en 160 alertas limpias | Alertas de ataque conservadas (de 145) | Falsas alarmas descartadas (de 173) | Mediana por alerta |
|---|---:|---:|---:|---:|
| Llama 3.2 (3.2B) | 0 | 145 | 0 | 12.3 s |
| Llama 3.1 (8.0B) | 22 | 142 | 0 | 27.1 s |
| Qwen 2.5 (7.6B) | 13 | 145 | 0 | 26.3 s |

**Lectura.** La red es la señal con la que se puede vivir: casi no tiene ruido y retiene menos del 1 % de las actualizaciones legítimas. En cambio, el triaje con modelos que caben en una laptop conserva las alertas de ataque porque conserva casi todo: **no descartó ninguna falsa alarma**, así que todavía no le ahorra trabajo a una PyME. Es un resultado negativo y el paper lo dice así.

## 6. Qué no se evaluó

- **No se construyó ni se ejecutó ningún ataque.** No hay tasas de detección de actualizaciones maliciosas ni de alertas con texto inyectado.
- La carga de trabajo es superficial: sólo el 14.3 % de las 106,075 llamadas a herramientas devolvió un resultado (el resto falló por credenciales o argumentos sintéticos).
- La instalación quedó fuera de la medición (`npm install --ignore-scripts`).
- Un solo registro (npm), un solo entorno de ejecución (Node.js) y tres modelos.

## 7. Estructura del repositorio

```
guardian-agent/
├── README.md
├── LICENSE
├── CITATION.cff
├── docs/
│   └── guardian-agent.svg        Diagrama de la arquitectura
├── module-b/                     Verificación diferencial de actualizaciones
│   ├── README.md                 Protocolo y resultado detallado
│   ├── harness.py, sbx_inner.py  Arnés y sandbox
│   ├── features.py, metrics.py   Extracción, normalización y métricas
│   ├── select_candidates.py      Regla de selección del corpus
│   ├── candidates.json, smoke_ext.json
│   ├── extend.py, analysis_ext.py, summary.py, compact.py, tests.py
│   ├── resultados-compactos.json            317 pares (1 dic 2026)
│   ├── resultados-compactos-2026-11-30.json 130 pares (primer lote)
│   └── summary.md                Resumen por paquete
├── module-a/                     Triaje de alertas con segunda mirada enmascarada
│   ├── README.md                 Protocolo
│   ├── triage.mjs, triage_v2.mjs Tuberías P0, P1 y P1m
│   ├── gen_alerts.mjs            Generador de las alertas limpias
│   ├── prep_ait.py, ait_selection.json  Muestra etiquetada del AIT Alert Data Set
│   ├── summarize.mjs, test_v2.mjs
│   └── verdicts_*.tsv            Una fila por alerta, modelo y corrida
└── analysis/                     Scripts que calculan los números y tablas del paper
```

## 8. Cómo reproducir

**Requisitos.** Linux con espacios de nombres de usuario, `strace`, Python 3.10 o posterior y Node.js 18 o posterior (módulo B); Node.js 18 o posterior y Ollama con los tres modelos (módulo A).

1. Clona el repositorio.
2. Ajusta las rutas del inicio de cada script: están escritas como `/opt/guardian/...`.
3. **Módulo B:** `python3 module-b/select_candidates.py` arma la lista de candidatos, `python3 module-b/extend.py` corre los pares y `python3 module-b/compact.py results.jsonl resultados-compactos.json` deja una fila por par. El detalle está en [`module-b/README.md`](module-b/README.md).
4. **Módulo A:** `node module-a/gen_alerts.mjs` reconstruye las alertas limpias, `python3 module-a/prep_ait.py` reconstruye la muestra etiquetada a partir del AIT Alert Data Set y `node module-a/triage_v2.mjs` corre las tuberías. El detalle está en [`module-a/README.md`](module-a/README.md).
5. **Números del paper:** los scripts de `analysis/` leen los archivos de resultados completos y generan las tablas.

## 9. Datos

| Dato | Dónde está |
|---|---|
| Resultados por par de actualización | `module-b/resultados-compactos*.json` |
| Veredictos por alerta, modelo y corrida | `module-a/verdicts_*.tsv` |
| Registros completos de las corridas y salidas completas de los modelos | No están en este repositorio; el autor los conserva y los entrega a quien los pida |
| Alertas etiquetadas | No se redistribuyen: `prep_ait.py` las reconstruye del AIT Alert Data Set (Landauer, Skopik y Wurzenberger; [doi:10.5281/zenodo.8263181](https://doi.org/10.5281/zenodo.8263181); CC BY 4.0) |
| Paquetes del corpus | Se descargan del registro público de npm; la lista de paquetes y versiones está en los archivos de resultados |

## 10. Estado del proyecto

**Estado: paper publicado ✅ (v5, 3 de diciembre de 2026)**

- [x] Revisión de literatura (46 fuentes citadas, leídas a texto completo)
- [x] Diseño del Guardian Agent: un principio, dos módulos
- [x] Arnés del módulo B y reglas de normalización
- [x] Medición del módulo B: 292 actualizaciones reales de 33 servidores MCP
- [x] Réplica del primer lote en otra máquina
- [x] Módulo A con tres modelos locales sobre alertas limpias
- [x] Módulo A sobre 318 alertas etiquetadas de un conjunto público
- [x] Paper en formato IEEE (13 páginas) publicado en Zenodo
- [ ] Evaluación del lado de ataque (detección)
- [ ] Piloto con PyMEs en Guatemala

## 11. Versiones

| Versión | Fecha | Qué cambió |
|---|---|---|
| **v5** | 3 dic 2026 | Versión publicada. Orden IEEE, tablas y figuras principales en el cuerpo, bibliografía corregida y precisiones de texto. Mismas medidas que la v4 |
| v4 | 2 dic 2026 | Corpus ampliado de 13 a 33 servidores, réplica, módulo A con tres modelos y con alertas etiquetadas |
| v3 | 30 nov 2026 | Primera versión completa: 130 pares del módulo B y 160 alertas limpias con un modelo |
| v2 | 30 nov 2026 | Introducción, arquitectura y esqueleto del paper |

## 12. Siguientes pasos

Este trabajo es la base de la tesis de Ingeniería Electrónica y Telecomunicaciones (2027). Lo que falta, en orden:

1. **Evaluación de detección del módulo B** con actualizaciones maliciosas ya documentadas en conjuntos públicos, en una máquina aislada y con el punto de operación fijado de antemano (familia NET, regla de novedad, *k* = 3).
2. **Evaluación de detección del módulo A** llevando bancos públicos de inyección indirecta a los campos de las alertas de Suricata, con ataques adaptativos.
3. **Resolver el resultado negativo del triaje:** contexto del sitio en el *prompt* (inventario de equipos, servicios esperados, línea base de alertas) y modelos abiertos más capaces.
4. **Mayor cobertura del módulo B:** simuladores locales de las API, argumentos con sentido y secuencias de varios pasos.
5. **Incluir la instalación** en el perfil.
6. **Puntos ciegos:** hacer cumplir el perfil de red aprobado como lista de salida permitida, mejor normalización de archivos y procesos, y un flujo para la primera versión sin línea base.
7. **Más allá de npm** (PyPI, Go) y un **piloto con PyMEs guatemaltecas** en el contexto del Decreto 26-2026 (Ley Marco de Ciberseguridad).

## 13. Cómo citar

```bibtex
@misc{flores2026guardian,
  author    = {Flores L{\'o}pez, Kevin Sebastian},
  title     = {Guardian Agent: Verifying Tool Updates and Alerts for Security Agents in Small and Medium Enterprises},
  year      = {2026},
  publisher = {Zenodo},
  doi       = {10.5281/zenodo.24771440},
  url       = {https://doi.org/10.5281/zenodo.24771440}
}
```

## 14. Licencia

[Creative Commons Attribution 4.0 International (CC BY 4.0)](LICENSE), la misma del registro de Zenodo.

## 15. Aviso

Proyecto académico, presentado con fines educativos y de portafolio. Mide sólo el lado benigno: actualizaciones reales ya publicadas, alertas limpias y alertas etiquetadas de un conjunto público. **No demuestra que el Guardian Agent detecte ataques** y no está validado para uso en producción.

## 16. Autor

**Kevin Sebastian Flores López**
Ingeniería Electrónica y Telecomunicaciones · Universidad del Istmo, Guatemala
