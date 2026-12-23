# Theia Audit — Plataforma Multi-Vendor de Auditoria, Topologia & Exposição de Firewalls

![Python](https://img.shields.io/badge/Python-3.12+-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-Modular-009688?logo=fastapi&logoColor=white)
![SQLite](https://img.shields.io/badge/SQLite-Local_DB-003B57?logo=sqlite&logoColor=white)
![Frontend](https://img.shields.io/badge/SPA-HTML5_%2B_ES_Modules-6D5DFC)
![Multi-Vendor](https://img.shields.io/badge/Firewalls-8_Vendors-7C3AED)
![Privacy](https://img.shields.io/badge/100%25_Local-Zero_Cloud-10B981)

O **Theia Audit** é uma plataforma web local de auditoria, documentação técnica, topologia e gestão de exposição para **firewalls Multi-Vendor**, projetada para operar com privacidade total (**100% local, zero cloud**).

Sem Node.js e sem bundlers, combina back-end **FastAPI modular** + **SQLite** (snapshots brutos imutáveis com overrides pontuais) e interface **SaaS Dual-Theme** (*Dark Violet* & *Soft Light*) com geração automática de entregáveis (**PDF, Word `.docx`, Excel `.xlsx`, PowerPoint `.pptx`, Panorama HTML/PDF e Relação de Regras**).

---

## Telas da Plataforma

### Visão Geral (Dashboard Executivo & Evolução CIS)
![Visão Geral — Dashboard Theia Audit](docs/screenshots/01-visao-geral-dashboard.jpg)

| Panorama Executivo & Edição Direta (FortiGate) | Firmware (EoS) & Triagem de CVEs (MikroTik) |
| :---: | :---: |
| ![Panorama Executivo FortiGate](docs/screenshots/02-panorama-executivo-fortigate.jpg) | ![Firmware e CVEs MikroTik](docs/screenshots/03-firmware-cves-mikrotik.jpg) |

| Base Local de CVEs Multi-Vendor (NVD + CISA KEV) | Estúdio de Relatórios & Slides (.pdf / .docx / .xlsx / .pptx) |
| :---: | :---: |
| ![Base Local de CVEs](docs/screenshots/04-base-local-cves.jpg) | ![Estúdio de Relatórios e Slides](docs/screenshots/05-estudio-relatorios-slides.jpg) |

| Topologia Lógica Interativa (Mermaid v11) & Matriz Inter-VLAN | Comparativo Histórico (Diff entre Snapshots) |
| :---: | :---: |
| ![Topologia Interativa Mermaid](docs/screenshots/06-topologia-interativa-mermaid.png) | ![Comparativo Histórico Diff](docs/screenshots/07-comparativo-historico-diff.jpg) |

### Suporte Multi-Vendor & Sidebar Colapsável (Cisco ASA)
![Panorama Executivo Cisco ASA com sidebar colapsada](docs/screenshots/08-panorama-cisco-asa-colapsado.jpg)

---

## Fabricantes (Vendors) Suportados

A detecção do fabricante ocorre **automaticamente** no envio do arquivo ou colagem da CLI/XML (com opção de seleção manual em **+ Nova Coleta**):

| Fabricante / Plataforma | Formatos Suportados | Base Local de CVEs (NVD + CISA KEV) |
| :--- | :--- | :--- |
| **Fortinet FortiGate (FortiOS)** | `.conf`, CLI e REST API (Somente Leitura) | `data/fortios_advisories.json` |
| **pfSense (Netgate)** | `config.xml` | `data/advisories/pfsense_advisories.json` |
| **OPNsense (Deciso)** | `config.xml` | `data/advisories/opnsense_advisories.json` |
| **Palo Alto Networks (PAN-OS)** | `running-config.xml` e CLI `set` | `data/advisories/paloalto_advisories.json` |
| **Cisco ASA / FTD** | `show running-config` / `.cfg` | `data/advisories/cisco_asa_advisories.json` |
| **MikroTik RouterOS** | `/export` `.rsc` | `data/advisories/mikrotik_advisories.json` |
| **Sophos Firewall / XG (SFOS)** | `Entities.xml` / CLI | `data/advisories/sophos_advisories.json` |
| **SonicWall (SonicOS)** | CLI `show current-config` / `.exp` texto | `data/advisories/sonicwall_advisories.json` |

---

## Principais Recursos

### Interface SaaS & Produtividade
- **Visão Geral (Home):** painel analítico com 3 KPIs de destaque, gráfico spline de evolução do **Score CIS**, barras de aderência por pilar, card executivo da auditoria ativa, indicadores de saúde da plataforma, histórico recente e atalhos de coleta por fabricante.
- **Navegação Modular & Colapsável:** sidebar limpa com ícones vetoriais SVG, switch de tema integrado (*Tema Escuro* / *Tema Claro*), topbar minimalista e drawer deslizante **`+ Nova Coleta`** (Arquivo, CLI/XML e REST API).
- **Ações Organizadas por Domínio:** `+ Novo Cliente` em *Clientes & Histórico*, `+ Nova Coleta` no cabeçalho/clientes, `+ Achado Manual` em *Melhorias* e *Sincronizar CVEs* em *Base Local CVEs*.

### Motor de Auditoria, CVEs & Topologia
- **Persistência "Raw Imutável + Overrides Pontuais" (SQLite):** gestão multi-cliente com logo padrão, histórico de snapshots, **Comparativo Histórico (Diff)** entre quaisquer duas auditorias e restauração em 1 clique.
- **Score CIS Ponderado (13 Critérios) com Recálculo ao Vivo:** gráficos interativos (**Chart.js**) e override pontual por critério mediante justificativa técnica.
- **Motor de CVEs Multi-Vendor (NVD API 2.0 + CISA KEV):**
  - Sincronização do **catálogo completo** por fabricante (consulta híbrida CPE + CNA/Keyword + CISA KEV) com todas as severidades (**Crítica, Alta, Média e Baixa**) e identificadores oficiais (`FG-IR`, `PAN-SA`, `cisco-sa`, etc.).
  - Parser híbrido de faixas por branch, mapa de builds oficiais FortiOS (ex.: `7.04-FW-build2902` → `7.4.12`), ajuste manual de versão (`PATCH /api/audits/{id}/firmware/version`) e **recorrelação automática** em auditorias salvas.
  - Triagem individual por CVE (*Aberto*, *Mitigado*, *Risco Aceito*, *Falso Positivo*) com justificativa e plano de upgrade.
- **Regras Top-Down & Higiene:** Cards/Tabela, detecção de *Shadow Rules*, regras *Any-Any*, *WAN sem UTM/SSL*, *Sem Log* e *0 Hits* (via API), edição inline e ações em lote.
- **Melhorias & Plano de Ação (30/60/90 dias):** edição de severidade/prazo, achados manuais, ocultação de falsos positivos, reordenação e comandos de correção CLI.
- **Topologia Interativa (Mermaid v11) & Matriz Inter-VLAN:** renderização nativa no DOM com zoom, renomeação de nós, filtro de interfaces inativas e download **SVG/PNG**.
- **Estúdio de Relatórios & Slides + IA Local (Ollama):** seleção granular de seções (**PDF / DOCX / XLSX**) e slides (**1–8 em `.pptx`**), além de parecer executivo opcional via **Ollama em `localhost`**.

---

## Instalação e Execução Local

### Pré-requisitos
- **Python 3.12+**
- *(Opcional)* **WeasyPrint** (para PDF do Panorama e Relação de Regras) e **Ollama** rodando em `http://localhost:11434`.

### Instalar e iniciar
```bash
git clone https://github.com/GabrielAlbuq-uer-que/TheiaAudit.git
cd TheiaAudit
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python run.py
```

Endpoints locais:
- **Interface Web:** `http://127.0.0.1:8000`
- **Health Check:** `http://127.0.0.1:8000/api/health`
- **Vendors Suportados:** `http://127.0.0.1:8000/api/vendors`
- **Swagger / OpenAPI:** `http://127.0.0.1:8000/docs`

---

## Arquitetura do Projeto

```text
TheiaAudit/
├── run.py                          # Entrypoint único (uvicorn em 127.0.0.1:8000)
├── requirements.txt                # Dependências Python
├── data/
│   ├── fortiaudit.db               # Banco SQLite local (ignorado no git)
│   ├── fortios_advisories.json     # Base local completa de EoS e CVEs FortiOS
│   └── advisories/                 # Bases locais de EoS e CVEs por fabricante
│
├── engine/                         # Motor puro de análise, parsers e entregáveis
│   ├── vendor_parsers.py           # Detecção automática + parsers para 8 fabricantes
│   ├── fortigate_engine.py         # Parser FortiOS, Shadow Rules, VIPs órfãos, Score CIS e CVEs
│   ├── topology_builder.py         # Diagrama Mermaid v11, PNG e Matriz Inter-VLAN
│   ├── panorama_view.py            # Painel executivo HTML/CSS/SVG
│   ├── report_builder.py           # Geradores PDF, DOCX, Excel e cliente Ollama local
│   ├── slides_builder.py           # Apresentação executiva PowerPoint (.pptx)
│   └── sync_cves.py                # Sincronização multi-vendor NVD API 2.0 + CISA KEV
│
├── backend/                        # API FastAPI modular + SQLite
│   ├── main.py                     # App FastAPI, MIME types, /favicon.ico, /api/vendors, /api/health
│   ├── db.py                       # Conexão sqlite3 nativo, schema e CRUD
│   ├── resolver.py                 # Mescla snapshot bruto + overrides e recorrelaciona CVEs
│   ├── schemas/                    # Modelos Pydantic
│   ├── services/                   # fortios_api, audit_service, export_service
│   └── routers/                    # 11 routers REST modulares
│
└── frontend/                       # SPA Vanilla HTML5 + CSS3 + ES Modules
    ├── index.html                  # Shell SaaS (Sidebar colapsável, Switch de Tema e Collect Drawer)
    ├── favicon.ico / favicon.svg   # Identidade visual Theia Audit
    ├── css/                        # tokens.css, layout.css, components.css, main.css, views/views.css
    └── js/
        ├── main.js                 # Bootstrap, tema, rail e drawer de coleta
        ├── core/                   # api.js, store.js, router.js, dom.js
        ├── components/             # kpi-bar.js, modal.js, drawer.js, toast.js
        └── views/                  # home, clients, panorama, rules, criteria, findings,
                                    # topology, firmware, inventory, report_studio, cve_sync
```

---

## Principais Endpoints da API

| Domínio | Endpoints |
| :--- | :--- |
| **Saúde & Vendors** | `GET /api/health`, `GET /api/vendors`, `GET /favicon.ico` |
| **Clientes** | `GET/POST /api/clients`, `GET/PATCH/DELETE /api/clients/{id}`, `GET /api/clients/{id}/audits` |
| **Auditorias & Diff** | `POST /api/audits/upload`, `POST /api/audits/cli`, `POST /api/audits/api`, `GET/DELETE /api/audits/{id}`, `PATCH /api/audits/{id}/meta`, `GET /api/audits/diff?base_id=X&target_id=Y` |
| **Overrides Pontuais** | `PATCH /api/audits/{id}/policies/{pid}`, `PATCH /api/audits/{id}/policies/bulk`, `PATCH /api/audits/{id}/criteria/{cid}`, `PATCH /api/audits/{id}/findings/{key}`, `POST /api/audits/{id}/findings/manual`, `PATCH /api/audits/{id}/inventory/{kind}/{key}`, `PATCH /api/audits/{id}/firmware/version`, `PATCH /api/audits/{id}/firmware/cves/{cve}`, `PATCH /api/audits/{id}/topology` |
| **Restaurar Original** | `DELETE /api/audits/{id}/overrides/{scope}/{item_key}` |
| **Entregáveis** | `PATCH /api/audits/{id}/export-config`, `GET /api/audits/{id}/export/{pdf\|docx\|xlsx\|pptx\|panorama_html\|panorama_pdf\|topology_png}`, `POST /api/audits/{id}/export/rules/{pdf\|html\|xlsx\|csv}` |
| **CVEs & IA Local** | `GET /api/cves?vendor={id}`, `POST /api/cves/sync`, `POST /api/audits/{id}/ai/summary` |

---

## Privacidade e Segurança

- **Processamento 100% Local:** configurações de firewall jamais saem da máquina local.
- **Sanitização Automática Multi-Vendor:** segredos (`password`, `psksecret`, `bcrypt-hash`, `phash`, `pre-shared-key`, `community`, `private-key`, `ENC ...`) são mascarados em memória antes de qualquer exibição ou persistência.
- **Tráfego Externo Restrito:** apenas consultas públicas somente-leitura à **NVD API 2.0 / CISA KEV** (sincronização de CVEs) e **Ollama restrito a `localhost`**.
- **Proteção XSS no Front-end:** toda saída dinâmica no DOM passa por sanitização (`esc()`).
