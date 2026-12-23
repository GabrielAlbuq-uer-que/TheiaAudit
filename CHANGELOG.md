# Changelog — Theia Audit

Todas as mudanças notáveis do **Theia Audit** são documentadas neste arquivo.

## [v3.1.0] — Theia Audit Multi-Vendor (2026-12-23)

### Interface SaaS & Experiência Multi-Dispositivo
- **Identidade Theia Audit (Tema Roxo/Violeta Dual-Theme):** interface profissional em **Dark Mode** (`#141524` / `#1c1e31`) e **Light Mode** (`#f4f5fb` / `#ffffff`), sidebar colapsável com ícones vetoriais SVG, switch de tema integrado e drawer dedicado **`+ Nova Coleta`**.
- **Visão Geral (Home Analítica):** KPIs globais do workspace, gráfico spline de evolução do **Score CIS**, barras de aderência por pilar, card executivo da auditoria ativa, indicadores de saúde da plataforma e atalhos de coleta por fabricante.
- **Responsividade Completa & Ampla Visualização:** suporte fluido de smartphones (`<= 440px` / `640px`, com menu lateral slide-in e tabelas com scroll por toque) e tablets até monitores Full HD, 2K e Ultrawide (`>= 1920px`), incluindo responsividade nativa no Panorama Executivo HTML.
- **Documentação & Galeria:** 8 capturas de tela da plataforma em `docs/screenshots/` incorporadas ao `README.md`.

### Motor Multi-Vendor, CVEs & Relatórios
- **Suporte a 8 Fabricantes de Firewall (`engine/vendor_parsers.py`):** detecção automática e sanitização de segredos em memória para **Fortinet FortiGate (FortiOS)**, **pfSense**, **OPNsense**, **Palo Alto (PAN-OS)**, **Cisco ASA / FTD**, **MikroTik RouterOS**, **Sophos Firewall / XG (SFOS)** e **SonicWall (SonicOS)**.
- **Motor de CVEs Multi-Vendor (NVD API 2.0 + CISA KEV):** sincronização do catálogo completo por fabricante, todas as severidades (**Crítica, Alta, Média e Baixa**), códigos de boletim (`FG-IR`, `PAN-SA`, `cisco-sa`), parser híbrido por branch, mapa de builds oficiais FortiOS, recorrelação ao vivo (`backend/resolver.py`) e ajuste manual de versão (`PATCH /api/audits/{id}/firmware/version`).
- **Persistência Local SQLite ("Raw Imutável + Overrides Pontuais"):** gestão multi-cliente, Comparativo Histórico (Diff) entre snapshots, recálculo CIS ao vivo (13 critérios), Regras Top-Down com Shadow Rules/VIPs órfãos, Topologia interativa **Mermaid v11** + Matriz Inter-VLAN e Estúdio de Relatórios (**PDF, DOCX, XLSX, PPTX, Panorama HTML/PDF e Ollama local**).
- **Polimento & Estabilidade:** rodapés padronizados para `© Copyright: Theia Audit` (com migração automática de clientes existentes), favicon próprio (`/favicon.ico`) e silenciamento de sondagens `/.well-known/appspecific/com.chrome.devtools.json` (`204 No Content`).
