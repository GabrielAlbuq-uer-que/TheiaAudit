// View: Visão Geral — Dashboard SaaS Theia Audit (Mazer + BankMega Violet)

import { apiGet } from "../core/api.js";
import { esc, formatDateTime } from "../core/dom.js";
import { navigate } from "../core/router.js";
import { store } from "../core/store.js";
import { hideLoading, showLoading, toast } from "../components/toast.js";

const DEFAULT_VENDORS = [
  { id: "fortigate", short: "FortiGate", os_name: "FortiOS", extensions: [".conf"], supports_api: true },
  { id: "pfsense", short: "pfSense", os_name: "pfSense", extensions: [".xml"], supports_api: false },
  { id: "opnsense", short: "OPNsense", os_name: "OPNsense", extensions: [".xml"], supports_api: false },
  { id: "paloalto", short: "Palo Alto", os_name: "PAN-OS", extensions: [".xml"], supports_api: false },
  { id: "cisco_asa", short: "Cisco ASA", os_name: "ASA / FTD", extensions: [".cfg"], supports_api: false },
  { id: "mikrotik", short: "MikroTik", os_name: "RouterOS", extensions: [".rsc"], supports_api: false },
  { id: "sophos", short: "Sophos", os_name: "SFOS", extensions: [".xml"], supports_api: false },
  { id: "sonicwall", short: "SonicWall", os_name: "SonicOS", extensions: [".exp"], supports_api: false },
];

const IC_SHIELD = `<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="M9 12l2 2 4-4"/></svg>`;
const IC_LAYERS = `<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><polygon points="12 2 2 7 12 12 22 7 12 2"/><polyline points="2 17 12 22 22 17"/><polyline points="2 12 12 17 22 12"/></svg>`;
const IC_ALERT = `<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/></svg>`;

function scoreStatusColor(score) {
  if (score >= 75) return "#10b981";
  if (score >= 55) return "#f59e0b";
  return "#f43f5e";
}

function computePillarScores(criteria) {
  const map = new Map();
  (criteria || []).forEach((c) => {
    if (c.status === "Não avaliado") return;
    const key = c.pilar || "Geral";
    const cur = map.get(key) || { pts: 0, max: 0 };
    cur.pts += Number(c.pontos_obtidos || 0);
    cur.max += Number(c.peso_max || 0);
    map.set(key, cur);
  });
  return Array.from(map.entries()).map(([name, v]) => ({
    name,
    short: name.split("&")[0].trim().slice(0, 14),
    pct: v.max > 0 ? Math.round((v.pts / v.max) * 100) : 0,
  }));
}

export const homeView = {
  render(root, state) {
    const clients = state.clients || [];
    const audits = state.audits || [];
    const vendors = state.vendors && state.vendors.length ? state.vendors : DEFAULT_VENDORS;
    const active = state.auditData;
    const health = state.health || {};
    const caps = health.capabilities || {};

    const avgScore = audits.length
      ? audits.reduce((s, a) => s + Number(a.score || 0), 0) / audits.length
      : null;

    const activeFw = active?.audit?.deep_insights?.firmware_check || {};
    const activeCves = (activeFw.active_critical_cves || []).length;
    const activePolicies = active ? (active.policies || []).length : 0;
    const activeFindings = active ? (active.audit?.findings || []).length : 0;
    const activeShadows = active ? (active.audit?.deep_insights?.shadow_rules || []).length : 0;
    const activeOrphans = active ? (active.audit?.deep_insights?.orphan_vips || []).length : 0;
    const activeVlans = active ? (active.parsed?.vlans || []).length : 0;
    const activeScore = active ? Number(active.audit?.score || 0) : null;
    const activeCov = active ? Number(active.audit?.cobertura_pct || 0) : 0;
    const criteria = active?.audit?.criteria || [];
    const evaluatedCrit = criteria.filter((c) => c.status !== "Não avaliado").length;
    const approvedCrit = criteria.filter((c) => c.status === "Aprovado").length;
    const approvedPct = evaluatedCrit ? Math.round((approvedCrit / evaluatedCrit) * 100) : 0;
    const pillars = computePillarScores(criteria);

    const exporterPct = Math.round(
      (((caps.weasyprint ? 1 : 0) + (caps.pptx ? 1 : 0) + 2) / 4) * 100
    );

    const recent = audits.slice(0, 6);
    const historyHtml = recent.length
      ? `<div class="table-wrap"><table class="data-table">
          <thead>
            <tr>
              <th>Firewall</th>
              <th>Cliente</th>
              <th>Firmware</th>
              <th>Status</th>
              <th>Score CIS</th>
              <th></th>
            </tr>
          </thead>
          <tbody>
            ${recent
              .map((a) => {
                const sc = Number(a.score || 0);
                const col = scoreStatusColor(sc);
                const isCur = state.activeAuditId === a.id;
                return `
                  <tr>
                    <td>
                      <b>${esc(a.hostname)}</b> ${isCur ? `<span class="badge badge-info">Ativa</span>` : ""}
                      <div style="font-size:11px;color:var(--text-soft);">${esc(a.vendor || "FortiGate")} • ${formatDateTime(a.created_at)}</div>
                    </td>
                    <td>${esc(a.client_name)}</td>
                    <td><code>${esc(a.firmware)}</code></td>
                    <td><span class="status-dot-lbl"><i style="background:${col};"></i>${esc(a.grade || "Avaliado")}</span></td>
                    <td class="tabular"><b>${sc.toFixed(1)}</b><span style="color:var(--text-soft);">/100</span></td>
                    <td style="text-align:right;">
                      <button class="btn btn-secondary btn-xs" data-home-open="${a.id}" type="button">Abrir</button>
                    </td>
                  </tr>`;
              })
              .join("")}
          </tbody>
        </table></div>`
      : `<div style="padding:28px 16px;text-align:center;">
          <p style="margin:0 0 6px;font-weight:700;">Nenhuma auditoria registrada</p>
          <p class="panel-sub" style="margin:0 0 14px;">Importe um backup de firewall em <b>Nova Coleta</b> para visualizar métricas e histórico.</p>
          <button id="btnHomeEmptyCollect" class="btn btn-primary btn-sm" type="button">Iniciar Nova Coleta</button>
        </div>`;

    const activeCardHtml = active
      ? `<div class="active-fw-card">
          <div class="afc-top">
            <span>Auditoria Ativa • #${active.audit_id}</span>
            <span>${esc(active.audit?.grade || "")}</span>
          </div>
          <div class="afc-score">${activeScore.toFixed(1)}<span style="font-size:15px;font-weight:600;opacity:0.8;"> /100</span></div>
          <div class="afc-host">${esc(active.parsed?.hostname || "Firewall")}</div>
          <div class="afc-meta">${esc(active.parsed?.vendor || "Firewall")} • ${esc(active.parsed?.model || "N/D")}</div>
          <div class="afc-meta">${esc(activeFw.os_name || active.parsed?.os_name || "Firmware")} ${esc(activeFw.semver || active.parsed?.firmware || "N/D")}</div>
          <div class="afc-foot">
            <span style="font-size:11px;opacity:0.85;">${esc(active.meta?.client_display || "")}</span>
            <div style="display:flex;gap:6px;">
              <button class="afc-btn" data-home-view="panorama" type="button">Panorama</button>
              <button class="afc-btn" data-home-view="firmware" type="button">CVEs (${activeCves})</button>
            </div>
          </div>
        </div>`
      : `<div class="active-fw-card">
          <div class="afc-top"><span>Theia Audit</span><span>Pronto</span></div>
          <div class="afc-score" style="font-size:24px;">Sem snapshot ativo</div>
          <div class="afc-meta" style="margin-top:6px;">Importe um backup .conf, .xml, .cfg, .rsc ou conecte via API FortiOS.</div>
          <div class="afc-foot">
            <span style="font-size:11px;opacity:0.85;">8 fabricantes suportados</span>
            <button id="btnCardCollect" class="afc-btn" type="button">Nova Coleta</button>
          </div>
        </div>`;

    root.innerHTML = `
      <div class="panel-toolbar">
        <div>
          <h2 class="panel-title">Visão Geral</h2>
          <p class="panel-sub">Conformidade CIS, vulnerabilidades e histórico operacional das auditorias</p>
        </div>
        <div class="btn-group">
          <button class="btn btn-secondary btn-sm" data-home-view="clients" type="button">Clientes &amp; Diff</button>
          <button class="btn btn-secondary btn-sm" data-home-view="cve_sync" type="button">Base Local CVEs</button>
        </div>
      </div>

      <div class="home-layout">
        <!-- LEFT ANALYTICS COLUMN -->
        <div class="home-left-col">
          <!-- Top 3 KPI Stat Cards -->
          <div class="stat-cards-row">
            <div class="stat-card" data-home-view="criteria">
              <div class="stat-meta">
                <span class="stat-lbl">Score CIS Médio</span>
                <span class="stat-val">${avgScore !== null ? `${avgScore.toFixed(1)}%` : "—"}</span>
                <span class="stat-delta ${avgScore === null ? "muted" : avgScore >= 75 ? "" : avgScore >= 55 ? "warn" : "danger"}">
                  ${avgScore !== null ? `${audits.length} snapshot(s) avaliado(s)` : "Sem dados"}
                </span>
              </div>
              <div class="stat-icon-pill">${IC_SHIELD}</div>
            </div>

            <div class="stat-card" data-home-view="clients">
              <div class="stat-meta">
                <span class="stat-lbl">Auditorias Salvas</span>
                <span class="stat-val">${audits.length}</span>
                <span class="stat-delta muted">${clients.length} cliente(s) cadastrado(s)</span>
              </div>
              <div class="stat-icon-pill emerald">${IC_LAYERS}</div>
            </div>

            <div class="stat-card" data-home-view="firmware">
              <div class="stat-meta">
                <span class="stat-lbl">CVEs Críticos / Altos</span>
                <span class="stat-val">${activeCves}</span>
                <span class="stat-delta ${activeCves > 0 ? "danger" : ""}">
                  ${active ? `${(activeFw.matched_cves || []).length} vulnerabilidades mapeadas` : "Nenhuma auditoria ativa"}
                </span>
              </div>
              <div class="stat-icon-pill rose">${IC_ALERT}</div>
            </div>
          </div>

          <!-- Main Area Spline Chart (BankMega Violet-Magenta style) -->
          <div class="card" style="margin-bottom:0;">
            <div class="card-header">
              <div>
                <h3 class="card-title">Evolução de Conformidade CIS</h3>
                <div class="panel-sub" style="margin-top:1px;">Histórico de pontuação dos últimos snapshots registrados</div>
              </div>
              <button class="card-action-btn" data-home-view="criteria" type="button">Detalhes CIS</button>
            </div>
            <div class="home-chart-wrap">
              <canvas id="homeSplineChart"></canvas>
            </div>
          </div>

          <!-- Middle Row: Pillar Bars + Active Audit Summary -->
          <div class="home-mid-row">
            <div class="card" style="margin-bottom:0;">
              <div class="card-header">
                <h3 class="card-title">${pillars.length ? "Aderência por Pilar CIS" : "Postura dos Snapshots"}</h3>
                <button class="card-action-btn" data-home-view="criteria" type="button">Critérios</button>
              </div>
              <div class="home-bar-wrap">
                <canvas id="homeBarChart"></canvas>
              </div>
            </div>

            <div class="card" style="margin-bottom:0;">
              <div class="card-header">
                <h3 class="card-title">Resumo Técnico Ativo</h3>
                <button class="card-action-btn" data-home-view="inventory" type="button">Inventário</button>
              </div>
              <div class="table-wrap">
                <table class="data-table">
                  <tbody>
                    <tr style="cursor:pointer;" data-home-view="rules">
                      <td>Políticas de Firewall</td>
                      <td style="text-align:right;"><b class="tabular">${activePolicies}</b></td>
                    </tr>
                    <tr style="cursor:pointer;" data-home-view="findings">
                      <td>Achados &amp; Melhorias</td>
                      <td style="text-align:right;"><span class="badge ${activeFindings > 0 ? "badge-warn" : "badge-ok"}">${activeFindings}</span></td>
                    </tr>
                    <tr style="cursor:pointer;" data-home-view="inventory">
                      <td>Shadow Rules / VIPs Órfãos</td>
                      <td style="text-align:right;"><b class="tabular">${activeShadows} / ${activeOrphans}</b></td>
                    </tr>
                    <tr style="cursor:pointer;" data-home-view="topology">
                      <td>Redes VLAN Mapeadas</td>
                      <td style="text-align:right;"><b class="tabular">${activeVlans}</b></td>
                    </tr>
                    <tr style="cursor:pointer;" data-home-view="firmware">
                      <td>Status da Branch</td>
                      <td style="text-align:right;"><span class="badge ${activeFw.is_eos ? "badge-danger" : "badge-neutral"}">${esc(activeFw.branch || "N/D")}</span></td>
                    </tr>
                  </tbody>
                </table>
              </div>
            </div>
          </div>

          <!-- Recent Audits Table -->
          <div class="card" style="margin-bottom:0;">
            <div class="card-header">
              <h3 class="card-title">Auditorias Recentes</h3>
              <button class="card-action-btn" data-home-view="clients" type="button">Ver todas</button>
            </div>
            ${historyHtml}
          </div>
        </div>

        <!-- RIGHT SIDE COLUMN (BankMega + Mazer) -->
        <div class="home-right-col">
          ${activeCardHtml}

          <div class="card" style="margin-bottom:0;">
            <div class="card-header">
              <h3 class="card-title">Indicadores &amp; Saúde</h3>
              <span class="badge badge-ok">Local</span>
            </div>
            <div class="pillar-bars">
              <div class="pb-row">
                <span class="pb-lbl">Cobertura CIS</span>
                <div class="pb-track"><div class="pb-fill" style="width:${activeCov}%;"></div></div>
                <span class="pb-val">${activeCov}%</span>
              </div>
              <div class="pb-row">
                <span class="pb-lbl">Controles OK</span>
                <div class="pb-track"><div class="pb-fill" style="width:${approvedPct}%;"></div></div>
                <span class="pb-val">${approvedPct}%</span>
              </div>
              <div class="pb-row">
                <span class="pb-lbl">Parsers (${vendors.length})</span>
                <div class="pb-track"><div class="pb-fill" style="width:100%;"></div></div>
                <span class="pb-val">100%</span>
              </div>
              <div class="pb-row">
                <span class="pb-lbl">SQLite Local</span>
                <div class="pb-track"><div class="pb-fill" style="width:${health.db_exists !== false ? 100 : 0}%;"></div></div>
                <span class="pb-val">${health.db_exists !== false ? "100%" : "0%"}</span>
              </div>
              <div class="pb-row">
                <span class="pb-lbl">Exportadores</span>
                <div class="pb-track"><div class="pb-fill" style="width:${exporterPct}%;"></div></div>
                <span class="pb-val">${exporterPct}%</span>
              </div>
            </div>
          </div>

          <div class="card" style="margin-bottom:0;">
            <div class="card-header">
              <h3 class="card-title">Coleta por Fabricante</h3>
              <span class="badge badge-info">Auto-Detect</span>
            </div>
            <div class="vendor-list-grid">
              ${vendors
                .map(
                  (v) => `
                <button class="vendor-tile" data-pick-vendor="${esc(v.id)}" type="button">
                  <strong>${esc(v.short || v.label)}</strong>
                  <small>${esc(v.os_name || "")} • ${(v.extensions || [])[0] || ".conf"}</small>
                </button>`
                )
                .join("")}
            </div>
          </div>
        </div>
      </div>
    `;

    // ==================== INTERAÇÕES ====================
    const openDrawer = (vendor = null) => {
      if (typeof window.__openCollectDrawer === "function") {
        window.__openCollectDrawer(vendor, "conf");
      }
    };

    root.querySelector("#btnHomeEmptyCollect")?.addEventListener("click", () => openDrawer());
    root.querySelector("#btnCardCollect")?.addEventListener("click", () => openDrawer());

    root.querySelectorAll("[data-home-view]").forEach((el) => {
      el.addEventListener("click", () => navigate(el.dataset.homeView));
    });

    root.querySelectorAll("[data-pick-vendor]").forEach((btn) => {
      btn.addEventListener("click", () => openDrawer(btn.dataset.pickVendor));
    });

    root.querySelectorAll("[data-home-open]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const id = Number(btn.dataset.homeOpen);
        showLoading(`Carregando auditoria #${id}...`);
        try {
          const payload = await apiGet(`/api/audits/${id}`);
          store.setAuditData(payload);
          navigate("panorama");
        } catch (err) {
          toast(err.message, "err");
        } finally {
          hideLoading();
        }
      });
    });

    // ==================== GRÁFICOS VIOLETA / MAGENTA (CHART.JS) ====================
    const charts = [];
    if (window.Chart) {
      const isDark = document.documentElement.getAttribute("data-theme") !== "light";
      const gridColor = isDark ? "rgba(152, 156, 184, 0.10)" : "rgba(30, 27, 75, 0.07)";
      const tickColor = isDark ? "#989cb8" : "#64698a";

      // 1. Area Spline Chart (Violet -> Magenta gradient fill)
      const splineEl = root.querySelector("#homeSplineChart");
      if (splineEl) {
        const ctx = splineEl.getContext("2d");
        const areaGrad = ctx.createLinearGradient(0, 0, 0, 220);
        areaGrad.addColorStop(0, isDark ? "rgba(192, 38, 211, 0.34)" : "rgba(109, 93, 252, 0.22)");
        areaGrad.addColorStop(0.55, isDark ? "rgba(109, 93, 252, 0.16)" : "rgba(124, 58, 237, 0.08)");
        areaGrad.addColorStop(1, "rgba(109, 93, 252, 0.0)");

        const lineGrad = ctx.createLinearGradient(0, 0, splineEl.parentElement?.clientWidth || 600, 0);
        lineGrad.addColorStop(0, "#6d5dfc");
        lineGrad.addColorStop(1, "#db2777");

        const ordered = [...audits].slice(0, 12).reverse();
        const labels = ordered.length
          ? ordered.map((a) => `#${a.id} ${String(a.hostname || "").slice(0, 11)}`)
          : ["Sem snapshots"];
        const vals = ordered.length ? ordered.map((a) => Number(a.score || 0)) : [0];

        charts.push(
          new window.Chart(splineEl, {
            type: "line",
            data: {
              labels,
              datasets: [
                {
                  label: "Score CIS",
                  data: vals,
                  borderColor: lineGrad,
                  backgroundColor: areaGrad,
                  borderWidth: 2.5,
                  pointRadius: 4,
                  pointHoverRadius: 6,
                  pointBackgroundColor: "#a855f7",
                  pointBorderColor: isDark ? "#1c1e31" : "#ffffff",
                  pointBorderWidth: 2,
                  fill: true,
                  tension: 0.4,
                },
              ],
            },
            options: {
              responsive: true,
              maintainAspectRatio: false,
              plugins: {
                legend: { display: false },
                tooltip: {
                  backgroundColor: isDark ? "#121320" : "#1e1b4b",
                  padding: 10,
                  cornerRadius: 8,
                  callbacks: {
                    label: (c) => ` Score CIS: ${Number(c.parsed.y).toFixed(1)}/100`,
                  },
                },
              },
              scales: {
                y: {
                  min: 0,
                  max: 100,
                  grid: { color: gridColor },
                  ticks: { color: tickColor, font: { size: 11 }, stepSize: 25 },
                },
                x: {
                  grid: { display: false },
                  ticks: { color: tickColor, font: { size: 10.5 }, maxRotation: 0 },
                },
              },
            },
          })
        );
      }

      // 2. Rounded Vertical Violet-Magenta Pill Bar Chart
      const barEl = root.querySelector("#homeBarChart");
      if (barEl) {
        const bctx = barEl.getContext("2d");
        const barGrad = bctx.createLinearGradient(0, 0, 0, 190);
        barGrad.addColorStop(0, "#db2777");
        barGrad.addColorStop(1, "#6d5dfc");

        let barLabels, barData;
        if (pillars.length) {
          barLabels = pillars.map((p) => p.short);
          barData = pillars.map((p) => p.pct);
        } else {
          const dist = [0, 0, 0, 0];
          audits.forEach((a) => {
            const s = Number(a.score || 0);
            if (s >= 90) dist[0]++;
            else if (s >= 75) dist[1]++;
            else if (s >= 55) dist[2]++;
            else dist[3]++;
          });
          barLabels = ["Excelente", "Bom", "Atenção", "Crítico"];
          barData = dist;
        }

        charts.push(
          new window.Chart(barEl, {
            type: "bar",
            data: {
              labels: barLabels,
              datasets: [
                {
                  data: barData,
                  backgroundColor: barGrad,
                  borderRadius: 8,
                  borderSkipped: false,
                  maxBarThickness: 26,
                },
              ],
            },
            options: {
              responsive: true,
              maintainAspectRatio: false,
              plugins: {
                legend: { display: false },
                tooltip: {
                  backgroundColor: isDark ? "#121320" : "#1e1b4b",
                  padding: 9,
                  cornerRadius: 8,
                  callbacks: {
                    label: (c) => (pillars.length ? ` Aderência: ${c.parsed.y}%` : ` Quantidade: ${c.parsed.y}`),
                  },
                },
              },
              scales: {
                y: {
                  beginAtZero: true,
                  max: pillars.length ? 100 : undefined,
                  grid: { color: gridColor },
                  ticks: { color: tickColor, font: { size: 10.5 } },
                },
                x: {
                  grid: { display: false },
                  ticks: { color: tickColor, font: { size: 10.5 } },
                },
              },
            },
          })
        );
      }
    }

    return () => {
      charts.forEach((ch) => {
        try {
          ch.destroy();
        } catch (_) {}
      });
    };
  },
};
