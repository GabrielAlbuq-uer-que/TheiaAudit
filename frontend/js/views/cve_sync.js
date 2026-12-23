// View: Gestão Multi-Vendor da Base Local de CVEs (NVD API 2.0 + CISA KEV) — funciona sem config carregada

import { apiGet, apiPost } from "../core/api.js";
import { esc } from "../core/dom.js";
import { store } from "../core/store.js";
import { hideLoading, showLoading, toast } from "../components/toast.js";

const DEFAULT_VENDOR_OPTIONS = [
  { id: "fortigate", label: "Fortinet FortiGate (FortiOS)" },
  { id: "paloalto", label: "Palo Alto Networks (PAN-OS)" },
  { id: "cisco_asa", label: "Cisco ASA / FTD" },
  { id: "pfsense", label: "pfSense (Netgate)" },
  { id: "opnsense", label: "OPNsense (Deciso)" },
  { id: "mikrotik", label: "MikroTik RouterOS" },
  { id: "sophos", label: "Sophos Firewall / XG (SFOS)" },
  { id: "sonicwall", label: "SonicWall (SonicOS)" },
];

let searchQuery = "";
let severityFilter = "Todas";
let activeVendor = "fortigate";

function sevBadgeClass(sev) {
  const s = String(sev || "").toUpperCase();
  if (s.startsWith("CRÍT") || s.startsWith("CRIT") || s.startsWith("ALTA") || s.startsWith("HIGH")) return "badge-danger";
  if (s.startsWith("MÉD") || s.startsWith("MED")) return "badge-warn";
  return "badge-neutral";
}

function formatRanges(ranges) {
  if (!Array.isArray(ranges) || !ranges.length) return "—";
  const parts = ranges.slice(0, 4).map((r) => {
    if (r.max && String(r.max).endsWith(".999")) {
      const br = String(r.min || "").split(".").slice(0, 2).join(".");
      return `${br}.x`;
    }
    if (r.end_excluding) return `${r.min}..&lt;${r.end_excluding}`;
    if (r.min === r.max) return r.min;
    return `${r.min}–${r.max}`;
  });
  const suffix = ranges.length > 4 ? ` (+${ranges.length - 4})` : "";
  return parts.join(", ") + suffix;
}

function drawCveTable(root, dbData) {
  const wrap = root.querySelector("#cveDbTableWrap");
  if (!wrap || !dbData) return;
  const q = searchQuery.trim().toLowerCase();
  const rows = (dbData.cves || []).filter((c) => {
    if (severityFilter !== "Todas" && String(c.severity || "") !== severityFilter) return false;
    if (!q) return true;
    const rngTxt = (c.affected_ranges || []).map((r) => `${r.min} ${r.max} ${r.fixed || ""}`).join(" ");
    return `${c.cve} ${c.advisory_id || ""} ${c.title} ${c.module} ${c.severity} ${rngTxt}`.toLowerCase().includes(q);
  });

  wrap.innerHTML = rows.length
    ? `<div class="panel-sub" style="margin-bottom:8px;">Exibindo <b>${rows.length}</b> de <b>${(dbData.cves || []).length}</b> CVEs (${esc(dbData.os_name || activeVendor)})</div>
       <div class="table-wrap"><table class="data-table">
        <thead><tr><th>CVE</th><th>Boletim</th><th>CVSS</th><th>Severidade</th><th>Faixas Afetadas</th><th>Módulo</th><th>KEV</th><th>Descrição</th></tr></thead>
        <tbody>${rows.map((c) => `
          <tr>
            <td><b><code>${esc(c.cve)}</code></b></td>
            <td>${c.advisory_id ? (c.advisory_url ? `<a href="${esc(c.advisory_url)}" target="_blank" rel="noopener noreferrer"><code>${esc(c.advisory_id)}</code></a>` : `<code>${esc(c.advisory_id)}</code>`) : (c.advisory_url ? `<a href="${esc(c.advisory_url)}" target="_blank" rel="noopener noreferrer">Link</a>` : "—")}</td>
            <td><b>${esc(c.cvss)}</b></td>
            <td><span class="badge ${sevBadgeClass(c.severity)}">${esc(c.severity)}</span></td>
            <td style="font-size:11.5px;"><code>${formatRanges(c.affected_ranges)}</code></td>
            <td><code>${esc(c.module || "any")}</code></td>
            <td>${c.known_exploited ? `<span class="badge badge-danger">Sim</span>` : "Não"}</td>
            <td>${esc(c.title)}</td>
          </tr>`).join("")}
        </tbody></table></div>`
    : `<p class="panel-sub">${(dbData.cves || []).length ? "Nenhum CVE encontrado para este filtro." : "Base local ainda vazia para este fabricante. Clique em Sincronizar NVD + CISA KEV acima."}</p>`;
}

export const cveSyncView = {
  render(root, state) {
    if (state.selectedCveVendor) {
      activeVendor = state.selectedCveVendor;
      store.setState({ selectedCveVendor: null });
    }
    const vendorOptions = (state.vendors && state.vendors.length) ? state.vendors : DEFAULT_VENDOR_OPTIONS;
    const db = state.cveDb && state.cveDb.vendor_id === activeVendor ? state.cveDb : null;

    root.innerHTML = `
      <div class="panel-toolbar">
        <div>
          <h2 class="panel-title">Base Local de CVEs Multi-Vendor (NVD API 2.0 + CISA KEV)</h2>
          <p class="panel-sub">Consulta somente-leitura à NVD API 2.0 e CISA KEV gravando localmente em <code>data/</code> por fabricante. Nenhum dado do firewall é enviado.</p>
        </div>
      </div>

      <div id="syncKpis" class="mini-kpi-grid">
        <div class="kpi-card"><div class="kpi-lbl">Fabricante / SO</div><div class="kpi-val" style="font-size:18px;">${esc(db?.os_name || activeVendor)}</div></div>
        <div class="kpi-card"><div class="kpi-lbl">Última Atualização</div><div class="kpi-val" style="font-size:18px;">${esc(db?.updated_at || "Carregando...")}</div></div>
        <div class="kpi-card"><div class="kpi-lbl">CVEs na Base Local</div><div class="kpi-val">${db?.total ?? "—"}</div></div>
        <div class="kpi-card danger"><div class="kpi-lbl">Explorados (CISA KEV)</div><div class="kpi-val">${db?.kev_count ?? "—"}</div></div>
      </div>

      <div class="card">
        <div class="card-header" style="margin-bottom:12px;">
          <h3 class="card-title">Sincronizar Base Local por Fabricante</h3>
          <button id="btnSyncCves" class="btn btn-primary btn-sm" type="button">Sincronizar NVD + CISA KEV</button>
        </div>
        <div class="grid-3" style="align-items:end;">
          <div class="field-group" style="margin:0;">
            <label class="field-label">Fabricante / Vendor</label>
            <select id="syncVendor" class="select select-sm">
              ${vendorOptions.map((v) => `<option value="${esc(v.id)}" ${v.id === activeVendor ? "selected" : ""}>${esc(v.label)}</option>`).join("")}
            </select>
          </div>
          <div class="field-group" style="margin:0;">
            <label class="field-label">Escopo de Sincronização</label>
            <select id="syncScope" class="select select-sm">
              <option value="0" selected>Catálogo Completo (todas as versões e severidades)</option>
              <option value="120">Incremental — modificados nos últimos 120 dias</option>
              <option value="30">Incremental — modificados nos últimos 30 dias</option>
            </select>
          </div>
          <div class="field-group" style="margin:0;">
            <label class="field-label">NVD API Key (opcional)</label>
            <input id="syncNvdKey" class="input input-sm" type="password" placeholder="Deixe vazio para acesso público" />
          </div>
        </div>
      </div>

      <div class="card">
        <div style="display:flex;justify-content:space-between;align-items:center;gap:12px;margin-bottom:12px;flex-wrap:wrap;">
          <h3 class="card-title">Catálogo Local de Vulnerabilidades</h3>
          <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;">
            <select id="cveDbSevFilter" class="select select-sm" style="width:auto;">
              ${["Todas", "Crítica", "Alta", "Média", "Baixa"].map((s) => `<option value="${s}" ${severityFilter === s ? "selected" : ""}>${s}</option>`).join("")}
            </select>
            <input id="cveDbSearch" class="input input-sm" style="max-width:300px;" type="text" value="${esc(searchQuery)}" placeholder="Filtrar por CVE, boletim, versão ou texto..." />
          </div>
        </div>
        <div id="cveDbTableWrap"><p class="panel-sub">Carregando base local...</p></div>
      </div>
    `;

    root.querySelector("#syncVendor")?.addEventListener("change", (e) => {
      activeVendor = e.target.value;
      store.setState({ cveDb: null });
      cveSyncView.render(root, store.getState());
    });

    root.querySelector("#cveDbSevFilter")?.addEventListener("change", (e) => {
      severityFilter = e.target.value;
      drawCveTable(root, store.getState().cveDb);
    });

    root.querySelector("#cveDbSearch")?.addEventListener("input", (e) => {
      searchQuery = e.target.value;
      drawCveTable(root, store.getState().cveDb);
    });

    root.querySelector("#btnSyncCves")?.addEventListener("click", async () => {
      const vendor = root.querySelector("#syncVendor")?.value || activeVendor;
      const daysBack = Number(root.querySelector("#syncScope")?.value || 0);
      showLoading(`Sincronizando catálogo ${vendor} (NVD API 2.0 + CISA KEV)...`);
      try {
        const res = await apiPost("/api/cves/sync", {
          vendor,
          days_back: daysBack,
          nvd_api_key: root.querySelector("#syncNvdKey").value.trim(),
        });
        store.setState({ cveDb: res.db });
        const activeAuditId = store.getState().auditData?.audit_id;
        if (activeAuditId) {
          try {
            const refreshed = await apiGet(`/api/audits/${activeAuditId}`);
            store.setAuditData(refreshed);
          } catch (_) {}
        }
        toast(`Base ${res.sync.os_name} atualizada! +${res.sync.added} novos, ${res.sync.updated} atualizados (Total: ${res.sync.total}).`, "ok");
        cveSyncView.render(root, store.getState());
      } catch (err) {
        toast(err.message, "err");
      } finally {
        hideLoading();
      }
    });

    if (db) {
      drawCveTable(root, db);
    } else {
      apiGet(`/api/cves?vendor=${encodeURIComponent(activeVendor)}`)
        .then((data) => {
          store.setState({ cveDb: data });
          cveSyncView.render(root, store.getState());
        })
        .catch((err) => toast(err.message, "err"));
    }
  },
};
