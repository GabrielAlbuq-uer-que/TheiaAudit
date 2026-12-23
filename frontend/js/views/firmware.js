// View: Firmware (EoS) & Triagem Pontual de CVEs PSIRT

import { apiDelete, apiPatch } from "../core/api.js";
import { debounce, esc } from "../core/dom.js";
import { store } from "../core/store.js";
import { navigate, renderActiveView } from "../core/router.js";
import { toast } from "../components/toast.js";

const TRIAGE_OPTIONS = ["Aberto", "Mitigado", "Risco Aceito", "Falso Positivo"];
let fwSevFilter = "Todas";
let fwSearch = "";

function sevBadgeClass(sev) {
  const s = String(sev || "").toUpperCase();
  if (s.startsWith("CRÍT") || s.startsWith("CRIT") || s.startsWith("ALTA") || s.startsWith("HIGH")) return "badge-danger";
  if (s.startsWith("MÉD") || s.startsWith("MED")) return "badge-warn";
  return "badge-neutral";
}

function drawFwCveTable(root, audit_id, allCves) {
  const wrap = root.querySelector("#fwCveTableWrap");
  if (!wrap) return;

  const q = fwSearch.trim().toLowerCase();
  const cves = allCves.filter((c) => {
    const bSev = c.base_severity || c.effective_severity || "Baixa";
    if (fwSevFilter !== "Todas" && bSev !== fwSevFilter) return false;
    if (!q) return true;
    return `${c.cve} ${c.advisory_id || ""} ${c.title} ${c.module} ${c.fixed_in}`.toLowerCase().includes(q);
  });

  if (!cves.length) {
    wrap.innerHTML = `<p style="color:${allCves.length ? "var(--text-muted)" : "var(--green)"};font-weight:600;margin:4px 0;">
      ${allCves.length ? "Nenhum CVE encontrado para este filtro." : "Nenhum CVE conhecido na base local para esta versão."}
    </p>`;
    return;
  }

  const rowsHtml = cves.map((c) => `
    <tr>
      <td>
        <b><code>${esc(c.cve)}</code></b>
        ${c.advisory_id ? `<br/><small>${c.advisory_url ? `<a href="${esc(c.advisory_url)}" target="_blank" rel="noopener noreferrer"><code>${esc(c.advisory_id)}</code></a>` : `<code>${esc(c.advisory_id)}</code>`}</small>` : ""}
        ${c.known_exploited ? `<br/><span class="badge badge-danger" style="margin-top:3px;">CISA KEV</span>` : ""}
        ${c.overridden ? `<br/><span class="badge badge-purple" style="margin-top:3px;">Triado</span>` : ""}
      </td>
      <td><b>${esc(c.cvss)}</b></td>
      <td><span class="badge ${sevBadgeClass(c.effective_severity)}">${esc(c.effective_severity)}</span></td>
      <td><code>${esc(c.module)}</code><br/><small>${c.module_exposed ? "Exposto" : "Inativo"}</small></td>
      <td><code>${esc(c.fixed_in)}</code></td>
      <td style="min-width:210px;">
        <b>${esc(c.title)}</b>
        <div style="font-size:11.5px;color:var(--text-muted);margin-top:2px;">${esc(c.recommendation)}</div>
      </td>
      <td style="min-width:155px;">
        <select class="select select-sm" data-cve-triage="${esc(c.cve)}">
          ${TRIAGE_OPTIONS.map((opt) => `<option value="${opt}" ${(c.triage_status || "Aberto") === opt ? "selected" : ""}>${opt}</option>`).join("")}
        </select>
      </td>
      <td style="min-width:220px;">
        <input class="input input-sm" style="margin-bottom:4px;" data-cve-just="${esc(c.cve)}" value="${esc(c.justification || "")}" placeholder="Justificativa técnica..." />
        <input class="input input-sm" data-cve-plan="${esc(c.cve)}" value="${esc(c.upgrade_plan || "")}" placeholder="Plano / janela de upgrade..." />
      </td>
      <td>
        ${c.overridden ? `<button class="btn btn-ghost btn-xs" data-restore-cve="${esc(c.cve)}" type="button" title="Restaurar triagem">Restaurar</button>` : "—"}
      </td>
    </tr>
  `).join("");

  wrap.innerHTML = `
    <div class="table-wrap">
      <table class="data-table">
        <thead>
          <tr>
            <th>CVE / PSIRT</th><th>CVSS</th><th>Severidade</th><th>Módulo</th><th>Correção</th>
            <th>Descrição & Recomendação</th><th>Triagem</th><th>Justificativa / Plano de Upgrade</th><th>Ação</th>
          </tr>
        </thead>
        <tbody>${rowsHtml}</tbody>
      </table>
    </div>`;

  const saveCve = async (cveId, immediateRefresh = false) => {
    const triage = wrap.querySelector(`[data-cve-triage="${cveId}"]`)?.value || "Aberto";
    const justification = wrap.querySelector(`[data-cve-just="${cveId}"]`)?.value || "";
    const upgrade_plan = wrap.querySelector(`[data-cve-plan="${cveId}"]`)?.value || "";
    try {
      const updated = await apiPatch(`/api/audits/${audit_id}/firmware/cves/${cveId}`, {
        triage_status: triage,
        justification,
        upgrade_plan,
      });
      store.setAuditData(updated);
      toast(`Triagem de ${cveId} salva (${triage}).`, "ok", 2000);
      if (immediateRefresh) renderActiveView();
    } catch (err) {
      toast(err.message, "err");
    }
  };

  const debouncedSave = debounce((cveId) => saveCve(cveId, false), 550);

  wrap.querySelectorAll("[data-cve-triage]").forEach((sel) => {
    sel.addEventListener("change", () => saveCve(sel.dataset.cveTriage, true));
  });
  wrap.querySelectorAll("[data-cve-just]").forEach((inp) => {
    inp.addEventListener("input", () => debouncedSave(inp.dataset.cveJust));
  });
  wrap.querySelectorAll("[data-cve-plan]").forEach((inp) => {
    inp.addEventListener("input", () => debouncedSave(inp.dataset.cvePlan));
  });
  wrap.querySelectorAll("[data-restore-cve]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const cveId = btn.dataset.restoreCve;
      try {
        const updated = await apiDelete(`/api/audits/${audit_id}/overrides/cve/${cveId}`);
        store.setAuditData(updated);
        toast(`Triagem de ${cveId} restaurada.`, "info");
        renderActiveView();
      } catch (err) {
        toast(err.message, "err");
      }
    });
  });
}

export const firmwareView = {
  render(root, state) {
    const { audit_id, audit, parsed } = state.auditData;
    const fw = audit.deep_insights.firmware_check || {};
    const isRisk = Boolean(fw.is_eos || (fw.active_critical_cves || []).length > 0);
    const allCves = fw.matched_cves || [];
    const counts = fw.severity_counts || {
      Crítica: allCves.filter((c) => (c.base_severity || c.effective_severity) === "Crítica").length,
      Alta: allCves.filter((c) => (c.base_severity || c.effective_severity) === "Alta").length,
      Média: allCves.filter((c) => (c.base_severity || c.effective_severity) === "Média").length,
      Baixa: allCves.filter((c) => (c.base_severity || c.effective_severity) === "Baixa").length,
    };

    const osName = fw.os_name || parsed.os_name || "Firewall";
    root.innerHTML = `
      <div class="panel-toolbar">
        <div>
          <h2 class="panel-title">Ciclo de Vida do Firmware (EoS) & Triagem de CVEs</h2>
          <p class="panel-sub">Classifique cada CVE (Aberto, Mitigado, Risco Aceito ou Falso Positivo) com justificativa e plano de atualização.</p>
        </div>
      </div>

      <div class="card fw-banner ${isRisk ? "danger" : ""}">
        <div style="display:flex;justify-content:space-between;align-items:flex-start;gap:12px;flex-wrap:wrap;">
          <div>
            <h3 style="margin:0 0 6px;font-size:17px;">
              ${esc(osName)} ${esc(fw.semver || parsed.firmware)} — ${esc(fw.branch_status)}
              ${fw.firmware_overridden ? `<span class="badge badge-purple" style="margin-left:6px;">Versão ajustada</span>` : ""}
            </h3>
            <div class="panel-sub">
              Fabricante: <b>${esc(parsed.vendor || "Firewall")}</b> •
              Branch: <b>${esc(fw.branch || "N/D")}</b> •
              Build: <b>${esc(fw.build || "N/D")}</b> •
              EoS: <b>${esc(fw.eos_date || "N/D")}</b> •
              CVEs críticos/altos ativos (após triagem): <b>${(fw.active_critical_cves || []).length}</b> •
              Base atualizada em: <b>${esc(fw.advisories_updated_at || "Não sincronizada")}</b>
            </div>
            <div style="display:flex;gap:8px;margin-top:10px;flex-wrap:wrap;">
              <span class="badge badge-danger">Crítica: ${counts["Crítica"] || 0}</span>
              <span class="badge badge-danger">Alta: ${counts["Alta"] || 0}</span>
              <span class="badge badge-warn">Média: ${counts["Média"] || 0}</span>
              <span class="badge badge-neutral">Baixa: ${counts["Baixa"] || 0}</span>
              <span class="badge badge-neutral">Total: ${allCves.length}</span>
            </div>
          </div>

          <div style="display:flex;gap:6px;align-items:center;flex-wrap:wrap;">
            <input id="fwVersionOverrideInput" class="input input-sm" style="width:130px;" type="text" value="${esc(fw.semver || "")}" placeholder="Ex.: 7.4.12" title="Informe a versão exata X.Y.Z do firmware para correlacionar CVEs" />
            <button id="btnSaveFwVersion" class="btn btn-secondary btn-sm" type="button">Aplicar versão</button>
            ${fw.firmware_overridden ? `<button id="btnRestoreFwVersion" class="btn btn-ghost btn-sm" type="button" title="Restaurar versão detectada no dump">Restaurar</button>` : ""}
          </div>
        </div>

        ${fw.advisories_missing ? `
          <div style="margin-top:10px;padding:10px 12px;border-radius:8px;background:var(--primary-soft);border:1px solid var(--border-strong);font-size:12.5px;display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap;">
            <span>A base local de CVEs para <b>${esc(osName)}</b> ainda não foi sincronizada.</span>
            <button id="btnGoCveSync" class="btn btn-primary btn-xs" type="button">Sincronizar CVEs de ${esc(osName)}</button>
          </div>` : ""}

        ${fw.needs_patch_version ? `
          <div style="margin-top:10px;padding:10px 12px;border-radius:8px;background:var(--amber-bg);border:1px solid rgba(245,158,11,0.35);font-size:12.5px;">
            O cabeçalho deste backup informou apenas a branch <b>${esc(fw.branch)}</b> (build <b>${esc(fw.build || "N/D")}</b>) sem o número de patch exato.
            Informe a versão completa no campo ao lado (ex.: <code>${esc(fw.branch)}.12</code>) e clique em <b>Aplicar versão</b>.
          </div>` : ""}
      </div>

      <div class="card">
        <div style="display:flex;justify-content:space-between;align-items:center;gap:10px;margin-bottom:12px;flex-wrap:wrap;">
          <div id="fwSevButtons" style="display:flex;gap:6px;flex-wrap:wrap;">
            ${["Todas", "Crítica", "Alta", "Média", "Baixa"].map((sev) => `
              <button class="btn ${fwSevFilter === sev ? "btn-primary" : "btn-ghost"} btn-xs" data-fw-sev="${sev}" type="button">
                ${sev}${sev !== "Todas" ? ` (${counts[sev] || 0})` : ` (${allCves.length})`}
              </button>`).join("")}
          </div>
          <input id="fwCveSearch" class="input input-sm" style="max-width:280px;" type="text" value="${esc(fwSearch)}" placeholder="Buscar CVE, boletim ou descrição..." />
        </div>
        <div id="fwCveTableWrap"></div>
      </div>
    `;

    drawFwCveTable(root, audit_id, allCves);

    root.querySelectorAll("[data-fw-sev]").forEach((btn) => {
      btn.addEventListener("click", () => {
        fwSevFilter = btn.dataset.fwSev;
        root.querySelectorAll("[data-fw-sev]").forEach((b) => {
          b.classList.toggle("btn-primary", b.dataset.fwSev === fwSevFilter);
          b.classList.toggle("btn-ghost", b.dataset.fwSev !== fwSevFilter);
        });
        drawFwCveTable(root, audit_id, allCves);
      });
    });

    root.querySelector("#fwCveSearch")?.addEventListener("input", (e) => {
      fwSearch = e.target.value;
      drawFwCveTable(root, audit_id, allCves);
    });

    root.querySelector("#btnGoCveSync")?.addEventListener("click", () => {
      store.setState({ selectedCveVendor: fw.vendor_id || parsed.vendor_id || "fortigate", cveDb: null });
      navigate("cve_sync");
    });

    root.querySelector("#btnSaveFwVersion")?.addEventListener("click", async () => {
      const val = root.querySelector("#fwVersionOverrideInput")?.value.trim() || "";
      if (!val) {
        toast("Informe a versão no formato X.Y.Z (ex.: 7.4.12).", "warn");
        return;
      }
      try {
        const updated = await apiPatch(`/api/audits/${audit_id}/firmware/version`, {
          firmware_semver: val,
        });
        store.setAuditData(updated);
        toast(`Versão FortiOS ajustada para ${val}. CVEs recorrelacionadas!`, "ok");
        renderActiveView();
      } catch (err) {
        toast(err.message, "err");
      }
    });

    root.querySelector("#btnRestoreFwVersion")?.addEventListener("click", async () => {
      try {
        const updated = await apiDelete(`/api/audits/${audit_id}/overrides/firmware/version`);
        store.setAuditData(updated);
        toast("Versão original do dump restaurada.", "info");
        renderActiveView();
      } catch (err) {
        toast(err.message, "err");
      }
    });
  },
};
