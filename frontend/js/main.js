// Bootstrap principal Theia Audit v3.1 (ES Modules nativos)

import { apiDownloadBlob, apiGet, apiPost, apiUpload } from "./core/api.js";
import { esc, triggerBlobDownload } from "./core/dom.js";
import { navigate, registerView, renderActiveView } from "./core/router.js";
import { store } from "./core/store.js";
import { renderKpiBar } from "./components/kpi-bar.js";
import { hideLoading, showLoading, toast } from "./components/toast.js";

import { homeView } from "./views/home.js";
import { clientsView } from "./views/clients.js";
import { panoramaView } from "./views/panorama.js";
import { rulesView } from "./views/rules.js";
import { criteriaView } from "./views/criteria.js";
import { findingsView } from "./views/findings.js";
import { topologyView } from "./views/topology.js";
import { firmwareView } from "./views/firmware.js";
import { inventoryView } from "./views/inventory.js";
import { reportStudioView } from "./views/report_studio.js";
import { cveSyncView } from "./views/cve_sync.js";

registerView("home", homeView);
registerView("clients", clientsView);
registerView("panorama", panoramaView);
registerView("rules", rulesView);
registerView("criteria", criteriaView);
registerView("findings", findingsView);
registerView("topology", topologyView);
registerView("firmware", firmwareView);
registerView("inventory", inventoryView);
registerView("report_studio", reportStudioView);
registerView("cve_sync", cveSyncView);

// ==================== TEMA DARK / LIGHT ====================
function applyTheme(theme) {
  document.documentElement.setAttribute("data-theme", theme);
  localStorage.setItem("fortiaudit_theme", theme);
  const lblEl = document.getElementById("themeLabel");
  if (lblEl) lblEl.textContent = theme === "dark" ? "Tema Escuro" : "Tema Claro";
  if (["home", "criteria"].includes(store.getState().activeView)) {
    renderActiveView();
  }
}

function initTheme() {
  const saved = localStorage.getItem("fortiaudit_theme") || "dark";
  applyTheme(saved);
  document.getElementById("btnThemeToggle")?.addEventListener("click", () => {
    const cur = document.documentElement.getAttribute("data-theme") || "dark";
    applyTheme(cur === "dark" ? "light" : "dark");
  });
}

// ==================== COLLAPSIBLE RAIL & MOBILE DRAWER ====================
function setMobileSidebar(open) {
  const shell = document.getElementById("appShell");
  const btn = document.getElementById("btnMobileMenu");
  if (!shell) return;
  shell.classList.toggle("mobile-nav-open", Boolean(open));
  document.body.classList.toggle("nav-lock", Boolean(open));
  btn?.setAttribute("aria-expanded", open ? "true" : "false");
}

function initRail() {
  const shell = document.getElementById("appShell");
  if (localStorage.getItem("theia_rail_collapsed") === "1") {
    shell?.classList.add("sidebar-collapsed");
  }
  document.getElementById("btnToggleRail")?.addEventListener("click", () => {
    const collapsed = shell?.classList.toggle("sidebar-collapsed");
    localStorage.setItem("theia_rail_collapsed", collapsed ? "1" : "0");
  });

  document.getElementById("btnMobileMenu")?.addEventListener("click", () => {
    const isOpen = shell?.classList.contains("mobile-nav-open");
    setMobileSidebar(!isOpen);
  });
  document.getElementById("btnCloseMobileSidebar")?.addEventListener("click", () => setMobileSidebar(false));
  document.getElementById("sidebarBackdrop")?.addEventListener("click", () => setMobileSidebar(false));

  const desktopMq = window.matchMedia("(min-width: 901px)");
  const onBpChange = (e) => {
    if (e.matches) setMobileSidebar(false);
  };
  if (desktopMq.addEventListener) desktopMq.addEventListener("change", onBpChange);
}

// ==================== COLLECT DRAWER GLOBAL ====================
export function openCollectDrawer(preselectVendor = null, mode = "conf") {
  const backdrop = document.getElementById("collectDrawerBackdrop");
  if (!backdrop) return;
  if (preselectVendor) {
    const sel = document.getElementById("sidebarVendorSelect");
    if (sel) {
      sel.value = preselectVendor;
      sel.dispatchEvent(new Event("change"));
    }
  }
  document.querySelector(`.mode-tab[data-mode="${mode}"]`)?.click();
  backdrop.classList.remove("hidden");
}

export function closeCollectDrawer() {
  document.getElementById("collectDrawerBackdrop")?.classList.add("hidden");
}

window.__openCollectDrawer = openCollectDrawer;

// ==================== SINCRONIZAÇÃO UI GLOBAL ====================
function syncShellWithState(state) {
  const sel = document.getElementById("sidebarClientSelect");
  const nameInput = document.getElementById("sidebarClientNameInput");
  if (sel) {
    const clients = state.clients || [];
    if (clients.length) {
      sel.classList.remove("hidden");
      sel.innerHTML =
        clients
          .map((c) => `<option value="${c.id}" ${c.id === state.activeClientId ? "selected" : ""}>${esc(c.name)}</option>`)
          .join("") + `<option value="__NEW__">+ Novo cliente ao importar...</option>`;
      if (nameInput && sel.value !== "__NEW__") nameInput.classList.add("hidden");
    } else {
      sel.classList.add("hidden");
      nameInput?.classList.remove("hidden");
    }
  }

  const badgeClients = document.getElementById("navBadgeClients");
  if (badgeClients) badgeClients.textContent = (state.clients || []).length;

  const data = state.auditData;
  const badgeRules = document.getElementById("navBadgeRules");
  const badgeFindings = document.getElementById("navBadgeFindings");
  const badgeCves = document.getElementById("navBadgeCves");
  const expDropdown = document.getElementById("exportDropdown");
  const topTitle = document.getElementById("topbarTitle");
  const topMeta = document.getElementById("topbarMeta");

  if (data) {
    if (badgeRules) badgeRules.textContent = (data.policies || []).length;
    if (badgeFindings) badgeFindings.textContent = (data.audit?.findings || []).length;
    if (badgeCves) badgeCves.textContent = (data.audit?.deep_insights?.firmware_check?.active_critical_cves || []).length;
    expDropdown?.classList.remove("hidden");
    if (topTitle) topTitle.textContent = `${data.meta.client_display} — ${data.parsed.hostname}`;
    if (topMeta) {
      const vLabel = data.parsed.vendor || "Firewall";
      const osLbl = data.parsed.os_name || "Firmware";
      topMeta.textContent = `Snapshot #${data.audit_id} • ${vLabel} • ${data.parsed.model} • ${osLbl} ${data.parsed.firmware}`;
    }
  } else {
    if (badgeRules) badgeRules.textContent = "0";
    if (badgeFindings) badgeFindings.textContent = "0";
    if (badgeCves) badgeCves.textContent = "0";
    expDropdown?.classList.add("hidden");
    if (topTitle) topTitle.textContent = "Theia Audit";
    if (topMeta) topMeta.textContent = "Selecione uma auditoria ou clique em Nova Coleta";
  }

  renderKpiBar(state);
}

async function refreshWorkspaceLists() {
  const [{ clients }, { audits }] = await Promise.all([
    apiGet("/api/clients"),
    apiGet("/api/audits"),
  ]);
  store.setState({ clients, audits });
}

function getSelectedClientTarget() {
  const sel = document.getElementById("sidebarClientSelect");
  const inp = document.getElementById("sidebarClientNameInput");
  if (sel && !sel.classList.contains("hidden") && sel.value && sel.value !== "__NEW__") {
    return { client_id: Number(sel.value), client_name: sel.options[sel.selectedIndex]?.text || "Matriz" };
  }
  return { client_id: null, client_name: (inp?.value || "").trim() || "Matriz" };
}

// ==================== CONTROLES DO SHELL & DRAWER DE COLETA ====================
function initSidebarControls() {
  document.getElementById("btnOpenCollectDrawer")?.addEventListener("click", () => openCollectDrawer());
  document.getElementById("btnCloseCollectDrawer")?.addEventListener("click", closeCollectDrawer);
  const drawerBg = document.getElementById("collectDrawerBackdrop");
  drawerBg?.addEventListener("click", (e) => {
    if (e.target === drawerBg) closeCollectDrawer();
  });
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") {
      closeCollectDrawer();
      setMobileSidebar(false);
    }
  });

  document.querySelectorAll(".mode-tab").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".mode-tab").forEach((b) => b.classList.remove("active"));
      document.querySelectorAll(".mode-panel").forEach((p) => p.classList.remove("active"));
      btn.classList.add("active");
      document.getElementById(`mode-${btn.dataset.mode}`)?.classList.add("active");
    });
  });

  const sel = document.getElementById("sidebarClientSelect");
  const nameInp = document.getElementById("sidebarClientNameInput");
  sel?.addEventListener("change", () => {
    if (sel.value === "__NEW__") {
      nameInp?.classList.remove("hidden");
      nameInp?.focus();
    } else {
      nameInp?.classList.add("hidden");
      store.setState({ activeClientId: Number(sel.value) });
    }
  });

  const vendorSel = document.getElementById("sidebarVendorSelect");
  const cliHintCode = document.getElementById("cliHintCode");
  const getSelectedVendor = () => vendorSel?.value || "auto";

  vendorSel?.addEventListener("change", () => {
    const vId = getSelectedVendor();
    const vendors = store.getState().vendors || [];
    const found = vendors.find((v) => v.id === vId) || vendors.find((v) => v.id === "fortigate");
    if (cliHintCode && found?.cli_hint) {
      cliHintCode.textContent = found.cli_hint;
    }
  });

  const dropzone = document.getElementById("dropzone");
  const fileInput = document.getElementById("confFileInput");

  const handleFile = async (file) => {
    if (!file) return;
    const { client_id, client_name } = getSelectedClientTarget();
    const vendor = getSelectedVendor();
    const fd = new FormData();
    fd.append("file", file);
    fd.append("vendor", vendor);
    if (client_id) fd.append("client_id", String(client_id));
    fd.append("client_name", client_name);

    showLoading(`Analisando ${file.name}...`);
    try {
      const payload = await apiUpload("/api/audits/upload", fd);
      closeCollectDrawer();
      store.setAuditData(payload);
      await refreshWorkspaceLists();
      toast(`Snapshot #${payload.audit_id} (${payload.parsed?.vendor || "Firewall"}) salvo.`, "ok");
      navigate("panorama");
    } catch (err) {
      toast(err.message, "err");
    } finally {
      hideLoading();
      if (fileInput) fileInput.value = "";
    }
  };

  fileInput?.addEventListener("change", (e) => handleFile(e.target.files?.[0]));
  ["dragenter", "dragover"].forEach((ev) =>
    dropzone?.addEventListener(ev, (e) => {
      e.preventDefault();
      dropzone.classList.add("dragover");
    })
  );
  ["dragleave", "drop"].forEach((ev) =>
    dropzone?.addEventListener(ev, (e) => {
      e.preventDefault();
      dropzone.classList.remove("dragover");
    })
  );
  dropzone?.addEventListener("drop", (e) => handleFile(e.dataTransfer?.files?.[0]));

  document.getElementById("btnLoadCli")?.addEventListener("click", async () => {
    const raw_cli = document.getElementById("cliTextarea")?.value.trim();
    if (!raw_cli) return toast("Cole a saída da CLI ou XML antes de analisar.", "warn");
    const { client_id, client_name } = getSelectedClientTarget();
    const vendor = getSelectedVendor();

    showLoading("Analisando configuração...");
    try {
      const payload = await apiPost("/api/audits/cli", { raw_cli, vendor, client_id, client_name });
      closeCollectDrawer();
      store.setAuditData(payload);
      await refreshWorkspaceLists();
      toast(`Snapshot #${payload.audit_id} (${payload.parsed?.vendor || "Firewall"}) criado.`, "ok");
      navigate("panorama");
    } catch (err) {
      toast(err.message, "err");
    } finally {
      hideLoading();
    }
  });

  document.getElementById("btnLoadApi")?.addEventListener("click", async () => {
    const host = document.getElementById("apiHost")?.value.trim();
    const api_token = document.getElementById("apiToken")?.value.trim();
    if (!host || !api_token) return toast("Informe o IP/Host e o Token REST API.", "warn");
    const { client_id, client_name } = getSelectedClientTarget();

    showLoading(`Conectando via REST API em https://${host}...`);
    try {
      const payload = await apiPost("/api/audits/api", {
        host,
        port: Number(document.getElementById("apiPort")?.value) || 443,
        vdom: document.getElementById("apiVdom")?.value.trim() || "root",
        api_token,
        verify_ssl: Boolean(document.getElementById("apiVerifySsl")?.checked),
        client_id,
        client_name,
      });
      closeCollectDrawer();
      store.setAuditData(payload);
      await refreshWorkspaceLists();
      toast(`Snapshot #${payload.audit_id} coletado via API (${host}).`, "ok");
      navigate("panorama");
    } catch (err) {
      toast(err.message, "err");
    } finally {
      hideLoading();
    }
  });

  document.getElementById("brandHomeBtn")?.addEventListener("click", () => {
    setMobileSidebar(false);
    navigate("home");
  });
  document.querySelectorAll("#mainNav .nav-item").forEach((btn) => {
    btn.addEventListener("click", () => {
      setMobileSidebar(false);
      navigate(btn.dataset.view);
    });
  });

  const dd = document.getElementById("exportDropdown");
  document.getElementById("btnExportMenu")?.addEventListener("click", (e) => {
    e.stopPropagation();
    dd?.classList.toggle("open");
  });
  document.addEventListener("click", () => dd?.classList.remove("open"));

  document.querySelectorAll("[data-export]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      dd?.classList.remove("open");
      const aid = store.getState().activeAuditId;
      if (!aid) return;
      const fmt = btn.dataset.export;
      showLoading(`Gerando ${fmt.toUpperCase()}...`);
      try {
        const { blob, filename } = await apiDownloadBlob(`/api/audits/${aid}/export/${fmt}`);
        triggerBlobDownload(blob, filename);
        toast(`Download iniciado: ${filename}`, "ok");
      } catch (err) {
        toast(err.message, "err");
      } finally {
        hideLoading();
      }
    });
  });
}

// ==================== BOOTSTRAP ====================
async function boot() {
  try {
    initTheme();
    initRail();
    initSidebarControls();
    store.subscribe(syncShellWithState);

    const [health, vendorsRes] = await Promise.all([
      apiGet("/api/health"),
      apiGet("/api/vendors").catch(() => ({ vendors: [] })),
    ]);
    store.setState({ health, vendors: vendorsRes.vendors || [] });

    await refreshWorkspaceLists();
    const { audits } = store.getState();

    if (audits.length > 0) {
      const latest = await apiGet(`/api/audits/${audits[0].id}`);
      store.setAuditData(latest);
    }
    navigate("home");
    console.info("[Theia Audit v3.1] Inicializado.");
  } catch (err) {
    console.error("[Theia Audit v3.1] Erro no bootstrap:", err);
    const dot = document.getElementById("healthDot");
    if (dot) dot.classList.add("err");
    toast(`Erro ao conectar ao servidor local: ${err.message}`, "err", 6000);
    navigate("home");
  }
}

if (document.readyState === "loading") {
  document.addEventListener("DOMContentLoaded", boot);
} else {
  boot();
}
