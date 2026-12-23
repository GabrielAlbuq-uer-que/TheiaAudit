// Router SPA sem recarregamento de página

import { store } from "./store.js";

const viewsRegistry = new Map();
let activeCleanup = null;

export function registerView(name, viewModule) {
  viewsRegistry.set(name, viewModule);
}

export function navigate(viewName) {
  const target = viewsRegistry.has(viewName) ? viewName : "home";
  store.setState({ activeView: target });
  renderActiveView();
}

export function renderActiveView() {
  const state = store.getState();
  const root = document.getElementById("appView");
  if (!root) return;

  // Atualiza destaque da sidebar
  document.querySelectorAll("#mainNav .nav-item").forEach((btn) => {
    btn.classList.toggle("active", btn.dataset.view === state.activeView);
  });

  if (typeof activeCleanup === "function") {
    try {
      activeCleanup();
    } catch (_) {}
    activeCleanup = null;
  }

  const view = viewsRegistry.get(state.activeView);
  if (!view) {
    root.innerHTML = `<div class="card">Módulo não encontrado.</div>`;
    return;
  }

  // Views que exigem uma auditoria carregada
  const freeViews = new Set(["home", "clients", "cve_sync"]);
  if (!freeViews.has(state.activeView) && !state.auditData) {
    root.innerHTML = `
      <div class="empty-state-card">
        <div class="empty-state-icon">
          <svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><circle cx="12" cy="12" r="3"/></svg>
        </div>
        <h2>Nenhuma auditoria ativa</h2>
        <p>
          Inicie uma nova coleta de backup, CLI ou REST API — ou selecione um snapshot salvo em <b>Clientes &amp; Histórico</b>.
        </p>
        <div class="btn-group" style="justify-content:center;">
          <button id="btnEmptyCollect" class="btn btn-primary btn-sm" type="button">+ Nova Coleta</button>
          <button id="btnGoClients" class="btn btn-secondary btn-sm" type="button">Clientes &amp; Histórico</button>
          <button id="btnGoHome" class="btn btn-ghost btn-sm" type="button">Visão Geral</button>
        </div>
      </div>
    `;
    root.querySelector("#btnEmptyCollect")?.addEventListener("click", () => {
      if (typeof window.__openCollectDrawer === "function") window.__openCollectDrawer();
    });
    root.querySelector("#btnGoHome")?.addEventListener("click", () => navigate("home"));
    root.querySelector("#btnGoClients")?.addEventListener("click", () => navigate("clients"));
    return;
  }

  try {
    const cleanup = view.render(root, state);
    if (typeof cleanup === "function") activeCleanup = cleanup;
  } catch (err) {
    console.error(`[FortiAudit Router] Erro na view '${state.activeView}':`, err);
    root.innerHTML = `<div class="card" style="border-left:4px solid var(--red);"><b>Erro ao renderizar tela:</b> ${err.message}</div>`;
  }
}
