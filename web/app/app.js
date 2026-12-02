(() => {
  "use strict";

  let token = null;
  const state = { agents: [], delegations: [], tasks: [], audit: [] };

  const byId = (id) => document.getElementById(id);
  const uuid = () => {
    if (globalThis.crypto && typeof crypto.randomUUID === "function") return crypto.randomUUID();
    return "xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx".replace(/[xy]/g, (c) => {
      const r = Math.floor(Math.random() * 16);
      return (c === "x" ? r : (r & 0x3) | 0x8).toString(16);
    });
  };

  function setStatus(message, isError = false) {
    const el = byId("status");
    el.textContent = message || "";
    el.classList.toggle("error", Boolean(isError));
  }

  async function api(path, { method = "GET", body } = {}) {
    if (!token) throw new Error("未登录");
    const headers = { Authorization: `Bearer ${token}` };
    const options = { method, headers };
    if (method === "POST") {
      headers["Content-Type"] = "application/json";
      headers["Idempotency-Key"] = uuid();
      headers["X-Request-ID"] = uuid();
      options.body = JSON.stringify(body || {});
    }
    const response = await fetch(path, options);
    let payload = null;
    try { payload = await response.json(); } catch (_) { payload = null; }
    if (!response.ok) {
      const error = payload && payload.error ? payload.error : {};
      const detail = new Error(error.message || `HTTP ${response.status}`);
      detail.code = error.code || "HTTP_ERROR";
      detail.requestId = error.request_id || null;
      throw detail;
    }
    return payload;
  }

  function showError(exc) {
    const suffix = exc.requestId ? `（request_id=${exc.requestId}）` : "";
    setStatus(`${exc.code || "ERROR"}: ${exc.message}${suffix}`, true);
  }

  function cell(value) {
    if (value === null || value === undefined) return "—";
    if (typeof value === "boolean") return value ? "true" : "false";
    return String(value);
  }

  function renderTable(kind, columns) {
    const table = document.querySelector(`table[data-table="${kind}"]`);
    const body = table.tBodies[0];
    body.replaceChildren();
    for (const row of state[kind]) {
      const tr = document.createElement("tr");
      for (const key of columns) {
        const td = document.createElement("td");
        td.textContent = cell(row[key]);
        tr.appendChild(td);
      }
      body.appendChild(tr);
    }
  }

  function renderAll() {
    renderTable("agents", ["id", "name", "owner_id", "status", "created_at"]);
    renderTable("delegations", ["id", "parent_agent_id", "child_agent_id", "path_depth", "cost_cap", "record_created", "cryptographic_authorization_verified"]);
    renderTable("tasks", ["id", "op", "target", "status", "requested_cost", "task_commitment"]);
    renderTable("audit", ["timestamp", "actor", "operation", "entity_id", "result", "request_id"]);
    byId("count-agents").textContent = String(state.agents.length);
    byId("count-delegations").textContent = String(state.delegations.length);
    byId("count-tasks").textContent = String(state.tasks.length);
    byId("count-audit").textContent = String(state.audit.length);

    document.querySelectorAll("[data-agent-select]").forEach((select) => {
      const previous = select.value;
      const preserveEmpty = select.querySelector('option[value=""]') !== null;
      select.replaceChildren();
      if (preserveEmpty) {
        const empty = document.createElement("option");
        empty.value = "";
        empty.textContent = select.name === "assigned_agent_id" ? "— unassigned —" : "— root task —";
        select.appendChild(empty);
      }
      for (const agent of state.agents) {
        const option = document.createElement("option");
        option.value = agent.id;
        option.textContent = `${agent.name} (${agent.id.slice(0, 8)})`;
        select.appendChild(option);
      }
      if (previous && state.agents.some((a) => a.id === previous)) select.value = previous;
    });

    document.querySelectorAll("[data-task-select]").forEach((select) => {
      const previous = select.value;
      select.replaceChildren();
      const empty = document.createElement("option");
      empty.value = "";
      empty.textContent = "— root task —";
      select.appendChild(empty);
      for (const task of state.tasks) {
        const option = document.createElement("option");
        option.value = task.id;
        option.textContent = `${task.op}/${task.target} (${task.id.slice(0, 8)})`;
        select.appendChild(option);
      }
      if (previous && state.tasks.some((t) => t.id === previous)) select.value = previous;
    });
  }

  async function loadAll() {
    try {
      [state.agents, state.delegations, state.tasks, state.audit] = await Promise.all([
        api("/agents"), api("/delegations"), api("/tasks"), api("/audit")
      ]);
      renderAll();
      setStatus("已从后端加载最新记录。");
    } catch (exc) {
      showError(exc);
    }
  }

  function formObject(form) {
    const data = new FormData(form);
    const result = {};
    for (const [key, value] of data.entries()) {
      const text = String(value).trim();
      if (text === "") {
        if (form.id === "task-form" && key === "parent_task_id") result[key] = null;
        continue;
      }
      if (["path_depth", "max_depth", "policy_version", "cost_cap", "subtask_index", "requested_cost"].includes(key)) {
        result[key] = Number(text);
      } else if (key === "scope") {
        result[key] = JSON.parse(text);
      } else {
        result[key] = text;
      }
    }
    return result;
  }

  async function submitForm(formId, path, after) {
    const form = byId(formId);
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      try {
        const body = formObject(form);
        await api(path, { method: "POST", body });
        form.reset();
        setStatus("创建成功。");
        await after();
      } catch (exc) {
        showError(exc);
      }
    });
  }

  function switchTab(name) {
    document.querySelectorAll(".tab").forEach((button) => {
      button.classList.toggle("active", button.dataset.tab === name);
    });
    document.querySelectorAll(".panel").forEach((panel) => {
      panel.classList.toggle("active", panel.id === name);
    });
  }

  function setAuthenticated(authenticated) {
    document.querySelectorAll(".tab").forEach((button) => { button.disabled = !authenticated; });
    byId("logout").disabled = !authenticated;
    if (!authenticated) {
      document.querySelectorAll("tbody").forEach((body) => body.replaceChildren());
      ["count-agents", "count-delegations", "count-tasks", "count-audit"].forEach((id) => {
        byId(id).textContent = "—";
      });
    }
  }

  byId("login").addEventListener("click", async () => {
    const supplied = byId("token").value.trim();
    if (!supplied) { setStatus("请输入 Token。", true); return; }
    token = supplied;
    byId("token").value = "";
    setAuthenticated(true);
    await loadAll();
  });

  byId("logout").addEventListener("click", () => {
    token = null;
    setAuthenticated(false);
    switchTab("overview");
    setStatus("已退出，内存中的 Token 已清除。");
  });

  document.querySelectorAll(".tab").forEach((button) => {
    button.addEventListener("click", () => switchTab(button.dataset.tab));
  });

  submitForm("agent-form", "/agents", loadAll);
  submitForm("delegation-form", "/delegations", loadAll);
  submitForm("task-form", "/tasks", loadAll);
})();
