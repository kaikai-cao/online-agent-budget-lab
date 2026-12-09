(() => {
  "use strict";

  // ------------------------------------------------------------------ //
  // Canonical JSON + SHA-256 (shared with Python canonical_json_bytes()).
  // Exposed on globalThis so cross-language tests can exercise the exact
  // code that ships in this file.
  // ------------------------------------------------------------------ //

  function codePoints(text) {
    return Array.from(text, (character) => character.codePointAt(0));
  }

  // Python sorts JSON keys by Unicode code point; JavaScript's default sort
  // compares UTF-16 code units, which orders astral characters differently.
  function compareCodePoints(left, right) {
    const a = codePoints(left);
    const b = codePoints(right);
    const shared = Math.min(a.length, b.length);
    for (let index = 0; index < shared; index += 1) {
      if (a[index] !== b[index]) return a[index] < b[index] ? -1 : 1;
    }
    return a.length - b.length;
  }

  function formatNumber(value) {
    if (!Number.isFinite(value)) {
      throw new Error("canonical JSON 不支持非有限数字");
    }
    if (Number.isInteger(value) && Math.abs(value) < 1e21) {
      return String(value === 0 ? 0 : value);
    }
    const magnitude = Math.abs(value);
    // Python repr switches to exponent notation outside this window; the UI
    // fails closed instead of silently producing a different digest.
    if (magnitude === 0 || magnitude < 1e-4 || magnitude >= 1e16) {
      throw new Error("canonical JSON 暂不支持该数量级的浮点数");
    }
    return String(value);
  }

  function canonicalJson(value) {
    if (value === null) return "null";
    if (typeof value === "boolean") return value ? "true" : "false";
    if (typeof value === "string") return JSON.stringify(value);
    if (typeof value === "number") return formatNumber(value);
    if (Array.isArray(value)) {
      return `[${value.map((item) => canonicalJson(item)).join(",")}]`;
    }
    if (typeof value === "object") {
      const keys = Object.keys(value).sort(compareCodePoints);
      const pairs = keys.map((key) => `${JSON.stringify(key)}:${canonicalJson(value[key])}`);
      return `{${pairs.join(",")}}`;
    }
    throw new Error("canonical JSON 只支持 JSON 数据");
  }

  async function sha256Hex(text) {
    if (!globalThis.crypto || !globalThis.crypto.subtle) {
      throw new Error("当前环境不支持 Web Crypto SHA-256");
    }
    const digest = await globalThis.crypto.subtle.digest(
      "SHA-256",
      new TextEncoder().encode(text)
    );
    return Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, "0")).join("");
  }

  async function canonicalDigest(value) {
    return sha256Hex(canonicalJson(value));
  }

  // Mirrors online_budget.tool_binding._validate_json_value(): floats are
  // rejected, integers must be JavaScript safe integers (a strict subset of
  // the backend's signed 64-bit range) and strings must be well-formed.
  function isWellFormedString(text) {
    if (typeof text.isWellFormed === "function") return text.isWellFormed();
    return !/[\uD800-\uDFFF]/.test(text.replace(/[\uD800-\uDBFF][\uDC00-\uDFFF]/g, ""));
  }

  function validateArgumentsValue(value, path = "$") {
    if (value === null || typeof value === "boolean") return;
    if (typeof value === "string") {
      if (!isWellFormedString(value)) {
        throw new Error(`Arguments${path}: 字符串包含非法 Unicode 代理项`);
      }
      return;
    }
    if (typeof value === "number") {
      if (!Number.isSafeInteger(value)) {
        throw new Error(
          `Arguments${path}: 仅支持安全整数（${Number.MIN_SAFE_INTEGER} ~ ${Number.MAX_SAFE_INTEGER}），` +
            "不接受浮点数、NaN、Infinity 或超出安全范围的整数"
        );
      }
      return;
    }
    if (Array.isArray(value)) {
      value.forEach((item, index) => validateArgumentsValue(item, `${path}[${index}]`));
      return;
    }
    if (typeof value === "object") {
      for (const key of Object.keys(value)) {
        if (!isWellFormedString(key)) {
          throw new Error(`Arguments${path}: 对象键包含非法 Unicode 代理项`);
        }
        validateArgumentsValue(value[key], `${path}.${key}`);
      }
      return;
    }
    throw new Error(`Arguments${path}: 不支持的 JSON 值类型`);
  }

  // Mirrors online_budget.tool_binding.arguments_digest(): the stored Task
  // digest commits to the domain, canonicalization version and arguments.
  const ARGUMENTS_DIGEST_DOMAIN = "agent-tool-arguments-v1";
  const CANONICALIZATION_VERSION = "python-canonical-json-v1";

  async function argumentsDigestHex(value) {
    return canonicalDigest({
      domain: ARGUMENTS_DIGEST_DOMAIN,
      canonicalization_version: CANONICALIZATION_VERSION,
      arguments: value,
    });
  }

  globalThis.__p251Canonical = Object.freeze({
    canonicalJson,
    canonicalDigest,
    sha256Hex,
    argumentsDigestHex,
    validateArgumentsValue,
  });

  // ------------------------------------------------------------------ //
  // Dashboard table contract (pure definitions, also used by UI tests).
  // ------------------------------------------------------------------ //

  function cell(value) {
    if (value === null || value === undefined) return "—";
    if (typeof value === "boolean") return value ? "true" : "false";
    if (typeof value === "object") return JSON.stringify(value);
    return String(value);
  }

  function parentChildCell(row) {
    return `${cell(row.parent_agent_id)} → ${cell(row.child_agent_id)}`;
  }

  function depthCell(row) {
    return `path ${cell(row.path_depth)} / max ${cell(row.max_depth)} / remaining ${cell(row.remaining_depth)}`;
  }

  function opTargetCell(row) {
    return `${cell(row.op)} / ${cell(row.target)}`;
  }

  const TABLE_COLUMNS = Object.freeze({
    agents: Object.freeze(["id", "name", "owner_id", "status", "created_at"]),
    delegations: Object.freeze([
      "id",
      { key: "parent_agent_id", format: parentChildCell },
      { key: "path_depth", format: depthCell },
      "cost_cap",
      "record_created",
      "cryptographic_authorization_verified",
    ]),
    tasks: Object.freeze([
      "id",
      { key: "op", format: opTargetCell },
      "assigned_agent_id",
      "status",
      "requested_cost",
      "arguments_digest",
    ]),
    audit: Object.freeze(["timestamp", "actor", "operation", "entity_id", "result", "details", "request_id"]),
  });

  globalThis.__p251Dashboard = Object.freeze({ tableColumns: TABLE_COLUMNS });

  if (typeof document === "undefined") return;

  // ------------------------------------------------------------------ //
  // Dashboard wiring
  // ------------------------------------------------------------------ //

  let token = null;
  const state = { agents: [], delegations: [], tasks: [], audit: [] };
  const taskArguments = new Map();
  // Invalidation counter for asynchronous Arguments digest previews. Every
  // refresh (and every logout scrub) increments it; a computation may only
  // update the DOM while its captured generation is still current.
  let digestPreviewGeneration = 0;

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

  function setExecuteStatus(message, isError = false) {
    const el = byId("execute-status");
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
      detail.status = response.status;
      throw detail;
    }
    return payload;
  }

  function showError(exc) {
    const suffix = exc.requestId ? `（request_id=${exc.requestId}）` : "";
    setStatus(`${exc.code || "ERROR"}: ${exc.message}${suffix}`, true);
  }

  function renderTable(kind, columns) {
    const table = document.querySelector(`table[data-table="${kind}"]`);
    if (!table) return;
    const body = table.tBodies[0];
    body.replaceChildren();
    for (const row of state[kind]) {
      const tr = document.createElement("tr");
      for (const column of columns) {
        const definition = typeof column === "string" ? { key: column } : column;
        const td = document.createElement("td");
        const value =
          typeof definition.format === "function"
            ? definition.format(row)
            : row[definition.key];
        td.textContent = cell(value);
        tr.appendChild(td);
      }
      body.appendChild(tr);
    }
  }

  function renderExecutionAudit(taskId) {
    const table = document.querySelector('table[data-table="execution-audit"]');
    if (!table) return;
    const body = table.tBodies[0];
    body.replaceChildren();
    if (!taskId) return;
    const rows = state.audit.filter(
      (event) => event.operation === "AUTHORIZE_TASK" && event.entity_id === taskId
    );
    for (const row of rows) {
      const tr = document.createElement("tr");
      for (const key of ["timestamp", "operation", "result", "details", "request_id"]) {
        const td = document.createElement("td");
        td.textContent = cell(row[key]);
        tr.appendChild(td);
      }
      body.appendChild(tr);
    }
  }

  function renderExecutionSummary() {
    const taskId = byId("execute-task-select").value;
    const task = state.tasks.find((item) => item.id === taskId) || null;
    const summary = byId("execute-task-summary");
    if (!task) {
      summary.textContent = "未选择 Task";
      return;
    }
    summary.textContent = [
      `Task ${task.id}`,
      `agent=${task.assigned_agent_id || "—"}`,
      `op=${task.op}`,
      `target=${task.target}`,
      `resource=${task.resource}`,
      `requested_cost=${task.requested_cost}`,
      `arguments_digest=${task.arguments_digest}`,
    ].join(" · ");
  }

  function renderAll() {
    renderTable("agents", TABLE_COLUMNS.agents);
    renderTable("delegations", TABLE_COLUMNS.delegations);
    renderTable("tasks", TABLE_COLUMNS.tasks);
    renderTable("audit", TABLE_COLUMNS.audit);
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

    const executeSelect = byId("execute-task-select");
    const previousTask = executeSelect.value;
    executeSelect.replaceChildren();
    const placeholder = document.createElement("option");
    placeholder.value = "";
    placeholder.textContent = state.tasks.length ? "— 选择 Task —" : "— 尚未创建 Task —";
    executeSelect.appendChild(placeholder);
    for (const task of state.tasks) {
      const option = document.createElement("option");
      option.value = task.id;
      option.textContent = `${task.op}/${task.target} (${task.id.slice(0, 8)})`;
      executeSelect.appendChild(option);
    }
    if (previousTask && state.tasks.some((t) => t.id === previousTask)) {
      executeSelect.value = previousTask;
    }
    renderExecutionSummary();
    renderExecutionAudit(executeSelect.value);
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

  // ---------- Task creation with canonical Arguments digest ----------

  async function refreshDigestPreview() {
    const generation = ++digestPreviewGeneration;
    const output = byId("task-arguments-digest");
    const raw = byId("task-form").elements.arguments.value.trim();
    output.classList.remove("bad");
    if (!raw) {
      output.textContent = "—";
      return;
    }
    try {
      const parsed = JSON.parse(raw);
      validateArgumentsValue(parsed);
      const digest = await argumentsDigestHex(parsed);
      if (generation !== digestPreviewGeneration) return;
      output.textContent = digest;
    } catch (exc) {
      if (generation !== digestPreviewGeneration) return;
      output.textContent = `无法计算：${exc.message}`;
      output.classList.add("bad");
    }
  }

  async function createTask(event) {
    event.preventDefault();
    const form = byId("task-form");
    try {
      const raw = String(form.elements.arguments.value || "").trim();
      if (!raw) throw new Error("Arguments JSON 不能为空");
      const args = JSON.parse(raw);
      if (args === null || typeof args !== "object" || Array.isArray(args)) {
        throw new Error("Arguments 必须是 JSON 对象");
      }
      validateArgumentsValue(args);
      const digest = await argumentsDigestHex(args);
      const body = {
        parent_task_id: form.elements.parent_task_id.value || null,
        assigned_agent_id: form.elements.assigned_agent_id.value || null,
        op: String(form.elements.op.value).trim(),
        target: String(form.elements.target.value).trim(),
        resource: String(form.elements.resource.value).trim(),
        requested_cost: Number(form.elements.requested_cost.value),
        arguments_digest: digest,
      };
      if (String(form.elements.subtask_index.value).trim() !== "") {
        body.subtask_index = Number(form.elements.subtask_index.value);
      }
      if (String(form.elements.role.value).trim() !== "") {
        body.role = String(form.elements.role.value).trim();
      }
      const created = await api("/tasks", { method: "POST", body });
      taskArguments.set(created.id, args);
      form.reset();
      await refreshDigestPreview();
      await loadAll();
      byId("execute-task-select").value = created.id;
      byId("execute-arguments").value = JSON.stringify(args, null, 2);
      renderExecutionSummary();
      renderExecutionAudit(created.id);
      clearExecutionResult();
      setStatus(`Task 已创建：${created.id}`);
    } catch (exc) {
      showError(exc);
    }
  }

  // ---------- Real authorization execution ----------

  function clearExecutionResult() {
    byId("execute-result").hidden = true;
    byId("execute-result").replaceChildren();
    setExecuteStatus("");
  }

  function renderResultRows(rows) {
    const list = byId("execute-result");
    list.replaceChildren();
    for (const [label, value, options] of rows) {
      const term = document.createElement("dt");
      term.textContent = label;
      const detail = document.createElement("dd");
      if (options && options.block) {
        const pre = document.createElement("pre");
        pre.textContent = value;
        detail.appendChild(pre);
      } else {
        detail.textContent = value;
      }
      list.appendChild(term);
      list.appendChild(detail);
    }
    list.hidden = false;
  }

  function showExecutionSuccess(payload) {
    renderResultRows([
      ["HTTP status", "200"],
      ["task_id", payload.task_id || "—"],
      ["operation_id", payload.operation_id || "—"],
      ["agent_id", payload.agent_id || "—"],
      ["root_id", payload.root_id || "—"],
      ["tool_name", payload.tool_name || "—"],
      ["status", payload.status || "—"],
      ["result", JSON.stringify(payload.result, null, 2), { block: true }],
    ]);
    setExecuteStatus("后端返回执行成功。Gate 决策与 CLI 状态请以 Audit 记录为准。", false);
  }

  function showExecutionError(exc) {
    renderResultRows([
      ["HTTP status", String(exc.status || "—")],
      ["error code", exc.code || "ERROR"],
      ["message", exc.message || "—"],
      ["request_id", exc.requestId || "—"],
    ]);
    setExecuteStatus(`执行被拒绝：${exc.code || "ERROR"}`, true);
  }

  async function executeTask(event) {
    event.preventDefault();
    const taskId = byId("execute-task-select").value;
    const task = state.tasks.find((item) => item.id === taskId) || null;
    clearExecutionResult();
    if (!task) {
      setExecuteStatus("请先选择要执行的 Task。", true);
      return;
    }
    try {
      const argsRaw = byId("execute-arguments").value.trim();
      if (!argsRaw) throw new Error("Arguments JSON 不能为空");
      const args = JSON.parse(argsRaw);
      if (args === null || typeof args !== "object" || Array.isArray(args)) {
        throw new Error("Arguments 必须是 JSON 对象");
      }
      validateArgumentsValue(args);
      const digest = await argumentsDigestHex(args);
      if (digest !== String(task.arguments_digest)) {
        throw new Error("Arguments 摘要与所选 Task 不一致，已拒绝提交");
      }
      const bundleRaw = byId("execute-proof-bundle").value.trim();
      if (!bundleRaw) throw new Error("Proof Bundle JSON 不能为空");
      const bundle = JSON.parse(bundleRaw);
      if (bundle === null || typeof bundle !== "object" || Array.isArray(bundle)) {
        throw new Error("Proof Bundle 必须是 JSON 对象");
      }
      byId("execute-submit").disabled = true;
      setExecuteStatus("已提交授权请求，等待后端响应…");
      try {
        const payload = await api(`/tasks/${encodeURIComponent(task.id)}/authorize`, {
          method: "POST",
          body: { arguments: args, proof_bundle: bundle },
        });
        showExecutionSuccess(payload);
        await loadAll();
        byId("execute-task-select").value = task.id;
        renderExecutionSummary();
        renderExecutionAudit(task.id);
        setExecuteStatus("授权执行完成，结果与 Audit 均来自后端。");
      } catch (exc) {
        showExecutionError(exc);
        try {
          state.audit = await api("/audit");
        } catch (_) {
          state.audit = [];
        }
        renderExecutionAudit(task.id);
      } finally {
        byId("execute-submit").disabled = false;
      }
    } catch (exc) {
      showError(exc);
      setExecuteStatus(`${exc.code || "ERROR"}: ${exc.message}`, true);
    }
  }

  function switchTab(name) {
    document.querySelectorAll(".tab").forEach((button) => {
      button.classList.toggle("active", button.dataset.tab === name);
    });
    document.querySelectorAll(".panel").forEach((panel) => {
      panel.classList.toggle("active", panel.id === name);
    });
  }

  function clearTaskArgumentsInput() {
    digestPreviewGeneration += 1;
    const form = byId("task-form");
    form.elements.arguments.value = "";
    const output = byId("task-arguments-digest");
    output.textContent = "—";
    output.classList.remove("bad");
  }

  function clearSensitiveExecutionState() {
    taskArguments.clear();
    clearTaskArgumentsInput();
    byId("execute-arguments").value = "";
    byId("execute-proof-bundle").value = "";
    clearExecutionResult();
    byId("execute-task-select").replaceChildren();
    renderExecutionSummary();
    renderExecutionAudit(null);
  }

  function setAuthenticated(authenticated) {
    document.querySelectorAll(".tab").forEach((button) => { button.disabled = !authenticated; });
    byId("logout").disabled = !authenticated;
    if (!authenticated) {
      document.querySelectorAll("tbody").forEach((body) => body.replaceChildren());
      ["count-agents", "count-delegations", "count-tasks", "count-audit"].forEach((id) => {
        byId(id).textContent = "—";
      });
      clearSensitiveExecutionState();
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
    byId("token").value = "";
    setAuthenticated(false);
    switchTab("overview");
    setStatus("已退出，内存中的 Token 与执行输入已清除。");
  });

  document.querySelectorAll(".tab").forEach((button) => {
    button.addEventListener("click", () => switchTab(button.dataset.tab));
  });

  byId("task-form").elements.arguments.addEventListener("input", refreshDigestPreview);
  byId("task-form").addEventListener("submit", createTask);
  byId("execute-task-select").addEventListener("change", () => {
    const taskId = byId("execute-task-select").value;
    const task = state.tasks.find((item) => item.id === taskId) || null;
    const remembered = task ? taskArguments.get(task.id) : null;
    byId("execute-arguments").value = remembered ? JSON.stringify(remembered, null, 2) : "";
    renderExecutionSummary();
    clearExecutionResult();
    renderExecutionAudit(taskId);
  });
  byId("execute-form").addEventListener("submit", executeTask);

  submitForm("agent-form", "/agents", loadAll);
  submitForm("delegation-form", "/delegations", loadAll);
  refreshDigestPreview();
})();
