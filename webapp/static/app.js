const CRITICAL_IDS = new Set(["group:domain_admins", "sap_auth:SAP_ALL"]);

let state = { entities: [], edges: [] };
let lastAttackPaths = [];

const svg = document.getElementById("graphSvg");
const graphMeta = document.getElementById("graphMeta");
const edgeListEl = document.getElementById("edgeList");
const fromSelect = document.getElementById("fromSelect");
const toSelect = document.getElementById("toSelect");
const formMessage = document.getElementById("formMessage");

async function api(path, options = {}) {
  const res = await fetch(path, {
    headers: { "Content-Type": "application/json" },
    ...options,
  });
  const body = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(body.error || "Request failed");
  return body;
}

function showMessage(text, type) {
  formMessage.textContent = text;
  formMessage.className = `form-message ${type}`;
  formMessage.hidden = false;
  clearTimeout(showMessage._t);
  showMessage._t = setTimeout(() => (formMessage.hidden = true), 3500);
}

function typeColor(type, id) {
  if (CRITICAL_IDS.has(id)) return "var(--critical)";
  if (type === "user") return "#64B5F6";
  if (type === "group") return "#F2C94C";
  if (type === "sap_role") return "#3DD9A4";
  return "#8992A9";
}

/* ---------------- layout + render graph ---------------- */

function layoutNodes() {
  const columns = { user: [], mid: [], critical: [] };
  state.entities.forEach((e) => {
    if (CRITICAL_IDS.has(e.id)) columns.critical.push(e);
    else if (e.type === "user") columns.user.push(e);
    else columns.mid.push(e);
  });

  const positions = {};
  const colX = { user: 110, mid: 470, critical: 800 };
  const height = 600;

  Object.entries(columns).forEach(([col, nodes]) => {
    const step = height / (nodes.length + 1);
    nodes.forEach((n, i) => {
      positions[n.id] = { x: colX[col], y: step * (i + 1) + 20 };
    });
  });
  return positions;
}

function pathEdgeKey(a, b) {
  return `${a}::${b}`;
}

function renderGraph() {
  const positions = layoutNodes();
  const highlighted = new Set();
  lastAttackPaths.forEach((p) => {
    for (let i = 0; i < p.path.length - 1; i++) {
      highlighted.add(pathEdgeKey(p.path[i], p.path[i + 1]));
    }
  });

  let svgContent = "";

  // edges first (so nodes draw on top)
  state.edges.forEach((edge) => {
    const a = positions[edge.from];
    const b = positions[edge.to];
    if (!a || !b) return;
    const isHot = highlighted.has(pathEdgeKey(edge.from, edge.to));
    const midX = (a.x + b.x) / 2;
    svgContent += `
      <line x1="${a.x}" y1="${a.y}" x2="${b.x}" y2="${b.y}"
        stroke="${isHot ? "var(--critical)" : "#2A3348"}"
        stroke-width="${isHot ? 2.4 : 1.3}"
        marker-end="url(${isHot ? "#arrowHot" : "#arrow"})" opacity="${isHot ? 1 : 0.7}" />
      <text x="${midX}" y="${(a.y + b.y) / 2 - 6}" fill="${isHot ? "var(--critical)" : "#5B6478"}"
        font-family="JetBrains Mono, monospace" font-size="9" text-anchor="middle">${edge.relation}</text>
    `;
  });

  // nodes
  state.entities.forEach((e) => {
    const p = positions[e.id];
    if (!p) return;
    const color = typeColor(e.type, e.id);
    const isCritical = CRITICAL_IDS.has(e.id);
    svgContent += `
      <g>
        <circle cx="${p.x}" cy="${p.y}" r="${isCritical ? 11 : 8}" fill="${color}"
          stroke="${isCritical ? "var(--critical)" : "none"}" stroke-width="2"
          opacity="0.95" />
        <text x="${p.x + 16}" y="${p.y + 4}" fill="var(--text)" font-family="Inter, sans-serif"
          font-size="11" font-weight="${isCritical ? 700 : 500}">${e.name}</text>
      </g>
    `;
  });

  svg.innerHTML = `
    <defs>
      <marker id="arrow" markerWidth="8" markerHeight="8" refX="7" refY="3" orient="auto">
        <path d="M0,0 L0,6 L7,3 z" fill="#2A3348"></path>
      </marker>
      <marker id="arrowHot" markerWidth="8" markerHeight="8" refX="7" refY="3" orient="auto">
        <path d="M0,0 L0,6 L7,3 z" fill="var(--critical)"></path>
      </marker>
    </defs>
    ${svgContent}
  `;

  graphMeta.textContent = `${state.entities.length} entities · ${state.edges.length} grants`;
}

/* ---------------- lists + selects ---------------- */

function renderSelects() {
  const options = state.entities
    .map((e) => `<option value="${e.id}">${e.name} (${e.id})</option>`)
    .join("");
  fromSelect.innerHTML = options;
  toSelect.innerHTML = options;
}

function renderEdgeList() {
  if (state.edges.length === 0) {
    edgeListEl.innerHTML = `<div class="empty-state">No access grants yet. Add one on the left.</div>`;
    return;
  }
  const nameOf = (id) => state.entities.find((e) => e.id === id)?.name || id;

  edgeListEl.innerHTML = state.edges
    .map(
      (edge) => `
      <div class="edge-row">
        <div class="edge-text">
          <b>${nameOf(edge.from)}</b>
          <span class="edge-relation">${edge.relation}</span>
          <b>${nameOf(edge.to)}</b>
        </div>
        <button class="delete-btn" title="Revoke this access"
          data-from="${edge.from}" data-to="${edge.to}" data-relation="${edge.relation}">×</button>
      </div>
    `
    )
    .join("");

  edgeListEl.querySelectorAll(".delete-btn").forEach((btn) => {
    btn.addEventListener("click", async () => {
      try {
        state = await api("/api/edges", {
          method: "DELETE",
          body: JSON.stringify({
            from: btn.dataset.from,
            to: btn.dataset.to,
            relation: btn.dataset.relation,
          }),
        });
        lastAttackPaths = [];
        renderAll();
        showMessage("Access revoked.", "success");
      } catch (err) {
        showMessage(err.message, "error");
      }
    });
  });
}

function renderAll() {
  renderGraph();
  renderSelects();
  renderEdgeList();
}

/* ---------------- forms ---------------- */

document.getElementById("addMemberForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const form = new FormData(e.target);
  try {
    state = await api("/api/entities", {
      method: "POST",
      body: JSON.stringify({
        id: form.get("id"),
        type: "user",
        name: form.get("name"),
        dept: form.get("dept"),
      }),
    });
    e.target.reset();
    renderAll();
    showMessage("Member added.", "success");
  } catch (err) {
    showMessage(err.message, "error");
  }
});

document.getElementById("addNodeForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const form = new FormData(e.target);
  try {
    state = await api("/api/entities", {
      method: "POST",
      body: JSON.stringify({
        id: form.get("id"),
        type: form.get("type"),
        name: form.get("name"),
      }),
    });
    e.target.reset();
    renderAll();
    showMessage("Access node added.", "success");
  } catch (err) {
    showMessage(err.message, "error");
  }
});

document.getElementById("grantForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const form = new FormData(e.target);
  try {
    state = await api("/api/edges", {
      method: "POST",
      body: JSON.stringify({
        from: form.get("from"),
        to: form.get("to"),
        relation: form.get("relation"),
      }),
    });
    lastAttackPaths = [];
    renderAll();
    showMessage("Access granted.", "success");
  } catch (err) {
    showMessage(err.message, "error");
  }
});

document.getElementById("resetBtn").addEventListener("click", async () => {
  state = await api("/api/reset", { method: "POST" });
  lastAttackPaths = [];
  document.getElementById("resultsSection").hidden = true;
  renderAll();
  showMessage("Reset to sample data.", "success");
});

/* ---------------- run analysis ---------------- */

function severityForHops(hops) {
  if (hops <= 2) return "CRITICAL";
  if (hops <= 4) return "HIGH";
  return "MEDIUM";
}

function renderResults(result) {
  const resultsSection = document.getElementById("resultsSection");
  const resultsSummary = document.getElementById("resultsSummary");
  const pathResults = document.getElementById("pathResults");
  const sodResults = document.getElementById("sodResults");

  resultsSection.hidden = false;
  resultsSummary.textContent = `${result.entity_count} entities · ${result.attack_paths.length} attack path(s) · ${result.sod_findings.length} SoD conflict(s)`;

  if (result.attack_paths.length === 0) {
    pathResults.innerHTML = `<div class="empty-state">No privilege-escalation paths found.</div>`;
  } else {
    pathResults.innerHTML = result.attack_paths
      .sort((a, b) => a.hops - b.hops)
      .map((p) => {
        const sev = severityForHops(p.hops);
        return `
          <div class="finding-card sev-${sev}">
            <div class="finding-top">
              <span class="finding-title">${p.user} &rarr; ${p.target}</span>
              <span class="badge badge-${sev}">${sev}</span>
            </div>
            <div class="finding-path">${p.path.join(" &rarr; ")}</div>
            <div class="finding-note">${p.hops} hop(s) to critical access.</div>
          </div>
        `;
      })
      .join("");
  }

  if (result.sod_findings.length === 0) {
    sodResults.innerHTML = `<div class="empty-state">No SoD conflicts found.</div>`;
  } else {
    sodResults.innerHTML = result.sod_findings
      .map(
        (f) => `
        <div class="finding-card sev-SOD">
          <div class="finding-top">
            <span class="finding-title">${f.rule_name}</span>
            <span class="badge badge-SOD">${f.user}</span>
          </div>
          <div class="finding-note">${f.business_risk}</div>
        </div>
      `
      )
      .join("");
  }
}

document.getElementById("runBtn").addEventListener("click", async (e) => {
  const btn = e.currentTarget;
  btn.disabled = true;
  btn.textContent = "Running…";
  try {
    const result = await api("/api/run", { method: "POST" });
    lastAttackPaths = result.attack_paths;
    renderGraph();
    renderResults(result);
    document.getElementById("resultsSection").scrollIntoView({ behavior: "smooth" });
  } catch (err) {
    showMessage(err.message, "error");
  } finally {
    btn.disabled = false;
    btn.innerHTML = `<span class="run-icon">&#9654;</span> Run analysis`;
  }
});

/* ---------------- init ---------------- */

(async function init() {
  state = await api("/api/state");
  renderAll();
})();
