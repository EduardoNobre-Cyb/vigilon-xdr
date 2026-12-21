let selectedSensorId = null;
let sensorPollInterval = null;
let sensorEvents = [];
let sensorAlertsOnly = false;

function switchLogsTab(tab, btn) {
    document.querySelectorAll('.logs-tab').forEach(t => t.classList.remove('active'));
    document.querySelectorAll('.logs-tab-content').forEach(c => c.classList.remove('active'));
    btn.classList.add('active');
    document.getElementById('logs-tab-' + tab).classList.add('active');

    if (tab === 'sensor') {
        loadSensorList();
    }
}

function loadSensorList() {
    authFetch("/api/edr-agents")
        .then(r => r.json())
        .then(data => {
            const container = document.getElementById("sensor-list-container");
            const agents = [...(data.windows || []), ...(data.linux || [])];

            if (agents.length === 0) {
                container.innerHTML = '<p class="no-data">No sensors registered</p>';
                return;
            }

            container.innerHTML = agents.map(agent => {
                const isOnline = agent.is_online || agent.status === "online";
                const osIcon = agent.os_type === "windows" ? "windows" : "linux";
                const activeClass = agent.agent_id === selectedSensorId ? " active" : "";

                // Key label ("Amy's Laptop") as the title, hostname underneath.
                // Sensors without a per-user key have no label, so they keep the hostname.
                const title = agent.label || agent.hostname;
                const host = agent.label ? agent.hostname : "";
                return `
                    <div class="sensor-item${activeClass}"
                         data-agent-id="${escapeHTML(agent.agent_id)}"
                         data-title="${escapeHTML(title)}"
                         data-host="${escapeHTML(host)}"
                         data-os="${escapeHTML(agent.os_type)}"
                         data-owner="${escapeHTML(agent.owner || "")}">
                        <span class="sensor-os-icon" data-icon="${osIcon}"></span>
                        <span class="sensor-name">
                            ${escapeHTML(title)}
                            ${host ? `<small class="sensor-host">${escapeHTML(host)}</small>` : ""}
                        </span>
                        <span class="sensor-status-dot ${isOnline ? 'online' : 'offline'}"></span>
                    </div>
                `;
            }).join('');

            container.querySelectorAll('[data-icon]').forEach(el => {
                const svg = window.ICONS[el.dataset.icon];
                if (svg) el.innerHTML = svg;
            });
            container.querySelectorAll('.sensor-item').forEach(el => {
                el.addEventListener('click', () => selectSensor(el));
            });
        })
        .catch(() => {
            document.getElementById("sensor-list-container").innerHTML = '<p class="no-data">Could not load sensors</p>';
        });
}

function selectSensor(item) {
    const agentId = item.dataset.agentId;
    selectedSensorId = agentId;

    document.querySelectorAll('.sensor-item').forEach(el => el.classList.remove('active'));
    item.classList.add('active');

    const header = document.getElementById("sensor-feed-header");
    header.style.display = "flex";
    document.getElementById("sensor-feed-hostname").textContent = item.dataset.title;

    // "· en-wvmdev01 · windows · 96efdac8 · Amy Byrne" (owner only for staff)
    const parts = [];
    if (item.dataset.host) parts.push(item.dataset.host);
    parts.push(item.dataset.os, agentId.substring(0, 8));
    if (!window.IS_TENANT && item.dataset.owner) parts.push(item.dataset.owner);
    document.getElementById("sensor-feed-os").textContent = "· " + parts.join(" · ");

    sensorEvents = [];
    // Clicking a row opens a details window with a copy of that event, so the
    // 5-second refresh can't make it disappear while you're reading it.
    document.getElementById("sensor-feed-body").onclick = (e) => {
        const row = e.target.closest(".telemetry-row");
        if (!row) return;
        const ev = sensorEvents.find(item => String(item.id) === row.dataset.eventId);
        if (ev) openSensorEventModal(ev);
    };

    loadSensorTelemetry(agentId);

    if (sensorPollInterval) clearInterval(sensorPollInterval);
    sensorPollInterval = setInterval(() => loadSensorTelemetry(agentId), 5000);
}

function toggleSensorAlertsOnly() {
    sensorAlertsOnly = document.getElementById("sensor-alerts-only").checked;
    if (selectedSensorId) {
        sensorEvents = [];
        document.getElementById("sensor-feed-body").innerHTML = '<p class="no-data" style="padding:20px;">Loading...</p>';
        loadSensorTelemetry(selectedSensorId);
    }
}

function loadSensorTelemetry(agentId) {
  // alerts=1: the server returns the newest 50 events scoring >= 0.70, however much noise there is.
  const alertsParam = sensorAlertsOnly ? "&alerts=1" : "";
  authFetch(`/api/edr-agents/${agentId}/telemetry?limit=50${alertsParam}`)
    .then(r => r.json())
    .then(events => {
      if (agentId !== selectedSensorId) return;
      if (alertsParam !== (sensorAlertsOnly ? "&alerts=1" : "")) return;  // toggle changed mid-request
      sensorEvents = Array.isArray(events) ? events : [];
      renderSensorFeed();
    })
    .catch(() => {
      document.getElementById("sensor-feed-body").innerHTML =
        '<p class="no-data" style="padding:20px;">Could not load telemetry</p>';
    });
}

function renderSensorFeed() {
      const body = document.getElementById("sensor-feed-body");
      const events = sensorEvents;

      if (events.length === 0) {
        const msg = sensorAlertsOnly ? "No alerts from this sensor" : "No telemetry events yet";
        body.innerHTML = `<p class="no-data" style="padding:20px;">${msg}</p>`;
        return;
      }

      const shouldAutoScroll = body.scrollTop + body.clientHeight >= body.scrollHeight - 50;
      const previousScroll = body.scrollTop;
      body.innerHTML = events.slice().reverse().map(ev => {
        const time = formatEventTime(ev.timestamp);

        const type = (ev.event_type || "").toLowerCase();
        const badgeLetter = type === "process" ? "P"
                          : type === "file" ? "F"
                          : type === "network" ? "N"
                          : type === "registry" ? "R"
                          : type === "memory" ? "M"
                          : "?";
        const badgeClass = type === "process" ? "process"
                         : type === "file" ? "file"
                         : type === "network" ? "network"
                         : type === "registry" ? "registry"
                         : type === "memory" ? "memory"
                         : "process";

        const desc = formatTelemetryDesc(ev);
        const score = getTelemetryScore(ev);
        const isAlert = score >= 0.7;
        const scoreText = score > 0 ? score.toFixed(2) : "";
        const alertLabel = isAlert ? " ALERT" : "";

        const id = String(ev.id);

        return `
          <div class="telemetry-row" data-event-id="${escapeHTML(id)}" title="Click for details">
            <span class="telemetry-time">${time}</span>
            <span class="telemetry-badge ${badgeClass}">${badgeLetter}</span>
            <span class="telemetry-desc">${desc}</span>
            <span class="telemetry-score ${isAlert ? 'alert' : 'normal'}">${scoreText}${alertLabel}</span>
          </div>
        `;
      }).join('');
      body.scrollTop = shouldAutoScroll ? body.scrollHeight : previousScroll;
}

function formatTelemetryDesc(ev) {
    const data = ev.data || {};
    const inner = data.data || data;
    const type = (ev.event_type || "").toLowerCase();

    if (type === "process") {
        const name = inner.process_name || inner.name || "unknown";
        const cmd = inner.command_line || inner.cmdline || "";
        if (cmd) {
            const short = cmd.length > 60 ? cmd.substring(0, 60) + "..." : cmd;
            return escapeHtml(`Pulse: ${name} ${short}`);
        }
        return escapeHtml(`Pulse: ${name}`);
    }

    if (type === "file") {
        const path = inner.file_path || inner.path || "";
        const subtype = ev.event_subtype || "";
        const info = inner.file_type ? `, ${inner.file_type}` : "";
        const packed = inner.packer ? `, ${inner.packer} packed`: "";
        if (path) {
            const short = path.length < 50 ? "..." + path.slice(-50) : path;
            return escapeHtml(`Spectra: ${short}${info}${packed}`);
        }
        return escapeHtml(subtype || "file event");
    }

    if (type === "network") {
        const proc = inner.process_name || "";
        const dst = inner.dest_ip || inner.remote_host || "";
        const port = inner.dest_port || inner.remote_port || "";
        if (dst) {
            return escapeHtml(`Beacon: ${proc} → ${dst}:${port}`);
        }
        return escapeHtml(`Beacon: ${proc || "network event"}`);
    }

    if (type === "memory") {
        const proc = inner.process_name || "unknown";
        const pid = inner.pid || "";
        const base = inner.region_base || "";
        const size = inner.region_size || "";
        const backing = inner.backing_file || "";
        const sizeKB = size ? ` ${(size / 1024).toFixed(0)}KB` : "";
        const backShort = backing && backing !== "none (private)" ? ` [${backing.split("\\").pop()}]` : "";
        if (inner.region_count) {
            const totalKB = ((inner.total_rwx_size || 0) / 1024).toFixed(0);
            const signer = inner.authenticode_publisher ? `, signed by ${inner.authenticode_publisher}` : "";
            return escapeHtml(`Memory: ${proc} PID=${pid} ${inner.region_count} RWX region(s), ${totalKB}KB${signer}`);
        }
        return escapeHtml(`Memory: ${proc} PID=${pid} RWX at ${base}${sizeKB}${backShort}`);
    }

    return escapeHtml(ev.event_subtype || ev.event_type || "event");
}

function getTelemetryScore(ev) {
    if (ev.malware_confidence != null || ev.network_risk_score != null) {
        return Math.max(ev.malware_confidence ?? 0, ev.network_risk_score ?? 0);
    }    
    const data = ev.data || {};
    if (data.ml_score != null) return data.ml_score;
    return 0;
}

function escapeHtml(str) {
    return str.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

// ---- Event details window ----

// Label/value rows for one sensor event. Also used by the threat details windows (review.js, dashboard-data.js).
function sensorEventFields(ev) {
    const data = ev.data || {};
    const inner = data.data || data;
    const score = getTelemetryScore(ev);
    const when = ev.timestamp ? new Date(ev.timestamp).toLocaleString('en-GB') : "-";
    const dest = inner.dest_ip ? `${inner.dest_ip}${inner.dest_port ? ":" + inner.dest_port : ""}` : "";

    // Label, value. Rows with no value are left out.
    return [
        ["Time", when],
        ["Type", [ev.event_type, ev.event_subtype].filter(Boolean).join(" / ")],
        ["Program", inner.process_name || inner.name || inner.file_name || ""],
        ["Score", score > 0 ? `${score.toFixed(2)}${score >= 0.7 ? " (alert)" : ""}` : ""],
        ["Severity", ev.severity || ""],
        ["Reason", inner.verdict_reason || ""],
        ["Action taken", inner.auto_response_action || ""],
        ["Path", inner.image_path || inner.file_path || inner.path || ""],
        ["Command line", inner.command_line || inner.cmdline || ""],
        ["Parent", inner.parent_name || ""],
        ["PID", inner.pid != null ? String(inner.pid) : ""],
        ["Connection", dest],
        ["Signed by", inner.authenticode_publisher || ""],
        ["SHA-256", inner.sha256 || inner.image_sha256 || inner.file_hash || ""],
    ].filter(([, value]) => value !== "" && value != null);
}

function fieldsHTML(fields) {
    return `<dl class="sensor-event-fields">${fields.map(([label, value]) => `<dt>${escapeHTML(label)}</dt><dd>${escapeHTML(value)}</dd>`).join("")}</dl>`;
}

function openSensorEventModal(ev) {
    const data = ev.data || {};
    const inner = data.data || data;
    const fields = sensorEventFields(ev);

    document.getElementById("sensor-event-modal-title").textContent =
        `${(ev.event_type || "event").toUpperCase()} · ${inner.process_name || inner.name || inner.file_name || "event"}`;

    document.getElementById("sensor-event-modal-body").innerHTML = `
        <dl class="sensor-event-fields">
            ${fields.map(([label, value]) => `<dt>${escapeHTML(label)}</dt><dd>${escapeHTML(value)}</dd>`).join("")}
        </dl>
        <div class="sensor-event-raw-label">Raw event</div>
        <pre class="sensor-event-raw">${escapeHTML(JSON.stringify(ev, null, 2))}</pre>
    `;
    document.getElementById("sensor-event-modal").classList.add("open");
}

function closeSensorEventModal() {
    document.getElementById("sensor-event-modal").classList.remove("open");
}

document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") closeSensorEventModal();
});
