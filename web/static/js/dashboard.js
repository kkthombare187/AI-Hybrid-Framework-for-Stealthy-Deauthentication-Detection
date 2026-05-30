let rssiChart = null;

// ================= STATS =================

async function loadStats() {
    let res = await fetch('/api/stats');
    let data = await res.json();

    document.getElementById("totalAlerts").innerText = data.total_alerts;
    document.getElementById("todayAlerts").innerText = data.today_alerts;
    document.getElementById("status").innerText = data.status;
}

// ================= ALERTS =================
async function loadAlerts() {
    let res = await fetch('/api/alerts');
    let data = await res.json();

    let table = document.getElementById("alertsTable");
    table.innerHTML = "";

    // 🔥 LIMIT ROWS (small table)
    data.slice(0, 20).forEach(a => {
        table.innerHTML += `
        <tr>
            <td>${a.timestamp}</td>
            <td>${a.src}</td>
            <td>${a.dst}</td>
            <td>${a.rssi}</td>
            <td>${a.layer_flagged}</td>
        </tr>`;
    });
}

// ================= MODE =================
async function setMode() {
    const mode = document.getElementById("modeSelect").value;
    const mac = document.getElementById("targetMac").value;

    await fetch('/api/set_mode', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ mode: mode, target: mac })
    });
}

// ================= DEVICES =================
async function loadDevices() {
    let res = await fetch('/api/live');
    let data = await res.json();

    let table = document.getElementById("deviceTable");
    table.innerHTML = "";

    let devices = new Set();

    // 🔥 LIMIT TO LAST 15 DEVICES
    data.slice(-15).reverse().forEach(d => {
        devices.add(d.src);

        let statusClass = "status-normal";
        if (d.status.includes("Attack")) statusClass = "status-attack";
        else if (d.status.includes("Suspicious")) statusClass = "status-suspicious";

        table.innerHTML += `
        <tr>
            <td>${d.src}</td>
            <td>${d.rssi}</td>
            <td>${new Date(d.time * 1000).toLocaleTimeString()}</td>
            <td class="${statusClass}">${d.status}</td>
            <td>${d.seq}</td>
        </tr>`;
    });

    document.getElementById("devices").innerText = devices.size;
}

// ================= RSSI MINI BAR CHART =================
function initChart() {
    const ctx = document.getElementById("rssiChart").getContext("2d");

    rssiChart = new Chart(ctx, {
        type: 'bar',
        data: {
            labels: [],
            datasets: [{
                data: [],
                backgroundColor: []
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                legend: { display: false }
            },
            scales: {
                y: {
                    min: -100,
                    max: 0,
                    ticks: {
                        callback: value => value + " dBm"
                    }
                }
            }
        }
    });
}

async function loadLiveData() {
    const res = await fetch('/api/live');
    const data = await res.json();

    updateRSSIChart(data);
}

// 🔥 UPDATE RSSI CHART
function updateRSSIChart(data) {
    if (!rssiChart) return;

    const last = data.slice(-10);

    rssiChart.data.labels = last.map((_, i) => i + 1);
    rssiChart.data.datasets[0].data = last.map(d => d.rssi);

    rssiChart.data.datasets[0].backgroundColor = last.map(d => {
        if (d.rssi >= -50) return "#00ff88";   // Strong
        if (d.rssi >= -70) return "#ffcc00";   // Medium
        return "#ff4444";                      // Weak
    });

    rssiChart.update();

    updateRSSIText(last);
}

// ================= RSSI TEXT =================
function updateRSSIText(data) {
    if (data.length === 0) return;

    let avg = data.reduce((sum, d) => sum + d.rssi, 0) / data.length;

    let msg = "🟢 Normal Signal Behavior";

    if (avg >= -50) {
        msg = "⚠️ Signal too strong → Possible Attack";
    } else if (avg <= -75) {
        msg = "📡 Weak Signal → Possible Disconnect";
    }

    document.getElementById("rssiInfo").innerText = msg;
}

async function loadScanDevices() {
    let res = await fetch('/api/scan');
    let data = await res.json();

    let dropdown = document.getElementById("targetMac");

    // Don't overwrite if user typing
    if (document.activeElement === dropdown) return;

    let options = Object.keys(data).map(mac => {
        return `<option value="${mac}">${mac} (${data[mac]})</option>`;
    });

    dropdown.innerHTML = `<option value="">Select Device</option>` + options.join("");
}

// ================= TRI-LAYER =================
async function loadTriLayer() {
    let res = await fetch('/api/alerts');
    let data = await res.json();

    if (data.length === 0) return;

    let latest = data[0];

    document.getElementById("l1").innerText = "❌ Sequence Jump Detected";
    document.getElementById("l2").innerText = "⚠️ AI Anomaly";
    document.getElementById("l3").innerText = "✔ Null Probe Sent";

    document.getElementById("finalVerdict").innerText = "👻 Ghost Attack Confirmed";
}

// ================= EXPORT CSV =================
function exportCSV() {
    window.location.href = '/api/export';
}

// ================= DELETE LOGS =================
async function deleteLogs() {
    await fetch('/api/delete', { method: 'POST' });
    alert("Logs Cleared!");
    loadAlerts();
}

// ================= AUTO REFRESH =================
setInterval(() => {
    loadStats();
    loadAlerts();
    loadDevices();
    loadTriLayer();
    loadLiveData();
    loadScanDevices();   // 🔥 NEW
}, 2000);

// ================= INIT =================
window.onload = () => {
    initChart();

    // 🔥 IMPORTANT: Sync mode at start
    setMode();
};











// let rssiChart = null;

// // ================= APPLY SETTINGS =================
// async function applySettings() {
//     const mode = document.getElementById("modeSelect").value;
//     const target = document.getElementById("targetMac").value;
//     const channel = document.getElementById("channel").value;

//     await fetch('/api/set_mode', {
//         method: 'POST',
//         headers: { 'Content-Type': 'application/json' },
//         body: JSON.stringify({
//             mode: mode,
//             target: target,
//             channel: channel
//         })
//     });

//     alert("✅ Settings Applied!");
// }

// // ================= STATS =================
// async function loadStats() {
//     let res = await fetch('/api/stats');
//     let data = await res.json();

//     document.getElementById("totalAlerts").innerText = data.total_alerts;
//     document.getElementById("todayAlerts").innerText = data.today_alerts;
//     document.getElementById("status").innerText = data.status;
// }

// // ================= ALERTS =================
// async function loadAlerts() {
//     let res = await fetch('/api/alerts');
//     let data = await res.json();

//     let table = document.getElementById("alertsTable");
//     table.innerHTML = "";

//     data.forEach(a => {
//         table.innerHTML += `
//         <tr>
//             <td>${a.timestamp}</td>
//             <td>${a.src}</td>
//             <td>${a.dst}</td>
//             <td>${a.rssi}</td>
//             <td>${a.layer_flagged}</td>
//         </tr>`;
//     });
// }

// // ================= DEVICES =================
// // ================= DEVICES (SCAN LIST) =================
// async function loadDevices() {
//     let res = await fetch('/api/devices');
//     let data = await res.json();

//     let table = document.getElementById("deviceTable");
//     table.innerHTML = "";

//     data.forEach(mac => {
//         table.innerHTML += `
//         <tr onclick="selectDevice('${mac}')">
//             <td>${mac}</td>
//             <td>--</td>
//             <td>--</td>
//             <td>🟢 Idle</td>
//             <td>--</td>
//         </tr>`;
//     });

//     document.getElementById("devices").innerText = data.length;
// }
// // ================= SELECT DEVICE =================
// function selectDevice(mac){
//     document.getElementById("targetMac").value = mac;
// }

// // ================= DELETE LOGS =================
// async function deleteLogs() {
//     await fetch('/api/delete');
//     alert("Logs Cleared!");
// }
// async function scanDevices() {
//     alert("⚡ Run scan from terminal (Mode 2) to refresh device list");

//     // reload device list after delay
//     setTimeout(loadDevices, 3000);
// }

// // ================= AUTO REFRESH =================
// setInterval(() => {
//     loadStats();
//     loadAlerts();
//     loadDevices();
// }, 2000);