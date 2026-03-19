var refreshButton = document.getElementById("refreshButton");
var tableBody = document.getElementById("hostsTableBody");
var monitorGrid = document.getElementById("monitorGrid");
var toolbar = document.querySelector("[data-monitor-toolbar]");
var monitorRoot = document.querySelector("[data-monitor-root]");
var autoRedirectUrl = document.body.getAttribute("data-auto-redirect-url");
var hostAlertOverlay = document.getElementById("hostAlertOverlay");
var hostAlertTitle = document.getElementById("hostAlertTitle");
var hostAlertIp = document.getElementById("hostAlertIp");
var hostAlertMessage = document.getElementById("hostAlertMessage");
var idleTimeoutMs = 10000;
var hostAlertDurationMs = 10000;
var refreshIntervalMs = 5000;
var hostDownAlertDelayMs = 60000;
var idleTimer = null;
var hostAlertTimer = null;
var previousStatuses = {};
var alertedHosts = {};
var downSince = {};
var queuedAlerts = [];
var activeAlertIp = null;
var audioContext = null;
var audioUnlocked = false;
var layoutRefreshTimer = null;

function statusClass(status) {
  if (status === "up") {
    return "status-up";
  }
  if (status === "slow") {
    return "status-slow";
  }
  if (status === "down") {
    return "status-down";
  }
  return "status-unknown";
}

function findMonitorCardByIp(ip) {
  if (!monitorGrid) {
    return null;
  }

  return monitorGrid.querySelector('[data-ip="' + ip + '"]');
}

function findTableRowByIp(ip) {
  if (!tableBody) {
    return null;
  }

  return tableBody.querySelector('[data-ip="' + ip + '"]');
}

function updateRow(host) {
  var card;
  var dot;
  var text;
  var latency;

  if (monitorGrid) {
    card = findMonitorCardByIp(host.ip);
    if (card) {
      dot = card.querySelector(".status-dot");
      text = card.querySelector(".monitor-status-text");
      latency = card.querySelector(".monitor-latency");

      if (dot) {
        dot.className = "status-dot " + statusClass(host.status);
      }
      if (text) {
        text.innerHTML = host.label;
      }
      if (latency) {
        if (host.latency_ms === null || typeof host.latency_ms === "undefined") {
          latency.innerHTML = "Latencia: sem resposta";
        } else {
          latency.innerHTML = "Latencia: " + Math.round(host.latency_ms) + " ms";
        }
      }
    }
  }
}

function countMonitorCards() {
  if (!monitorGrid) {
    return 0;
  }

  return monitorGrid.querySelectorAll(".monitor-card").length;
}

function applyDynamicGridLayout() {
  var totalCards;
  var toolbarHeight;
  var availableWidth;
  var availableHeight;
  var gap;
  var bestColumns;
  var bestRows;
  var bestScore;
  var columns;
  var rows;
  var cardWidth;
  var cardHeight;
  var widthScore;
  var heightScore;
  var score;
  var finalHeight;

  if (!monitorGrid || !monitorRoot) {
    return;
  }

  totalCards = countMonitorCards();
  if (!totalCards) {
    return;
  }

  toolbarHeight = 0;
  if (toolbar && !toolbar.classList.contains("is-hidden")) {
    toolbarHeight = toolbar.offsetHeight + 16;
  }

  availableWidth = Math.max(monitorRoot.clientWidth - 8, 320);
  availableHeight = Math.max(window.innerHeight - toolbarHeight - 36, 220);
  gap = monitorRoot.classList.contains("fullscreen-mode") ? 8 : 14;
  bestColumns = 1;
  bestRows = totalCards;
  bestScore = -1;

  for (columns = 1; columns <= totalCards; columns += 1) {
    rows = Math.ceil(totalCards / columns);
    cardWidth = Math.floor((availableWidth - (gap * (columns - 1))) / columns);
    cardHeight = Math.floor((availableHeight - (gap * (rows - 1))) / rows);

    if (cardWidth <= 0 || cardHeight <= 0) {
      continue;
    }

    widthScore = cardWidth / 220;
    heightScore = cardHeight / 140;
    score = Math.min(widthScore, heightScore) + ((cardWidth * cardHeight) / 1000000);

    if (score > bestScore) {
      bestScore = score;
      bestColumns = columns;
      bestRows = rows;
    }
  }

  finalHeight = Math.max(
    Math.floor((availableHeight - (gap * (bestRows - 1))) / bestRows),
    monitorRoot.classList.contains("fullscreen-mode") ? 90 : 110
  );

  monitorGrid.style.gridTemplateColumns = "repeat(" + bestColumns + ", minmax(0, 1fr))";
  monitorGrid.style.gridAutoRows = finalHeight + "px";
  monitorGrid.style.gap = gap + "px";
}

function scheduleDynamicGridLayout() {
  window.clearTimeout(layoutRefreshTimer);
  layoutRefreshTimer = window.setTimeout(applyDynamicGridLayout, 40);
}

function reorderMonitorGrid(hosts) {
  var index;
  var card;

  if (!monitorGrid) {
    return;
  }

  for (index = 0; index < hosts.length; index += 1) {
    card = findMonitorCardByIp(hosts[index].ip);
    if (card) {
      monitorGrid.appendChild(card);
    }
  }

  scheduleDynamicGridLayout();
}

function requestHosts(callback) {
  var xhr = new XMLHttpRequest();
  xhr.open("GET", "/api/hosts", true);
  xhr.onreadystatechange = function () {
    if (xhr.readyState !== 4) {
      return;
    }

    if (xhr.status >= 200 && xhr.status < 300) {
      try {
        callback(null, JSON.parse(xhr.responseText));
      } catch (error) {
        callback(error);
      }
      return;
    }

    callback(new Error("Falha ao consultar hosts"));
  };
  xhr.send();
}

function refreshStatuses() {
  if (!tableBody && !monitorGrid) {
    return;
  }

  if (refreshButton) {
    refreshButton.disabled = true;
    refreshButton.innerHTML = "Atualizando...";
  }

  requestHosts(function (error, hosts) {
    var index;
    if (!error && hosts) {
      for (index = 0; index < hosts.length; index += 1) {
        updateRow(hosts[index]);
      }
      reorderMonitorGrid(hosts);
      processHostAlerts(hosts);
    } else if (window.console && console.error) {
      console.error("Falha ao atualizar status:", error);
    }

    if (refreshButton) {
      refreshButton.disabled = false;
      refreshButton.innerHTML = "Atualizar agora";
    }
  });
}

function setFullscreenMode(enabled) {
  if (!monitorRoot || !toolbar) {
    return;
  }

  if (enabled) {
    monitorRoot.classList.add("fullscreen-mode");
    toolbar.classList.add("is-hidden");
  } else {
    monitorRoot.classList.remove("fullscreen-mode");
    toolbar.classList.remove("is-hidden");
  }

  scheduleDynamicGridLayout();
}

function playAlertBeep() {
  var AudioContextClass;
  var oscillator;
  var gain;

  AudioContextClass = window.AudioContext || window.webkitAudioContext;
  if (!AudioContextClass) {
    return;
  }

  if (!audioContext) {
    audioContext = new AudioContextClass();
  }

  if (audioContext.state === "suspended" && !audioUnlocked) {
    return;
  }

  oscillator = audioContext.createOscillator();
  gain = audioContext.createGain();

  oscillator.type = "sine";
  oscillator.frequency.value = 880;
  gain.gain.setValueAtTime(0.001, audioContext.currentTime);
  gain.gain.exponentialRampToValueAtTime(0.18, audioContext.currentTime + 0.02);
  gain.gain.exponentialRampToValueAtTime(0.001, audioContext.currentTime + 0.6);

  oscillator.connect(gain);
  gain.connect(audioContext.destination);
  oscillator.start();
  oscillator.stop(audioContext.currentTime + 0.6);
}

function showHostAlert(host) {
  var hostName;

  if (!hostAlertOverlay || !monitorRoot) {
    return;
  }

  hostName = host.name && host.name.replace(/\s+/g, "") ? host.name : "Host " + host.ip;

  hostAlertTitle.innerHTML = hostName;
  hostAlertIp.innerHTML = host.ip;
  hostAlertMessage.innerHTML = "O host " + hostName + " perdeu a conexao com a rede.";
  hostAlertOverlay.hidden = false;
  monitorRoot.classList.add("host-alert-active");
  activeAlertIp = host.ip;

  window.clearTimeout(hostAlertTimer);
  hostAlertTimer = window.setTimeout(function () {
    hostAlertOverlay.hidden = true;
    monitorRoot.classList.remove("host-alert-active");
    activeAlertIp = null;
    showNextQueuedAlert();
  }, hostAlertDurationMs);
}

function queueHostAlert(host) {
  if (!host || !host.ip || host.status !== "down" || alertedHosts[host.ip]) {
    return;
  }

  alertedHosts[host.ip] = true;
  queuedAlerts.push(host);

  if (!activeAlertIp) {
    showNextQueuedAlert();
  }
}

function showNextQueuedAlert() {
  var nextHost;

  if (activeAlertIp || queuedAlerts.length === 0) {
    return;
  }

  nextHost = queuedAlerts.shift();
  playAlertBeep();
  showHostAlert(nextHost);
}

function processHostAlerts(hosts) {
  var downIps = {};
  var index;
  var host;
  var previousStatus;
  var recovered;
  var nextStatuses = {};
  var remainingQueue = [];
  var now = new Date().getTime();
  var downDuration;

  for (index = 0; index < hosts.length; index += 1) {
    host = hosts[index];
    nextStatuses[host.ip] = host.status;
    if (host.status === "down") {
      downIps[host.ip] = true;
    }
  }

  if (activeAlertIp && !downIps[activeAlertIp]) {
    hostAlertOverlay.hidden = true;
    monitorRoot.classList.remove("host-alert-active");
    window.clearTimeout(hostAlertTimer);
    activeAlertIp = null;
  }

  for (index = 0; index < hosts.length; index += 1) {
    host = hosts[index];
    previousStatus = previousStatuses[host.ip];
    recovered = previousStatus === "down" && host.status !== "down";

    if (host.status === "down") {
      if (!downSince[host.ip]) {
        downSince[host.ip] = now;
      }

      downDuration = now - downSince[host.ip];
      if (downDuration >= hostDownAlertDelayMs && !alertedHosts[host.ip]) {
        queueHostAlert(host);
      }
    } else if (downSince[host.ip]) {
      delete downSince[host.ip];
    }

    if (recovered) {
      delete downSince[host.ip];
      delete alertedHosts[host.ip];
    }

    if (!previousStatus && host.status === "down") {
      downSince[host.ip] = now;
    }

    if (previousStatus && previousStatus !== "down" && host.status === "down") {
      downSince[host.ip] = now;
    }

    if (previousStatus && previousStatus !== "down" && host.status === "down" && hostDownAlertDelayMs <= 0) {
      queueHostAlert(host);
    }
  }

  for (index = 0; index < queuedAlerts.length; index += 1) {
    if (downIps[queuedAlerts[index].ip]) {
      remainingQueue.push(queuedAlerts[index]);
    }
  }
  queuedAlerts = remainingQueue;

  previousStatuses = nextStatuses;
}

function unlockAudio() {
  var AudioContextClass;

  AudioContextClass = window.AudioContext || window.webkitAudioContext;
  if (!AudioContextClass || audioUnlocked) {
    return;
  }

  if (!audioContext) {
    audioContext = new AudioContextClass();
  }

  audioContext.resume().then(function () {
    audioUnlocked = true;
  })["catch"](function () {});
}

function initializeAlertOverlay() {
  if (!hostAlertOverlay || !monitorRoot) {
    return;
  }

  hostAlertOverlay.hidden = true;
  monitorRoot.classList.remove("host-alert-active");
}

function resetIdleTimer() {
  if (autoRedirectUrl && !monitorRoot) {
    window.clearTimeout(idleTimer);
    idleTimer = window.setTimeout(function () {
      window.location.href = autoRedirectUrl;
    }, idleTimeoutMs);
    return;
  }

  if (!monitorRoot) {
    return;
  }

  setFullscreenMode(false);
  window.clearTimeout(idleTimer);
  idleTimer = window.setTimeout(function () {
    setFullscreenMode(true);
  }, idleTimeoutMs);
}

function attachEventList(target, eventNames, handler) {
  var index;
  for (index = 0; index < eventNames.length; index += 1) {
    target.addEventListener(eventNames[index], handler, false);
  }
}

if (refreshButton) {
  refreshButton.addEventListener("click", refreshStatuses, false);
}

if (monitorRoot) {
  initializeAlertOverlay();
  attachEventList(window, ["mousemove", "mousedown", "keydown", "touchstart", "scroll"], resetIdleTimer);
  attachEventList(window, ["mousedown", "keydown", "touchstart"], unlockAudio);
  window.addEventListener("resize", scheduleDynamicGridLayout, false);
  resetIdleTimer();
  scheduleDynamicGridLayout();
}

if (autoRedirectUrl && !monitorRoot) {
  attachEventList(window, ["mousemove", "mousedown", "keydown", "touchstart", "scroll"], resetIdleTimer);
  resetIdleTimer();
}

refreshStatuses();
window.setInterval(refreshStatuses, refreshIntervalMs);
