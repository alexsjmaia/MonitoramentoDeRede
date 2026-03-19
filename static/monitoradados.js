var trafficRefreshButton = document.getElementById("trafficRefreshButton");
var trafficTableBody = document.getElementById("trafficTableBody");
var trafficCaptureMessage = document.getElementById("trafficCaptureMessage");

function requestTrafficData(callback) {
  var xhr = new XMLHttpRequest();
  xhr.open("GET", "/api/monitoradados", true);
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

    callback(new Error("Falha ao consultar trafego"));
  };
  xhr.send();
}

function renderTrafficRows(items) {
  var html = "";
  var index;
  var item;

  if (!items || !items.length) {
    trafficTableBody.innerHTML = '<tr><td colspan="5" class="empty-state">Nenhum trafego detectado ainda.</td></tr>';
    return;
  }

  for (index = 0; index < items.length; index += 1) {
    item = items[index];
    html += "<tr>";
    html += "<td>" + (index + 1) + "</td>";
    html += "<td>" + item.ip + "</td>";
    html += "<td>" + item.host + "</td>";
    html += "<td>" + item.bytes_total + " bytes</td>";
    html += "<td>" + item.bytes_per_second.toFixed(1) + " B/s</td>";
    html += "</tr>";
  }

  trafficTableBody.innerHTML = html;
}

function refreshTrafficData() {
  if (trafficRefreshButton) {
    trafficRefreshButton.disabled = true;
    trafficRefreshButton.innerHTML = "Atualizando...";
  }

  requestTrafficData(function (error, response) {
    if (!error && response) {
      trafficCaptureMessage.innerHTML = response.message;
      renderTrafficRows(response.items);
    } else if (window.console && console.error) {
      console.error("Falha ao atualizar trafego:", error);
    }

    if (trafficRefreshButton) {
      trafficRefreshButton.disabled = false;
      trafficRefreshButton.innerHTML = "Atualizar agora";
    }
  });
}

if (trafficRefreshButton) {
  trafficRefreshButton.addEventListener("click", refreshTrafficData, false);
}

refreshTrafficData();
window.setInterval(refreshTrafficData, 3000);
