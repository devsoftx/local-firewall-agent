// LFA dashboard: draws the overview's charts from /api/v1/metrics with
// uPlot. No inline script, no eval: the page's CSP allows only this file
// and the vendored libraries (SPEC section 13).
"use strict";
(function () {
  var colors = ["#2563eb", "#dc2626", "#16a34a", "#d97706", "#7c3aed", "#0891b2", "#db2777", "#4b5563"];

  function draw(el, data) {
    var prefix = el.getAttribute("data-metric") + "/";
    var keys = data.keys.filter(function (k) { return k.indexOf(prefix) === 0; });
    if (keys.length === 0) {
      el.textContent = "No data yet.";
      return;
    }
    var series = [{}];
    var columns = [data.buckets];
    keys.forEach(function (k, i) {
      series.push({ label: k.slice(prefix.length) || "(all)", stroke: colors[i % colors.length], width: 1.5 });
      columns.push(data.series[k]);
    });
    new uPlot({ width: Math.max(el.clientWidth, 300), height: 220, series: series, axes: [{}, {}] }, columns, el);
  }

  function load() {
    var charts = document.querySelectorAll(".chart[data-metric]");
    if (charts.length === 0 || typeof uPlot === "undefined") {
      return;
    }
    var hours = charts[0].getAttribute("data-hours") || "24";
    fetch("/api/v1/metrics?hours=" + encodeURIComponent(hours), { credentials: "same-origin" })
      .then(function (r) { return r.ok ? r.json() : Promise.reject(r.status); })
      .then(function (data) { charts.forEach(function (el) { draw(el, data); }); })
      .catch(function () { charts.forEach(function (el) { el.textContent = "The metrics could not be loaded."; }); });
  }

  document.addEventListener("DOMContentLoaded", load);
})();
