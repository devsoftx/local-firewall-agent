// LFA dashboard: draws the overview's charts from /api/v1/metrics and the
// traffic charts from /api/v1/traffic with uPlot. No inline script, no
// eval: the page's CSP allows only this file and the vendored libraries
// (SPEC section 13).
"use strict";
(function () {
  var colors = ["#2563eb", "#dc2626", "#16a34a", "#d97706", "#7c3aed", "#0891b2", "#db2777", "#4b5563"];

  function drawMetric(el, data) {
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

  function loadMetrics() {
    var charts = document.querySelectorAll(".chart[data-metric]");
    if (charts.length === 0) {
      return;
    }
    var hours = charts[0].getAttribute("data-hours") || "24";
    fetch("/api/v1/metrics?hours=" + encodeURIComponent(hours), { credentials: "same-origin" })
      .then(function (r) { return r.ok ? r.json() : Promise.reject(r.status); })
      .then(function (data) { charts.forEach(function (el) { drawMetric(el, data); }); })
      .catch(function () { charts.forEach(function (el) { el.textContent = "The metrics could not be loaded."; }); });
  }

  // bits writes a bit rate in decimal units: "12.5 Mbit/s".
  function bits(v) {
    if (v === null || v === undefined) {
      return "";
    }
    var units = ["bit/s", "kbit/s", "Mbit/s", "Gbit/s", "Tbit/s"];
    var i = 0;
    while (Math.abs(v) >= 1000 && i < units.length - 1) {
      v /= 1000;
      i++;
    }
    return (i === 0 ? String(Math.round(v)) : v.toFixed(Math.abs(v) < 10 ? 1 : 0)) + " " + units[i];
  }

  function drawTraffic(el, data) {
    var any = data.in_bps.some(function (v) { return v > 0; }) || data.out_bps.some(function (v) { return v > 0; });
    if (data.buckets.length === 0 || !any) {
      el.textContent = "No traffic counted in this period.";
      return;
    }
    var value = function (u, v) { return bits(v); };
    new uPlot({
      width: Math.max(el.clientWidth, 300),
      height: 220,
      series: [
        {},
        { label: "in", stroke: colors[0], width: 1.5, value: value },
        { label: "out", stroke: colors[1], width: 1.5, value: value }
      ],
      axes: [{}, { size: 80, values: function (u, splits) { return splits.map(bits); } }]
    }, [data.buckets, data.in_bps, data.out_bps], el);
  }

  // Each traffic chart names its API URL in data-traffic; only the
  // dashboard's own traffic API is fetched.
  function loadTraffic() {
    document.querySelectorAll(".chart[data-traffic]").forEach(function (el) {
      var url = el.getAttribute("data-traffic") || "";
      if (url.indexOf("/api/v1/traffic/") !== 0) {
        return;
      }
      fetch(url, { credentials: "same-origin" })
        .then(function (r) { return r.ok ? r.json() : Promise.reject(r.status); })
        .then(function (data) { drawTraffic(el, data); })
        .catch(function () { el.textContent = "The traffic could not be loaded."; });
    });
  }

  document.addEventListener("DOMContentLoaded", function () {
    if (typeof uPlot === "undefined") {
      return;
    }
    loadMetrics();
    loadTraffic();
  });
})();
