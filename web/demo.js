"use strict";
/* Lattice Handshake demo — educational toy, insecure parameters.
   Vanilla JS, no external resources. Renders web/trace.json, which is
   either a recorded trace from an actual Python run or a clearly
   labelled placeholder pending integration. Status is always shown in
   words (and symbols), never by colour alone. */

(function () {
  var loadingEl = document.getElementById("loading");
  var errorEl = document.getElementById("error");
  var errorDetail = document.getElementById("error-detail");
  var viewerEl = document.getElementById("viewer");
  var sizesEl = document.getElementById("sizes");
  var traceLabel = document.getElementById("trace-label");

  var steps = [];
  var current = 0;
  var playTimer = null;
  var reducedMotion = window.matchMedia("(prefers-reduced-motion: reduce)");

  function el(id) { return document.getElementById(id); }
  function text(id, value) { el(id).textContent = value; }

  function showError(message) {
    loadingEl.hidden = true;
    viewerEl.hidden = true;
    sizesEl.hidden = true;
    errorDetail.textContent = message;
    errorEl.hidden = false;
    traceLabel.textContent = "Trace status: ✕ failed to load — no trace shown.";
  }

  function statusClass(step) {
    var s = (step.status_text || "").toLowerCase();
    if (s.indexOf("abort") !== -1 || step.kind === "abort") {
      return s.indexOf("pending") !== -1 ? "pending" : "bad";
    }
    if (s.indexOf("pending") !== -1) { return "pending"; }
    if (s.indexOf("established") !== -1 || s.indexOf("verified") !== -1) { return "ok"; }
    return "";
  }

  function statusSymbol(step) {
    var cls = statusClass(step);
    if (cls === "bad") { return "✕ "; }
    if (cls === "ok") { return "✓ "; }
    if (cls === "pending") { return "◐ "; }
    return "→ ";
  }

  function renderStep() {
    var step = steps[current];
    if (!step) { return; }
    text("step-counter", "Step " + (current + 1) + " of " + steps.length);
    text("step-section",
      step.section === "downgrade_attack"
        ? "Downgrade attack run"
        : "Handshake run");
    text("step-title", step.label);
    var statusEl = el("step-status");
    statusEl.textContent = statusSymbol(step) + step.status_text;
    statusEl.className = "step-status " + statusClass(step);
    text("step-description", step.description);
    text("fact-direction", step.direction || "— (no frame)");
    text("fact-size",
      step.frame_bytes === null || step.frame_bytes === undefined
        ? "pending integration"
        : step.frame_bytes + " bytes");
    text("fact-client-state", step.client_state || "pending integration");
    text("fact-server-state", step.server_state || "pending integration");

    var frameWrap = el("fact-frame-wrap");
    if (step.frame_hex_prefix) {
      frameWrap.hidden = false;
      text("fact-frame",
        step.frame_hex_prefix + (step.frame_hex_truncated ? " … (truncated)" : ""));
    } else {
      frameWrap.hidden = true;
    }

    var prevHash = current > 0 ? steps[current - 1].transcript_hash_after : null;
    if (step.transcript_hash_after) {
      text("fact-transcript", step.transcript_hash_after);
      text("fact-transcript-note",
        prevHash && prevHash !== step.transcript_hash_after
          ? "(changed by this step)"
          : prevHash ? "(unchanged by this step)" : "(first recorded hash)");
    } else {
      text("fact-transcript", "pending integration");
      text("fact-transcript-note", "(no recorded hash yet)");
    }

    var keys = step.key_fingerprints || {};
    var names = Object.keys(keys);
    var keysWrap = el("fact-keys-wrap");
    if (names.length) {
      keysWrap.hidden = false;
      var list = el("fact-keys");
      list.innerHTML = "";
      names.forEach(function (name) {
        var li = document.createElement("li");
        var code = document.createElement("code");
        code.textContent = name + " fingerprint: " + keys[name];
        li.appendChild(code);
        list.appendChild(li);
      });
    } else {
      keysWrap.hidden = true;
    }

    /* Direction arrow + active party (decorative; words carry the meaning). */
    var arrow = el("arrow");
    el("party-client").className = "party" +
      (step.direction === "client->server" ? " active" : "");
    el("party-server").className = "party" +
      (step.direction === "server->client" ? " active" : "");
    arrow.textContent =
      step.direction === "client->server" ? "——▶" :
      step.direction === "server->client" ? "◀——" : "·";

    el("btn-prev").disabled = current === 0;
    el("btn-next").disabled = current === steps.length - 1;

    var buttons = el("step-list").querySelectorAll("button");
    buttons.forEach(function (btn, i) {
      if (i === current) { btn.setAttribute("aria-current", "step"); }
      else { btn.removeAttribute("aria-current"); }
    });
  }

  function goTo(index) {
    current = Math.max(0, Math.min(steps.length - 1, index));
    renderStep();
  }

  function stopPlay() {
    if (playTimer !== null) {
      window.clearInterval(playTimer);
      playTimer = null;
    }
    var btn = el("btn-play");
    btn.textContent = "▶ Play";
    btn.setAttribute("aria-pressed", "false");
  }

  function togglePlay() {
    if (playTimer !== null) { stopPlay(); return; }
    if (current >= steps.length - 1) { goTo(0); }
    var btn = el("btn-play");
    btn.textContent = "⏸ Pause";
    btn.setAttribute("aria-pressed", "true");
    /* Play only ever starts from this explicit press; with reduced
       motion the interval is longer and CSS transitions are off. */
    playTimer = window.setInterval(function () {
      if (current >= steps.length - 1) { stopPlay(); return; }
      goTo(current + 1);
      if (current >= steps.length - 1) { stopPlay(); }
    }, reducedMotion.matches ? 3200 : 1800);
  }

  function renderSizes(rows) {
    var chart = el("size-chart");
    var notes = el("size-notes");
    chart.innerHTML = "";
    notes.innerHTML = "";
    var max = 0;
    rows.forEach(function (row) {
      if (typeof row.client_share_bytes === "number") {
        max = Math.max(max, row.client_share_bytes);
      }
    });
    rows.forEach(function (row) {
      var wrap = document.createElement("div");
      wrap.className = "size-row";
      var head = document.createElement("div");
      head.className = "size-head";
      var name = document.createElement("span");
      name.className = "size-name";
      name.textContent = row.name + " [" + row.kind.replace(/_/g, " ") + "]";
      var value = document.createElement("span");
      value.className = "size-value";
      if (typeof row.client_share_bytes === "number") {
        value.textContent = "client " + row.client_share_bytes + " B" +
          (typeof row.server_share_bytes === "number"
            ? " · server " + row.server_share_bytes + " B" : "");
      } else if (row.kind === "approximate_reference") {
        value.textContent = "approximate reference — see note";
      } else {
        value.textContent = "◐ pending integration";
      }
      head.appendChild(name);
      head.appendChild(value);
      var track = document.createElement("div");
      track.className = "size-track";
      var bar = document.createElement("div");
      if (typeof row.client_share_bytes === "number" && max > 0) {
        bar.className = "size-bar" + (row.kind === "reference" ? " reference" : "");
        bar.style.width = Math.max(2, (row.client_share_bytes / max) * 100) + "%";
        bar.setAttribute("role", "img");
        bar.setAttribute("aria-label",
          row.name + " client share " + row.client_share_bytes + " bytes");
      } else {
        bar.className = "size-bar pending";
        bar.setAttribute("role", "img");
        bar.setAttribute("aria-label", row.name + ": no measured size yet");
      }
      track.appendChild(bar);
      wrap.appendChild(head);
      wrap.appendChild(track);
      chart.appendChild(wrap);

      var li = document.createElement("li");
      li.textContent = row.name + ": " + row.source;
      notes.appendChild(li);
    });
    sizesEl.hidden = false;
  }

  function render(trace) {
    if (!trace || trace.schema !== "lattice-handshake-trace" ||
        !trace.handshake || !Array.isArray(trace.handshake.steps)) {
      showError("trace.json loaded but does not match the expected " +
        "lattice-handshake-trace schema, so nothing is displayed.");
      return;
    }
    steps = trace.handshake.steps.slice();
    if (trace.downgrade_attack && Array.isArray(trace.downgrade_attack.steps)) {
      steps = steps.concat(trace.downgrade_attack.steps);
    }

    if (trace.placeholder) {
      traceLabel.textContent =
        "◐ PLACEHOLDER trace — pending integration. No handshake has been " +
        "recorded yet; step sizes and hashes are intentionally blank, and " +
        "only cited reference values are shown. The coordinator regenerates " +
        "this file from a real run once the crypto and protocol slices land.";
    } else {
      traceLabel.textContent =
        "✓ Recorded trace — generated by Python from an actual in-process " +
        "run" + (trace.generated_at ? " on " + trace.generated_at : "") +
        ". This is a recording, not a live connection. Toy parameters: insecure.";
    }

    var list = el("step-list");
    list.innerHTML = "";
    steps.forEach(function (step, i) {
      var li = document.createElement("li");
      var btn = document.createElement("button");
      btn.type = "button";
      btn.textContent = (i + 1) + ". " + statusSymbol(step) + step.label;
      btn.addEventListener("click", function () { stopPlay(); goTo(i); });
      li.appendChild(btn);
      list.appendChild(li);
    });

    loadingEl.hidden = true;
    errorEl.hidden = true;
    viewerEl.hidden = false;
    goTo(0);
    if (Array.isArray(trace.size_comparison)) {
      renderSizes(trace.size_comparison);
    }
  }

  el("btn-prev").addEventListener("click", function () { stopPlay(); goTo(current - 1); });
  el("btn-next").addEventListener("click", function () { stopPlay(); goTo(current + 1); });
  el("btn-play").addEventListener("click", togglePlay);
  document.addEventListener("keydown", function (event) {
    if (viewerEl.hidden) { return; }
    if (event.key === "ArrowRight") { stopPlay(); goTo(current + 1); }
    else if (event.key === "ArrowLeft") { stopPlay(); goTo(current - 1); }
    else if (event.key === "Home") { stopPlay(); goTo(0); }
    else if (event.key === "End") { stopPlay(); goTo(steps.length - 1); }
  });

  fetch("trace.json")
    .then(function (response) {
      if (!response.ok) {
        throw new Error("trace.json returned HTTP " + response.status);
      }
      return response.json();
    })
    .then(render)
    .catch(function (err) {
      showError("trace.json could not be loaded (" + err.message + ").");
    });
})();
