/* =========================================================
   CloudFuse Ledger Charts (Offline Canvas)
   Restrained style: 1.5px straight lines, zero area fill,
   light grid lines, thin dashed limit with direct text label,
   muted axis labels, tabular numbers.
   ========================================================= */

const CloudFuseChart = (function () {
  function cssVar(name, fallback) {
    const val = getComputedStyle(document.documentElement).getPropertyValue(name).trim();
    return val || fallback;
  }

  function setupCanvas(canvasId) {
    const canvas = document.getElementById(canvasId);
    if (!canvas) return null;
    const rect = canvas.getBoundingClientRect();
    if (rect.width === 0 || rect.height === 0) return null;
    const dpr = window.devicePixelRatio || 1;
    canvas.width = Math.round(rect.width * dpr);
    canvas.height = Math.round(rect.height * dpr);
    const ctx = canvas.getContext("2d");
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    return { ctx: ctx, W: rect.width, H: rect.height };
  }

  function drawLineChart(canvasId, options) {
    const setup = setupCanvas(canvasId);
    if (!setup) return;
    const ctx = setup.ctx, W = setup.W, H = setup.H;
    const lineColor = options.lineColor || cssVar("--brand", "#1D4E7E");
    const gridColor = cssVar("--line", "#D9DEE5");
    const axisText = cssVar("--muted", "#566272");
    const limitColor = cssVar("--danger", "#B02A22");
    const surfaceBg = cssVar("--surface", "#FFFFFF");
    const sansFont = '"Source Sans 3", system-ui, "Segoe UI", Arial, sans-serif';

    const pad = { top: 24, right: 16, bottom: 28, left: 60 };
    const plotW = Math.max(40, W - pad.left - pad.right);
    const plotH = Math.max(40, H - pad.top - pad.bottom);

    const values = options.values || [];
    const labels = options.labels || [];
    const threshold = options.threshold;
    const unit = options.unit || "";
    const prefix = options.prefix || "";
    const maxData = Math.max.apply(null, values.concat([threshold || 0, options.minMax || 10]));
    const yMax = Math.max(1, Math.ceil(maxData * 1.15));

    ctx.clearRect(0, 0, W, H);

    // Horizontal grid lines & Y axis labels
    ctx.font = "400 11.5px " + sansFont;
    ctx.textAlign = "right";
    ctx.textBaseline = "middle";
    const steps = 4;
    for (let i = 0; i <= steps; i++) {
      const val = Math.round((yMax / steps) * (steps - i));
      const y = Math.round(pad.top + (plotH / steps) * i) + 0.5;
      ctx.strokeStyle = gridColor;
      ctx.lineWidth = 1;
      ctx.beginPath();
      ctx.moveTo(pad.left, y);
      ctx.lineTo(W - pad.right, y);
      ctx.stroke();
      ctx.fillStyle = axisText;
      ctx.fillText(prefix + val + unit, pad.left - 8, y);
    }

    // Thin dashed limit line + direct text label (no pill box)
    if (typeof threshold === "number" && threshold > 0) {
      const ty = Math.round(pad.top + plotH - (Math.min(threshold, yMax) / yMax) * plotH) + 0.5;
      ctx.save();
      ctx.setLineDash([4, 4]);
      ctx.strokeStyle = limitColor;
      ctx.lineWidth = 1;
      ctx.beginPath();
      ctx.moveTo(pad.left, ty);
      ctx.lineTo(W - pad.right, ty);
      ctx.stroke();
      ctx.restore();

      const labelText = (options.thresholdLabel || "Limit ") + prefix + threshold + unit;
      ctx.font = "600 11.5px " + sansFont;
      ctx.fillStyle = limitColor;
      ctx.textAlign = "left";
      ctx.textBaseline = "bottom";
      ctx.fillText(labelText, pad.left + 4, Math.max(14, ty - 4));
    }

    if (values.length < 2) {
      ctx.font = "400 13px " + sansFont;
      ctx.fillStyle = axisText;
      ctx.textAlign = "center";
      ctx.textBaseline = "middle";
      ctx.fillText("No data points recorded yet", pad.left + plotW / 2, pad.top + plotH / 2);
      return;
    }

    // 1.5px clean line — NO area fill, NO glow
    const pts = values.map(function (v, idx) {
      return {
        x: pad.left + (idx / (values.length - 1)) * plotW,
        y: pad.top + plotH - (Math.min(Number(v) || 0, yMax) / yMax) * plotH,
        v: Number(v) || 0
      };
    });

    ctx.beginPath();
    ctx.moveTo(pts[0].x, pts[0].y);
    for (let i = 1; i < pts.length; i++) {
      ctx.lineTo(pts[i].x, pts[i].y);
    }
    ctx.strokeStyle = lineColor;
    ctx.lineWidth = 1.5;
    ctx.lineJoin = "round";
    ctx.lineCap = "round";
    ctx.stroke();

    // Small endpoint marker
    const last = pts[pts.length - 1];
    const breached = typeof threshold === "number" && last.v >= threshold;
    ctx.beginPath();
    ctx.arc(last.x, last.y, 3, 0, Math.PI * 2);
    ctx.fillStyle = breached ? limitColor : lineColor;
    ctx.fill();
    ctx.strokeStyle = surfaceBg;
    ctx.lineWidth = 1.5;
    ctx.stroke();

    // Muted X axis labels
    ctx.font = "400 11.5px " + sansFont;
    ctx.fillStyle = axisText;
    ctx.textBaseline = "top";
    if (labels.length > 0) {
      ctx.textAlign = "left";
      ctx.fillText(String(labels[0]), pad.left, pad.top + plotH + 8);
      if (labels.length > 1) {
        ctx.textAlign = "right";
        ctx.fillText(String(labels[labels.length - 1]), pad.left + plotW, pad.top + plotH + 8);
      }
      if (labels.length > 4) {
        const mid = Math.floor(labels.length / 2);
        ctx.textAlign = "center";
        ctx.fillText(String(labels[mid]), pad.left + (mid / (labels.length - 1)) * plotW, pad.top + plotH + 8);
      }
    }
  }

  function drawBarChart(canvasId, items) {
    const setup = setupCanvas(canvasId);
    if (!setup) return;
    const ctx = setup.ctx, W = setup.W, H = setup.H;
    const ink = cssVar("--ink", "#14202E");
    const muted = cssVar("--muted", "#566272");
    const track = cssVar("--line", "#D9DEE5");
    const brand = cssVar("--brand", "#1D4E7E");
    const warn = cssVar("--warn", "#8A5300");
    const sansFont = '"Source Sans 3", system-ui, "Segoe UI", Arial, sans-serif';
    const list = items || [];
    ctx.clearRect(0, 0, W, H);
    if (!list.length) {
      ctx.font = "400 13px " + sansFont;
      ctx.fillStyle = muted;
      ctx.textAlign = "center";
      ctx.textBaseline = "middle";
      ctx.fillText("No endpoints registered yet", W / 2, H / 2);
      return;
    }

    const maxVal = Math.max.apply(null, list.map(function (i) {
      return Math.max(Number(i.value) || 0, Number(i.cap) || 0);
    }).concat([10]));
    const padX = 4;
    const rowH = Math.min(44, Math.max(36, (H - 8) / list.length));

    list.forEach(function (item, idx) {
      const y = 6 + idx * rowH;
      const pct = Math.min(1, (Number(item.value) || 0) / maxVal);
      const isWarn = Number(item.cap) > 0 && (Number(item.value) || 0) / Number(item.cap) >= 0.8;
      ctx.font = "600 13px " + sansFont;
      ctx.fillStyle = ink;
      ctx.textAlign = "left";
      ctx.textBaseline = "top";
      ctx.fillText(String(item.label).slice(0, 32), padX, y);

      ctx.font = "400 13px " + sansFont;
      ctx.fillStyle = muted;
      ctx.textAlign = "right";
      ctx.fillText(String(item.valueLabel || item.value), W - padX, y);

      const barY = y + 21;
      const barW = W - padX * 2;
      const barH = 6;
      ctx.fillStyle = track;
      ctx.fillRect(padX, barY, barW, barH);
      const fw = pct > 0 ? Math.max(2, barW * pct) : 0;
      if (fw > 0) {
        ctx.fillStyle = isWarn ? warn : brand;
        ctx.fillRect(padX, barY, fw, barH);
      }
    });
  }

  return { drawLineChart: drawLineChart, drawBarChart: drawBarChart };
})();
window.CloudFuseChart = CloudFuseChart;
