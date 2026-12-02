# Statistics page (overrides MASTER)

Source: ui-ux-pro-max `chart` + `ux` domains. Stack: embedded static SPA (Preact/vanilla + SVG/Canvas charts, no CDN).

## Layout (desktop first, dense; density 8)
1. Toolbar: range chips (15m, 1h, 24h, 7d, 30d), live toggle (Pause/Resume), user and tunnel filters.
2. KPI row (stat cards, 5): active tunnels, requests/min, bandwidth in/out, error rate (4xx/5xx), p95 latency. Each: big number, delta vs previous period, 60-point sparkline, text trend (arrow + "+12%"), never color alone.
3. Traffic over time: area chart (requests, bytes in/out toggle). <1000 pts SVG, otherwise Canvas with downsampling. Live mode: streaming area, buffer 300 s, Pause button, reduced-motion respected.
4. Status codes: stacked bars 2xx/3xx/4xx/5xx per bucket; distinct patterns plus labels (not hue alone).
5. Top users and top tunnels: horizontal bars + table (sortable columns, sticky header, numeric right-aligned, mono font).
6. Latency: p50/p95/p99 lines with distinct dash styles and direct labels.
7. Anomalies: spike markers (shape + text) with list below; list is the keyboard-accessible fallback.

## Rules
- Every chart has: legend, tooltip on hover AND focus, visible data-table toggle ("Show data"), text summary line.
- Keyboard: focus reveals point values; +/- zoom buttons; Reset range. Live charts have Pause.
- Colors from tokens only; series distinguished by line style/marker too. Contrast >= 4.5:1 in both themes.
- No emoji icons; SVG icons (Lucide), `aria-hidden` when decorative, labels on icon-only buttons.
- Loading: skeletons reserving chart height (no layout shift). Empty state explains and offers the next step.
- Motion: 150 to 200 ms for hover/focus, no animation of width/height, `prefers-reduced-motion` disables streaming easing.
- Responsive: KPI cards wrap 5 -> 3 -> 2 -> 1; tables scroll horizontally in a wrapper; min touch target 44 px.
- Numbers: tabular figures, thousands separators, units (KB/MB/GB, ms) auto-scaled.
