# LMCRS Dashboard Library (Groovy + JFreeChart)

Renders the eight LMCRS dashboards from the Sterling proposal as Swing `JPanel`s,
driven entirely by JSON mock data, in Sterling Bank livery.

## Embedding API

```groovy
def json  = new groovy.json.JsonSlurper().parse(new File("data/watchlist.json"))
JPanel p  = Dashboards.render("watchlist", json)   // -> a JPanel you can drop anywhere
```

`type` is one of:

| type         | dashboard                                   | charts used                         |
|--------------|---------------------------------------------|-------------------------------------|
| `watchlist`  | EWLMR Watchlist & Early-Warning             | line (JFreeChart) + badge table     |
| `pdo`        | Past-Due Obligations & Portfolio-at-Risk    | gauge* + stacked bars (JFreeChart)  |
| `maturities` | Maturities · Expired ODs · Excess-over-Limit| bars (JFreeChart) + table           |
| `covenant`   | Covenant, Collateral & Insurance            | two badge tables                    |
| `climate`    | Climate Risk — Physical & Transition        | heatmap* + bars (JFreeChart)        |
| `esg`        | E&S / GESI Portfolio                        | ring/donut + line (JFreeChart)      |
| `mrv`        | MRV — Measure, Report, Verify               | bars + ring/donut (JFreeChart)      |
| `committee`  | Criticised-Assets Committee Pack            | meta band + tables                  |

`*` Gauge and heatmap are custom-painted Swing components (JFreeChart's `DialPlot`
and `XYBlockRenderer` are alternatives). Everything else is real JFreeChart.

## Interactivity

**Clickable filters.** Chips are a clickable toggle group; clicking one re-renders the
dashboard with the data filtered. A chip carries an optional `match` `{col, eq|contains}`
that filters the table by a column, and an optional `group` (chips in the same group are
mutually exclusive — radio-style; the "All …" chip clears). Chips without a `match` are
plain toggles you can bind to your own data. Table-filtering chips are wired on
`watchlist`, `maturities`, `covenant` (both tables) and `esg`.

**Chart drill-down.** Clicking a bar, line point, ring segment or heatmap cell opens a
non-modal drill dialog listing the underlying exposures in a `JTable` — **Exposure ID in
the first column** — so the detail can be opened later. Double-click a drill row to fire:

```groovy
Interactions.onOpenExposure = { id -> /* open exposure detail in VBox */ }
```

Each chart maps its clicked element to records via the dashboard's `drill` block (see
schema below). Wired charts: watchlist line, pdo stacked bars, maturities bars, climate
heatmap + hazard bars, esg ring, mrv asset-class bars + DQ ring.

## Modules

| file              | purpose                                                                 |
|-------------------|-------------------------------------------------------------------------|
| `P.groovy`        | Theme — palette, fonts, status tones, named chart colours               |
| `Ui.groovy`       | Components (header, chips, KPI cards, cards, pill badges, table) + `Ui.page` |
| `Charts.groovy`   | JFreeChart factory — `line`, `bars`, `stackedBars`, `donut` (themed)     |
| `Gauge.groovy`    | Custom half-arc gauge                                                    |
| `Heatmap.groovy`  | Custom sector × band heatmap (cream → red)                              |
| `Dashboards.groovy` | One builder per dashboard + `render(type, json)` dispatcher           |
| `Interactions.groovy` | Chip toggling, table filtering, chart drill-down dialog + hook        |
| `Demo.groovy`     | Runner — gallery window, or headless render to `preview/*.png`           |

## Running the demo

```bash
# gallery window (tabbed):
groovy -cp "/path/to/jfreechart.jar:/path/to/jcommon.jar:." Demo.groovy

# headless -> preview/*.png:
groovy -cp "/path/to/jfreechart.jar:." -Djava.awt.headless=true Demo.groovy
```

Classes resolve each other by filename, so run from this directory (the `.` on the
classpath), or pre-compile everything together: `groovyc -cp <jfreechart> *.groovy`.

## In VBox

- JFreeChart is already on the classpath — no `@Grab`/jar needed.
- Put the `.groovy` modules on the script path and call `Dashboards.render(type, json)`.
- Roboto is the brand font (`P.FAM`); AWT falls back gracefully if it's absent.

## Compatibility

`Charts.groovy` deliberately uses only per-series and plot-level JFreeChart API
(`setSeriesPaint`, `StandardBarPainter`, `RingPlot`, …), so it runs unchanged on
JFreeChart **1.0.19 through 1.5.x**. Verified by headless render on 1.0.19.

## JSON schema (per dashboard)

Top level: `title`, `subtitle`, `crumb`, `height`, optional `chips`, optional
`kpis` `[{label, value, sub, tone}]` (tones: `good|warn|bad|info|orange`).

`chips` are objects (legacy `["label", active]` arrays still accepted):
`{label, active, group, match:{col, eq|contains}}`.

Dashboard-specific blocks (see the canonical examples in `data/`):

- `trend` `{x:[…], series:[{name, color, data:[…]}]}`  — line
- `bars` `{x:[…], data:[…], color, label}`             — single-series bars
- `stacked` `{x:[…], series:[{name, color, data:[…]}]}`— stacked bars
- `donut` `{segments:[{label, value, color}]}`         — ring
- `gauge` `{value, max, label, display, tone}`         — gauge
- `heatmap` `{rows:[…], cols:[…], matrix:[[…]], max}`  — heatmap
- `table` / `tableA` / `tableB` `{title, right, cols:[{name, w, align:'l|c|r', type:'text|strong|badge'}], rows:[[…]]}`
  — a `badge` cell value is `["text", "tone"]`
- `meta` `{title, sub, badges:[["text","tone"]]}` + `signoff` (committee)
- `drill` `{idCol, cols:[…], records:[{field:value, …}], by<Chart>:{category|series|section|row|col → field}}`
  — the drill-down record pool; each wired chart names its own `by…` map (e.g. `byBars`,
  `byDonut`, `byStacked`, `byTrend`, `byHeat`). Record field values must match the chart's
  category / series / section / axis labels exactly.

Chart series/segment colours are named: `gold`, `red`, `blue`, `slate`, `green`, `amber`.

`preview/` holds a rendered PNG of every dashboard for reference.
