# Interface design

The rules every DNSNova screen follows: the admin interface, the setup
wizard, and the public status page. The values live in one place,
`internal/admin/ui/app.css`; this page explains them. A new screen uses
these tokens and components rather than its own.

The reference for layout and visual weight is the overview mockup of
November 2026 ("Deep Ocean"): a dark brand rail on the left, a brand head,
four key figures, a large traffic chart beside a smaller topology panel,
then three lists. New pages keep that rhythm.

## Positioning

DNSNova should look like infrastructure people trust with a network: a
mature, professional DNS platform, not a consumer blocker. The interface
says so through restraint and precision, not decoration.

- **Presence in the brand, clarity in the work.** The mark, the wordmark
  and the rail carry the weight and the light. Everything people read for
  hours (figures, charts, tables, settings) is flat, high-contrast and
  calm: operators watch this screen for long shifts, so clarity comes
  before effect.
- **Dense but calm.** Many facts on one screen, each in a fixed place, with
  a clear order of importance.
- **Built for more than one node.** DNSNova runs as one server or as a
  cluster of several. Screens are laid out so a second node is an extra row
  or an extra column, not a redesign (see *Clusters*).

## Principles

1. **Facts first.** Numbers are shown as they are, with their unit and
   period. No judgments such as "excellent". A comparison (↑ 3.5%) is only
   shown when the previous period was really measured.
2. **Light belongs to the brand.** Glow is used only on the mark and the
   wordmark (and the faint swell at the foot of the rail). Gradients are
   allowed on the brand, the selected item (navigation, segmented controls,
   primary buttons, switches that are on), the area under a chart line and
   the bars in lists. Nothing that holds data glows: no halos on lines,
   icons, dots or bars. The light appearance drops the glow entirely.
3. **The important thing first.** Each page leads with what most people come
   for; details sit lower or behind a link.
4. **One product.** Every screen uses the same tokens, type and components,
   in both appearances.
5. **Nothing from elsewhere.** No web fonts, scripts, images or analytics
   from other sites. The Content Security Policy enforces it.
6. **Readable by everyone.** Text meets WCAG AA contrast in both
   appearances, everything works from the keyboard, state is never shown by
   color alone (a word goes with it).
7. **Nothing moves on its own.** No continuous animation anywhere: motion
   in the corner of the eye tires people who watch the screen all day.
   Color changes take 150 ms; values update in place.

## Appearance

Dark ("Deep Ocean") is the default; Light and Auto are chosen in the account
menu and remembered in the browser. The brand rail stays dark in both: it is
the product's signature. The page background is a deep navy with two very
soft light pools (top right, bottom right); cards are translucent navy with
a 1 px blue-tinted border.

## Color tokens

| Token | Dark | Light | Use |
| --- | --- | --- | --- |
| `--bg` | `#040a18` | `#eef3fb` | Page |
| `--surface`, `--surface-2` | navy, 78% | white | Cards (a top-to-bottom blend of the two) |
| `--solid` | `#0b1833` | white | Popovers, tooltips, inputs |
| `--border` | blue 15% | `#dbe4f2` | Card borders |
| `--hairline` | blue 8% | `#e9eff8` | Row dividers, grid lines |
| `--text` | `#e8effc` | `#13203a` | Body text |
| `--muted`, `--faint` | `#8ea2c4`, `#5e7194` | `#5a6a86`, `#8a98b1` | Labels, help; group titles |
| `--accent` | `#4b93ff` | `#1f6feb` | Links, selection, the main series |
| `--accent-2` | `#39d0f2` | `#0ea5c6` | Second series, live values, protocols |
| `--grad` | blue → deep blue | same | Selected item, primary button, switch on |
| `--grad-bar` | cyan → blue | same | Bars in lists |
| `--ok` `--warn` `--err` `--idle` | green, amber, red, gray | darker versions | State only |
| `--c1`…`--c4` | blue, cyan, green, violet | | One color per key figure or answer source |

Colors have jobs. Blue is the brand and "where you are"; cyan is "live";
green, amber, red and gray are state, and red is for errors only. Main
actions are blue (not green): green means *healthy*.

## Brand

- **Mark**: a mechanised trident: a faceted spearhead and two side blades
  on slender bent arms, an angular crossbar and a diamond pommel, silver
  lit from the left, with blue light along the inner edges and two lit
  windows. Two forms:
  - **drawing** everywhere on a page: a vector, sharp at any size and on
    any screen. The metal is opaque; only the glow is translucent, so it
    works on dark and light surfaces. Large (sign-in) it is `mark.svg`,
    with a halo around the outline, which leaves room for it, so it is set
    about a fifth larger than a plain icon. Elsewhere (the rail, phone
    bar, wizard, status page) it is `mark-crisp.svg`: the same drawing
    without the halo and the widest neon glow, framed closer, because at
    32 to 96 px the halo blurs the outline.
  - **silhouette** for the browser tab icon (`logo.svg`): a solid
    `#1478f5` vector of the same outline, legible at 16 px.
- **Wordmark**: "DNSN" in capitals and "OVA" in small capitals (76% of the
  cap height, one weight heavier so the strokes match), set in **Exo 2
  ExtraBold** with the font's own kerning. Exo 2 is by Natanael Gama under
  the SIL Open Font License 1.1 (github.com/google/fonts). The letters are
  stored as outlines in `app.js` and `status.js`, so no font is loaded and
  the wordmark is identical on every system. Brushed chrome with a dark
  edge on dark backgrounds, solid navy on light (`--wm0`…`--wm4`). Size it
  with `font-size`; its height is 0.8 em. To redraw it, set the text in
  Exo 2 (wght 800, small capitals wght 900) and export the outlines with
  the cap height scaled to 100 and the baseline at 100.
- **Tagline**: *Rule the Domain Ocean*, italic, light weight, muted.
- The full lock-up (mark, wordmark, tagline) appears in the rail, on the
  sign-in page and as the overview's head. Elsewhere the compact brand
  (mark + wordmark) is used.

## Type

- System fonts only: `system-ui` for text and figures (tabular numbers),
  the system monospace for domains, addresses, versions and code.
- Sizes: 48 px brand head, 34 px key figures, 24 px page titles, 17 px card
  titles, 14 px body, 13 px dense rows, 12 px notes, 10.5 px group titles
  (upper case, spaced).

## Space and shape

- Spacing in steps of 4 px; the overview grid gap is 18 px.
- Radius: 8 px small controls, 10 px buttons, inputs and navigation, 16 px
  cards. Pills are fully round.
- Controls are at least 32 px high (40 px for inputs, 44 px for the sign-in
  button).

## Icons

Line icons on a 24 px grid, 2 px stroke, round ends, in the style of
[Lucide](https://lucide.dev) (ISC license, notice in `app.js`). Navigation
at 19 px, card titles at 20 px, key figures at 46 px in the figure's
color. No glow on icons. Icons never replace a label.

## Layout

- **Shell**: the brand rail (256 px) with the lock-up, grouped navigation
  (Status, Settings, Tools) and the version at the foot; a sticky top bar
  with search (`/`), the system state ("Resolver healthy", "Running on
  fallback", "Health status unavailable", or what is wrong)
  and the account menu (appearance, account, API docs, sign out). Below
  800 px the rail folds into a bar with a Menu button.
- **Overview grid**: 12 columns.
  1. Brand head with identity chips: domain and state, public or private,
     version and uptime.
  2. Four key figures (`s3`): queries per second, response time, cache hit
     rate, uptime. Each has an icon, value, unit, a delta when the previous
     period exists, a note, and a visual (sparkline, answer-source bar or
     protocol chips).
  3. DNS Traffic (`s8`): queries per second or response time, range 1h /
     24h / 7d (/ 30d), y and x axes, a readout under the pointer, a lit
     point at "now". Beside it Traffic Flow (`s4`).
  4. Top Domains, Upstream Resolvers (or Resolution with recursion), Recent
     Activity (`s4` each, five rows).
  5. Details (`s3` each): Not Found, Rejected, Certificate, Privacy.
  6. Capabilities (`s12`): grouped as resolution & routing, network &
     reliability, and security & governance; each states what is actually
     running ("Private locality · 3 exits", "Anycast · Announced") and
     links to its page or setting. No on/off tallies. Columns of 300 px or
     more, by the card's own width: three groups in three; in two, the
     third spans both with its rows in two halves, so that no group stands
     beside an empty column; else one. A name is never cut short: a state
     that does not fit beside it goes below it, and wraps between its
     parts ("Prefetch · persistent · serve stale") only where even that is
     too narrow.
  A refresh that fails keeps the last figures and says from when, rather
  than a state that is no longer known.
  Below 1360 px figures go two per row and the chart and flow stack; below
  1000 px everything is one column; below 560 px figures are one per row.
- Every list has a fixed number of rows; missing rows are faint
  placeholders, so the page looks as orderly empty as full.

## Components

- **Key figure** (`kpiCard`): see above. Deltas: ↑/↓ with one decimal;
  green when the change is good (latency down), red when bad, cyan when
  neither (traffic). The previous period is read from the next longer
  range and only shown when it covers at least 80% of the period.
- **Traffic chart** (`trafficChart`): a crisp smooth line through every
  point that never swings past them (monotone cubic: no peak, dip or value
  below zero that was not measured; no glow) over a vertical gradient. The
  value axis is in round steps with its unit (q/s, ms); the time axis falls
  on round local times (every 10 minutes of an hour, 4 hours of a day,
  midnight in a week) and ends with "now". In latency mode the median is
  the line and a light band reaches up to the 95th percentile. The
  reading of a point sits beside the cursor, never over the point. With
  too little data a dashed frame says why.
- **Traffic Flow** (`flowCard`): clients by protocol (share of queries) →
  the node → upstreams or authoritative servers (health, latency, share).
  Link width follows the share; failing links are red, standby links
  dashed gray. The diagram is static. The legend counts each state by name
  (healthy, slow and failing always; standby, idle and not asked yet when
  there are any), in rows of two when there are more than three.
- **Lists**: rank, name in monospace, gradient bar, count, share.
- **Upstream rows**: state dot, name and role, success rate, a latency
  trend sampled while the page is open, smoothed latency. An upstream not
  asked anything since the start is "Not asked yet", not healthy: nothing
  is said to work before it was seen to; the top bar then reads "Waiting
  for the first query".
- **Activity**: a state dot, message, repeat count, time ago.
- **Settings**: label and help on the left, control on the right; changes
  are collected in the floating review panel before anything is applied.
  What most people need is in view; rarely changed settings fold under
  *Advanced*, whose line names them with their values, so nothing is
  hidden behind it. A choice among ways is a list of explained options
  (*Answer location*: this server, EDNS Client Subnet, or private
  locality).
  What only the host configuration file can change is shown read-only,
  with where to change it. Labels use industry terms (Recursive
  resolution, QNAME minimization, Serve stale); help text says what they
  do. Unsaved changes survive links within the page and are confirmed
  before leaving it.
- **Pages of features that are off** say what the feature does and the
  next step from where the server is (turn it on, or what it needs first),
  instead of being left out of the menu.
- **Empty states** say why there is nothing and what to do: no upstream
  resolvers with recursion says so and states the resolution mode, not an
  empty table.
- **Wording**: one spelling standard (learned, minimization, behavior),
  sentence case for buttons, settings and states, Title Case for card
  titles; actions are verb and object (Refresh blocklists, Stop capture
  and delete recorded queries); errors say what happened, the current
  state, and what to do.
- **Toasts**: bottom right, a state dot, errors stay longer.

## Clusters

The interface is shaped for several nodes so that each step is additive.
What is not done yet is not shown in the interface until it works; what
works but is off is shown, with how to turn it on.

| Area | One server | With several nodes |
| --- | --- | --- |
| Top bar state | this server | the fleet: "3 of 3 nodes online" |
| Identity chips | one domain | fleet name, node selector ("All nodes") |
| Key figures | this node | fleet totals, per-node breakdown on hover |
| Traffic Flow | one node in the middle column | the middle column lists nodes; links show load balance |
| Upstream Servers | this node's upstreams | per node, with a node filter |
| Navigation | Status, Settings, Tools | a **Nodes** page under Status (inventory, version, region, health); Settings gain a scope: fleet or node |
| Recent Activity | this node | events tagged with the node |

Diagnostics: **Trace a lookup** (Tools) shows a resolution step by step,
nested lookups indented, DNSSEC verdicts as state words with their dot;
the **DNSSEC** page (Status) lists failures with the action that fixes
each (trace, or stop validating the domain); without recursion it says
that upstreams check DNSSEC, and how to check it here.

Done (1.3):

- the **Nodes** page (on a server alone, what a cluster offers) with each node's
  state, region, settings version, anycast state, version and certificate;
- **configuration sync** through the usual preview / apply / history flow,
  per-node overrides shown as such, and the settings pages of a follower
  saying where its settings come from (docs/cluster.md);
- **fleet health** in the top bar ("1 of 2 nodes online");
- **alerts** (Settings › Alerts): thresholds on failing upstreams, errors,
  response times, DNSSEC failures and certificate days, sent to Telegram,
  Discord, Slack or a webhook by the primary for the whole cluster, and
  listed in Recent Activity (docs/alerts.md).

Still to come, only when nodes carry a region and an operator needs it: a
map of node locations with their health, added beside Traffic Flow rather
than replacing anything; and fleet totals in the key figures, per node on
hover.

## Writing

Plain, short English. Say what something does and what happens, not how
good it is. Units always: ms, q/s, queries, minutes. Times in 24-hour
format. Title Case for card titles, sentence case everywhere else.
