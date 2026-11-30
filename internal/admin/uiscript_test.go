package admin

import (
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/harryheros/dnsnova/internal/config"
)

// runJS runs script after the named top-level functions and constants of
// app.js, with Node, and returns what it prints; skipped without Node.
func runJS(t *testing.T, names []string, script string) string {
	t.Helper()
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed")
	}
	src, err := os.ReadFile("ui/app.js")
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	for _, n := range names {
		m := regexp.MustCompile(`(?ms)^(?:function ` + n + `\(.*?^}|const ` + n + ` = \{.*?^};|const ` + n + ` = \[\n.*?^\];|const ` + n + ` = [^{\n][^\n]*;)$`).Find(src)
		if m == nil {
			t.Fatalf("%s not found in app.js", n)
		}
		b.Write(m)
		b.WriteString("\n")
	}
	out, err := exec.Command(node, "-e", b.String()+script).CombinedOutput()
	if err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	return strings.TrimSpace(string(out))
}

// The newest point of a chart covers only the seconds since the last
// sample; divided by a full step, it drew a drop at the end of every chart.
func TestUIChartRatesUseEachPointsOwnSpan(t *testing.T) {
	got := runJS(t, []string{"sum", "timed", "bucket"}, `
const from = "2026-11-19T10:00:00Z";
const pt = (min, sec, q) => ({ t: new Date(Date.UTC(2026, 10, 19, 10, min, sec)).toISOString(), queries: q, latency: { p50_ms: 1, p95_ms: 2 } });
// 60 q/s for three full minutes, then 40 s of the same rate still filling
let ser = timed([pt(1, 0, 3600), pt(2, 0, 3600), pt(3, 0, 3600), pt(3, 40, 2400)], from);
console.log(ser.map((p) => p.queries / p.secs).join(" "));
// a newest point of 5 s is left out of the chart
console.log(timed([pt(1, 0, 3600), pt(2, 0, 3600), pt(2, 5, 300)], from).length);
// merged points keep their seconds
const many = timed(Array.from({ length: 10 }, (_, i) => pt(i + 1, 0, 600)), from);
console.log(bucket(many, 5).map((p) => p.queries / p.secs).join(" "));
`)
	if want := "60 60 60 60\n2\n10 10 10 10 10"; got != want {
		t.Fatalf("rates:\n%s\nwant\n%s", got, want)
	}
}

// The dashboard's percentages never round a share to 100% or 0% unless it
// is: 99.6% of queries over DoH3 next to 0.4% over UDP read as 100% + 0.4%.
// Runs the formatter from app.js with Node, when it is installed.
func TestUIPercentNeverRoundsToWhole(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed")
	}
	src, err := os.ReadFile("ui/app.js")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?m)^\s*pct: (\(r\) => .*),$`).FindSubmatch(src)
	if m == nil {
		t.Fatal("fmt.pct not found in app.js")
	}
	script := "const pct = " + string(m[1]) + ";\nconsole.log([0, 0.0004, 0.004, 0.3, 0.996, 0.9996, 1].map(pct).join(' '));"
	out, err := exec.Command(node, "-e", script).CombinedOutput()
	if err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if got, want := strings.TrimSpace(string(out)), "0% 0.1% 0.4% 30.0% 99.6% 99.9% 100%"; got != want {
		t.Fatalf("pct: %s, want %s", got, want)
	}
}

// Large numbers switch unit where they would round up: 999,960 is "1.00M",
// not "1000.0k", and 999,999 queries a second "1.0M", not "1000K".
func TestUINumberUnitsAtTheirBoundaries(t *testing.T) {
	got := runJS(t, []string{"fmt"}, `
console.log([9999, 12345, 999949, 999960, 999995000].map((n) => fmt.short(n)).join(" "));
console.log([9.94, 999.4, 999.6, 9949, 9951, 999499, 999999, 9949999, 9950001].map((n) => fmt.rate(n)).join(" "));
`)
	if want := "9,999 12.3k 999.9k 1.00M 1.00B\n9.9 999 1.0K 9.9K 10K 999K 1.0M 9.9M 10M"; got != want {
		t.Fatalf("got\n%s\nwant\n%s", got, want)
	}
}

// The query log, when off, links straight to the query records setting:
// "?focus=" in the address opens Settings › Logs & statistics at that
// setting. The link must name a setting that is there.
func TestUIQueryRecordsLinkOpensTheSetting(t *testing.T) {
	got := runJS(t, []string{"focusParam", "QUERY_RECORDS_LINK"}, `
console.log(QUERY_RECORDS_LINK.split("?")[0], focusParam(QUERY_RECORDS_LINK));
console.log(focusParam("#/settings/admin"), focusParam("#/settings/admin?focus=a.b&x=1"));
`)
	if want := "#/settings/logs log.query_days\nnull a.b"; got != want {
		t.Fatalf("got\n%s\nwant\n%s", got, want)
	}
	src, err := os.ReadFile("ui/app.js")
	if err != nil {
		t.Fatal(err)
	}
	if !regexp.MustCompile(`(?s)logs: \{.*?title: "Query archive", fields: \[\s*\{ key: "log\.query_days", `).Match(src) {
		t.Fatal("log.query_days is not the first setting of Settings › Logs & statistics › Query archive")
	}
}

// How long query records are kept is picked from 7, 30, 90 and 365 days
// (or off); any other number of days shows as "Custom", with the number.
func TestUIQueryDaysChoices(t *testing.T) {
	got := runJS(t, []string{"daysChoice", "QUERY_DAYS"}, `
console.log(QUERY_DAYS.map(([d]) => d).join(" "));
console.log([0, 7, 30, 90, 365, 14, 3650].map((d) => daysChoice(d, QUERY_DAYS)).join(" "));
`)
	if want := "0 7 30 90 365\n0 7 30 90 365 custom custom"; got != want {
		t.Fatalf("got\n%s\nwant\n%s", got, want)
	}
}

// Links that name a setting open the settings page at it ("?focus="), not at
// the top of a long page; each must name a setting, or a card marked with
// data-focus, that is there.
func TestUIFocusLinksNameASetting(t *testing.T) {
	src, err := os.ReadFile("ui/app.js")
	if err != nil {
		t.Fatal(err)
	}
	found := map[string]bool{}
	for _, m := range regexp.MustCompile(`\?focus=([A-Za-z0-9_.]+)`).FindAllSubmatch(src, -1) {
		k := string(m[1])
		found[k] = true
		if !strings.Contains(string(src), `key: "`+k+`"`) && !strings.Contains(string(src), `"data-focus": "`+k+`"`) {
			t.Errorf("?focus=%s: no such setting or card", k)
		}
	}
	for _, k := range []string{
		"log.query_days",    // query log, and the query records page
		"dnstap.target",     // the dnstap notice
		"recursion.enabled", // DNSSEC page, when forwarding
		"recursion.dnssec",  // DNSSEC page, when checking is off
		"nod.enabled",       // New domains
		"server.listen",     // DNS not served yet; setup guide
		"tls.domains",       // the overview's certificate card
		"upstream.primary",  // Upstreams page
		"account",           // the account menu: Password, two-step verification
	} {
		if !found[k] {
			t.Errorf("no link opens the settings at %s", k)
		}
	}
}

// Each page has its own browser tab title, for tabs, history and
// bookmarks, and for screen readers announcing the page.
func TestUIPageTitles(t *testing.T) {
	got := runJS(t, []string{"NAV", "pageTitle"}, `
console.log(["overview", "querylog", "settings/encryption", "settings/logs", "settings/admin", "tools/trace", "dnssec", "nodes", "locality", "nosuch"].map(pageTitle).join("|"));
`)
	want := "Overview · DNSNova|Query log · DNSNova|Addresses & encryption · DNSNova|Logs & statistics · DNSNova|Admin · DNSNova|Trace a lookup · DNSNova|DNSSEC · DNSNova|Nodes · DNSNova|Private locality · DNSNova|Overview · DNSNova"
	if got != want {
		t.Fatalf("got\n%s\nwant\n%s", got, want)
	}
}

// Plain DNS addresses are set on the same page as the encrypted protocols,
// so the page is named for both; Discovery (DDR), which tells clients the
// encrypted addresses, is set there too, not among DNS & upstreams. What is
// kept and where it is sent (statistics, query records, dnstap) has a page
// of its own, Logs & statistics; Admin keeps the admin page and the account.
func TestUISettingsPlacement(t *testing.T) {
	src, err := os.ReadFile("ui/app.js")
	if err != nil {
		t.Fatal(err)
	}
	s := string(src)
	page := func(id string) string {
		m := regexp.MustCompile(`(?ms)^  ` + id + `: \{\n.*?^  \},?$`).FindString(s)
		if m == "" {
			t.Fatalf("settings page %s not found", id)
		}
		return m
	}
	enc, dns, admin, logs := page("encryption"), page("dns"), page("admin"), page("logs")
	if !strings.Contains(enc, `title: "Addresses & encryption"`) || !strings.Contains(enc, `key: "server.listen"`) {
		t.Error("plain DNS addresses are not on a page named Addresses & encryption")
	}
	if !strings.Contains(enc, `key: "ddr.enabled"`) || strings.Contains(dns, `key: "ddr.enabled"`) {
		t.Error("Discovery (DDR) is not with the encrypted protocols")
	}
	for _, k := range []string{"stats.retention", "log.query_days", "log.query_full_ip", "dnstap.target"} {
		if !strings.Contains(logs, `key: "`+k+`"`) || strings.Contains(admin, `key: "`+k+`"`) {
			t.Errorf("%s is not on Logs & statistics", k)
		}
	}
	if !strings.Contains(logs, `title: "Logs & statistics"`) || !strings.Contains(s, `["Logs & statistics", "settings/logs", `) || !strings.Contains(s, `"settings/logs": (m) => settingsPage(m, "logs")`) {
		t.Error("Logs & statistics is not a settings page in the menu")
	}
	if strings.Contains(admin, `"Clear statistics"`) {
		t.Error("Admin still offers Clear statistics")
	}
	if strings.Contains(admin, `title: "Access"`) {
		t.Error(`Admin has a section named "Access", next to the Access & limits page`)
	}
	if strings.Contains(s, `"Encrypted DNS ›`) || strings.Contains(s, `Settings › Encrypted DNS`) {
		t.Error("a reference to the old page name is left")
	}
}

// Every setting the admin interface can change is on a settings page, and
// every setting a page names exists; what is left out is only what the file
// alone can change (a node's cluster and anycast, the exits' details) and
// one no longer used. A feature added later shows up here until it has a
// place in the interface.
func TestUIEverySettingHasAPlace(t *testing.T) {
	src, err := os.ReadFile("ui/app.js")
	if err != nil {
		t.Fatal(err)
	}
	s := string(src)
	seg := s[strings.Index(s, "const SETTINGS = {"):strings.Index(s, "const PAGES_BY_ROUTE")]
	ui := map[string]bool{}
	for _, m := range regexp.MustCompile(`key: "([a-z0-9_]+\.[a-z0-9_.]+)"`).FindAllStringSubmatch(seg, -1) {
		ui[m[1]] = true
	}
	known := map[string]bool{}
	for _, k := range config.Keys() {
		known[k] = true
	}
	for k := range ui {
		if !known[k] {
			t.Errorf("the settings pages name %s, which is not a setting", k)
		}
	}
	fileOnly := func(k string) bool {
		table, _ := config.SplitKey(k)
		return slices.Contains(config.FileOnlyTables, table) && !slices.Contains(config.FileOnlyExceptions, k)
	}
	for _, k := range config.Keys() {
		if !ui[k] && !fileOnly(k) && k != "log.queries" {
			t.Errorf("%s is on no settings page", k)
		}
	}
}

// The menu lists every page, also of a feature that is off (its page says
// how to turn it on): DNSSEC without recursion, Nodes on a server alone,
// Private locality while it is off.
func TestUIEveryPageInTheMenu(t *testing.T) {
	src, err := os.ReadFile("ui/app.js")
	if err != nil {
		t.Fatal(err)
	}
	s := string(src)
	routes := s[strings.Index(s, "const PAGES_BY_ROUTE = {"):]
	routes = routes[:strings.Index(routes, "\n};")]
	nav := s[strings.Index(s, "const NAV = ["):]
	nav = nav[:strings.Index(nav, "\n];")]
	for _, m := range regexp.MustCompile(`(?:^|[{,]\s*)"?([a-z/]+)"?:`).FindAllStringSubmatch(routes, -1) {
		r := m[1]
		if r == "overview" {
			continue
		}
		if !strings.Contains(nav, `"`+r+`"`) {
			t.Errorf("page %s is not in the menu", r)
		}
	}
	for _, r := range []string{"dnssec", "locality", "nodes"} {
		if !strings.Contains(nav, `"`+r+`"`) {
			t.Errorf("%s is not always in the menu", r)
		}
	}
}

// What makes the cache fast and dependable (prefetch, keeping it across
// restarts, answering from expired entries) is in view, not under Advanced;
// so are DNS Cookies and the choice of where answers are made for.
func TestUIFeaturesNotFolded(t *testing.T) {
	src, err := os.ReadFile("ui/app.js")
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"cache.prefetch", "cache.persist", "cache.serve_stale", "recursion.cookies", "server.cookies", "limits.rrl_rate", "locality.enabled", "tls.ip_addresses"} {
		m := regexp.MustCompile(`\{ key: "` + regexp.QuoteMeta(k) + `",[^\n]*`).Find(src)
		if m == nil {
			t.Errorf("%s: not on a settings page", k)
		} else if strings.Contains(string(m), "adv: true") {
			t.Errorf("%s is folded under Advanced", k)
		}
	}
}

// Answers are made for this server's place, a network sent with each
// query (EDNS Client Subnet: each client's own, or one for all) or each
// client's place (private locality); "ecs" and "fixed" stay chosen while
// the network is still empty.
func TestUIWhereMode(t *testing.T) {
	got := runJS(t, []string{"whereMode", "ecsMode"}, `
const v = (l, c, e, w, x) => ({ "locality.enabled": l, "ecs.client_networks": c, "ecs.address": e, "@where": w, "@ecs": x });
const cases = [v(false, false, ""), v(false, true, ""), v(false, false, "198.18.0.0/24"), v(true, false, ""), v(false, false, "", "ecs"),
  v(false, false, "", "off"), v(true, false, "", "ecs"), v(false, false, "", "ecs", "fixed")];
console.log(cases.map((c) => whereMode(c) + (whereMode(c) === "ecs" ? "/" + ecsMode(c) : "")).join(" "));
`)
	if want := "off ecs/own ecs/fixed private ecs/own off private ecs/fixed"; got != want {
		t.Fatalf("got %s, want %s", got, want)
	}
}

// The Advanced line names what is folded, with values only where set.
func TestUIAdvancedSummary(t *testing.T) {
	got := runJS(t, []string{"clip", "shortValue", "advSummary"}, `
const f = [
  { key: "a", label: "Minimum TTL", type: "text" },
  { key: "b", label: "Own root servers", type: "list" },
  { key: "c", label: "Prefetch", type: "bool" },
  { key: "d", label: "Bootstrap servers", type: "list" },
];
console.log(advSummary(f, { a: "0s", b: [], c: true, d: ["9.9.9.9", "1.1.1.1"] }));
console.log(advSummary(f.slice(0, 2), { a: "", b: ["198.41.0.4"] }));
console.log(shortValue({ type: "text" }, "https://acme-v02.api.letsencrypt.org/directory"));
`)
	want := "Minimum TTL 0s · Own root servers · Prefetch on · 1 more\nMinimum TTL · Own root servers 198.41.0.4\nhttps://acme-v02.api.…"
	if got != want {
		t.Fatalf("got\n%s\nwant\n%s", got, want)
	}
}

// Every file the pages load from /assets/ is there, and the status page may
// load those it uses: the interface's mark is mark-crisp.svg, without the
// halo that blurs mark.svg at rail sizes; mark.svg stays for sign-in.
func TestUIAssetsExist(t *testing.T) {
	re := regexp.MustCompile(`/assets/([A-Za-z0-9._-]+)`)
	for _, page := range []string{"app.js", "status.js", "index.html", "status.html"} {
		src, err := os.ReadFile("ui/" + page)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range re.FindAllStringSubmatch(string(src), -1) {
			if _, err := os.Stat("ui/" + m[1]); err != nil {
				t.Errorf("%s loads /assets/%s, which is not in ui/", page, m[1])
			}
			if strings.HasPrefix(page, "status") && !statusAssets[m[1]] {
				t.Errorf("the status page loads /assets/%s, which it may not", m[1])
			}
		}
	}
	app, err := os.ReadFile("ui/app.js")
	if err != nil {
		t.Fatal(err)
	}
	if got := regexp.MustCompile(`brandMark\(\d+, true\)`).FindAllString(string(app), -1); len(got) != 1 || got[0] != "brandMark(104, true)" {
		t.Errorf("the mark with its halo is for sign-in only: %v", got)
	}
	crisp, err := os.ReadFile("ui/mark-crisp.svg")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(crisp), "#halo") {
		t.Error("mark-crisp.svg still has the halo")
	}
}

// Addresses for clients come from the server (GET /guide), which knows the
// ports and a reverse proxy, never pieced together from settings.
func TestUIClientAddressesFromTheServer(t *testing.T) {
	app := readUI(t, "app.js")
	body := between(t, app, "function clientAddresses(", "\n}\n")
	if !strings.Contains(body, `api("GET", "/guide")`) || strings.Contains(body, `cur["tls.domains"]`) || strings.Contains(body, `"quic://"`) {
		t.Errorf("clientAddresses builds addresses itself:\n%s", body)
	}
	guide := between(t, app, "function guidePage(", "\n}\n")
	if !strings.Contains(guide, "!info.doq") {
		t.Error("the setup guide calls a DoQ-only server unreachable")
	}
}

// A page still loading when the user leaves draws and registers nothing,
// and reloading a page keeps the top bar (the router draws it).
func TestUIStalePagesStayQuiet(t *testing.T) {
	app := readUI(t, "app.js")
	sp := between(t, app, "async function settingsPage(", "\n}\n")
	for _, want := range []string{"const nav = state.nav, here = route();", "if (!current()) return;", "route: here,", "if (!current()) return; // saved"} {
		if !strings.Contains(sp, want) {
			t.Errorf("settingsPage lacks %q", want)
		}
	}
	if strings.Contains(sp, "route: route()") {
		t.Error("settingsPage registers itself under whatever page is open by then")
	}
	if strings.Contains(app, "queryLogPage(fill(main))") {
		t.Error("the query log redraws itself without the top bar")
	}
}

func readUI(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile("ui/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// between is src from the first start to the end after it.
func between(t *testing.T, src, start, end string) string {
	t.Helper()
	i := strings.Index(src, start)
	if i < 0 {
		t.Fatalf("no %q", start)
	}
	j := strings.Index(src[i:], end)
	if j < 0 {
		t.Fatalf("no end after %q", start)
	}
	return src[i : i+j]
}

// Polling and reloads belong to the visit of the page that started them:
// every timer goes through pageTimer, and every reload outside the
// settings form names its visit.
func TestUITimersAndReloadsBelongToTheirPage(t *testing.T) {
	app := readUI(t, "app.js")
	if strings.Contains(app, "state.timer = setInterval") {
		t.Error("a page sets state.timer itself instead of pageTimer")
	}
	for _, want := range []string{"function liveLogView(main, nav = state.nav)", "async function alertCards(nav = state.nav)", "await alertCards(nav)", "state.reloadPage(nav)"} {
		if !strings.Contains(app, want) {
			t.Errorf("app.js lacks %q", want)
		}
	}
	for _, re := range []string{`state\.reloadPage\(\);\s*\n\s*\} catch`, `toast\("Saved"\);\s*\n\s*state\.reloadPage\(\)`} {
		if regexp.MustCompile(re).MatchString(app) {
			t.Errorf("a reload after an await without its visit: %s", re)
		}
	}
}

// A capability's state is made of parts that keep together ("serve stale",
// "DNS Cookies"), so that it wraps between them, never inside one; the dot
// goes with the first, each separator with the part before it.
func TestUICapabilityStateParts(t *testing.T) {
	got := runJS(t, []string{"capParts"}, `
const h = (tag, a, ...kids) => ({ cls: a && a.class, kids: kids.flat(Infinity).filter((k) => k !== null && k !== undefined && k !== false) });
const show = (n) => typeof n === "string" ? JSON.stringify(n) : n.cls + (n.kids.length ? "(" + n.kids.map(show).join(" ") + ")" : "");
console.log(capParts("Prefetch · persistent · serve stale", "ok").flat().filter((k) => k !== null).map(show).join(" "));
console.log(capParts("Off", "idle").flat().filter((k) => k !== null).map(show).join(" "));
`)
	want := `cpart(dot ok "Prefetch" " ·") " " cpart("persistent" " ·") " " cpart("serve stale")` + "\n" +
		`cpart(dot idle "Off")`
	if got != want {
		t.Fatalf("parts:\n%s\nwant\n%s", got, want)
	}
}

// The overview's Capabilities never cut a name short (it was cut to "C…"
// beside "Prefetch · persistent · serve stale", and gone on narrow
// screens): the state gives way, wrapping below the name and between its
// parts, and the columns are as many as fit.
func TestUICapabilityNamesNeverCut(t *testing.T) {
	src, err := os.ReadFile("ui/app.css")
	if err != nil {
		t.Fatal(err)
	}
	rule := func(sel string) string {
		m := regexp.MustCompile(`(?m)^` + regexp.QuoteMeta(sel) + ` \{([^}]*)\}`).FindSubmatch(src)
		if m == nil {
			t.Fatalf("%s: no rule", sel)
		}
		return string(m[1])
	}
	if r := rule(".caps .cname"); strings.Contains(r, "ellipsis") || strings.Contains(r, "overflow") || !strings.Contains(r, "flex: none") {
		t.Errorf(".caps .cname may be cut: %s", r)
	}
	if r := rule(".caps .cstate"); strings.Contains(r, "nowrap") || !strings.Contains(r, "min-width: 0") {
		t.Errorf(".caps .cstate cannot give way: %s", r)
	}
	if r := rule(".caps a"); !strings.Contains(r, "flex-wrap: wrap") {
		t.Errorf(".caps a: the state cannot go below the name: %s", r)
	}
	if r := rule(".caps .cpart"); !strings.Contains(r, "inline-block") {
		t.Errorf(".caps .cpart: parts do not keep together: %s", r)
	}
	if r := rule(".caps"); !strings.Contains(r, "auto-fit") {
		t.Errorf(".caps: a fixed number of columns, however narrow: %s", r)
	}
}
