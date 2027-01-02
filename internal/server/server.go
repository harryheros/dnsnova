// Package server wires the configuration, guard, resolver and listeners
// together and applies configuration changes without a restart.
package server

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/harryheros/dnsnova/internal/admin"
	"github.com/harryheros/dnsnova/internal/alert"
	"github.com/harryheros/dnsnova/internal/config"
	"github.com/harryheros/dnsnova/internal/cookie"
	m "github.com/harryheros/dnsnova/internal/dnsmsg"
	"github.com/harryheros/dnsnova/internal/dnstap"
	"github.com/harryheros/dnsnova/internal/events"
	"github.com/harryheros/dnsnova/internal/filter"
	"github.com/harryheros/dnsnova/internal/guard"
	"github.com/harryheros/dnsnova/internal/insight"
	"github.com/harryheros/dnsnova/internal/locality"
	"github.com/harryheros/dnsnova/internal/recursor"
	"github.com/harryheros/dnsnova/internal/resolver"
	"github.com/harryheros/dnsnova/internal/stats"
	"github.com/harryheros/dnsnova/internal/tlsmgr"
	"github.com/harryheros/dnsnova/internal/upstream"
)

// state is everything a query needs, swapped atomically on reload.
type state struct {
	cfg   *config.Config
	guard *guard.Guard
	group *upstream.Group
	// fwd holds the servers of local.forward; fwdGroups, the same for
	// closing them.
	fwd       *resolver.Forwards
	fwdGroups []*upstream.Group
	// loc picks each client's view (private locality); nil when off
	loc *locality.Mapper
}

// close shuts every upstream connection of st.
func (st *state) close() {
	st.group.Close()
	for _, g := range st.fwdGroups {
		g.Close()
	}
}

// Server is a running dnsnova instance.
type Server struct {
	// started is set once Start has opened the listeners (under mu).
	started bool

	Store *config.Store
	Stats *stats.Stats
	Log   *slog.Logger
	// TLS overrides upstream TLS settings (tests only).
	TLS *tls.Config
	// BuildVersion is reported by the admin API.
	BuildVersion string
	// EventLog keeps recent log records for the admin API.
	EventLog *events.Log
	// History keeps counter snapshots for the admin API's charts.
	History *stats.History
	// Domains, NXDomains and Limited count popular domains, domains that
	// do not exist and networks that hit the limits, in memory only.
	Domains, NXDomains, Limited *insight.Top
	// Clients holds optional private-mode in-memory per-client query and
	// blocked statistics (never written to disk, always off in public mode).
	Clients *insight.ClientStats
	// hosts is what local.hosts_files gave at the last reading.
	hosts      hostsInfo
	probes     probes
	statusPage *admin.StatusPage

	// Rec resolves names itself while recursion is on.
	Rec          *recursor.Recursor
	recFallbacks atomic.Int64

	// QLog records queries while an administrator has it running.
	QLog *insight.QueryLog
	// Archive keeps every query on disk when log.query_days is set.
	QArchive *insight.Archive
	// Tap sends queries and answers to a dnstap collector ([dnstap]).
	Tap *dnstap.Sender
	// nod reports newly observed domains ([nod]); nil when off.
	nod      atomic.Pointer[insight.NOD]
	nodMu    sync.Mutex // orders saving its state against turning it off
	nodFull  atomic.Bool
	nodAlert atomic.Bool

	res              *resolver.Resolver
	state            atomic.Pointer[state]
	snap             atomic.Pointer[config.Snapshot]
	hash             string
	dataDir          string // boot-bound effective data_dir; changes require restart
	cacheDropPending atomic.Bool
	listenerDegraded atomic.Bool

	// applyMu is held from reading a configuration until it is applied, or
	// put back: by the admin API, a reload and a cluster sync alike.
	applyMu sync.Mutex
	traceMu sync.Mutex // serializes diagnostic traces across HTTP admin and Unix control socket

	cookieJar *cookie.Jar // DNS Cookies; nil until first turned on (set in Start, then under mu)

	loc locServer    // private locality: country table, siting report
	cl  clusterState // nothing runs here without a [cluster] role
	any anycastState // nor here without [anycast] enabled
	al  alertState   // checks and notifications, quiet without [alerts] enabled

	checkMu      sync.Mutex
	lastFindings []string // security self-check, as last logged
	admin        *admin.Admin
	adminL       *adminListener
	adminUnixL   *unixAdminListener

	// Certs provides the certificate for DoT, DoQ and DoH (set up by Start).
	Certs *tlsmgr.Manager
	// ACMEHTTP overrides the HTTP client used for ACME (tests only).
	ACMEHTTP *http.Client
	// Filter keeps the block lists of the filtered service up to date.
	Filter *filter.Manager
	// FilterHTTP overrides the HTTP client used to download lists (tests only).
	FilterHTTP *http.Client

	mu      sync.Mutex // serializes reloads and listener changes
	udp     map[string]*udpListener
	tcp     map[string]*tcpListener
	dot     map[string]*tcpListener
	doq     map[string]*quicListener
	https   map[string]*httpListener
	doh     *httpListener
	metrics *httpListener
	tlsDoT  *tls.Config
	tlsDoQ  *tls.Config
	tlsDoH  *tls.Config
	tlsH3   *tls.Config

	udpInflight chan struct{}
	jobs        chan func()  // to idle workers (see dispatch)
	tcpConns    atomic.Int64 // TCP, DoT and DoH connections open
	clientConns clientConns
	quicConns   atomic.Int64

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

// New loads the configuration and prepares the server without listening.
func New(store *config.Store, log *slog.Logger) (*Server, error) {
	ev := &events.Log{}
	st := stats.New()
	s := &Server{
		Store:       store,
		Stats:       st,
		Log:         slog.New(events.Tee(log.Handler(), ev)),
		EventLog:    ev,
		History:     stats.NewHistory(st),
		Domains:     insight.NewTop(true, 168, time.Now()),
		NXDomains:   insight.NewTop(true, 168, time.Now()),
		Limited:     insight.NewTop(false, 24, time.Now()),
		Clients:     insight.NewClientStats(),
		QLog:        insight.NewQueryLog(),
		QArchive:    insight.NewArchive(),
		Tap:         dnstap.New(),
		udp:         map[string]*udpListener{},
		tcp:         map[string]*tcpListener{},
		dot:         map[string]*tcpListener{},
		doq:         map[string]*quicListener{},
		https:       map[string]*httpListener{},
		udpInflight: make(chan struct{}, 20000),
		jobs:        make(chan func()),
	}
	s.QArchive.Log = s.Log
	s.statusPage = admin.NewStatusPage(s)
	s.al.engine, s.al.secrets = alert.NewEngine(s.Log, ""), &alert.Secrets{}
	s.ctx, s.cancel = context.WithCancel(context.Background())
	return s, nil
}

func tlsSettings(c *config.Config) tlsmgr.Settings {
	t := tlsmgr.Settings{
		Mode:       c.TLS.Certificate,
		Domains:    c.TLS.Domains,
		Email:      c.TLS.Email,
		Directory:  c.TLS.ACMEDirectory,
		Challenge:  c.TLS.Challenge,
		HTTPListen: c.TLS.HTTPChallengeListen,
		CertFile:   c.TLS.CertFile,
		KeyFile:    c.TLS.KeyFile,
	}
	if c.TLS.IPAddresses {
		t.IPs = c.PublicListenIPs()
	}
	if c.Filter.Enabled && c.TLS.Certificate == "acme" {
		// One certificate also covers the filtered service's names.
		t.Domains = slices.Clone(t.Domains)
		for _, n := range c.Filter.Names {
			if !nameIn(t.Domains, n) {
				t.Domains = append(t.Domains, n)
			}
		}
	}
	return t
}

// ddrFrom describes the encrypted endpoints to advertise, or nothing when
// DDR is off or there is no encrypted listener or resolver name.
func ddrFrom(c *config.Config) [][]byte {
	if !c.DDR.Enabled || c.TLS.Certificate == "off" || len(c.TLS.Domains) == 0 {
		return nil
	}
	d := resolver.DDR{Name: c.TLS.Domains[0], DoHPath: c.DoH.Path}
	port := func(list []string) int {
		for _, a := range list {
			if ap, err := netip.ParseAddrPort(a); err == nil {
				return int(ap.Port())
			}
		}
		return 0
	}
	d.DoTPort, d.DoQPort, d.DoHPort = port(c.DoT.Listen), port(c.DoQ.Listen), port(c.DoH.HTTPSListen)
	d.HTTP3 = c.DoH.HTTP3
	ips := c.PublicListenIPs()
	if len(ips) == 0 { // a private deployment: hint the listen addresses as they are
		for _, a := range c.Server.Listen {
			if ap, err := netip.ParseAddrPort(a); err == nil && !ap.Addr().IsUnspecified() {
				ips = append(ips, ap.Addr().Unmap())
			}
		}
	}
	for _, a := range ips {
		if a.Is4() {
			d.IPv4 = append(d.IPv4, a)
		} else {
			d.IPv6 = append(d.IPv6, a)
		}
	}
	return d.Records()
}

// checkZone is the zone of the status page's check names, when the status
// page is on and there is a domain.
func checkZone(c *config.Config) string {
	if !c.Status.Enabled || len(c.TLS.Domains) == 0 {
		return ""
	}
	return m.WireName(append([]string{"check"}, strings.Split(strings.ToLower(c.TLS.Domains[0]), ".")...)...)
}

// applyRetention sizes the in-memory statistics to stats.retention, and
// turns the domain lists on or off (stats.domain_lists).
func (s *Server) applyRetention(c *config.Config) {
	h := config.RetentionHours[c.Stats.Retention]
	if h == 0 {
		h = 7 * 24
	}
	s.History.SetHours(h + 1)
	s.Domains.SetHours(h)
	s.NXDomains.SetHours(h)
	// a home or office lists every domain (see package insight)
	private := c.Server.Mode == config.ModePrivate
	s.Domains.SetPrivate(private)
	s.NXDomains.SetPrivate(private)
	// off: nothing counted, what was counted forgotten; unchanged: kept
	now := time.Now()
	s.Domains.SetOn(c.Stats.DomainLists, now)
	s.NXDomains.SetOn(c.Stats.DomainLists, now)
	s.Clients.SetOn(private && c.Stats.PerClient)
}

// ClearStats implements admin.Backend: it forgets the statistics and the
// domain lists. Prometheus counters keep counting.
func (s *Server) ClearStats() {
	now := time.Now()
	s.History.Reset(now)
	s.Domains.Reset(now)
	s.NXDomains.Reset(now)
	s.Limited.Reset(now)
	s.Clients.Reset()
}

// TryLockTrace and UnlockTrace serialize diagnostic traces across the web
// admin API and the local Unix control socket.
func (s *Server) TryLockTrace() bool { return s.traceMu.TryLock() }
func (s *Server) UnlockTrace()       { s.traceMu.Unlock() }

func (s *Server) localNames(c *config.Config) *resolver.LocalNames {
	recs, _ := config.ParseLocalRecords(c.Local.Records) // validated when loaded
	var hosts []config.LocalRecord
	var problems []string
	if len(c.Local.HostsFiles) > 0 {
		hosts, problems = config.LoadHostsFilesReport(c.Local.HostsFiles)
	}
	s.hosts.set(hosts, problems, s.Log)
	return resolver.NewLocalNames(append(recs, hosts...))
}

func rebindingFrom(c *config.Config) *resolver.Rebinding {
	if !c.Local.RebindingProtection {
		return nil
	}
	return resolver.NewRebinding(c.Local.AllowPrivate)
}

func (s *Server) settingsFrom(c *config.Config, st *state) resolver.Settings {
	return resolver.Settings{
		Forward:             st.fwd,
		ServerID:            serverID(c),
		Groups:              groupsFrom(c),
		DDR:                 ddrFrom(c),
		CheckZone:           checkZone(c),
		Local:               s.localNames(c),
		LocalDomains:        resolver.LocalDomainsSet(c.Local.Domains),
		BlockSingleLabel:    c.Local.BlockSingleLabel,
		Rebinding:           rebindingFrom(c),
		CacheSize:           c.Cache.Size,
		MinTTL:              c.Cache.MinTTL,
		MaxTTL:              c.Cache.MaxTTL,
		MaxNegTTL:           c.Cache.MaxNegativeTTL,
		ServeStale:          c.Cache.ServeStale,
		Prefetch:            c.Cache.Prefetch,
		BlockANY:            c.Limits.BlockANY,
		UDPMaxSize:          c.Limits.UDPMaxSize,
		Timeout:             timeout(c),
		UpstreamConcurrency: c.Limits.UpstreamConcurrency,
		ZoneConcurrency:     c.Limits.ZoneConcurrency,
		Source:              answerSource(c),
		ECS:                 ecsOption(c),
		ClientSubnets:       subnetPolicy(c),
		Locality:            st.loc,
	}
}

// answerSource says who answers and how answers are checked: another source
// may answer otherwise (it filters names, or does not validate), so the
// cache does not outlast a change of it. The order of the upstreams, which
// of them are fallbacks, and how long they are waited for do not matter:
// any of them may have given an answer that is cached.
func answerSource(c *config.Config) string {
	var b strings.Builder
	r := &c.Recursion
	if r.Enabled {
		ntas := slices.Clone(r.NegativeTrustAnchors)
		slices.Sort(ntas)
		fmt.Fprintf(&b, "recursion %t %q %q %q\n", r.DNSSEC, r.RootHints, r.TrustAnchors, ntas)
	}
	if !r.Enabled || r.Fallback {
		ups := slices.Concat(c.Upstream.Primary, c.Upstream.Fallback)
		slices.Sort(ups)
		fmt.Fprintf(&b, "upstreams %q\n", slices.Compact(ups))
	}
	return b.String()
}

// subnetPolicy is how much of each client's address is sent, with
// ecs.client_networks (nil: off).
func subnetPolicy(c *config.Config) *resolver.SubnetPolicy {
	if !c.ECS.ClientNetworks {
		return nil
	}
	return &resolver.SubnetPolicy{Bits4: c.ECS.IPv4Prefix, Bits6: c.ECS.IPv6Prefix}
}

// groupsFrom builds clients.groups (already validated).
func groupsFrom(c *config.Config) *resolver.Groups {
	list, err := config.ParseGroups(c.Clients.Groups)
	if err != nil || len(list) == 0 {
		return nil
	}
	gs := resolver.NewGroups()
	for _, g := range list {
		rg := &resolver.Group{NoLocal: g.NoLocal, Name: g.Name, Filter: map[string]int8{"on": 1, "off": -1}[g.Filter]}
		if len(g.Block)+len(g.Allow) > 0 {
			b := filter.NewBuilder()
			for _, d := range g.Block {
				b.Block(d)
			}
			for _, d := range g.Allow {
				b.Allow(d)
			}
			rg.Rules = b.Set()
		}
		for _, link := range g.Links {
			gs.AddLink(link, rg)
		}
		for _, p := range g.Networks {
			gs.AddUnsorted(p, rg)
		}
	}
	gs.Sort()
	return gs
}

// effectiveDataDir returns the boot-bound data_dir captured at Start, keeping
// live storage on the original directory until restart even if config changes.
func (s *Server) effectiveDataDir(c *config.Config) string {
	if s.dataDir != "" {
		return s.dataDir
	}
	return c.Server.DataDir
}

// tapSettings configures dnstap; the identity is the node's name.
func (s *Server) tapSettings(c *config.Config) dnstap.Settings {
	return dnstap.Settings{
		Target: c.Dnstap.Target, Queries: c.Dnstap.Queries, Responses: c.Dnstap.Responses, FullIP: c.Dnstap.FullIP,
		Identity: nodeName(c.Cluster.Name), Version: "DNSNova " + s.Version(),
	}
}

// archiveSettings places the query archive in the effective data_dir/querylog.
func (s *Server) archiveSettings(c *config.Config) insight.ArchiveSettings {
	return insight.ArchiveSettings{
		Dir:    filepath.Join(s.effectiveDataDir(c), insight.ArchiveDir),
		Days:   c.Log.QueryDays,
		FullIP: c.Log.QueryFullIP,
	}
}

// serverID is what NSID and id.server answer: the node's name, for a node
// of a cluster or behind anycast, where it tells which one answered. A
// single server does not say its host name.
func serverID(c *config.Config) string {
	if c.Cluster.Role == "" && !c.Anycast.Enabled {
		return ""
	}
	return nodeName(c.Cluster.Name)
}

// ecsOption is the EDNS Client Subnet option for ecs.address, or nil.
func ecsOption(c *config.Config) []byte {
	if p, ok := c.ClientSubnet(); ok {
		return m.ClientSubnet(p)
	}
	return nil
}

// timeout is how long a query may take: resolving from the root needs
// more time than asking an upstream.
func timeout(c *config.Config) time.Duration {
	if c.Recursion.Enabled {
		return max(2*c.Upstream.Timeout, 6*time.Second)
	}
	return c.Upstream.Timeout
}

func (s *Server) buildState(c *config.Config) (*state, error) {
	g, err := upstream.NewGroup(upstream.Options{
		Primary:       c.Upstream.Primary,
		Fallback:      c.Upstream.Fallback,
		Bootstrap:     c.Upstream.Bootstrap,
		Parallel:      c.Upstream.Parallel,
		Timeout:       c.Upstream.Timeout,
		FallbackDelay: c.Upstream.FallbackDelay,
		TLS:           s.TLS,
	})
	if err != nil {
		return nil, err
	}
	st := &state{cfg: c, group: g, loc: s.localityMapper(c)}
	if err := st.buildForwards(c, s.TLS); err != nil {
		st.close()
		return nil, err
	}
	st.guard = guard.New(guard.Limits{
		Private:      c.Server.Mode == config.ModePrivate,
		Allow:        guard.ACL(c.Access.Allow),
		Deny:         guard.ACL(c.Access.Deny),
		ClientQPS:    c.Limits.ClientQPS,
		ClientBurst:  c.Limits.ClientBurst,
		NetworkQPS:   c.Limits.PrefixQPS,
		NetworkBurst: c.Limits.PrefixBurst,
		GlobalQPS:    c.Limits.GlobalQPS,
		RRLRate:      c.Limits.RRLRate,
		RRLSlip:      c.Limits.RRLSlip,
	})
	return st, nil
}

// buildForwards makes the servers of local.forward: each domain's servers
// are asked all at once, and the first good answer wins.
func (st *state) buildForwards(c *config.Config, tlsOverride *tls.Config) error {
	zones, err := config.ParseForwardZones(c.Local.Forward)
	if err != nil || len(zones) == 0 {
		return err
	}
	st.fwd = resolver.NewForwards(strings.Join(c.Local.Forward, "\n"))
	for _, z := range zones {
		g, err := upstream.NewGroup(upstream.Options{
			Primary:   z.Servers,
			Bootstrap: c.Upstream.Bootstrap,
			Timeout:   c.Upstream.Timeout,
			TLS:       tlsOverride,
		})
		if err != nil {
			return fmt.Errorf("local.forward %s: %w", z.Name, err)
		}
		st.fwdGroups = append(st.fwdGroups, g)
		st.fwd.Add(z.Name, g)
	}
	return nil
}

// Start loads the configuration and opens every listener.
func (s *Server) Start() error {
	snap, err := s.loadSnapshot()
	if err != nil {
		return err
	}
	s.dataDir = snap.Config.Server.DataDir
	for _, w := range snap.Warnings {
		s.Log.Warn(w)
	}
	st, err := s.buildState(snap.Config)
	if err != nil {
		return err
	}
	s.Rec = recursor.New(recConfig(snap.Config), s.Log)
	hostsFP := hostsFingerprint(snap.Config.Local.HostsFiles)
	s.res = resolver.New(s.settingsFrom(snap.Config, st), s.exchanger(snap.Config, st), s.Stats)
	s.applyCookies(snap.Config)
	s.loadCache(snap.Config) // before any listener: the first queries already find it
	s.loadServers(snap.Config)
	s.loadTLDs(snap.Config)
	s.applyLocality(snap.Config)
	s.loadZones(snap.Config)
	s.applyRetention(snap.Config)
	s.QArchive.Configure(s.archiveSettings(snap.Config))
	s.Tap.Configure(s.tapSettings(snap.Config))
	s.applyNOD(snap.Config)
	s.startFilter(snap.Config)
	s.Certs = tlsmgr.NewManager(snap.Config.Server.DataDir, s.Log)
	s.Certs.HTTP = s.ACMEHTTP
	s.tlsDoT = s.Certs.TLSConfig("dot")
	s.tlsDoQ = s.Certs.TLSConfig("doq")
	s.tlsDoH = s.Certs.TLSConfig("h2", "http/1.1")
	s.tlsH3 = s.Certs.TLSConfig("h3")
	if err := s.Certs.Configure(tlsSettings(snap.Config)); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.state.Store(st) // before any listener can receive a query
	s.snap.Store(snap)
	if err := s.syncListeners(snap.Config); err != nil {
		s.closeAllLocked()
		return err
	}
	s.started = true
	for _, a := range missingListen(snap.Config, nil) {
		s.Log.Warn("listen address not on this machine (yet): DNS is answered on it once it is", "addr", a)
	}
	s.hash = snap.Hash
	go s.res.Janitor(s.ctx)
	s.wg.Add(1)
	go func() { defer s.wg.Done(); s.QArchive.Run(s.ctx) }() // the last queries are written at shutdown
	s.wg.Add(1)
	go func() { defer s.wg.Done(); s.Tap.Run(s.ctx) }()
	s.wg.Add(1)
	go func() { defer s.wg.Done(); s.nodLoop() }() // saved at shutdown too
	go s.Rec.Janitor(s.ctx)
	go s.sweeper()
	go s.Certs.Run(s.ctx)
	go s.recordHistory()
	go s.cacheSaver()
	go s.watchHostsFiles(hostsFP)
	go s.watchListeners(5 * time.Second)
	if err := s.startCluster(snap.Config); err != nil {
		s.closeAllLocked()
		return err
	}
	s.startAnycast()
	s.startAlerts(snap.Config)
	s.Log.Info("dnsnova started", "mode", snap.Config.Server.Mode, "recursion", snap.Config.Recursion.Enabled,
		"upstreams", len(snap.Config.Upstream.Primary), "fallbacks", len(snap.Config.Upstream.Fallback))
	s.selfCheck(snap.Config, true)
	return nil
}

// Reload re-reads the configuration file and applies it. On any error the
// running configuration stays in place.
func (s *Server) Reload() error {
	s.applyMu.Lock()
	defer s.applyMu.Unlock()
	return s.reloadLocked()
}

func (s *Server) reloadLocked() error {
	snap, err := s.loadSnapshot()
	if err == nil {
		for _, w := range snap.Warnings {
			s.Log.Warn(w)
		}
		err = s.Apply(snap)
	}
	// loadSnapshot reads the raw file before parsing or merging. A failed
	// load needs the same watcher retry as a failed listener activation.
	if err != nil && s.Store != nil {
		s.Store.MarkUnapplied()
	}
	return err
}

// Apply switches to a loaded configuration: the certificate settings are
// prepared (files loaded, nothing changed yet), new listeners are opened,
// then the certificate and the state are swapped, then removed listeners
// are closed. Statistics are kept, and so are cached answers, unless who
// answers changed (resolver.Apply). If it fails, nothing changes, the
// certificate in use included.
func (s *Server) Apply(snap *config.Snapshot) error {
	st, err := s.buildState(snap.Config)
	if err != nil {
		return err
	}
	if old := s.state.Load(); old != nil {
		st.group.Adopt(old.group) // keep what is known about unchanged upstreams
	}
	if old := s.state.Load(); old != nil && old.cfg.Server.DataDir != snap.Config.Server.DataDir {
		s.Log.Warn("server.data_dir changes take effect after a restart")
	}
	if old := s.state.Load(); old != nil && !clusterEqual(old.cfg.Cluster, snap.Config.Cluster) {
		s.Log.Warn("[cluster] changes take effect after a restart")
	}
	commitCerts, err := s.Certs.Prepare(tlsSettings(snap.Config))
	if err != nil {
		st.close()
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.syncListeners(snap.Config); err != nil {
		st.close()
		return err
	}
	commitCerts()
	old := s.state.Swap(st)
	s.snap.Store(snap)
	// The recursion first, then the resolver in one step: what is looked up
	// between the two still belongs to the old settings, and nothing that
	// must go is cached after it.
	s.Rec.SetConfig(recConfig(snap.Config))
	s.res.Apply(s.settingsFrom(snap.Config, st), s.exchanger(snap.Config, st))
	s.applyLocality(snap.Config)
	s.applyCookies(snap.Config)
	s.applyRetention(snap.Config)
	s.QArchive.Configure(s.archiveSettings(snap.Config))
	s.Tap.Configure(s.tapSettings(snap.Config))
	s.applyNOD(snap.Config)
	s.Filter.Configure(filterSettings(snap.Config))
	if !snap.Config.PersistCache() {
		if err := s.dropCacheFile(snap.Config); err != nil {
			s.cacheDropPending.Store(true)
		} else {
			s.cacheDropPending.Store(false)
		}
	} else {
		s.cacheDropPending.Store(false)
	}
	s.applyAlerts(snap.Config)
	s.noteReload(nil)
	s.hash = snap.Hash
	if old != nil {
		go func() { // let in-flight queries on the old upstreams finish
			time.Sleep(drainFor(old.cfg))
			old.close()
		}()
	}
	s.Log.Info("configuration applied", "mode", snap.Config.Server.Mode)
	s.selfCheck(snap.Config, false)
	return nil
}

// drainFor is how long the upstreams of a configuration stay open after it
// was replaced: until no query that began under it can still be waiting for
// one. (It was ten seconds, less than upstream.timeout may be, and closing
// a DoQ or HTTP/3 connection ends the queries on it.)
func drainFor(c *config.Config) time.Duration {
	return max(timeout(c), subnetDeadline) + time.Second
}

// syncListeners opens listeners that the configuration adds and closes the
// ones it removes. If opening fails, nothing is closed and the new ones are
// rolled back.
func (s *Server) syncListeners(c *config.Config) error {
	type change struct{ undo func() }
	var changes []change
	var reopen []func() // put back listeners closed early to make room
	rollback := func() {
		for i := len(changes) - 1; i >= 0; i-- {
			changes[i].undo()
		}
		for i := len(reopen) - 1; i >= 0; i-- {
			reopen[i]()
		}
	}
	// A wildcard address and a specific one on the same port cannot both be
	// bound (":53" and "192.168.1.9:53"). When the configuration swaps one
	// for the other, close the old listener first.
	room := func(name string, m map[string]func(), want map[string]bool, open func(string) error) {
		for old, closeOld := range m {
			if want[old] {
				continue
			}
			for a := range want {
				if _, ok := m[a]; !ok && collide(old, a) {
					closeOld()
					o := old
					reopen = append(reopen, func() {
						if err := open(o); err != nil {
							s.listenerDegraded.Store(true)
							s.Log.Error("could not reopen listener", "proto", name, "addr", o, "err", err)
						}
					})
					break
				}
			}
		}
	}
	{
		um := map[string]func(){}
		for a, l := range s.udp {
			a, l := a, l
			um[a] = func() { l.close(); delete(s.udp, a) }
		}
		room("udp", um, wantSet(plainListen(c)), func(a string) error {
			l, err := s.listenUDP(a)
			if err == nil {
				s.udp[a] = l
			}
			return err
		})
		for _, x := range []struct {
			m     map[string]*tcpListener
			addrs []string
			tls   *tls.Config
			proto int
			name  string
		}{{s.tcp, plainListen(c), nil, stats.TCP, "tcp"}, {s.dot, c.DoT.Listen, s.tlsDoT, stats.DoT, "dot"}} {
			tm := map[string]func(){}
			for a, l := range x.m {
				a, l, m := a, l, x.m
				tm[a] = func() { l.close(); delete(m, a) }
			}
			room(x.name, tm, wantSet(x.addrs), func(a string) error {
				l, err := s.listenTCP(a, x.tls, x.proto, x.name)
				if err == nil {
					x.m[a] = l
				}
				return err
			})
		}
		qm := map[string]func(){}
		for a, l := range s.doq {
			a, l := a, l
			qm[a] = func() { l.close(); delete(s.doq, a) }
		}
		room("doq", qm, wantSet(c.DoQ.Listen), func(a string) error {
			l, err := s.listenDoQ(a, s.tlsDoQ)
			if err == nil {
				s.doq[a] = l
			}
			return err
		})
	}
	// stream listeners: plain TCP and DoT share one implementation
	streams := []struct {
		m     map[string]*tcpListener
		addrs []string
		tls   *tls.Config
		proto int
		name  string
	}{
		{s.tcp, plainListen(c), nil, stats.TCP, "tcp"},
		{s.dot, c.DoT.Listen, s.tlsDoT, stats.DoT, "dot"},
	}
	for a := range wantSet(plainListen(c)) {
		if old, ok := s.udp[a]; ok {
			if !zoneStale(old.zone, old.ifIndex) {
				continue
			}
			s.Log.Info("rebinding listener after interface change", "proto", "udp", "addr", a, "zone", old.zone, "old_index", old.ifIndex)
			a := a
			reopen = append(reopen, func() {
				if l, err := s.listenUDP(a); err == nil {
					s.udp[a] = l
				} else {
					s.listenerDegraded.Store(true)
					s.Log.Error("could not reopen listener", "proto", "udp", "addr", a, "err", err)
				}
			})
			old.close()
			delete(s.udp, a)
		}
		l, err := s.listenUDP(a)
		if err != nil {
			rollback()
			return fmt.Errorf("listen udp %s: %w", a, err)
		}
		s.udp[a] = l
		a := a
		changes = append(changes, change{undo: func() { l.close(); delete(s.udp, a) }})
	}
	for _, st := range streams {
		for a := range wantSet(st.addrs) {
			if old, ok := st.m[a]; ok {
				if !zoneStale(old.zone, old.ifIndex) {
					continue
				}
				s.Log.Info("rebinding listener after interface change", "proto", st.name, "addr", a, "zone", old.zone, "old_index", old.ifIndex)
				m, tlsConf, proto, name, a := st.m, st.tls, st.proto, st.name, a
				reopen = append(reopen, func() {
					if l, err := s.listenTCP(a, tlsConf, proto, name); err == nil {
						m[a] = l
					} else {
						s.listenerDegraded.Store(true)
						s.Log.Error("could not reopen listener", "proto", name, "addr", a, "err", err)
					}
				})
				old.close()
				delete(st.m, a)
			}
			l, err := s.listenTCP(a, st.tls, st.proto, st.name)
			if err != nil {
				rollback()
				return fmt.Errorf("listen %s %s: %w", st.name, a, err)
			}
			st.m[a] = l
			m, a := st.m, a
			changes = append(changes, change{undo: func() { l.close(); delete(m, a) }})
		}
	}
	for a := range wantSet(c.DoQ.Listen) {
		if old, ok := s.doq[a]; ok {
			if !zoneStale(old.zone, old.ifIndex) {
				continue
			}
			s.Log.Info("rebinding listener after interface change", "proto", "doq", "addr", a, "zone", old.zone, "old_index", old.ifIndex)
			a := a
			reopen = append(reopen, func() {
				if l, err := s.listenDoQ(a, s.tlsDoQ); err == nil {
					s.doq[a] = l
				} else {
					s.listenerDegraded.Store(true)
					s.Log.Error("could not reopen listener", "proto", "doq", "addr", a, "err", err)
				}
			})
			old.close()
			delete(s.doq, a)
		}
		l, err := s.listenDoQ(a, s.tlsDoQ)
		if err != nil {
			rollback()
			return fmt.Errorf("listen doq %s: %w", a, err)
		}
		s.doq[a] = l
		a := a
		changes = append(changes, change{undo: func() { l.close(); delete(s.doq, a) }})
	}
	var h3Conf *tls.Config
	if c.DoH.HTTP3 {
		h3Conf = s.tlsH3
	}
	for a := range wantSet(c.DoH.HTTPSListen) {
		old, ok := s.https[a]
		if ok && old.reusable(a, dohPaths(c)) && (old.h3 != nil) == c.DoH.HTTP3 {
			continue
		}
		if ok { // the path, HTTP/3 or interface index changed: release the address first
			a, oldPath := a, old.path
			var oldH3 *tls.Config
			if old.h3 != nil {
				oldH3 = s.tlsH3
			}
			reopen = append(reopen, func() {
				if l, err := s.listenHTTPS(a, oldPath, http.HandlerFunc(s.handleDoH), s.tlsDoH, oldH3); err == nil {
					s.https[a] = l
				} else {
					s.listenerDegraded.Store(true)
					s.Log.Error("could not reopen listener", "proto", "https", "addr", a, "err", err)
				}
			})
			old.close()
			delete(s.https, a)
		}
		l, err := s.listenHTTPS(a, dohPaths(c), http.HandlerFunc(s.handleDoH), s.tlsDoH, h3Conf)
		if err != nil {
			rollback()
			return fmt.Errorf("listen https %s: %w", a, err)
		}
		s.https[a] = l
		a := a
		changes = append(changes, change{undo: func() { l.close(); delete(s.https, a) }})
	}
	var newDoH, newMetrics *httpListener
	var err error
	if c.DoH.Listen != "" && !s.doh.reusable(c.DoH.Listen, dohPaths(c)) {
		if old := s.doh; old != nil && old.addr == c.DoH.Listen {
			// Same address, other paths or recreated interface: release first.
			oldAddr, oldPath := old.addr, old.path
			reopen = append(reopen, func() {
				if l, err := s.listenHTTP(oldAddr, oldPath, http.HandlerFunc(s.handleDoH), nil); err == nil {
					s.doh = l
				} else {
					s.listenerDegraded.Store(true)
					s.Log.Error("could not reopen listener", "proto", "doh", "addr", oldAddr, "err", err)
				}
			})
			old.close()
			s.doh = nil
		}
		if newDoH, err = s.listenHTTP(c.DoH.Listen, dohPaths(c), http.HandlerFunc(s.handleDoH), nil); err != nil {
			rollback()
			return fmt.Errorf("listen doh %s: %w", c.DoH.Listen, err)
		}
		changes = append(changes, change{undo: func() { newDoH.close() }})
	}
	var newAdmin *adminListener
	if c.Admin.Listen != "" && (s.adminL == nil || s.adminL.addr != c.Admin.Listen) {
		var err error
		newAdmin, err = s.listenAdmin(c.Admin.Listen)
		if err != nil && s.adminL != nil && collide(s.adminL.addr, c.Admin.Listen) {
			// ":7000" to "127.0.0.1:7000": stop accepting on the old socket
			// (the request making this change still finishes) and bind again.
			old := s.adminL
			oldAddr := old.addr
			reopen = append(reopen, func() {
				if back, e2 := s.listenAdmin(oldAddr); e2 == nil {
					s.adminL = back
				} else {
					s.adminL = nil
					s.Log.Error("could not reopen listener", "proto", "admin", "addr", oldAddr, "err", e2)
				}
				go old.close()
			})
			old.ln.Close()
			newAdmin, err = s.listenAdmin(c.Admin.Listen)
		}
		if err != nil && s.sideListenerOptional("admin", c.Admin.Listen, err) {
			newAdmin = nil
		} else if err != nil {
			rollback()
			return fmt.Errorf("listen admin %s: %w", c.Admin.Listen, err)
		} else {
			changes = append(changes, change{undo: func() { newAdmin.close() }})
		}
	}
	var newAdminUnix *unixAdminListener
	if c.Admin.UnixSocket != "" && (s.adminUnixL == nil || s.adminUnixL.path != c.Admin.UnixSocket) {
		var err error
		if newAdminUnix, err = s.listenAdminUnix(c.Admin.UnixSocket); err != nil && s.sideListenerOptional("admin_unix", c.Admin.UnixSocket, err) {
			// Like the admin interface: DNS is served without the
			// control socket rather than not at all.
			newAdminUnix = nil
		} else if err != nil {
			rollback()
			return fmt.Errorf("listen admin unix %s: %w", c.Admin.UnixSocket, err)
		} else {
			changes = append(changes, change{undo: func() { newAdminUnix.close() }})
		}
	}
	if c.Metrics.Listen != "" && !s.metrics.reusable(c.Metrics.Listen, "") {
		mux := http.NewServeMux()
		mux.HandleFunc("/metrics", s.handleMetrics)
		mux.HandleFunc("/healthz", s.handleHealth)
		if old := s.metrics; old != nil && old.addr == c.Metrics.Listen {
			// Same address with recreated interface: release first.
			oldAddr := old.addr
			reopen = append(reopen, func() {
				if l, err := s.listenHTTP(oldAddr, "", mux, nil); err == nil {
					s.metrics = l
				} else {
					s.Log.Error("could not reopen listener", "proto", "metrics", "addr", oldAddr, "err", err)
				}
			})
			old.close()
			s.metrics = nil
		}
		if newMetrics, err = s.listenHTTP(c.Metrics.Listen, "", mux, nil); err != nil && s.sideListenerOptional("metrics", c.Metrics.Listen, err) {
			newMetrics = nil
		} else if err != nil {
			rollback()
			return fmt.Errorf("listen metrics %s: %w", c.Metrics.Listen, err)
		}
	}

	// Everything new is open: now close what is no longer wanted.
	want := wantSet(plainListen(c))
	for a, l := range s.udp {
		if !want[a] {
			l.close()
			delete(s.udp, a)
		}
	}
	for _, st := range streams {
		w := wantSet(st.addrs)
		for a, l := range st.m {
			if !w[a] {
				l.close()
				delete(st.m, a)
			}
		}
	}
	wq := wantSet(c.DoQ.Listen)
	for a, l := range s.doq {
		if !wq[a] {
			l.close()
			delete(s.doq, a)
		}
	}
	wh := wantSet(c.DoH.HTTPSListen)
	for a, l := range s.https {
		if !wh[a] {
			l.close()
			delete(s.https, a)
		}
	}
	if newDoH != nil || c.DoH.Listen == "" {
		if s.doh != nil {
			s.doh.close()
		}
		s.doh = newDoH
	}
	if newMetrics != nil || c.Metrics.Listen == "" {
		if s.metrics != nil {
			s.metrics.close()
		}
		s.metrics = newMetrics
	}
	if newAdmin != nil || c.Admin.Listen == "" {
		if old := s.adminL; old != nil {
			// The request that made this change may be running on the old
			// listener: close it in the background so it can finish.
			go old.close()
		}
		s.adminL = newAdmin
	}
	if newAdminUnix != nil || c.Admin.UnixSocket == "" {
		if old := s.adminUnixL; old != nil {
			go old.close()
		}
		s.adminUnixL = newAdminUnix
	}
	return nil
}

// sideListenerOptional reports whether the admin interface, its control
// socket or the metrics failing to listen on addr may leave DNS running:
// at startup, and when a
// reload keeps the address it already had (the port is still taken). Only
// a change made now to that address is refused. Another program on port
// 9153 (a common metrics port) or 7000 stopped the whole server.
func (s *Server) sideListenerOptional(name, addr string, err error) bool {
	if s.started {
		if snap := s.snap.Load(); snap != nil {
			prev := snap.Config.Metrics.Listen
			switch name {
			case "admin":
				prev = snap.Config.Admin.Listen
			case "admin_unix":
				prev = snap.Config.Admin.UnixSocket
			}
			if prev != addr {
				return false
			}
		}
	}
	what := "its address could not be bound"
	if name == "admin_unix" {
		what = "its socket could not be created"
	}
	s.Log.Error(name+" not available: "+what+"; DNS is served without it, and it is tried again when the configuration is next applied", "addr", addr, "err", err)
	return true
}

// collide reports whether two listen addresses cannot be bound together:
// the same port, and one of them on every address.
func collide(a, b string) bool {
	ia, ib := strings.LastIndex(a, ":"), strings.LastIndex(b, ":")
	if ia < 0 || ib < 0 || a[ia:] != b[ib:] {
		return false
	}
	wild := func(h string) bool { return h == "" || h == "0.0.0.0" || h == "[::]" || h == "::" }
	return wild(a[:ia]) || wild(b[:ib])
}

func wantSet(list []string) map[string]bool {
	m := map[string]bool{}
	for _, a := range list {
		m[a] = true
	}
	return m
}

// Endpoints returns the bound DoT and HTTPS DoH addresses.
func (s *Server) Endpoints() (dot, https []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, l := range s.dot {
		dot = append(dot, l.ln.Addr().String())
	}
	for _, l := range s.https {
		https = append(https, l.ln.Addr().String())
	}
	slices.Sort(dot)
	slices.Sort(https)
	return
}

// QUICEndpoints returns the bound DoQ and HTTP/3 (UDP) addresses.
func (s *Server) QUICEndpoints() (doq, h3 []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, l := range s.doq {
		doq = append(doq, l.pc.LocalAddr().String())
	}
	for _, l := range s.https {
		if l.h3 != nil {
			h3 = append(h3, l.h3.pc.LocalAddr().String())
		}
	}
	slices.Sort(doq)
	slices.Sort(h3)
	return
}

// Addrs returns the bound addresses (useful when listening on port 0).
func (s *Server) Addrs() (udp, tcp []string, doh, metrics string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, l := range s.udp {
		udp = append(udp, l.conn.LocalAddr().String())
	}
	for _, l := range s.tcp {
		tcp = append(tcp, l.ln.Addr().String())
	}
	slices.Sort(udp)
	slices.Sort(tcp)
	if s.doh != nil {
		doh = s.doh.ln.Addr().String()
	}
	if s.metrics != nil {
		metrics = s.metrics.ln.Addr().String()
	}
	return
}

// Resolver exposes the resolver (for the admin API and tests).
func (s *Server) Resolver() *resolver.Resolver { return s.res }

// Shutdown closes every listener and waits for in-flight queries. With
// anycast, the route is withdrawn first and traffic drains away.
func (s *Server) Shutdown() {
	s.anycastDrain()
	s.cancel()
	s.mu.Lock()
	s.closeAllLocked()
	s.mu.Unlock()
	s.wg.Wait()
	s.stopCluster()
	if err := s.saveCache(); err != nil { // nothing answers any more: the cache is final
		s.Log.Warn("cache not saved", "err", err)
	}
	if st := s.state.Load(); st != nil {
		st.close()
	}
}

func (s *Server) closeAllLocked() {
	for a, l := range s.udp {
		l.close()
		delete(s.udp, a)
	}
	for a, l := range s.tcp {
		l.close()
		delete(s.tcp, a)
	}
	for a, l := range s.dot {
		l.close()
		delete(s.dot, a)
	}
	for a, l := range s.doq {
		l.close()
		delete(s.doq, a)
	}
	for a, l := range s.https {
		l.close()
		delete(s.https, a)
	}
	if s.doh != nil {
		s.doh.close()
		s.doh = nil
	}
	if s.metrics != nil {
		s.metrics.close()
		s.metrics = nil
	}
	if s.adminL != nil {
		s.adminL.close()
		s.adminL = nil
	}
	if s.adminUnixL != nil {
		s.adminUnixL.close()
		s.adminUnixL = nil
	}
}

// recordHistory samples the counters once a minute for the admin charts.
func (s *Server) recordHistory() {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-s.ctx.Done():
			return
		case now := <-t.C:
			s.History.Tick(now)
			s.Domains.Roll(now)
			s.NXDomains.Roll(now)
			s.Limited.Roll(now)
			s.probes.sweep(now)
		}
	}
}

// WatchConfig reloads the configuration when the file changes on disk,
// retrying transient activation failures with bounded backoff and periodically
// verifying the content hash to catch same-size/same-timestamp edits.
func (s *Server) WatchConfig(every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	var ticks int
	var retryAt time.Time
	var rejected string
	retryBackoff := every
	for {
		select {
		case <-s.ctx.Done():
			return
		case now := <-t.C:
			ticks++
			if now.Before(retryAt) && s.Store.DiskHash() == rejected {
				continue
			}
			forceHash := ticks%6 == 0
			changed := s.Store.Changed()
			if !changed && forceHash {
				changed = s.Store.ChangedForceHash()
			}
			if !changed {
				continue
			}
			s.applyMu.Lock()
			var err error
			recheck := s.Store.Changed()
			if !recheck && forceHash {
				recheck = s.Store.ChangedForceHash()
			}
			if recheck { // still: not by the web interface, which applies it itself
				err = s.reloadLocked()
			}
			s.applyMu.Unlock()
			if err != nil {
				hash := s.Store.DiskHash()
				if retryAt.IsZero() || hash != rejected {
					s.Log.Error("configuration file changed but was not applied", "err", err)
					retryBackoff = every
					rejected = hash
				}
				s.noteReload(err)
				retryAt = now.Add(retryBackoff)
				retryBackoff = min(retryBackoff*2, 5*time.Minute)
			} else {
				retryAt = time.Time{}
				retryBackoff = every
			}
		}
	}
}

// watchListeners periodically checks whether any scoped IPv6 listener became
// stale after interface recreation or whether a previous rollback left a
// listener missing, reconciling bindings automatically without a file edit.
func (s *Server) watchListeners(every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-t.C:
			if !s.needsListenerReconcile() {
				continue
			}
			s.reconcileListeners()
		}
	}
}

func (s *Server) needsListenerReconcile() bool {
	if s.listenerDegraded.Load() {
		return true
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, l := range s.udp {
		if zoneStale(l.zone, l.ifIndex) {
			return true
		}
	}
	for _, l := range s.tcp {
		if zoneStale(l.zone, l.ifIndex) {
			return true
		}
	}
	for _, l := range s.dot {
		if zoneStale(l.zone, l.ifIndex) {
			return true
		}
	}
	for _, l := range s.doq {
		if zoneStale(l.zone, l.ifIndex) {
			return true
		}
	}
	for _, l := range s.https {
		if zoneStale(l.zone, l.ifIndex) {
			return true
		}
	}
	if s.doh != nil && zoneStale(s.doh.zone, s.doh.ifIndex) {
		return true
	}
	return false
}

// reconcileListeners re-runs syncListeners for the active configuration.
func (s *Server) reconcileListeners() error {
	s.applyMu.Lock()
	defer s.applyMu.Unlock()
	st := s.state.Load()
	if st == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.syncListeners(st.cfg); err != nil {
		s.Log.Warn("listener reconciliation failed; will retry", "err", err)
		return err
	}
	s.listenerDegraded.Store(false)
	return nil
}

func (s *Server) sweeper() {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-t.C:
			if st := s.state.Load(); st != nil {
				st.guard.Sweep()
				if s.cacheDropPending.Load() && !st.cfg.PersistCache() {
					if err := s.dropCacheFile(st.cfg); err == nil {
						s.cacheDropPending.Store(false)
					}
				}
			}
		}
	}
}

func isClosed(err error) bool { return errors.Is(err, net.ErrClosed) }
