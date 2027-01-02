package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"runtime"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// version is raised by every merge into main (AGENTS.md, "Raise the version").
var version = "0.14.0"

type Router struct {
	anchor bool       // only a mesh anchor (wg_anchor.go)
	gr     *grRestart // BGP graceful restart, restarting side (bgp_grrestart.go)
	// fwdSaved: the kernel forwarding values from before the router turned
	// forwarding on, restored when it is turned off (the "forwarding" unit).
	fwdSaved    map[string]string
	access      accessDHCP                  // v6access.go
	twamp       atomic.Pointer[twampRun]    // twamp_unit.go
	ptp         atomic.Pointer[ptpRun]      // ptp_unit.go
	gnmi        atomic.Pointer[gnmiServer]  // gnmi.go
	l3mdevSaved map[string]string           // l3mdev.go
	inventory   func() ([]ifaceView, error) // optional inventory provider

	linkTo atomic.Pointer[linkTargets] // who hears about links during a configuration change (igp_linkdown.go)

	started    time.Time
	cfg        *Config
	mrib       *MainRIB
	bgp        *BGP
	ospf       *OSPF
	ospf6      *OSPF6
	lsProd     lsProducer // distribute link-state (bgp_ls.go)
	ospf6v4    *OSPF6     // the IPv4 address family of OSPFv3 (ospfv3_config.go)
	isis       *ISIS
	dvIGP      dvIGP              // RIP, RIPng, EIGRP (rip_config.go)
	babel      *Babel             // babel.go
	vrfIGPs    map[string]*vrfIGP // IGP instances in VRFs (igp_vrf.go)
	bfd        *BFD
	pims       pimRunning // multicast instances (pim_unit.go)
	pppoe      []*pppoeWorker
	portMap    *pmServer   // NAT: port mapping, under svcMu (portmap_run.go)
	lisp       *lispRunner // router lisp, under svcMu (lisp_run.go)
	pppWake    wakeSet     // wakes the PPPoE default routes on interface events (pppoe_route.go)
	lldp       *LLDP
	tftp       atomic.Pointer[tftpServer]   // services: read-only TFTP server (tftp.go)
	cliHandler atomic.Pointer[http.Handler] // what the API socket serves, for CLI sessions inside the daemon (cli_host.go)
	slaResp    atomic.Pointer[slaRespRun]   // ip sla responder (sla_responder.go)
	webBind    atomic.Pointer[vrfBinder]    // the web UI's sockets (svc_vrf.go)
	rstp       *RSTP
	evpn       *EVPN
	evpnMPLS   *EVPN // the instances over MPLS (evpn_mpls_unit.go)
	gates      *bdGates
	mvpn       *mvpn // multicast VPNs (mvpn_unit.go)
	mvPIMs     mvPIMs
	l2share    l2Share // the dataplane of l2vpn and evpnMPLS (l2vpn_share.go)
	ldp        *LDP
	l2vpn      *L2VPN
	mfwd       *mplsFwd    // the label table and the forwarding backend
	labels     *labelSpace // the one MPLS label space (label_alloc.go)
	sr         *SR         // segment routing (sr.go)
	te         *TE         // traffic engineering (te.go)
	// MPLS without LDP (mpls_bgp.go): the kernel forwards labelled packets,
	// why not, the interfaces BGP's labelled packets arrive on, the VRFs' VPN
	// labels, BGP's label table
	mplsOn       atomic.Bool
	mplsWhy      atomic.Value
	mplsBGPIfs   atomic.Pointer[[]string]
	popMu        sync.Mutex
	vpnPops      map[string]vpnPop
	bgpLabelKick chan struct{}
	bgpLFIBRef   atomic.Pointer[bgpLFIB]
	vpp          atomic.Pointer[vppRuntime] // "dataplane vpp", while VPP runs
	learned      *learnedAddrs              // addresses from leases and prefixes (learned.go)
	vppdp        *vppDP                     // what VPP's interfaces and FIB should hold
	// ICMP time exceeded sent for labelled packets
	ttlReplies atomic.Uint64
	vrfs       *VRFs
	stopFIBMon func()
	stopIfMon  func() // iface_keeper.go
	vrfdp      vrfDataplane
	dhcp6      *dh6Server
	dhcp       *DHCPServer
	ra         *RADaemon
	wan        *WAN
	ha         *haRuntime // multi-WAN and HA (ha.go)
	dns        *DNSServer
	ddns       *DDNSClient // dynamic DNS client (dns_ddns.go)
	dhcpRelay  *dhcpRelay  // DHCP area: helper addresses and DHCPv6 relay destinations
	// services: ip forward-protocol udp (udp_forward.go)
	udpFwd atomic.Pointer[udpForwarder]

	super  *supervisor
	rec    *reconciler
	st     *unitState
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
	live   bool    // the first start is over: a failing change is rolled back
	target *Config // what the current reconciliation is moving to
	// stateMu keeps readers of the units' objects out while a change replaces them;
	// svcMu guards the service pointers that other services' goroutines read.
	stateMu sync.RWMutex
	svcMu   sync.Mutex
	bgpRef  atomic.Pointer[BGP]      // for readers outside stateMu
	srv6    atomic.Pointer[srv6Node] // segment routing over IPv6 (srv6.go)
	// who follows its state (srv6Changed)
	srv6VRFs  atomic.Pointer[VRFs]
	srv6ISIS  atomic.Pointer[ISIS]
	srv6OSPF6 atomic.Pointer[OSPF6]
	srv6EVPN  atomic.Pointer[evSRv6]
	// raIfaces are the interfaces with "ipv6 nd" advertisements (bgp_unnum.go)
	raIfaces atomic.Pointer[[]string]
	cfgPath  string
	reload   chan struct{}
	cfgMu    sync.Mutex // guards cfg once the API is serving (live policy changes swap it)

	rtg routingRuntime // routing area: tracking, VRF RIBs (routing.go)
	sys systemRuntime  // system area: NTP, web logins (system_unit.go)
	qos qosRuntime     // QoS area: applied queues (qos_unit.go)
	// monitoring: SNMP agent, flow export (mon_unit.go)
	mon monRuntime
}

func (r *Router) config() *Config {
	r.cfgMu.Lock()
	defer r.cfgMu.Unlock()
	return r.cfg
}

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "mesh":
			if err := runMeshTool(os.Args[2:], os.Stdin, os.Stdout, time.Now()); err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(1)
			}
			return
		case "show":
			os.Exit(runShow(os.Args[2:]))
		case "anchor": // only a mesh anchor (wg_anchor.go)
			os.Exit(runAnchor(os.Args[2:], os.Stdin, os.Stdout, os.Stderr))
		case "system":
			if err := runSystemTool(os.Args[2:]); err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(1)
			}
			return
		case "cli":
			os.Exit(runCLI(os.Args[2:]))
		case "pppoe-relay": // started by pppoe-server (vpdn_run.go)
			if err := runPPPoERelay(os.Args[2:]); err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(1)
			}
			return
		case "api":
			os.Exit(runAPITool(os.Args[2:], os.Stdin, os.Stdout, os.Stderr))
		}
	}
	cfgPath := flag.String("config", "/etc/bgprouter/config.json", "configuration file")
	debug := flag.Bool("debug", false, "debug logging")
	flag.Parse()
	serve(cfgPath, debug)
}

// serve runs the daemon until it is stopped.
func serve(cfgPath *string, debug *bool) {
	level := slog.LevelInfo
	if *debug {
		level = slog.LevelDebug
	}
	// console, buffer, syslog servers and the persistent file (syslog.go)
	slog.SetDefault(slog.New(logs.handler(level)))
	defer logs.flush(logExitWait)

	rolledBack := false
	var handover *liveHandover
	if !anchorMode.Load() {
		handover = takeLiveHandover() // live_upgrade.go
	}
	if c := handover.liveConfig(); c != nil {
		setPending(c)
	}
	cfgMgr(*cfgPath).checkUnconfirmed() // a confirmed commit on trial when the router stopped
	// strict: the configuration being started was just applied, so a component that
	// fails to start rolls it back. At boot it is retried instead.
	strict := false
	for {
		// A configuration applied from the CLI but not yet saved ("write memory") runs
		// instead of the file; a restart of the daemon goes back to the file.
		cfg := takePending()
		fromPending := cfg != nil
		if cfg == nil {
			var err error
			if cfg, err = loadStartup(*cfgPath); err != nil {
				slog.Error("config", "err", err)
				if anchorMode.Load() {
					logs.exit(exitConfig)
				}
				logs.exit(1)
			}
		}
		if err := admitConfig(cfg); err != nil {
			slog.Error("config", "file", *cfgPath, "err", err)
			logs.exit(exitConfig)
		}
		reload, err := run(cfg, *cfgPath, strict, handover)
		handover = nil // its trial goes on in the next run (liveStarted)
		if err != nil {
			liveNotStarted(err)
		}
		if err != nil && fromPending {
			slog.Error("unsaved configuration failed, going back to the previous one", "err", err)
			revertPending(err)
			time.Sleep(time.Second)
			strict = false // going back to what worked before
			continue
		}
		if err != nil {
			// a configuration saved from the web UI failed to start: go back to the previous one
			if bak := *cfgPath + ".bak"; !rolledBack && fileExists(bak) {
				slog.Error("configuration failed, rolling back to the previous one", "err", err)
				if b, rerr := os.ReadFile(bak); rerr == nil && os.WriteFile(*cfgPath, b, 0o600) == nil {
					os.Remove(bak)
					rolledBack = true
					strict = false
					time.Sleep(time.Second)
					continue
				}
			}
			slog.Error("fatal", "err", err)
			logs.exit(1)
		}
		if !reload {
			return
		}
		rolledBack, strict = false, true
		slog.Info("reloading configuration")
		time.Sleep(500 * time.Millisecond) // let listeners close
	}
}

var (
	pendingMu   sync.Mutex
	pendingCfg  *Config
	fallbackCfg *Config // what ran before pendingCfg; nil means the saved file
	applyError  string  // why the last applied configuration did not start

	restarting atomic.Bool // between a reload request and the next successful start
)

// setPending records the running configuration when it differs from the saved file.
func setPending(c *Config) {
	pendingMu.Lock()
	pendingCfg = c
	if c == nil {
		fallbackCfg = nil
	}
	applyError = ""
	pendingMu.Unlock()
}

// applyPending is setPending for a configuration that needs a restart: it keeps the one
// being replaced, to go back to if the new one does not start.
func applyPending(c *Config) {
	pendingMu.Lock()
	pendingCfg, fallbackCfg = c, pendingCfg
	applyError = ""
	pendingMu.Unlock()
}

// revertPending drops an unsaved configuration that failed to start. A second failure
// falls through to the saved file, so the daemon never retries the same one for ever.
func revertPending(err error) {
	pendingMu.Lock()
	pendingCfg, fallbackCfg = fallbackCfg, nil
	if applyError == "" { // keep the first reason: it is about what the operator typed
		applyError = err.Error()
	}
	pendingMu.Unlock()
}

func lastApplyError() string {
	pendingMu.Lock()
	defer pendingMu.Unlock()
	return applyError
}

// takePending returns the unsaved running configuration for a reload. It stays set, so
// a later reload (a policy change, say) keeps the unsaved state.
func takePending() *Config {
	pendingMu.Lock()
	defer pendingMu.Unlock()
	return pendingCfg
}

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

// run starts the router and blocks until shutdown. reload reports that a full restart
// was requested: the few changes that need one (see needsFullRestart).
func run(cfg *Config, cfgPath string, strict bool, handover *liveHandover) (bool, error) {
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()
	hup := make(chan os.Signal, 1)
	if len(sigHUP) > 0 {
		signal.Notify(hup, sigHUP...)
		defer signal.Stop(hup)
	}
	if handover != nil {
		setLiveTunnels(handover.Tunnels, cfg)
	}
	liveStarting(cfg) // live_upgrade.go
	r, err := startRouter(ctx, cfg, cfgPath, strict)
	if err != nil {
		return false, err
	}
	// cancel first: components must see the end before they are waited for
	defer func() { cancel(); r.stop() }()

	apiHandler := withSystemAPI(r.webHandler(nil), r)
	if r.anchor {
		apiHandler = anchorAPI(apiHandler)
	}
	r.cliHandler.Store(&apiHandler) // commands of CLI sessions inside the daemon (cli_host.go)
	api := &http.Server{Handler: apiHandler, ConnContext: markAPISocketPeer, ReadHeaderTimeout: 10 * time.Second}
	// The local API is what the CLI and health checks use, so it must listen.
	ln, err := listenAPI(cfg.API)
	if err != nil {
		return false, err
	}
	if cfg.apiWasTCP != "" {
		slog.Warn("the local API no longer listens on TCP: the configured address is ignored, use the socket",
			"configured", cfg.apiWasTCP, "socket", cfg.API)
	}
	go func() {
		if err := api.Serve(ln); err != nil && err != http.ErrServerClosed {
			slog.Warn("http server", "err", err)
		}
	}()
	defer func() {
		sctx, scancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer scancel()
		_ = api.Shutdown(sctx)
	}()
	restarting.Store(false)
	cfgMgr(cfgPath).started(r, "boot") // configuration archive (cfgmgmt.go)
	slog.Info("router started", "router_id", cfg.routerID, "api", cfg.API)

	if !r.anchor {
		r.liveStarted()
		go kernelPatches.start(r.liveHealth) // livepatch.go
	}

	reload := false
loop:
	for {
		select {
		case <-ctx.Done():
			break loop
		case <-hup:
			// SIGHUP applies the configuration file, like any other change
			next, err := loadConfig(cfgPath)
			if err != nil {
				slog.Error("reload: configuration not applied", "err", err)
				continue
			}
			if err := admitConfig(next); err != nil {
				slog.Error("reload: configuration not applied", "err", err)
				continue
			}
			if needsFullRestart(r.config(), next) != "" {
				setPending(nil)
				reload = true
				break loop
			}
			if _, err := r.changeConfig(next, nil, changeMeta{Source: "sighup", User: "sighup"}); err != nil {
				slog.Error("reload: configuration not applied", "err", err)
				continue
			}
			setPending(nil)
		case <-r.reload:
			reload = true
			break loop
		case <-livePings:
		case req := <-liveRequests:
			curAlarm.Load().begin() // when this way back hangs, the alarm takes another one
			if err := r.liveSwitch(req); err != nil {
				slog.Error("live upgrade failed", "err", err)
			}
		case err = <-r.super.fatal:
			slog.Error("the new configuration did not start", "err", err)
			break loop
		}
	}
	restarting.Store(reload)
	if reload || err != nil {
		curAlarm.Load().begin()
	} else {
		curAlarm.Load().end() // the router stops: nobody goes back
	}
	if ctx.Err() != nil && !r.anchor {
		kernelPatches.orderly()
	}
	// BGP graceful restart: keep the routes and the helpers' copies (bgp_grrestart.go)
	full := grFullStop(cfg.API)
	if !full {
		r.ipsecHold(r.config()) // protected tunnels stay, closed (ipsec_run.go)
	} else if ipsecGuardsAt.Load() != nil || ipsecGuarded.Load() != nil {
		ipsecGuarded.Store(nil)
		ipsecLiftGuards() // stopped for good soon after a restart
	}
	if c := r.config(); err == nil && (grConfigured(c) || igpGRConfigured(c)) && !full {
		if grConfigured(c) {
			if werr := grWriteMarker(cfg.API); werr != nil {
				slog.Warn("graceful restart: cannot write the marker", "err", werr)
			}
		}
		r.igpGracefulStop(c, cfg.API, false) // grace LSAs (igp_gr.go)
		grKeep(c)
		for _, m := range r.ribs() { // from here on nothing is written any more
			m.flushFIB()
		}
		grExiting.Store(true)
		if grConfigured(c) {
			slog.Info("graceful stop: BGP routes stay in the kernel, sessions close without a NOTIFICATION")
		}
	}
	slog.Info("shutting down")
	return reload, err
}

// startRouter brings up every unit of the configuration.
func startRouter(ctx context.Context, cfg *Config, cfgPath string, strict bool) (*Router, error) {
	// a small anchor writes no route and leaves alone what it finds on its host (wg_anchor.go)
	anchor := anchorMode.Load()
	host := runtime.GOOS == "linux" && !anchor
	// a graceful restart: what the previous process left (bgp_grrestart.go)
	grExiting.Store(false)
	var gr *grRestart
	// before anything looks at a VRF's table: the numbers of the previous process
	vrfNums := cfg.numberVRFs(loadVRFNumbers(cfg.API, cfg))
	if host && *cfg.InstallRoutes && cfg.BGP != nil {
		marker := grTakeMarker(cfg.API)
		_ = os.Remove(grFullStopPath(cfg.API)) // a stop request older than this start
		kept, old, err := grKernelRoutes(grTables(cfg))
		if err != nil {
			slog.Warn("graceful restart: cannot read the kernel routes", "err", err)
		}
		del, closeDel := grKernelDeleter()
		gr = newGRRestart(cfg, marker, kept, func(k grKey) error { return del(k) })
		gr.onDone, gr.old = closeDel, old
		grNote.Store(gr)
	}
	if host && *cfg.InstallRoutes {
		igpGRPrepare(cfg.API, igpKernelRoutes(rtTableMain), igpKernelDeleter) // IGP graceful restart (igp_gr.go)
		liveGRPrepare(cfg, igpKernelRoutes, igpKernelDeleter)                 // in VRFs (igp_live.go)
	}
	vppdp := newVPPDP()
	vppdp.prep = vppPrepDoor
	vppdp.mirrorUp = vppMirrorUp
	var fib FIB
	if *cfg.InstallRoutes && !anchor {
		f, err := newFIB()
		if err != nil {
			slog.Warn("kernel route installation disabled", "err", err)
		} else {
			// the kernel first, then VPP for routes through its ports (vpp_fib.go)
			fib = &vppTeeFIB{inner: newLateFIB(f), dp: vppdp}
		}
	}
	r := &Router{anchor: anchor, gr: gr, vppdp: vppdp, cfg: cfg, mrib: newMainRIB(fib), started: time.Now(), cfgPath: cfgPath, reload: make(chan struct{}, 1),
		super: newSupervisor(strict), st: newUnitState(), mfwd: newMPLSFwd(), labels: newLabelSpace(), gates: newBDGates(),
		bgpLabelKick: make(chan struct{}, 1)}
	r.st.vrfNums = vrfNums
	saveVRFNumbers(cfg.API, vrfNums)
	r.adoptLiveLabels(cfg) // ldp_live.go
	r.mrib.awaitLabels(cfg.MPLS != nil && len(cfg.MPLS.Interfaces) > 0 || cfg.srIGP())
	r.sr = newSR(r.labels, r.mrib, mplsFwdLDP{r.mfwd})
	r.sr.bgpWaits = func() bool { return r.gr.waits() || r.gr.holds() } // bgp_prefixsid.go
	r.te = newTE(r.labels, mplsFwdLDP{r.mfwd})
	r.te.attachRIB(r.mrib)
	r.mrib.SetPolicies(r.sr.policyPaths) // srte.go
	r.mrib.SetPolicies6(r.sr.policy6)    // srv6_policy.go
	vppdp.mirrorAdded = r.vppMirrorAdded
	r.l2share.open1 = func() (l2Dataplane, error) { // VPP next to the kernel (vpp_l2_dp.go)
		k, err := newL2Dataplane()
		if err != nil {
			return nil, err
		}
		return newSplitL2DP(k, vppdp, func() [6]byte { return vppL2BVIMAC(r.config().routerID) }), nil
	}
	r.learned = newLearnedAddrs(vppdp)
	var cancel context.CancelFunc
	// not cancelled by the signal itself: a graceful stop still sends its grace LSAs
	// (igp_gr.go) before r.stop ends the components
	r.ctx, cancel = context.WithCancel(context.WithoutCancel(ctx))
	r.cancel = cancel
	r.mrib.connected = vrfConnectedFilter(cfg)
	r.wg.Add(1)
	go func() { defer r.wg.Done(); r.mrib.runConnected(r.ctx.Done()) }()
	if !anchor {
		cleanLeftovers(cfg)
	}
	r.rec = newReconciler(r.unitList)
	r.rec.check = r.checkStarted
	r.rec.settle = r.flushFIBs
	r.target = cfg
	routerStarting.Store(true) // evpn_mh_config.go
	defer routerStarting.Store(false)
	if _, err := r.rec.apply(nil, canonicalConfig(cfg)); err != nil {
		cancel()
		r.wg.Wait()
		r.mrib.Close()
		r.gr.stop(false)
		return nil, err
	}
	routerStarting.Store(false)
	bootFirst.Store(false)
	r.startLabels(cfg) // sr_rib.go
	r.gr.seal()        // every BGP instance of the startup has joined
	igpGRRelease(cfg)  // kernel routes of an IGP that is no longer configured (igp_gr.go)
	r.live = true
	r.super.setStrict(false)
	if fib != nil && runtime.GOOS == "linux" {
		// the kernel drops routes behind our back: follow it (fibwatch.go)
		r.stopFIBMon = r.super.start(r.ctx, "fib-monitor", r.watchKernel)
	}
	if host {
		r.stopIfMon = r.super.start(r.ctx, "interface-keeper", r.keepIfaces)
	}
	return r, nil
}

// cleanLeftovers removes from the kernel what an earlier process left and cfg does not have.
func cleanLeftovers(cfg *Config) {
	// tunnels an earlier process left behind would stop new ones from being created
	if runtime.GOOS == "linux" && *cfg.InstallRoutes {
		// a fast path an earlier process left attached would forward with its old
		// labels; the mpls-forwarding unit attaches a new one if configured
		mplsAccelCleanup(nil)
	}
	if cfg.Dot1x == nil {
		dot1xCleanupStale() // dot1x_linux.go
	}
	if len(macsecPorts(cfg)) == 0 {
		macsecCleanupStale() // macsec_linux.go
	}
	if cfg.LANGuard == nil {
		guardCleanupStale() // languard_linux.go
	}
	srv6CleanupStale(cfg) // srv6_linux.go
	if cfg.LISP == nil || cfg.LISP.Shutdown {
		lispCleanupStale() // lisp_dp_linux.go
	}
	if len(subPorts(cfg)) == 0 {
		subCleanupStale() // subscriber_linux.go
	}
	noteBoot()          // subscriber_state.go
	tcCleanupStale(cfg) // mirroring, storm control, private VLANs, CDP and UDLD (tcprog_linux.go)
	if runtime.GOOS == "linux" {
		ipsecStartup(cfg) // SAs, tunnels and guard routes of an earlier run (ipsec_run.go)
		gkmStartup(cfg)   // GETVPN (gkm_run.go)
		if err := cleanGRE(execRunner); err != nil {
			slog.Warn("GRE cleanup", "err", err)
		}
		cleanAccessTables(execRunner) // map_run.go
		if !slices.ContainsFunc(cfg.Interfaces, func(ic InterfaceConf) bool { return ic.WireGuard != nil }) && !restarting.Load() {
			if err := cleanWireGuard(execRunner, nil); err != nil {
				slog.Debug("WireGuard cleanup", "err", err)
			}
		}
		if cfg.Firewall == nil {
			if err := syncFirewall(cfg); err != nil {
				slog.Warn("firewall cleanup", "err", err)
			}
		}
	}
}

// flushFIBs waits until the kernel has every route the RIBs gave it (fib_late.go). It takes no
// lock that a change of the configuration holds.
func (r *Router) flushFIBs() {
	r.mrib.flushFIB()
	for _, v := range r.vrfs.list() {
		if v.mrib != nil {
			v.mrib.flushFIB()
		}
	}
}

func (r *Router) stop() {
	r.leaveSegments() // while BGP still tells which other routers have them
	if r.bgp != nil {
		r.bgp.Shutdown()
	}
	r.target = nil
	if r.stopIfMon != nil {
		r.stopIfMon()
	}
	if r.stopFIBMon != nil {
		r.stopFIBMon()
	}
	r.rec.close()
	r.cancel()
	r.wg.Wait()
	r.mrib.Close()
	r.gr.stop(!grExiting.Load())
}

// checkStarted gives components started by a change a moment to fail (a port in use,
// say), so that the change is rolled back instead of left half working.
func (r *Router) checkStarted(started []string) error {
	if !r.live || len(started) == 0 {
		return nil
	}
	time.Sleep(300 * time.Millisecond)
	for _, c := range r.super.Status() {
		if c.State == compRetrying && time.Since(c.Since) < 2*time.Second {
			return fmt.Errorf("%s did not start: %s", c.Name, c.LastError)
		}
	}
	return nil
}

// needsFullRestart names the only settings a running router cannot change.
func needsFullRestart(old, new *Config) string {
	switch {
	case old.API != new.API:
		return "the local API socket changed"
	case *old.InstallRoutes != *new.InstallRoutes:
		return "install_routes changed"
	}
	return ""
}

// applyResult is what a configuration change did.
type applyResult struct {
	Changes []unitChange `json:"changes"`
}

// applyConfig moves the running router to cfg, touching only what changed. On an error
// the router is back on the configuration it had.
func (r *Router) applyConfig(cfg *Config) (applyResult, error) {
	r.stateMu.Lock()
	defer r.stateMu.Unlock()
	old := r.config()
	// compare both as their IOS text reads back, so that a default spelled out in one
	// of them is not mistaken for a change
	vrfNums := r.numberVRFs(cfg)
	was, now := canonicalConfig(old), canonicalConfig(cfg)
	r.target = now
	r.mrib.SetConnected(vrfConnectedFilter(now))
	var changes []unitChange
	var err error
	if r.rec != nil { // a Router without units (the API and CLI tests) only takes the configuration
		changes, err = r.rec.apply(was, now)
	}
	if err != nil {
		r.target = was
		r.mrib.SetConnected(vrfConnectedFilter(was))
		return applyResult{changes}, err
	}
	if r.st != nil {
		r.st.vrfNums = vrfNums
		saveVRFNumbers(cfg.API, vrfNums)
	}
	r.cfgMu.Lock()
	r.cfg = cfg
	r.cfgMu.Unlock()
	r.noteLinkTargets() // igp_linkdown.go
	return applyResult{changes}, nil
}

// planConfig reports what applyConfig would do.
func (r *Router) planConfig(cfg *Config) []unitChange {
	r.stateMu.Lock()
	defer r.stateMu.Unlock()
	if why := needsFullRestart(r.config(), cfg); why != "" {
		return []unitChange{{Unit: "router", Action: "restart", Class: classFull, Reason: why}}
	}
	if r.rec == nil {
		return nil
	}
	r.numberVRFs(cfg)
	return r.rec.plan(canonicalConfig(cfg))
}

func (r *Router) apiHandler() http.Handler {
	mux := newAPIMux()
	js := func(w http.ResponseWriter, v any) {
		w.Header().Set("Content-Type", "application/json")
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		_ = enc.Encode(v)
	}
	// ?vrf=NAME selects a VRF's RIB / BGP instance ("" or "default": the global one)
	ribFor := func(w http.ResponseWriter, req *http.Request) *MainRIB {
		name := req.URL.Query().Get("vrf")
		if name == "" || name == "default" {
			return r.mrib
		}
		v, err := r.vrfs.get(name)
		if err != nil {
			http.Error(w, err.Error(), 404)
			return nil
		}
		return v.mrib
	}
	bgpFor := func(w http.ResponseWriter, req *http.Request) *BGP {
		b := r.bgp
		if name := req.URL.Query().Get("vrf"); name != "" && name != "default" {
			v, err := r.vrfs.get(name)
			if err != nil {
				http.Error(w, err.Error(), 404)
				return nil
			}
			b = v.bgp
		}
		if b == nil {
			http.Error(w, "bgp not configured", 404)
		}
		return b
	}
	mux.HandleFunc("/api/routes", func(w http.ResponseWriter, req *http.Request) {
		m := ribFor(w, req)
		if m == nil {
			return
		}
		ifname := ifaceNamer(m)
		var out []routeView
		for _, rt := range m.Selected() {
			nameAlt(&rt)
			out = append(out, routeView{Route: rt, Iface: ifname(rt)})
		}
		js(w, out)
	})
	mux.HandleFunc("/api/rib", func(w http.ResponseWriter, req *http.Request) {
		m := ribFor(w, req)
		if m == nil {
			return
		}
		ifname := ifaceNamer(m)
		all := m.All()
		for i := range all {
			nameAlt(&all[i].Route)
			all[i].Iface = ifname(all[i].Route)
			if b := all[i].Backup; b != nil {
				all[i].BackupIface = ifname(*b)
			}
		}
		js(w, all)
	})
	mux.HandleFunc("/api/processes", func(w http.ResponseWriter, _ *http.Request) {
		out := processStatus{Components: []componentStatus{}, RecoveredPanics: recoveredPanics.Load(), Goroutines: runtime.NumGoroutine()}
		out.OpenFDs, out.RSSBytes = selfResources()
		if r.super != nil {
			out.Components = r.super.Status()
		}
		js(w, out)
	})
	mux.HandleFunc("GET /api/system", func(w http.ResponseWriter, _ *http.Request) {
		host, _ := os.Hostname()
		if r.config().Hostname != "" {
			host = r.config().Hostname
		}
		var protos []string
		var asn uint32
		if r.bgp != nil {
			protos = append(protos, "bgp")
			asn = r.config().BGP.ASN
		}
		if r.ospf != nil {
			protos = append(protos, "ospf")
		}
		if r.ospf6 != nil || r.ospf6v4 != nil {
			protos = append(protos, "ospf6")
		}
		if r.isis != nil {
			protos = append(protos, "isis")
		}
		protos = append(protos, r.dvIGP.protocols()...) // rip_status.go
		if r.babel != nil {
			protos = append(protos, "babel")
		}
		if r.evpn != nil {
			protos = append(protos, "evpn")
		}
		if r.ldp != nil {
			protos = append(protos, "ldp")
		}
		if r.pims.any() {
			protos = append(protos, "pim")
		}
		js(w, map[string]any{"Hostname": host, "RouterID": r.config().routerID.String(), "Version": version,
			"GoVersion": runtime.Version(), "Uptime": time.Since(r.started).Round(time.Second).String(),
			"Protocols": protos, "ASN": asn, "hostname": host, "interface_naming": r.config().InterfaceNaming,
			"reloading": restarting.Load(), "config_error": lastApplyError(), "degraded": r.degraded(),
			"config_boot": cfgMgr(r.cfgPath).bootInfo(),
			// the same in snake_case, as every other endpoint spells its keys (the capitalised ones stay for old clients)
			"router_id": r.config().routerID.String(), "version": version, "go_version": runtime.Version(),
			"uptime": time.Since(r.started).Round(time.Second).String(), "protocols": protos, "asn": asn})
	})
	mux.HandleFunc("/api/config", func(w http.ResponseWriter, _ *http.Request) {
		js(w, redactedConfig(r.config())) // every secret hidden (cfgmgmt_redact.go)
	})
	mux.HandleFunc("/api/logs", func(w http.ResponseWriter, req *http.Request) {
		n, _ := strconv.Atoi(req.URL.Query().Get("n"))
		js(w, logBuffer.Last(n))
	})
	mux.HandleFunc("/api/interfaces", func(w http.ResponseWriter, _ *http.Request) {
		out, err := r.interfaceViews()
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		js(w, out)
	})
	mux.HandleFunc("/api/bgp/clear", func(w http.ResponseWriter, req *http.Request) {
		if req.Method != http.MethodPost {
			http.Error(w, "POST only", 400)
			return
		}
		b := bgpFor(w, req)
		if b == nil {
			return
		}
		target := req.URL.Query().Get("neighbor")
		var err error
		switch mode := req.URL.Query().Get("mode"); mode {
		case "":
			err = b.Clear(target)
		case "soft", "in", "out":
			err = b.ClearSoft(target, mode != "out", mode != "in")
		case "slow":
			err = b.ClearSlow(target) // bgp_slowpeer.go
		case "prefix-filter":
			err = b.ClearPrefixFilter(target) // bgp_orf.go
		default:
			err = fmt.Errorf("mode must be soft, in, out, slow or prefix-filter")
		}
		if err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		js(w, "ok")
	})
	mux.HandleFunc("/api/bgp/neighbors", func(w http.ResponseWriter, req *http.Request) {
		if b := bgpFor(w, req); b != nil {
			js(w, b.NeighborStatus())
		}
	})
	adjRIB := func(in bool) http.HandlerFunc {
		return func(w http.ResponseWriter, req *http.Request) {
			b := bgpFor(w, req)
			if b == nil {
				return
			}
			f := b.AdjRIBOut
			if in {
				f = b.AdjRIBIn
			}
			out, err := f(req.URL.Query().Get("neighbor"))
			if err != nil {
				http.Error(w, err.Error(), 400)
				return
			}
			js(w, out)
		}
	}
	mux.HandleFunc("/api/bgp/received", adjRIB(true))
	mux.HandleFunc("/api/bgp/advertised", adjRIB(false))
	mux.HandleFunc("/api/bgp/dampened", func(w http.ResponseWriter, req *http.Request) {
		if b := bgpFor(w, req); b != nil {
			st := b.DampeningStatus()
			if st == nil {
				st = []DampenedPath{}
			}
			js(w, st)
		}
	})
	mux.HandleFunc("/api/bgp/rib", func(w http.ResponseWriter, req *http.Request) {
		if b := bgpFor(w, req); b != nil {
			js(w, b.RIBStatus())
		}
	})
	mux.HandleFunc("/api/bgp/rib/filtered", func(w http.ResponseWriter, req *http.Request) { // bgp_filterlist.go
		if b := bgpFor(w, req); b != nil {
			st, err := b.ribFiltered(req.URL.Query())
			if err != nil {
				http.Error(w, err.Error(), 400)
				return
			}
			js(w, st)
		}
	})
	registerLinkStateAPI(mux, r, js)                                                 // bgp_ls_show.go
	registerORFAPI(mux, bgpFor, js)                                                  // bgp_orf.go
	registerASPAAPI(mux, bgpFor, js)                                                 // aspa.go
	mux.HandleFunc("/api/bgp/rpki", func(w http.ResponseWriter, req *http.Request) { // bgp_rpki_multi.go
		if b := bgpFor(w, req); b != nil {
			js(w, b.RPKIStatus())
		}
	})
	mux.HandleFunc("/api/vrfs", func(w http.ResponseWriter, _ *http.Request) {
		if r.vrfs == nil {
			js(w, []VRFStatus{})
			return
		}
		js(w, r.vrfs.Status(r.config().Interfaces))
	})
	mux.HandleFunc("/api/ospf", func(w http.ResponseWriter, req *http.Request) {
		p, vrf := igpFor(r, req, r.ospf, func(h *vrfIGP) *OSPF { return h.ospf }) // ?vrf= (igp_vrf.go)
		if p == nil {
			http.Error(w, igpNotConfigured("ospf", vrf), 404)
			return
		}
		js(w, p.Status())
	})
	r.registerOSPFShowAPI(mux) // ospf_show.go
	r.registerFRRAPI(mux)      // igp_frr_show.go
	r.registerWireGuard(mux)
	r.registerTunnels(mux)   // tunnels area: tunnel interfaces, TCP MSS clamping (cli_tunnel.go)
	r.registerNHRP(mux)      // tunnels area: NHRP / DMVPN (nhrp_run.go)
	r.registerSystemAPI(mux) // system area: clock, NTP, logging, resources, reload schedule (system_unit.go)
	registerMACsecAPI(mux)   // macsec.go
	registerSubscriberAPI(mux)
	registerDot1xAPI(mux) // layer 2: port access control (dot1x_unit.go)
	registerSupplicantAPI(mux)
	registerLANGuardAPI(mux) // layer 2: DHCP snooping, ARP inspection, IPv6 first hop security (languard.go)
	registerPortSecAPI(mux)  // layer 2: port security (portsec.go)
	registerErrDisableAPI(mux)
	registerStormAPI(mux)
	registerSnapAPI(mux)
	registerCFMAPI(mux) // Ethernet OAM (cfm_run.go)
	registerLinkOAMAPI(mux)
	registerERPSAPI(mux)
	registerPVLANAPI(mux)
	registerMonitorAPI(mux)        // layer 2: port mirroring (span.go)
	r.registerPTPAPI(mux)          // ptp_unit.go
	registerSFlowAPI(mux)          // monitoring: sFlow agent (sflow_unit.go)
	registerNBARAPI(mux, r.config) // monitoring: application recognition (nbar_unit.go)
	registerUTDAPI(mux, r.config)  // intrusion detection (utd_unit.go)
	registerEEMAPI(mux)            // monitoring: event manager applets (eem_unit.go)
	registerCallHomeAPI(mux)       // monitoring: alerts by webhook and e-mail (callhome_unit.go)
	registerHistoryAPI(mux)        // monitoring: history graphs (history_unit.go)
	r.registerTelemetryAPI(mux)    // management: RESTCONF and telemetry status (telemetry_unit.go)
	r.registerQoSAPI(mux)          // QoS area: policy-maps and their counters (cli_qos.go)
	// monitoring: snmp, flow, metrics (mon_unit.go)
	r.registerMonitoringAPI(mux)
	// protocols area: key chains (keychain.go)
	registerKeyChainAPI(mux, js)
	r.registerSRv6API(mux)      // segment routing over IPv6 (cli_srv6.go)
	r.registerPKIAPI(mux)       // PKI (pki_api.go)
	r.registerCryptoMapAPI(mux) // crypto maps (cmap_run.go)
	r.registerIPsecAPI(mux)     // IPsec: SAs and "clear crypto" (ipsec_run.go)
	r.registerGKMAPI(mux)       // GETVPN (gkm_run.go)
	r.registerPPPServerAPI(mux) // PPPoE server sessions (pppoe_server.go)
	r.registerVPDNAPI(mux)      // L2TP version 2 (vpdn_run.go)
	r.registerPPPAPI(mux)       // ppp_aaa_unit.go
	mux.HandleFunc("/api/wgmesh/paths", func(w http.ResponseWriter, _ *http.Request) {
		var result wgPaths
		if m := r.mesh(); m != nil {
			result = m.status()
		}
		js(w, result)
	})
	mux.HandleFunc("/api/wgmesh/sites", func(w http.ResponseWriter, _ *http.Request) {
		var result wgSites
		if m := r.mesh(); m != nil {
			result = m.sites(time.Now())
		}
		js(w, result)
	})
	r.registerMeshAPI(mux, js) // wgmesh_enroll_mesh.go
	r.registerMAP(mux, js)
	mux.HandleFunc("/api/nat64", func(w http.ResponseWriter, _ *http.Request) { js(w, nat64Status()) })
	// DNS area (dns_unit.go)
	mux.HandleFunc("/api/dns/cache", r.handleDNSCache)
	mux.HandleFunc("/api/dns/cache/clear", r.handleDNSCacheClear)
	mux.HandleFunc("/api/dns/hosts", r.handleDNSHosts)
	mux.HandleFunc("/api/ddns", r.handleDDNS)
	r.dnsBlockAPI(mux)                                                                               // blocklists and filters (dns_block.go)
	mux.HandleFunc("/api/dns/dnssec", r.handleDNSSEC)                                                // dns_dnssec_api.go
	mux.Handle("/api/dns/dnssec/test", unlockedAPI{localOnly(http.HandlerFunc(r.handleDNSSECTest))}) // local socket only: it sends queries, and waits for the answers
	// NAT and connection tracking (nat_api.go)
	mux.HandleFunc("/api/nat/translations", r.apiNATTranslations)
	mux.HandleFunc("/api/nat/statistics", r.apiNATStatistics)
	mux.HandleFunc("/api/nat/statistics/clear", r.apiNATStatsClear)
	mux.HandleFunc("/api/nat/clear", r.apiNATClear)
	mux.HandleFunc("/api/nat/cgn", r.apiCGN) // carrier-grade NAT (cli_cgnat.go)
	mux.HandleFunc("/api/nat/port-blocks", r.apiCGNBlocks)
	mux.HandleFunc("/api/conntrack", r.apiConntrack)
	mux.HandleFunc("/api/conntrack/statistics", r.apiConntrackStats)
	mux.HandleFunc("/api/conntrack/clear", r.apiConntrackClear)
	mux.HandleFunc("/api/pppoe", func(w http.ResponseWriter, _ *http.Request) { js(w, pppoeStatus(r.pppoe)) })
	mux.HandleFunc("/api/lldp", func(w http.ResponseWriter, _ *http.Request) {
		if r.lldp == nil {
			js(w, LLDPStatus{})
			return
		}
		js(w, r.lldp.Status())
	})
	mux.HandleFunc("/api/l2", func(w http.ResponseWriter, _ *http.Request) {
		st := collectL2(r.config(), realL2Source())
		if s := r.rstp; s != nil {
			if rs := s.Status(); rs != nil {
				overlayRSTP(&st, rs)
			} else {
				overlaySTP(&st, s.STP())
			}
		}
		js(w, st)
	})
	r.registerSTPAPI(mux) // spanning tree of every mode (cli_stp.go)
	mux.HandleFunc("/api/http-server", func(w http.ResponseWriter, _ *http.Request) { js(w, r.httpServerStatus()) })
	mux.HandleFunc("/api/ssh", func(w http.ResponseWriter, _ *http.Request) {
		c := r.config().SSH
		st := sshStatus(c, sshRunning())
		st.Listeners = sshListenState(c, st.Running, vrfDeviceNames, vrfDeviceIndex, svcCanBind)
		js(w, st)
	})
	r.registerPIMAPI(mux)  // multicast (pim_unit.go)
	r.registerMSDPAPI(mux) // multicast (pim_unit.go)
	mux.HandleFunc("/api/dataplane", r.handleVPP)
	r.registerSRAPI(mux) // segment routing (sr_unit.go)
	r.registerTEAPI(mux) // traffic engineering (te_unit.go)
	mux.HandleFunc("/api/mpls/forwarding", func(w http.ResponseWriter, req *http.Request) {
		if !r.mplsConfigured() {
			http.Error(w, "mpls not configured", 404)
			return
		}
		js(w, r.mfwd.Status(req.URL.Query().Get("labels") != ""))
	})
	mux.HandleFunc("/api/mpls", func(w http.ResponseWriter, req *http.Request) {
		if !r.mplsConfigured() {
			http.Error(w, "mpls not configured", 404)
			return
		}
		st := r.mplsStatus()
		if p, err := netip.ParsePrefix(req.URL.Query().Get("prefix")); err == nil && r.ldp != nil { // ldp_label.go
			x := r.ldp.explain(p)
			st.Explain = &x
		}
		names := map[int]string{}
		for i := range st.Forwarding {
			for j := range st.Forwarding[i].Paths {
				p := &st.Forwarding[i].Paths[j]
				if names[p.Ifindex] == "" && p.Ifindex != 0 {
					if ifc, err := net.InterfaceByIndex(p.Ifindex); err == nil {
						names[p.Ifindex] = ifc.Name
					}
				}
				p.Iface = names[p.Ifindex]
			}
		}
		js(w, st)
	})
	mux.HandleFunc("/api/bfd", func(w http.ResponseWriter, _ *http.Request) {
		if r.bfd == nil {
			http.Error(w, "bfd not configured", 404)
			return
		}
		js(w, r.bfd.Status())
	})
	mux.HandleFunc("/api/ospf6", func(w http.ResponseWriter, req *http.Request) {
		p, vrf := igpFor(r, req, r.ospf6, func(h *vrfIGP) *OSPF6 { return h.ospf6 }) // ?vrf= (igp_vrf.go)
		if p == nil {
			http.Error(w, igpNotConfigured("ospf6", vrf), 404)
			return
		}
		js(w, p.Status())
	})
	mux.HandleFunc("/api/dhcp6/leases", func(w http.ResponseWriter, _ *http.Request) {
		if r.dhcp6 == nil {
			js(w, []dh6Binding{})
			return
		}
		js(w, r.dhcp6.bindings())
	})
	r.ospfv3API(mux)      // router ospfv3: every instance, clear (cli_ospfv3.go)
	r.dhcpAPI(mux)        // DHCP area: leases, pools, conflicts, statistics, relay, clear
	r.fwAPI(mux, js)      // firewall (fw_api.go)
	r.lispAPI(mux, js)    // router lisp (lisp_run.go)
	r.portMapAPI(mux, js) // NAT: ip nat port-mapping (portmap_run.go)
	r.tftpAPI(mux, js)    // services: tftp-server (tftp.go)
	// services: sysctl (sysctl.go), ip forward-protocol (udp_forward.go)
	r.sysctlAPI(mux, js)
	r.udpForwardAPI(mux, js)
	mux.HandleFunc("/api/firewall", func(w http.ResponseWriter, _ *http.Request) {
		if r.config().Firewall == nil {
			http.Error(w, "firewall not configured", 404)
			return
		}
		out, err := firewallStatus()
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		js(w, out)
	})
	mux.HandleFunc("/api/firewall/acceleration", func(w http.ResponseWriter, req *http.Request) {
		js(w, fwAccel.status(req.URL.Query().Get("disasm") != ""))
	})
	mux.HandleFunc("/api/firewall/acceleration/flows", func(w http.ResponseWriter, _ *http.Request) {
		flows, err := ctFlowsFn()
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		if flows == nil {
			flows = []FlowEntry{}
		}
		js(w, flows)
	})
	mux.HandleFunc("/api/evpn/es", func(w http.ResponseWriter, _ *http.Request) {
		st, ok := r.mhStatus()
		if !ok {
			http.Error(w, "evpn not configured", 404)
			return
		}
		js(w, st)
	})
	r.registerEVPNMPLSAPI(mux)
	r.registerMultisiteAPI(mux)
	r.registerMVPNAPI(mux)
	r.registerEVPNMcastAPI(mux)
	mux.HandleFunc("GET /api/evpn/irb", func(w http.ResponseWriter, _ *http.Request) {
		if r.evpn == nil {
			http.Error(w, "evpn not configured", 404)
			return
		}
		js(w, r.evpn.IRBStatus())
	})
	mux.HandleFunc("POST /api/evpn/duplicates/clear", func(w http.ResponseWriter, q *http.Request) {
		if r.evpn == nil {
			http.Error(w, "evpn not configured", 404)
			return
		}
		vni, err := strconv.ParseUint(orStr(q.URL.Query().Get("vni"), "0"), 10, 24)
		if err != nil {
			http.Error(w, "bad vni", 400)
			return
		}
		js(w, map[string]int{"cleared": r.evpn.ClearDuplicates(uint32(vni), q.URL.Query().Get("address"))})
	})
	mux.HandleFunc("/api/evpn", func(w http.ResponseWriter, _ *http.Request) {
		if r.evpn == nil {
			http.Error(w, "evpn not configured", 404)
			return
		}
		js(w, r.evpn.Status())
	})
	mux.HandleFunc("/api/l2vpn", func(w http.ResponseWriter, q *http.Request) {
		l := r.l2vpn
		if l == nil {
			http.Error(w, "l2vpn not configured", 404)
			return
		}
		js(w, l.Status(q.URL.Query().Get("macs") != ""))
	})
	r.routingAPI(mux, js) // routing area: ip sla, track (routing.go)
	r.l2tpAPI(mux)        // cli_l2tp.go
	r.l2coreAPI(mux, js)  // l2vpn_xdp.go
	r.haAPI(mux, js)      // multi-WAN and HA: /api/multi-wan, /api/vrrp (ha.go)
	r.ifaceAPI(mux, js)   // interfaces area: counters, ARP/ND tables (iface_api.go)
	r.diagAPI(mux, js)    // diagnostics: ping, traceroute, capture, debug, tech-support (diag_api.go)
	mux.HandleFunc("/api/isis", func(w http.ResponseWriter, req *http.Request) {
		p, vrf := igpFor(r, req, r.isis, func(h *vrfIGP) *ISIS { return h.isis }) // ?vrf= (igp_vrf.go)
		if p == nil {
			http.Error(w, igpNotConfigured("isis", vrf), 404)
			return
		}
		js(w, p.Status())
	})
	r.ripAPI(mux, js)      // rip_status.go
	r.eigrpAPI(mux, js)    // eigrp_status.go
	r.babelAPI(mux, js)    // babel_status.go
	r.registerISISAPI(mux) // isis_opts.go
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		// a long-running request (ping, traceroute, tech-support) holds no lock: a
		// configuration change would wait for it, and every request behind that
		// change too, since a waiting writer keeps new readers out (diag_api.go)
		if h, _ := mux.Handler(req); isUnlockedAPI(h) {
			mux.ServeHTTP(w, req)
			return
		}
		r.serveLocked(w, req, mux.ServeHTTP)
	})
}

type processStatus struct {
	Components      []componentStatus `json:"components"`
	RecoveredPanics uint64            `json:"recovered_panics"`
	Goroutines      int               `json:"goroutines"`
	OpenFDs         int               `json:"open_fds,omitempty"`  // QA: the daemon's open descriptors (Linux)
	RSSBytes        uint64            `json:"rss_bytes,omitempty"` // QA: resident set size (Linux)
}

func (r *Router) degraded() []string {
	if r.super == nil {
		return []string{}
	}
	return r.super.degraded()
}

// runShow is a minimal non-interactive client for the API (the Cisco-style CLI comes later).
func runShow(args []string) int {
	api := apiAddress()
	paths := map[string]string{
		"routes": "/api/routes", "bgp": "/api/bgp/neighbors", "bgp-rib": "/api/bgp/rib",
		"ospf": "/api/ospf", "ospf6": "/api/ospf6", "isis": "/api/isis",
	}
	if len(args) == 0 || paths[args[0]] == "" {
		fmt.Fprintln(os.Stderr, "usage: bgprouter show routes|bgp|bgp-rib|ospf|isis")
		return 2
	}
	cl, base := apiClient(api, 10*time.Second)
	resp, err := cl.Get(base + paths[args[0]])
	if err != nil {
		fmt.Fprintln(os.Stderr, apiUnreachable(api, err))
		return 1
	}
	defer resp.Body.Close()
	var v any
	if err := json.NewDecoder(resp.Body).Decode(&v); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	out, _ := json.MarshalIndent(v, "", "  ")
	fmt.Println(string(out))
	return 0
}

// ifaceNamer returns a function naming the outgoing interface of a route
// (by ifindex, or by the connected subnet containing the next hop).
// nameAlt fills in the interface names of the extra ECMP paths of a copy of a route.
func nameAlt(rt *Route) {
	if len(rt.Alt) == 0 {
		return
	}
	rt.Alt = slices.Clone(rt.Alt)
	for i := range rt.Alt {
		if ifc, err := net.InterfaceByIndex(rt.Alt[i].Ifindex); err == nil {
			rt.Alt[i].Iface = ifc.Name
		}
	}
}

// ifaceNamer gives the interface of a route of m; one without an interface leaves through
// that of its next hop's subnet.
func ifaceNamer(m *MainRIB) func(Route) string {
	names := map[int]string{}
	if ifs, err := net.Interfaces(); err == nil {
		for _, i := range ifs {
			names[i.Index] = i.Name
		}
	}
	m.mu.Lock()
	keep := m.connected
	m.mu.Unlock()
	conn := connectedPrefixes(keep)
	return func(rt Route) string {
		idx := rt.Ifindex
		if idx == 0 && rt.NextHop.IsValid() {
			best := -1
			for p, i := range conn {
				if p.Contains(rt.NextHop) && p.Bits() > best {
					idx, best = i, p.Bits()
				}
			}
		}
		return names[idx]
	}
}
