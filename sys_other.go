//go:build !linux

package main

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os/exec"
	"sync/atomic"
	"syscall"
	"time"
)

// live upgrade (live_upgrade_linux.go)
func liveSelf() string                                        { return "" }
func liveFDOf(*net.TCPConn) (int, error)                      { return -1, errNotLinux }
func liveConnOf(int) (*net.TCPConn, error)                    { return nil, errNotLinux }
func liveExec(string, []string, []string, map[int]bool) error { return errNotLinux }
func detach(*exec.Cmd)                                        {}
func liveCloseFD(int)                                         {}
func liveCloseOnExec(int)                                     {}
func liveAdoptChildren(map[int]bool)                          {}

func openMNRaw(string, uint32) (*mnRaw, error) { return nil, errNotLinux }

func openMDNS(mdnsLink) (*net.UDPConn, error) { return nil, errNotLinux }

func startPPPoE(context.Context, []PPPoEConfig) ([]*pppoeWorker, func(), error) {
	return nil, nil, errNotLinux
}
func pppPDDiscard(netip.Prefix, bool, string) error        { return errNotLinux }
func listenDHCP6Server(*ifaceInfo) (net.PacketConn, error) { return nil, errNotLinux }
func claimRoute(*Route, uint32) bool                       { return true }
func kernelPPPoE() string                                  { return "" }
func openEIGRPSocket(*dvIface, bool) (eigrpConn, error)    { return nil, errNotLinux }
func openRIPSocket(*dvIface, bool) (ripConn, error)        { return nil, errNotLinux }
func killPPPD(int) error                                   { return errNotLinux } // pppoe_server.go

func openBabelSocket(*babelLink) (babelConn, error) { return nil, errNotLinux } // babel_linux.go
// ppp_aaa_linux.go
type noPPP struct{}

func newPPPKernel() pppKernel                             { return noPPP{} }
func (noPPP) Listen() (net.PacketConn, error)             { return nil, errNotLinux }
func (noPPP) PID(string) int                              { return 0 }
func (noPPP) Alive(int) bool                              { return false }
func (noPPP) Hangup(int) error                            { return errNotLinux }
func (noPPP) Index(string) int                            { return 0 }
func (noPPP) LowerMTU(string, int) error                  { return errNotLinux }
func (noPPP) Counters(string) (in, out espUsage, ok bool) { return }

// vpdn_linux.go: without a kernel for it, no vpdn-group runs
type noVPDN struct{}

func newVPDNKernel() vpdnKernel { return noVPDN{} }
func (noVPDN) Listen(string, func(l2tp2Path, []byte), func(error)) (vpdnListener, error) {
	return nil, errNotLinux
}
func (noVPDN) Source(string, netip.Addr) (netip.Addr, error) { return netip.Addr{}, errNotLinux }
func (noVPDN) Tunnel(l2tp2TunInfo, func(l2tp2Path, []byte)) (vpdnTunnel, error) {
	return nil, errNotLinux
}
func (noVPDN) Prepare(PPPoEConfig, string) (string, error) { return "", errNotLinux }
func (noVPDN) IPv6(context.Context, PPPoEConfig)           {}
func pppPeers() map[int]netip.Addr                         { return nil }

// ipsec_linux.go
func newIPsecKernel() (ipsecKernel, func(), error)                     { return nil, nil, errNotLinux }
func listenIPsec(netip.AddrPort, string, bool) (net.PacketConn, error) { return nil, errNotLinux }
func ipsecGuardRoutes(map[int]bool) ([]ipsecGuard, error)              { return nil, errNotLinux }
func ipsecGuardsLeft() ([]ipsecGuard, error)                           { return nil, errNotLinux }
func ipsecSetShield(ipsecShield, bool) error                           { return errNotLinux }
func ipsecSetGuards([]ipsecGuard, bool) error                          { return errNotLinux }
func ipsecAcquires(context.Context, func(uint32, cmapPkt)) error       { return errNotLinux }
func cleanXFRM() (int, error)                                          { return 0, errNotLinux }
func cleanXFRMBut(*xfrmKept) (int, error)                              { return 0, errNotLinux }
func liveUDPFDOf(net.PacketConn) (int, error)                          { return -1, errNotLinux }
func liveUDPOf(int, bool, string) (net.PacketConn, error)              { return nil, errNotLinux }
func xfrmInUse() bool                                                  { return false }

var errNotLinux = errors.New("only supported on Linux")

func dialBFDEcho(peer, local netip.Addr, iface string) (bfdEchoer, error) { return nil, errNotLinux }

func newFIB() (FIB, error) { return nil, errNotLinux }

func readKernelEvents(context.Context, chan<- kernelEvent) error { return errNotLinux }

func openOSPFSocket(ifc *ifaceInfo) (pktConn, error) { return nil, errNotLinux }

func openShamSocket(string, shamKey, func() int, func(int) bool) (pktConn, error) {
	return nil, errNotLinux
}

func openISISSocket(ifc *ifaceInfo) (frameConn, error) { return nil, errNotLinux }

func newEVPNDataplane() (evpnDataplane, error)  { return nil, errNotLinux }
func newWGKernel() (wgDataplane, error)         { return nil, errNotLinux }
func newWGKernelAs(string) (wgDataplane, error) { return nil, errNotLinux }
func wgFenceMark() (string, error)              { return "", errNotLinux }

func listenUDPDevice(ifname string, port int) (net.PacketConn, error) { return nil, errNotLinux }
func listenDHCPClient4(string) (net.PacketConn, error)                { return nil, errNotLinux }

func listenDHCPConn(bool, string, int) (dhcpConn, error) { return nil, errNotLinux }

func openICMPv6Socket(ifc *ifaceInfo) (icmp6Conn, error) { return nil, errNotLinux }
func openNDSocket(string, int) (ndConn, error)           { return nil, errNotLinux }

var _ = net.HardwareAddr(nil)
var _ = netip.Addr{}

func addrReplace(string, netip.Prefix, uint32, uint32) error { return errNotLinux }

func addrDelete(string, netip.Prefix) error { return errNotLinux }

func localRoutesDelete(int, []netip.Prefix, []uint32) error { return nil }

func listenUDP6Device(string, int) (net.PacketConn, error) { return nil, errNotLinux }

// listenSvcUDP: without VRFs a plain socket answers from the right address often enough
// for development.
func listenSvcUDP(at netip.AddrPort, _ string, _ bool) (net.PacketConn, error) {
	if at.Addr().Is6() {
		return net.ListenPacket("udp6", at.String())
	}
	return net.ListenPacket("udp4", at.String())
}

func openSSDP(string, int, bool) (net.PacketConn, error) { return nil, errNotLinux }

func reusePort(string) func(network, address string, c syscall.RawConn) error { return nil }

func bindToDevice(string) func(network, address string, c syscall.RawConn) error { return nil }

func nftSetApply([]nftSetOp) error { return errNotLinux }

// cgnat_linux.go
func runCGNEvents(context.Context, *cgnEngine) error { return errNotLinux }
func (cgnKernel) asking(string) ([]uint32, error)    { return nil, errNotLinux }

func newTableFIB(uint32) (FIB, error) { return nil, errNotLinux }

func mplsAvailable() bool { return false }

func newMPLSDataplane() (mplsDataplane, error) { return nil, errNotLinux }

func newLDPNet() ldpNet { return nil }

func mplsKernelLabels(SRBlock) ([]uint32, error) { return nil, errNotLinux }

func startTTLResponder(func(string) bool, netip.Addr, func(uint32) (lfibEntry, bool), map[uint32]string, *atomic.Uint64) (func(), error) {
	return nil, errNotLinux
}

func mplsPopToVRF(uint32, int, bool) error { return errNotLinux }

func newMPLSAccel(*mplsAccelPlan) (mplsAccel, error) {
	return nil, errors.New("the eBPF MPLS fast path needs Linux")
}
func mplsAccelCleanup(map[string]bool) {}

func newVRFDataplane() (vrfDataplane, error)          { return nil, errNotLinux }
func openOSPF6Socket(ifc *ifaceInfo) (pktConn, error) { return nil, errNotLinux }

func bfdListenControl(network, address string, c syscall.RawConn) error        { return nil }
func bfdTTL([]byte) int                                                        { return -1 }
func bfdArrivedAt([]byte) bfdTo                                                { return bfdTo{} }
func bfdControl(string) func(network, address string, c syscall.RawConn) error { return nil }

func bgpDialControl(_ string, _ netip.Addr, _ string, _ int, _ int, ao ...*TCPAOConfig) func(network, address string, c syscall.RawConn) error {
	if len(ao) > 0 && ao[0] != nil {
		return func(string, string, syscall.RawConn) error { return errNotLinux }
	}
	return nil
}
func checkAOConn(net.Conn, *TCPAOConfig) error { return errNotLinux }
func checkMD5Conn(net.Conn, string) error      { return errNotLinux }
func connTTLs(net.Conn, int, int) error        { return nil }
func connDevice(net.Conn) string               { return "" }
func deviceIndex(string) int                   { return 0 }
func setReusePort(net.Listener, bool) error    { return nil }

func listenerKeySetter(net.Listener) keySetter {
	return func(netip.Prefix, lnKey, bool) error { return errNotLinux }
}

func listenBGP(ctx context.Context, addr, device string, _, _ bool, keys func(keySetter)) (net.Listener, error) {
	if device != "" {
		return nil, errNotLinux
	}
	if keys != nil {
		keys(listenerKeySetter(nil))
	}
	return net.Listen("tcp", addr)
}

func openPIMSocket(*ifaceInfo) (pktConn, error)       { return nil, errNotLinux }
func openIGMPSocket(*ifaceInfo) (pktConn, error)      { return nil, errNotLinux }
func openAutoRPSocket(*ifaceInfo) (autoRPConn, error) { return nil, errNotLinux }
func openPIMUnicast(string) (pimUniConn, error)       { return nil, errNotLinux }
func newMrouteDP(uint32, string) (mrouteDP, error)    { return nil, errNotLinux }
func openGroupMember(*ifaceInfo, netip.Addr, netip.Addr) (io.Closer, error) {
	return nil, errNotLinux
}
func openPIM6Socket(*ifaceInfo) (pktConn, error)    { return nil, errNotLinux }
func openMLDSocket(*ifaceInfo) (pktConn, error)     { return nil, errNotLinux }
func openPIM6Unicast(string) (pimUniConn, error)    { return nil, errNotLinux }
func newMroute6DP(uint32, string) (mrouteDP, error) { return nil, errNotLinux }

// applySSH needs a Linux host with OpenSSH.
func applySSH(c *SSHConfig) error {
	if c != nil {
		return errNotLinux
	}
	return nil
}

func applySSHListen(*SSHConfig) error { return errNotLinux }
func vrfDeviceNames() []string        { return nil }
func sshRunning() bool                { return false }

func openSNAPConn(snapIface) (snapConn, error) { return nil, errNotLinux }
func openGroupConn(snapIface, mac6, [][4]uint32) (snapConn, error) {
	return nil, errNotLinux
}
func openLLDPConn(lldpIface) (lldpConn, error) { return nil, errNotLinux }

func newRealRSTPHost(string) rstpHost { return nil }
func stpBeforeL2(*Config)             {}
func stpAfterL2(*Config)              {}
func stpUserRefused() bool            { return true }

func openTUNDevice(string) (io.ReadWriteCloser, error) { return nil, errNotLinux }
func nat64LinkOK(string, string) bool                  { return true }
func newNAT64Fast(*nat64Plan) (nat64Fast, error)       { return nil, errNotLinux }

// firewall acceleration (xdp_linux.go)
func xdpAttachACL(xdpIfPlan, xdpAttachment) (xdpAttachment, error) {
	return nil, errors.New("XDP needs Linux")
}
func linkIndexByName(name string) (int, error) {
	ifc, err := net.InterfaceByName(name)
	if err != nil {
		return 0, err
	}
	return ifc.Index, nil
}
func xdpDetachStale(map[string]bool)           {}
func xdpDeviceCheck(string, int) error         { return nil }
func ftSetup()                                 {}
func conntrackOffloaded() ([]FlowEntry, error) { return nil, errNotLinux }
func kernelAccelCaps() map[string]string {
	return map[string]string{"kernel": "not Linux: nftables, flowtables and XDP are unavailable"}
}
func isVRFDevice(string) bool { return false }

func applyFlows(string, []flowRule) error { return errNotLinux }

func vppProcAttr() *syscall.SysProcAttr { return nil }

func vppKillStale(string) error { return nil }

func newL2Dataplane() (l2Dataplane, error)                   { return nil, errNotLinux }
func newEVPNMPLSKernel(*evL2, *vppDP) (evpnDataplane, error) { return nil, errNotLinux }

func openL2TPSocket(l2tpPath, func([]byte)) (l2tpSock, error) { return nil, errNotLinux }

// connection tracking (ct_linux.go)
func conntrackDump(string) ([]CTEntry, error)   { return nil, errNotLinux }
func conntrackList(CTFilter) ([]CTEntry, error) { return nil, errNotLinux }
func conntrackDelete(CTFilter) (int, error)     { return 0, errNotLinux }
func conntrackLimits() (count, max int)         { return -1, -1 }

// interfaces area (ethtool_linux.go)
func ethtoolGet(string) (ethSettings, error)                 { return ethSettings{}, errNotLinux }
func ethtoolSet(string, ethSettings) error                   { return errNotLinux }
func readLinkEvents(context.Context, chan<- linkEvent) error { return errNotLinux }

// policy routing (pbr_linux.go)
type pbrNoKernel struct{}

func newPBRBackend() pbrBackend                             { return pbrNoKernel{} }
func (pbrNoKernel) Load(string) error                       { return errNotLinux }
func (pbrNoKernel) Rules() ([]pbrRule, error)               { return nil, errNotLinux }
func (pbrNoKernel) AddRule(pbrRule) error                   { return errNotLinux }
func (pbrNoKernel) DelRule(pbrRule) error                   { return errNotLinux }
func (pbrNoKernel) SetRoute(pbrRoute) error                 { return errNotLinux }
func (pbrNoKernel) ClearTable(bool, uint32) error           { return errNotLinux }
func (pbrNoKernel) Counters() (map[string][2]uint64, error) { return nil, errNotLinux }

// diagnostics (diag_linux.go)
func diagControl(diagSockOpts) func(network, address string, c syscall.RawConn) error {
	return func(string, string, syscall.RawConn) error { return errNotLinux }
}
func diagSetTTL(syscall.RawConn, bool, int) error  { return errNotLinux }
func kernelRouteGet(routeGetReq, *FwdLookup) error { return errNotLinux }
func kernelSockets() ([]SocketEntry, error)        { return nil, errNotLinux }
func openCapSource(string, int) (capSource, error) { return nil, errNotLinux }

// system area (system_linux.go): host name and clock need Linux
func setKernelHostname(string) error                { return errNotLinux }
func newKernelClock() steerableClock                { return noClock{} }
func kernelClockState() (bool, time.Duration, bool) { return false, 0, false }
func setSystemClock(time.Time) error                { return errNotLinux }

type noClock struct{}

func (noClock) Freq(float64) error                             { return errNotLinux }
func (noClock) Rate() float64                                  { return 0 }
func (noClock) Status(int, time.Duration, time.Duration) error { return errNotLinux }
func (noClock) Step(time.Duration) error                       { return errNotLinux }
func (noClock) Slew(time.Duration) error                       { return errNotLinux }
func (noClock) Synced(time.Duration, time.Duration) error      { return errNotLinux }
func diskUsage(string) (uint64, uint64, uint64, bool)          { return 0, 0, 0, false }
func peerUID(net.Conn) int                                     { return -1 }

// AAA area (aaa_linux.go)
func peerPID(net.Conn) int  { return -1 }
func processAlive(int) bool { return true }
func killSession(int)       {}

// multi-WAN and VRRP (mwan_linux.go, vrrp_linux.go)
type mwanNoKernel struct{}

func newMWANBackend() mwanBackend                                    { return mwanNoKernel{} }
func (mwanNoKernel) Load(string) error                               { return errNotLinux }
func (mwanNoKernel) DeleteTable() error                              { return nil }
func (mwanNoKernel) Rules() ([]mwanRule, error)                      { return nil, nil }
func (mwanNoKernel) AddRule(mwanRule) error                          { return errNotLinux }
func (mwanNoKernel) DelRule(mwanRule) error                          { return errNotLinux }
func (mwanNoKernel) SetRoute(bool, uint32, netip.Addr, string) error { return errNotLinux }
func (mwanNoKernel) FlushTable(bool, uint32) error                   { return nil }
func (mwanNoKernel) Link(string) (int, bool, netip.Addr)             { return 0, false, netip.Addr{} }
func (mwanNoKernel) RAGateway(string) netip.Addr                     { return netip.Addr{} }
func (mwanNoKernel) FlushConns(uint32, netip.Addr) (int, error)      { return 0, errNotLinux }
func mwanCounters() map[int]uint64                                   { return nil }
func cleanVRRP() error                                               { return nil }
func cleanHSRP()                                                     {}
func hsrpServe(context.Context, *hsrpRun) error                      { return errNotLinux }
func vrrpServe(context.Context, *vrrpRun) error                      { return errNotLinux }

// monitoring: flow export (flow_linux.go)
type flowKernel struct{}

func startFlowKernel([]string) (*flowKernel, error)    { return nil, errNotLinux }
func (*flowKernel) update([]string) error              { return errNotLinux }
func (*flowKernel) stop()                              {}
func flowAccounting() bool                             { return false }
func runFlowEvents(context.Context, *flowEngine) error { return errNotLinux }
func flowDumpKernel() ([]ctLabeled, error)             { return nil, errNotLinux }
func flowSockControl(string, int, bool) func(network, address string, c syscall.RawConn) error {
	return nil
}

// conntrack synchronisation (ctsync_linux.go)
func newCTSKernel() (ctsBackendCloser, error)        { return nil, errNotLinux }
func runCTSyncEvents(context.Context, *ctSync) error { return errNotLinux }
func ctsListen(*CTSyncConfig) (ctsConn, error)       { return nil, errNotLinux }

// tunnels area, wave B: keepalives, host name destinations (gre_keepalive.go) and NHRP
type kernelTunnelOps struct{}

func (kernelTunnelOps) setUp(string, bool) error                 { return errNotLinux }
func (kernelTunnelOps) setRemote(string, string, string) error   { return errNotLinux }
func (kernelTunnelOps) resolve(string, bool) (netip.Addr, error) { return netip.Addr{}, errNotLinux }
func (kernelTunnelOps) openKeepalive(string) (kaConn, error)     { return nil, errNotLinux }

// IPv4 through an IPv6-only provider (v6access_linux.go)
type kernelAccess struct{}

func (kernelAccess) uplink(string) (accessUplink, bool)          { return accessUplink{}, false }
func (kernelAccess) isUp(string) (bool, int)                     { return false, 0 }
func (kernelAccess) setUp(string, bool) error                    { return errNotLinux }
func (kernelAccess) ip(...string) error                          { return errNotLinux }
func (kernelAccess) nft(string) error                            { return errNotLinux }
func (kernelAccess) flushNAT(netip.Addr)                         {}
func (kernelAccess) sysctl(string, string) (string, error)       { return "", errNotLinux }
func (kernelAccess) newCLATFast(int, clatSnap) (clatFast, error) { return nil, errNotLinux }

func openNHRPIO(string, int, bool) (nhrpIO, error) { return nil, errNotLinux }

// graceful restart, restarting side (bgp_gr_linux.go)
func grKernelRoutes([]uint32) ([]grKey, map[grKey]*grOld, error) {
	return nil, nil, errNotLinux
}
func igpKernelRoutes(uint32) func(string) ([]grKey, error) {
	return func(string) ([]grKey, error) { return nil, errNotLinux }
}
func igpKernelDeleter(string) func(grKey) error { return func(grKey) error { return errNotLinux } }
func grKernelDeleter() (func(grKey) error, func()) {
	return func(grKey) error { return errNotLinux }, func() {}
}

// watchdog devices (watchdog_linux.go)
func openWatchdogDevice(string) (wdDevice, error) { return nil, errNoWatchdog }

func nptSync(spec nptSpec) error {
	if len(spec.Rules) > 0 {
		return errNotLinux
	}
	return nil
}

// outside NAT (nat_outside_linux.go)
type natOutNone struct{}

func newNATOutBackend() natOutBackend { return natOutNone{} }

func (natOutNone) load(ctxs []natOutCtx, _ []*natOutMapper) error {
	if len(ctxs) > 0 {
		return errNotLinux
	}
	return nil
}
func (natOutNone) set(string, netip.Addr, netip.Addr, bool) error { return errNotLinux }
func (natOutNone) attach()                                        {}

func nptCounters(map[string]uint64) {}
func nptAttached() []string         { return nil }

func (f *udpForwarder) Run(ctx context.Context) error                  { return errNotLinux } // udp_forward.go
func runNBARLog(context.Context, func([]byte, *CTEntry), func()) error { return errNotLinux } // nbar_linux.go
type nbarKern struct{ nbarMaps }

func (*nbarKern) setApp(nbarConn, int) (bool, error) { return false, errNotLinux }
func (*nbarKern) forget(func(int) bool) error        { return errNotLinux }
func (*nbarKern) close()                             {}

func sflowOpen(string, int, int) (sflowSource, error) { return nil, errNotLinux }

func openGuardBackend() (guardBackend, error) { return nil, errNotLinux } // languard_linux.go
func guardCleanupStale()                      {}
func openDot1xBackend() (dot1xBackend, error) { return nil, errNotLinux } // dot1x_linux.go
func dot1xCleanupStale()                      {}
func openSuppBackend() (suppBackend, error)   { return nil, errNotLinux } // dot1x_supp_linux.go

func openMACsecBackend() (macsecBackend, error) { return nil, errNotLinux } // macsec_linux.go
func macsecCleanupStale()                       {}

func openSubKernel() (subKernel, error) { return nil, errNotLinux } // subscriber_linux.go
func subCleanupStale()                  {}

func openTCBackend() (tcBackend, error) { return nil, errNotLinux } // tcprog_linux.go
func tcCleanupStale(*Config)            {}
func monotonicNS() int64                { return time.Now().UnixNano() }
func makeSVI(string) (bool, error)      { return false, errNotLinux }

func openOAM() (oamIO, error)             { return nil, errNotLinux } // oam_linux.go
func (sysERPS) Forwarding(string) error   { return errNotLinux }      // erps_linux.go
func (sysERPS) Flush(string, []int) error { return errNotLinux }

func establishedTCP() []coppTCP { return nil } // copp_linux.go

func openSRv6Dataplane() (srv6Dataplane, error) { return nil, errNotLinux } // srv6_linux.go
func srv6CleanupStale(*Config)                  {}
func openSRv6PolicyDP() (srv6PolicyDP, error)   { return nil, errNotLinux } // srv6_policy_linux.go
func srv6PolicyLeft() srv6PolicyDP              { return nil }

func lispKernelAddrs(string) (map[string][]lispIfAddr, bool) { return nil, false } // lisp_linux.go
func lispCleanupStale()                                      {}
func newLISPOps() lispOps                                    { return nil }
func kernelIfName(int) (string, error)                       { return "", errors.ErrUnsupported }
func kernelIfIndex(string) (int, error)                      { return 0, errors.ErrUnsupported }

func vrfDeviceTables() map[string]uint32 { return nil } // vrf_number_linux.go

// rsvp_linux.go
type rsvpSockets struct{}

func newRSVPSockets(*TE) *rsvpSockets              { return &rsvpSockets{} }
func (*rsvpSockets) send(rsvpPacket) error         { return errNotLinux }
func (*rsvpSockets) run(ctx context.Context) error { <-ctx.Done(); return nil }
func (*rsvpSockets) close()                        {}
func setTunnelCarrier(map[string]bool)             {}

func openGKMOps() (gkmOps, error) { return nil, errNotLinux } // gkm_linux.go
func gkmCleanup(map[string]bool)  {}

func openVPCKernel(vpcPlan) (vpcKernel, [6]byte, error) { return nil, [6]byte{}, errNotLinux }

// PTP (ptp_linux.go)
func openPTPSocks(ptpPortPlan, bool, bool) (ptpConn, error) { return nil, errNotLinux }
func ptpHWInfo(string) (string, string)                     { return "", errNotLinux.Error() }
func ptpHWOn(string, bool) (func(), error)                  { return nil, errNotLinux }
func openPHC(string) (ptpPHC, error)                        { return nil, errNotLinux }

func addrsByIndex() map[int][]netip.Addr { return nil }

// livePatchSystem: live patches are a feature of Linux.
type livePatchSystem struct{}

func (livePatchSystem) Release() string               { return "" }
func (livePatchSystem) BootID() string                { return "" }
func (livePatchSystem) Supported() bool               { return false }
func (livePatchSystem) Load([]byte) error             { return errors.ErrUnsupported }
func (livePatchSystem) Enabled(string) (a, b, c bool) { return }
func (livePatchSystem) Functions(string) []string     { return nil }
func (livePatchSystem) Disable(string) error          { return errors.ErrUnsupported }
func (livePatchSystem) Unload(string) error           { return errors.ErrUnsupported }
func (livePatchSystem) Oops() bool                    { return false }

// intrusion detection (utd_linux.go)
type utdBox struct{}

func newUTDBox(int) *utdBox                    { return nil }
func (*utdBox) started()                       {}
func (*utdBox) remove()                        {}
func (*utdBox) outOfMemory() bool              { return false }
func utdProcAttr(*utdBox) *syscall.SysProcAttr { return nil }
func utdBeNice(int)                            {}
