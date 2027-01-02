package main

import "encoding/json"

// apiDoc describes one endpoint for the OpenAPI description (openapi.go).
type apiDoc struct {
	Sum string
	// Query is the parameters, space separated; "!" marks a required one. Their meaning
	// is in apiParams, or here after "=" for one that means something else.
	Query string
	Body  string // what the body holds ("" none): ios, config (IOS text or JSON), pem, or the type below
	In    any    // the type of a JSON body
	Out   any    // the type of the answer; apiText for text, apiLines for JSON lines
}

type (
	apiText  struct{} // text/plain
	apiBytes struct{} // a file
	apiLines struct{} // a stream of JSON objects, one per line
	apiOK    struct {
		OK bool `json:"ok"`
	}
	apiRevision struct {
		OK       bool `json:"ok"`
		Revision int  `json:"revision"`
	}
	apiSyncDiff struct {
		OK   bool     `json:"ok"`
		Diff []string `json:"diff"`
	}
	apiMinutes struct {
		Minutes int `json:"minutes"`
	}
	apiSyncResult struct {
		OK bool `json:"ok"`
		csResult
	}
	apiFetching struct {
		Fetching int `json:"fetching"`
	}
	apiCleared struct {
		Cleared int `json:"cleared"`
	}
	apiPlan struct { // POST /api/config?plan=1 answers only these
		OK      bool         `json:"ok"`
		Changes []unitChange `json:"changes"`
	}
	apiCaptureAnswer struct {
		Message string `json:"message"`
	}
	apiSystem struct { // GET /api/system; the capitalised duplicates of older clients are left out
		Hostname        string     `json:"hostname"`
		RouterID        string     `json:"router_id"`
		Version         string     `json:"version"`
		GoVersion       string     `json:"go_version"`
		Uptime          string     `json:"uptime"`
		ASN             uint32     `json:"asn"`
		Protocols       []string   `json:"protocols"`
		InterfaceNaming string     `json:"interface_naming"`
		Reloading       bool       `json:"reloading"`
		ConfigError     string     `json:"config_error"`
		Degraded        []string   `json:"degraded"`
		ConfigBoot      bootReport `json:"config_boot"`
	}
	apiArchive struct {
		Backup    *BackupStatus `json:"backup"`
		Path      string        `json:"path"`
		Maximum   int           `json:"maximum"`
		Next      int           `json:"next"`
		Revisions []revision    `json:"revisions"`
		Running   string        `json:"running"`
		Trial     *cfgTrial     `json:"trial"`
		Boot      bootReport    `json:"boot"`
	}
	apiTrial struct {
		OK    bool      `json:"ok"`
		Trial *cfgTrial `json:"trial"`
	}
	apiLockout struct {
		User     string `json:"user"`
		Failures int    `json:"failures"`
		Locked   bool   `json:"locked"`
		Since    string `json:"since"`
	}
	apiDNSCache struct {
		Entries []DNSCacheEntry `json:"entries"`
		Total   int             `json:"total"`
	}
	apiDebug struct {
		On     json.RawMessage `json:"on"`
		Topics json.RawMessage `json:"topics,omitempty"`
	}
	apiStatusOK struct {
		Status string `json:"status"`
	}
	apiTechArchive struct {
		File string `json:"file"`
		Size int64  `json:"size"`
	}
	apiTechRequest struct {
		File string `json:"file,omitempty"`
	}
)

const ctQuery = "family proto address source destination port sport dport zone nat inside-local inside-global outside outside-global vrf"

// apiParams explains the query parameters.
var apiParams = map[string]string{
	"class":          "Class of signatures, such as trojan-activity",
	"contains":       "A word of the message",
	"session":        "Number of a NETCONF session (show netconf-yang sessions), or local ID of an L2TP session in its tunnel",
	"site":           "Site ID of the WireGuard mesh, an address",
	"remote":         "Address of the peer",
	"address":        "Address",
	"af":             "Address family: ipv4 or ipv6; without it both",
	"all":            "1: everything, when no other parameter selects",
	"at":             "Time of day, HH:MM",
	"bits":           "Key size in bits",
	"cache":          "1: with the flow cache",
	"check":          "1: answer what would change and change nothing",
	"comment":        "Text for the configuration history",
	"confirm":        "Seconds on trial: rolled back unless POST /api/config/confirm comes first",
	"conflicts":      "1: quarantined addresses instead of leases",
	"customer":       "AS number whose record to show",
	"date":           "Date, YYYY-MM-DD",
	"dest":           "Destination address",
	"destination":    "Destination address or prefix",
	"device":         "Session device, pppN",
	"disasm":         "1: with the program's disassembly",
	"dport":          "Destination port",
	"domain":         "Maintenance domain (ethernet cfm domain)",
	"dry-run":        "1: only say what would be copied",
	"dst":            "Destination address",
	"ext-header":     "IPv6 extension headers of the packet",
	"family":         "ipv4 or ipv6",
	"filter_list":    "AS path access list",
	"flags":          "TCP flags",
	"force":          "true: also when the last copy is recent",
	"format":         "json: the JSON model instead of IOS text",
	"from":           "running, startup, factory or a revision number",
	"fs":             "File system: flash:, usb: or cdrom:",
	"hex":            "1: with the bytes",
	"host":           "Inside host's address",
	"id":             "Revision number",
	"iif":            "Incoming interface",
	"in":             "Incoming interface, or a delay for a reload",
	"inside-global":  "Translated inside address",
	"inside":         "Inside address of a subscriber",
	"global":         "Outside address of subscribers",
	"inside-local":   "Inside address before translation",
	"group":          "Name of a GETVPN group; without it all",
	"interface":      "Interface, in the kernel's spelling (eth0)",
	"kind":           "Kind of key or import",
	"labels":         "1: with per-label counters",
	"last":           "How many revisions to go back",
	"limit":          "Most entries to answer",
	"line":           "Management line, as in GET /api/aaa/sessions",
	"lock":           "1: take the exclusive configuration lock",
	"mac":            "MAC address, as H.H.H",
	"macs":           "1: with the learned MAC addresses",
	"message":        "Text of the message",
	"mode":           "soft, in or out: refresh the routes without a session reset; prefix-filter: send the inbound prefix-list (ORF); slow: forget that the neighbor was slow",
	"n":              "How many lines",
	"name":           "Name",
	"nat":            "nat, snat or dnat: only translated connections",
	"neighbor":       "Neighbor address or interface",
	"protocol":       "Protocol the link state is from: ospf, ospfv3, isis-level-1 or isis-level-2",
	"older":          "1: also an older version",
	"fast":           "1: start the next kernel directly, without firmware and boot loader",
	"remove":         "name of what to remove",
	"on":             "true or false",
	"out":            "Outgoing interface",
	"outside":        "Outside address",
	"outside-global": "Outside address before translation (ip nat outside source)",
	"over-limit":     "1: as if rate limits were exceeded",
	"path":           "AS path, or an absolute file name on the router",
	"plan":           "1: only list the parts of the router the change touches",
	"pool":           "Pool name",
	"port":           "Source or destination port",
	"prefix":         "Prefix",
	"prefix_list":    "Prefix list",
	"process":        "Process number; without it every process",
	"profile":        "Call-home profile; all when left out",
	"proto":          "IP protocol",
	"reason":         "Reason",
	"records":        "all: with every ASPA record",
	"role":           "Our role for path=: provider, customer, peer, rs-server or rs-client",
	"route_map":      "Route-map",
	"routing-type":   "IPv6 routing header type",
	"save":           "1 or 0: save the result to the startup configuration",
	"secrets":        "1: with the secrets (local socket only)",
	"section":        "One section of the configuration; all shared ones when left out",
	"sha256":         "Expected SHA-256 of the image",
	"show":           "fib, or one of VPP's show commands",
	"source":         "Where it comes from",
	"sport":          "Source port",
	"src":            "Source address",
	"state":          "Connection state",
	"time":           "Date and time",
	"timer":          "Seconds: restart the trial's timer instead of rolling back",
	"to":             "running, startup, factory or a revision number",
	"top":            "How many processes to list",
	"topic":          "Debug topic",
	"trustpoint":     "Trustpoint name",
	"type":           "DNS record type",
	"unverified":     "1: also without a trusted signature",
	"tunnel":         "Local tunnel ID",
	"map":            "Name of a crypto map",
	"peer":           "Address of an IPsec peer",
	"user":           "User name",
	"vlan":           "VLAN ID",
	"vrf":            "VRF name; default or none: the global table",
	"what":           "What to clear",
	"zone":           "Conntrack zone",
}

// apiDocs has every endpoint, keyed by method and path.
var apiDocs = map[string]apiDoc{
	"GET /api/openapi.json": {Sum: "This description", Out: json.RawMessage{}},
	"GET /metrics":          {Sum: "Prometheus metrics (ip http metrics)", Out: apiText{}},
	"GET /api/metrics":      {Sum: "Prometheus metrics (ip http metrics)", Out: apiText{}},

	// configuration
	"GET /api/config":                 {Sum: "Running configuration as JSON, secrets hidden", Out: &Config{}},
	"POST /api/config":                {Sum: "Replace the whole running configuration, and save it unless save=0", Query: "save check plan confirm comment", Body: "config", Out: configAnswer{}},
	"POST /api/config/merge":          {Sum: "Enter configuration lines (\"no\" lines too) on top of the running configuration, as one change; nothing changes when a line is refused", Query: "check save confirm comment", Body: "ios", Out: configAnswer{}},
	"GET /api/config/raw":             {Sum: "Running configuration as JSON, secrets hidden, with its hash in X-Config-Hash", Query: "secrets", Out: &Config{}},
	"GET /api/config/ios":             {Sum: "Running configuration as IOS text, secrets hidden, with its hash in X-Config-Hash", Query: "secrets", Out: apiText{}},
	"GET /api/config/startup":         {Sum: "Startup configuration as IOS text, secrets hidden", Query: "secrets", Out: apiText{}},
	"POST /api/config/startup":        {Sum: "Replace the startup configuration without running it", Query: "path comment", Body: "config", Out: apiOK{}},
	"POST /api/config/save":           {Sum: "Save the running configuration (write memory)", Query: "comment", Out: apiRevision{}},
	"POST /api/config/validate":       {Sum: "Validate a configuration", Body: "config", Out: apiOK{}},
	"GET /api/config/archive":         {Sum: "Configuration history", Out: apiArchive{}},
	"POST /api/config/archive/backup": {Sum: "Upload a copy to the archive path now", Out: apiBackupAnswer{}},
	"GET /api/config/archive/{id}":    {Sum: "One revision as IOS text, secrets hidden", Query: "secrets", Out: apiText{}},
	"GET /api/config/diff":            {Sum: "Contextual difference of two configurations (default: startup and running)", Query: "from to", Out: apiText{}},
	"POST /api/config/rollback":       {Sum: "Replace the running configuration with an earlier revision (not saved)", Query: "to=Revision_number last check confirm comment", Out: configAnswer{}},
	"POST /api/config/replace":        {Sum: "Replace the running configuration with the body or a source (not saved)", Query: "source=startup,_factory_or_a_revision_number check confirm comment", Body: "config", Out: configAnswer{}},
	"POST /api/config/confirm":        {Sum: "Keep a change on trial", Out: apiRevision{}},
	"POST /api/config/revert":         {Sum: "Roll a change on trial back now", Query: "timer", Out: apiTrial{}},
	"GET /api/config/lock":            {Sum: "Configuration sessions, the lock and a change on trial", Out: lockStatus{}},
	"POST /api/config/lock/clear":     {Sum: "Release the exclusive configuration lock", Out: apiLockCleared{}},
	"POST /api/config/session":        {Sum: "A configuration session for as long as the request is open", Query: "lock", Out: apiLines{}},
	"GET /api/config/export":          {Sum: "Running configuration as a file, secrets hidden", Query: "format secrets", Out: apiText{}},
	"GET /api/config/file":            {Sum: "Read a file", Query: "path!", Out: apiText{}},
	"POST /api/config/file":           {Sum: "Write a configuration to a file, with its secrets", Query: "path! from", Out: apiBytesWritten{}},
	"POST /api/config/erase":          {Sum: "Make the factory default the startup configuration", Query: "confirm!=yes", Out: apiOK{}},

	// system
	"GET /api/system":                  {Sum: "Host name, version, uptime, protocols, problems", Out: apiSystem{}},
	"GET /api/processes":               {Sum: "Components and their state", Out: processStatus{}},
	"GET /api/system/session":          {Sum: "The caller's user and privilege level", Out: SessionInfo{}},
	"GET /api/system/resources":        {Sum: "CPU, memory, disks, sensors", Query: "top", Out: SystemResources{}},
	"GET /api/system/clock":            {Sum: "Time and synchronisation", Out: ClockStatus{}},
	"POST /api/system/clock":           {Sum: "Set the clock", Query: "time!", Out: ClockStatus{}},
	"GET /api/system/sysctl":           {Sum: "Configured kernel parameters", Out: []SysctlView{}},
	"GET /api/system/watchdog":         {Sum: "Hardware watchdog", Out: WatchdogStatus{}},
	"GET /api/system/kron":             {Sum: "Scheduled commands", Out: []KronStatus{}},
	"GET /api/system/login":            {Sum: "Login limits and blocked addresses", Out: LoginStatus{}},
	"GET /api/system/reload/schedule":  {Sum: "Scheduled reload", Out: ReloadStatus{}},
	"POST /api/system/reload/schedule": {Sum: "Schedule a reload", Query: "in at date reason", Out: ReloadStatus{}},
	"POST /api/system/reload/cancel":   {Sum: "Cancel the scheduled reload", Out: ReloadStatus{}},
	"GET /api/system/boot":             {Sum: "System slots", Out: BootStatus{}},
	"GET /api/system/dir":              {Sum: "System image files", Query: "fs", Out: []FlashFile{}},
	"POST /api/system/copy":            {Sum: "Copy a system image to flash", Query: "source! name", Out: apiText{}},
	"POST /api/system/verify":          {Sum: "Check a system image", Query: "name! sha256", Out: apiText{}},
	"GET /api/system/authenticity":     {Sum: "Keys that sign system images", Out: AuthenticityStatus{}},
	"POST /api/system/authenticity":    {Sum: "Trust, revoke or delete a signing key", Query: "action!=add,_revoke_or_delete key=Public_key,_base64 id=Key_ID", Out: apiText{}},
	"GET /api/system/livepatch":        {Sum: "Kernel live patches", Out: LivePatchStatus{}},
	"POST /api/system/livepatch":       {Sum: "Load a kernel live patch (source), or take one out (remove)", Query: "source unverified remove", Out: apiText{}},
	"POST /api/system/install":         {Sum: "Install a system image", Query: "source! unverified older", Out: apiText{}},
	"POST /api/system/delete":          {Sum: "Delete a system image", Query: "name!", Out: apiText{}},
	"POST /api/system/boot-previous":   {Sum: "Boot the previous version next", Out: apiText{}},
	"GET /api/system/live":             {Sum: "The last live upgrade", Out: LiveStatus{}},
	"POST /api/system/live":            {Sum: "Start the installed version without interrupting forwarding", Out: apiText{}},
	"POST /api/system/reload":          {Sum: "Restart the machine; with fast=1 by starting the next kernel directly", Query: "fast", Out: apiText{}},
	"GET /api/ptp":                     {Sum: "PTP: the clock, its ports, masters and what sets the system clock", Out: PTPStatus{}},
	"POST /api/ptp/step":               {Sum: "Accept the time of a PTP master that is refused because it is too far away, once", Out: ""},
	"GET /api/ntp":                     {Sum: "NTP associations", Out: NTPStatus{}},
	"GET /api/logging":                 {Sum: "Logging destinations", Out: LoggingStatus{}},
	"GET /api/logs":                    {Sum: "Last log lines", Query: "n", Out: []string{}},
	"POST /api/logs/clear":             {Sum: "Clear the log buffer", Out: ""},
	"GET /api/logs/persistent":         {Sum: "Last lines of the log files", Query: "n", Out: []string{}},
	"GET /api/http-server":             {Sum: "Web listener", Out: HTTPServerStatus{}},
	"GET /api/ssh":                     {Sum: "SSH server", Out: SSHStatus{}},
	"GET /api/snmp":                    {Sum: "SNMP agent", Out: SNMPStatus{}},
	"GET /api/snmp/access":             {Sum: "SNMP views, groups, communities, users and contexts", Out: SNMPAccessStatus{}},
	"GET /api/flow":                    {Sum: "NetFlow and IPFIX export", Query: "cache", Out: FlowStatus{}},
	"GET /api/history":                 {Sum: "Traffic, load and session history: what is kept, and how full it is", Out: HistoryStatus{}},
	"GET /api/history/series":          {Sum: "The recorded series", Query: "group=Group_of_series object=What_is_measured,_such_as_an_interface metric=Metrics,_separated_by_commas interface vrf", Out: []HistorySeriesInfo{}},
	"GET /api/history/data":            {Sum: "Values and events of the chosen series over a time range", Query: "group=Group_of_series object=What_is_measured,_such_as_an_interface metric=Metrics,_separated_by_commas interface vrf range=How_far_back,_such_as_6h_(default_1h) from=Start,_in_Unix_seconds to=End,_in_Unix_seconds points=Most_points_per_series_(default_400) step=Seconds_per_point", Out: HistoryData{}},
	"POST /api/history/clear": {Sum: "Forget the history, also on disk", Out: struct {
		Cleared bool `json:"cleared"`
	}{}},
	"GET /api/telemetry":             {Sum: "Model-driven telemetry subscriptions and their receivers", Out: []TelemetryStatus{}},
	"GET /api/netconf":               {Sum: "NETCONF server: sessions, locks and counters", Out: NetconfStatus{}},
	"POST /api/netconf/clear":        {Sum: "End a NETCONF session", Query: "session!", Out: apiOK{}},
	"POST /api/netconf/session":      {Sum: "The NETCONF session behind the SSH server (an upgraded connection, local socket only)", Out: apiText{}},
	"GET /api/gnmi":                  {Sum: "gNMI server: where it listens, counters and subscriptions", Out: GNMIStatus{}},
	"GET /api/restconf":              {Sum: "Whether RESTCONF answers", Out: RESTCONFStatus{}},
	"GET /api/nbar":                  {Sum: "Application recognition: traffic by application, state and counters", Out: NBARStatus{}},
	"GET /api/nbar/applications":     {Sum: "Applications that can be recognised", Out: []NBARApplication{}},
	"POST /api/nbar/clear":           {Sum: "Start the traffic statistics by application again", Query: "interface", Out: apiCleared{}},
	"POST /api/nbar/names":           {Sum: "Server names as connections are recognised (a stream; local socket only)", Body: "json", In: nbarNamesReq{}, Out: apiLines{}},
	"GET /api/utd":                   {Sum: "Intrusion detection: state, engine, signatures, traffic and counts of alerts", Out: UTDStatus{}},
	"GET /api/utd/events":            {Sum: "The last alerts of intrusion detection, newest first", Query: "limit", Out: []UTDEvent{}},
	"GET /api/utd/signatures":        {Sum: "Signatures in use", Query: "id class contains", Out: UTDSignatures{}},
	"POST /api/utd/clear":            {Sum: "Forget the alerts, or count from zero (what: events or statistics)", Query: "what!", Out: apiOK{}},
	"POST /api/utd/update":           {Sum: "Read the signature sets now", Query: "name force", Out: map[string]int{}},
	"GET /api/sflow":                 {Sum: "sFlow agent", Out: SFlowStatus{}},
	"GET /api/tftp-server":           {Sum: "TFTP server", Out: TFTPStats{}},
	"GET /api/event-manager":         {Sum: "Event manager applets", Out: []EEMStatus{}},
	"GET /api/event-manager/history": {Sum: "Runs of applets", Out: []EEMRun{}},
	"POST /api/event-manager/run":    {Sum: "Run an applet", Query: "name!", Out: ""},

	// AAA and PKI
	"POST /api/aaa/session":        {Sum: "Start a CLI session", Body: "json", In: aaaStartReq{}, Out: AAASessionInfo{}},
	"POST /api/aaa/session/stop":   {Sum: "End a CLI session", Out: ""},
	"POST /api/aaa/command":        {Sum: "Authorize a command of a CLI session", Body: "json", In: aaaCommandReq{}, Out: AAACommandResult{}},
	"GET /api/aaa/sessions":        {Sum: "Management sessions", Out: []UserSession{}},
	"POST /api/aaa/clear":          {Sum: "End management sessions", Query: "line user", Out: apiCleared{}},
	"GET /api/aaa/servers":         {Sum: "RADIUS and TACACS+ servers", Out: []AAAServerStatus{}},
	"GET /api/aaa/lockout":         {Sum: "Users with failed logins", Out: []apiLockout{}},
	"POST /api/aaa/lockout/clear":  {Sum: "Unlock a user, or all", Query: "user", Out: apiCleared{}},
	"GET /api/keychains":           {Sum: "Key chains, without the keys", Out: []KeyChainStatus{}},
	"GET /api/crypto/ipsec":        {Sum: "IPsec tunnels with their IKE and ESP SAs", Out: IPsecStatus{}},
	"GET /api/crypto/map":          {Sum: "Crypto maps with their entries, peers and the state of their traffic", Out: []CryptoMapStatus{}},
	"GET /api/crypto/gkm":          {Sum: "GETVPN groups: members and keys (never the keys themselves) of a key server, memberships, counters", Out: GKMStatus{}},
	"POST /api/crypto/gkm/clear":   {Sum: "what=members: register again, or remove a key server's members; what=rekey: send new keys now", Query: "group what", Out: map[string]bool{}},
	"POST /api/crypto/ipsec/clear": {Sum: "Delete SAs: what=sa keeps the IKE SAs", Query: "interface what user map peer", Out: map[string]bool{}},
	"GET /api/pki/trustpoints":     {Sum: "Trustpoints and certificates", Out: []PKITrustPointStatus{}},
	"GET /api/pki/crls":            {Sum: "Revocation lists and OCSP answers in the cache", Out: []PKIRevocation{}},
	"POST /api/pki/crls/clear":     {Sum: "Forget revocation lists and OCSP answers", Query: "trustpoint", Out: map[string]int{}},
	"GET /api/pki/keys":            {Sum: "RSA and EC key pairs, public parts", Out: []PKIKeyStatus{}},
	"POST /api/pki/keys":           {Sum: "Generate a key pair (empty body) or import one", Query: "name! kind bits", Body: "pem", Out: storedKey{}},
	"DELETE /api/pki/keys":         {Sum: "Remove a key pair", Query: "name!", Out: json.RawMessage{}},
	"GET /api/pki/export":          {Sum: "A trustpoint's certificates in PEM", Query: "trustpoint!", Out: apiText{}},
	"POST /api/pki/enroll":         {Sum: "Issue a certificate or a signing request", Query: "trustpoint!", Out: PKIEnrollResult{}},
	"POST /api/pki/import":         {Sum: "Import certificates", Query: "trustpoint! kind", Body: "pem", Out: []PKITrustPointStatus{}},
	"GET /api/pki/acme":            {Sum: "ACME enrollment: certificate, renewal, last error", Out: []ACMEStatus{}},
	"POST /api/cli/open":           {Sum: "Start the CLI of a restricted user in the daemon; output and prompts as JSON lines", Body: "json", In: CLIHostOpen{}, Out: CLIHostEvent{}},
	"POST /api/cli/line":           {Sum: "Give that CLI a line; its output until it waits again, as JSON lines", Body: "json", In: CLIHostLine{}, Out: CLIHostEvent{}},
	"POST /api/cli/interrupt":      {Sum: "Interrupt the command that CLI runs (Ctrl-C)", Out: ""},
	"POST /api/cli/help":           {Sum: "What ? shows in that CLI", Body: "json", In: CLIHostLine{}, Out: CLIHostHelp{}},
	"POST /api/cli/complete":       {Sum: "What Tab does in that CLI", Body: "json", In: CLIHostLine{}, Out: CLIHostHelp{}},
	"POST /api/cli/run":            {Sum: "Run CLI lines with the rights of the caller and return the output", Body: "json", In: CLIRun{}, Out: CLIRunResult{}},
	"GET /api/macros":              {Sum: "CLI macros and where they were applied", Out: MacroStatus{}},
	"GET /api/roles":               {Sum: "Parser views, privilege levels of commands, levels with an enable secret", Out: RolesStatus{}},

	// interfaces and layer 2
	"GET /api/interfaces":                 {Sum: "Interfaces with addresses, state and counters", Out: []ifaceView{}},
	"POST /api/interfaces/clear-counters": {Sum: "Clear interface counters", Query: "interface", Out: json.RawMessage{}},
	"GET /api/neighbors":                  {Sum: "ARP and ND table", Query: "family interface vrf", Out: []NeighborEntry{}},
	"POST /api/neighbors/clear":           {Sum: "Flush dynamic neighbors", Query: "family interface vrf", Out: json.RawMessage{}},
	"GET /api/l2":                         {Sum: "VLANs, ports, MAC table, port-channels, spanning tree", Out: L2Status{}},
	"GET /api/l2/snooping":                {Sum: "IGMP and MLD snooping", Out: SnoopingStatus{}},
	"POST /api/l2/clear-mac":              {Sum: "Flush learned MAC addresses", Query: "interface vlan", Out: json.RawMessage{}},
	"GET /api/lldp":                       {Sum: "LLDP neighbors", Out: LLDPStatus{}},
	"GET /api/port-security":              {Sum: "Port security", Out: []PortSecStatus{}},
	"GET /api/private-vlan":               {Sum: "Private VLANs, their ports and SVI mappings", Out: PVLANStatus{}},
	"GET /api/cdp":                        {Sum: "CDP neighbors and state", Out: CDPStatus{}},
	"GET /api/udld":                       {Sum: "UDLD ports and neighbors", Out: UDLDStatus{}},
	"GET /api/vpc":                        {Sum: "Multichassis port-channels: the domain, its paths and vPCs", Out: &VPCStatus{}},
	"GET /api/storm-control":              {Sum: "Storm control levels and state", Out: []StormStatus{}},
	"GET /api/errdisable":                 {Sum: "Err-disabled ports and their recovery", Out: ErrDisableStatus{}},
	"POST /api/cdp/clear":                 {Sum: "Forget the CDP neighbors or counters", Query: "what!", Out: ""},
	"GET /api/cfm":                        {Sum: "Ethernet CFM: maintenance points, remote MEPs, errors, traceroutes", Out: CFMStatus{}},
	"POST /api/cfm/clear":                 {Sum: "Clear CFM errors, remote MEPs, statistics or the traceroute cache", Query: "what! domain", Out: ""},
	"POST /api/cfm/ping":                  {Sum: "Ethernet loopback", Body: "json", In: cfmAskReq{}, Out: apiLines{}},
	"POST /api/cfm/traceroute":            {Sum: "Ethernet linktrace", Body: "json", In: cfmAskReq{}, Out: CFMTrace{}},
	"GET /api/ethernet-ring":              {Sum: "Ethernet ring protection (G.8032): rings, states, ports", Out: ERPSStatus{}},
	"POST /api/ethernet-ring/command":     {Sum: "Forced or manual switch, clear it, or clear the statistics", Body: "json", In: erpsReq{}, Out: ""},
	"GET /api/link-oam":                   {Sum: "Link OAM (802.3ah): sessions, events, counters", Out: LinkOAMStatus{}},
	"POST /api/link-oam/clear":            {Sum: "Clear the link OAM counters and events", Query: "interface", Out: ""},
	"POST /api/link-oam/loopback":         {Sum: "Start, stop or test a remote loopback", Body: "json", In: linkOAMLoopReq{}, Out: LinkOAMTest{}},
	"POST /api/udld/reset":                {Sum: "Bring up the ports UDLD shut down", Out: map[string]int{}},
	"POST /api/errdisable/clear":          {Sum: "Bring an err-disabled port up", Query: "interface!", Out: ""},
	"GET /api/monitor":                    {Sum: "Port mirroring sessions", Out: []MonitorStatus{}},
	"POST /api/port-security/clear":       {Sum: "Clear learned addresses", Query: "interface", Out: ""},
	"GET /api/tunnels":                    {Sum: "Tunnel interfaces", Out: tunnelsReport{}},
	"GET /api/nhrp":                       {Sum: "NHRP and DMVPN", Out: []nhrpStatus{}},
	"POST /api/l2tp/clear":                {Sum: "Close L2TPv3 control connections; they are opened again", Query: "remote", Out: apiCleared{}},
	"POST /api/nhrp/clear":                {Sum: "Clear NHRP mappings", Query: "interface", Out: apiCleared{}},
	"GET /api/wireguard":                  {Sum: "WireGuard interfaces and peers", Out: []wgIfStatus{}},
	"GET /api/wireguard/keys":             {Sum: "Stored keys, public parts", Out: []storedKey{}},
	"POST /api/wireguard/keys":            {Sum: "Generate a key (empty body) or import one", Query: "name! kind", Body: "pem", Out: storedKey{}},
	"DELETE /api/wireguard/keys":          {Sum: "Remove a key", Query: "name!", Out: json.RawMessage{}},
	"GET /api/wgmesh/status":              {Sum: "WireGuard mesh: this site", Out: wgLocalStatus{}},
	"POST /api/wgmesh/enrollment/clear":   {Sum: "WireGuard mesh: forget a site's enrollment", Query: "site!", Out: apiCleared{}},
	"POST /api/wgmesh/test":               {Sum: "WireGuard mesh: check the whole chain and name the first fault", In: wgTestReq{}, Out: wgTestReport{}},
	"GET /api/wgmesh/paths":               {Sum: "WireGuard mesh: paths", Out: wgPaths{}},
	"GET /api/wgmesh/relay":               {Sum: "WireGuard mesh: the relay of this anchor", Out: wgRelayStatus{}},
	"GET /api/wgmesh/sites":               {Sum: "WireGuard mesh: sites", Out: wgSites{}},

	// routing
	"GET /api/routes":                       {Sum: "Routing table", Query: "vrf", Out: []routeView{}},
	"GET /api/rib":                          {Sum: "Routing table with every protocol's candidates", Query: "vrf", Out: []RIBEntry{}},
	"GET /api/static":                       {Sum: "Static routes and why one is not used", Query: "vrf", Out: []lineView{}},
	"GET /api/pbr":                          {Sum: "Policy routing", Out: PBRStatus{}},
	"GET /api/track":                        {Sum: "Track objects", Out: []TrackStatus{}},
	"GET /api/ip-sla":                       {Sum: "IP SLA operations", Out: []SLAStatus{}},
	"GET /api/vrfs":                         {Sum: "VRFs and their routes", Out: []VRFStatus{}},
	"GET /api/vrf-leak":                     {Sum: "Route leaking between VRFs", Out: []LeakStatus{}},
	"GET /api/vrf-leak/routes":              {Sum: "Leaked routes", Query: "vrf", Out: []LeakedRoute{}},
	"GET /api/bgp/neighbors":                {Sum: "BGP neighbors", Query: "vrf", Out: []BGPNeighborStatus{}},
	"GET /api/bgp/rib":                      {Sum: "BGP table", Query: "vrf", Out: []BGPRouteStatus{}},
	"GET /api/bgp/rib/filtered":             {Sum: "The BGP table's paths that one policy permits", Query: "vrf filter_list prefix_list route_map", Out: []BGPRouteStatus{}},
	"GET /api/bgp/received":                 {Sum: "Routes a neighbor sent", Query: "neighbor! vrf", Out: []BGPRouteStatus{}},
	"GET /api/bgp/advertised":               {Sum: "Routes sent to a neighbor", Query: "neighbor! vrf", Out: []BGPRouteStatus{}},
	"GET /api/bgp/prefix-filter":            {Sum: "Prefix lists a neighbor sent (outbound route filtering)", Query: "neighbor! vrf", Out: []ORFList{}},
	"GET /api/bgp/dampened":                 {Sum: "Dampened paths", Query: "vrf", Out: []DampenedPath{}},
	"POST /api/bgp/clear":                   {Sum: "Reset a session, or refresh its routes", Query: "neighbor! mode vrf", Out: ""},
	"GET /api/bgp/rpki":                     {Sum: "RPKI caches", Out: RPKIStatus{}},
	"GET /api/bgp/aspa":                     {Sum: "ASPA path validation", Query: "records customer prefix path role", Out: ASPAStatus{}},
	"GET /api/bgp/link-state":               {Sum: "Link-state routes (RFC 9552) and the IGPs that are distributed", Query: "type protocol neighbor", Out: LSStatus{}},
	"GET /api/bgp/leaks":                    {Sum: "Leaked routes", Query: "vrf", Out: []ASPARoute{}},
	"GET /api/ospf/database":                {Sum: "OSPFv2 link state database", Query: "vrf type=LSA_type,_such_as_router id=Link_state_ID adv=Advertising_router self=1:_only_our_own", Out: []OSPFLSADetail{}},
	"GET /api/ospf/border-routers":          {Sum: "OSPFv2 routes to border routers", Query: "vrf", Out: []OSPFBorderRouter{}},
	"POST /api/ospf/clear":                  {Sum: "Restart OSPFv2 or its adjacencies", Query: "what!=process_or_neighbor neighbor vrf", Out: json.RawMessage{}},
	"POST /api/isis/clear":                  {Sum: "Restart IS-IS or its adjacencies", Query: "what!=process_or_neighbor neighbor vrf", Out: json.RawMessage{}},
	"GET /api/ospf":                         {Sum: "OSPFv2", Query: "vrf", Out: OSPFStatus{}},
	"GET /api/ospf6":                        {Sum: "OSPFv3", Query: "vrf", Out: OSPF6Status{}},
	"GET /api/babel":                        {Sum: "Babel", Query: "vrf", Out: BabelStatus{}},
	"POST /api/babel/clear":                 {Sum: "Forget the Babel neighbors", Query: "interface vrf", Out: map[string]int{}},
	"GET /api/ospfv3":                       {Sum: "OSPFv3 instances, one per address family", Query: "process af=ipv4_or_ipv6 vrf=VRF,_*_for_all contents=1", Out: []OSPFv3Instance{}},
	"POST /api/ospfv3/clear":                {Sum: "Restart OSPFv3, neighbors, its SPF or its redistribution", Query: "what!=process,_neighbor,_force-spf_or_redistribution neighbor interface process af vrf", Out: map[string]int{}},
	"GET /api/fast-reroute":                 {Sum: "Repair paths OSPFv2, OSPFv3 or IS-IS computed (fast-reroute)", Query: "protocol!=ospf,_ospf6_or_isis vrf process af=ipv4_or_ipv6", Out: []FRRStatus{}},
	"GET /api/isis":                         {Sum: "IS-IS", Query: "vrf", Out: ISISStatus{}},
	"GET /api/bfd":                          {Sum: "BFD sessions", Out: BFDStatus{}},
	"GET /api/pim":                          {Sum: "PIM and multicast routes", Query: "vrf", Out: PIMStatus{}},
	"GET /api/msdp":                         {Sum: "MSDP peers and active sources", Query: "vrf", Out: MSDPStatus{}},
	"POST /api/msdp/clear":                  {Sum: "Reset MSDP sessions, or forget the sources learned", Query: "what=peer;_or_sa-cache peer=One_peer vrf", Out: apiCleared{}},
	"GET /api/pim6":                         {Sum: "PIM and multicast routes of IPv6", Query: "vrf", Out: PIMStatus{}},
	"GET /api/pim/rpf":                      {Sum: "The reverse path multicast uses toward an address", Query: "address!=Source_or_RP vrf", Out: PIMRPFStatus{}},
	"GET /api/pim6/rpf":                     {Sum: "The reverse path IPv6 multicast uses toward an address", Query: "address!=Source_or_RP vrf", Out: PIMRPFStatus{}},
	"GET /api/pim6/rp-hash":                 {Sum: "The RP used for an IPv6 multicast group", Query: "group!=Multicast_group vrf", Out: PIMGroupRP{}},
	"GET /api/pim/rp-hash":                  {Sum: "The RP used for a multicast group", Query: "group!=Multicast_group vrf", Out: PIMGroupRP{}},
	"GET /api/evpn/irb":                     {Sum: "EVPN gateways, addresses of hosts and frozen addresses per VNI", Out: IRBStatus{}},
	"POST /api/evpn/duplicates/clear":       {Sum: "Use addresses again that were frozen because they kept moving", Query: "vni=VNI,_0_for_all address=One_address_only", Out: map[string]int{}},
	"GET /api/mvpn":                         {Sum: "Multicast VPNs: PEs, flows across the core with their receivers, limits and what stands in the way", Out: MVPNStatus{}},
	"GET /api/evpn/mpls":                    {Sum: "EVPN instances over MPLS: labels, PEs, MAC addresses, segments", Out: EVPNMPLSStatus{}},
	"GET /api/evpn/es":                      {Sum: "EVPN Ethernet segments (multihoming)", Out: MHStatus{}},
	"GET /api/evpn/multisite":               {Sum: "Bridge domains that join a VNI to MPLS: role, sides, MAC addresses", Out: MultisiteStatus{}},
	"GET /api/evpn":                         {Sum: "EVPN VNIs, routes and MAC addresses", Out: []EVPNVNIStatus{}},
	"GET /api/l2vpn/core":                   {Sum: "Where received pseudowire and EVPN frames are taken off each core interface", Out: L2CoreStatus{}},
	"GET /api/l2vpn":                        {Sum: "Pseudowires and VPLS", Query: "macs", Out: L2VPNStatus{}},
	"GET /api/mpls":                         {Sum: "LDP and the label table", Query: "prefix", Out: MPLSStatus{}},
	"GET /api/mpls/forwarding":              {Sum: "MPLS forwarding backend", Query: "labels", Out: MPLSAccelStatus{}},
	"GET /api/mpls/traffic-eng":             {Sum: "Traffic engineering: tunnels, label switched paths, links", Out: TEStatus{}},
	"GET /api/mpls/traffic-eng/topology":    {Sum: "The traffic engineering database per area or level", Out: []*teView{}},
	"POST /api/mpls/traffic-eng/reoptimize": {Sum: "Look for better paths now", Query: "tunnel", Out: apiOK{}},
	"GET /api/rsvp":                         {Sum: "RSVP: neighbors, reservations, counters", Out: RSVPStatus{}},
	"GET /api/segment-routing/policies":     {Sum: "Segment routing policies: candidate paths, segment lists as labels, binding SIDs and why a policy is down", Out: SRPoliciesStatus{}},
	"GET /api/segment-routing":              {Sum: "Segment routing: blocks, SIDs, topology and adjacency SIDs", Out: SRStatus{}},
	"GET /api/dataplane":                    {Sum: "VPP dataplane", Query: "show", Out: json.RawMessage{}},
	"GET /api/ip/forward-protocol":          {Sum: "UDP broadcast forwarding", Out: UDPForwardStatus{}},
	"GET /api/ip-sla/aggregated":            {Sum: "Statistics of the IP SLA operations by hour", Out: []SLAAggregated{}},
	"GET /api/ip-sla/history":               {Sum: "Kept results of the IP SLA operations", Out: []SLAHistory{}},
	"GET /api/ip-sla/reactions":             {Sum: "IP SLA reactions and their state", Out: []SLAReactionStatus{}},
	"GET /api/ip-sla/responder":             {Sum: "The IP SLA responder: listeners, ports, senders and counters", Out: SLAResponderStatus{}},
	"GET /api/ip-sla/twamp":                 {Sum: "TWAMP and STAMP: the control server, its connections and sessions, and the twamp-light sessions", Out: TWAMPStatus{}},
	"GET /api/isis/srv6":                    {Sum: "SRv6 locators and SIDs in the IS-IS database", Out: []isisSRv6Node{}},
	"GET /api/ospf6/srv6":                   {Sum: "SRv6 locators and SIDs in the OSPFv3 database", Out: []ospf6SRv6Node{}},
	"GET /api/srv6":                         {Sum: "Segment routing over IPv6: locators, SIDs, domain", Out: SRv6Status{}},
	"GET /api/eigrp":                        {Sum: "EIGRP for IPv4", Query: "vrf", Out: EIGRPStatus{}},
	"GET /api/eigrp6":                       {Sum: "EIGRP for IPv6", Query: "vrf", Out: EIGRPStatus{}},
	"POST /api/eigrp/clear":                 {Sum: "Reset EIGRP adjacencies (IPv4)", Query: "neighbor interface vrf", Out: json.RawMessage{}},
	"POST /api/eigrp6/clear":                {Sum: "Reset EIGRP adjacencies (IPv6)", Query: "neighbor interface vrf", Out: json.RawMessage{}},
	"GET /api/rip":                          {Sum: "RIP", Query: "vrf", Out: RIPStatus{}},
	"GET /api/ripng":                        {Sum: "RIPng", Query: "vrf", Out: RIPStatus{}},
	"GET /api/evpn/multicast":               {Sum: "Multicast groups in the VNIs, and which VTEPs want them (RFC 9251)", Out: EVPNMcastStatus{}},
	"POST /api/evpn/multicast/clear":        {Sum: "Forget the multicast groups of the hosts in the VNIs and ask for them again", Query: "vni=VNI,_0_for_all", Out: map[string]int{}},

	// services
	"GET /api/dhcp/leases":                   {Sum: "DHCPv4 leases", Out: []DHCPLeaseStatus{}},
	"GET /api/dhcp/pools":                    {Sum: "DHCPv4 pools", Out: []DHCPPoolStatus{}},
	"GET /api/dhcp/conflicts":                {Sum: "Quarantined addresses", Out: []DHCPConflict{}},
	"GET /api/dhcp/stats":                    {Sum: "DHCPv4 counters", Out: DHCPStats{}},
	"POST /api/dhcp/stats":                   {Sum: "Clear the DHCPv4 counters", Out: ""},
	"POST /api/dhcp/clear":                   {Sum: "Remove leases", Query: "address pool vrf conflicts", Out: apiCleared{}},
	"GET /api/dhcp/relay":                    {Sum: "DHCP relay agents", Out: RelayStatus{}},
	"GET /api/dhcp6/leases":                  {Sum: "DHCPv6 leases and delegated prefixes", Out: []dh6Binding{}},
	"GET /api/dhcp6/local-pools":             {Sum: "IPv6 local pools", Out: []LocalPoolStatus{}},
	"GET /api/dhcp6/statistics":              {Sum: "DHCPv6 counters", Out: map[string]uint64{}},
	"POST /api/dhcp6/clear":                  {Sum: "Remove a DHCPv6 lease or delegated prefix", Query: "address!", Out: apiCleared{}},
	"GET /api/wan":                           {Sum: "WAN connection", Out: WANStatus{}},
	"GET /api/wan/uplinks":                   {Sum: "Further DHCP uplinks", Out: []WANStatus{}},
	"GET /api/multi-wan":                     {Sum: "Multi-WAN uplinks", Out: MWANStatus{}},
	"GET /api/ra":                            {Sum: "Router advertisements", Out: []RAStatus{}},
	"GET /api/pppoe":                         {Sum: "PPPoE clients and kernel sessions", Out: []pppoeView{}},
	"GET /api/vpdn":                          {Sum: "L2TP version 2: groups, tunnels and sessions", Out: VPDNStatus{}},
	"POST /api/vpdn/clear":                   {Sum: "Close L2TP tunnels or sessions", Query: "all user tunnel session", Out: apiCleared{}},
	"GET /api/pppoe/sessions":                {Sum: "PPPoE server sessions", Out: []PPPSession{}},
	"GET /api/ppp/sessions":                  {Sum: "PPP users that method lists admit: servers, sessions, refused logins", Out: PPPStatus{}},
	"POST /api/pppoe/sessions/clear":         {Sum: "Hang PPPoE sessions up", Query: "all device user", Out: apiCleared{}},
	"GET /api/dns":                           {Sum: "DNS forwarder", Out: DNSStatus{}},
	"GET /api/dns/cache":                     {Sum: "DNS cache", Query: "name limit", Out: apiDNSCache{}},
	"POST /api/dns/cache/clear":              {Sum: "Empty the DNS cache, or one name", Query: "name", Out: apiCleared{}},
	"GET /api/dns/hosts":                     {Sum: "Local DNS names", Out: []DNSHostEntry{}},
	"GET /api/dns/dnssec":                    {Sum: "DNSSEC validation", Out: DNSSECStatus{}},
	"GET /api/dns/dnssec/test":               {Sum: "Validate one name from scratch", Query: "name! type vrf", Out: DNSSECTest{}},
	"GET /api/ddns":                          {Sum: "Dynamic DNS", Out: []DDNSStatus{}},
	"GET /api/dns/blocklists":                {Sum: "DNS blocklists, filters and counters", Query: "top=How_many_names_and_clients_to_list", Out: DNSBlockStatus{}},
	"GET /api/dns/blocklists/lookup":         {Sum: "What the filters do with a name", Query: "name!", Out: DNSBlockLookup{}},
	"POST /api/dns/blocklists/refresh":       {Sum: "Fetch blocklists now", Query: "name force", Out: apiFetching{}},
	"POST /api/dns/blocklists/pause":         {Sum: "Pause blocking", Query: "filter=Filter;_all_when_left_out minutes!=0_ends_the_pause", Out: apiMinutes{}},
	"POST /api/dns/blocklists/clear":         {Sum: "Clear the blocklist counters", Out: apiCleared{}},
	"GET /api/redundancy/config-sync":        {Sum: "Configuration synchronisation of the HA pair", Out: CfgSyncStatus{}},
	"GET /api/redundancy/config-sync/diff":   {Sum: "What differs from the other router", Query: "section", Out: apiSyncDiff{}},
	"POST /api/redundancy/config-sync/push":  {Sum: "Copy the shared configuration to the other router", Query: "section force=1:_also_over_changes_made_there dry-run", Out: apiSyncResult{}},
	"POST /api/redundancy/config-sync/pull":  {Sum: "Copy the shared configuration from the other router", Query: "section force=1:_also_over_changes_made_here dry-run", Out: apiSyncResult{}},
	"POST /api/redundancy/config-sync/clear": {Sum: "Forget what was synchronised with which router", Out: apiOK{}},
	"GET /api/hsrp":                          {Sum: "HSRP groups", Query: "vrf", Out: []HSRPStatus{}},
	"GET /api/system/mode":                   {Sum: "Normal or maintenance mode, and what was drained", Out: SystemMode{}},
	"GET /api/vrrp":                          {Sum: "VRRP groups", Query: "vrf", Out: []VRRPStatus{}},
	"GET /api/redundancy":                    {Sum: "High availability", Out: RedundancyStatus{}},

	// firewall, NAT, QoS
	"GET /api/firewall":                    {Sum: "The nftables rules as text", Out: ""},
	"GET /api/firewall/access-lists":       {Sum: "Access lists with counters", Out: []ACLView{}},
	"GET /api/firewall/shadowed":           {Sum: "Rules that never match", Out: []FWShadow{}},
	"GET /api/firewall/zones":              {Sum: "Zones and zone pairs", Out: zoneViews{}},
	"POST /api/firewall/counters/clear":    {Sum: "Clear rule counters", Query: "what name", Out: json.RawMessage{}},
	"GET /api/firewall/explain":            {Sum: "What the firewall does with a packet", Query: "in out src dst proto sport dport flags state vrf ext-header routing-type over-limit", Out: &FWExplain{}},
	"GET /api/firewall/acceleration":       {Sum: "Firewall acceleration", Query: "disasm", Out: FWAccelStatus{}},
	"GET /api/firewall/acceleration/flows": {Sum: "Connections in the flowtable", Out: []FlowEntry{}},
	"GET /api/object-groups":               {Sum: "Object groups", Out: []ObjectGroupView{}},
	"GET /api/object-groups/fqdn":          {Sum: "Addresses of DNS names in object groups", Out: []FQDNStatus{}},
	"GET /api/object-groups/dynamic":       {Sum: "Dynamic object groups and members", Query: "name", Out: []DynGroupView{}},
	"POST /api/object-groups/clear":        {Sum: "Remove members of a dynamic group", Query: "name! address", Out: apiCleared{}},
	"GET /api/nat/translations":            {Sum: "NAT translations", Query: ctQuery, Out: []NATTranslation{}},
	"GET /api/nat/statistics":              {Sum: "NAT statistics", Out: NATStatistics{}},
	"POST /api/nat/statistics/clear":       {Sum: "Clear NAT counters", Out: ""},
	"POST /api/nat/clear":                  {Sum: "Delete translations", Query: "all " + ctQuery, Out: ctClearResult{}},
	"GET /api/nat/port-mapping":            {Sum: "Port mapping: interfaces, outside addresses, mappings and counters", Out: PortMapStatus{}},
	"POST /api/nat/port-mapping/clear":     {Sum: "Delete port mappings and their connections", Query: "all host proto=tcp_or_udp port=Outside_port vrf", Out: ctClearResult{}},
	"GET /api/lisp":                        {Sum: "LISP: settings, own prefixes, map servers, probed locators and counters", Out: LISPStatus{}},
	"GET /api/lisp/map-cache":              {Sum: "LISP mappings of other sites, per instance and family", Out: []LISPCacheTable{}},
	"GET /api/lisp/sites":                  {Sum: "Sites of the LISP map server and what they registered", Out: []LISPSiteStatus{}},
	"POST /api/lisp/map-cache/clear":       {Sum: "Forget learned LISP mappings", Query: "instance=LISP_instance_ID family=ipv4_or_ipv6 prefix", Out: ctClearResult{}},
	"POST /api/lisp/sites/clear":           {Sum: "Forget LISP registrations", Query: "site=LISP_site_name", Out: ctClearResult{}},
	"POST /api/lisp/lig":                   {Sum: "Ask the LISP mapping system about an EID (local socket only)", Query: "eid=Address_to_ask_about self=1:_one_of_our_own_prefixes instance=LISP_instance_ID family=ipv4_or_ipv6 resolver=Map_resolver_to_ask", Out: LISPLigResult{}},
	"GET /api/nat64/map":                   {Sum: "MAP-E and MAP-T: configured domains, and what each interface got from them", Out: mapReport{}},
	"GET /api/nat/cgn":                     {Sum: "Carrier-grade NAT: pools, limits and log", Out: CGNStatus{}},
	"GET /api/nat/port-blocks":             {Sum: "Which subscriber has which outside address and ports", Query: "inside global port vrf", Out: []CGNPortBlock{}},
	"GET /api/nat64":                       {Sum: "NAT64", Out: []NAT64Status{}},
	"GET /api/conntrack":                   {Sum: "Connection table", Query: ctQuery, Out: []CTEntry{}},
	"GET /api/conntrack/statistics":        {Sum: "Connection table size and settings", Out: ConntrackStatistics{}},
	"GET /api/conntrack/exclude":           {Sum: "Connections not tracked", Out: []CTExcludeView{}},
	"GET /api/conntrack/helpers":           {Sum: "Connection tracking helpers", Out: CTHelpersView{}},
	"POST /api/conntrack/clear":            {Sum: "Delete connections", Query: "all " + ctQuery, Out: ctClearResult{}},
	"GET /api/conntrack/sync":              {Sum: "Connection table synchronisation", Out: &CTSyncStatus{}},
	"GET /api/conntrack/sync/cache":        {Sum: "The peer's connections", Out: []CTEntry{}},
	"POST /api/conntrack/sync/clear":       {Sum: "Drop the cache and ask for it again", Query: "what=statistics:_only_the_counters", Out: apiStatusOK{}},
	"GET /api/address-lists":               {Sum: "Address lists fetched from a URL", Out: []AddressListStatus{}},
	"GET /api/address-lists/lookup":        {Sum: "The address lists that hold an address", Query: "address!", Out: []AddressListMatch{}},
	"POST /api/address-lists/refresh":      {Sum: "Fetch address lists now", Query: "name force", Out: apiFetching{}},
	"GET /api/lan-guard":                   {Sum: "DHCP snooping, ARP inspection, IP source guard and RA guard", Out: LANGuardStatus{}},
	"GET /api/macsec":                      {Sum: "MACsec ports, their keys, key agreement sessions and counters", Out: MACsecReport{}},
	"POST /api/macsec/clear":               {Sum: "Start the key agreement again", Query: "interface", Out: apiCleared{}},
	"GET /api/subscribers":                 {Sum: "Subscriber sessions (ip subscriber), their interfaces and refused hosts", Out: SubscriberStatus{}},
	"POST /api/subscribers/clear":          {Sum: "End subscriber sessions", Query: "interface host id user", Out: apiCleared{}},
	"GET /api/dot1x":                       {Sum: "Port access control: 802.1X, MAB, sessions, dynamic authorization", Out: Dot1xStatus{}},
	"GET /api/dot1x/supplicant":            {Sum: "The router's own 802.1X logins", Out: []SupplicantStatus{}},
	"POST /api/dot1x/supplicant/restart":   {Sum: "Start the router's own 802.1X logins again", Query: "interface", Out: apiCleared{}},
	"POST /api/dot1x/clear":                {Sum: "End port access control sessions and recover err-disabled ports", Query: "interface mac", Out: apiCleared{}},
	"POST /api/dot1x/reauthenticate":       {Sum: "Authenticate hosts again", Query: "interface mac", Out: apiCleared{}},
	"POST /api/lan-guard/clear":            {Sum: "Clear LAN guard bindings or counters", Query: "what! family address interface", Out: apiCleared{}},
	"GET /api/call-home":                   {Sum: "Alerts by webhook and e-mail", Out: AlertStatus{}},
	"GET /api/call-home/history":           {Sum: "Recent alerts and their messages", Out: AlertHistory{}},
	"POST /api/call-home/test":             {Sum: "Send a test message", Query: "profile message", Out: []AlertTestResult{}},
	"POST /api/call-home/clear":            {Sum: "Forget alerts or drop queued messages", Query: "what=alerts_or_queue", Out: apiCleared{}},
	"GET /api/qos":                         {Sum: "QoS policies and counters", Out: qosReport{}},

	// diagnostics
	"POST /api/diag/ping":          {Sum: "Ping", Body: "json", In: pingReq{}, Out: apiLines{}},
	"POST /api/diag/traceroute":    {Sum: "Traceroute", Body: "json", In: traceReq{}, Out: apiLines{}},
	"POST /api/diag/mtr":           {Sum: "Repeated traceroute", Body: "json", In: mtrReq{}, Out: apiLines{}},
	"POST /api/diag/tcp":           {Sum: "Try a TCP connection", Body: "json", In: tcpTestReq{}, Out: apiLines{}},
	"GET /api/diag/route":          {Sum: "The kernel's forwarding decision", Query: "dest! src iif vrf", Out: FwdLookup{}},
	"GET /api/diag/sockets":        {Sum: "Open ports", Query: "vrf", Out: []SocketEntry{}},
	"GET /api/diag/debug":          {Sum: "Debug topics", Out: apiDebug{}},
	"POST /api/diag/debug":         {Sum: "Turn a debug topic on or off", Query: "topic! on!", Out: apiDebug{}},
	"GET /api/diag/capture":        {Sum: "Packet captures", Out: []CapPoint{}},
	"POST /api/diag/capture":       {Sum: "Define, start, stop or export a capture", Body: "json", In: CapRequest{}, Out: apiCaptureAnswer{}},
	"GET /api/diag/capture/buffer": {Sum: "Captured packets, decoded", Query: "name! hex", Out: []CapLine{}},
	"GET /api/diag/capture/pcap":   {Sum: "Captured packets as a pcap file", Query: "name!", Out: apiBytes{}},
	"POST /api/diag/tech-support":  {Sum: "Write the support archive", Body: "json", In: apiTechRequest{}, Out: json.RawMessage{}},

	// spanning tree (cli_stp.go)
	"GET /api/spanning-tree":                   {Sum: "Spanning trees: mode, region, instances and ports", Out: stpStatus{}},
	"POST /api/spanning-tree/detect-protocols": {Sum: "Speak RSTP or MSTP again on ports that fell back to 802.1D", Query: "interface", Out: ""},
}

type (
	apiBackupAnswer struct {
		OK   bool   `json:"ok"`
		File string `json:"file"`
	}
	apiLockCleared struct {
		OK     bool   `json:"ok"`
		Holder string `json:"holder"`
	}
	apiBytesWritten struct {
		OK    bool `json:"ok"`
		Bytes int  `json:"bytes"`
	}
)
