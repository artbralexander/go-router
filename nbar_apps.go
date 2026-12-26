package main

// The applications that application recognition knows (nbar.go), and how names, ports
// and custom applications lead to them. This is a small table of our own, no copy of a
// vendor's protocol pack: a service whose names are missing or have changed is added with
// "ip nbar custom".
//
// An application is a number from 1 to 254 in the label of a connection. The numbers of
// the table are fixed: connections keep their label when the router is upgraded or
// restarted, so a number is never given to something else.

import (
	"fmt"
	"slices"
	"strings"
)

const (
	nbarUnknown     = 255 // looked at, and not recognised
	nbarCustomFirst = 180
	nbarCustomLast  = 254
	nbarUnknownName = "unknown"
)

// nbarApp is an application of the built-in table.
type nbarApp struct {
	ID   int
	Name string
	Help string
	TCP  []int // ports that mean it when the packets do not say more
	UDP  []int
	// Domains are server names: a name stands for itself and every name below it
	Domains []string
}

var nbarApps = []nbarApp{
	// protocols
	{ID: 1, Name: "http", Help: "HTTP", TCP: []int{80, 8080}},
	{ID: 2, Name: "ssl", Help: "TLS without a more exact application (HTTPS)", TCP: []int{443, 8443}},
	{ID: 3, Name: "quic", Help: "QUIC without a more exact application (HTTP/3)"},
	{ID: 4, Name: "dns", Help: "DNS, also over TLS and QUIC", TCP: []int{53, 853}, UDP: []int{53, 853}},
	{ID: 5, Name: "ssh", Help: "SSH", TCP: []int{22}},
	{ID: 6, Name: "telnet", Help: "Telnet", TCP: []int{23}},
	{ID: 7, Name: "ftp", Help: "FTP control connection", TCP: []int{21}},
	{ID: 8, Name: "tftp", Help: "TFTP requests", UDP: []int{69}},
	{ID: 9, Name: "smtp", Help: "Mail transfer and submission", TCP: []int{25, 465, 587}},
	{ID: 10, Name: "pop3", Help: "POP3", TCP: []int{110, 995}},
	{ID: 11, Name: "imap", Help: "IMAP", TCP: []int{143, 993}},
	{ID: 12, Name: "ntp", Help: "NTP", UDP: []int{123}},
	{ID: 13, Name: "snmp", Help: "SNMP", UDP: []int{161, 162}, TCP: []int{161, 162}},
	{ID: 14, Name: "syslog", Help: "Syslog", UDP: []int{514}, TCP: []int{601, 6514}},
	{ID: 15, Name: "dhcp", Help: "DHCP", UDP: []int{67, 68, 546, 547}},
	{ID: 16, Name: "bgp", Help: "BGP", TCP: []int{179}},
	{ID: 17, Name: "ldap", Help: "LDAP", TCP: []int{389, 636}, UDP: []int{389}},
	{ID: 18, Name: "kerberos", Help: "Kerberos", TCP: []int{88}, UDP: []int{88}},
	{ID: 19, Name: "smb", Help: "SMB file sharing", TCP: []int{139, 445}},
	{ID: 20, Name: "nfs", Help: "NFS", TCP: []int{2049}, UDP: []int{2049}},
	{ID: 21, Name: "ms-wbt", Help: "Microsoft Remote Desktop", TCP: []int{3389}, UDP: []int{3389}},
	{ID: 22, Name: "vnc", Help: "VNC", TCP: []int{5900, 5901}},
	{ID: 23, Name: "sip", Help: "SIP signalling (not the calls)", TCP: []int{5060, 5061}, UDP: []int{5060}},
	{ID: 24, Name: "stun", Help: "STUN and TURN, the start of most calls", UDP: []int{3478}, TCP: []int{3478}},
	{ID: 25, Name: "dtls", Help: "DTLS", UDP: []int{4433}},
	{ID: 26, Name: "bittorrent", Help: "BitTorrent, where it is not encrypted"},
	{ID: 27, Name: "mysql", Help: "MySQL", TCP: []int{3306}},
	{ID: 28, Name: "postgresql", Help: "PostgreSQL", TCP: []int{5432}},
	{ID: 29, Name: "ms-sql", Help: "Microsoft SQL Server", TCP: []int{1433}, UDP: []int{1434}},
	{ID: 30, Name: "redis", Help: "Redis", TCP: []int{6379}},
	{ID: 31, Name: "mqtt", Help: "MQTT", TCP: []int{1883, 8883}},
	{ID: 32, Name: "rtsp", Help: "RTSP", TCP: []int{554}},
	{ID: 33, Name: "rsync", Help: "rsync", TCP: []int{873}},
	{ID: 34, Name: "git", Help: "Git's own protocol", TCP: []int{9418}},
	{ID: 35, Name: "isakmp", Help: "IKE", UDP: []int{500, 4500}},
	{ID: 36, Name: "openvpn", Help: "OpenVPN", UDP: []int{1194}, TCP: []int{1194}},
	{ID: 37, Name: "wireguard", Help: "WireGuard", UDP: []int{51820}},
	{ID: 38, Name: "l2tp", Help: "L2TP", UDP: []int{1701}},
	{ID: 39, Name: "radius", Help: "RADIUS", UDP: []int{1812, 1813}},
	{ID: 40, Name: "tacacs", Help: "TACACS+", TCP: []int{49}},
	{ID: 41, Name: "irc", Help: "IRC", TCP: []int{6667, 6697}},
	{ID: 42, Name: "xmpp", Help: "XMPP", TCP: []int{5222, 5269}},
	// services, by the names of their servers
	{ID: 60, Name: "youtube", Help: "YouTube", Domains: []string{"youtube.com", "googlevideo.com", "ytimg.com", "youtu.be", "youtube-nocookie.com", "youtubei.googleapis.com"}},
	{ID: 61, Name: "netflix", Help: "Netflix", Domains: []string{"netflix.com", "nflxvideo.net", "nflximg.net", "nflxso.net", "nflxext.com"}},
	{ID: 62, Name: "amazon-video", Help: "Amazon Prime Video", Domains: []string{"primevideo.com", "aiv-cdn.net", "aiv-delivery.net", "amazonvideo.com", "pv-cdn.net"}},
	{ID: 63, Name: "disney-plus", Help: "Disney+", Domains: []string{"disneyplus.com", "disney-plus.net", "dssott.com", "bamgrid.com"}},
	{ID: 64, Name: "twitch", Help: "Twitch", Domains: []string{"twitch.tv", "ttvnw.net", "jtvnw.net"}},
	{ID: 65, Name: "spotify", Help: "Spotify", Domains: []string{"spotify.com", "scdn.co", "spotifycdn.com"}},
	{ID: 66, Name: "bbc-iplayer", Help: "BBC services", Domains: []string{"bbc.co.uk", "bbci.co.uk", "bbc.com", "bidi.net.uk"}},
	{ID: 67, Name: "tiktok", Help: "TikTok", Domains: []string{"tiktok.com", "tiktokv.com", "tiktokcdn.com", "tiktokcdn-us.com", "ttwstatic.com"}},
	{ID: 70, Name: "ms-teams", Help: "Microsoft Teams", Domains: []string{"teams.microsoft.com", "teams.live.com", "teams.cloud.microsoft", "skype.com"}},
	{ID: 71, Name: "zoom-meetings", Help: "Zoom", Domains: []string{"zoom.us", "zoom.com", "zoomgov.com"}},
	{ID: 72, Name: "webex-meeting", Help: "Webex", Domains: []string{"webex.com", "wbx2.com", "ciscospark.com"}},
	{ID: 73, Name: "google-meet", Help: "Google Meet", Domains: []string{"meet.google.com", "meetings.googleapis.com"}},
	{ID: 74, Name: "slack", Help: "Slack", Domains: []string{"slack.com", "slack-edge.com", "slack-msgs.com"}},
	{ID: 75, Name: "discord", Help: "Discord", Domains: []string{"discord.com", "discord.gg", "discordapp.com", "discordapp.net", "discord.media"}},
	{ID: 76, Name: "whatsapp", Help: "WhatsApp", Domains: []string{"whatsapp.com", "whatsapp.net"}},
	{ID: 77, Name: "telegram", Help: "Telegram", Domains: []string{"telegram.org", "t.me"}},
	{ID: 78, Name: "signal", Help: "Signal", Domains: []string{"signal.org", "whispersystems.org"}},
	{ID: 80, Name: "facebook", Help: "Facebook and Messenger", Domains: []string{"facebook.com", "fbcdn.net", "facebook.net", "messenger.com"}},
	{ID: 81, Name: "instagram", Help: "Instagram", Domains: []string{"instagram.com", "cdninstagram.com"}},
	{ID: 82, Name: "twitter", Help: "X (Twitter)", Domains: []string{"twitter.com", "x.com", "twimg.com", "t.co"}},
	{ID: 83, Name: "linkedin", Help: "LinkedIn", Domains: []string{"linkedin.com", "licdn.com"}},
	{ID: 84, Name: "reddit", Help: "Reddit", Domains: []string{"reddit.com", "redd.it", "redditmedia.com", "redditstatic.com"}},
	{ID: 85, Name: "snapchat", Help: "Snapchat", Domains: []string{"snapchat.com", "sc-cdn.net", "snapkit.com"}},
	{ID: 86, Name: "pinterest", Help: "Pinterest", Domains: []string{"pinterest.com", "pinimg.com"}},
	{ID: 90, Name: "google-services", Help: "Other services of Google", Domains: []string{"google.com", "googleapis.com", "gstatic.com", "googleusercontent.com", "ggpht.com"}},
	{ID: 91, Name: "gmail", Help: "Gmail", Domains: []string{"mail.google.com", "gmail.com", "smtp.gmail.com", "imap.gmail.com"}},
	{ID: 92, Name: "google-drive", Help: "Google Drive", Domains: []string{"drive.google.com", "docs.google.com", "drive.usercontent.google.com"}},
	{ID: 93, Name: "ms-office-365", Help: "Microsoft 365", Domains: []string{"office.com", "office365.com", "office.net", "outlook.com", "microsoftonline.com", "cloud.microsoft", "sharepoint.com", "onedrive.com"}},
	{ID: 94, Name: "windows-update", Help: "Windows Update", Domains: []string{"windowsupdate.com", "update.microsoft.com", "delivery.mp.microsoft.com"}},
	{ID: 95, Name: "ms-services", Help: "Other services of Microsoft", Domains: []string{"microsoft.com", "live.com", "msftconnecttest.com", "azureedge.net", "bing.com"}},
	{ID: 96, Name: "apple-services", Help: "Services of Apple", Domains: []string{"apple.com", "mzstatic.com", "aaplimg.com", "cdn-apple.com"}},
	{ID: 97, Name: "icloud", Help: "iCloud", Domains: []string{"icloud.com", "icloud-content.com", "me.com"}},
	{ID: 98, Name: "dropbox", Help: "Dropbox", Domains: []string{"dropbox.com", "dropboxusercontent.com", "dropboxstatic.com"}},
	{ID: 99, Name: "amazon-web-services", Help: "Hosts at Amazon Web Services", Domains: []string{"amazonaws.com", "cloudfront.net", "awsstatic.com"}},
	{ID: 100, Name: "github", Help: "GitHub", Domains: []string{"github.com", "githubusercontent.com", "githubassets.com", "ghcr.io"}},
	{ID: 101, Name: "wikipedia", Help: "Wikipedia", Domains: []string{"wikipedia.org", "wikimedia.org"}},
	{ID: 110, Name: "steam", Help: "Steam", Domains: []string{"steampowered.com", "steamcommunity.com", "steamcontent.com", "steamstatic.com", "steamserver.net"}},
	{ID: 111, Name: "xbox-live", Help: "Xbox", Domains: []string{"xboxlive.com", "xbox.com", "xboxservices.com"}},
	{ID: 112, Name: "playstation", Help: "PlayStation", Domains: []string{"playstation.com", "playstation.net", "sonyentertainmentnetwork.com"}},
	{ID: 113, Name: "epic-games", Help: "Epic Games", Domains: []string{"epicgames.com", "epicgames.dev", "unrealengine.com", "fortnite.com"}},
	{ID: 114, Name: "roblox", Help: "Roblox", Domains: []string{"roblox.com", "rbxcdn.com"}},
	{ID: 120, Name: "openai", Help: "ChatGPT", Domains: []string{"openai.com", "chatgpt.com", "oaistatic.com", "oaiusercontent.com"}},
	{ID: 121, Name: "anthropic", Help: "Claude", Domains: []string{"anthropic.com", "claude.ai"}},
}

func nbarBuiltin(name string) *nbarApp {
	for i := range nbarApps {
		if nbarApps[i].Name == name {
			return &nbarApps[i]
		}
	}
	return nil
}

// nbarTable is what the engine and the planners look applications up in.
type nbarTable struct {
	names  map[int]string
	ids    map[string]int
	exact  map[string]int // server name
	below  map[string]int // server name and every name below it
	ending []nbarEnding
	ports  map[nbarPort]int
	custom map[string]bool
}

type nbarPort struct {
	Proto uint8
	Port  uint16
}

type nbarEnding struct {
	text string
	id   int
}

// newNBARTable combines the built-in table with the custom applications, which win over
// it for a name or a port.
func newNBARTable(n *NBARConfig) *nbarTable {
	t := &nbarTable{names: map[int]string{nbarUnknown: nbarUnknownName}, ids: map[string]int{nbarUnknownName: nbarUnknown},
		exact: map[string]int{}, below: map[string]int{}, ports: map[nbarPort]int{}, custom: map[string]bool{}}
	ports := func(proto uint8, ps []int, id int) {
		for _, p := range ps {
			t.ports[nbarPort{proto, uint16(p)}] = id
		}
	}
	for _, a := range nbarApps {
		t.names[a.ID], t.ids[a.Name] = a.Name, a.ID
		for _, d := range a.Domains {
			t.below[d] = a.ID
		}
		ports(6, a.TCP, a.ID)
		ports(17, a.UDP, a.ID)
	}
	if n == nil {
		return t
	}
	for name, id := range n.customIDs() {
		t.names[id], t.ids[name], t.custom[name] = name, id, true
	}
	for i := range n.Custom {
		c := &n.Custom[i]
		id := t.ids[c.Name]
		for _, s := range c.ServerNames {
			switch {
			case strings.HasPrefix(s, "*."):
				t.below[s[2:]] = id
			case strings.HasPrefix(s, "*"):
				t.ending = append(t.ending, nbarEnding{s[1:], id})
			default:
				t.exact[s] = id
			}
		}
		for _, p := range c.Ports {
			proto := uint8(6)
			if p.Proto == "udp" {
				proto = 17
			}
			for port := p.First; port <= max(p.First, p.Last); port++ {
				t.ports[nbarPort{proto, uint16(port)}] = id
			}
		}
	}
	slices.SortStableFunc(t.ending, func(a, b nbarEnding) int { return len(b.text) - len(a.text) })
	return t
}

// server is the application of a server name, 0 when none: the exact name, then the
// longest domain it is under, then the longest ending.
func (t *nbarTable) server(name string) int {
	if name == "" {
		return 0
	}
	if id := t.exact[name]; id != 0 {
		return id
	}
	for d := name; d != ""; _, d, _ = strings.Cut(d, ".") {
		if id := t.below[d]; id != 0 {
			return id
		}
	}
	for _, e := range t.ending {
		if strings.HasSuffix(name, e.text) {
			return e.id
		}
	}
	return 0
}

func (t *nbarTable) name(id int) string {
	if n := t.names[id]; n != "" {
		return n
	}
	return fmt.Sprintf("%d", id)
}

// customIDs gives every custom application its number: a function of the names alone, so
// that the same configuration has the same numbers after a restart, whatever the order
// it was typed in.
func (n *NBARConfig) customIDs() map[string]int {
	names := make([]string, 0, len(n.Custom))
	for _, c := range n.Custom {
		if !slices.Contains(names, c.Name) {
			names = append(names, c.Name)
		}
	}
	slices.Sort(names)
	const space = nbarCustomLast - nbarCustomFirst + 1
	out, taken := map[string]int{}, map[int]bool{}
	for _, name := range names {
		h := uint32(2166136261) // FNV-1a
		for i := range len(name) {
			h = (h ^ uint32(name[i])) * 16777619
		}
		for i := range uint32(space) {
			if id := nbarCustomFirst + int((h+i)%space); !taken[id] {
				out[name], taken[id] = id, true
				break
			}
		}
	}
	return out
}
