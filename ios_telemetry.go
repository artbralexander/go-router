package main

// IOS XE grammar of RESTCONF and model-driven telemetry (restconf.go, telemetry.go):
//
//	restconf
//	telemetry ietf subscription N
//	 encoding encode-kvgpb|encode-json          (encode-json is an extension)
//	 filter xpath PATH
//	 stream yang-push
//	 update-policy periodic CENTISECONDS
//	 update-policy on-change
//	 source-address A
//	 source-vrf NAME
//	 receiver ip address A PORT protocol grpc-tcp|grpc-tls|http|https [profile TRUSTPOINT] [path /PATH]

import (
	"slices"
)

const modeTelemetry = "config-mdt-subs"

func init() { modePrompt[modeTelemetry] = "config-mdt-subs" }

// telSub is the subscription of the current block.
func (b *iosB) telSub() *TelemetrySub {
	for i := range b.c.Telemetry {
		if b.c.Telemetry[i].ID == b.telID {
			return &b.c.Telemetry[i]
		}
	}
	b.c.Telemetry = append(b.c.Telemetry, TelemetrySub{ID: b.telID})
	return &b.c.Telemetry[len(b.c.Telemetry)-1]
}

func addTelemetryGrammar(g map[string]*cliNode) {
	sub := func(f func(s *TelemetrySub, t []string)) func(b *iosB, t []string) error {
		return func(b *iosB, t []string) error { f(b.telSub(), t); return nil }
	}
	receiver := sub(func(s *TelemetrySub, t []string) {
		r := TelemetryReceiver{Address: t[3], Port: atoi(t[4]), Protocol: t[6]}
		for i := 7; i+1 < len(t); i += 2 {
			if t[i] == "profile" {
				r.Profile = t[i+1]
			} else {
				r.Path = t[i+1]
			}
		}
		s.Receivers = append(slices.DeleteFunc(s.Receivers, func(o TelemetryReceiver) bool { return o.Address == r.Address && o.Port == r.Port }), r)
	})
	leaf := func(n *cliNode) *cliNode { return n.set(receiver).many().key(5) }
	path := func() *cliNode {
		return kw("path", "URL path (default /)", leaf(param("WORD", "Path, such as /telemetry")))
	}
	profile := func(more ...*cliNode) *cliNode {
		return kw("profile", "Trustpoint whose CA signed the receiver's certificate (default: the system's CAs)", leaf(param("WORD", "Trustpoint name", more...)))
	}
	port := func() *cliNode {
		return param("<1-65535>", "Port",
			kw("protocol", "How to send",
				leaf(kw("grpc-tcp", "gRPC dial-out (MdtDialout) without encryption")),
				leaf(kw("grpc-tls", "gRPC dial-out (MdtDialout) over TLS", profile())),
				leaf(kw("http", "HTTP POST with a JSON body, without encryption", path())),
				leaf(kw("https", "HTTP POST with a JSON body over TLS", profile(path()), path()))))
	}
	g[modeTelemetry] = kw("", "",
		kw("encoding", "Encoding (default: what the receiver's protocol carries)",
			kw("encode-kvgpb", "Key-value protocol buffers, for gRPC receivers").set(sub(func(s *TelemetrySub, t []string) { s.Encoding = t[1] })).key(1),
			kw("encode-json", "JSON notifications of YANG push, for HTTP receivers").set(sub(func(s *TelemetrySub, t []string) { s.Encoding = t[1] })).key(1)),
		kw("filter", "What to send",
			kw("xpath", "The part of the YANG data, as an XPath location path",
				param("LINE", "Path, such as /ietf-interfaces:interfaces/interface/statistics").set(sub(func(s *TelemetrySub, t []string) { s.Filter = t[2] })))),
		kw("stream", "Source of the data",
			kw("yang-push", "The YANG datastore (default)").set(sub(func(s *TelemetrySub, t []string) { s.Stream = t[1] }))),
		kw("update-policy", "When to send",
			kw("periodic", "At a period",
				param("<100-36000000>", "Period in hundredths of a second").set(sub(func(s *TelemetrySub, t []string) { s.Period, s.OnChange = atoi(t[2]), false })).key(1)),
			kw("on-change", "Everything at first, then what changes (looked at once a second)").set(sub(func(s *TelemetrySub, _ []string) { s.Period, s.OnChange = 0, true })).key(1)),
		kw("source-address", "Address the connections come from",
			param("A.B.C.D", "Source address").set(sub(func(s *TelemetrySub, t []string) { s.SourceAddress = t[1] })),
			param("X:X::X", "Source address").set(sub(func(s *TelemetrySub, t []string) { s.SourceAddress = t[1] }))),
		kw("source-vrf", "VRF the connections are made in", param("WORD", "VRF name").set(sub(func(s *TelemetrySub, t []string) { s.SourceVRF = t[1] }))),
		kw("receiver", "Where to send the updates; clients can also read them as an event stream over RESTCONF",
			kw("ip", "Receiver by address",
				kw("address", "Receiver by address", param("A.B.C.D", "Address of the receiver", port()), param("X:X::X", "Address of the receiver", port())))),
	)
	g[modeGlobal].children = append(g[modeGlobal].children,
		kw("restconf", "RESTCONF on the HTTPS server (needs ip http secure-server)").negatable().set(func(b *iosB, t []string) error {
			b.c.RESTCONF = t[0] != "no"
			return nil
		}),
		kw("telemetry", "Model-driven telemetry",
			kw("ietf", "Subscriptions to YANG data",
				kw("subscription", "A subscription",
					param("<1-2147483647>", "Subscription number").enter(modeTelemetry).set(func(b *iosB, t []string) error {
						b.telID = atoi(t[3])
						b.telSub()
						return nil
					})))))
}

func renderTelemetry(w func(depth int, f string, a ...any), sep func(), c *Config) {
	if !c.RESTCONF && len(c.Telemetry) == 0 {
		return
	}
	if c.RESTCONF {
		w(0, "restconf")
	}
	for _, s := range c.Telemetry {
		w(0, "telemetry ietf subscription %d", s.ID)
		if s.Encoding != "" {
			w(1, "encoding %s", s.Encoding)
		}
		if s.Filter != "" {
			w(1, "filter xpath %s", s.Filter)
		}
		if s.SourceAddress != "" {
			w(1, "source-address %s", s.SourceAddress)
		}
		if s.SourceVRF != "" {
			w(1, "source-vrf %s", s.SourceVRF)
		}
		if s.Stream != "" {
			w(1, "stream %s", s.Stream)
		}
		if s.Period != 0 {
			w(1, "update-policy periodic %d", s.Period)
		} else if s.OnChange {
			w(1, "update-policy on-change")
		}
		for _, r := range s.Receivers {
			l := ""
			if r.Profile != "" {
				l += " profile " + r.Profile
			}
			if r.Path != "" {
				l += " path " + r.Path
			}
			w(1, "receiver ip address %s %d protocol %s%s", r.Address, r.Port, r.Protocol, l)
		}
	}
	sep()
}
