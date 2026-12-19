package main

// BGP Administrative Shutdown Communication (RFC 8203, lengthened to 255 bytes by
// RFC 9003): "neighbor X shutdown message TEXT" sends Cease, Administrative
// Shutdown, with the text; a text received with Cease subcode 2 (shutdown) or 4
// (reset) is logged and shown as the neighbor's last error.

import (
	"fmt"
	"net/netip"
	"strings"
	"unicode/utf8"
)

const ceaseAdminShutdown, ceaseAdminReset = 2, 4

// shutdownNotification is the Cease a neighbor gets when it is shut down.
func shutdownNotification(msg string) *notifyError {
	if msg == "" {
		return notif(6, ceaseAdminShutdown)
	}
	return notif(6, ceaseAdminShutdown, append([]byte{byte(len(msg))}, msg...)...)
}

// shutdownText is the communication a Cease carries, "" if none or malformed.
func shutdownText(n *notifyError) string {
	if n.Code != 6 || n.Subcode != ceaseAdminShutdown && n.Subcode != ceaseAdminReset || len(n.Data) < 1 {
		return ""
	}
	l := int(n.Data[0])
	if l == 0 || l+1 > len(n.Data) || !utf8.Valid(n.Data[1:1+l]) {
		return ""
	}
	return string(n.Data[1 : 1+l])
}

// keepShutdownText keeps a peer's shutdown communication as the last error while
// connection attempts fail (a shut down peer refuses them, or accepts and closes:
// EOF), so that "Last reset" still says why. An established session clears it.
func keepShutdownText(last, next string) string {
	if strings.HasPrefix(last, "received NOTIFICATION: Cease (subcode 2): ") {
		return last
	}
	return next
}

func validateShutdownMessage(n NeighborConfig) error {
	if n.ShutdownMessage == "" {
		return nil
	}
	if !n.Shutdown {
		return fmt.Errorf("neighbor %s: shutdown message without shutdown", n.Address)
	}
	if len(n.ShutdownMessage) > 255 || !utf8.ValidString(n.ShutdownMessage) {
		return fmt.Errorf("neighbor %s: shutdown message must be at most 255 bytes of UTF-8", n.Address)
	}
	return nil
}

// adminShutdown sends the shutdown communication to the sessions of a neighbor
// that is being shut down, before it is taken down with the new configuration.
func (b *BGP) adminShutdown(a netip.Addr, p *Peer, msg string) {
	if p == nil {
		return
	}
	p.mu.Lock()
	var ss []*session
	for s := range p.sessions {
		ss = append(ss, s)
	}
	p.mu.Unlock()
	if len(ss) > 0 {
		b.log.Info("neighbor shut down", "peer", a, "message", msg)
	}
	for _, s := range ss {
		s.abort(shutdownNotification(msg))
	}
}
