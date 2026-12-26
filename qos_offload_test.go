package main

import (
	"reflect"
	"slices"
	"strings"
	"testing"
)

const qosOffloadText = `router-id 192.0.2.1
class-map match-any VOICE
 match dscp ef
policy-map MARK
 class class-default
  set dscp af41
policy-map POLICE
 class VOICE
  police cir 1000000 bc 15000 conform-action transmit exceed-action drop
policy-map COUNT
 class VOICE
policy-map QUEUES
 class VOICE
  priority 1000
policy-map WAN
 class class-default
  shape average 4000000
  service-policy QUEUES
policy-map SHAPE
 class class-default
  shape average 4000000
policy-map CAKE
 class class-default
  shape average 4000000
  fair-queue cake
policy-map COS
 class class-default
  set cos 3
policy-map QUEUEMARK
 class class-default
  shape average 4000000
  set dscp af41
firewall
 acceleration flowtable
interface eth0
 ip address 192.0.2.1 255.255.255.0
 firewall acceleration flowtable
interface eth1
 ip address 10.1.0.1 255.255.255.0
 firewall acceleration flowtable
interface eth1.10
 encapsulation dot1Q 10
 ip address 10.1.10.1 255.255.255.0
 firewall acceleration flowtable
`

// Whatever a service policy does in the kernel's hooks, offloaded packets would miss.
func TestQoSPolicyKeepsFlowtableAway(t *testing.T) {
	old := fwLinkPresent
	fwLinkPresent = func(string) bool { return true }
	defer func() { fwLinkPresent = old }()
	for _, x := range []struct {
		lines string // of interface eth1
		out   []string
	}{
		{"", nil},
		{"service-policy output MARK", []string{"eth1"}},
		{"service-policy input MARK", []string{"eth1"}},
		{"service-policy output POLICE", []string{"eth1"}},
		{"service-policy input POLICE", []string{"eth1"}},
		{"service-policy output COUNT", []string{"eth1"}},
		{"service-policy input COUNT", []string{"eth1"}},
		{"service-policy output QUEUES", []string{"eth1"}},
		{"service-policy output WAN", []string{"eth1"}},
		{"service-policy output QUEUEMARK", []string{"eth1"}},
		{"service-policy input QUEUEMARK", []string{"eth1"}},
		// the VLANs of the port share these
		{"service-policy output COS", []string{"eth1", "eth1.10"}},
		// one queue for all, and queues for received traffic, need no hook
		{"service-policy output SHAPE", nil},
		{"service-policy output CAKE", nil},
		{"service-policy input WAN", nil},
		{"service-policy input SHAPE", nil},
	} {
		text := qosOffloadText
		if x.lines != "" {
			text += "interface eth1\n " + x.lines + "\n"
		}
		c := mustIOS(t, text)
		var out []string
		for n, why := range qosNoOffload(c) {
			out = append(out, n)
			if !strings.Contains(why, x.lines) {
				t.Errorf("%s: the reason for %s is %q", x.lines, n, why)
			}
		}
		slices.Sort(out)
		if !slices.Equal(out, x.out) {
			t.Errorf("%q keeps %v out of the flowtable, want %v", x.lines, out, x.out)
		}
		script, err := compileRouterFirewall(c)
		if err != nil {
			t.Fatal(err)
		}
		_, ft, _ := strings.Cut(script, "flowtable ft {")
		ft, _, _ = strings.Cut(ft, "}")
		for _, n := range []string{"eth0", "eth1", "eth1.10"} {
			if in := strings.Contains(script, "flowtable ft {") && strings.Contains(ft+" }", `"`+n+`"`); in == slices.Contains(x.out, n) {
				t.Errorf("%q: %s in the flowtable: %v\n%s", x.lines, n, in, ft)
			}
		}
	}
}

// A policy that comes or goes loads the ruleset again, which also empties the flowtable.
func TestQoSPolicyReloadsFlowtable(t *testing.T) {
	a := mustIOS(t, qosOffloadText)
	b := mustIOS(t, qosOffloadText+"interface eth1\n service-policy output MARK\n")
	if reflect.DeepEqual(firewallSpec(a), firewallSpec(b)) {
		t.Error("attaching a policy does not change the firewall's unit")
	}
	b = mustIOS(t, qosOffloadText+"interface eth1\n service-policy output SHAPE\n")
	if !reflect.DeepEqual(firewallSpec(a), firewallSpec(b)) {
		t.Error("a shaper loads the ruleset again, without need")
	}
}
