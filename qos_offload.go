package main

// Service policies and the flowtable (fwaccel.go). Offloaded packets skip the prerouting
// and postrouting hooks, where a service policy classifies, counts, polices and marks and
// where the queue of a class is chosen (qos_plan.go). The queues themselves are traffic
// control's and see every packet. So an interface stays out of the flowtable unless its
// policies need nothing from the hooks:
//
//   - output: one queue for everything (class-default with shape or cake, as a home uplink
//     has it). An unclassified packet takes the queue of class-default, the only one.
//   - input: queues only. Received packets come back from the ifb device after the point
//     where the flowtable takes packets, so those of this port are never offloaded, and
//     what the port sends has no business with the policy.
//
// lab/fwaccel/hooks.sh measures each of these with traffic.

import "fmt"

// qosNoOffload are the interfaces a service policy keeps out of the flowtable, and why.
func qosNoOffload(c *Config) map[string]string {
	out := map[string]string{}
	q := c.QoS
	if q == nil {
		return out
	}
	if p := planQoSPre(c); p != nil {
		for _, t := range p.Tunnels {
			out[t.Dev] = "qos pre-classify: offloaded packets would not be classified"
		}
	}
	for _, qi := range q.Interfaces {
		for _, x := range []struct{ dir, name, line string }{{qosDirIn, qi.Input, "input"}, {qosDirOut, qi.Output, "output"}} {
			pm := q.policyMap(x.name)
			if pm == nil || qosHookless(q, pm, x.dir) {
				continue
			}
			for _, d := range qosAt(c, pm, x.dir, qi.Name).devs { // VLANs that share the port's policy
				out[d.name] = fmt.Sprintf("service-policy %s %s: offloaded packets would not be classified, policed or marked", x.line, x.name)
			}
		}
	}
	return out
}

// qosHookless: all that the policy does, it does without looking at packets in a hook.
func qosHookless(q *QoSConfig, pm *QoSPolicyMap, dir string) bool {
	if !q.queuing(pm) || q.uses(pm, func(cl *QoSClass, _ *QoSClassMap) bool {
		return cl.Police != nil || cl.SetDSCP != nil || cl.SetPrecedence != nil || cl.SetCoS != nil
	}) {
		return false // a policy without any action is there to count
	}
	if dir == qosDirIn {
		return true
	}
	for nodes := qosTree(q, pm); len(nodes) > 0; nodes = nodes[0].Children {
		if len(nodes) > 1 {
			return false
		}
	}
	return true
}
