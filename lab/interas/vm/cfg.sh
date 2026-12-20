#!/bin/sh
# Configurations for the inter-AS scenarios. gocfg ROUTER prints bgprouter's IOS-style
# configuration of ROUTER for scenario $SC (A, B, C, or O = BGP-only: no IGP, no LDP);
# frrcfg ROUTER prints FRR's. The topology is in topo.sh.
#
# The lines that differ per option are in the go_asbr_*/go_pe_bgp functions below; they
# are the lines docs/interas.md shows next to their Cisco IOS equivalents.

# --- per-router facts ------------------------------------------------------------------
asn() {
  if [ "${SC:-}" = O ]; then # BGP-only: every router is an AS of its own
    case $1 in pe1) echo 64500 ;; pe2) echo 64501 ;; p1) echo 64502 ;; asbr1) echo 64503 ;; asbr2) echo 64504 ;; p2) echo 64505 ;; esac
    return
  fi
  case $1 in pe1|p1|asbr1) echo 64500 ;; *) echo 64501 ;; esac
}
peer_asn() { case $1 in pe1|p1|asbr1) echo 64501 ;; *) echo 64500 ;; esac; }
lo() { case $1 in pe1) echo 10.64.0.1 ;; p1) echo 10.64.0.2 ;; asbr1) echo 10.64.0.3 ;; pe2) echo 10.65.0.1 ;; p2) echo 10.65.0.2 ;; asbr2) echo 10.65.0.3 ;; esac; }
# IPv6 loopbacks: FRR negotiates VPNv6 only from a router with an IPv6 address
lo6() { case $1 in pe1) echo 2001:db8:64::1 ;; p1) echo 2001:db8:64::2 ;; asbr1) echo 2001:db8:64::3 ;; pe2) echo 2001:db8:65::1 ;; p2) echo 2001:db8:65::2 ;; asbr2) echo 2001:db8:65::3 ;; esac; }
# x of the 10.6x.0.0/16 of the router's AS; side 1 is ASBR1 on the inter-AS links
asx() { case $1 in pe1|p1|asbr1) echo 64 ;; *) echo 65 ;; esac; }
side() { case $1 in asbr1) echo 1 ;; *) echo 2 ;; esac; }
other_asbr() { case $1 in asbr1) echo asbr2 ;; *) echo asbr1 ;; esac; }
remote_pe() { case $1 in pe1|asbr1) echo pe2 ;; *) echo pe1 ;; esac; }
local_pe() { case $1 in asbr1) echo pe1 ;; *) echo pe2 ;; esac; }
local_asbr() { case $1 in pe1) echo asbr1 ;; *) echo asbr2 ;; esac; }
# core links: "IF ADDRESS COST" per router
core_links() {
  x=$(asx $1)
  case $1 in
  pe1|pe2) echo "1 10.$x.12.1 10"; echo "2 10.$x.13.1 100" ;;
  p1|p2) echo "1 10.$x.12.2 10"; echo "2 10.$x.23.2 10" ;;
  asbr1|asbr2) echo "1 10.$x.23.3 10"; echo "2 10.$x.13.3 100" ;;
  esac
}
# IGP: OSPF in AS 64500, IS-IS in AS 64501
igp() { [ "${SC:-}" = O ] && { echo none; return; }; case $(asx $1) in 64) echo ospf ;; *) echo isis ;; esac; }
nsap() { echo "49.0001.0100.$(asn $1 | cut -c1-4).$(lo $1 | awk -F. '{printf "%04d", $3*100+$4}').00"; }
# BGP-only: the eBGP neighbors of a router on its links, "ADDRESS ASN"
bo_peers() {
  case $1 in
  pe1) echo "10.64.12.2 $(asn p1)"; echo "10.64.13.3 $(asn asbr1)" ;;
  p1) echo "10.64.12.1 $(asn pe1)"; echo "10.64.23.3 $(asn asbr1)" ;;
  asbr1) echo "10.64.23.2 $(asn p1)"; echo "10.64.13.1 $(asn pe1)"; echo "10.66.0.2 $(asn asbr2)"; echo "10.66.1.2 $(asn asbr2)" ;;
  asbr2) echo "10.65.23.2 $(asn p2)"; echo "10.65.13.1 $(asn pe2)"; echo "10.66.0.1 $(asn asbr1)"; echo "10.66.1.1 $(asn asbr1)" ;;
  p2) echo "10.65.12.1 $(asn pe2)"; echo "10.65.23.3 $(asn asbr2)" ;;
  pe2) echo "10.65.12.2 $(asn p2)"; echo "10.65.13.3 $(asn asbr2)" ;;
  esac
}
# the eBGP neighbors of an ASBR on the untagged inter-AS links
ebgp_peers() { o=$((3 - $(side $1))); echo "10.66.0.$o 10.66.1.$o"; }


# --- bgprouter -------------------------------------------------------------------------
go_iface_igp() { # ROUTER COST
  if [ $(igp $1) = none ]; then
    echo " mpls bgp forwarding"
  elif [ $(igp $1) = ospf ]; then
    echo " ip ospf 1 area 0"; echo " ip ospf network point-to-point"
    echo " ip ospf hello-interval 1"; echo " ip ospf dead-interval 4"
    [ "${2:-10}" != 10 ] && echo " ip ospf cost $2"
  else
    echo " ip router isis"; echo " isis network point-to-point"
    echo " isis hello-interval 1"; echo " isis hello-multiplier 4"
    [ "${2:-10}" != 10 ] && echo " isis metric $2"
  fi
  return 0
}
go_vrfs() { # PE or option-A ASBR: VRFs red and blue
  a=$(asn $1) o=$(peer_asn $1) n=0
  case $1 in asbr*) n=1 ;; esac
  echo "vrf definition red"
  echo " rd $a:${n}1"
  echo " route-target export $a:1"
  echo " route-target import $a:1"
  # the PEs export a second route target; the other AS imports red by that one only
  case $1 in
  pe*) echo " route-target export $a:91"; echo " route-target import $o:91" ;;
  *) echo " route-target import $a:91" ;;
  esac
  echo "!"
  echo "vrf definition blue"
  echo " rd $a:${n}2"
  echo " route-target both $a:2"
  case $1 in pe*) echo " route-target import $o:2" ;; esac
  echo "!"
}
go_pe_ce() { # PE: the CE links
  p=10; [ $1 = pe2 ] && p=20
  for v in "5 red" "6 blue"; do
    set -- $v
    echo "interface GigabitEthernet0/0/$1"
    echo " vrf forwarding $2"
    echo " ip address 192.168.$p.1 255.255.255.0"
    echo " ipv6 address fd00:$p::1/64"
    echo "!"
  done
}
go_vrf_af() { # address families of the PE VRFs
  for v in red blue; do for f in ipv4 ipv6; do
    echo " address-family $f vrf $v"; echo "  redistribute connected"; echo " exit-address-family"
  done; done
}
go_ibgp() { # ROUTER PEER: the iBGP session over the loopbacks
  echo " neighbor $(lo $2) remote-as $(asn $1)"
  echo " neighbor $(lo $2) update-source Loopback0"
}
go_af() { # AF LINES...: an address family block
  echo " address-family $1"; shift
  for l; do echo "  $l"; done
  echo " exit-address-family"
}

gocfg() {
  r=$1
  echo "router-id $(lo $r)"
  echo "api socket /run/ia-$r.sock"
  echo "ip routing"
  echo "ipv6 unicast-routing"
  echo "!"
  case $r in pe*) go_vrfs $r ;; asbr*) [ $SC = A ] && go_vrfs $r ;; esac
  echo "interface Loopback0"
  echo " ip address $(lo $r) 255.255.255.255"
  [ -n "$(lo6 $r)" ] && echo " ipv6 address $(lo6 $r)/128"
  case $(igp $r) in ospf) echo " ip ospf 1 area 0" ;; isis) echo " ip router isis" ;; esac
  echo "!"
  core_links $r | while read i a c; do
    echo "interface GigabitEthernet0/0/$i"
    echo " ip address $a 255.255.255.0"
    go_iface_igp $r $c
    [ $(igp $r) = none ] || echo " mpls ip"
    echo "!"
  done
  case $r in pe*) go_pe_ce $r ;; asbr*) go_asbr_links $r ;; esac
  case $(igp $r) in
  ospf) echo "router ospf 1"; echo " passive-interface Loopback0"; echo "!" ;;
  isis) echo "router isis"; echo " net $(nsap $r)"; echo " is-type level-2-only"; echo " passive-interface Loopback0"; echo "!" ;;
  esac
  if [ $SC = O ]; then go_bgponly $r
  else case $r in pe*) go_pe_bgp $r ;; asbr*) go_asbr_bgp $r ;; esac; fi
  echo "end"
}

# inter-AS links of an ASBR, and the policy objects of scenario L
go_asbr_links() {
  r=$1 s=$(side $1)
  for i in 3 4; do
    n=$((i - 3))
    echo "interface GigabitEthernet0/0/$i"
    case $SC in
    A) echo " description to $(other_asbr $r): one subinterface per VRF" ;;
    B|C) echo " ip address 10.66.$n.$s 255.255.255.0"; echo " mpls bgp forwarding" ;;
    O) echo " ip address 10.66.$n.$s 255.255.255.0"; echo " mpls bgp forwarding" ;;
    esac
    echo "!"
    if [ $SC = A ]; then
      for v in "100 red" "200 blue"; do
        set -- $v
        echo "interface GigabitEthernet0/0/$i.$1"
        echo " encapsulation dot1Q $1"
        echo " vrf forwarding $2"
        echo " ip address 10.66.$(($1 + n)).$s 255.255.255.0"
        echo " ipv6 address 2001:db8:66:$(($1 + n))::$s/64"
        echo "!"
      done
    fi
  done
}

go_asbr_bgp() {
  r=$1 a=$(asn $1) o=$(peer_asn $1) pe=$(local_pe $1) s=$(side $1)
  echo "router bgp $a"
  echo " timers bgp 3 9"
  echo " no bgp default ipv4-unicast"
  case $SC in
  A)
    go_ibgp $r $pe
    go_af "vpnv4 unicast" "neighbor $(lo $pe) activate"
    go_af "vpnv6 unicast" "neighbor $(lo $pe) activate"
    oo=$((3 - s))
    for v in "100 red" "200 blue"; do
      set -- $v
      echo " address-family ipv4 vrf $2"
      for n in 0 1; do echo "  neighbor 10.66.$(($1 + n)).$oo remote-as $o"; echo "  neighbor 10.66.$(($1 + n)).$oo activate"; done
      echo " exit-address-family"
      echo " address-family ipv6 vrf $2"
      for n in 0 1; do echo "  neighbor 2001:db8:66:$(($1 + n))::$oo remote-as $o"; echo "  neighbor 2001:db8:66:$(($1 + n))::$oo activate"; done
      echo " exit-address-family"
    done
    ;;
  B)
    echo " no bgp default route-target filter"
    go_ibgp $r $pe
    for p in $(ebgp_peers $r); do echo " neighbor $p remote-as $o"; done
    for f in vpnv4 vpnv6; do
      set -- "neighbor $(lo $pe) activate" "neighbor $(lo $pe) next-hop-self"
      for p in $(ebgp_peers $r); do set -- "$@" "neighbor $p activate"; done
      go_af "$f unicast" "$@"
    done
    ;;
  C)
    go_ibgp $r $pe
    for p in $(ebgp_peers $r); do echo " neighbor $p remote-as $o"; done
    set -- "network $(lo $pe) mask 255.255.255.255" "neighbor $(lo $pe) activate" "neighbor $(lo $pe) send-label" "neighbor $(lo $pe) next-hop-self"
    for p in $(ebgp_peers $r); do set -- "$@" "neighbor $p activate" "neighbor $p send-label"; done
    go_af "ipv4 unicast" "$@"
    set -- "neighbor $(lo $pe) activate" "neighbor $(lo $pe) send-label" "neighbor $(lo $pe) next-hop-self"
    for p in $(ebgp_peers $r); do set -- "$@" "neighbor $p activate" "neighbor $p send-label"; done
    go_af "ipv6 unicast" "$@"
    ;;
  esac
  echo "!"
}

go_pe_bgp() {
  r=$1 a=$(asn $1) asbr=$(local_asbr $1) rpe=$(remote_pe $1)
  echo "router bgp $a"
  echo " timers bgp 3 9"
  echo " no bgp default ipv4-unicast"
  case $SC in
  A|B)
    go_ibgp $r $asbr
    go_af "vpnv4 unicast" "neighbor $(lo $asbr) activate"
    go_af "vpnv6 unicast" "neighbor $(lo $asbr) activate"
    ;;
  C)
    go_ibgp $r $asbr
    echo " neighbor $(lo $rpe) remote-as $(asn $rpe)"
    echo " neighbor $(lo $rpe) ebgp-multihop 255"
    echo " neighbor $(lo $rpe) update-source Loopback0"
    go_af "ipv4 unicast" "network $(lo $r) mask 255.255.255.255" "neighbor $(lo $asbr) activate" "neighbor $(lo $asbr) send-label"
    go_af "ipv6 unicast" "network $(lo6 $r)/128" "neighbor $(lo $asbr) activate" "neighbor $(lo $asbr) send-label"
    go_af "vpnv4 unicast" "neighbor $(lo $rpe) activate" "neighbor $(lo $rpe) next-hop-unchanged"
    go_af "vpnv6 unicast" "neighbor $(lo $rpe) activate" "neighbor $(lo $rpe) next-hop-unchanged"
    ;;
  esac
  go_vrf_af
  echo "!"
}

# BGP-only MPLS (scenario O): no IGP and no LDP. Every router is its own AS and runs
# eBGP labeled unicast (IPv4 and IPv6, send-label) with each neighbor on its links; the
# loopbacks are advertised with labels and every hop swaps them (next hop self, as eBGP
# does). The PEs run multihop eBGP VPNv4/VPNv6 between their loopbacks over that.
go_bgponly() {
  r=$1
  echo "router bgp $(asn $r)"
  echo " timers bgp 3 9"
  echo " no bgp default ipv4-unicast"
  bo_peers $r | while read a n; do echo " neighbor $a remote-as $n"; done
  case $r in pe*)
    rpe=$(remote_pe $r)
    echo " neighbor $(lo $rpe) remote-as $(asn $rpe)"
    echo " neighbor $(lo $rpe) ebgp-multihop 255"
    echo " neighbor $(lo $rpe) update-source Loopback0" ;;
  esac
  echo " address-family ipv4 unicast"
  echo "  network $(lo $r) mask 255.255.255.255"
  bo_peers $r | while read a n; do echo "  neighbor $a activate"; echo "  neighbor $a send-label"; done
  echo " exit-address-family"
  echo " address-family ipv6 unicast"
  [ -n "$(lo6 $r)" ] && echo "  network $(lo6 $r)/128"
  bo_peers $r | while read a n; do echo "  neighbor $a activate"; echo "  neighbor $a send-label"; done
  echo " exit-address-family"
  case $r in pe*)
    go_af "vpnv4 unicast" "neighbor $(lo $rpe) activate"
    go_af "vpnv6 unicast" "neighbor $(lo $rpe) activate"
    go_vrf_af ;;
  esac
  echo "!"
}

# --- FRR (third-party ASBR2, P2 and PE2 in AS 64501) -----------------------------------
frrcfg() {
  r=$1 a=$(asn $1) l=$(lo $1)
  echo "frr defaults traditional"
  echo "hostname $r"
  echo "!"
  echo "interface lo"; echo " ip address $l/32"; echo " ip router isis 1"; echo " isis passive"
  [ -n "$(lo6 $r)" ] && echo " ipv6 address $(lo6 $r)/128"
  echo "!"
  core_links $r | while read i ad c; do
    echo "interface eth$i"; echo " ip address $ad/24"; echo " ip router isis 1"; echo " isis network point-to-point"
    echo " isis hello-interval 1"; echo " isis hello-multiplier 4"
    [ "$c" != 10 ] && echo " isis metric $c"
    echo "!"
  done
  # "exit": vtysh would read the "mpls ldp" below as isisd's "mpls ldp-sync"
  echo "router isis 1"; echo " net $(nsap $r)"; echo " is-type level-2-only"; echo " metric-style wide"
  echo "exit"; echo "!"
  echo "mpls ldp"; echo " router-id $l"; echo " address-family ipv4"; echo "  discovery transport-address $l"
  core_links $r | while read i ad c; do echo "  interface eth$i"; done
  echo " exit-address-family"; echo "exit"; echo "!"
  case $r in
  asbr*) frr_asbr_bgp $r ;;
  pe*) frr_pe_bgp $r ;;
  esac
}
# IPv4-mapped next hops for VPNv6 over the IPv4 core
frr_nh6() { echo "route-map NH6 permit 10"; echo " set ipv6 next-hop global ::ffff:$(lo $1)"; echo "!"; }

frr_asbr_bgp() {
  r=$1 a=$(asn $1) o=$(peer_asn $1) pe=$(local_pe $1) s=$(side $1) oo=$((3 - $(side $1)))
  for i in 3 4; do
    n=$((i - 3))
    echo "interface eth$i"
    [ $SC = A ] || echo " ip address 10.66.$n.$s/24"
    case $SC in B|C) echo " mpls bgp forwarding" ;; esac
    # FRR passes an option B route's label on unchanged unless the interface the
    # route came in on allows label switching; with it, FRR swaps as IOS does
    [ $SC = B ] && echo " mpls bgp l3vpn-multi-domain-switching"
    echo "!"
    if [ $SC = A ]; then for v in 100 200; do
      echo "interface eth$i.$v"; echo " ip address 10.66.$((v + n)).$s/24"; echo " ipv6 address 2001:db8:66:$((v + n))::$s/64"; echo "!"
    done; fi
  done
  # and on the core links, for the routes from its PE
  [ $SC = B ] && for i in 1 2; do echo "interface eth$i"; echo " mpls bgp l3vpn-multi-domain-switching"; echo "!"; done
  frr_nh6 $r
  echo "router bgp $a"
  echo " bgp router-id $(lo $r)"
  echo " no bgp ebgp-requires-policy"
  echo " no bgp default ipv4-unicast"
  echo " timers bgp 3 9"
  echo " neighbor $(lo $pe) remote-as $a"; echo " neighbor $(lo $pe) update-source lo"
  case $SC in
  A)
    for f in "ipv4 vpn" "ipv6 vpn"; do
      echo " address-family $f"; echo "  neighbor $(lo $pe) activate"
      [ "$f" = "ipv6 vpn" ] && echo "  neighbor $(lo $pe) route-map NH6 out"
      echo " exit-address-family"
    done
    echo "!"
    for v in "100 red 1" "200 blue 2"; do
      set -- $v
      echo "router bgp $a vrf $2"
      echo " bgp router-id $(lo $r)"
      echo " no bgp ebgp-requires-policy"
      echo " timers bgp 3 9"
      for n in 0 1; do echo " neighbor 10.66.$(($1 + n)).$oo remote-as $o"; echo " neighbor 2001:db8:66:$(($1 + n))::$oo remote-as $o"; done
      for f in ipv4 ipv6; do
        echo " address-family $f unicast"
        for n in 0 1; do
          if [ $f = ipv4 ]; then echo "  neighbor 10.66.$(($1 + n)).$oo activate"; echo "  no neighbor 2001:db8:66:$(($1 + n))::$oo activate"
          else echo "  neighbor 2001:db8:66:$(($1 + n))::$oo activate"; fi
        done
        echo "  label vpn export auto"
        echo "  rd vpn export $a:1$3"
        echo "  rt vpn export $a:$3"
        if [ $2 = red ]; then echo "  rt vpn import $a:1 $a:91"; else echo "  rt vpn import $a:2"; fi
        echo "  export vpn"; echo "  import vpn"
        echo " exit-address-family"
      done
      echo "!"
    done
    ;;
  B)
    for p in $(ebgp_peers $r); do echo " neighbor $p remote-as $o"; done
    for f in "ipv4 vpn" "ipv6 vpn"; do
      echo " address-family $f"
      echo "  neighbor $(lo $pe) activate"; echo "  neighbor $(lo $pe) next-hop-self"
      [ "$f" = "ipv6 vpn" ] && echo "  neighbor $(lo $pe) route-map NH6 out"
      for p in $(ebgp_peers $r); do echo "  neighbor $p activate"; done
      echo " exit-address-family"
    done
    echo "!"
    ;;
  C)
    for p in $(ebgp_peers $r); do echo " neighbor $p remote-as $o"; done
    # The PE advertises its loopbacks in labeled unicast; FRR passes them on with
    # next hop self and a label of its own (a "network" here would get implicit null)
    for f in ipv4 ipv6; do
      echo " address-family $f labeled-unicast"
      echo "  neighbor $(lo $pe) activate"; echo "  neighbor $(lo $pe) next-hop-self"
      for p in $(ebgp_peers $r); do echo "  neighbor $p activate"; done
      echo " exit-address-family"
    done
    echo "!"
    ;;
  esac
}

frr_pe_bgp() {
  r=$1 a=$(asn $1) asbr=$(local_asbr $1) rpe=$(remote_pe $1) o=$(peer_asn $1)
  p=20; [ $r = pe1 ] && p=10
  for v in "5 red" "6 blue"; do set -- $v; echo "interface eth$1 vrf $2"; echo " ip address 192.168.$p.1/24"; echo " ipv6 address fd00:$p::1/64"; echo "!"; done
  frr_nh6 $r
  echo "router bgp $a"
  echo " bgp router-id $(lo $r)"
  echo " no bgp ebgp-requires-policy"
  echo " no bgp default ipv4-unicast"
  echo " timers bgp 3 9"
  case $SC in
  A|B) n=$(lo $asbr); echo " neighbor $n remote-as $a"; echo " neighbor $n update-source lo" ;;
  *) n=$(lo $rpe); echo " neighbor $n remote-as $o"; echo " neighbor $n ebgp-multihop 255"; echo " neighbor $n update-source lo"
     if [ $SC = C ]; then
       echo " neighbor $(lo $asbr) remote-as $a"; echo " neighbor $(lo $asbr) update-source lo"
       for f in ipv4 ipv6; do
         echo " address-family $f labeled-unicast"; echo "  neighbor $(lo $asbr) activate"
         # 6PE: the IPv4-mapped loopback as next hop, as for the VPN families
         [ $f = ipv6 ] && echo "  neighbor $(lo $asbr) route-map NH6 out"
         echo " exit-address-family"
       done
       echo " address-family ipv4 unicast"; echo "  network $(lo $r)/32"; echo " exit-address-family"
       echo " address-family ipv6 unicast"; echo "  network $(lo6 $r)/128"; echo " exit-address-family"
     fi ;;
  esac
  for f in "ipv4 vpn" "ipv6 vpn"; do
    echo " address-family $f"; echo "  neighbor $n activate"
    [ "$f" = "ipv6 vpn" ] && echo "  neighbor $n route-map NH6 out"
    echo " exit-address-family"
  done
  echo "!"
  for v in "red 1" "blue 2"; do
    set -- $v
    echo "router bgp $a vrf $1"
    echo " bgp router-id $(lo $r)"
    for f in ipv4 ipv6; do
      echo " address-family $f unicast"
      echo "  redistribute connected"
      echo "  label vpn export auto"
      echo "  rd vpn export $a:$2"
      if [ $1 = red ]; then echo "  rt vpn export $a:1 $a:91"; echo "  rt vpn import $a:1 $o:91"
      else echo "  rt vpn export $a:2"; echo "  rt vpn import $a:2 $o:2"; fi
      echo "  export vpn"; echo "  import vpn"
      echo " exit-address-family"
    done
    echo "!"
  done
}
