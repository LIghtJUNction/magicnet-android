//go:build ignore

// Offline Tailscale control plane and peer for test-tailscale-direct.sh.
// Built against the pinned peer module, separately from the device under test.
package main

import (
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"time"

	"tailscale.com/net/netns"
	"tailscale.com/tailcfg"
	"tailscale.com/tsnet"
	"tailscale.com/tstest/integration/testcontrol"
)

func must(e error) {
	if e != nil {
		log.Fatal(e)
	}
}

func main() {
	home := os.Getenv("HOME")
	if home == "" || os.Getenv("MAGICNET_TEST_PEER") != "isolated" {
		log.Fatal("run scripts/test-tailscale-direct.sh")
	}
	netns.SetEnabled(false)
	const ctrl = "http://203.0.113.1:8888"
	c := &testcontrol.Server{
		ExplicitBaseURL:  ctrl,
		AllOnline:        true,
		AllNodesSameUser: true,
		DERPMap:          &tailcfg.DERPMap{Regions: map[tailcfg.DERPRegionID]*tailcfg.DERPRegion{}},
		MagicDNSDomain:   "isolated.ts.net",
	}
	control, err := net.Listen("tcp", "203.0.113.1:8888")
	must(err)
	go func() { must(http.Serve(control, c)) }()
	s := &tsnet.Server{Hostname: "offline-peer", ControlURL: ctrl, Dir: home + "/peer-data", Ephemeral: true, Port: 42222, Logf: log.Printf}
	defer s.Close()
	// With no DERP regions, wait for an assigned address rather than
	// waiting for Running before the first peer has even joined.
	must(s.Start())
	for i := 0; i < 100; i++ {
		a, _ := s.TailscaleIPs()
		if a.Is4() {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	listener, err := s.Listen("tcp", ":8080")
	must(err)
	lc, err := s.LocalClient()
	must(err)
	v4, _ := s.TailscaleIPs()
	if !v4.Is4() {
		log.Fatal("no peer IPv4")
	}
	must(os.WriteFile(home+"/ip", []byte(v4.String()+"\n"), 0600))
	must(http.Serve(listener, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		addr := ""
		st, e := lc.Status(r.Context())
		if e == nil {
			for _, p := range st.Peer {
				if p.CurAddr != "" {
					addr = p.CurAddr
					break
				}
			}
		}
		fmt.Fprintf(w, "OK:%s:%s\n", r.URL.Path, addr)
	})))
}
