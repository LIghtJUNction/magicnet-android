//go:build with_tailscale && with_ebpf && linux

// This test runs inside the pinned sing-box package via go test -overlay.
package tailscale

import (
	"context"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/control"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/tailscale/net/netmon"
	"github.com/sagernet/tailscale/util/eventbus"
)

type fixtureRoute struct {
	tun.DefaultInterfaceMonitor
	current atomic.Pointer[control.Interface]
}

func (r *fixtureRoute) DefaultInterface() *control.Interface { return r.current.Load() }

// Regression for MagicNet #472. One CLI binding, no platform interface, no
// Tailnet credentials. Observe the real netmon decision, not just the getter.
func TestMagicNetDefaultRouteRebind(t *testing.T) {
	wifi := control.Interface{Index: 11, Name: "wlan_fixture", Flags: net.FlagUp | net.FlagBroadcast,
		Addresses: []netip.Prefix{netip.MustParsePrefix("192.0.2.1/24")}}
	cell := control.Interface{Index: 12, Name: "rmnet_fixture", Flags: net.FlagUp | net.FlagBroadcast,
		Addresses: []netip.Prefix{netip.MustParsePrefix("198.51.100.1/24")}}
	route := new(fixtureRoute)
	route.current.Store(&wifi)
	finder := control.NewDefaultInterfaceFinder()
	finder.UpdateInterfaces([]control.Interface{wifi, cell})
	ctx := service.ContextWith[adapter.NetworkManager](context.Background(), &bindingTestNetwork{finder: finder, monitor: route})
	binding, err := newSystemBinding(ctx, log.NewNOPFactory().Logger())
	if err != nil {
		t.Fatal(err)
	}
	bus := eventbus.New()
	defer bus.Close()
	monitor, err := netmon.New(bus, func(string, ...any) {}, binding.hooks(nil))
	if err != nil {
		t.Fatal(err)
	}
	defer monitor.Close()
	if monitor.InterfaceState().DefaultRouteInterface != wifi.Name {
		t.Fatal("wrong initial route")
	}
	defer binding.watch(monitor)()
	deltas := make(chan *netmon.ChangeDelta, 8)
	defer monitor.RegisterChangeCallback(func(d *netmon.ChangeDelta) {
		if d.DefaultInterfaceChanged {
			select {
			case deltas <- d:
			default:
			}
		}
	})()
	monitor.Start()
	for _, target := range []*control.Interface{&cell, &wifi} {
		route.current.Store(target)
		if target == &cell {
			finder.UpdateInterfaces([]control.Interface{cell})
		} else {
			finder.UpdateInterfaces([]control.Interface{wifi, cell})
		}
		select {
		case d := <-deltas:
			if d.DefaultRouteInterface != target.Name || !d.RebindLikelyRequired {
				t.Fatalf("want rebind to %s, got %s (rebind=%v)", target.Name, d.DefaultRouteInterface, d.RebindLikelyRequired)
			}
		case <-time.After(4 * time.Second):
			t.Fatalf("default route change to %s did not trigger netmon", target.Name)
		}
	}
}
