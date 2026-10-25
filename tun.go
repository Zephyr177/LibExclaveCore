/*
Copyright (C) 2021 by nekohasekai <contact-sagernet@sekai.icu>

This program is free software: you can redistribute it and/or modify
it under the terms of the GNU General Public License as published by
the Free Software Foundation, either version 3 of the License, or
(at your option) any later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with this program.  If not, see <https://www.gnu.org/licenses/>.
*/

package libexclavecore

import (
	"container/list"
	"context"
	"io"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/exclavenetwork/exclave-core/v5/app/proxyman/inbound"
	"github.com/exclavenetwork/exclave-core/v5/common/buf"
	v2log "github.com/exclavenetwork/exclave-core/v5/common/log"
	v2rayNet "github.com/exclavenetwork/exclave-core/v5/common/net"
	"github.com/exclavenetwork/exclave-core/v5/common/session"
	"github.com/exclavenetwork/exclave-core/v5/common/task"
	"github.com/exclavenetwork/exclave-core/v5/transport/internet"
	"github.com/exclavenetwork/libexclavecore/common"
	"github.com/exclavenetwork/libexclavecore/errors"
	"github.com/exclavenetwork/libexclavecore/nat"
	"github.com/exclavenetwork/libexclavecore/tun"
	"golang.org/x/sys/unix"
)

var _ tun.Handler = (*Tun2ray)(nil)

type Tun2ray struct {
	dev                 tun.Tun
	mtu                 int32
	addr4               netip.Addr
	addr6               netip.Addr
	dns4                netip.Addr
	dns6                netip.Addr
	v2ray               *V2RayInstance
	fakedns             bool
	sniffing            bool
	overrideDestination bool

	dumpUID      bool
	trafficStats bool
	uidDumper    inbound.UidDumper
	selfUID      int32

	pcap bool

	udpTableMu sync.Mutex
	udpTable   map[string]*writeQueue

	appStats  sync.Map
	lockTable sync.Map

	connectionsLock sync.Mutex
	connections     list.List

	protectServer io.Closer

	blockedUIDs map[int32]struct{}
}

type TunConfig struct {
	FileDescriptor      int32
	Protect             bool
	Protector           Protector
	MTU                 int32
	V2Ray               *V2RayInstance
	Addr4               string
	Addr6               string
	Dns4                string
	Dns6                string
	EnableIPv6          bool
	Implementation      int32
	FakeDNS             bool
	Sniffing            bool
	OverrideDestination bool
	Debug               bool
	DumpUID             bool
	TrafficStats        bool
	PCap                bool
	ProtectPath         string
	DiscardICMP         bool

	DiscardIPv6BasedOnNetwork bool

	BlockedUIDs *BlockedUIDList
}

type BlockedUIDList struct {
	blockUIDs map[int32]struct{}
}

func NewBlockedUIDList() *BlockedUIDList {
	return &BlockedUIDList{
		blockUIDs: map[int32]struct{}{},
	}
}

func (l *BlockedUIDList) Add(uid int32) {
	l.blockUIDs[uid] = struct{}{}
}

func NewTun2ray(config *TunConfig) (*Tun2ray, error) {
	if config.V2Ray.resolver == nil {
		panic("localResolver not set")
	}

	t := &Tun2ray{
		mtu:                 config.MTU,
		addr4:               netip.MustParseAddr(config.Addr4),
		addr6:               netip.MustParseAddr(config.Addr6),
		dns4:                netip.MustParseAddr(config.Dns4),
		v2ray:               config.V2Ray,
		sniffing:            config.Sniffing,
		overrideDestination: config.OverrideDestination,
		fakedns:             config.FakeDNS,
		dumpUID:             config.DumpUID,
		trafficStats:        config.TrafficStats,
		udpTable:            make(map[string]*writeQueue),
	}
	if len(config.Dns6) > 0 {
		t.dns6 = netip.MustParseAddr(config.Dns6)
	}

	var err error
	if config.DumpUID || config.TrafficStats || config.BlockedUIDs != nil {
		t.uidDumper, err = inbound.GetUidDumper()
		if err != nil {
			return nil, err
		}
		t.selfUID = int32(os.Getuid())
	}

	if config.BlockedUIDs != nil {
		t.blockedUIDs = config.BlockedUIDs.blockUIDs
	}

	discardIPv6Func := (func() bool)(nil)
	if config.DiscardIPv6BasedOnNetwork {
		discardIPv6Func = func() bool {
			return discardIPv6
		}
	}

	switch config.Implementation {
	case common.TunImplementationGVisor:
		if config.PCap {
			newError("pcap capture is not available with the sing-tun go stack, ignoring").AtWarning().WriteToLog()
		}

		t.dev, err = newSingTun(config, t, discardIPv6Func)
	case common.TunImplementationSystem:
		t.dev, err = nat.New(config.FileDescriptor, config.MTU, t, t.addr4, t.addr6, config.EnableIPv6, config.DiscardICMP, discardIPv6Func)
	case common.TunImplementationMIPS:
		if config.PCap {
			newError("pcap capture is not available with the mips stack, ignoring").AtWarning().WriteToLog()
		}

		t.dev, err = newMipsTun(config, t, discardIPv6Func)
	}
	if err != nil {
		return nil, err
	}

	if !config.Protect {
		config.Protector = &noopProtector{}
	}

	if len(config.ProtectPath) > 0 {
		t.protectServer = protectServer(config.ProtectPath, config.Protector)
	}

	internet.UseAlternativeSystemDialer(&protectedDialer{
		protector: config.Protector,
		resolver:  config.V2Ray.resolver,
	})

	return t, nil
}

func (t *Tun2ray) Close() error {
	internet.UseAlternativeSystemDialer(nil)
	common.CloseIgnore(t.dev)
	t.connectionsLock.Lock()
	for item := t.connections.Front(); item != nil; item = item.Next() {
		cancel := item.Value.(context.CancelFunc)
		cancel()
	}
	t.connectionsLock.Unlock()
	if t.protectServer != nil {
		_ = t.protectServer.Close()
	}
	return nil
}

func (t *Tun2ray) NewConnection(source v2rayNet.Destination, destination v2rayNet.Destination, conn net.Conn) {
	ib := &session.Inbound{
		Source:      source,
		Tag:         "tun",
		NetworkType: inbound.GetNetworkType(),
		SSID:        inbound.GetSSID(),
	}

	isDns := false
	if addr, err := netip.ParseAddr(destination.Address.String()); err == nil {
		isDns = addr == t.dns4 || (t.dns6.IsValid() && addr == t.dns6)
	}

	if isDns {
		if destination.Port != 53 {
			conn.Close()
			return
		}
		ib.Tag = "dns-in"
	}

	ctx := toContext(context.Background(), t.v2ray.core)
	ctx = session.ContextWithInbound(ctx, ib)
	ctx = session.ContextWithID(ctx, session.NewID())

	var uid int32
	if t.dumpUID || t.trafficStats || t.blockedUIDs != nil {
		u, err := t.uidDumper.DumpUid(unix.IPPROTO_TCP, source.Address.IP().String(), int32(source.Port), destination.Address.IP().String(), int32(destination.Port))
		if err != nil {
			u = -1
		}
		ib.UID = &u
		uid = u
		packageName, _ := t.uidDumper.GetPackageName(u)
		if t.blockedUIDs != nil {
			if _, ok := t.blockedUIDs[u]; ok {
				conn.Close()
				if len(packageName) == 0 {
					newError("blocked TCP from ", source.NetAddr(), " to ", destination.NetAddr(), " by ", u).AtInfo().WriteToLog()
				} else {
					newError("blocked TCP from ", source.NetAddr(), " to ", destination.NetAddr(), " by ", packageName, " (", u, ")").AtInfo().WriteToLog()
				}
				return
			}
		}
		if u != t.selfUID {
			if len(packageName) == 0 {
				newError("[TCP (", u, ")] ", source.NetAddr(), " ==> ", destination.NetAddr()).AtInfo().WriteToLog(errors.ExportIDToError(ctx))
			} else {
				newError("[TCP (", u, "/", packageName, ")] ", source.NetAddr(), " ==> ", destination.NetAddr()).AtInfo().WriteToLog(errors.ExportIDToError(ctx))
			}
		}
	}

	if !isDns && (t.sniffing || t.fakedns) {
		req := session.SniffingRequest{
			Enabled:      true,
			MetadataOnly: t.fakedns && !t.sniffing,
			RouteOnly:    !t.overrideDestination,
		}
		if t.fakedns {
			req.OverrideDestinationForProtocol = append(req.OverrideDestinationForProtocol, "fakedns")
		}
		if t.sniffing {
			req.OverrideDestinationForProtocol = append(req.OverrideDestinationForProtocol, "http", "tls")
		}
		ctx = session.ContextWithContent(ctx, &session.Content{
			SniffingRequest: req,
		})
	}

	if t.trafficStats && uid != t.selfUID {
		var stats *appStats
		if iStats, exists := t.appStats.Load(uid); exists {
			stats = iStats.(*appStats)
		} else {
			iCond, loaded := t.lockTable.LoadOrStore(uid, sync.NewCond(&sync.Mutex{}))
			cond := iCond.(*sync.Cond)
			if loaded {
				cond.L.Lock()
				cond.Wait()
				iStats, exists = t.appStats.Load(uid)
				if !exists {
					panic("unexpected sync read failed")
				}
				stats = iStats.(*appStats)
				cond.L.Unlock()
			} else {
				stats = &appStats{}
				t.appStats.Store(uid, stats)
				t.lockTable.Delete(uid)
				cond.Broadcast()
			}
		}
		atomic.AddInt32(&stats.tcpConn, 1)
		atomic.AddUint32(&stats.tcpConnTotal, 1)
		atomic.StoreInt64(&stats.deactivateAt, 0)
		defer func() {
			if atomic.AddInt32(&stats.tcpConn, -1)+atomic.LoadInt32(&stats.udpConn) == 0 {
				atomic.StoreInt64(&stats.deactivateAt, time.Now().Unix())
			}
		}()
		conn = &statsConn{conn, &stats.uplink, &stats.downlink}
	}

	var cancel context.CancelFunc
	ctx, cancel = context.WithCancel(ctx)
	t.connectionsLock.Lock()
	elem := t.connections.PushBack(cancel)
	t.connectionsLock.Unlock()

	ctx = v2log.ContextWithAccessMessage(ctx, &v2log.AccessMessage{
		From:   source,
		To:     destination,
		Status: v2log.AccessAccepted,
	})

	proxyConn, err := t.v2ray.dial(ctx, destination)
	if err != nil {
		newError(err).AtError().WriteToLog(errors.ExportIDToError(ctx))
		if handshakeConn, isHandshakeConn := conn.(interface {
			HandshakeFailure(error) error
		}); isHandshakeConn {
			_ = handshakeConn.HandshakeFailure(err)
		}
		common.CloseIgnore(conn)
		t.connectionsLock.Lock()
		t.connections.Remove(elem)
		t.connectionsLock.Unlock()
		return
	}
	defer common.CloseIgnore(proxyConn)
	_ = task.Run(ctx, func() error {
		_ = buf.Copy(buf.NewReader(conn), buf.NewWriter(proxyConn))
		return io.EOF
	}, func() error {
		_ = buf.Copy(buf.NewReader(proxyConn), buf.NewWriter(conn))
		return io.EOF
	})

	t.connectionsLock.Lock()
	t.connections.Remove(elem)
	t.connectionsLock.Unlock()
	common.CloseIgnore(conn)
}

type packet struct {
	data        *buf.Buffer
	destination v2rayNet.Destination
}

type writeQueue struct {
	packets chan *packet
	closed  chan struct{}
	senders sync.WaitGroup
}

func (t *Tun2ray) NewPacket(source v2rayNet.Destination, destination v2rayNet.Destination, data *buf.Buffer, writeBack func([]byte, *net.UDPAddr) (int, error)) {
	var initialUID *int32
	if t.blockedUIDs != nil {
		uid, err := t.uidDumper.DumpUid(unix.IPPROTO_UDP, source.Address.IP().String(), int32(source.Port), destination.Address.IP().String(), int32(destination.Port))
		if err != nil {
			uid = -1
		}
		if _, ok := t.blockedUIDs[uid]; ok {
			data.Release()
			packageName, _ := t.uidDumper.GetPackageName(uid)
			if len(packageName) == 0 {
				newError("blocked UDP from ", source.NetAddr(), " to ", destination.NetAddr(), " by ", uid).AtInfo().WriteToLog()
			} else {
				newError("blocked UDP from ", source.NetAddr(), " to ", destination.NetAddr(), " by ", packageName, " (", uid, ")").AtInfo().WriteToLog()
			}
			return
		}
		initialUID = &uid
	}

	natKey := source.NetAddr()

	t.udpTableMu.Lock()
	queue, loaded := t.udpTable[natKey]
	if !loaded {
		queue = &writeQueue{
			packets: make(chan *packet, 16),
			closed:  make(chan struct{}),
		}
		t.udpTable[natKey] = queue
		go t.newPacket(queue, source, destination, writeBack, initialUID)
	}
	queue.senders.Add(1)
	t.udpTableMu.Unlock()

	select {
	case <-queue.closed:
		data.Release()
	case queue.packets <- &packet{
		data:        data,
		destination: destination,
	}:
	}
	queue.senders.Done()
}

func (t *Tun2ray) closePacketQueue(natKey string, queue *writeQueue) {
	t.udpTableMu.Lock()
	if current, loaded := t.udpTable[natKey]; loaded && current == queue {
		delete(t.udpTable, natKey)
		close(queue.closed)
	}
	t.udpTableMu.Unlock()

	queue.senders.Wait()
	for {
		select {
		case packet := <-queue.packets:
			packet.data.Release()
		default:
			return
		}
	}
}

func (t *Tun2ray) newPacket(queue *writeQueue, source v2rayNet.Destination, destination v2rayNet.Destination, writeBack func([]byte, *net.UDPAddr) (int, error), initialUID *int32) {
	natKey := source.NetAddr()

	ib := &session.Inbound{
		Source:      source,
		Tag:         "tun",
		NetworkType: inbound.GetNetworkType(),
		SSID:        inbound.GetSSID(),
	}

	isDns := false
	if addr, err := netip.ParseAddr(destination.Address.String()); err == nil {
		isDns = addr == t.dns4 || (t.dns6.IsValid() && addr == t.dns6)
	}

	if isDns {
		if destination.Port != 53 {
			t.closePacketQueue(natKey, queue)
			return
		}
		ib.Tag = "dns-in"
	}

	ctx := toContext(context.Background(), t.v2ray.core)
	ctx = session.ContextWithInbound(ctx, ib)
	ctx = session.ContextWithID(ctx, session.NewID())

	var uid int32
	if t.dumpUID || t.trafficStats || t.blockedUIDs != nil {
		if initialUID != nil {
			uid = *initialUID
		} else {
			dumpedUID, err := t.uidDumper.DumpUid(unix.IPPROTO_UDP, source.Address.IP().String(), int32(source.Port), destination.Address.IP().String(), int32(destination.Port))
			if err != nil {
				uid = -1
			} else {
				uid = dumpedUID
			}
		}
		ib.UID = &uid
		packageName, _ := t.uidDumper.GetPackageName(uid)
		if uid != t.selfUID {
			if len(packageName) == 0 {
				newError("[UDP (", uid, ")] ", source.NetAddr(), " ==> ", destination.NetAddr()).AtInfo().WriteToLog(errors.ExportIDToError(ctx))
			} else {
				newError("[UDP (", uid, "/", packageName, ")] ", source.NetAddr(), " ==> ", destination.NetAddr()).AtInfo().WriteToLog(errors.ExportIDToError(ctx))
			}
		}
	}

	if !isDns && (t.sniffing || t.fakedns) {
		req := session.SniffingRequest{
			Enabled:      true,
			MetadataOnly: t.fakedns && !t.sniffing,
			RouteOnly:    !t.overrideDestination,
		}
		if t.fakedns {
			req.OverrideDestinationForProtocol = append(req.OverrideDestinationForProtocol, "fakedns")
		}
		if t.sniffing {
			req.OverrideDestinationForProtocol = append(req.OverrideDestinationForProtocol, "quic")
		}
		ctx = session.ContextWithContent(ctx, &session.Content{
			SniffingRequest: req,
		})
	}

	ctx = v2log.ContextWithAccessMessage(ctx, &v2log.AccessMessage{
		From:   source,
		To:     destination,
		Status: v2log.AccessAccepted,
	})

	var cancel context.CancelFunc
	ctx, cancel = context.WithCancel(ctx)
	t.connectionsLock.Lock()
	elem := t.connections.PushBack(cancel)
	t.connectionsLock.Unlock()
	defer func() {
		cancel()
		t.connectionsLock.Lock()
		t.connections.Remove(elem)
		t.connectionsLock.Unlock()
	}()

	conn, err := t.v2ray.dialUDP(ctx, destination, time.Second*300)
	if err != nil {
		newError(err).AtError().WriteToLog(errors.ExportIDToError(ctx))
		t.closePacketQueue(natKey, queue)
		return
	}

	if t.trafficStats && uid != t.selfUID {
		var stats *appStats
		if iStats, exists := t.appStats.Load(uid); exists {
			stats = iStats.(*appStats)
		} else {
			iCond, loaded := t.lockTable.LoadOrStore(uid, sync.NewCond(&sync.Mutex{}))
			cond := iCond.(*sync.Cond)
			if loaded {
				cond.L.Lock()
				cond.Wait()
				iStats, exists = t.appStats.Load(uid)
				if !exists {
					panic("unexpected sync read failed")
				}
				stats = iStats.(*appStats)
				cond.L.Unlock()
			} else {
				stats = &appStats{}
				t.appStats.Store(uid, stats)
				t.lockTable.Delete(uid)
				cond.Broadcast()
			}
		}
		atomic.AddInt32(&stats.udpConn, 1)
		atomic.AddUint32(&stats.udpConnTotal, 1)
		atomic.StoreInt64(&stats.deactivateAt, 0)
		defer func() {
			if atomic.AddInt32(&stats.udpConn, -1)+atomic.LoadInt32(&stats.tcpConn) == 0 {
				atomic.StoreInt64(&stats.deactivateAt, time.Now().Unix())
			}
		}()
		conn = &statsPacketConn{conn, &stats.uplink, &stats.downlink}
	}

	go func() {
		for {
			select {
			case <-queue.closed:
				return
			case packet := <-queue.packets:
				_, err := conn.WriteTo(packet.data.Bytes(), &net.UDPAddr{
					IP:   packet.destination.Address.IP(),
					Port: int(packet.destination.Port),
				})
				packet.data.Release()
				if err != nil {
					return
				}
			}
		}
	}()

	buffer := buf.NewWithSize(t.mtu)
	for {
		buffer.Clear()
		buffer.Resize(0, t.mtu)
		n, addr, err := conn.ReadFrom(buffer.Bytes())
		if err != nil {
			break
		}
		buffer.Resize(0, int32(n))
		if addr, ok := addr.(*net.UDPAddr); ok {
			_, err = writeBack(buffer.Bytes(), addr)
		} else {
			_, err = writeBack(buffer.Bytes(), nil)
		}
		if err != nil {
			break
		}
	}
	buffer.Release()

	t.closePacketQueue(natKey, queue)

	common.CloseIgnore(conn)
}
