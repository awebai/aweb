package main

import (
	"fmt"
	"math/rand/v2"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
)

// fixturePort is a loopback port for a fixture's child server, which binds it
// by number. Picking a port by binding port 0 and closing it leaves it free
// for the next bind to port 0, here or in any other process: on a busy
// runner, another server was given a holder's port before the holder started
// (aweb-adzj.36). A fixture port therefore comes from below the ephemeral
// range, which a bind to port 0 never returns, and it stays held until its
// child is about to bind it. A child that restarts leaves it free only to a
// bind by number.
type fixturePort struct {
	Port     int
	listener net.Listener
}

// fixturePortLow is the bottom of the range fixture ports are picked from.
// The top is below the ephemeral range: Linux starts it at 32768 unless
// configured lower, macOS and Windows at 49152.
const fixturePortLow = 20000

var fixturePorts = struct {
	sync.Mutex
	held map[int]bool
}{held: map[int]bool{}}

func reserveFixturePort() (*fixturePort, error) {
	high, err := ephemeralPortStart()
	if err != nil {
		return nil, err
	}
	if high <= fixturePortLow+1000 {
		return nil, fmt.Errorf("the ephemeral port range starts at %d, leaving no fixture ports above %d", high, fixturePortLow)
	}
	fixturePorts.Lock()
	defer fixturePorts.Unlock()
	for range 1000 {
		port := fixturePortLow + rand.IntN(high-fixturePortLow)
		if fixturePorts.held[port] {
			continue
		}
		listener, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
		if err != nil {
			continue
		}
		fixturePorts.held[port] = true
		return &fixturePort{Port: port, listener: listener}, nil
	}
	return nil, fmt.Errorf("no free loopback port between %d and %d", fixturePortLow, high)
}

// ephemeralPortStart is where this machine's bind to port 0 starts.
func ephemeralPortStart() (int, error) {
	data, err := os.ReadFile("/proc/sys/net/ipv4/ip_local_port_range")
	if os.IsNotExist(err) {
		return 49152, nil
	}
	if err != nil {
		return 0, err
	}
	fields := strings.Fields(string(data))
	if len(fields) != 2 {
		return 0, fmt.Errorf("ip_local_port_range reads %q", data)
	}
	return strconv.Atoi(fields[0])
}

// Address is the port's loopback host:port.
func (p *fixturePort) Address() string {
	return net.JoinHostPort("127.0.0.1", strconv.Itoa(p.Port))
}

// release lets the child bind the port: call it just before starting the
// child. It is safe to call again.
func (p *fixturePort) release() {
	if p.listener != nil {
		_ = p.listener.Close()
		p.listener = nil
	}
}

// done returns the port once its child has stopped for good.
func (p *fixturePort) done() {
	p.release()
	fixturePorts.Lock()
	delete(fixturePorts.held, p.Port)
	fixturePorts.Unlock()
}
