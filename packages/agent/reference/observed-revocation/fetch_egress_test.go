package revocation

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const (
	responderName   = "pki.example.test"
	typeA, typeAAAA = 1, 28
)

// dnsStub replaces the system resolver, so a test sees every lookup and can
// change the answer between two of them.
type dnsStub struct {
	mu      sync.Mutex
	queries []string
	answer  func(earlier int) []string
}

func newDNSStub(t *testing.T, answer func(earlier int) []string) *dnsStub {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	stub := &dnsStub{answer: answer}
	previous := net.DefaultResolver
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "udp", conn.LocalAddr().String())
	}}
	t.Cleanup(func() { net.DefaultResolver = previous; _ = conn.Close() })
	go func() {
		buffer := make([]byte, 1500)
		for {
			size, from, err := conn.ReadFrom(buffer)
			if err != nil {
				return
			}
			if reply := stub.reply(buffer[:size]); reply != nil {
				_, _ = conn.WriteTo(reply, from)
			}
		}
	}()
	return stub
}

// reply answers one A or AAAA question. The two questions of a lookup receive
// the same generation of addresses.
func (s *dnsStub) reply(query []byte) []byte {
	end, labels := 12, []string{}
	for end < len(query) && query[end] != 0 {
		next := end + 1 + int(query[end])
		if next >= len(query) {
			return nil
		}
		labels = append(labels, string(query[end+1:next]))
		end = next
	}
	if end+5 > len(query) {
		return nil
	}
	kind, question := binary.BigEndian.Uint16(query[end+1:]), query[12:end+5]
	seen := strings.Join(labels, ".") + map[uint16]string{typeA: " A", typeAAAA: " AAAA"}[kind]
	s.mu.Lock()
	earlier := 0
	for _, query := range s.queries {
		if query == seen {
			earlier++
		}
	}
	s.queries = append(s.queries, seen)
	addresses := s.answer(earlier)
	s.mu.Unlock()
	var records []byte
	count := 0
	for _, value := range addresses {
		ip := netip.MustParseAddr(value)
		if ip.Is4() != (kind == typeA) {
			continue
		}
		count++
		data := ip.AsSlice()
		records = append(records, 0xc0, 12, 0, byte(kind), 0, 1, 0, 0, 0, 0, 0, byte(len(data)))
		records = append(records, data...)
	}
	reply := append([]byte{query[0], query[1], 0x81, 0x80, 0, 1, 0, byte(count), 0, 0, 0, 0}, question...)
	return append(reply, records...)
}

func (s *dnsStub) count(suffix string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	total := 0
	for _, query := range s.queries {
		if query == responderName+suffix {
			total++
		}
	}
	return total
}

func fixed(addresses ...string) func(int) []string { return func(int) []string { return addresses } }

// Discovery alone must stay silent: even the name of an unapproved server is
// not looked up.
func TestUnapprovedOriginIsNeverResolved(t *testing.T) {
	stub := newDNSStub(t, fixed("169.254.169.254"))
	raw := "http://" + responderName + "/ca.crl"
	for _, allowed := range [][]string{nil, {"http://other.example.test"}, {"https://" + responderName}, {"http://" + responderName + ":8080"}} {
		if _, err := FetchPublicStatus(context.Background(), raw, allowed, nil, nil); reasonFor(err) != ReasonOriginNotAllowed {
			t.Fatalf("got %v with %v", err, allowed)
		}
	}
	leaf := newTestPKI(t).leaf(t, []string{raw}, []string{raw})
	if endpoints, _ := DescribeEndpoints(leaf, nil, []string{"http://" + responderName}); len(endpoints) != 2 || endpoints[0].Approval != ApprovalApproved {
		t.Fatalf("got %+v", endpoints)
	}
	if got := stub.count(" A") + stub.count(" AAAA"); got != 0 {
		t.Fatalf("%d lookups before approval", got)
	}
	// Positive control: the same resolver sees an approved origin.
	if _, err := FetchPublicStatus(context.Background(), raw, []string{"http://" + responderName}, nil, nil); reasonFor(err) != ReasonResponderAddressDenied {
		t.Fatalf("got %v", err)
	}
	if stub.count(" A") != 1 {
		t.Fatal("the resolver stub is not in use")
	}
}

func TestApprovedNameCannotReachDeniedAddresses(t *testing.T) {
	var hits atomic.Int32
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }), ReadHeaderTimeout: time.Second}
	go func() { _ = server.Serve(listener) }()
	defer server.Close()
	_, port, _ := net.SplitHostPort(listener.Addr().String())
	origin := "http://" + net.JoinHostPort(responderName, port)
	for _, answer := range [][]string{
		{"127.0.0.1"}, {"::1"}, {"169.254.169.254"}, {"fe80::1"}, {"fd00:ec2::254"}, {"fd20:ce::254"}, {"100.100.100.200"}, {"168.63.129.16"}, {"0.0.0.0"},
		// One denied address refuses the whole answer, in any order.
		{"127.0.0.1", "192.0.2.1"}, {"192.0.2.1", "127.0.0.1"}, {"192.0.2.1", "fd00:ec2::254"},
	} {
		newDNSStub(t, fixed(answer...))
		if _, err := FetchPublicStatus(context.Background(), origin+"/ca.crl", []string{origin}, nil, nil); reasonFor(err) != ReasonResponderAddressDenied {
			t.Errorf("%v: got %v", answer, err)
		}
	}
	if hits.Load() != 0 {
		t.Fatalf("a denied address received %d requests", hits.Load())
	}
}

// privateTestAddress needs the same caller-selected interface as
// TestNetworkCRLAndOCSP, because loopback is always refused.
func privateTestAddress(t *testing.T) string {
	t.Helper()
	ip := os.Getenv("CERTOPS_REVOCATION_TEST_IP")
	if ip == "" {
		t.Skip("set CERTOPS_REVOCATION_TEST_IP to a private test interface")
	}
	if parsed := net.ParseIP(ip); parsed == nil || !parsed.IsPrivate() {
		t.Fatal("test interface must be a private IP")
	}
	return ip
}

func serveText(t *testing.T, address, body string, hits *atomic.Int32) string {
	t.Helper()
	listener, err := net.Listen("tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		_, _ = io.WriteString(w, body)
	}), ReadHeaderTimeout: time.Second}
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() { _ = server.Close() })
	return listener.Addr().String()
}

// The name resolves to an allowed address, then to loopback. The connection
// must use the address that was checked, and a later fetch must check again.
func TestNameCannotChangeAddressAfterTheCheck(t *testing.T) {
	ip := privateTestAddress(t)
	var checked, rebound atomic.Int32
	_, port, _ := net.SplitHostPort(serveText(t, net.JoinHostPort(ip, "0"), "checked", &checked))
	serveText(t, net.JoinHostPort("127.0.0.1", port), "rebound", &rebound)
	stub := newDNSStub(t, func(earlier int) []string {
		if earlier == 0 {
			return []string{ip}
		}
		return []string{"127.0.0.1"}
	})
	origin := "http://" + net.JoinHostPort(responderName, port)
	body, err := FetchPublicStatus(context.Background(), origin+"/ca.crl", []string{origin}, nil, nil)
	if err != nil || string(body) != "checked" || stub.count(" A") != 1 {
		t.Fatalf("got %q, %v after %d lookups", body, err, stub.count(" A"))
	}
	if _, err = FetchPublicStatus(context.Background(), origin+"/ca.crl", []string{origin}, nil, nil); reasonFor(err) != ReasonResponderAddressDenied {
		t.Fatalf("second fetch: got %v", err)
	}
	if checked.Load() != 1 || rebound.Load() != 0 {
		t.Fatalf("checked address: %d requests, changed address: %d", checked.Load(), rebound.Load())
	}
}

func TestResponderCannotHoldTheCheck(t *testing.T) {
	ip := privateTestAddress(t)
	listener, err := net.Listen("tcp", net.JoinHostPort(ip, "0"))
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for r.Context().Err() == nil {
			_, _ = w.Write([]byte{0})
			_ = http.NewResponseController(w).Flush()
			time.Sleep(100 * time.Millisecond)
		}
	}), ReadHeaderTimeout: time.Second}
	go func() { _ = server.Serve(listener) }()
	defer server.Close()
	origin := (&url.URL{Scheme: "http", Host: listener.Addr().String()}).String()
	started := time.Now()
	_, err = FetchPublicStatus(context.Background(), origin, []string{origin}, nil, nil)
	if elapsed := time.Since(started); reasonFor(err) != ReasonResponderUnreachable || elapsed < 14*time.Second || elapsed > 20*time.Second {
		t.Fatalf("got %v after %s", err, elapsed)
	}
}
