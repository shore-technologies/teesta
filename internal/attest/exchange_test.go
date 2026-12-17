package attest

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"strings"
	"testing"
	"time"
)

func exchangeRequestFixture() Request {
	return Request{Nonce: bytes.Repeat([]byte{0x21}, 32), KeyHash: bytes.Repeat([]byte{0x22}, KeyHashSize), UserData: []byte("exchange"), TEE: "nitro"}
}

func exchangeEvidence(request Request) Evidence {
	return Evidence{Version: EvidenceVersion, TEE: "nitro", Nonce: request.Nonce, KeyHash: request.KeyHash, UserData: request.UserData, Report: []byte("document")}
}

func TestRequestCarriesTheTEEAndRejectsInvalidNames(t *testing.T) {
	request := exchangeRequestFixture()
	body, err := MarshalRequest(request)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := UnmarshalRequest(body)
	if err != nil || decoded.TEE != "nitro" || !bytes.Equal(decoded.Nonce, request.Nonce) || !bytes.Equal(decoded.UserData, request.UserData) {
		t.Fatalf("decoded request = %#v, %v", decoded, err)
	}
	image, err := EncodeRequest(request)
	if err != nil {
		t.Fatal(err)
	}
	if fromDisk, err := DecodeRequest(bytes.NewReader(image)); err != nil || fromDisk.TEE != "nitro" {
		t.Fatalf("request from a disk = %#v, %v", fromDisk, err)
	}
	withoutTEE, err := MarshalRequest(Request{Nonce: request.Nonce})
	if err != nil || strings.Contains(string(withoutTEE), "tee") {
		t.Fatalf("request without a TEE = %s, %v", withoutTEE, err)
	}
	for _, name := range []string{"SEV", "sev snp", "sev_snp", "../x", strings.Repeat("a", 33)} {
		if ValidTEEName(name) {
			t.Errorf("TEE name %q was accepted", name)
		}
		bad := request
		bad.TEE = name
		if _, err := MarshalRequest(bad); err == nil {
			t.Errorf("a request for TEE %q was encoded", name)
		}
		document, _ := json.Marshal(map[string]string{"nonce": strings.Repeat("21", 32), "tee": name})
		if _, err := UnmarshalRequest(document); err == nil {
			t.Errorf("a request for TEE %q was decoded", name)
		}
	}
}

type selectTestCollector struct {
	tee       string
	available bool
}

func (collector selectTestCollector) TEE() string { return collector.tee }
func (collector selectTestCollector) Available() (bool, string) {
	if collector.available {
		return true, "available"
	}
	return false, "no device"
}
func (selectTestCollector) Collect(context.Context, [64]byte) ([]byte, [][]byte, error) {
	return []byte("report"), nil, nil
}

func TestSelectCollectorByName(t *testing.T) {
	for _, collector := range []selectTestCollector{{"select-present", true}, {"select-absent", false}} {
		if _, exists := CollectorFor(collector.tee); !exists {
			if err := RegisterCollector(collector); err != nil {
				t.Fatal(err)
			}
		}
	}
	if collector, err := SelectCollector("select-present"); err != nil || collector.TEE() != "select-present" {
		t.Fatalf("SelectCollector = %v, %v", collector, err)
	}
	if _, err := SelectCollector("select-absent"); err == nil || !strings.Contains(err.Error(), "no select-absent interface is usable: no device") {
		t.Fatalf("unavailable collector: %v", err)
	}
	if _, err := SelectCollector("select-unknown"); err == nil || !strings.Contains(err.Error(), `collects no "select-unknown" evidence`) {
		t.Fatalf("unknown collector: %v", err)
	}
	// Without a name the first usable interface is taken.
	if collector, err := SelectCollector(""); err != nil || collector.TEE() != "select-present" {
		t.Fatalf("SelectCollector without a name = %v, %v", collector, err)
	}
}

func TestExchangeOverAConnection(t *testing.T) {
	request := exchangeRequestFixture()
	launcher, guest := net.Pipe()
	answered := make(chan error, 1)
	go func() {
		answered <- AnswerRequest(context.Background(), guest, func(received Request) (Evidence, error) {
			if received.TEE != "nitro" || !bytes.Equal(received.Nonce, request.Nonce) || !bytes.Equal(received.KeyHash, request.KeyHash) {
				return Evidence{}, errors.New("the request was not delivered intact")
			}
			return exchangeEvidence(received), nil
		})
	}()
	evidence, err := OfferRequest(context.Background(), launcher, request)
	if err != nil {
		t.Fatal(err)
	}
	if err := <-answered; err != nil {
		t.Fatal(err)
	}
	if evidence.TEE != "nitro" || string(evidence.Report) != "document" || !bytes.Equal(evidence.Nonce, request.Nonce) {
		t.Fatalf("evidence = %#v", evidence)
	}
}

func TestExchangeReportsWhatGoesWrong(t *testing.T) {
	request := exchangeRequestFixture()
	for name, item := range map[string]struct {
		collect func(Request) (Evidence, error)
		want    string
	}{
		"collection fails": {func(Request) (Evidence, error) { return Evidence{}, errors.New("no NSM device") }, "the guest produced no evidence: no NSM device"},
		"another nonce": {func(received Request) (Evidence, error) {
			evidence := exchangeEvidence(received)
			evidence.Nonce = bytes.Repeat([]byte{9}, 32)
			return evidence, nil
		}, "answers another request"},
		"another TEE": {func(received Request) (Evidence, error) {
			evidence := exchangeEvidence(received)
			evidence.TEE = "sev-snp"
			return evidence, nil
		}, "answered with sev-snp evidence, not nitro"},
		"invalid evidence": {func(received Request) (Evidence, error) {
			evidence := exchangeEvidence(received)
			evidence.Report = nil
			return evidence, nil
		}, "invalid evidence"},
	} {
		t.Run(name, func(t *testing.T) {
			launcher, guest := net.Pipe()
			go func() { _ = AnswerRequest(context.Background(), guest, item.collect) }()
			if _, err := OfferRequest(context.Background(), launcher, request); err == nil || !strings.Contains(err.Error(), item.want) {
				t.Fatalf("error = %v, want %q", err, item.want)
			}
		})
	}

	t.Run("the guest gets the reason for a bad request", func(t *testing.T) {
		launcher, guest := net.Pipe()
		collected := false
		answered := make(chan error, 1)
		go func() {
			answered <- AnswerRequest(context.Background(), guest, func(Request) (Evidence, error) {
				collected = true
				return Evidence{}, nil
			})
		}()
		if err := WriteEmulatorMessage(launcher, map[string]string{"nonce": "00"}); err != nil {
			t.Fatal(err)
		}
		var response exchangeResponse
		if err := ReadEmulatorMessage(launcher, &response); err != nil || !strings.Contains(response.Error, "nonce must be between") {
			t.Fatalf("response = %#v, %v", response, err)
		}
		if err := <-answered; err == nil || collected {
			t.Fatalf("a bad request was answered: %v, collected %t", err, collected)
		}
	})

	t.Run("a silent guest", func(t *testing.T) {
		launcher, guest := net.Pipe()
		defer guest.Close()
		go func() {
			var body json.RawMessage
			_ = ReadEmulatorMessage(guest, &body)
		}()
		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		defer cancel()
		if _, err := OfferRequest(ctx, launcher, request); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("error = %v, want a deadline error", err)
		}
	})

	t.Run("a silent launcher", func(t *testing.T) {
		launcher, guest := net.Pipe()
		defer launcher.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		defer cancel()
		if err := AnswerRequest(ctx, guest, func(Request) (Evidence, error) { return Evidence{}, nil }); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("error = %v, want a deadline error", err)
		}
	})

	t.Run("an invalid request is not sent", func(t *testing.T) {
		launcher, guest := net.Pipe()
		defer guest.Close()
		if _, err := OfferRequest(context.Background(), launcher, Request{Nonce: []byte{1}}); err == nil {
			t.Fatal("a request with a short nonce was offered")
		}
	})
}

func TestVsockLoopback(t *testing.T) {
	if !VsockAvailable() {
		t.Skip("this machine has no vsock sockets")
	}
	const port = 47113
	listener, err := ListenVsock(port)
	if err != nil {
		t.Skipf("cannot listen on a vsock port: %v", err)
	}
	defer listener.Close()

	// With nothing connecting, the wait ends with the context.
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	if _, _, err := listener.Accept(ctx); !errors.Is(err, context.DeadlineExceeded) {
		cancel()
		t.Fatalf("Accept without a connection = %v", err)
	}
	cancel()

	dialContext, cancelDial := context.WithTimeout(context.Background(), time.Second)
	defer cancelDial()
	guest, err := DialVsock(dialContext, 1, port) // CID 1 is this machine
	if err != nil {
		t.Skipf("this machine has no vsock loopback: %v", err)
	}
	request := exchangeRequestFixture()
	answered := make(chan error, 1)
	go func() {
		answered <- AnswerRequest(context.Background(), guest, func(received Request) (Evidence, error) {
			return exchangeEvidence(received), nil
		})
	}()
	acceptContext, cancelAccept := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancelAccept()
	launcher, peer, err := listener.Accept(acceptContext)
	if err != nil {
		t.Fatal(err)
	}
	evidence, err := OfferRequest(acceptContext, launcher, request)
	if err != nil || <-answered != nil || !bytes.Equal(evidence.Nonce, request.Nonce) {
		t.Fatalf("exchange over vsock from CID %d: %#v, %v", peer, evidence, err)
	}

	refused, cancelRefused := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancelRefused()
	if _, err := DialVsock(refused, 1, port+1); err == nil {
		t.Fatal("a connection to a port without a listener succeeded")
	}
}
