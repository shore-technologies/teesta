package attest

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// A guest without a disk or a console, such as a Nitro Enclave, gets its
// request and returns its evidence over one stream connection that it opens
// to the party that launched it: the launcher writes the request, the guest
// answers with the evidence or with the reason why there is none. Both are
// messages of the emulator port framing, a 4-byte length and a JSON document.

type exchangeResponse struct {
	Evidence *Evidence `json:"evidence,omitempty"`
	Error    string    `json:"error,omitempty"`
}

// closeOnDone closes the connection when the context ends, which unblocks
// the exchange. The returned function stops the watch.
func closeOnDone(ctx context.Context, connection io.Closer) func() {
	stop := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = connection.Close()
		case <-stop:
		}
	}()
	return func() { close(stop) }
}

// OfferRequest is the launcher's side: it sends the request over the
// connection and returns the evidence with which the guest answers. The
// evidence must answer this request.
func OfferRequest(ctx context.Context, connection io.ReadWriteCloser, request Request) (Evidence, error) {
	body, err := MarshalRequest(request)
	if err != nil {
		return Evidence{}, err
	}
	defer closeOnDone(ctx, connection)()
	if err := WriteEmulatorMessage(connection, json.RawMessage(body)); err != nil {
		return Evidence{}, contextError(ctx, fmt.Errorf("send the request: %w", err))
	}
	var response exchangeResponse
	if err := ReadEmulatorMessage(connection, &response); err != nil {
		return Evidence{}, contextError(ctx, fmt.Errorf("read the answer of the guest: %w", err))
	}
	if response.Error != "" {
		return Evidence{}, fmt.Errorf("the guest produced no evidence: %s", response.Error)
	}
	if response.Evidence == nil {
		return Evidence{}, errors.New("the guest answered without evidence")
	}
	evidence := *response.Evidence
	if err := ValidateEvidence(evidence); err != nil {
		return Evidence{}, fmt.Errorf("the guest answered with invalid evidence: %w", err)
	}
	if !bytes.Equal(evidence.Nonce, request.Nonce) {
		return Evidence{}, errors.New("the evidence of the guest answers another request")
	}
	if request.TEE != "" && evidence.TEE != request.TEE {
		return Evidence{}, fmt.Errorf("the guest answered with %s evidence, not %s", evidence.TEE, request.TEE)
	}
	return evidence, nil
}

// AnswerRequest is the guest's side: it reads a request from the connection,
// calls collect for it and writes the evidence back. When collect fails, its
// error goes back in place of the evidence and is returned.
func AnswerRequest(ctx context.Context, connection io.ReadWriteCloser, collect func(Request) (Evidence, error)) error {
	defer closeOnDone(ctx, connection)()
	var body json.RawMessage
	if err := ReadEmulatorMessage(connection, &body); err != nil {
		return contextError(ctx, fmt.Errorf("read the request: %w", err))
	}
	request, err := UnmarshalRequest(body)
	var response exchangeResponse
	var evidence Evidence
	if err == nil {
		evidence, err = collect(request)
	}
	if err != nil {
		response.Error = err.Error()
	} else {
		response.Evidence = &evidence
	}
	if writeErr := WriteEmulatorMessage(connection, response); writeErr != nil {
		if err != nil {
			return err
		}
		return contextError(ctx, fmt.Errorf("send the evidence: %w", writeErr))
	}
	return err
}

func contextError(ctx context.Context, err error) error {
	if ctxErr := ctx.Err(); ctxErr != nil {
		return ctxErr
	}
	return err
}
