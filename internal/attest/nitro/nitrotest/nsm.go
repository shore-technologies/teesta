package nitrotest

import (
	"errors"
	"sync"

	"github.com/fxamacker/cbor/v2"
)

// NSM stands in for the Nitro Secure Module behind /dev/nsm: it answers the
// DescribeNSM and Attestation requests of the NSM API and every other
// request with the error InvalidOperation, as the module does.
type NSM struct {
	ModuleID string
	// Issue returns the attestation document for the parameters of a
	// request; a parameter that the request leaves out is nil.
	Issue func(publicKey, userData, nonce []byte) ([]byte, error)
	// Failure, when set, is the error of every exchange.
	Failure error
	// ErrorCode, when set, is the error that the module answers every
	// attestation request with, such as "InputTooLarge".
	ErrorCode string
	// Hold, when set, delays the answer to an attestation request until it
	// is closed.
	Hold chan struct{}

	mutex    sync.Mutex
	requests [][]byte
	closed   int
}

// Requests returns the requests that the module received.
func (nsm *NSM) Requests() [][]byte {
	nsm.mutex.Lock()
	defer nsm.mutex.Unlock()
	return append([][]byte(nil), nsm.requests...)
}

// Closed returns how often the device was closed.
func (nsm *NSM) Closed() int {
	nsm.mutex.Lock()
	defer nsm.mutex.Unlock()
	return nsm.closed
}

func (nsm *NSM) Close() error {
	nsm.mutex.Lock()
	defer nsm.mutex.Unlock()
	nsm.closed++
	return nil
}

func failure(code string) []byte {
	return Map(Pair{Text("Error"), Text(code)})
}

// Exchange answers one request of the NSM API.
func (nsm *NSM) Exchange(request []byte) ([]byte, error) {
	nsm.mutex.Lock()
	nsm.requests = append(nsm.requests, append([]byte(nil), request...))
	nsm.mutex.Unlock()
	if nsm.Failure != nil {
		return nil, nsm.Failure
	}
	if len(request) > 0x1000 {
		return failure("InputTooLarge"), nil
	}
	var decoded any
	if err := cbor.Unmarshal(request, &decoded); err != nil {
		return failure("InvalidOperation"), nil
	}
	switch value := decoded.(type) {
	case string:
		if value != "DescribeNSM" {
			break
		}
		locked := make([]Item, 0, 16)
		for index := uint64(0); index < 16; index++ {
			locked = append(locked, Uint(index))
		}
		return Map(Pair{Text("DescribeNSM"), Map(
			Pair{Text("version_major"), Uint(1)},
			Pair{Text("version_minor"), Uint(0)},
			Pair{Text("version_patch"), Uint(0)},
			Pair{Text("module_id"), Text(nsm.ModuleID)},
			Pair{Text("max_pcrs"), Uint(32)},
			Pair{Text("locked_pcrs"), Array(locked...)},
			Pair{Text("digest"), Text("SHA384")},
		)}), nil
	case map[any]any:
		parameters, isAttestation := value["Attestation"].(map[any]any)
		if !isAttestation || len(value) != 1 {
			break
		}
		if nsm.Hold != nil {
			<-nsm.Hold
		}
		if nsm.ErrorCode != "" {
			return failure(nsm.ErrorCode), nil
		}
		var fields [3][]byte
		for index, name := range []string{"public_key", "user_data", "nonce"} {
			switch parameter := parameters[name].(type) {
			case nil:
			case []byte:
				if len(parameter) > 1024 {
					return failure("InputTooLarge"), nil
				}
				fields[index] = parameter
			default:
				return failure("InvalidArgument"), nil
			}
		}
		if nsm.Issue == nil {
			return nil, errors.New("the stand-in NSM issues no documents")
		}
		document, err := nsm.Issue(fields[0], fields[1], fields[2])
		if err != nil {
			return nil, err
		}
		return Map(Pair{Text("Attestation"), Map(Pair{Text("document"), Bytes(document)})}), nil
	}
	return failure("InvalidOperation"), nil
}
