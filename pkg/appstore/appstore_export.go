package appstore

// Exported helpers for downstream commerce calls (e.g. subscription
// management) that need the same device proof and SAP action signature
// the login flow uses. Added in the Kenny-wlh fork; not upstream.

import (
	"context"
	"errors"
	"fmt"

	"github.com/majd/ipatool/v2/internal/storeauth"
	"github.com/majd/ipatool/v2/pkg/http"
)

// MachineDataHeaders returns fresh X-Apple-I-MD* anisette headers for the
// configured machine, persisting the rotated provisioning state. Callers
// map X-Apple-I-MD -> X-Apple-AMD and X-Apple-I-MD-M -> X-Apple-AMD-M for
// commerce endpoints, mirroring the login request.
func (t *appstore) MachineDataHeaders() (map[string]string, error) {
	t.authStateMu.Lock()
	defer t.authStateMu.Unlock()
	if len(t.anisetteState) == 0 && t.keychain != nil {
		t.anisetteState, _ = t.keychain.Get(anisetteKeychainKey)
	}
	if len(t.anisetteState) == 0 {
		return nil, errors.New("anisette state is not provisioned; log in first")
	}
	macAddress, err := t.machine.MacAddress()
	if err != nil {
		return nil, fmt.Errorf("get Store machine identity: %w", err)
	}
	guid, hardwareID, err := machineIdentity(macAddress)
	if err != nil {
		return nil, err
	}
	bag, err := t.bag(guid)
	if err != nil {
		return nil, fmt.Errorf("get Store authentication bag: %w", err)
	}
	proof, state, err := storeauth.StoreAMDHeaders(
		context.Background(), t.anisetteState, bag.AuthEndpoint, hardwareID,
	)
	if err != nil {
		return nil, fmt.Errorf("prepare Store AMD proof: %w", err)
	}
	if t.keychain != nil {
		if err = t.keychain.Set(anisetteKeychainKey, state); err != nil {
			return nil, fmt.Errorf("save Apple authentication state: %w", err)
		}
	}
	t.anisetteState = state
	return proof, nil
}

// NewActionSigner creates a SAP action signer for the configured machine.
// The caller must Close it. Signatures go in the X-Apple-ActionSignature
// header as base64(Sign(body)).
func (t *appstore) NewActionSigner() (ActionSigner, error) {
	macAddress, err := t.machine.MacAddress()
	if err != nil {
		return nil, fmt.Errorf("get Store machine identity: %w", err)
	}
	guid, machineID, err := machineIdentity(macAddress)
	if err != nil {
		return nil, err
	}
	bag, err := t.bag(guid)
	if err != nil {
		return nil, fmt.Errorf("get Store bag: %w", err)
	}
	if t.actionSignerFactory == nil {
		return nil, errors.New("SAP action signer is not configured")
	}
	signer, err := t.actionSignerFactory(bag.SAPConfig, machineID)
	if err != nil {
		return nil, fmt.Errorf("initialize SAP action signer: %w", err)
	}
	if signer == nil {
		return nil, errors.New("SAP action signer factory returned nil")
	}
	return signer, nil
}

// CommerceRequestInput is a raw commerce HTTP request sent through the
// AppleMediaServices framework layer (which adds device/framework headers
// raw HTTP cannot reproduce).
type CommerceRequestInput struct {
	Method  string
	URL     string
	Headers map[string]string
	Body    []byte
	Sign    bool
}

// CommerceResponse is the raw commerce HTTP response.
type CommerceResponse struct {
	StatusCode int
	Body       []byte
}

// CommerceRequest sends a request through the framework request pipeline.
// When Sign is set, the body is SAP-signed into X-Apple-ActionSignature.
func (t *appstore) CommerceRequest(input CommerceRequestInput) (CommerceResponse, error) {
	req := http.Request{
		Method:         input.Method,
		URL:            input.URL,
		Headers:        input.Headers,
		ResponseFormat: http.ResponseFormatRaw,
	}
	if input.Body != nil {
		req.Payload = &http.RawPayload{Content: input.Body}
	}
	if input.Sign {
		signer, err := t.NewActionSigner()
		if err != nil {
			return CommerceResponse{}, err
		}
		defer signer.Close()
		req.ActionSigner = signer
	}
	res, err := t.ownedAppsClient.Send(req)
	if err != nil {
		return CommerceResponse{}, err
	}
	return CommerceResponse{StatusCode: res.StatusCode, Body: res.Data}, nil
}
