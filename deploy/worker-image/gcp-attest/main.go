// Quote the GCE vTPM using the attestation key template provisioned by Google.
package main

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"

	"github.com/google/go-tpm-tools/client"
	"github.com/google/go-tpm/legacy/tpm2"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run() error {
	if len(os.Args) != 2 {
		return errors.New("expected a hex-encoded job nonce")
	}
	nonce, err := hex.DecodeString(os.Args[1])
	if err != nil || len(nonce) != 32 {
		return errors.New("expected a 32-byte job nonce")
	}
	tpm, err := tpm2.OpenTPM("/dev/tpmrm0")
	if err != nil {
		return fmt.Errorf("open vTPM: %w", err)
	}
	defer tpm.Close()

	// GCE publishes the public key in its identity API. The NV certificate is optional.
	key, err := client.EndorsementKeyFromNvIndex(tpm, client.GceAKTemplateNVIndexRSA)
	if err != nil {
		return fmt.Errorf("load GCE attestation key: %w", err)
	}
	defer key.Close()

	selection := tpm2.PCRSelection{Hash: tpm2.AlgSHA256, PCRs: []int{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}}
	quote, err := key.Quote(selection, nonce)
	if err != nil {
		return fmt.Errorf("quote GCE boot measurements: %w", err)
	}
	sig, err := tpm2.DecodeSignature(bytes.NewBuffer(quote.RawSig))
	if err != nil {
		return fmt.Errorf("decode TPM signature: %w", err)
	}
	if sig.Alg != tpm2.AlgRSASSA || sig.RSA.HashAlg != tpm2.AlgSHA256 {
		return errors.New("unexpected GCE quote signing algorithm")
	}
	pcrs := make(map[uint32]string, len(quote.Pcrs.Pcrs))
	for index, value := range quote.Pcrs.Pcrs {
		pcrs[index] = hex.EncodeToString(value)
	}
	// Match the worker protocol's unpadded URL-safe encoding.
	out := struct {
		CertChain []string          `json:"cert_chain"`
		Quote     string            `json:"quote"`
		Signature string            `json:"signature"`
		PCRs      map[uint32]string `json:"pcrs"`
	}{[]string{}, base64.RawURLEncoding.EncodeToString(quote.Quote), base64.RawURLEncoding.EncodeToString(sig.RSA.Signature), pcrs}
	return json.NewEncoder(os.Stdout).Encode(out)
}
