package provenance

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/shore-technologies/teesta/internal/signing"
)

const (
	StatementFilename = "provenance.json"
	BundleFilename    = "provenance.sigstore.json"
	PayloadBundle     = "payload.sigstore.json"
	StatementType     = "https://in-toto.io/Statement/v1"
	PredicateType     = "https://slsa.dev/provenance/v1"
	BuildType         = "https://teesta.io/buildtypes/image/v1"
	AnnotationsURI    = "https://teesta.io/provenance/v1"
)

type PayloadVerification struct {
	Verified                 bool                           `json:"verified"`
	PayloadDigest            string                         `json:"payloadDigest"`
	BundleDigest             string                         `json:"bundleDigest"`
	Bundle                   string                         `json:"bundle"`
	Instance                 string                         `json:"instance"`
	RequiredIdentity         string                         `json:"requiredIdentity,omitempty"`
	RequiredIdentityRegexp   string                         `json:"requiredIdentityRegexp,omitempty"`
	RequiredOIDCIssuer       string                         `json:"requiredOIDCIssuer,omitempty"`
	RequiredOIDCIssuerRegexp string                         `json:"requiredOIDCIssuerRegexp,omitempty"`
	SignerIdentity           string                         `json:"signerIdentity"`
	SignerOIDCIssuer         string                         `json:"signerOIDCIssuer"`
	Components               []PayloadComponentVerification `json:"components,omitempty"`
}

type PayloadComponentVerification struct {
	Path                     string `json:"path"`
	Digest                   string `json:"digest"`
	BundleDigest             string `json:"bundleDigest"`
	Bundle                   string `json:"bundle"`
	Instance                 string `json:"instance"`
	RequiredIdentity         string `json:"requiredIdentity,omitempty"`
	RequiredIdentityRegexp   string `json:"requiredIdentityRegexp,omitempty"`
	RequiredOIDCIssuer       string `json:"requiredOIDCIssuer,omitempty"`
	RequiredOIDCIssuerRegexp string `json:"requiredOIDCIssuerRegexp,omitempty"`
	SignerIdentity           string `json:"signerIdentity"`
	SignerOIDCIssuer         string `json:"signerOIDCIssuer"`
	SourceBundle             string `json:"-"`
}

type Options struct {
	TeestaVersion  string
	CosignVersion  string
	Settings       map[string]string
	SettingNames   []string
	SettingsDigest string
	StartedOn      time.Time
	Payload        *PayloadVerification
}

type Statement struct {
	Type          string              `json:"_type"`
	Subject       []Subject           `json:"subject"`
	PredicateType string              `json:"predicateType"`
	Predicate     ProvenancePredicate `json:"predicate"`
}

type Subject struct {
	Name   string            `json:"name"`
	Digest map[string]string `json:"digest"`
}

type ProvenancePredicate struct {
	BuildDefinition BuildDefinition `json:"buildDefinition"`
	RunDetails      RunDetails      `json:"runDetails"`
}

type BuildDefinition struct {
	BuildType            string         `json:"buildType"`
	ExternalParameters   map[string]any `json:"externalParameters"`
	ResolvedDependencies []Resource     `json:"resolvedDependencies"`
}

type RunDetails struct {
	Builder    Builder    `json:"builder"`
	Metadata   Metadata   `json:"metadata"`
	Byproducts []Resource `json:"byproducts"`
}

type Builder struct {
	ID                  string            `json:"id"`
	Version             map[string]string `json:"version"`
	BuilderDependencies []Resource        `json:"builderDependencies,omitempty"`
}

type Metadata struct {
	InvocationID string     `json:"invocationId"`
	StartedOn    *time.Time `json:"startedOn,omitempty"`
	FinishedOn   *time.Time `json:"finishedOn,omitempty"`
}

type Resource struct {
	Name        string            `json:"name,omitempty"`
	URI         string            `json:"uri"`
	Digest      map[string]string `json:"digest,omitempty"`
	Annotations map[string]any    `json:"annotations,omitempty"`
}

type manifest struct {
	Target    string            `json:"target"`
	Pipeline  string            `json:"pipeline,omitempty"`
	Payload   payload           `json:"payload"`
	Inputs    []input           `json:"inputs"`
	Tools     map[string]string `json:"tools"`
	Artifacts []artifact        `json:"artifacts"`
}

type payload struct {
	Kind      string `json:"kind"`
	Reference string `json:"reference"`
}

type input struct {
	Name      string `json:"name"`
	Kind      string `json:"kind"`
	Reference string `json:"reference"`
	Digest    string `json:"digest"`
}

type artifact struct {
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

type measurements struct {
	Target       string         `json:"target"`
	Pipeline     string         `json:"pipeline,omitempty"`
	Measurements map[string]any `json:"measurements"`
}

func Create(dir string, options Options) (Statement, error) {
	if err := signing.VerifyChecksums(dir); err != nil {
		return Statement{}, fmt.Errorf("validate output before creating provenance: %w", err)
	}
	manifestData, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if err != nil {
		return Statement{}, fmt.Errorf("read manifest.json: %w", err)
	}
	var build manifest
	if err := json.Unmarshal(manifestData, &build); err != nil {
		return Statement{}, fmt.Errorf("parse manifest.json: %w", err)
	}
	if build.Target == "" || build.Payload.Kind == "" {
		return Statement{}, fmt.Errorf("manifest.json is missing target or payload data")
	}
	measurementData, err := os.ReadFile(filepath.Join(dir, "measurements.json"))
	if err != nil {
		return Statement{}, fmt.Errorf("read measurements.json: %w", err)
	}
	var expected measurements
	if err := json.Unmarshal(measurementData, &expected); err != nil {
		return Statement{}, fmt.Errorf("parse measurements.json: %w", err)
	}
	if expected.Target != build.Target || expected.Pipeline != build.Pipeline || expected.Measurements == nil {
		return Statement{}, fmt.Errorf("measurements.json does not match manifest.json")
	}
	subjects, err := readSubjects(filepath.Join(dir, "SHA256SUMS"))
	if err != nil {
		return Statement{}, err
	}
	checksumsDigest, err := fileSHA256(filepath.Join(dir, "SHA256SUMS"))
	if err != nil {
		return Statement{}, fmt.Errorf("hash SHA256SUMS: %w", err)
	}
	subjects = append(subjects, Subject{Name: "SHA256SUMS", Digest: map[string]string{"sha256": checksumsDigest}})
	dependencies := make([]Resource, 0, len(build.Inputs))
	for _, item := range build.Inputs {
		algorithm, digest, err := splitDigest(item.Digest)
		if err != nil {
			return Statement{}, fmt.Errorf("manifest input %q: %w", item.Name, err)
		}
		dependencies = append(dependencies, Resource{
			Name:   item.Name,
			URI:    "teesta:input/" + url.PathEscape(item.Name),
			Digest: map[string]string{algorithm: digest},
		})
	}
	toolDependencies := make([]Resource, 0, len(build.Tools)+1)
	for name, toolVersion := range build.Tools {
		toolDependencies = append(toolDependencies, Resource{
			Name: name,
			URI:  "pkg:generic/" + url.PathEscape(name) + "@" + url.PathEscape(toolVersion),
		})
	}
	if options.CosignVersion != "" {
		toolDependencies = append(toolDependencies, Resource{
			Name: "cosign",
			URI:  "pkg:generic/cosign@" + url.PathEscape(options.CosignVersion),
		})
	}
	settingNames, settingsDigest, err := settingsSummary(options)
	if err != nil {
		return Statement{}, err
	}
	manifestDigest, err := fileSHA256(filepath.Join(dir, "manifest.json"))
	if err != nil {
		return Statement{}, err
	}
	measurementsDigest, err := fileSHA256(filepath.Join(dir, "measurements.json"))
	if err != nil {
		return Statement{}, err
	}
	var started *time.Time
	if !options.StartedOn.IsZero() {
		value := options.StartedOn.UTC()
		started = &value
	}
	finished := time.Now().UTC()
	invocation := make([]byte, 16)
	if _, err := rand.Read(invocation); err != nil {
		return Statement{}, fmt.Errorf("create provenance invocation ID: %w", err)
	}
	annotations := map[string]any{}
	if options.Payload != nil {
		annotations["payloadVerification"] = options.Payload
	}
	externalParameters := map[string]any{
		"target":      build.Target,
		"payloadKind": build.Payload.Kind,
		"settings":    map[string]any{"names": settingNames, "sha256": settingsDigest},
	}
	if build.Pipeline != "" {
		externalParameters["pipeline"] = build.Pipeline
	}
	statement := Statement{
		Type:          StatementType,
		Subject:       subjects,
		PredicateType: PredicateType,
		Predicate: ProvenancePredicate{
			BuildDefinition: BuildDefinition{
				BuildType:            BuildType,
				ExternalParameters:   externalParameters,
				ResolvedDependencies: dependencies,
			},
			RunDetails: RunDetails{
				Builder: Builder{
					ID:                  "https://github.com/shore-technologies/teesta",
					Version:             map[string]string{"teesta": options.TeestaVersion},
					BuilderDependencies: toolDependencies,
				},
				Metadata: Metadata{
					InvocationID: hex.EncodeToString(invocation),
					StartedOn:    started,
					FinishedOn:   &finished,
				},
				Byproducts: []Resource{
					{
						Name:        "manifest.json",
						URI:         "file:manifest.json",
						Digest:      map[string]string{"sha256": manifestDigest},
						Annotations: map[string]any{AnnotationsURI: annotations},
					},
					{
						Name:        "measurements.json",
						URI:         "file:measurements.json",
						Digest:      map[string]string{"sha256": measurementsDigest},
						Annotations: map[string]any{AnnotationsURI: map[string]any{"expectedMeasurements": expected.Measurements}},
					},
				},
			},
		},
	}
	if _, err := Validate(dir, statement, statement); err != nil {
		return Statement{}, fmt.Errorf("validate generated provenance: %w", err)
	}
	if err := writeJSONAtomically(filepath.Join(dir, StatementFilename), statement); err != nil {
		return Statement{}, fmt.Errorf("write %s: %w", StatementFilename, err)
	}
	return statement, nil
}

func ReadStatement(path string) (Statement, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Statement{}, err
	}
	var statement Statement
	if err := decodeStrictJSON(data, &statement); err != nil {
		return Statement{}, fmt.Errorf("parse provenance statement: %w", err)
	}
	return statement, nil
}

func ReadBundleStatement(path string) (Statement, error) {
	file, err := os.Open(path)
	if err != nil {
		return Statement{}, fmt.Errorf("open provenance bundle: %w", err)
	}
	defer func() { _ = file.Close() }()
	data, err := io.ReadAll(io.LimitReader(file, 16<<20+1))
	if err != nil {
		return Statement{}, fmt.Errorf("read provenance bundle: %w", err)
	}
	if len(data) > 16<<20 {
		return Statement{}, fmt.Errorf("provenance bundle exceeds 16 MiB")
	}
	var bundle struct {
		MediaType    string `json:"mediaType"`
		DSSEEnvelope struct {
			PayloadType string `json:"payloadType"`
			Payload     string `json:"payload"`
		} `json:"dsseEnvelope"`
		// Payload is where the experimental v2 bundle of cosign's post-quantum
		// signing carries the statement; it has no DSSE envelope.
		Payload struct {
			PayloadType string `json:"payloadType"`
			Payload     string `json:"payload"`
		} `json:"payload"`
	}
	if err := json.Unmarshal(data, &bundle); err != nil {
		return Statement{}, fmt.Errorf("parse provenance bundle: %w", err)
	}
	if bundle.MediaType == signing.BundleV2MediaType && bundle.DSSEEnvelope.Payload == "" {
		bundle.DSSEEnvelope.PayloadType, bundle.DSSEEnvelope.Payload = bundle.Payload.PayloadType, bundle.Payload.Payload
	}
	if bundle.DSSEEnvelope.PayloadType != "application/vnd.in-toto+json" || bundle.DSSEEnvelope.Payload == "" {
		return Statement{}, fmt.Errorf("provenance bundle media type %q has no DSSE payload in a format this version can read", bundle.MediaType)
	}
	payload, err := base64.StdEncoding.DecodeString(bundle.DSSEEnvelope.Payload)
	if err != nil {
		return Statement{}, fmt.Errorf("decode provenance DSSE payload: %w", err)
	}
	var statement Statement
	if err := decodeStrictJSON(payload, &statement); err != nil {
		return Statement{}, fmt.Errorf("parse signed provenance statement: %w", err)
	}
	return statement, nil
}

func ReadBundleCertificateIdentity(path string) (string, string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", "", fmt.Errorf("open cosign bundle: %w", err)
	}
	defer func() { _ = file.Close() }()
	data, err := io.ReadAll(io.LimitReader(file, 16<<20+1))
	if err != nil {
		return "", "", fmt.Errorf("read cosign bundle: %w", err)
	}
	if len(data) > 16<<20 {
		return "", "", fmt.Errorf("cosign bundle exceeds 16 MiB")
	}
	var bundle struct {
		MediaType            string `json:"mediaType"`
		VerificationMaterial struct {
			Certificate struct {
				RawBytes string `json:"rawBytes"`
			} `json:"certificate"`
			X509CertificateChain struct {
				Certificates []struct {
					RawBytes string `json:"rawBytes"`
				} `json:"certificates"`
			} `json:"x509CertificateChain"`
		} `json:"verificationMaterial"`
	}
	if err := json.Unmarshal(data, &bundle); err != nil {
		return "", "", fmt.Errorf("parse cosign bundle: %w", err)
	}
	encoded := bundle.VerificationMaterial.Certificate.RawBytes
	if encoded == "" && len(bundle.VerificationMaterial.X509CertificateChain.Certificates) > 0 {
		encoded = bundle.VerificationMaterial.X509CertificateChain.Certificates[0].RawBytes
	}
	if encoded == "" {
		return "", "", fmt.Errorf("cosign bundle media type %q has no readable signing certificate; this version cannot read its identity format", bundle.MediaType)
	}
	der, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return "", "", fmt.Errorf("decode signing certificate: %w", err)
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		return "", "", fmt.Errorf("parse signing certificate: %w", err)
	}
	identity := ""
	if len(certificate.URIs) > 0 {
		identity = certificate.URIs[0].String()
	} else if len(certificate.EmailAddresses) > 0 {
		identity = certificate.EmailAddresses[0]
	} else if len(certificate.DNSNames) > 0 {
		identity = certificate.DNSNames[0]
	} else if len(certificate.IPAddresses) > 0 {
		identity = certificate.IPAddresses[0].String()
	} else if certificate.Subject.CommonName != "" {
		identity = certificate.Subject.CommonName
	}
	if identity == "" {
		return "", "", fmt.Errorf("signing certificate has no supported identity SAN")
	}
	issuerOID := asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 1}
	issuer := ""
	for _, extension := range certificate.Extensions {
		if !extension.Id.Equal(issuerOID) {
			continue
		}
		if _, err := asn1.Unmarshal(extension.Value, &issuer); err != nil {
			issuer = string(extension.Value)
		}
		break
	}
	if issuer == "" {
		return "", "", fmt.Errorf("signing certificate has no Fulcio OIDC issuer extension")
	}
	if ip := net.ParseIP(identity); ip != nil {
		identity = ip.String()
	}
	return identity, issuer, nil
}

func Validate(dir string, statement, signed Statement) (*PayloadVerification, error) {
	if statement.Type != StatementType || statement.PredicateType != PredicateType || statement.Predicate.BuildDefinition.BuildType != BuildType {
		return nil, fmt.Errorf("provenance statement has an unsupported type or build type")
	}
	if statement.Predicate.RunDetails.Builder.ID != "https://github.com/shore-technologies/teesta" || statement.Predicate.RunDetails.Builder.Version["teesta"] == "" {
		return nil, fmt.Errorf("provenance builder identity or version is invalid")
	}
	metadata := statement.Predicate.RunDetails.Metadata
	if metadata.InvocationID == "" || metadata.FinishedOn == nil || (metadata.StartedOn != nil && metadata.StartedOn.After(*metadata.FinishedOn)) {
		return nil, fmt.Errorf("provenance run metadata is incomplete or invalid")
	}
	if !sameJSON(statement, signed) {
		return nil, fmt.Errorf("provenance.json does not match the statement signed in the cosign bundle")
	}
	if err := signing.VerifyChecksums(dir); err != nil {
		return nil, fmt.Errorf("verify output checksums: %w", err)
	}
	build, measurementsData, err := readBuildFiles(dir)
	if err != nil {
		return nil, err
	}
	measurementFile, err := parseMeasurements(measurementsData, build)
	if err != nil {
		return nil, err
	}
	external := statement.Predicate.BuildDefinition.ExternalParameters
	if external["target"] != build.Target || external["payloadKind"] != build.Payload.Kind {
		return nil, fmt.Errorf("provenance parameters do not match manifest.json")
	}
	if build.Pipeline == "" {
		if _, present := external["pipeline"]; present {
			return nil, fmt.Errorf("provenance pipeline does not match manifest.json")
		}
	} else if external["pipeline"] != build.Pipeline {
		return nil, fmt.Errorf("provenance pipeline does not match manifest.json")
	}
	if err := validateSettingsParameter(external["settings"]); err != nil {
		return nil, err
	}
	if err := validateSubjects(dir, statement.Subject); err != nil {
		return nil, err
	}
	if err := validateDependencies(statement.Predicate.BuildDefinition.ResolvedDependencies, build.Inputs); err != nil {
		return nil, err
	}
	if err := validateArtifacts(build.Artifacts, statement.Subject); err != nil {
		return nil, err
	}
	if err := validateBuilderDependencies(statement.Predicate.RunDetails.Builder.BuilderDependencies, build.Tools); err != nil {
		return nil, err
	}
	byproducts := make(map[string]Resource, len(statement.Predicate.RunDetails.Byproducts))
	for _, byproduct := range statement.Predicate.RunDetails.Byproducts {
		if byproduct.Name == "" {
			return nil, fmt.Errorf("provenance byproduct has no name")
		}
		if _, duplicate := byproducts[byproduct.Name]; duplicate {
			return nil, fmt.Errorf("provenance contains duplicate byproduct %q", byproduct.Name)
		}
		byproducts[byproduct.Name] = byproduct
	}
	manifestData, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if err != nil {
		return nil, fmt.Errorf("read manifest.json: %w", err)
	}
	for name, data := range map[string][]byte{"manifest.json": manifestData, "measurements.json": measurementsData} {
		resource, ok := byproducts[name]
		if !ok || resource.Digest["sha256"] != sha256Hex(data) {
			return nil, fmt.Errorf("provenance byproduct %q does not match the output file", name)
		}
	}
	measurementAnnotations, ok := byproducts["measurements.json"].Annotations[AnnotationsURI].(map[string]any)
	if !ok || !sameJSON(measurementAnnotations["expectedMeasurements"], measurementFile.Measurements) {
		return nil, fmt.Errorf("provenance expected measurements do not match measurements.json")
	}
	manifestAnnotations, ok := byproducts["manifest.json"].Annotations[AnnotationsURI].(map[string]any)
	if !ok {
		return nil, fmt.Errorf("provenance has no TEESTA manifest annotations")
	}
	if raw, found := manifestAnnotations["payloadVerification"]; found {
		encoded, err := json.Marshal(raw)
		if err != nil {
			return nil, fmt.Errorf("decode payload verification record: %w", err)
		}
		var verification PayloadVerification
		if err := json.Unmarshal(encoded, &verification); err != nil {
			return nil, fmt.Errorf("decode payload verification record: %w", err)
		}
		if err := validatePayloadVerification(dir, build, statement.Subject, verification); err != nil {
			return nil, err
		}
		return &verification, nil
	}
	return nil, nil
}

func validatePayloadVerification(dir string, build manifest, subjects []Subject, verification PayloadVerification) error {
	if !verification.Verified || verification.Instance == "" {
		return fmt.Errorf("provenance payload verification record is incomplete")
	}
	inputDigest := ""
	for _, item := range build.Inputs {
		if item.Name == "payload" {
			inputDigest = item.Digest
			break
		}
	}
	if inputDigest == "" || inputDigest != verification.PayloadDigest {
		return fmt.Errorf("provenance payload digest does not match the payload input in manifest.json")
	}
	if len(verification.Components) > 0 {
		return validatePayloadComponents(dir, subjects, verification)
	}
	if verification.Bundle != PayloadBundle {
		return fmt.Errorf("provenance payload verification record is incomplete")
	}
	path := filepath.Join(dir, verification.Bundle)
	bundleDigest, err := fileSHA256(path)
	if err != nil {
		return fmt.Errorf("read verified payload bundle: %w", err)
	}
	if verification.BundleDigest != "sha256:"+bundleDigest {
		return fmt.Errorf("provenance payload bundle digest does not match %s", verification.Bundle)
	}
	identity, issuer, err := ReadBundleCertificateIdentity(path)
	if err != nil {
		return fmt.Errorf("read payload signer identity: %w", err)
	}
	if identity != verification.SignerIdentity || issuer != verification.SignerOIDCIssuer {
		return fmt.Errorf("payload signer identity in provenance does not match the payload bundle")
	}
	for _, subject := range subjects {
		if subject.Name == verification.Bundle && subject.Digest["sha256"] == bundleDigest {
			return nil
		}
	}
	return fmt.Errorf("verified payload bundle is not covered by SHA256SUMS")
}

func validatePayloadComponents(dir string, subjects []Subject, verification PayloadVerification) error {
	seenPaths := make(map[string]struct{}, len(verification.Components))
	seenBundles := make(map[string]struct{}, len(verification.Components))
	subjectByName := make(map[string]string, len(subjects))
	for _, subject := range subjects {
		subjectByName[subject.Name] = subject.Digest["sha256"]
	}
	for _, component := range verification.Components {
		if !safeRelativePath(component.Path) || !safeRelativePath(component.Bundle) || component.Instance != verification.Instance {
			return fmt.Errorf("provenance payload component has an invalid path or Sigstore instance")
		}
		if _, duplicate := seenPaths[component.Path]; duplicate {
			return fmt.Errorf("provenance contains duplicate payload component %q", component.Path)
		}
		seenPaths[component.Path] = struct{}{}
		if _, duplicate := seenBundles[component.Bundle]; duplicate {
			return fmt.Errorf("provenance contains duplicate payload bundle %q", component.Bundle)
		}
		seenBundles[component.Bundle] = struct{}{}
		if _, _, err := splitDigest(component.Digest); err != nil {
			return fmt.Errorf("payload component %q: %w", component.Path, err)
		}
		if _, _, err := splitDigest(component.BundleDigest); err != nil {
			return fmt.Errorf("payload component bundle %q: %w", component.Bundle, err)
		}
		if component.SignerIdentity == "" || component.SignerOIDCIssuer == "" {
			return fmt.Errorf("provenance payload component %q has no signer identity or issuer", component.Path)
		}
		bundlePath := filepath.Join(dir, filepath.FromSlash(component.Bundle))
		bundleDigest, err := fileSHA256(bundlePath)
		if err != nil {
			return fmt.Errorf("read verified payload bundle %q: %w", component.Bundle, err)
		}
		if component.BundleDigest != "sha256:"+bundleDigest {
			return fmt.Errorf("provenance payload bundle digest does not match %s", component.Bundle)
		}
		identity, issuer, err := ReadBundleCertificateIdentity(bundlePath)
		if err != nil {
			return fmt.Errorf("read payload signer identity for %q: %w", component.Path, err)
		}
		if identity != component.SignerIdentity || issuer != component.SignerOIDCIssuer {
			return fmt.Errorf("payload signer identity in provenance does not match the bundle for %q", component.Path)
		}
		if subjectByName[component.Bundle] != bundleDigest {
			return fmt.Errorf("verified payload bundle %q is not covered by SHA256SUMS", component.Bundle)
		}
	}
	return nil
}

func safeRelativePath(value string) bool {
	if value == "" || path.IsAbs(value) || strings.Contains(value, "\\") {
		return false
	}
	clean := path.Clean(value)
	return clean == value && clean != "." && clean != ".." && !strings.HasPrefix(clean, "../")
}

func PayloadRecord(statement Statement) (*PayloadVerification, error) {
	for _, byproduct := range statement.Predicate.RunDetails.Byproducts {
		if byproduct.Name != "manifest.json" {
			continue
		}
		annotations, ok := byproduct.Annotations[AnnotationsURI].(map[string]any)
		if !ok || annotations["payloadVerification"] == nil {
			return nil, nil
		}
		data, err := json.Marshal(annotations["payloadVerification"])
		if err != nil {
			return nil, err
		}
		var result PayloadVerification
		if err := json.Unmarshal(data, &result); err != nil {
			return nil, err
		}
		return &result, nil
	}
	return nil, nil
}

func readBuildFiles(dir string) (manifest, []byte, error) {
	manifestData, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if err != nil {
		return manifest{}, nil, fmt.Errorf("read manifest.json: %w", err)
	}
	var build manifest
	if err := json.Unmarshal(manifestData, &build); err != nil {
		return manifest{}, nil, fmt.Errorf("parse manifest.json: %w", err)
	}
	measurementsData, err := os.ReadFile(filepath.Join(dir, "measurements.json"))
	if err != nil {
		return manifest{}, nil, fmt.Errorf("read measurements.json: %w", err)
	}
	return build, measurementsData, nil
}

func parseMeasurements(data []byte, build manifest) (measurements, error) {
	var result measurements
	if err := json.Unmarshal(data, &result); err != nil {
		return measurements{}, fmt.Errorf("parse measurements.json: %w", err)
	}
	if result.Target != build.Target || result.Pipeline != build.Pipeline || result.Measurements == nil {
		return measurements{}, fmt.Errorf("measurements.json does not match manifest.json")
	}
	return result, nil
}

func validateSubjects(dir string, subjects []Subject) error {
	want, err := readSubjects(filepath.Join(dir, "SHA256SUMS"))
	if err != nil {
		return err
	}
	if len(subjects) != len(want)+1 {
		return fmt.Errorf("provenance subjects do not match SHA256SUMS")
	}
	byName := make(map[string]Subject, len(subjects))
	for _, subject := range subjects {
		if subject.Name == "" || subject.Digest["sha256"] == "" {
			return fmt.Errorf("provenance subject has an invalid name or digest")
		}
		if _, duplicate := byName[subject.Name]; duplicate {
			return fmt.Errorf("provenance contains duplicate subject %q", subject.Name)
		}
		byName[subject.Name] = subject
	}
	for _, subject := range want {
		actual, exists := byName[subject.Name]
		if !exists || !sameJSON(actual.Digest, subject.Digest) {
			return fmt.Errorf("provenance subject %q does not match SHA256SUMS", subject.Name)
		}
	}
	checksumsDigest, err := fileSHA256(filepath.Join(dir, "SHA256SUMS"))
	if err != nil {
		return fmt.Errorf("hash SHA256SUMS: %w", err)
	}
	checksumSubject, exists := byName["SHA256SUMS"]
	if !exists || len(checksumSubject.Digest) != 1 || checksumSubject.Digest["sha256"] != checksumsDigest {
		return fmt.Errorf("provenance subject SHA256SUMS does not match the checksums file")
	}
	return nil
}

func validateDependencies(resources []Resource, inputs []input) error {
	if len(resources) != len(inputs) {
		return fmt.Errorf("provenance dependencies do not match manifest.json inputs")
	}
	byName := make(map[string]Resource, len(resources))
	for _, resource := range resources {
		if resource.Name == "" {
			return fmt.Errorf("provenance dependency has no name")
		}
		if _, duplicate := byName[resource.Name]; duplicate {
			return fmt.Errorf("provenance contains duplicate dependency %q", resource.Name)
		}
		byName[resource.Name] = resource
	}
	for _, item := range inputs {
		algorithm, digest, err := splitDigest(item.Digest)
		if err != nil {
			return fmt.Errorf("manifest input %q: %w", item.Name, err)
		}
		resource, ok := byName[item.Name]
		if !ok || resource.Digest[algorithm] != digest || len(resource.Digest) != 1 {
			return fmt.Errorf("provenance dependency %q does not match manifest.json", item.Name)
		}
	}
	return nil
}

func validateArtifacts(artifacts []artifact, subjects []Subject) error {
	byName := make(map[string]string, len(subjects))
	for _, subject := range subjects {
		byName[subject.Name] = subject.Digest["sha256"]
	}
	seen := make(map[string]struct{}, len(artifacts))
	for _, item := range artifacts {
		if item.Name == "" || item.SHA256 == "" || byName[item.Name] != item.SHA256 {
			return fmt.Errorf("manifest artifact %q does not match the provenance subjects", item.Name)
		}
		if _, duplicate := seen[item.Name]; duplicate {
			return fmt.Errorf("manifest contains duplicate artifact %q", item.Name)
		}
		seen[item.Name] = struct{}{}
	}
	return nil
}

func validateBuilderDependencies(resources []Resource, tools map[string]string) error {
	byName := make(map[string]Resource, len(resources))
	for _, resource := range resources {
		if resource.Name == "" {
			return fmt.Errorf("provenance builder dependency has no name")
		}
		if _, duplicate := byName[resource.Name]; duplicate {
			return fmt.Errorf("provenance contains duplicate builder dependency %q", resource.Name)
		}
		byName[resource.Name] = resource
	}
	for name, toolVersion := range tools {
		resource, ok := byName[name]
		if !ok || resource.URI != "pkg:generic/"+url.PathEscape(name)+"@"+url.PathEscape(toolVersion) || len(resource.Digest) != 0 {
			return fmt.Errorf("provenance builder dependency %q does not match manifest.json", name)
		}
		delete(byName, name)
	}
	if cosign, ok := byName["cosign"]; ok {
		if !strings.HasPrefix(cosign.URI, "pkg:generic/cosign@") || len(cosign.Digest) != 0 {
			return fmt.Errorf("provenance cosign dependency is invalid")
		}
		delete(byName, "cosign")
	}
	if len(byName) != 0 {
		return fmt.Errorf("provenance contains an unlisted builder dependency")
	}
	return nil
}

func SettingsSummaryFromStatement(statement Statement) ([]string, string, error) {
	return parseSettingsParameter(statement.Predicate.BuildDefinition.ExternalParameters["settings"])
}

func validateSettingsParameter(value any) error {
	_, _, err := parseSettingsParameter(value)
	return err
}

func parseSettingsParameter(value any) ([]string, string, error) {
	settings, ok := value.(map[string]any)
	if !ok {
		return nil, "", fmt.Errorf("provenance settings parameter is invalid")
	}
	digest, ok := settings["sha256"].(string)
	if !ok || len(digest) != 64 {
		return nil, "", fmt.Errorf("provenance settings digest is invalid")
	}
	if _, err := hex.DecodeString(digest); err != nil {
		return nil, "", fmt.Errorf("provenance settings digest is invalid")
	}
	var names []string
	switch rawNames := settings["names"].(type) {
	case []string:
		names = rawNames
	case []any:
		for _, value := range rawNames {
			name, ok := value.(string)
			if !ok {
				return nil, "", fmt.Errorf("provenance setting names are invalid")
			}
			names = append(names, name)
		}
	default:
		return nil, "", fmt.Errorf("provenance setting names are invalid")
	}
	if names == nil {
		names = []string{}
	}
	previous := ""
	for _, name := range names {
		if name == "" || name <= previous {
			return nil, "", fmt.Errorf("provenance setting names are invalid or not sorted")
		}
		previous = name
	}
	return names, digest, nil
}

func settingsSummary(options Options) ([]string, string, error) {
	if options.SettingsDigest != "" {
		return parseSettingsParameter(map[string]any{"names": options.SettingNames, "sha256": options.SettingsDigest})
	}
	settingsJSON, err := json.Marshal(nonNilMap(options.Settings))
	if err != nil {
		return nil, "", fmt.Errorf("marshal build setting digest: %w", err)
	}
	settingNames := make([]string, 0, len(options.Settings))
	for name := range options.Settings {
		settingNames = append(settingNames, name)
	}
	sort.Strings(settingNames)
	return settingNames, sha256Hex(settingsJSON), nil
}

func readSubjects(path string) ([]Subject, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read SHA256SUMS: %w", err)
	}
	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	if len(lines) == 0 || (len(lines) == 1 && lines[0] == "") {
		return nil, fmt.Errorf("SHA256SUMS is empty")
	}
	result := make([]Subject, 0, len(lines))
	seen := make(map[string]struct{}, len(lines))
	for index, line := range lines {
		if strings.HasPrefix(line, `\`) {
			return nil, fmt.Errorf("SHA256SUMS line %d uses an unsupported escaped filename", index+1)
		}
		separator := strings.Index(line, "  ")
		if separator != 64 || len(line) <= 66 {
			return nil, fmt.Errorf("SHA256SUMS line %d is malformed", index+1)
		}
		digest, name := line[:separator], line[separator+2:]
		if _, err := hex.DecodeString(digest); err != nil {
			return nil, fmt.Errorf("SHA256SUMS line %d has an invalid digest", index+1)
		}
		if name == "" || !filepath.IsLocal(filepath.FromSlash(name)) || filepath.ToSlash(filepath.Clean(filepath.FromSlash(name))) != name {
			return nil, fmt.Errorf("SHA256SUMS line %d has an unsupported file name", index+1)
		}
		if _, duplicate := seen[name]; duplicate {
			return nil, fmt.Errorf("SHA256SUMS contains duplicate path %q", name)
		}
		seen[name] = struct{}{}
		result = append(result, Subject{Name: name, Digest: map[string]string{"sha256": digest}})
	}
	sha384Path := filepath.Join(filepath.Dir(path), signing.SHA384SumsFilename)
	sha384Data, err := os.ReadFile(sha384Path)
	if err != nil {
		if os.IsNotExist(err) {
			return result, nil
		}
		return nil, fmt.Errorf("read SHA384SUMS: %w", err)
	}
	sha384Lines := strings.Split(strings.TrimSuffix(string(sha384Data), "\n"), "\n")
	sha384 := make(map[string]string, len(sha384Lines))
	for index, line := range sha384Lines {
		line = strings.TrimSuffix(line, "\r")
		if strings.HasPrefix(line, `\`) || len(line) < 99 || line[96:98] != "  " {
			return nil, fmt.Errorf("SHA384SUMS line %d is malformed", index+1)
		}
		digest, name := line[:96], line[98:]
		if _, err := hex.DecodeString(digest); err != nil {
			return nil, fmt.Errorf("SHA384SUMS line %d has an invalid digest", index+1)
		}
		if name == "" || !filepath.IsLocal(filepath.FromSlash(name)) || filepath.ToSlash(filepath.Clean(filepath.FromSlash(name))) != name {
			return nil, fmt.Errorf("SHA384SUMS line %d has an unsupported file name", index+1)
		}
		if _, duplicate := sha384[name]; duplicate {
			return nil, fmt.Errorf("SHA384SUMS contains duplicate path %q", name)
		}
		sha384[name] = digest
	}
	for _, subject := range result {
		if subject.Name == signing.SHA384SumsFilename {
			continue
		}
		digest, exists := sha384[subject.Name]
		if !exists {
			return nil, fmt.Errorf("SHA384SUMS has no digest for %q", subject.Name)
		}
		subject.Digest["sha384"] = digest
	}
	wantNames := make([]string, 0, len(result)-1)
	for _, subject := range result {
		if subject.Name != signing.SHA384SumsFilename {
			wantNames = append(wantNames, subject.Name)
		}
	}
	gotNames := make([]string, 0, len(sha384))
	for name := range sha384 {
		gotNames = append(gotNames, name)
	}
	if len(gotNames) != len(wantNames) {
		return nil, fmt.Errorf("SHA384SUMS file names do not match SHA256SUMS")
	}
	for _, name := range wantNames {
		if _, exists := sha384[name]; !exists {
			return nil, fmt.Errorf("SHA384SUMS file names do not match SHA256SUMS")
		}
	}
	return result, nil
}

func splitDigest(value string) (string, string, error) {
	algorithm, digest, found := strings.Cut(value, ":")
	if !found {
		algorithm, digest = "sha256", value
	}
	if algorithm == "" || digest == "" {
		return "", "", fmt.Errorf("invalid digest %q", value)
	}
	if _, err := hex.DecodeString(digest); err != nil {
		return "", "", fmt.Errorf("invalid digest %q", value)
	}
	return algorithm, digest, nil
}

func fileSHA256(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer func() { _ = file.Close() }()
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		return "", err
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

func sha256Hex(data []byte) string {
	digest := sha256.Sum256(data)
	return hex.EncodeToString(digest[:])
}

func nonNilMap(values map[string]string) map[string]string {
	if values == nil {
		return map[string]string{}
	}
	return values
}

func sameJSON(left, right any) bool {
	leftJSON, leftErr := json.Marshal(left)
	rightJSON, rightErr := json.Marshal(right)
	return leftErr == nil && rightErr == nil && string(leftJSON) == string(rightJSON)
}

func decodeStrictJSON(data []byte, value any) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(value); err != nil {
		return err
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		if err == nil {
			return fmt.Errorf("multiple JSON values")
		}
		return err
	}
	return nil
}

func writeJSONAtomically(path string, value any) error {
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	temporary, err := os.CreateTemp(filepath.Dir(path), ".provenance-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(temporary.Name()) }()
	if err := temporary.Chmod(0644); err != nil {
		_ = temporary.Close()
		return err
	}
	if _, err := temporary.Write(data); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	return os.Rename(temporary.Name(), path)
}
