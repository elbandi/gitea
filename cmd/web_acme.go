// Copyright 2020 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package cmd

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"

	"gitea.dev/modules/graceful"
	"gitea.dev/modules/json"
	"gitea.dev/modules/log"
	"gitea.dev/modules/process"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/util"

	"github.com/caddyserver/certmagic"
	"github.com/libdns/acmedns"
	"github.com/libdns/cloudflare"
	"github.com/libdns/rfc2136"
	"github.com/libdns/route53"
	"github.com/mholt/acmez/v3/acme"
)

func getCARoot(path string) (*x509.CertPool, error) {
	r, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(r)
	if block == nil {
		return nil, fmt.Errorf("no PEM found in the file %s", path)
	}
	caRoot, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, err
	}
	certPool := x509.NewCertPool()
	certPool.AddCert(caRoot)
	return certPool, nil
}

func getDNSProvider(acmeDNSProvider string) (certmagic.DNSProvider, error) {
	// TODO: betterway to parse the configuration, and support more providers in the future
	acmeDNSProviderConfig := map[string]string{}
	err := json.Unmarshal([]byte(acmeDNSProvider), acmeDNSProviderConfig)
	if err != nil {
		return nil, err
	}
	provider, ok := acmeDNSProviderConfig["provider"]
	if !ok {
		return nil, errors.New("missing 'provider' field in ACME DNS provider configuration")
	}

	switch provider {
	case "acmedns":
		return &acmedns.Provider{
			ServerURL: acmeDNSProviderConfig["ACMEDNS_SERVER_URL"],
			Username:  acmeDNSProviderConfig["ACMEDNS_USERNAME"],
			Password:  acmeDNSProviderConfig["ACMEDNS_PASSWORD"],
			Subdomain: acmeDNSProviderConfig["ACMEDNS_SUBDOMAIN"],
		}, nil
	case "cloudflare":
		return &cloudflare.Provider{
			APIToken: acmeDNSProviderConfig["CLOUDFLARE_API_TOKEN"],
		}, nil
	case "rfc2136":
		return &rfc2136.Provider{
			KeyName: acmeDNSProviderConfig["RFC2136_KEY_NAME"],
			KeyAlg:  acmeDNSProviderConfig["RFC2136_KEY_ALG"],
			Key:     acmeDNSProviderConfig["RFC2136_KEY"],
			Server:  acmeDNSProviderConfig["RFC2136_SERVER"],
		}, nil
	case "route53":
		return &route53.Provider{
			AccessKeyId:     acmeDNSProviderConfig["ROUTE53_ACCESS_KEY"],
			SecretAccessKey: acmeDNSProviderConfig["ROUTE53_SECRET_KEY"],
			HostedZoneID:    acmeDNSProviderConfig["ROUTE53_ZONE_ID"],
		}, nil
	default:
		return nil, fmt.Errorf("unsupported ACME DNS provider: %s", provider)
	}
}

func newACMEConfig(enableHTTPChallenge, enableTLSALPNChallenge bool, altHTTPPort, altTLSALPNPort int) (*certmagic.Config, *certmagic.ACMEIssuer, error) {
	// Try to use private CA root if provided, otherwise defaults to system's trust
	var certPool *x509.CertPool
	if setting.AcmeCARoot != "" {
		var err error
		certPool, err = getCARoot(setting.AcmeCARoot)
		if err != nil {
			log.Warn("Failed to parse CA Root certificate, using default CA trust: %v", err)
		}
	}
	var externalAccount *acme.EAB
	if setting.AcmeEABHMAC != "" {
		externalAccount = &acme.EAB{KeyID: setting.AcmeEABKID, MACKey: setting.AcmeEABHMAC}
	}
	// FIXME: this path is not right, it uses "AppWorkPath" incorrectly, and writes the data into "AppWorkPath/https"
	// Ideally it should migrate to AppDataPath write to "AppDataPath/https"
	// And one more thing, no idea why we should set the global default variables here
	// But it seems that the current ACME code needs these global variables to make renew work.
	// Otherwise, "renew" will use incorrect storage path
	oldDefaultACME := certmagic.DefaultACME
	var dns01Solver *certmagic.DNS01Solver
	if setting.AcmeDNSProvider != "" {
		dnsprovider, err := getDNSProvider(setting.AcmeDNSProvider)
		if err != nil {
			return nil, nil, err
		}

		dns01Solver = &certmagic.DNS01Solver{
			DNSManager: certmagic.DNSManager{
				DNSProvider: dnsprovider,
				TTL:         60, // setting.AcmeDNS01TTL,
				Logger:      oldDefaultACME.Logger,
				Resolvers:   []string{oldDefaultACME.Resolver},
			},
		}
	}
	ca := util.IfZero(setting.AcmeURL, oldDefaultACME.CA)
	certmagic.Default.Storage = &certmagic.FileStorage{Path: setting.AcmeLiveDirectory}
	certmagic.DefaultACME = certmagic.ACMEIssuer{
		// try to use the default values provided by DefaultACME
		CA:        ca,
		TestCA:    util.Iif(ca == oldDefaultACME.CA, oldDefaultACME.TestCA, ""), // a custom CA must not retry against Let's Encrypt staging
		Logger:    oldDefaultACME.Logger,
		HTTPProxy: oldDefaultACME.HTTPProxy,

		TrustedRoots:            certPool,
		Email:                   setting.AcmeEmail,
		Agreed:                  setting.AcmeTOS,
		Profile:                 setting.AcmeProfile,
		ExternalAccount:         externalAccount,
		DisableHTTPChallenge:    !enableHTTPChallenge,
		DisableTLSALPNChallenge: !enableTLSALPNChallenge,
		ListenHost:              setting.HTTPAddr,
		AltTLSALPNPort:          altTLSALPNPort,
		AltHTTPPort:             altHTTPPort,
		DNS01Solver:             dns01Solver,
	}

	magic := certmagic.NewDefault()
	myACME := certmagic.NewACMEIssuer(magic, certmagic.DefaultACME)
	magic.Issuers = []certmagic.Issuer{myACME}
	return magic, myACME, nil
}

func runACME(listenAddr string, m http.Handler) error {
	// If HTTP Challenge enabled, needs to be serving on port 80. For TLSALPN needs 443.
	// Due to docker port mapping this can't be checked programmatically
	// TODO: these are placeholders until we add options for each in settings with appropriate warning
	enableHTTPChallenge := true
	enableTLSALPNChallenge := true
	altHTTPPort := 0
	altTLSALPNPort := 0

	if p, err := strconv.Atoi(setting.PortToRedirect); err == nil {
		altHTTPPort = p
	}
	if p, err := strconv.Atoi(setting.HTTPPort); err == nil {
		altTLSALPNPort = p
	}

	magic, myACME, err := newACMEConfig(enableHTTPChallenge, enableTLSALPNChallenge, altHTTPPort, altTLSALPNPort)
	if err != nil {
		return err
	}

	// Obtain certificates or renew them if necessary. ManageSync fails closed on
	// renewal errors even when a still-valid certificate is already on disk, which
	// takes HTTPS down on restart (https://github.com/go-gitea/gitea/issues/38519).
	// Prefer keeping the existing cert and retrying renewals asynchronously.
	ctx := graceful.GetManager().ShutdownContext()
	err = magic.ManageSync(ctx, []string{setting.AppDomain})
	if err != nil {
		cert, cacheErr := magic.CacheManagedCertificate(ctx, setting.AppDomain)
		if cacheErr != nil || cert.Expired() {
			return errors.Join(err, cacheErr)
		}
		log.Error("ACME certificate manage failed; continuing with existing certificate: %v", err)
		if err := magic.ManageAsync(ctx, []string{setting.AppDomain}); err != nil {
			log.Error("Failed to start async ACME management: %v", err)
		}
	}

	if myACME.DNS01Solver != nil {
		return nil
	}
	// certmagic only advertises its own ACME challenge protocol, applyTLSSettings appends ours
	tlsConfig := applyTLSSettings(magic.TLSConfig())

	if enableHTTPChallenge {
		go func() {
			_, _, finished := process.GetManager().AddTypedContext(graceful.GetManager().HammerContext(), "Web: ACME HTTP challenge server", process.SystemProcessType, true)
			defer finished()

			log.Info("Running Let's Encrypt handler on %s", setting.HTTPAddr+":"+setting.PortToRedirect)
			// all traffic coming into HTTP will be redirected to HTTPS automatically (LE HTTP-01 validation happens here)
			err := runHTTP("tcp", net.JoinHostPort(setting.HTTPAddr, setting.PortToRedirect), "Let's Encrypt HTTP Challenge", myACME.HTTPChallengeHandler(http.HandlerFunc(runLetsEncryptFallbackHandler)), setting.RedirectorUseProxyProtocol)
			if err != nil {
				log.Fatal("Failed to start the Let's Encrypt handler on port %s: %v", setting.PortToRedirect, err)
			}
		}()
	}

	return runHTTPSWithTLSConfig("tcp", listenAddr, "Web", tlsConfig, m, setting.UseProxyProtocol, setting.ProxyProtocolTLSBridging)
}

func runLetsEncryptFallbackHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "Use HTTPS", http.StatusBadRequest)
		return
	}
	// Remove the trailing slash at the end of setting.AppURL, the request
	// URI always contains a leading slash, which would result in a double
	// slash
	target := strings.TrimSuffix(setting.AppURL, "/") + r.URL.RequestURI()
	http.Redirect(w, r, target, http.StatusTemporaryRedirect)
}
