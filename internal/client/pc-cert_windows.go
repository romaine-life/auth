package client

import (
	"crypto/x509"
	"fmt"
	"time"
	"unsafe"

	authclient "forgejo.romaine.life/romaine-life/auth-client"
	"golang.org/x/sys/windows"
)

var (
	crypt32                    = windows.NewLazySystemDLL("crypt32.dll")
	procCertSetContextProperty = crypt32.NewProc("CertSetCertificateContextProperty")
	procCertGetContextProperty = crypt32.NewProc("CertGetCertificateContextProperty")
)

const (
	certKeyProvInfoPropID  = 2
	certFriendlyNamePropID = 11
)

// cryptKeyProvInfo is CRYPT_KEY_PROV_INFO: which key a certificate's private half is.
// For a CNG key the provider type and key spec are 0.
type cryptKeyProvInfo struct {
	containerName *uint16
	provName      *uint16
	provType      uint32
	flags         uint32
	provParams    uint32
	provParam     uintptr
	keySpec       uint32
}

type cryptDataBlob struct {
	size uint32
	data *byte
}

// InstallPCCert puts the PC sign-in certificate in this Windows user's personal
// certificate store, linked to the device key in the TPM, so a browser can present it
// to pc.auth.romaine.life with no prompt (AUT-13). It replaces any older PC sign-in
// certificate and leaves a current one alone; it says which it did.
func InstallPCCert() (string, error) {
	jwk, err := authclient.PublicJWK()
	if err != nil {
		return "", err
	}
	pub, err := jwkPublicKey(jwk)
	if err != nil {
		return "", err
	}
	storeName, _ := windows.UTF16PtrFromString("MY")
	store, err := windows.CertOpenStore(windows.CERT_STORE_PROV_SYSTEM, 0, 0, windows.CERT_SYSTEM_STORE_CURRENT_USER, uintptr(unsafe.Pointer(storeName)))
	if err != nil {
		return "", fmt.Errorf("opening the personal certificate store: %w", err)
	}
	defer windows.CertCloseStore(store, 0)

	now := time.Now()
	var stale []*windows.CertContext
	current := false
	var c *windows.CertContext
	for {
		c, err = windows.CertEnumCertificatesInStore(store, c)
		if c == nil {
			break
		}
		cert, perr := x509.ParseCertificate(unsafe.Slice(c.EncodedCert, c.Length))
		if perr != nil || cert.Subject.CommonName != PCCertName {
			continue
		}
		if !current && pcCertCurrent(cert, pub, now) && hasKeyProvInfo(c) {
			current = true
			continue
		}
		stale = append(stale, windows.CertDuplicateCertificateContext(c))
	}
	for _, s := range stale {
		if err := windows.CertDeleteCertificateFromStore(s); err != nil {
			return "", fmt.Errorf("removing an old PC sign-in certificate: %w", err)
		}
	}
	if current {
		return "current", nil
	}

	key, err := authclient.OpenKey(false)
	if err != nil {
		return "", err
	}
	der, err := newPCCert(key, pub, now)
	key.Close()
	if err != nil {
		return "", fmt.Errorf("making the PC sign-in certificate: %w", err)
	}
	ctx, err := windows.CertCreateCertificateContext(windows.X509_ASN_ENCODING|windows.PKCS_7_ASN_ENCODING, &der[0], uint32(len(der)))
	if err != nil {
		return "", fmt.Errorf("reading the PC sign-in certificate: %w", err)
	}
	defer windows.CertFreeCertificateContext(ctx)
	container, _ := windows.UTF16PtrFromString("romaine-device")
	provider, _ := windows.UTF16PtrFromString(authclient.PlatformCryptoProvider)
	info := cryptKeyProvInfo{containerName: container, provName: provider}
	if ok, _, e := procCertSetContextProperty.Call(uintptr(unsafe.Pointer(ctx)), certKeyProvInfoPropID, 0, uintptr(unsafe.Pointer(&info))); ok == 0 {
		return "", fmt.Errorf("linking the certificate to the TPM key: %w", e)
	}
	friendly, _ := windows.UTF16FromString(PCCertName)
	blob := cryptDataBlob{size: uint32(len(friendly) * 2), data: (*byte)(unsafe.Pointer(&friendly[0]))}
	if ok, _, e := procCertSetContextProperty.Call(uintptr(unsafe.Pointer(ctx)), certFriendlyNamePropID, 0, uintptr(unsafe.Pointer(&blob))); ok == 0 {
		return "", fmt.Errorf("naming the certificate: %w", e)
	}
	if err := windows.CertAddCertificateContextToStore(store, ctx, windows.CERT_STORE_ADD_REPLACE_EXISTING, nil); err != nil {
		return "", fmt.Errorf("adding the PC sign-in certificate: %w", err)
	}
	return "installed", nil
}

func hasKeyProvInfo(c *windows.CertContext) bool {
	var size uint32
	ok, _, _ := procCertGetContextProperty.Call(uintptr(unsafe.Pointer(c)), certKeyProvInfoPropID, 0, uintptr(unsafe.Pointer(&size)))
	return ok != 0 && size > 0
}
