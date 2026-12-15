package data

import (
	"crypto/rand"
	"crypto/rsa"
	"fmt"
	"regexp"
	"strings"
	"sync"

	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
	"github.com/scorpio-id/oauth/internal/config"
	"github.com/scorpio-id/oauth/internal/tls"
)

// ClientStore acts as a simple in-memory client id datastore
type ClientStore struct {
	IDs     []ClientID `json:"clients"`
	Persist Persistence

	// WARNING: this was converted from literal to pointer value
	mu *sync.RWMutex
}

// ClientID represents an OAuth Client Identifier (user or application, created via registration)
type ClientID struct {
	GUID                  string            `json:"guid"`
	Email                 string            `json:"email"`
	UserPrincipal         string            `json:"user_principal"`
	ServicePrincipal      string            `json:"service_principal"`
	CommonName            string            `json:"common_name"`
	SubjectAlternateNames []string          `json:"subject_alternate_names"`
	Authorizations        map[string]string `json:"authorizations"`
}

// TODO return error if validation fails
func NewClientID(email, upn, spn, common string, sans []string) ClientID {
	// generate v4 GUID
	id := uuid.New()

	// perform data validation (lowercase Common Name, SANs, etc.)
	// TODO ensure email and common name are not blank
	// TODO ensure SANs don't contain empty string
	// TODO simple regex validation on email and FQDN (not 100% possible, but sanity check)
	// TODO check UPN / SPN for proper configuired domain and supported protocol (ex: HTTP/...)
	// TODO ensure Common Name and SANs are within PKI policy (may have to GET a PKI API for policy config)
	email = strings.ToLower(strings.TrimSpace(email))
	upn = strings.ToLower(strings.TrimSpace(upn))
	spn = strings.ToLower(strings.TrimSpace(spn))
	common = strings.ToLower(strings.TrimSpace(common))

	for i := range sans {
		sans[i] = strings.ToLower(strings.TrimSpace(sans[i]))
	}
	
	return ClientID {
		GUID: id.String(),
		Email: email,
		UserPrincipal: upn,
		ServicePrincipal: spn,
		CommonName: common,
		SubjectAlternateNames: sans,
		Authorizations: make(map[string]string),
	}
}

func NewClientStore(cfg config.Config) ClientStore {
	return ClientStore{
		IDs:     make([]ClientID, 0),
		Persist: NewPersistenceClient(cfg),

		// WARNING: this was converted from literal to pointer value
		mu: &sync.RWMutex{},
	}
}

// FIXME ensure client added is unique
func (c *ClientStore) Add(cid ClientID) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	for _, existingID := range c.IDs {
		// GUID should be generated randomly, sanity check!
		if cid.GUID == existingID.GUID {
			return fmt.Errorf("client guid [%s] is not unique", cid.GUID)
		}

		// Ensure Common Name is unique
		if cid.CommonName == existingID.CommonName {
			return fmt.Errorf("common name [%s] is not unique", cid.CommonName)
		}

		// Ensure UPN is unique.
		if cid.UserPrincipal != "" && cid.UserPrincipal == existingID.UserPrincipal {
			return fmt.Errorf("user principal name [%s] is not unique", cid.UserPrincipal)
		}

		// Ensure SPN is unique.
		if cid.ServicePrincipal != "" &&cid.ServicePrincipal == existingID.ServicePrincipal {
			return fmt.Errorf("service principal name [%s] is not unique", cid.ServicePrincipal)
		}

		// Ensure SANs are unique and Common Name does not clash (watch wildcards!)
		if len(cid.SubjectAlternateNames) != 0 {
			err := checkSANsUnique(cid, existingID)
				if err != nil {
					return err
				}
		}
	}

	// requested client ID passes uniqueness check, add to cache
	c.IDs = append(c.IDs, cid)
	return nil
}

func (c *ClientStore) Delete(guid string) {
	c.mu.Lock()
	defer c.mu.Unlock()

	for i, v := range c.IDs {
		if v.GUID == guid {
			c.IDs = append(c.IDs[:i], c.IDs[i+1:]...)
			break
		}
	}
}

func (c *ClientStore) Contains(guid string) bool {
	c.mu.RLock()
	defer c.mu.RUnlock()

	for _, v := range c.IDs {
		if v.GUID == guid {
			return true
		}
	}

	return false
}

func (store *ClientStore) LoadWebPKCS12() ([]byte, error) {
	if !store.Persist.cfg.Persistence.Enabled {
		return tls.RetrieveTLSCertificate(store.Persist.cfg)
	}

	pkcs, err := store.Persist.GetPKCS12()

	// case: persistence is enabled, but PKCS12 does not exist
	if err == redis.Nil {
		pkcs, err := tls.RetrieveTLSCertificate(store.Persist.cfg)
		if err != nil {
			return nil, err
		}

		err = store.Persist.SetPKCS12(pkcs)
		if err != nil {
			return nil, err
		}
	}

	if err != nil {
		return nil, err
	}

	return pkcs, nil
}

// FIXME this should clearly load the key pair used by the granter to sign JWTs
func (store *ClientStore) LoadKeyPair() (*rsa.PrivateKey, error) {
	if !store.Persist.cfg.Persistence.Enabled {
		return rsa.GenerateKey(rand.Reader, store.Persist.cfg.OAuth.RSABits)
	}

	stored, err := store.Persist.GetSigningRSAKeyPair()

	// case: key doesn't exist in persistence store
	if err == redis.Nil {
		// start by creating a RSA public/private key pair
		private, err := rsa.GenerateKey(rand.Reader, store.Persist.cfg.OAuth.RSABits)
		if err != nil {
			return nil, err
		}

		err = store.Persist.SetSigningRSAKeyPair(private)
		if err != nil {
			return nil, err
		}

		return private, nil

	} else if err != nil {
		return nil, err
	}

	return stored, nil
}

// FIXME: this helper function needs a test!
func checkSANsUnique(requestedCID ClientID, existingCID ClientID) error {

	// start by comparing SANS, ensure Common Name usage does not conflict
	// ensure wildcard SANS on requested client ID do not clash with SANs on existing client ID
	for _, rsan := range requestedCID.SubjectAlternateNames {
		for _, esan := range existingCID.SubjectAlternateNames {
			// First check 
			if rsan == esan {
				return fmt.Errorf("subject alternate name [%s] already exists", rsan)
			}

			if rsan == existingCID.CommonName {
				return fmt.Errorf("subject alternate name [%s] already exists as common name", rsan)
			}

			// if current SAN contains a wildcard create regex and match
			if strings.Contains(rsan, "*") {
				// ex: *.test.com must become regex .*.test.com
				match, err := regexp.MatchString("."+rsan, esan)
				if err != nil {
					return err
				}

				if match {
					return fmt.Errorf("subject alternate name [%v] is already in use by [%v]", rsan, esan)
				}

				// check requested SAN against existing common names
				match, err = regexp.MatchString("."+rsan, existingCID.CommonName)
				if err != nil {
					return err
				}

				if match {
					return fmt.Errorf("subject alternate name [%v] is already in use by [%v]", rsan, existingCID.CommonName)
				}
			}

			// checks if an existing issued certificate has a SAN under the desired wildcard SAN
			if strings.Contains(esan, "*") {
				// ex: *.test.com must become regex .*.test.com
				match, err := regexp.MatchString("."+esan, rsan)
				if err != nil {
					return err
				}

				if match {
					return fmt.Errorf("subject alternate name [%v] is already in use by [%v]", rsan, esan)
				}

				// ensure that the requested Common Name is not covered under an existing SAN
				match, err = regexp.MatchString("."+esan, requestedCID.CommonName)
				if err != nil {
					return err
				}

				if match {
					return fmt.Errorf("common name [%v] is already in use by [%v]", requestedCID.CommonName, esan)
				}
			}
		}
	}

	return nil
}
