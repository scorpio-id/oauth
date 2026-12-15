package grants

import (
	"encoding/json"
	"log"
	"net/http"

	"github.com/scorpio-id/oauth/internal/data"
)

// Client ID Registration Swagger Documentation
//
// @Summary Allows new users, applications, and administrators to create OAuth2 client IDs
// @Description Accepts client_id, email, user principal name, service principal name, common name, and subject alternate names as parameters in application/x-www-form-urlencoded HTTP request
// @Tags register
// @Accept application/x-www-form-urlencoded
// @Produce plain
// @Param client_id               query string true "client identifier"
// @Param email                   query string true "email address"
// @Param user_principal          query string true "kerberos user principal name"
// @Param service_principal       query string true "kerberos service principal name"
// @Param common_name             query string true "PKI common name"
// @Param subject_alternate_names query string true "PKI subject alternate name(s)"
//
// @Success	200 {string} string "OK"
// @Failure 400 {string} string "Bad Request - check your form params"
// @Failure 415 {string} string "Unsupported Media Type"
//
// @Router /register [post]
//
// RegistrationHandler allows new users, applications, and administrators to create OAuth2 client IDs
func (g *Granter) RegistrationHandler(w http.ResponseWriter, r *http.Request) {

	// FIXME move CORS URLs to config
	// check CORS headers
	w.Header().Set("Access-Control-Allow-Origin", "*")
	if r.Method == http.MethodOptions {
		w.Header().Set("Access-Control-Allow-Headers", "*")
		return
	}

	if r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" {
		w.WriteHeader(http.StatusUnsupportedMediaType)
		return
	}

	// read mantatory form values
	email := r.FormValue("email")
	if email == "" {
		w.WriteHeader(http.StatusBadRequest)
		w.Write([]byte("email address must be specified when registering a new identity"))
		return
	}

	common := r.FormValue("common_name")
	if common == "" {
		w.WriteHeader(http.StatusBadRequest)
		w.Write([]byte("common name must be specified when registering a new identity"))
		return
	}

	// read optional values
	upn := r.FormValue("user_principal")

	spn := r.FormValue("service_principal")

	// get all SAN values from URL (ex: ?san=first.com&san=second.com)
	query := r.URL.Query()
	sans := query["san"]

	id := data.NewClientID(email, upn, spn, common, sans)
	err := g.ClientStore.Add(id)
	if err != nil {
		// FIXME expand error status when persistence unavailable
		w.WriteHeader(http.StatusConflict)
		w.Write([]byte(err.Error()))
		return
	}

	// convert newly registered client ID to JSON, currently ignores marshalling errors!
	content, _ := json.Marshal(id)
	
	w.Write(content)
}

func (g *Granter) MetadataHandler(w http.ResponseWriter, r *http.Request) {

	// FIXME move CORS URLs to config
	// check CORS headers
	w.Header().Set("Access-Control-Allow-Origin", "*")
	if r.Method == http.MethodOptions {
		w.Header().Set("Access-Control-Allow-Headers", "*")
		return
	}

	// return JSON representation of client id store
	w.Header().Set("Content-Type", "application/json")

	content, err := json.Marshal(g.ClientStore)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		log.Fatal(err)
	}

	w.Write(content)
}
