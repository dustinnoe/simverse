package shippo

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"math/big"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/dustinnoe/simverse/internal/store"
	"github.com/dustinnoe/simverse/internal/twins/saas/saasutil"
)

// paginateShippo applies Shippo's ?page=1&results=25 pagination parameters and builds
// the standard {"next": ..., "previous": ..., "results": [...]} envelope.
func paginateShippo[T any](r *http.Request, items []T, includeCount bool) PaginatedList[T] {
	page := saasutil.IntQuery(r, "page", 1, 10000)
	if page < 1 {
		page = 1
	}
	perPage := saasutil.IntQuery(r, "results", 25, 100)
	if perPage < 1 {
		perPage = 25
	}
	offset := (page - 1) * perPage
	slice, hasMore := saasutil.PaginateSlice(items, offset, perPage)

	buildURL := func(targetPage int) *string {
		q := r.URL.Query()
		q.Set("page", strconv.Itoa(targetPage))
		q.Set("results", strconv.Itoa(perPage))
		u := url.URL{
			Path:     r.URL.Path,
			RawQuery: q.Encode(),
		}
		s := u.String()
		return &s
	}

	var nextURL, prevURL *string
	if hasMore {
		nextURL = buildURL(page + 1)
	}
	if page > 1 && len(items) > 0 {
		prevURL = buildURL(page - 1)
	}

	out := PaginatedList[T]{
		Next:     nextURL,
		Previous: prevURL,
		Results:  slice,
	}
	if includeCount {
		c := len(items)
		out.Count = &c
	}
	return out
}

// ---------- Addresses ----------

func (t *Twin) routeAddresses(w http.ResponseWriter, r *http.Request, segs []string, cred saasutil.Credential) {
	switch len(segs) {
	case 1:
		switch r.Method {
		case http.MethodGet:
			t.handleListAddresses(w, r)
		case http.MethodPost:
			t.handleCreateAddress(w, r, cred)
		default:
			writeShippoDetailError(w, http.StatusMethodNotAllowed, "Method not allowed.")
		}
	case 2:
		if r.Method != http.MethodGet {
			writeShippoDetailError(w, http.StatusMethodNotAllowed, "Method not allowed.")
			return
		}
		t.handleGetAddress(w, r, segs[1])
	case 3:
		if segs[2] == "validate" && r.Method == http.MethodGet {
			t.handleValidateAddress(w, r, segs[1])
			return
		}
		writeShippoDetailError(w, http.StatusNotFound, "Not found.")
	default:
		writeShippoDetailError(w, http.StatusNotFound, "Not found.")
	}
}

func (t *Twin) handleListAddresses(w http.ResponseWriter, r *http.Request) {
	items, err := t.listAddressesLocked(r.Context())
	if err != nil {
		writeShippoDetailError(w, http.StatusInternalServerError, "Failed to list addresses.")
		return
	}
	q := r.URL.Query()
	countryFilter := strings.ToUpper(strings.TrimSpace(q.Get("country")))
	cityFilter := strings.ToLower(strings.TrimSpace(q.Get("city")))
	emailFilter := strings.ToLower(strings.TrimSpace(q.Get("email")))

	filtered := make([]Address, 0, len(items))
	for _, a := range items {
		if countryFilter != "" && strings.ToUpper(a.Country) != countryFilter {
			continue
		}
		if cityFilter != "" && !strings.Contains(strings.ToLower(a.City), cityFilter) {
			continue
		}
		if emailFilter != "" && strings.ToLower(a.Email) != emailFilter {
			continue
		}
		filtered = append(filtered, a)
	}
	saasutil.WriteJSON(w, http.StatusOK, paginateShippo(r, filtered, false))
}

func (t *Twin) handleCreateAddress(w http.ResponseWriter, r *http.Request, cred saasutil.Credential) {
	var addr Address
	if err := saasutil.DecodeJSON(r, &addr); err != nil {
		writeShippoDetailError(w, http.StatusBadRequest, "Malformed JSON request body.")
		return
	}
	if strings.TrimSpace(addr.Street1) == "" && strings.TrimSpace(addr.Name) == "" && strings.TrimSpace(addr.Company) == "" {
		saasutil.WriteJSON(w, http.StatusBadRequest, map[string]any{
			"street1": []string{"This field is required."},
		})
		return
	}
	if strings.TrimSpace(addr.Country) == "" {
		saasutil.WriteJSON(w, http.StatusBadRequest, map[string]any{
			"country": []string{"This field is required."},
		})
		return
	}

	now := store.NowUTC()
	owner := credentialOwner(cred, t.defaultOwner())
	addr = t.normalizeAddress(addr, owner, now, isTestCredential(cred))
	if err := t.repo.Put(r.Context(), kindAddress, addr.ObjectID, addr); err != nil {
		writeShippoDetailError(w, http.StatusInternalServerError, "Failed to persist address.")
		return
	}
	saasutil.WriteJSON(w, http.StatusCreated, addr)
}

func (t *Twin) handleGetAddress(w http.ResponseWriter, r *http.Request, id string) {
	addr, err := t.getAddressLocked(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		writeShippoDetailError(w, http.StatusNotFound, "Not found.")
		return
	}
	if err != nil {
		writeShippoDetailError(w, http.StatusInternalServerError, "Failed to retrieve address.")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, addr)
}

func (t *Twin) handleValidateAddress(w http.ResponseWriter, r *http.Request, id string) {
	addr, err := t.getAddressLocked(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		writeShippoDetailError(w, http.StatusNotFound, "Not found.")
		return
	}
	if err != nil {
		writeShippoDetailError(w, http.StatusInternalServerError, "Failed to retrieve address.")
		return
	}
	addr.Validate = true
	addr.ValidationResults = buildValidationResults(addr)
	addr.ObjectUpdated = store.NowUTC()
	_ = t.repo.Put(r.Context(), kindAddress, addr.ObjectID, addr)
	saasutil.WriteJSON(w, http.StatusOK, addr)
}

func (t *Twin) normalizeAddress(addr Address, owner, now string, testMode bool) Address {
	if addr.ObjectID == "" {
		addr.ObjectID = newShippoID()
	}
	if addr.ObjectCreated == "" {
		addr.ObjectCreated = now
	}
	if addr.ObjectUpdated == "" {
		addr.ObjectUpdated = now
	}
	if addr.ObjectOwner == "" {
		addr.ObjectOwner = owner
	}
	addr.Country = strings.ToUpper(strings.TrimSpace(addr.Country))
	if addr.Country == "" {
		addr.Country = "US"
	}
	addr.IsComplete = (strings.TrimSpace(addr.Name) != "" || strings.TrimSpace(addr.Company) != "") &&
		strings.TrimSpace(addr.Street1) != "" &&
		strings.TrimSpace(addr.City) != "" &&
		strings.TrimSpace(addr.Zip) != "" &&
		strings.TrimSpace(addr.Country) != ""
	addr.Test = testMode
	if addr.Validate {
		addr.ValidationResults = buildValidationResults(addr)
	}
	return addr
}

func buildValidationResults(addr Address) *ValidationResults {
	msgs := make([]ValidationMessage, 0)
	valid := addr.IsComplete
	if !valid {
		msgs = append(msgs, ValidationMessage{
			Source: "Shippo Address Validator",
			Code:   "incomplete_address",
			Type:   "address_error",
			Text:   "Address is missing one or more required fields (name/company, street1, city, zip, country).",
		})
	}
	return &ValidationResults{
		IsValid:  valid,
		Messages: msgs,
	}
}

// ---------- Parcels ----------

func (t *Twin) routeParcels(w http.ResponseWriter, r *http.Request, segs []string, cred saasutil.Credential) {
	switch len(segs) {
	case 1:
		switch r.Method {
		case http.MethodGet:
			t.handleListParcels(w, r)
		case http.MethodPost:
			t.handleCreateParcel(w, r, cred)
		default:
			writeShippoDetailError(w, http.StatusMethodNotAllowed, "Method not allowed.")
		}
	case 2:
		if r.Method != http.MethodGet {
			writeShippoDetailError(w, http.StatusMethodNotAllowed, "Method not allowed.")
			return
		}
		t.handleGetParcel(w, r, segs[1])
	default:
		writeShippoDetailError(w, http.StatusNotFound, "Not found.")
	}
}

func (t *Twin) handleListParcels(w http.ResponseWriter, r *http.Request) {
	items, err := t.listParcelsLocked(r.Context())
	if err != nil {
		writeShippoDetailError(w, http.StatusInternalServerError, "Failed to list parcels.")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, paginateShippo(r, items, false))
}

func (t *Twin) handleCreateParcel(w http.ResponseWriter, r *http.Request, cred saasutil.Credential) {
	var p Parcel
	if err := saasutil.DecodeJSON(r, &p); err != nil {
		writeShippoDetailError(w, http.StatusBadRequest, "Malformed JSON request body.")
		return
	}
	if errMap := validateParcelInput(p); len(errMap) > 0 {
		saasutil.WriteJSON(w, http.StatusBadRequest, errMap)
		return
	}

	now := store.NowUTC()
	owner := credentialOwner(cred, t.defaultOwner())
	p = t.normalizeParcel(p, owner, now, isTestCredential(cred))
	if err := t.repo.Put(r.Context(), kindParcel, p.ObjectID, p); err != nil {
		writeShippoDetailError(w, http.StatusInternalServerError, "Failed to persist parcel.")
		return
	}
	saasutil.WriteJSON(w, http.StatusCreated, p)
}

func (t *Twin) handleGetParcel(w http.ResponseWriter, r *http.Request, id string) {
	p, err := t.getParcelLocked(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		writeShippoDetailError(w, http.StatusNotFound, "Not found.")
		return
	}
	if err != nil {
		writeShippoDetailError(w, http.StatusInternalServerError, "Failed to retrieve parcel.")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, p)
}

func validateParcelInput(p Parcel) map[string][]string {
	errs := make(map[string][]string)
	if strings.TrimSpace(string(p.Weight)) == "" || p.Weight.Float64() <= 0 {
		errs["weight"] = []string{"This field is required and must be greater than zero."}
	}
	if strings.TrimSpace(p.Template) == "" {
		if strings.TrimSpace(string(p.Length)) == "" || p.Length.Float64() <= 0 {
			errs["length"] = []string{"This field is required when no parcel template is specified."}
		}
		if strings.TrimSpace(string(p.Width)) == "" || p.Width.Float64() <= 0 {
			errs["width"] = []string{"This field is required when no parcel template is specified."}
		}
		if strings.TrimSpace(string(p.Height)) == "" || p.Height.Float64() <= 0 {
			errs["height"] = []string{"This field is required when no parcel template is specified."}
		}
	}
	return errs
}

func (t *Twin) normalizeParcel(p Parcel, owner, now string, testMode bool) Parcel {
	if p.ObjectID == "" {
		p.ObjectID = newShippoID()
	}
	if p.ObjectCreated == "" {
		p.ObjectCreated = now
	}
	if p.ObjectUpdated == "" {
		p.ObjectUpdated = now
	}
	if p.ObjectOwner == "" {
		p.ObjectOwner = owner
	}
	if p.ObjectState == "" {
		p.ObjectState = "VALID"
	}
	if strings.TrimSpace(p.DistanceUnit) == "" {
		p.DistanceUnit = "in"
	}
	if strings.TrimSpace(p.MassUnit) == "" {
		p.MassUnit = "lb"
	}
	if p.Template != "" {
		if strings.TrimSpace(string(p.Length)) == "" {
			p.Length = "10"
		}
		if strings.TrimSpace(string(p.Width)) == "" {
			p.Width = "6"
		}
		if strings.TrimSpace(string(p.Height)) == "" {
			p.Height = "4"
		}
	}
	p.Test = testMode
	return p
}

// ---------- Shipments & Rates ----------

func (t *Twin) routeShipments(w http.ResponseWriter, r *http.Request, segs []string, cred saasutil.Credential) {
	switch len(segs) {
	case 1:
		switch r.Method {
		case http.MethodGet:
			t.handleListShipments(w, r)
		case http.MethodPost:
			t.handleCreateShipment(w, r, cred)
		default:
			writeShippoDetailError(w, http.StatusMethodNotAllowed, "Method not allowed.")
		}
	case 2:
		if r.Method != http.MethodGet {
			writeShippoDetailError(w, http.StatusMethodNotAllowed, "Method not allowed.")
			return
		}
		t.handleGetShipment(w, r, segs[1])
	case 3, 4:
		if segs[2] == "rates" && r.Method == http.MethodGet {
			currency := ""
			if len(segs) == 4 {
				currency = strings.ToUpper(strings.TrimSpace(segs[3]))
			}
			t.handleGetShipmentRates(w, r, segs[1], currency)
			return
		}
		writeShippoDetailError(w, http.StatusNotFound, "Not found.")
	default:
		writeShippoDetailError(w, http.StatusNotFound, "Not found.")
	}
}

func (t *Twin) routeRates(w http.ResponseWriter, r *http.Request, segs []string) {
	if len(segs) == 2 && r.Method == http.MethodGet {
		rt, err := t.getRateLocked(r.Context(), segs[1])
		if errors.Is(err, store.ErrNotFound) {
			writeShippoDetailError(w, http.StatusNotFound, "Not found.")
			return
		}
		if err != nil {
			writeShippoDetailError(w, http.StatusInternalServerError, "Failed to retrieve rate.")
			return
		}
		saasutil.WriteJSON(w, http.StatusOK, rt)
		return
	}
	if len(segs) == 2 {
		writeShippoDetailError(w, http.StatusMethodNotAllowed, "Method not allowed.")
		return
	}
	writeShippoDetailError(w, http.StatusNotFound, "Not found.")
}

func (t *Twin) handleListShipments(w http.ResponseWriter, r *http.Request) {
	items, err := t.listShipmentsLocked(r.Context())
	if err != nil {
		writeShippoDetailError(w, http.StatusInternalServerError, "Failed to list shipments.")
		return
	}
	statusFilter := strings.ToUpper(strings.TrimSpace(r.URL.Query().Get("status")))
	if statusFilter != "" {
		filtered := make([]Shipment, 0, len(items))
		for _, s := range items {
			if strings.ToUpper(s.Status) == statusFilter {
				filtered = append(filtered, s)
			}
		}
		items = filtered
	}
	saasutil.WriteJSON(w, http.StatusOK, paginateShippo(r, items, false))
}

func (t *Twin) handleCreateShipment(w http.ResponseWriter, r *http.Request, cred saasutil.Credential) {
	var body map[string]any
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeShippoDetailError(w, http.StatusBadRequest, "Malformed JSON request body.")
		return
	}
	owner := credentialOwner(cred, t.defaultOwner())
	ship, err := t.createShipmentFromMapLocked(r.Context(), body, owner, isTestCredential(cred))
	if err != nil {
		var valErr *validationError
		if errors.As(err, &valErr) {
			saasutil.WriteJSON(w, valErr.status, valErr.body)
			return
		}
		writeShippoDetailError(w, http.StatusBadRequest, err.Error())
		return
	}
	saasutil.WriteJSON(w, http.StatusCreated, ship)
}

func (t *Twin) handleGetShipment(w http.ResponseWriter, r *http.Request, id string) {
	ship, err := t.getShipmentLocked(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		writeShippoDetailError(w, http.StatusNotFound, "Not found.")
		return
	}
	if err != nil {
		writeShippoDetailError(w, http.StatusInternalServerError, "Failed to retrieve shipment.")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, ship)
}

func (t *Twin) handleGetShipmentRates(w http.ResponseWriter, r *http.Request, shipmentID, currency string) {
	ship, err := t.getShipmentLocked(r.Context(), shipmentID)
	if errors.Is(err, store.ErrNotFound) {
		writeShippoDetailError(w, http.StatusNotFound, "Not found.")
		return
	}
	if err != nil {
		writeShippoDetailError(w, http.StatusInternalServerError, "Failed to retrieve shipment.")
		return
	}
	rates := make([]Rate, 0, len(ship.Rates))
	providerFilter := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("provider")))
	for _, rt := range ship.Rates {
		if providerFilter != "" && strings.ToLower(rt.Provider) != providerFilter {
			continue
		}
		if currency != "" && currency != "USD" {
			rt = convertRateCurrency(rt, currency)
		}
		rates = append(rates, rt)
	}
	saasutil.WriteJSON(w, http.StatusOK, paginateShippo(r, rates, false))
}

type validationError struct {
	status int
	body   map[string]any
}

func (e *validationError) Error() string {
	b, _ := json.Marshal(e.body)
	return string(b)
}

func (t *Twin) createShipmentFromMapLocked(ctx context.Context, body map[string]any, owner string, testMode bool) (Shipment, error) {
	now := store.NowUTC()

	addrFromRaw, ok := body["address_from"]
	if !ok || addrFromRaw == nil {
		return Shipment{}, &validationError{status: http.StatusBadRequest, body: map[string]any{"address_from": []string{"This field is required."}}}
	}
	addrToRaw, ok := body["address_to"]
	if !ok || addrToRaw == nil {
		return Shipment{}, &validationError{status: http.StatusBadRequest, body: map[string]any{"address_to": []string{"This field is required."}}}
	}
	parcelsRaw, ok := body["parcels"]
	if !ok || parcelsRaw == nil {
		return Shipment{}, &validationError{status: http.StatusBadRequest, body: map[string]any{"parcels": []string{"This field is required."}}}
	}

	addrFrom, err := t.resolveAddressLocked(ctx, addrFromRaw, owner, now, testMode)
	if err != nil {
		return Shipment{}, &validationError{status: http.StatusBadRequest, body: map[string]any{"address_from": []string{err.Error()}}}
	}
	addrTo, err := t.resolveAddressLocked(ctx, addrToRaw, owner, now, testMode)
	if err != nil {
		return Shipment{}, &validationError{status: http.StatusBadRequest, body: map[string]any{"address_to": []string{err.Error()}}}
	}

	var addrReturn *Address
	if rawRet, exists := body["address_return"]; exists && rawRet != nil {
		ret, err := t.resolveAddressLocked(ctx, rawRet, owner, now, testMode)
		if err != nil {
			return Shipment{}, &validationError{status: http.StatusBadRequest, body: map[string]any{"address_return": []string{err.Error()}}}
		}
		addrReturn = &ret
	}

	parcels, err := t.resolveParcelsLocked(ctx, parcelsRaw, owner, now, testMode)
	if err != nil {
		return Shipment{}, &validationError{status: http.StatusBadRequest, body: map[string]any{"parcels": []string{err.Error()}}}
	}

	shipID := saasutil.StringParam(body, "object_id")
	if shipID == "" {
		shipID = newShippoID()
	}
	shipDate := saasutil.StringParam(body, "shipment_date")
	if shipDate == "" {
		shipDate = now
	}
	metadata := saasutil.StringParam(body, "metadata")
	customs := saasutil.StringParam(body, "customs_declaration")
	var extra map[string]any
	if ex, ok := body["extra"].(map[string]any); ok {
		extra = ex
	}
	var carrierAccounts []string
	if cas, ok := body["carrier_accounts"].([]any); ok {
		for _, c := range cas {
			if s, ok := c.(string); ok && strings.TrimSpace(s) != "" {
				carrierAccounts = append(carrierAccounts, strings.TrimSpace(s))
			}
		}
	}

	rates := t.generateRates(shipID, addrFrom, addrTo, parcels, owner, now, testMode)
	for _, rt := range rates {
		if err := t.repo.Put(ctx, kindRate, rt.ObjectID, rt); err != nil {
			return Shipment{}, err
		}
	}

	ship := Shipment{
		ObjectID:           shipID,
		ObjectCreated:      now,
		ObjectUpdated:      now,
		ObjectOwner:        owner,
		Status:             "SUCCESS",
		AddressFrom:        addrFrom,
		AddressTo:          addrTo,
		AddressReturn:      addrReturn,
		Parcels:            parcels,
		ShipmentDate:       shipDate,
		Rates:              rates,
		CarrierAccounts:    carrierAccounts,
		CustomsDeclaration: customs,
		Extra:              extra,
		Messages:           []ResponseMessage{},
		Metadata:           metadata,
		Test:               testMode,
	}
	if err := t.repo.Put(ctx, kindShipment, ship.ObjectID, ship); err != nil {
		return Shipment{}, err
	}
	return ship, nil
}

func (t *Twin) resolveAddressLocked(ctx context.Context, raw any, owner, now string, testMode bool) (Address, error) {
	switch v := raw.(type) {
	case string:
		id := strings.TrimSpace(v)
		if id == "" {
			return Address{}, fmt.Errorf("address object_id cannot be empty")
		}
		addr, err := t.getAddressLocked(ctx, id)
		if errors.Is(err, store.ErrNotFound) {
			return Address{}, fmt.Errorf("address %q not found", id)
		}
		return addr, err
	case map[string]any:
		b, err := json.Marshal(v)
		if err != nil {
			return Address{}, err
		}
		var addr Address
		if err := json.Unmarshal(b, &addr); err != nil {
			return Address{}, fmt.Errorf("invalid inline address: %w", err)
		}
		if strings.TrimSpace(addr.Street1) == "" && strings.TrimSpace(addr.Name) == "" {
			return Address{}, fmt.Errorf("inline address requires street1 or name")
		}
		addr = t.normalizeAddress(addr, owner, now, testMode)
		if err := t.repo.Put(ctx, kindAddress, addr.ObjectID, addr); err != nil {
			return Address{}, err
		}
		return addr, nil
	default:
		return Address{}, fmt.Errorf("must be an address object_id string or inline address object")
	}
}

func (t *Twin) resolveParcelsLocked(ctx context.Context, raw any, owner, now string, testMode bool) ([]Parcel, error) {
	var rawList []any
	switch v := raw.(type) {
	case []any:
		rawList = v
	case string, map[string]any:
		rawList = []any{v}
	default:
		return nil, fmt.Errorf("parcels must be an array of parcel IDs or parcel objects")
	}
	if len(rawList) == 0 {
		return nil, fmt.Errorf("at least one parcel is required")
	}
	out := make([]Parcel, 0, len(rawList))
	for _, item := range rawList {
		switch iv := item.(type) {
		case string:
			id := strings.TrimSpace(iv)
			p, err := t.getParcelLocked(ctx, id)
			if errors.Is(err, store.ErrNotFound) {
				return nil, fmt.Errorf("parcel %q not found", id)
			}
			if err != nil {
				return nil, err
			}
			out = append(out, p)
		case map[string]any:
			b, err := json.Marshal(iv)
			if err != nil {
				return nil, err
			}
			var p Parcel
			if err := json.Unmarshal(b, &p); err != nil {
				return nil, fmt.Errorf("invalid inline parcel: %w", err)
			}
			if errMap := validateParcelInput(p); len(errMap) > 0 {
				return nil, fmt.Errorf("invalid inline parcel dimensions or weight")
			}
			p = t.normalizeParcel(p, owner, now, testMode)
			if err := t.repo.Put(ctx, kindParcel, p.ObjectID, p); err != nil {
				return nil, err
			}
			out = append(out, p)
		default:
			return nil, fmt.Errorf("each parcel must be a parcel object_id string or inline parcel object")
		}
	}
	return out, nil
}

func totalWeightLbs(parcels []Parcel) float64 {
	total := 0.0
	for _, p := range parcels {
		w := p.Weight.Float64()
		if w <= 0 {
			w = 1.0
		}
		switch strings.ToLower(strings.TrimSpace(p.MassUnit)) {
		case "oz":
			total += w / 16.0
		case "g":
			total += w / 453.592
		case "kg":
			total += w * 2.20462
		default: // lb
			total += w
		}
	}
	if total < 0.5 {
		total = 0.5
	}
	return total
}

func (t *Twin) generateRates(shipmentID string, from, to Address, parcels []Parcel, owner, now string, testMode bool) []Rate {
	weight := totalWeightLbs(parcels)
	intl := !strings.EqualFold(from.Country, to.Country)
	intlMult := 1.0
	extraDays := 0
	zone := "4"
	if intl {
		intlMult = 2.15
		extraDays = 4
		zone = "I"
	} else if strings.EqualFold(from.State, to.State) && from.State != "" {
		zone = "2"
	}

	type rateTemplate struct {
		provider       string
		carrierAccount string
		token          string
		name           string
		base           float64
		perLb          float64
		days           int
		terms          string
		attrs          []string
	}

	templates := []rateTemplate{
		{
			provider:       "USPS",
			carrierAccount: "ca_simverse_usps",
			token:          "usps_ground_advantage",
			name:           "Ground Advantage",
			base:           4.95,
			perLb:          0.75,
			days:           5,
			terms:          "Delivery in 2 to 5 business days.",
			attrs:          []string{"CHEAPEST"},
		},
		{
			provider:       "USPS",
			carrierAccount: "ca_simverse_usps",
			token:          "usps_priority",
			name:           "Priority Mail",
			base:           8.85,
			perLb:          1.10,
			days:           2,
			terms:          "Delivery within 1, 2, or 3 days based on origin and destination.",
			attrs:          []string{"BESTVALUE"},
		},
		{
			provider:       "USPS",
			carrierAccount: "ca_simverse_usps",
			token:          "usps_priority_express",
			name:           "Priority Mail Express",
			base:           27.95,
			perLb:          1.85,
			days:           1,
			terms:          "Overnight delivery to most US locations.",
			attrs:          []string{},
		},
		{
			provider:       "UPS",
			carrierAccount: "ca_simverse_ups",
			token:          "ups_ground",
			name:           "Ground",
			base:           9.80,
			perLb:          1.20,
			days:           4,
			terms:          "Day-definite delivery in 1 to 5 business days.",
			attrs:          []string{},
		},
		{
			provider:       "UPS",
			carrierAccount: "ca_simverse_ups",
			token:          "ups_second_day_air",
			name:           "2nd Day Air",
			base:           21.40,
			perLb:          1.65,
			days:           2,
			terms:          "Delivery by end of second business day.",
			attrs:          []string{},
		},
		{
			provider:       "UPS",
			carrierAccount: "ca_simverse_ups",
			token:          "ups_next_day_air",
			name:           "Next Day Air",
			base:           41.50,
			perLb:          2.40,
			days:           1,
			terms:          "Next business day delivery by 10:30 AM.",
			attrs:          []string{"FASTEST"},
		},
		{
			provider:       "FedEx",
			carrierAccount: "ca_simverse_fedex",
			token:          "fedex_ground",
			name:           "Ground",
			base:           10.50,
			perLb:          1.15,
			days:           4,
			terms:          "Delivery in 1 to 5 business days.",
			attrs:          []string{},
		},
		{
			provider:       "FedEx",
			carrierAccount: "ca_simverse_fedex",
			token:          "fedex_2_day",
			name:           "2Day",
			base:           23.10,
			perLb:          1.70,
			days:           2,
			terms:          "Delivery in 2 business days by 4:30 PM.",
			attrs:          []string{},
		},
		{
			provider:       "FedEx",
			carrierAccount: "ca_simverse_fedex",
			token:          "fedex_priority_overnight",
			name:           "Priority Overnight",
			base:           44.20,
			perLb:          2.55,
			days:           1,
			terms:          "Next business day delivery by 10:30 AM.",
			attrs:          []string{},
		},
	}

	rates := make([]Rate, 0, len(templates))
	for _, tpl := range templates {
		price := math.Round(((tpl.base+weight*tpl.perLb)*intlMult)*100) / 100
		amt := fmt.Sprintf("%.2f", price)
		provLower := strings.ToLower(tpl.provider)
		rates = append(rates, Rate{
			ObjectID:         newShippoID(),
			ObjectCreated:    now,
			ObjectOwner:      owner,
			Shipment:         shipmentID,
			Attributes:       append([]string(nil), tpl.attrs...),
			Amount:           amt,
			Currency:         "USD",
			AmountLocal:      amt,
			CurrencyLocal:    "USD",
			Provider:         tpl.provider,
			ProviderImage75:  fmt.Sprintf("https://shippo.%s/static/providers/75/%s.png", t.tld, provLower),
			ProviderImage200: fmt.Sprintf("https://shippo.%s/static/providers/200/%s.png", t.tld, provLower),
			ServiceLevel: ServiceLevel{
				Name:          tpl.name,
				Token:         tpl.token,
				ExtendedToken: tpl.token,
			},
			EstimatedDays:  tpl.days + extraDays,
			DurationTerms:  tpl.terms,
			CarrierAccount: tpl.carrierAccount,
			Zone:           zone,
			Test:           testMode,
		})
	}
	return rates
}

func convertRateCurrency(rt Rate, targetCurrency string) Rate {
	factors := map[string]float64{
		"EUR": 0.92,
		"GBP": 0.79,
		"CAD": 1.36,
		"AUD": 1.53,
	}
	factor, ok := factors[targetCurrency]
	if !ok {
		return rt
	}
	base, err := strconv.ParseFloat(rt.Amount, 64)
	if err != nil {
		return rt
	}
	converted := fmt.Sprintf("%.2f", math.Round(base*factor*100)/100)
	rt.Amount = converted
	rt.Currency = targetCurrency
	return rt
}

// ---------- Transactions (Shipping Labels) ----------

func (t *Twin) routeTransactions(w http.ResponseWriter, r *http.Request, segs []string, cred saasutil.Credential) {
	switch len(segs) {
	case 1:
		switch r.Method {
		case http.MethodGet:
			t.handleListTransactions(w, r)
		case http.MethodPost:
			t.handleCreateTransaction(w, r, cred)
		default:
			writeShippoDetailError(w, http.StatusMethodNotAllowed, "Method not allowed.")
		}
	case 2:
		if r.Method != http.MethodGet {
			writeShippoDetailError(w, http.StatusMethodNotAllowed, "Method not allowed.")
			return
		}
		t.handleGetTransaction(w, r, segs[1])
	default:
		writeShippoDetailError(w, http.StatusNotFound, "Not found.")
	}
}

func (t *Twin) handleListTransactions(w http.ResponseWriter, r *http.Request) {
	items, err := t.listTransactionsLocked(r.Context())
	if err != nil {
		writeShippoDetailError(w, http.StatusInternalServerError, "Failed to list transactions.")
		return
	}
	q := r.URL.Query()
	rateFilter := strings.TrimSpace(q.Get("rate"))
	statusFilter := strings.ToUpper(strings.TrimSpace(q.Get("object_status")))
	if statusFilter == "" {
		statusFilter = strings.ToUpper(strings.TrimSpace(q.Get("status")))
	}
	trackFilter := strings.ToUpper(strings.TrimSpace(q.Get("tracking_status")))

	filtered := make([]Transaction, 0, len(items))
	for _, tx := range items {
		if rateFilter != "" && tx.Rate != rateFilter {
			continue
		}
		if statusFilter != "" && strings.ToUpper(tx.Status) != statusFilter {
			continue
		}
		if trackFilter != "" && strings.ToUpper(tx.TrackingStatus) != trackFilter {
			continue
		}
		filtered = append(filtered, tx)
	}
	saasutil.WriteJSON(w, http.StatusOK, paginateShippo(r, filtered, false))
}

func (t *Twin) handleCreateTransaction(w http.ResponseWriter, r *http.Request, cred saasutil.Credential) {
	var body map[string]any
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeShippoDetailError(w, http.StatusBadRequest, "Malformed JSON request body.")
		return
	}

	ctx := r.Context()
	now := store.NowUTC()
	owner := credentialOwner(cred, t.defaultOwner())
	testMode := isTestCredential(cred)

	rateID := saasutil.StringParam(body, "rate")
	shipmentRaw, hasShipment := body["shipment"]

	var chosenRate Rate
	var ship Shipment
	var hasShipObj bool

	switch {
	case rateID != "":
		rt, err := t.getRateLocked(ctx, rateID)
		if errors.Is(err, store.ErrNotFound) {
			saasutil.WriteJSON(w, http.StatusBadRequest, map[string]any{
				"detail": "Rate not found.",
				"rate":   []string{fmt.Sprintf("Rate %q does not exist.", rateID)},
			})
			return
		}
		if err != nil {
			writeShippoDetailError(w, http.StatusInternalServerError, "Failed to look up rate.")
			return
		}
		chosenRate = rt
		if rt.Shipment != "" {
			if s, err := t.getShipmentLocked(ctx, rt.Shipment); err == nil {
				ship = s
				hasShipObj = true
			}
		}
	case hasShipment && shipmentRaw != nil:
		shipMap, ok := shipmentRaw.(map[string]any)
		if !ok {
			saasutil.WriteJSON(w, http.StatusBadRequest, map[string]any{
				"shipment": []string{"Instant transaction requires an inline shipment object."},
			})
			return
		}
		createdShip, err := t.createShipmentFromMapLocked(ctx, shipMap, owner, testMode)
		if err != nil {
			var valErr *validationError
			if errors.As(err, &valErr) {
				saasutil.WriteJSON(w, valErr.status, valErr.body)
				return
			}
			writeShippoDetailError(w, http.StatusBadRequest, err.Error())
			return
		}
		ship = createdShip
		hasShipObj = true

		wantToken := strings.ToLower(saasutil.StringParam(body, "servicelevel_token"))
		wantCarrier := strings.ToLower(saasutil.StringParam(body, "carrier_account"))
		found := false
		for _, rt := range ship.Rates {
			if wantToken != "" && strings.ToLower(rt.ServiceLevel.Token) == wantToken {
				chosenRate = rt
				found = true
				break
			}
		}
		if !found && wantToken != "" {
			saasutil.WriteJSON(w, http.StatusBadRequest, map[string]any{
				"servicelevel_token": []string{fmt.Sprintf("No rate available for servicelevel_token %q.", wantToken)},
			})
			return
		}
		if !found && wantCarrier != "" {
			for _, rt := range ship.Rates {
				if strings.EqualFold(rt.CarrierAccount, wantCarrier) || strings.EqualFold(rt.Provider, wantCarrier) {
					chosenRate = rt
					found = true
					break
				}
			}
		}
		if !found && len(ship.Rates) > 0 {
			chosenRate = ship.Rates[0]
		}
	default:
		saasutil.WriteJSON(w, http.StatusBadRequest, map[string]any{
			"detail": "Either 'rate' object_id or inline 'shipment' is required.",
			"rate":   []string{"This field is required when 'shipment' is not provided."},
		})
		return
	}

	labelFileType := strings.ToUpper(saasutil.StringParam(body, "label_file_type"))
	if labelFileType == "" {
		labelFileType = "PDF"
	}
	metadata := saasutil.StringParam(body, "metadata")

	carrier := normalizeCarrier(chosenRate.Provider)
	if carrier == "" {
		carrier = "usps"
	}
	txID := newShippoID()
	trackingNum := generateTrackingNumber(carrier)
	eta := ""
	if chosenRate.EstimatedDays > 0 {
		eta = time.Now().UTC().AddDate(0, 0, chosenRate.EstimatedDays).Format(time.RFC3339)
	}

	parcelID := ""
	if hasShipObj && len(ship.Parcels) > 0 {
		parcelID = ship.Parcels[0].ObjectID
	}

	tx := Transaction{
		ObjectID:            txID,
		ObjectCreated:       now,
		ObjectUpdated:       now,
		ObjectOwner:         owner,
		ObjectState:         "VALID",
		Status:              "SUCCESS",
		Rate:                chosenRate.ObjectID,
		Carrier:             carrier,
		ServiceLevelToken:   chosenRate.ServiceLevel.Token,
		TrackingNumber:      trackingNum,
		TrackingStatus:      "PRE_TRANSIT",
		TrackingURLProvider: t.trackingURL(carrier, trackingNum),
		ETA:                 eta,
		LabelURL:            t.labelURL(txID, labelFileType),
		LabelFileType:       labelFileType,
		Parcel:              parcelID,
		Shipment:            chosenRate.Shipment,
		Messages:            []ResponseMessage{},
		Metadata:            metadata,
		Test:                testMode,
	}
	if hasShipObj && !strings.EqualFold(ship.AddressFrom.Country, ship.AddressTo.Country) {
		tx.CommercialInvoiceURL = fmt.Sprintf("https://shippo.%s/invoices/%s.pdf", t.tld, txID)
	}

	if err := t.repo.Put(ctx, kindTransaction, tx.ObjectID, tx); err != nil {
		writeShippoDetailError(w, http.StatusInternalServerError, "Failed to persist transaction.")
		return
	}

	// Automatically register tracking record at PRE_TRANSIT.
	var fromLoc, toLoc *TrackingLocation
	if hasShipObj {
		fromLoc = &TrackingLocation{
			City:    ship.AddressFrom.City,
			State:   ship.AddressFrom.State,
			Zip:     ship.AddressFrom.Zip,
			Country: ship.AddressFrom.Country,
		}
		toLoc = &TrackingLocation{
			City:    ship.AddressTo.City,
			State:   ship.AddressTo.State,
			Zip:     ship.AddressTo.Zip,
			Country: ship.AddressTo.Country,
		}
	}
	initStatus := TrackingStatus{
		ObjectID:      newShippoID(),
		ObjectCreated: now,
		ObjectUpdated: now,
		Status:        "PRE_TRANSIT",
		StatusDetails: defaultStatusDetails("PRE_TRANSIT"),
		StatusDate:    now,
		Location:      fromLoc,
	}
	sl := chosenRate.ServiceLevel
	trk := Track{
		Carrier:         carrier,
		TrackingNumber:  trackingNum,
		AddressFrom:     fromLoc,
		AddressTo:       toLoc,
		ETA:             eta,
		OriginalETA:     eta,
		ServiceLevel:    &sl,
		Metadata:        metadata,
		TrackingStatus:  &initStatus,
		TrackingHistory: []TrackingStatus{initStatus},
		Transaction:     tx.ObjectID,
		Test:            testMode,
	}
	if err := t.repo.Put(ctx, kindTrack, trackKey(carrier, trackingNum), trk); err != nil {
		writeShippoDetailError(w, http.StatusInternalServerError, "Failed to register tracking record.")
		return
	}

	t.dispatchWebhookLocked(ctx, "transaction_created", testMode, tx)
	saasutil.WriteJSON(w, http.StatusCreated, tx)
}

func (t *Twin) handleGetTransaction(w http.ResponseWriter, r *http.Request, id string) {
	tx, err := t.getTransactionLocked(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		writeShippoDetailError(w, http.StatusNotFound, "Not found.")
		return
	}
	if err != nil {
		writeShippoDetailError(w, http.StatusInternalServerError, "Failed to retrieve transaction.")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, tx)
}

// ---------- Tracking ----------

func (t *Twin) routeTracks(w http.ResponseWriter, r *http.Request, segs []string, cred saasutil.Credential) {
	switch len(segs) {
	case 1:
		switch r.Method {
		case http.MethodGet:
			t.handleListTracks(w, r)
		case http.MethodPost:
			t.handlePostTrack(w, r, cred)
		default:
			writeShippoDetailError(w, http.StatusMethodNotAllowed, "Method not allowed.")
		}
	case 3:
		carrier := segs[1]
		trackingNumber := segs[2]
		switch r.Method {
		case http.MethodGet:
			t.handleGetTrack(w, r, carrier, trackingNumber)
		case http.MethodPatch:
			t.handlePatchTrack(w, r, carrier, trackingNumber, cred)
		default:
			writeShippoDetailError(w, http.StatusMethodNotAllowed, "Method not allowed.")
		}
	default:
		writeShippoDetailError(w, http.StatusNotFound, "Not found.")
	}
}

func (t *Twin) handleListTracks(w http.ResponseWriter, r *http.Request) {
	items, err := t.listTracksLocked(r.Context())
	if err != nil {
		writeShippoDetailError(w, http.StatusInternalServerError, "Failed to list tracks.")
		return
	}
	q := r.URL.Query()
	carrierFilter := normalizeCarrier(q.Get("carrier"))
	statusFilter := strings.ToUpper(strings.TrimSpace(q.Get("status")))

	filtered := make([]Track, 0, len(items))
	for _, trk := range items {
		if carrierFilter != "" && normalizeCarrier(trk.Carrier) != carrierFilter {
			continue
		}
		if statusFilter != "" && (trk.TrackingStatus == nil || strings.ToUpper(trk.TrackingStatus.Status) != statusFilter) {
			continue
		}
		filtered = append(filtered, trk)
	}
	saasutil.WriteJSON(w, http.StatusOK, paginateShippo(r, filtered, false))
}

type trackMutationRequest struct {
	Carrier        string             `json:"carrier"`
	TrackingNumber string             `json:"tracking_number"`
	Status         string             `json:"status"`
	StatusDetails  string             `json:"status_details"`
	StatusDate     string             `json:"status_date"`
	Substatus      *TrackingSubstatus `json:"substatus"`
	Location       *TrackingLocation  `json:"location"`
	AddressFrom    *TrackingLocation  `json:"address_from"`
	AddressTo      *TrackingLocation  `json:"address_to"`
	ETA            string             `json:"eta"`
	ServiceLevel   *ServiceLevel      `json:"servicelevel"`
	Metadata       string             `json:"metadata"`
}

func (t *Twin) handlePostTrack(w http.ResponseWriter, r *http.Request, cred saasutil.Credential) {
	params, err := saasutil.ParseFormOrJSON(r)
	if err != nil {
		writeShippoDetailError(w, http.StatusBadRequest, "Malformed request body.")
		return
	}
	raw, _ := json.Marshal(params)
	var req trackMutationRequest
	_ = json.Unmarshal(raw, &req)

	carrier := normalizeCarrier(req.Carrier)
	trackingNumber := strings.TrimSpace(req.TrackingNumber)
	if carrier == "" {
		saasutil.WriteJSON(w, http.StatusBadRequest, map[string]any{"carrier": []string{"This field is required."}})
		return
	}
	if trackingNumber == "" {
		saasutil.WriteJSON(w, http.StatusBadRequest, map[string]any{"tracking_number": []string{"This field is required."}})
		return
	}

	status := strings.ToUpper(strings.TrimSpace(req.Status))
	if status != "" && !validTrackingStatuses[status] {
		saasutil.WriteJSON(w, http.StatusBadRequest, map[string]any{
			"status": []string{"Status must be one of UNKNOWN, PRE_TRANSIT, TRANSIT, DELIVERED, RETURNED, FAILURE."},
		})
		return
	}

	ctx := r.Context()
	now := store.NowUTC()
	testMode := isTestCredential(cred)

	trk, getErr := t.getTrackLocked(ctx, carrier, trackingNumber)
	exists := getErr == nil
	if !exists && !errors.Is(getErr, store.ErrNotFound) {
		writeShippoDetailError(w, http.StatusInternalServerError, "Failed to look up track.")
		return
	}

	if !exists {
		if status == "" {
			status = "PRE_TRANSIT"
		}
		trk = Track{
			Carrier:         carrier,
			TrackingNumber:  trackingNumber,
			AddressFrom:     req.AddressFrom,
			AddressTo:       req.AddressTo,
			ETA:             req.ETA,
			OriginalETA:     req.ETA,
			ServiceLevel:    req.ServiceLevel,
			Metadata:        req.Metadata,
			TrackingHistory: []TrackingStatus{},
			Test:            testMode,
		}
	} else {
		if req.Metadata != "" {
			trk.Metadata = req.Metadata
		}
		if req.ETA != "" {
			trk.ETA = req.ETA
		}
		if req.AddressFrom != nil {
			trk.AddressFrom = req.AddressFrom
		}
		if req.AddressTo != nil {
			trk.AddressTo = req.AddressTo
		}
		if req.ServiceLevel != nil {
			trk.ServiceLevel = req.ServiceLevel
		}
	}

	if !exists || status != "" || req.StatusDetails != "" || req.Location != nil {
		if status == "" {
			if trk.TrackingStatus != nil {
				status = trk.TrackingStatus.Status
			} else {
				status = "PRE_TRANSIT"
			}
		}
		details := strings.TrimSpace(req.StatusDetails)
		if details == "" {
			details = defaultStatusDetails(status)
		}
		statusDate := strings.TrimSpace(req.StatusDate)
		if statusDate == "" {
			statusDate = now
		}
		ev := TrackingStatus{
			ObjectID:      newShippoID(),
			ObjectCreated: now,
			ObjectUpdated: now,
			Status:        status,
			Substatus:     req.Substatus,
			StatusDetails: details,
			StatusDate:    statusDate,
			Location:      req.Location,
		}
		trk.TrackingStatus = &ev
		trk.TrackingHistory = append(trk.TrackingHistory, ev)
	}

	if err := t.repo.Put(ctx, kindTrack, trackKey(carrier, trackingNumber), trk); err != nil {
		writeShippoDetailError(w, http.StatusInternalServerError, "Failed to save track.")
		return
	}
	t.syncTransactionTrackingStatusLocked(ctx, carrier, trackingNumber, trk.TrackingStatus.Status, now)
	t.dispatchWebhookLocked(ctx, "track_updated", testMode, trk)
	saasutil.WriteJSON(w, http.StatusOK, trk)
}

func (t *Twin) handleGetTrack(w http.ResponseWriter, r *http.Request, carrier, trackingNumber string) {
	trk, err := t.getTrackLocked(r.Context(), carrier, trackingNumber)
	if errors.Is(err, store.ErrNotFound) {
		writeShippoDetailError(w, http.StatusNotFound, "Not found.")
		return
	}
	if err != nil {
		writeShippoDetailError(w, http.StatusInternalServerError, "Failed to retrieve track.")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, trk)
}

func (t *Twin) handlePatchTrack(w http.ResponseWriter, r *http.Request, carrier, trackingNumber string, cred saasutil.Credential) {
	ctx := r.Context()
	trk, err := t.getTrackLocked(ctx, carrier, trackingNumber)
	if errors.Is(err, store.ErrNotFound) {
		writeShippoDetailError(w, http.StatusNotFound, "Not found.")
		return
	}
	if err != nil {
		writeShippoDetailError(w, http.StatusInternalServerError, "Failed to retrieve track.")
		return
	}

	var req trackMutationRequest
	if err := saasutil.DecodeJSON(r, &req); err != nil {
		writeShippoDetailError(w, http.StatusBadRequest, "Malformed JSON request body.")
		return
	}

	status := strings.ToUpper(strings.TrimSpace(req.Status))
	if status == "" {
		saasutil.WriteJSON(w, http.StatusBadRequest, map[string]any{
			"status": []string{"This field is required."},
		})
		return
	}
	if !validTrackingStatuses[status] {
		saasutil.WriteJSON(w, http.StatusBadRequest, map[string]any{
			"status": []string{"Status must be one of UNKNOWN, PRE_TRANSIT, TRANSIT, DELIVERED, RETURNED, FAILURE."},
		})
		return
	}

	now := store.NowUTC()
	details := strings.TrimSpace(req.StatusDetails)
	if details == "" {
		details = defaultStatusDetails(status)
	}
	statusDate := strings.TrimSpace(req.StatusDate)
	if statusDate == "" {
		statusDate = now
	}
	loc := req.Location
	if loc == nil && status == "DELIVERED" {
		loc = trk.AddressTo
	}

	ev := TrackingStatus{
		ObjectID:      newShippoID(),
		ObjectCreated: now,
		ObjectUpdated: now,
		Status:        status,
		Substatus:     req.Substatus,
		StatusDetails: details,
		StatusDate:    statusDate,
		Location:      loc,
	}
	trk.TrackingStatus = &ev
	trk.TrackingHistory = append(trk.TrackingHistory, ev)
	if req.ETA != "" {
		trk.ETA = req.ETA
	}
	if req.Metadata != "" {
		trk.Metadata = req.Metadata
	}

	if err := t.repo.Put(ctx, kindTrack, trackKey(trk.Carrier, trk.TrackingNumber), trk); err != nil {
		writeShippoDetailError(w, http.StatusInternalServerError, "Failed to update track.")
		return
	}
	t.syncTransactionTrackingStatusLocked(ctx, trk.Carrier, trk.TrackingNumber, status, now)
	t.dispatchWebhookLocked(ctx, "track_updated", isTestCredential(cred), trk)
	saasutil.WriteJSON(w, http.StatusOK, trk)
}

func (t *Twin) syncTransactionTrackingStatusLocked(ctx context.Context, carrier, trackingNumber, status, now string) {
	txs, err := t.listTransactionsLocked(ctx)
	if err != nil {
		return
	}
	normCarrier := normalizeCarrier(carrier)
	for _, tx := range txs {
		if normalizeCarrier(tx.Carrier) == normCarrier && tx.TrackingNumber == trackingNumber {
			tx.TrackingStatus = status
			tx.ObjectUpdated = now
			_ = t.repo.Put(ctx, kindTransaction, tx.ObjectID, tx)
		}
	}
}

func normalizeCarrier(carrier string) string {
	return strings.ToLower(strings.TrimSpace(carrier))
}

func trackKey(carrier, trackingNumber string) string {
	return normalizeCarrier(carrier) + "|" + strings.TrimSpace(trackingNumber)
}

func defaultStatusDetails(status string) string {
	switch status {
	case "PRE_TRANSIT":
		return "Shipping label created, carrier awaiting item."
	case "TRANSIT":
		return "Package is in transit to destination facility."
	case "DELIVERED":
		return "Your shipment has been delivered."
	case "RETURNED":
		return "Package is being returned to sender."
	case "FAILURE":
		return "Carrier encountered a delivery exception."
	default:
		return "Tracking status is currently unknown."
	}
}

func generateTrackingNumber(carrier string) string {
	switch normalizeCarrier(carrier) {
	case "usps":
		return "9400111899" + randomDigits(12)
	case "ups":
		return "1Z999AA1" + randomDigits(10)
	case "fedex":
		return "7946" + randomDigits(8)
	default:
		return "SIM" + strings.ToUpper(saasutil.RandomID("", 6))
	}
}

func randomDigits(n int) string {
	var b strings.Builder
	b.Grow(n)
	ten := big.NewInt(10)
	for i := 0; i < n; i++ {
		num, err := rand.Int(rand.Reader, ten)
		if err != nil {
			b.WriteByte('0')
		} else {
			b.WriteByte(byte('0' + num.Int64()))
		}
	}
	return b.String()
}

// ---------- Webhooks ----------

func (t *Twin) routeWebhooks(w http.ResponseWriter, r *http.Request, segs []string, cred saasutil.Credential) {
	switch len(segs) {
	case 1:
		switch r.Method {
		case http.MethodGet:
			t.handleListWebhooks(w, r)
		case http.MethodPost:
			t.handleCreateWebhook(w, r, cred)
		default:
			writeShippoDetailError(w, http.StatusMethodNotAllowed, "Method not allowed.")
		}
	case 2:
		id := segs[1]
		switch r.Method {
		case http.MethodGet:
			t.handleGetWebhook(w, r, id)
		case http.MethodPut, http.MethodPatch:
			t.handleUpdateWebhook(w, r, id)
		case http.MethodDelete:
			t.handleDeleteWebhook(w, r, id)
		default:
			writeShippoDetailError(w, http.StatusMethodNotAllowed, "Method not allowed.")
		}
	default:
		writeShippoDetailError(w, http.StatusNotFound, "Not found.")
	}
}

func (t *Twin) handleListWebhooks(w http.ResponseWriter, r *http.Request) {
	items, err := t.listWebhooksLocked(r.Context())
	if err != nil {
		writeShippoDetailError(w, http.StatusInternalServerError, "Failed to list webhooks.")
		return
	}
	q := r.URL.Query()
	eventFilter := strings.TrimSpace(q.Get("event"))
	activeFilter := strings.TrimSpace(q.Get("active"))

	filtered := make([]Webhook, 0, len(items))
	for _, wh := range items {
		if eventFilter != "" && wh.Event != eventFilter {
			continue
		}
		if activeFilter != "" {
			wantActive := strings.EqualFold(activeFilter, "true") || activeFilter == "1"
			if wh.Active != wantActive {
				continue
			}
		}
		filtered = append(filtered, wh)
	}
	saasutil.WriteJSON(w, http.StatusOK, paginateShippo(r, filtered, true))
}

func (t *Twin) handleCreateWebhook(w http.ResponseWriter, r *http.Request, cred saasutil.Credential) {
	var body struct {
		URL    string `json:"url"`
		Event  string `json:"event"`
		IsTest *bool  `json:"is_test"`
		Active *bool  `json:"active"`
		Secret string `json:"secret"`
	}
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeShippoDetailError(w, http.StatusBadRequest, "Malformed JSON request body.")
		return
	}
	errs := make(map[string][]string)
	if strings.TrimSpace(body.URL) == "" {
		errs["url"] = []string{"This field is required."}
	}
	ev := strings.TrimSpace(body.Event)
	if ev == "" {
		errs["event"] = []string{"This field is required."}
	} else if !validWebhookEvents[ev] {
		errs["event"] = []string{"Invalid event type."}
	}
	if len(errs) > 0 {
		saasutil.WriteJSON(w, http.StatusBadRequest, errs)
		return
	}

	isTest := isTestCredential(cred)
	if body.IsTest != nil {
		isTest = *body.IsTest
	}
	active := true
	if body.Active != nil {
		active = *body.Active
	}
	now := store.NowUTC()
	wh := Webhook{
		ID:            newShippoID(),
		URL:           strings.TrimSpace(body.URL),
		Event:         ev,
		IsTest:        isTest,
		Active:        active,
		Secret:        strings.TrimSpace(body.Secret),
		ObjectCreated: now,
		ObjectUpdated: now,
		ObjectOwner:   credentialOwner(cred, t.defaultOwner()),
	}
	if err := t.repo.Put(r.Context(), kindWebhook, wh.ID, wh); err != nil {
		writeShippoDetailError(w, http.StatusInternalServerError, "Failed to persist webhook.")
		return
	}
	saasutil.WriteJSON(w, http.StatusCreated, wh)
}

func (t *Twin) handleGetWebhook(w http.ResponseWriter, r *http.Request, id string) {
	wh, err := t.getWebhookLocked(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		writeShippoDetailError(w, http.StatusNotFound, "Not found.")
		return
	}
	if err != nil {
		writeShippoDetailError(w, http.StatusInternalServerError, "Failed to retrieve webhook.")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, wh)
}

func (t *Twin) handleUpdateWebhook(w http.ResponseWriter, r *http.Request, id string) {
	ctx := r.Context()
	wh, err := t.getWebhookLocked(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		writeShippoDetailError(w, http.StatusNotFound, "Not found.")
		return
	}
	if err != nil {
		writeShippoDetailError(w, http.StatusInternalServerError, "Failed to retrieve webhook.")
		return
	}

	var body struct {
		URL    *string `json:"url"`
		Event  *string `json:"event"`
		IsTest *bool   `json:"is_test"`
		Active *bool   `json:"active"`
		Secret *string `json:"secret"`
	}
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeShippoDetailError(w, http.StatusBadRequest, "Malformed JSON request body.")
		return
	}
	if body.URL != nil {
		u := strings.TrimSpace(*body.URL)
		if u == "" {
			saasutil.WriteJSON(w, http.StatusBadRequest, map[string]any{"url": []string{"URL cannot be empty."}})
			return
		}
		wh.URL = u
	}
	if body.Event != nil {
		ev := strings.TrimSpace(*body.Event)
		if !validWebhookEvents[ev] {
			saasutil.WriteJSON(w, http.StatusBadRequest, map[string]any{"event": []string{"Invalid event type."}})
			return
		}
		wh.Event = ev
	}
	if body.IsTest != nil {
		wh.IsTest = *body.IsTest
	}
	if body.Active != nil {
		wh.Active = *body.Active
	}
	if body.Secret != nil {
		wh.Secret = strings.TrimSpace(*body.Secret)
	}
	wh.ObjectUpdated = store.NowUTC()

	if err := t.repo.Put(ctx, kindWebhook, wh.ID, wh); err != nil {
		writeShippoDetailError(w, http.StatusInternalServerError, "Failed to update webhook.")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, wh)
}

func (t *Twin) handleDeleteWebhook(w http.ResponseWriter, r *http.Request, id string) {
	deleted, err := t.repo.Delete(r.Context(), kindWebhook, id)
	if err != nil {
		writeShippoDetailError(w, http.StatusInternalServerError, "Failed to delete webhook.")
		return
	}
	if !deleted {
		writeShippoDetailError(w, http.StatusNotFound, "Not found.")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
