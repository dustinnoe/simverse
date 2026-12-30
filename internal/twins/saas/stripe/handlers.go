package stripe

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/dustinnoe/simverse/internal/twins/saas/saasutil"
)

// ============================================================================
// 1. Customers (/v1/customers)
// ============================================================================

func (t *Twin) routeCustomers(w http.ResponseWriter, r *http.Request, tail []string, meta reqMeta) {
	if len(tail) == 0 {
		switch r.Method {
		case http.MethodGet:
			t.listCustomers(w, r)
		case http.MethodPost:
			t.createCustomer(w, r, meta)
		default:
			writeStripeError(w, http.StatusMethodNotAllowed, "invalid_request_error", "Method not allowed.", "", "")
		}
		return
	}
	if len(tail) == 1 {
		id := tail[0]
		switch r.Method {
		case http.MethodGet:
			t.getCustomer(w, r, id)
		case http.MethodPost:
			t.updateCustomer(w, r, id, meta)
		case http.MethodDelete:
			t.deleteCustomer(w, r, id, meta)
		default:
			writeStripeError(w, http.StatusMethodNotAllowed, "invalid_request_error", "Method not allowed.", "", "")
		}
		return
	}
	writeStripeError(w, http.StatusNotFound, "invalid_request_error", fmt.Sprintf("Unrecognized request URL (%s: %s).", r.Method, r.URL.Path), "", "")
}

func (t *Twin) listCustomers(w http.ResponseWriter, r *http.Request) {
	items, err := loadAll(r.Context(), t.repo, kindCustomer,
		func(v Customer) string { return v.ID },
		func(v Customer) int64 { return v.Created },
	)
	if err != nil {
		writeStripeError(w, http.StatusInternalServerError, "api_error", "Failed to list customers.", "", "")
		return
	}

	q := r.URL.Query()
	emailFilter := strings.ToLower(strings.TrimSpace(q.Get("email")))
	cf := parseCreatedFilter(q)

	filtered := make([]stripeItem[Customer], 0, len(items))
	for _, it := range items {
		if emailFilter != "" && strings.ToLower(it.val.Email) != emailFilter {
			continue
		}
		if !cf.matches(it.val.Created) {
			continue
		}
		filtered = append(filtered, it)
	}

	page, hasMore, apiErr := paginateCursor(r, filtered)
	if apiErr != nil {
		writeStripeError(w, http.StatusBadRequest, apiErr.Type, apiErr.Message, apiErr.Code, apiErr.Param)
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, ListResponse{
		Object:  "list",
		Data:    page,
		HasMore: hasMore,
		URL:     "/v1/customers",
	})
}

func (t *Twin) createCustomer(w http.ResponseWriter, r *http.Request, meta reqMeta) {
	params, _, err := parseStripeBody(r)
	if err != nil {
		writeStripeError(w, http.StatusBadRequest, "invalid_request_error", "Invalid request body: "+err.Error(), "", "")
		return
	}

	bal, _, err := int64Param(params, "balance")
	if err != nil {
		writeStripeError(w, http.StatusBadRequest, "invalid_request_error", "Invalid integer for balance.", "", "balance")
		return
	}

	c := Customer{
		ID:            saasutil.RandomID("cus_", 8),
		Object:        "customer",
		Address:       parseAddressParam(params, "address"),
		Balance:       bal,
		Created:       time.Now().Unix(),
		Currency:      strings.ToLower(strParam(params, "currency")),
		DefaultSource: strParam(params, "source"),
		Description:   strParam(params, "description"),
		Email:         strParam(params, "email"),
		InvoicePrefix: strParam(params, "invoice_prefix"),
		Livemode:      false,
		Metadata:      mergeMetadata(nil, params),
		Name:          strParam(params, "name"),
		Phone:         strParam(params, "phone"),
		Shipping:      parseShippingParam(params, "shipping"),
	}
	if c.InvoicePrefix == "" {
		c.InvoicePrefix = strings.ToUpper(saasutil.RandomID("", 4))
	}
	if invSet := mapParam(params, "invoice_settings"); invSet != nil {
		c.InvoiceSettings.DefaultPaymentMethod = strParam(invSet, "default_payment_method")
	}
	if pm := strParam(params, "payment_method"); pm != "" && c.InvoiceSettings.DefaultPaymentMethod == "" {
		c.InvoiceSettings.DefaultPaymentMethod = pm
	}

	if err := t.repo.Put(r.Context(), kindCustomer, c.ID, c); err != nil {
		writeStripeError(w, http.StatusInternalServerError, "api_error", "Failed to save customer.", "", "")
		return
	}
	t.emitEvent(r.Context(), "customer.created", c, nil, meta)
	saasutil.WriteJSON(w, http.StatusOK, c)
}

func (t *Twin) getCustomer(w http.ResponseWriter, r *http.Request, id string) {
	var c Customer
	if err := t.repo.Get(r.Context(), kindCustomer, id, &c); err != nil {
		if isNotFound(err) {
			writeStripeError(w, http.StatusNotFound, "invalid_request_error", fmt.Sprintf("No such customer: '%s'", id), "resource_missing", "id")
			return
		}
		writeStripeError(w, http.StatusInternalServerError, "api_error", "Failed to retrieve customer.", "", "")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, c)
}

func (t *Twin) updateCustomer(w http.ResponseWriter, r *http.Request, id string, meta reqMeta) {
	var c Customer
	if err := t.repo.Get(r.Context(), kindCustomer, id, &c); err != nil {
		if isNotFound(err) {
			writeStripeError(w, http.StatusNotFound, "invalid_request_error", fmt.Sprintf("No such customer: '%s'", id), "resource_missing", "id")
			return
		}
		writeStripeError(w, http.StatusInternalServerError, "api_error", "Failed to retrieve customer.", "", "")
		return
	}

	params, _, err := parseStripeBody(r)
	if err != nil {
		writeStripeError(w, http.StatusBadRequest, "invalid_request_error", "Invalid request body: "+err.Error(), "", "")
		return
	}

	prev := map[string]any{}
	if hasParam(params, "email") {
		prev["email"] = c.Email
		c.Email = strParam(params, "email")
	}
	if hasParam(params, "name") {
		prev["name"] = c.Name
		c.Name = strParam(params, "name")
	}
	if hasParam(params, "phone") {
		prev["phone"] = c.Phone
		c.Phone = strParam(params, "phone")
	}
	if hasParam(params, "description") {
		prev["description"] = c.Description
		c.Description = strParam(params, "description")
	}
	if hasParam(params, "balance") {
		bal, _, err := int64Param(params, "balance")
		if err != nil {
			writeStripeError(w, http.StatusBadRequest, "invalid_request_error", "Invalid integer for balance.", "", "balance")
			return
		}
		prev["balance"] = c.Balance
		c.Balance = bal
	}
	if hasParam(params, "default_source") {
		c.DefaultSource = strParam(params, "default_source")
	}
	if hasParam(params, "address") {
		c.Address = parseAddressParam(params, "address")
	}
	if hasParam(params, "shipping") {
		c.Shipping = parseShippingParam(params, "shipping")
	}
	if invSet := mapParam(params, "invoice_settings"); invSet != nil {
		if hasParam(invSet, "default_payment_method") {
			c.InvoiceSettings.DefaultPaymentMethod = strParam(invSet, "default_payment_method")
		}
	}
	if hasParam(params, "metadata") {
		c.Metadata = mergeMetadata(c.Metadata, params)
	}

	if err := t.repo.Put(r.Context(), kindCustomer, c.ID, c); err != nil {
		writeStripeError(w, http.StatusInternalServerError, "api_error", "Failed to update customer.", "", "")
		return
	}
	t.emitEvent(r.Context(), "customer.updated", c, prev, meta)
	saasutil.WriteJSON(w, http.StatusOK, c)
}

func (t *Twin) deleteCustomer(w http.ResponseWriter, r *http.Request, id string, meta reqMeta) {
	var c Customer
	if err := t.repo.Get(r.Context(), kindCustomer, id, &c); err != nil {
		if isNotFound(err) {
			writeStripeError(w, http.StatusNotFound, "invalid_request_error", fmt.Sprintf("No such customer: '%s'", id), "resource_missing", "id")
			return
		}
		writeStripeError(w, http.StatusInternalServerError, "api_error", "Failed to retrieve customer.", "", "")
		return
	}
	if _, err := t.repo.Delete(r.Context(), kindCustomer, id); err != nil {
		writeStripeError(w, http.StatusInternalServerError, "api_error", "Failed to delete customer.", "", "")
		return
	}
	t.emitEvent(r.Context(), "customer.deleted", c, nil, meta)
	saasutil.WriteJSON(w, http.StatusOK, DeleteResponse{
		ID:      id,
		Object:  "customer",
		Deleted: true,
	})
}

// ============================================================================
// 2. Products (/v1/products) & Prices (/v1/prices)
// ============================================================================

func (t *Twin) routeProducts(w http.ResponseWriter, r *http.Request, tail []string, meta reqMeta) {
	if len(tail) == 0 {
		switch r.Method {
		case http.MethodGet:
			t.listProducts(w, r)
		case http.MethodPost:
			t.createProduct(w, r, meta)
		default:
			writeStripeError(w, http.StatusMethodNotAllowed, "invalid_request_error", "Method not allowed.", "", "")
		}
		return
	}
	if len(tail) == 1 {
		id := tail[0]
		switch r.Method {
		case http.MethodGet:
			t.getProduct(w, r, id)
		case http.MethodPost:
			t.updateProduct(w, r, id, meta)
		case http.MethodDelete:
			t.deleteProduct(w, r, id, meta)
		default:
			writeStripeError(w, http.StatusMethodNotAllowed, "invalid_request_error", "Method not allowed.", "", "")
		}
		return
	}
	writeStripeError(w, http.StatusNotFound, "invalid_request_error", fmt.Sprintf("Unrecognized request URL (%s: %s).", r.Method, r.URL.Path), "", "")
}

func (t *Twin) listProducts(w http.ResponseWriter, r *http.Request) {
	items, err := loadAll(r.Context(), t.repo, kindProduct,
		func(v Product) string { return v.ID },
		func(v Product) int64 { return v.Created },
	)
	if err != nil {
		writeStripeError(w, http.StatusInternalServerError, "api_error", "Failed to list products.", "", "")
		return
	}

	q := r.URL.Query()
	activeRaw := strings.ToLower(strings.TrimSpace(q.Get("active")))
	idsFilter := queryStringSlice(q, "ids")
	idSet := map[string]bool{}
	for _, id := range idsFilter {
		idSet[id] = true
	}
	cf := parseCreatedFilter(q)

	filtered := make([]stripeItem[Product], 0, len(items))
	for _, it := range items {
		if activeRaw == "true" && !it.val.Active {
			continue
		}
		if activeRaw == "false" && it.val.Active {
			continue
		}
		if len(idSet) > 0 && !idSet[it.val.ID] {
			continue
		}
		if !cf.matches(it.val.Created) {
			continue
		}
		filtered = append(filtered, it)
	}

	page, hasMore, apiErr := paginateCursor(r, filtered)
	if apiErr != nil {
		writeStripeError(w, http.StatusBadRequest, apiErr.Type, apiErr.Message, apiErr.Code, apiErr.Param)
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, ListResponse{
		Object:  "list",
		Data:    page,
		HasMore: hasMore,
		URL:     "/v1/products",
	})
}

func (t *Twin) createProduct(w http.ResponseWriter, r *http.Request, meta reqMeta) {
	params, _, err := parseStripeBody(r)
	if err != nil {
		writeStripeError(w, http.StatusBadRequest, "invalid_request_error", "Invalid request body: "+err.Error(), "", "")
		return
	}
	name := strParam(params, "name")
	if name == "" {
		writeStripeError(w, http.StatusBadRequest, "invalid_request_error", "Missing required param: name.", "parameter_missing", "name")
		return
	}
	id := strParam(params, "id")
	if id == "" {
		id = saasutil.RandomID("prod_", 8)
	} else {
		var existing Product
		if err := t.repo.Get(r.Context(), kindProduct, id, &existing); err == nil {
			writeStripeError(w, http.StatusBadRequest, "invalid_request_error", fmt.Sprintf("Product already exists: '%s'", id), "resource_already_exists", "id")
			return
		}
	}

	active, _ := boolParam(params, "active", true)
	now := time.Now().Unix()
	images := stringSliceParam(params, "images")
	if images == nil {
		images = []string{}
	}
	prodType := strParam(params, "type")
	if prodType == "" {
		prodType = "service"
	}

	p := Product{
		ID:                  id,
		Object:              "product",
		Active:              active,
		Created:             now,
		DefaultPrice:        strParam(params, "default_price"),
		Description:         strParam(params, "description"),
		Images:              images,
		Livemode:            false,
		Metadata:            mergeMetadata(nil, params),
		Name:                name,
		StatementDescriptor: strParam(params, "statement_descriptor"),
		Type:                prodType,
		UnitLabel:           strParam(params, "unit_label"),
		Updated:             now,
		URL:                 strParam(params, "url"),
	}

	// Support inline default_price_data per Stripe API.
	if dpd := mapParam(params, "default_price_data"); dpd != nil {
		cur := strings.ToLower(strParam(dpd, "currency"))
		if cur != "" {
			amt, _, _ := int64Param(dpd, "unit_amount")
			pr := Price{
				ID:            saasutil.RandomID("price_", 8),
				Object:        "price",
				Active:        true,
				BillingScheme: "per_unit",
				Created:       now,
				Currency:      cur,
				Livemode:      false,
				Metadata:      map[string]string{},
				Product:       p.ID,
				Type:          "one_time",
				UnitAmount:    amt,
			}
			if rec := parseRecurring(mapParam(dpd, "recurring")); rec != nil {
				pr.Recurring = rec
				pr.Type = "recurring"
			}
			_ = t.repo.Put(r.Context(), kindPrice, pr.ID, pr)
			p.DefaultPrice = pr.ID
		}
	}

	if err := t.repo.Put(r.Context(), kindProduct, p.ID, p); err != nil {
		writeStripeError(w, http.StatusInternalServerError, "api_error", "Failed to save product.", "", "")
		return
	}
	t.emitEvent(r.Context(), "product.created", p, nil, meta)
	saasutil.WriteJSON(w, http.StatusOK, p)
}

func (t *Twin) getProduct(w http.ResponseWriter, r *http.Request, id string) {
	var p Product
	if err := t.repo.Get(r.Context(), kindProduct, id, &p); err != nil {
		if isNotFound(err) {
			writeStripeError(w, http.StatusNotFound, "invalid_request_error", fmt.Sprintf("No such product: '%s'", id), "resource_missing", "id")
			return
		}
		writeStripeError(w, http.StatusInternalServerError, "api_error", "Failed to retrieve product.", "", "")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, p)
}

func (t *Twin) updateProduct(w http.ResponseWriter, r *http.Request, id string, meta reqMeta) {
	var p Product
	if err := t.repo.Get(r.Context(), kindProduct, id, &p); err != nil {
		if isNotFound(err) {
			writeStripeError(w, http.StatusNotFound, "invalid_request_error", fmt.Sprintf("No such product: '%s'", id), "resource_missing", "id")
			return
		}
		writeStripeError(w, http.StatusInternalServerError, "api_error", "Failed to retrieve product.", "", "")
		return
	}

	params, _, err := parseStripeBody(r)
	if err != nil {
		writeStripeError(w, http.StatusBadRequest, "invalid_request_error", "Invalid request body: "+err.Error(), "", "")
		return
	}

	prev := map[string]any{}
	if hasParam(params, "name") {
		prev["name"] = p.Name
		p.Name = strParam(params, "name")
	}
	if hasParam(params, "description") {
		prev["description"] = p.Description
		p.Description = strParam(params, "description")
	}
	if hasParam(params, "active") {
		if v, ok := boolParam(params, "active", p.Active); ok {
			prev["active"] = p.Active
			p.Active = v
		}
	}
	if hasParam(params, "default_price") {
		p.DefaultPrice = strParam(params, "default_price")
	}
	if hasParam(params, "images") {
		imgs := stringSliceParam(params, "images")
		if imgs == nil {
			imgs = []string{}
		}
		p.Images = imgs
	}
	if hasParam(params, "statement_descriptor") {
		p.StatementDescriptor = strParam(params, "statement_descriptor")
	}
	if hasParam(params, "unit_label") {
		p.UnitLabel = strParam(params, "unit_label")
	}
	if hasParam(params, "url") {
		p.URL = strParam(params, "url")
	}
	if hasParam(params, "metadata") {
		p.Metadata = mergeMetadata(p.Metadata, params)
	}
	p.Updated = time.Now().Unix()

	if err := t.repo.Put(r.Context(), kindProduct, p.ID, p); err != nil {
		writeStripeError(w, http.StatusInternalServerError, "api_error", "Failed to update product.", "", "")
		return
	}
	t.emitEvent(r.Context(), "product.updated", p, prev, meta)
	saasutil.WriteJSON(w, http.StatusOK, p)
}

func (t *Twin) deleteProduct(w http.ResponseWriter, r *http.Request, id string, meta reqMeta) {
	var p Product
	if err := t.repo.Get(r.Context(), kindProduct, id, &p); err != nil {
		if isNotFound(err) {
			writeStripeError(w, http.StatusNotFound, "invalid_request_error", fmt.Sprintf("No such product: '%s'", id), "resource_missing", "id")
			return
		}
		writeStripeError(w, http.StatusInternalServerError, "api_error", "Failed to retrieve product.", "", "")
		return
	}
	_, _ = t.repo.Delete(r.Context(), kindProduct, id)
	t.emitEvent(r.Context(), "product.deleted", p, nil, meta)
	saasutil.WriteJSON(w, http.StatusOK, DeleteResponse{
		ID:      id,
		Object:  "product",
		Deleted: true,
	})
}

func (t *Twin) routePrices(w http.ResponseWriter, r *http.Request, tail []string, meta reqMeta) {
	if len(tail) == 0 {
		switch r.Method {
		case http.MethodGet:
			t.listPrices(w, r)
		case http.MethodPost:
			t.createPrice(w, r, meta)
		default:
			writeStripeError(w, http.StatusMethodNotAllowed, "invalid_request_error", "Method not allowed.", "", "")
		}
		return
	}
	if len(tail) == 1 {
		id := tail[0]
		switch r.Method {
		case http.MethodGet:
			t.getPrice(w, r, id)
		case http.MethodPost:
			t.updatePrice(w, r, id, meta)
		default:
			writeStripeError(w, http.StatusMethodNotAllowed, "invalid_request_error", "Method not allowed.", "", "")
		}
		return
	}
	writeStripeError(w, http.StatusNotFound, "invalid_request_error", fmt.Sprintf("Unrecognized request URL (%s: %s).", r.Method, r.URL.Path), "", "")
}

func (t *Twin) listPrices(w http.ResponseWriter, r *http.Request) {
	items, err := loadAll(r.Context(), t.repo, kindPrice,
		func(v Price) string { return v.ID },
		func(v Price) int64 { return v.Created },
	)
	if err != nil {
		writeStripeError(w, http.StatusInternalServerError, "api_error", "Failed to list prices.", "", "")
		return
	}

	q := r.URL.Query()
	activeRaw := strings.ToLower(strings.TrimSpace(q.Get("active")))
	currencyFilter := strings.ToLower(strings.TrimSpace(q.Get("currency")))
	productFilter := strings.TrimSpace(q.Get("product"))
	typeFilter := strings.TrimSpace(q.Get("type"))
	lookupKeys := queryStringSlice(q, "lookup_keys")
	lookupSet := map[string]bool{}
	for _, lk := range lookupKeys {
		lookupSet[lk] = true
	}
	cf := parseCreatedFilter(q)

	filtered := make([]stripeItem[Price], 0, len(items))
	for _, it := range items {
		if activeRaw == "true" && !it.val.Active {
			continue
		}
		if activeRaw == "false" && it.val.Active {
			continue
		}
		if currencyFilter != "" && strings.ToLower(it.val.Currency) != currencyFilter {
			continue
		}
		if productFilter != "" && it.val.Product != productFilter {
			continue
		}
		if typeFilter != "" && it.val.Type != typeFilter {
			continue
		}
		if len(lookupSet) > 0 && !lookupSet[it.val.LookupKey] {
			continue
		}
		if !cf.matches(it.val.Created) {
			continue
		}
		filtered = append(filtered, it)
	}

	page, hasMore, apiErr := paginateCursor(r, filtered)
	if apiErr != nil {
		writeStripeError(w, http.StatusBadRequest, apiErr.Type, apiErr.Message, apiErr.Code, apiErr.Param)
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, ListResponse{
		Object:  "list",
		Data:    page,
		HasMore: hasMore,
		URL:     "/v1/prices",
	})
}

func parseRecurring(m map[string]any) *Recurring {
	if len(m) == 0 {
		return nil
	}
	interval := strings.ToLower(strParam(m, "interval"))
	if interval == "" {
		return nil
	}
	count, hasCount, _ := int64Param(m, "interval_count")
	if !hasCount || count <= 0 {
		count = 1
	}
	usageType := strParam(m, "usage_type")
	if usageType == "" {
		usageType = "licensed"
	}
	return &Recurring{
		Interval:      interval,
		IntervalCount: count,
		UsageType:     usageType,
	}
}

func (t *Twin) createPrice(w http.ResponseWriter, r *http.Request, meta reqMeta) {
	params, _, err := parseStripeBody(r)
	if err != nil {
		writeStripeError(w, http.StatusBadRequest, "invalid_request_error", "Invalid request body: "+err.Error(), "", "")
		return
	}

	currency := strings.ToLower(strParam(params, "currency"))
	if currency == "" {
		writeStripeError(w, http.StatusBadRequest, "invalid_request_error", "Missing required param: currency.", "parameter_missing", "currency")
		return
	}

	now := time.Now().Unix()
	productID := strParam(params, "product")
	if productID == "" {
		if pd := mapParam(params, "product_data"); pd != nil {
			prodName := strParam(pd, "name")
			if prodName == "" {
				writeStripeError(w, http.StatusBadRequest, "invalid_request_error", "Missing required param: product_data[name].", "parameter_missing", "product_data[name]")
				return
			}
			active, _ := boolParam(pd, "active", true)
			prodID := strParam(pd, "id")
			if prodID == "" {
				prodID = saasutil.RandomID("prod_", 8)
			}
			prod := Product{
				ID:       prodID,
				Object:   "product",
				Active:   active,
				Created:  now,
				Updated:  now,
				Images:   []string{},
				Livemode: false,
				Metadata: mergeMetadata(nil, pd),
				Name:     prodName,
				Type:     "service",
			}
			_ = t.repo.Put(r.Context(), kindProduct, prod.ID, prod)
			t.emitEvent(r.Context(), "product.created", prod, nil, meta)
			productID = prod.ID
		}
	} else {
		var prod Product
		if err := t.repo.Get(r.Context(), kindProduct, productID, &prod); err != nil {
			if isNotFound(err) {
				writeStripeError(w, http.StatusBadRequest, "invalid_request_error", fmt.Sprintf("No such product: '%s'", productID), "resource_missing", "product")
				return
			}
			writeStripeError(w, http.StatusInternalServerError, "api_error", "Failed to verify product.", "", "")
			return
		}
	}
	if productID == "" {
		writeStripeError(w, http.StatusBadRequest, "invalid_request_error", "Missing required param: product.", "parameter_missing", "product")
		return
	}

	unitAmount, _, err := int64Param(params, "unit_amount")
	if err != nil || unitAmount < 0 {
		writeStripeError(w, http.StatusBadRequest, "invalid_request_error", "Invalid unit_amount.", "", "unit_amount")
		return
	}

	active, _ := boolParam(params, "active", true)
	billingScheme := strParam(params, "billing_scheme")
	if billingScheme == "" {
		billingScheme = "per_unit"
	}

	rec := parseRecurring(mapParam(params, "recurring"))
	priceType := "one_time"
	if rec != nil {
		priceType = "recurring"
	}

	pr := Price{
		ID:            saasutil.RandomID("price_", 8),
		Object:        "price",
		Active:        active,
		BillingScheme: billingScheme,
		Created:       now,
		Currency:      currency,
		Livemode:      false,
		LookupKey:     strParam(params, "lookup_key"),
		Metadata:      mergeMetadata(nil, params),
		Nickname:      strParam(params, "nickname"),
		Product:       productID,
		Recurring:     rec,
		Type:          priceType,
		UnitAmount:    unitAmount,
	}

	if err := t.repo.Put(r.Context(), kindPrice, pr.ID, pr); err != nil {
		writeStripeError(w, http.StatusInternalServerError, "api_error", "Failed to save price.", "", "")
		return
	}
	t.emitEvent(r.Context(), "price.created", pr, nil, meta)
	saasutil.WriteJSON(w, http.StatusOK, pr)
}

func (t *Twin) getPrice(w http.ResponseWriter, r *http.Request, id string) {
	var pr Price
	if err := t.repo.Get(r.Context(), kindPrice, id, &pr); err != nil {
		if isNotFound(err) {
			writeStripeError(w, http.StatusNotFound, "invalid_request_error", fmt.Sprintf("No such price: '%s'", id), "resource_missing", "id")
			return
		}
		writeStripeError(w, http.StatusInternalServerError, "api_error", "Failed to retrieve price.", "", "")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, pr)
}

func (t *Twin) updatePrice(w http.ResponseWriter, r *http.Request, id string, meta reqMeta) {
	var pr Price
	if err := t.repo.Get(r.Context(), kindPrice, id, &pr); err != nil {
		if isNotFound(err) {
			writeStripeError(w, http.StatusNotFound, "invalid_request_error", fmt.Sprintf("No such price: '%s'", id), "resource_missing", "id")
			return
		}
		writeStripeError(w, http.StatusInternalServerError, "api_error", "Failed to retrieve price.", "", "")
		return
	}

	params, _, err := parseStripeBody(r)
	if err != nil {
		writeStripeError(w, http.StatusBadRequest, "invalid_request_error", "Invalid request body: "+err.Error(), "", "")
		return
	}

	if hasParam(params, "active") {
		if v, ok := boolParam(params, "active", pr.Active); ok {
			pr.Active = v
		}
	}
	if hasParam(params, "nickname") {
		pr.Nickname = strParam(params, "nickname")
	}
	if hasParam(params, "lookup_key") {
		pr.LookupKey = strParam(params, "lookup_key")
	}
	if hasParam(params, "metadata") {
		pr.Metadata = mergeMetadata(pr.Metadata, params)
	}

	if err := t.repo.Put(r.Context(), kindPrice, pr.ID, pr); err != nil {
		writeStripeError(w, http.StatusInternalServerError, "api_error", "Failed to update price.", "", "")
		return
	}
	t.emitEvent(r.Context(), "price.updated", pr, nil, meta)
	saasutil.WriteJSON(w, http.StatusOK, pr)
}

// ============================================================================
// 3. PaymentIntents (/v1/payment_intents) & Charges (/v1/charges)
// ============================================================================

func (t *Twin) routePaymentIntents(w http.ResponseWriter, r *http.Request, tail []string, meta reqMeta) {
	if len(tail) == 0 {
		switch r.Method {
		case http.MethodGet:
			t.listPaymentIntents(w, r)
		case http.MethodPost:
			t.createPaymentIntent(w, r, meta)
		default:
			writeStripeError(w, http.StatusMethodNotAllowed, "invalid_request_error", "Method not allowed.", "", "")
		}
		return
	}
	id := tail[0]
	if len(tail) == 1 {
		switch r.Method {
		case http.MethodGet:
			t.getPaymentIntent(w, r, id)
		case http.MethodPost:
			t.updatePaymentIntent(w, r, id, meta)
		default:
			writeStripeError(w, http.StatusMethodNotAllowed, "invalid_request_error", "Method not allowed.", "", "")
		}
		return
	}
	if len(tail) == 2 && r.Method == http.MethodPost {
		switch tail[1] {
		case "confirm":
			t.confirmPaymentIntent(w, r, id, meta)
		case "capture":
			t.capturePaymentIntent(w, r, id, meta)
		case "cancel":
			t.cancelPaymentIntent(w, r, id, meta)
		default:
			writeStripeError(w, http.StatusNotFound, "invalid_request_error", fmt.Sprintf("Unrecognized request URL (%s: %s).", r.Method, r.URL.Path), "", "")
		}
		return
	}
	writeStripeError(w, http.StatusNotFound, "invalid_request_error", fmt.Sprintf("Unrecognized request URL (%s: %s).", r.Method, r.URL.Path), "", "")
}

func (t *Twin) listPaymentIntents(w http.ResponseWriter, r *http.Request) {
	items, err := loadAll(r.Context(), t.repo, kindPaymentIntent,
		func(v PaymentIntent) string { return v.ID },
		func(v PaymentIntent) int64 { return v.Created },
	)
	if err != nil {
		writeStripeError(w, http.StatusInternalServerError, "api_error", "Failed to list payment intents.", "", "")
		return
	}

	q := r.URL.Query()
	customerFilter := strings.TrimSpace(q.Get("customer"))
	cf := parseCreatedFilter(q)

	filtered := make([]stripeItem[PaymentIntent], 0, len(items))
	for _, it := range items {
		if customerFilter != "" && it.val.Customer != customerFilter {
			continue
		}
		if !cf.matches(it.val.Created) {
			continue
		}
		filtered = append(filtered, it)
	}

	page, hasMore, apiErr := paginateCursor(r, filtered)
	if apiErr != nil {
		writeStripeError(w, http.StatusBadRequest, apiErr.Type, apiErr.Message, apiErr.Code, apiErr.Param)
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, ListResponse{
		Object:  "list",
		Data:    page,
		HasMore: hasMore,
		URL:     "/v1/payment_intents",
	})
}

func (t *Twin) createPaymentIntent(w http.ResponseWriter, r *http.Request, meta reqMeta) {
	params, _, err := parseStripeBody(r)
	if err != nil {
		writeStripeError(w, http.StatusBadRequest, "invalid_request_error", "Invalid request body: "+err.Error(), "", "")
		return
	}

	amount, hasAmt, err := int64Param(params, "amount")
	if err != nil || !hasAmt || amount <= 0 {
		writeStripeError(w, http.StatusBadRequest, "invalid_request_error", "Missing or invalid required param: amount (must be positive integer).", "parameter_invalid_integer", "amount")
		return
	}
	currency := strings.ToLower(strParam(params, "currency"))
	if currency == "" {
		writeStripeError(w, http.StatusBadRequest, "invalid_request_error", "Missing required param: currency.", "parameter_missing", "currency")
		return
	}

	captureMethod := strParam(params, "capture_method")
	if captureMethod == "" {
		captureMethod = "automatic"
	}
	if captureMethod != "automatic" && captureMethod != "manual" && captureMethod != "automatic_async" {
		writeStripeError(w, http.StatusBadRequest, "invalid_request_error", "Invalid capture_method.", "", "capture_method")
		return
	}

	confirmationMethod := strParam(params, "confirmation_method")
	if confirmationMethod == "" {
		confirmationMethod = "automatic"
	}

	pmTypes := stringSliceParam(params, "payment_method_types")
	if len(pmTypes) == 0 {
		pmTypes = []string{"card"}
	}

	id := saasutil.RandomID("pi_", 10)
	pm := strParam(params, "payment_method")
	confirmNow, _ := boolParam(params, "confirm", false)

	status := "requires_payment_method"
	if pm != "" {
		status = "requires_confirmation"
	}

	pi := PaymentIntent{
		ID:                  id,
		Object:              "payment_intent",
		Amount:              amount,
		CaptureMethod:       captureMethod,
		ClientSecret:        id + "_secret_" + saasutil.RandomID("", 10),
		ConfirmationMethod:  confirmationMethod,
		Created:             time.Now().Unix(),
		Currency:            currency,
		Customer:            strParam(params, "customer"),
		Description:         strParam(params, "description"),
		Livemode:            false,
		Metadata:            mergeMetadata(nil, params),
		PaymentMethod:       pm,
		PaymentMethodTypes:  pmTypes,
		ReceiptEmail:        strParam(params, "receipt_email"),
		SetupFutureUsage:    strParam(params, "setup_future_usage"),
		StatementDescriptor: strParam(params, "statement_descriptor"),
		Status:              status,
	}

	if err := t.repo.Put(r.Context(), kindPaymentIntent, pi.ID, pi); err != nil {
		writeStripeError(w, http.StatusInternalServerError, "api_error", "Failed to save payment intent.", "", "")
		return
	}
	t.emitEvent(r.Context(), "payment_intent.created", pi, nil, meta)

	if confirmNow {
		if ok := t.executeConfirmPaymentIntent(w, r.Context(), &pi, meta); !ok {
			return
		}
	}

	saasutil.WriteJSON(w, http.StatusOK, pi)
}

func (t *Twin) executeConfirmPaymentIntent(w http.ResponseWriter, ctx context.Context, pi *PaymentIntent, meta reqMeta) bool {
	if pi.PaymentMethod == "" {
		pi.PaymentMethod = "pm_card_visa"
	}
	if pi.PaymentMethod == "pm_card_chargeDeclined" {
		pi.Status = "requires_payment_method"
		_ = t.repo.Put(ctx, kindPaymentIntent, pi.ID, *pi)
		t.emitEvent(ctx, "payment_intent.payment_failed", *pi, nil, meta)
		writeStripeError(w, http.StatusPaymentRequired, "card_error", "Your card was declined.", "card_declined", "")
		return false
	}

	captured := pi.CaptureMethod != "manual"
	ch := t.createChargeForPI(ctx, *pi, captured, meta)
	pi.LatestCharge = ch.ID

	if captured {
		pi.Status = "succeeded"
		pi.AmountReceived = pi.Amount
		pi.AmountCapturable = 0
		_ = t.repo.Put(ctx, kindPaymentIntent, pi.ID, *pi)
		t.emitEvent(ctx, "payment_intent.succeeded", *pi, nil, meta)
	} else {
		pi.Status = "requires_capture"
		pi.AmountCapturable = pi.Amount
		pi.AmountReceived = 0
		_ = t.repo.Put(ctx, kindPaymentIntent, pi.ID, *pi)
		t.emitEvent(ctx, "payment_intent.amount_capturable_updated", *pi, nil, meta)
	}
	return true
}

func (t *Twin) createChargeForPI(ctx context.Context, pi PaymentIntent, captured bool, meta reqMeta) Charge {
	amountCaptured := int64(0)
	if captured {
		amountCaptured = pi.Amount
	}
	ch := Charge{
		ID:             saasutil.RandomID("ch_", 10),
		Object:         "charge",
		Amount:         pi.Amount,
		AmountCaptured: amountCaptured,
		Captured:       captured,
		Created:        time.Now().Unix(),
		Currency:       pi.Currency,
		Customer:       pi.Customer,
		Description:    pi.Description,
		Livemode:       false,
		Metadata:       copyStringMap(pi.Metadata),
		Paid:           true,
		PaymentIntent:  pi.ID,
		PaymentMethod:  pi.PaymentMethod,
		ReceiptEmail:   pi.ReceiptEmail,
		Status:         "succeeded",
	}
	_ = t.repo.Put(ctx, kindCharge, ch.ID, ch)
	t.emitEvent(ctx, "charge.succeeded", ch, nil, meta)

	if pi.PaymentMethod == "pm_card_createDispute" {
		t.createDisputeForCharge(ctx, &ch, "fraudulent", meta)
	}
	return ch
}

func (t *Twin) createDisputeForCharge(ctx context.Context, ch *Charge, reason string, meta reqMeta) Dispute {
	ch.Disputed = true
	_ = t.repo.Put(ctx, kindCharge, ch.ID, *ch)
	dp := Dispute{
		ID:            saasutil.RandomID("dp_", 10),
		Object:        "dispute",
		Amount:        ch.Amount,
		Charge:        ch.ID,
		Created:       time.Now().Unix(),
		Currency:      ch.Currency,
		IsChargeable:  true,
		Livemode:      false,
		Metadata:      map[string]string{},
		PaymentIntent: ch.PaymentIntent,
		Reason:        reason,
		Status:        "needs_response",
	}
	_ = t.repo.Put(ctx, kindDispute, dp.ID, dp)
	t.emitEvent(ctx, "charge.dispute.created", dp, nil, meta)
	return dp
}

func (t *Twin) getPaymentIntent(w http.ResponseWriter, r *http.Request, id string) {
	var pi PaymentIntent
	if err := t.repo.Get(r.Context(), kindPaymentIntent, id, &pi); err != nil {
		if isNotFound(err) {
			writeStripeError(w, http.StatusNotFound, "invalid_request_error", fmt.Sprintf("No such payment_intent: '%s'", id), "resource_missing", "id")
			return
		}
		writeStripeError(w, http.StatusInternalServerError, "api_error", "Failed to retrieve payment intent.", "", "")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, pi)
}

func (t *Twin) updatePaymentIntent(w http.ResponseWriter, r *http.Request, id string, meta reqMeta) {
	var pi PaymentIntent
	if err := t.repo.Get(r.Context(), kindPaymentIntent, id, &pi); err != nil {
		if isNotFound(err) {
			writeStripeError(w, http.StatusNotFound, "invalid_request_error", fmt.Sprintf("No such payment_intent: '%s'", id), "resource_missing", "id")
			return
		}
		writeStripeError(w, http.StatusInternalServerError, "api_error", "Failed to retrieve payment intent.", "", "")
		return
	}

	params, _, err := parseStripeBody(r)
	if err != nil {
		writeStripeError(w, http.StatusBadRequest, "invalid_request_error", "Invalid request body: "+err.Error(), "", "")
		return
	}

	if (pi.Status == "succeeded" || pi.Status == "canceled") && (hasParam(params, "amount") || hasParam(params, "currency")) {
		writeStripeError(w, http.StatusBadRequest, "invalid_request_error", fmt.Sprintf("You cannot update amount or currency on a PaymentIntent with status '%s'.", pi.Status), "payment_intent_unexpected_state", "")
		return
	}

	if hasParam(params, "amount") {
		amt, _, err := int64Param(params, "amount")
		if err != nil || amt <= 0 {
			writeStripeError(w, http.StatusBadRequest, "invalid_request_error", "Invalid amount.", "", "amount")
			return
		}
		pi.Amount = amt
	}
	if hasParam(params, "currency") {
		pi.Currency = strings.ToLower(strParam(params, "currency"))
	}
	if hasParam(params, "customer") {
		pi.Customer = strParam(params, "customer")
	}
	if hasParam(params, "description") {
		pi.Description = strParam(params, "description")
	}
	if hasParam(params, "receipt_email") {
		pi.ReceiptEmail = strParam(params, "receipt_email")
	}
	if hasParam(params, "statement_descriptor") {
		pi.StatementDescriptor = strParam(params, "statement_descriptor")
	}
	if hasParam(params, "payment_method") {
		pi.PaymentMethod = strParam(params, "payment_method")
		if pi.PaymentMethod != "" && pi.Status == "requires_payment_method" {
			pi.Status = "requires_confirmation"
		}
	}
	if hasParam(params, "metadata") {
		pi.Metadata = mergeMetadata(pi.Metadata, params)
	}

	if err := t.repo.Put(r.Context(), kindPaymentIntent, pi.ID, pi); err != nil {
		writeStripeError(w, http.StatusInternalServerError, "api_error", "Failed to update payment intent.", "", "")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, pi)
}

func (t *Twin) confirmPaymentIntent(w http.ResponseWriter, r *http.Request, id string, meta reqMeta) {
	var pi PaymentIntent
	if err := t.repo.Get(r.Context(), kindPaymentIntent, id, &pi); err != nil {
		if isNotFound(err) {
			writeStripeError(w, http.StatusNotFound, "invalid_request_error", fmt.Sprintf("No such payment_intent: '%s'", id), "resource_missing", "id")
			return
		}
		writeStripeError(w, http.StatusInternalServerError, "api_error", "Failed to retrieve payment intent.", "", "")
		return
	}
	if pi.Status == "succeeded" || pi.Status == "canceled" || pi.Status == "requires_capture" {
		writeStripeError(w, http.StatusBadRequest, "invalid_request_error", fmt.Sprintf("You cannot confirm this PaymentIntent because it has already been processed (status: %s).", pi.Status), "payment_intent_unexpected_state", "")
		return
	}

	params, _, err := parseStripeBody(r)
	if err != nil {
		writeStripeError(w, http.StatusBadRequest, "invalid_request_error", "Invalid request body: "+err.Error(), "", "")
		return
	}
	if pm := strParam(params, "payment_method"); pm != "" {
		pi.PaymentMethod = pm
	}
	if re := strParam(params, "receipt_email"); re != "" {
		pi.ReceiptEmail = re
	}

	if ok := t.executeConfirmPaymentIntent(w, r.Context(), &pi, meta); !ok {
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, pi)
}

func (t *Twin) capturePaymentIntent(w http.ResponseWriter, r *http.Request, id string, meta reqMeta) {
	var pi PaymentIntent
	if err := t.repo.Get(r.Context(), kindPaymentIntent, id, &pi); err != nil {
		if isNotFound(err) {
			writeStripeError(w, http.StatusNotFound, "invalid_request_error", fmt.Sprintf("No such payment_intent: '%s'", id), "resource_missing", "id")
			return
		}
		writeStripeError(w, http.StatusInternalServerError, "api_error", "Failed to retrieve payment intent.", "", "")
		return
	}
	if pi.Status != "requires_capture" {
		writeStripeError(w, http.StatusBadRequest, "invalid_request_error", fmt.Sprintf("This PaymentIntent cannot be captured because its status is '%s'.", pi.Status), "payment_intent_unexpected_state", "")
		return
	}

	params, _, err := parseStripeBody(r)
	if err != nil {
		writeStripeError(w, http.StatusBadRequest, "invalid_request_error", "Invalid request body: "+err.Error(), "", "")
		return
	}
	captureAmt := pi.AmountCapturable
	if amt, has, err := int64Param(params, "amount_to_capture"); has {
		if err != nil || amt <= 0 || amt > pi.AmountCapturable {
			writeStripeError(w, http.StatusBadRequest, "invalid_request_error", "amount_to_capture must be positive and cannot exceed amount_capturable.", "", "amount_to_capture")
			return
		}
		captureAmt = amt
	}

	pi.Status = "succeeded"
	pi.AmountReceived = captureAmt
	pi.AmountCapturable = 0
	if err := t.repo.Put(r.Context(), kindPaymentIntent, pi.ID, pi); err != nil {
		writeStripeError(w, http.StatusInternalServerError, "api_error", "Failed to update payment intent.", "", "")
		return
	}

	if pi.LatestCharge != "" {
		var ch Charge
		if err := t.repo.Get(r.Context(), kindCharge, pi.LatestCharge, &ch); err == nil {
			ch.Captured = true
			ch.AmountCaptured = captureAmt
			_ = t.repo.Put(r.Context(), kindCharge, ch.ID, ch)
			t.emitEvent(r.Context(), "charge.captured", ch, nil, meta)
		}
	}
	t.emitEvent(r.Context(), "payment_intent.succeeded", pi, nil, meta)
	saasutil.WriteJSON(w, http.StatusOK, pi)
}

func (t *Twin) cancelPaymentIntent(w http.ResponseWriter, r *http.Request, id string, meta reqMeta) {
	var pi PaymentIntent
	if err := t.repo.Get(r.Context(), kindPaymentIntent, id, &pi); err != nil {
		if isNotFound(err) {
			writeStripeError(w, http.StatusNotFound, "invalid_request_error", fmt.Sprintf("No such payment_intent: '%s'", id), "resource_missing", "id")
			return
		}
		writeStripeError(w, http.StatusInternalServerError, "api_error", "Failed to retrieve payment intent.", "", "")
		return
	}
	if pi.Status == "succeeded" || pi.Status == "canceled" {
		writeStripeError(w, http.StatusBadRequest, "invalid_request_error", fmt.Sprintf("You cannot cancel this PaymentIntent because it has status '%s'.", pi.Status), "payment_intent_unexpected_state", "")
		return
	}

	params, _, err := parseStripeBody(r)
	if err != nil {
		writeStripeError(w, http.StatusBadRequest, "invalid_request_error", "Invalid request body: "+err.Error(), "", "")
		return
	}
	now := time.Now().Unix()
	pi.Status = "canceled"
	pi.CanceledAt = &now
	pi.AmountCapturable = 0
	if reason := strParam(params, "cancellation_reason"); reason != "" {
		pi.CancellationReason = reason
	}

	if err := t.repo.Put(r.Context(), kindPaymentIntent, pi.ID, pi); err != nil {
		writeStripeError(w, http.StatusInternalServerError, "api_error", "Failed to cancel payment intent.", "", "")
		return
	}
	t.emitEvent(r.Context(), "payment_intent.canceled", pi, nil, meta)
	saasutil.WriteJSON(w, http.StatusOK, pi)
}

func (t *Twin) routeCharges(w http.ResponseWriter, r *http.Request, tail []string, meta reqMeta) {
	if len(tail) == 0 {
		switch r.Method {
		case http.MethodGet:
			t.listCharges(w, r)
		case http.MethodPost:
			t.createCharge(w, r, meta)
		default:
			writeStripeError(w, http.StatusMethodNotAllowed, "invalid_request_error", "Method not allowed.", "", "")
		}
		return
	}
	id := tail[0]
	if len(tail) == 1 {
		switch r.Method {
		case http.MethodGet:
			t.getCharge(w, r, id)
		case http.MethodPost:
			t.updateCharge(w, r, id, meta)
		default:
			writeStripeError(w, http.StatusMethodNotAllowed, "invalid_request_error", "Method not allowed.", "", "")
		}
		return
	}
	if len(tail) == 2 && tail[1] == "capture" && r.Method == http.MethodPost {
		t.captureCharge(w, r, id, meta)
		return
	}
	writeStripeError(w, http.StatusNotFound, "invalid_request_error", fmt.Sprintf("Unrecognized request URL (%s: %s).", r.Method, r.URL.Path), "", "")
}

func (t *Twin) listCharges(w http.ResponseWriter, r *http.Request) {
	items, err := loadAll(r.Context(), t.repo, kindCharge,
		func(v Charge) string { return v.ID },
		func(v Charge) int64 { return v.Created },
	)
	if err != nil {
		writeStripeError(w, http.StatusInternalServerError, "api_error", "Failed to list charges.", "", "")
		return
	}

	q := r.URL.Query()
	customerFilter := strings.TrimSpace(q.Get("customer"))
	piFilter := strings.TrimSpace(q.Get("payment_intent"))
	cf := parseCreatedFilter(q)

	filtered := make([]stripeItem[Charge], 0, len(items))
	for _, it := range items {
		if customerFilter != "" && it.val.Customer != customerFilter {
			continue
		}
		if piFilter != "" && it.val.PaymentIntent != piFilter {
			continue
		}
		if !cf.matches(it.val.Created) {
			continue
		}
		filtered = append(filtered, it)
	}

	page, hasMore, apiErr := paginateCursor(r, filtered)
	if apiErr != nil {
		writeStripeError(w, http.StatusBadRequest, apiErr.Type, apiErr.Message, apiErr.Code, apiErr.Param)
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, ListResponse{
		Object:  "list",
		Data:    page,
		HasMore: hasMore,
		URL:     "/v1/charges",
	})
}

func (t *Twin) createCharge(w http.ResponseWriter, r *http.Request, meta reqMeta) {
	params, _, err := parseStripeBody(r)
	if err != nil {
		writeStripeError(w, http.StatusBadRequest, "invalid_request_error", "Invalid request body: "+err.Error(), "", "")
		return
	}

	amount, hasAmt, err := int64Param(params, "amount")
	if err != nil || !hasAmt || amount <= 0 {
		writeStripeError(w, http.StatusBadRequest, "invalid_request_error", "Missing or invalid required param: amount.", "parameter_invalid_integer", "amount")
		return
	}
	currency := strings.ToLower(strParam(params, "currency"))
	if currency == "" {
		writeStripeError(w, http.StatusBadRequest, "invalid_request_error", "Missing required param: currency.", "parameter_missing", "currency")
		return
	}
	source := strParam(params, "source")
	if source == "" {
		source = "tok_visa"
	}
	if source == "tok_chargeDeclined" {
		writeStripeError(w, http.StatusPaymentRequired, "card_error", "Your card was declined.", "card_declined", "source")
		return
	}

	captured, _ := boolParam(params, "capture", true)
	amountCaptured := int64(0)
	if captured {
		amountCaptured = amount
	}

	ch := Charge{
		ID:             saasutil.RandomID("ch_", 10),
		Object:         "charge",
		Amount:         amount,
		AmountCaptured: amountCaptured,
		Captured:       captured,
		Created:        time.Now().Unix(),
		Currency:       currency,
		Customer:       strParam(params, "customer"),
		Description:    strParam(params, "description"),
		Livemode:       false,
		Metadata:       mergeMetadata(nil, params),
		Paid:           true,
		PaymentMethod:  source,
		ReceiptEmail:   strParam(params, "receipt_email"),
		Status:         "succeeded",
	}

	if err := t.repo.Put(r.Context(), kindCharge, ch.ID, ch); err != nil {
		writeStripeError(w, http.StatusInternalServerError, "api_error", "Failed to save charge.", "", "")
		return
	}
	t.emitEvent(r.Context(), "charge.succeeded", ch, nil, meta)

	if source == "tok_createDispute" {
		t.createDisputeForCharge(r.Context(), &ch, "fraudulent", meta)
	}
	saasutil.WriteJSON(w, http.StatusOK, ch)
}

func (t *Twin) getCharge(w http.ResponseWriter, r *http.Request, id string) {
	var ch Charge
	if err := t.repo.Get(r.Context(), kindCharge, id, &ch); err != nil {
		if isNotFound(err) {
			writeStripeError(w, http.StatusNotFound, "invalid_request_error", fmt.Sprintf("No such charge: '%s'", id), "resource_missing", "id")
			return
		}
		writeStripeError(w, http.StatusInternalServerError, "api_error", "Failed to retrieve charge.", "", "")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, ch)
}

func (t *Twin) updateCharge(w http.ResponseWriter, r *http.Request, id string, meta reqMeta) {
	var ch Charge
	if err := t.repo.Get(r.Context(), kindCharge, id, &ch); err != nil {
		if isNotFound(err) {
			writeStripeError(w, http.StatusNotFound, "invalid_request_error", fmt.Sprintf("No such charge: '%s'", id), "resource_missing", "id")
			return
		}
		writeStripeError(w, http.StatusInternalServerError, "api_error", "Failed to retrieve charge.", "", "")
		return
	}
	params, _, err := parseStripeBody(r)
	if err != nil {
		writeStripeError(w, http.StatusBadRequest, "invalid_request_error", "Invalid request body: "+err.Error(), "", "")
		return
	}
	if hasParam(params, "description") {
		ch.Description = strParam(params, "description")
	}
	if hasParam(params, "receipt_email") {
		ch.ReceiptEmail = strParam(params, "receipt_email")
	}
	if hasParam(params, "metadata") {
		ch.Metadata = mergeMetadata(ch.Metadata, params)
	}
	if err := t.repo.Put(r.Context(), kindCharge, ch.ID, ch); err != nil {
		writeStripeError(w, http.StatusInternalServerError, "api_error", "Failed to update charge.", "", "")
		return
	}
	t.emitEvent(r.Context(), "charge.updated", ch, nil, meta)
	saasutil.WriteJSON(w, http.StatusOK, ch)
}

func (t *Twin) captureCharge(w http.ResponseWriter, r *http.Request, id string, meta reqMeta) {
	var ch Charge
	if err := t.repo.Get(r.Context(), kindCharge, id, &ch); err != nil {
		if isNotFound(err) {
			writeStripeError(w, http.StatusNotFound, "invalid_request_error", fmt.Sprintf("No such charge: '%s'", id), "resource_missing", "id")
			return
		}
		writeStripeError(w, http.StatusInternalServerError, "api_error", "Failed to retrieve charge.", "", "")
		return
	}
	if ch.Captured {
		writeStripeError(w, http.StatusBadRequest, "invalid_request_error", fmt.Sprintf("Charge %s has already been captured.", id), "charge_already_captured", "")
		return
	}
	params, _, _ := parseStripeBody(r)
	amt := ch.Amount
	if v, has, err := int64Param(params, "amount"); has {
		if err != nil || v <= 0 || v > ch.Amount {
			writeStripeError(w, http.StatusBadRequest, "invalid_request_error", "Invalid capture amount.", "", "amount")
			return
		}
		amt = v
	}
	ch.Captured = true
	ch.AmountCaptured = amt
	_ = t.repo.Put(r.Context(), kindCharge, ch.ID, ch)
	t.emitEvent(r.Context(), "charge.captured", ch, nil, meta)
	saasutil.WriteJSON(w, http.StatusOK, ch)
}

// ============================================================================
// 4. Refunds (/v1/refunds) & Disputes (/v1/disputes)
// ============================================================================

func (t *Twin) routeRefunds(w http.ResponseWriter, r *http.Request, tail []string, meta reqMeta) {
	if len(tail) == 0 {
		switch r.Method {
		case http.MethodGet:
			t.listRefunds(w, r)
		case http.MethodPost:
			t.createRefund(w, r, meta)
		default:
			writeStripeError(w, http.StatusMethodNotAllowed, "invalid_request_error", "Method not allowed.", "", "")
		}
		return
	}
	if len(tail) == 1 && r.Method == http.MethodGet {
		t.getRefund(w, r, tail[0])
		return
	}
	writeStripeError(w, http.StatusNotFound, "invalid_request_error", fmt.Sprintf("Unrecognized request URL (%s: %s).", r.Method, r.URL.Path), "", "")
}

func (t *Twin) listRefunds(w http.ResponseWriter, r *http.Request) {
	items, err := loadAll(r.Context(), t.repo, kindRefund,
		func(v Refund) string { return v.ID },
		func(v Refund) int64 { return v.Created },
	)
	if err != nil {
		writeStripeError(w, http.StatusInternalServerError, "api_error", "Failed to list refunds.", "", "")
		return
	}

	q := r.URL.Query()
	chargeFilter := strings.TrimSpace(q.Get("charge"))
	piFilter := strings.TrimSpace(q.Get("payment_intent"))
	cf := parseCreatedFilter(q)

	filtered := make([]stripeItem[Refund], 0, len(items))
	for _, it := range items {
		if chargeFilter != "" && it.val.Charge != chargeFilter {
			continue
		}
		if piFilter != "" && it.val.PaymentIntent != piFilter {
			continue
		}
		if !cf.matches(it.val.Created) {
			continue
		}
		filtered = append(filtered, it)
	}

	page, hasMore, apiErr := paginateCursor(r, filtered)
	if apiErr != nil {
		writeStripeError(w, http.StatusBadRequest, apiErr.Type, apiErr.Message, apiErr.Code, apiErr.Param)
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, ListResponse{
		Object:  "list",
		Data:    page,
		HasMore: hasMore,
		URL:     "/v1/refunds",
	})
}

func (t *Twin) createRefund(w http.ResponseWriter, r *http.Request, meta reqMeta) {
	params, _, err := parseStripeBody(r)
	if err != nil {
		writeStripeError(w, http.StatusBadRequest, "invalid_request_error", "Invalid request body: "+err.Error(), "", "")
		return
	}

	chargeID := strParam(params, "charge")
	piID := strParam(params, "payment_intent")
	if chargeID == "" && piID == "" {
		writeStripeError(w, http.StatusBadRequest, "invalid_request_error", "One of the following params should be provided for this request: charge or payment_intent.", "parameter_missing", "charge")
		return
	}

	if chargeID == "" && piID != "" {
		var pi PaymentIntent
		if err := t.repo.Get(r.Context(), kindPaymentIntent, piID, &pi); err != nil {
			if isNotFound(err) {
				writeStripeError(w, http.StatusNotFound, "invalid_request_error", fmt.Sprintf("No such payment_intent: '%s'", piID), "resource_missing", "payment_intent")
				return
			}
			writeStripeError(w, http.StatusInternalServerError, "api_error", "Failed to retrieve payment intent.", "", "")
			return
		}
		if pi.LatestCharge == "" {
			writeStripeError(w, http.StatusBadRequest, "invalid_request_error", fmt.Sprintf("This PaymentIntent (%s) does not have a successful charge to refund.", piID), "charge_not_found", "payment_intent")
			return
		}
		chargeID = pi.LatestCharge
	}

	var ch Charge
	if err := t.repo.Get(r.Context(), kindCharge, chargeID, &ch); err != nil {
		if isNotFound(err) {
			writeStripeError(w, http.StatusNotFound, "invalid_request_error", fmt.Sprintf("No such charge: '%s'", chargeID), "resource_missing", "charge")
			return
		}
		writeStripeError(w, http.StatusInternalServerError, "api_error", "Failed to retrieve charge.", "", "")
		return
	}

	refundable := ch.Amount - ch.AmountRefunded
	if refundable <= 0 {
		writeStripeError(w, http.StatusBadRequest, "invalid_request_error", fmt.Sprintf("Charge %s has already been refunded.", ch.ID), "charge_already_refunded", "charge")
		return
	}

	refundAmt := refundable
	if amt, has, err := int64Param(params, "amount"); has {
		if err != nil || amt <= 0 {
			writeStripeError(w, http.StatusBadRequest, "invalid_request_error", "Invalid refund amount.", "", "amount")
			return
		}
		if amt > refundable {
			writeStripeError(w, http.StatusBadRequest, "invalid_request_error", fmt.Sprintf("Refund amount (%d) is greater than unrefunded amount on charge (%d).", amt, refundable), "amount_too_large", "amount")
			return
		}
		refundAmt = amt
	}

	ch.AmountRefunded += refundAmt
	ch.Refunded = ch.AmountRefunded >= ch.Amount
	if err := t.repo.Put(r.Context(), kindCharge, ch.ID, ch); err != nil {
		writeStripeError(w, http.StatusInternalServerError, "api_error", "Failed to update charge.", "", "")
		return
	}

	rf := Refund{
		ID:            saasutil.RandomID("re_", 10),
		Object:        "refund",
		Amount:        refundAmt,
		Charge:        ch.ID,
		Created:       time.Now().Unix(),
		Currency:      ch.Currency,
		Metadata:      mergeMetadata(nil, params),
		PaymentIntent: ch.PaymentIntent,
		Reason:        strParam(params, "reason"),
		Status:        "succeeded",
	}
	if err := t.repo.Put(r.Context(), kindRefund, rf.ID, rf); err != nil {
		writeStripeError(w, http.StatusInternalServerError, "api_error", "Failed to save refund.", "", "")
		return
	}
	t.emitEvent(r.Context(), "refund.created", rf, nil, meta)
	t.emitEvent(r.Context(), "charge.refunded", ch, nil, meta)
	saasutil.WriteJSON(w, http.StatusOK, rf)
}

func (t *Twin) getRefund(w http.ResponseWriter, r *http.Request, id string) {
	var rf Refund
	if err := t.repo.Get(r.Context(), kindRefund, id, &rf); err != nil {
		if isNotFound(err) {
			writeStripeError(w, http.StatusNotFound, "invalid_request_error", fmt.Sprintf("No such refund: '%s'", id), "resource_missing", "id")
			return
		}
		writeStripeError(w, http.StatusInternalServerError, "api_error", "Failed to retrieve refund.", "", "")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, rf)
}

func (t *Twin) routeDisputes(w http.ResponseWriter, r *http.Request, tail []string, meta reqMeta) {
	if len(tail) == 0 && r.Method == http.MethodGet {
		t.listDisputes(w, r)
		return
	}
	if len(tail) == 1 {
		switch r.Method {
		case http.MethodGet:
			t.getDispute(w, r, tail[0])
		case http.MethodPost:
			t.updateDispute(w, r, tail[0], meta)
		default:
			writeStripeError(w, http.StatusMethodNotAllowed, "invalid_request_error", "Method not allowed.", "", "")
		}
		return
	}
	if len(tail) == 2 && tail[1] == "close" && r.Method == http.MethodPost {
		t.closeDispute(w, r, tail[0], meta)
		return
	}
	writeStripeError(w, http.StatusNotFound, "invalid_request_error", fmt.Sprintf("Unrecognized request URL (%s: %s).", r.Method, r.URL.Path), "", "")
}

func (t *Twin) listDisputes(w http.ResponseWriter, r *http.Request) {
	items, err := loadAll(r.Context(), t.repo, kindDispute,
		func(v Dispute) string { return v.ID },
		func(v Dispute) int64 { return v.Created },
	)
	if err != nil {
		writeStripeError(w, http.StatusInternalServerError, "api_error", "Failed to list disputes.", "", "")
		return
	}

	q := r.URL.Query()
	chargeFilter := strings.TrimSpace(q.Get("charge"))
	piFilter := strings.TrimSpace(q.Get("payment_intent"))
	cf := parseCreatedFilter(q)

	filtered := make([]stripeItem[Dispute], 0, len(items))
	for _, it := range items {
		if chargeFilter != "" && it.val.Charge != chargeFilter {
			continue
		}
		if piFilter != "" && it.val.PaymentIntent != piFilter {
			continue
		}
		if !cf.matches(it.val.Created) {
			continue
		}
		filtered = append(filtered, it)
	}

	page, hasMore, apiErr := paginateCursor(r, filtered)
	if apiErr != nil {
		writeStripeError(w, http.StatusBadRequest, apiErr.Type, apiErr.Message, apiErr.Code, apiErr.Param)
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, ListResponse{
		Object:  "list",
		Data:    page,
		HasMore: hasMore,
		URL:     "/v1/disputes",
	})
}

func (t *Twin) getDispute(w http.ResponseWriter, r *http.Request, id string) {
	var dp Dispute
	if err := t.repo.Get(r.Context(), kindDispute, id, &dp); err != nil {
		if isNotFound(err) {
			writeStripeError(w, http.StatusNotFound, "invalid_request_error", fmt.Sprintf("No such dispute: '%s'", id), "resource_missing", "id")
			return
		}
		writeStripeError(w, http.StatusInternalServerError, "api_error", "Failed to retrieve dispute.", "", "")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, dp)
}

func (t *Twin) updateDispute(w http.ResponseWriter, r *http.Request, id string, meta reqMeta) {
	var dp Dispute
	if err := t.repo.Get(r.Context(), kindDispute, id, &dp); err != nil {
		if isNotFound(err) {
			writeStripeError(w, http.StatusNotFound, "invalid_request_error", fmt.Sprintf("No such dispute: '%s'", id), "resource_missing", "id")
			return
		}
		writeStripeError(w, http.StatusInternalServerError, "api_error", "Failed to retrieve dispute.", "", "")
		return
	}
	params, _, err := parseStripeBody(r)
	if err != nil {
		writeStripeError(w, http.StatusBadRequest, "invalid_request_error", "Invalid request body: "+err.Error(), "", "")
		return
	}
	if ev := mapParam(params, "evidence"); ev != nil {
		if v := strParam(ev, "customer_email_address"); v != "" {
			dp.Evidence.CustomerEmailAddress = v
		}
		if v := strParam(ev, "customer_name"); v != "" {
			dp.Evidence.CustomerName = v
		}
		if v := strParam(ev, "product_description"); v != "" {
			dp.Evidence.ProductDescription = v
		}
		if v := strParam(ev, "uncategorized_text"); v != "" {
			dp.Evidence.UncategorizedText = v
		}
	}
	if submit, ok := boolParam(params, "submit", false); ok && submit && dp.Status == "needs_response" {
		dp.Status = "under_review"
	}
	if hasParam(params, "metadata") {
		dp.Metadata = mergeMetadata(dp.Metadata, params)
	}
	_ = t.repo.Put(r.Context(), kindDispute, dp.ID, dp)
	t.emitEvent(r.Context(), "charge.dispute.updated", dp, nil, meta)
	saasutil.WriteJSON(w, http.StatusOK, dp)
}

func (t *Twin) closeDispute(w http.ResponseWriter, r *http.Request, id string, meta reqMeta) {
	var dp Dispute
	if err := t.repo.Get(r.Context(), kindDispute, id, &dp); err != nil {
		if isNotFound(err) {
			writeStripeError(w, http.StatusNotFound, "invalid_request_error", fmt.Sprintf("No such dispute: '%s'", id), "resource_missing", "id")
			return
		}
		writeStripeError(w, http.StatusInternalServerError, "api_error", "Failed to retrieve dispute.", "", "")
		return
	}
	if dp.Status == "lost" || dp.Status == "won" {
		writeStripeError(w, http.StatusBadRequest, "invalid_request_error", fmt.Sprintf("Dispute %s is already closed (status: %s).", dp.ID, dp.Status), "dispute_already_closed", "")
		return
	}
	dp.Status = "lost"
	if err := t.repo.Put(r.Context(), kindDispute, dp.ID, dp); err != nil {
		writeStripeError(w, http.StatusInternalServerError, "api_error", "Failed to close dispute.", "", "")
		return
	}
	t.emitEvent(r.Context(), "charge.dispute.closed", dp, nil, meta)
	saasutil.WriteJSON(w, http.StatusOK, dp)
}

// ============================================================================
// 5. Checkout Sessions (/v1/checkout/sessions)
// ============================================================================

func (t *Twin) routeCheckoutSessions(w http.ResponseWriter, r *http.Request, tail []string, meta reqMeta) {
	if len(tail) == 0 {
		switch r.Method {
		case http.MethodGet:
			t.listCheckoutSessions(w, r)
		case http.MethodPost:
			t.createCheckoutSession(w, r, meta)
		default:
			writeStripeError(w, http.StatusMethodNotAllowed, "invalid_request_error", "Method not allowed.", "", "")
		}
		return
	}
	id := tail[0]
	if len(tail) == 1 && r.Method == http.MethodGet {
		t.getCheckoutSession(w, r, id)
		return
	}
	if len(tail) == 2 && r.Method == http.MethodPost {
		switch tail[1] {
		case "expire":
			t.expireCheckoutSession(w, r, id, meta)
		case "complete":
			t.completeCheckoutSession(w, r, id, meta)
		default:
			writeStripeError(w, http.StatusNotFound, "invalid_request_error", fmt.Sprintf("Unrecognized request URL (%s: %s).", r.Method, r.URL.Path), "", "")
		}
		return
	}
	writeStripeError(w, http.StatusNotFound, "invalid_request_error", fmt.Sprintf("Unrecognized request URL (%s: %s).", r.Method, r.URL.Path), "", "")
}

func (t *Twin) listCheckoutSessions(w http.ResponseWriter, r *http.Request) {
	items, err := loadAll(r.Context(), t.repo, kindCheckoutSession,
		func(v CheckoutSession) string { return v.ID },
		func(v CheckoutSession) int64 { return v.Created },
	)
	if err != nil {
		writeStripeError(w, http.StatusInternalServerError, "api_error", "Failed to list checkout sessions.", "", "")
		return
	}

	q := r.URL.Query()
	piFilter := strings.TrimSpace(q.Get("payment_intent"))
	subFilter := strings.TrimSpace(q.Get("subscription"))
	custFilter := strings.TrimSpace(q.Get("customer"))
	statusFilter := strings.TrimSpace(q.Get("status"))
	cf := parseCreatedFilter(q)

	filtered := make([]stripeItem[CheckoutSession], 0, len(items))
	for _, it := range items {
		if piFilter != "" && it.val.PaymentIntent != piFilter {
			continue
		}
		if subFilter != "" && it.val.Subscription != subFilter {
			continue
		}
		if custFilter != "" && it.val.Customer != custFilter {
			continue
		}
		if statusFilter != "" && it.val.Status != statusFilter {
			continue
		}
		if !cf.matches(it.val.Created) {
			continue
		}
		filtered = append(filtered, it)
	}

	page, hasMore, apiErr := paginateCursor(r, filtered)
	if apiErr != nil {
		writeStripeError(w, http.StatusBadRequest, apiErr.Type, apiErr.Message, apiErr.Code, apiErr.Param)
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, ListResponse{
		Object:  "list",
		Data:    page,
		HasMore: hasMore,
		URL:     "/v1/checkout/sessions",
	})
}

func (t *Twin) createCheckoutSession(w http.ResponseWriter, r *http.Request, meta reqMeta) {
	params, _, err := parseStripeBody(r)
	if err != nil {
		writeStripeError(w, http.StatusBadRequest, "invalid_request_error", "Invalid request body: "+err.Error(), "", "")
		return
	}

	mode := strParam(params, "mode")
	if mode == "" {
		mode = "payment"
	}
	if mode != "payment" && mode != "subscription" && mode != "setup" {
		writeStripeError(w, http.StatusBadRequest, "invalid_request_error", "Invalid mode: must be payment, subscription, or setup.", "", "mode")
		return
	}

	now := time.Now().Unix()
	expiresAt, hasExp, _ := int64Param(params, "expires_at")
	if !hasExp || expiresAt <= now {
		expiresAt = now + 86400
	}

	currency := strings.ToLower(strParam(params, "currency"))
	var lineItems []CheckoutLineItem
	var total int64

	for _, rawItem := range sliceParam(params, "line_items") {
		im, ok := rawItem.(map[string]any)
		if !ok {
			continue
		}
		qty, hasQty, _ := int64Param(im, "quantity")
		if !hasQty || qty <= 0 {
			qty = 1
		}
		var li CheckoutLineItem
		li.Quantity = qty

		if priceID := strParam(im, "price"); priceID != "" {
			var pr Price
			if err := t.repo.Get(r.Context(), kindPrice, priceID, &pr); err != nil {
				writeStripeError(w, http.StatusBadRequest, "invalid_request_error", fmt.Sprintf("No such price: '%s'", priceID), "resource_missing", "line_items")
				return
			}
			li.Price = pr.ID
			li.UnitAmount = pr.UnitAmount
			li.Currency = pr.Currency
			if currency == "" {
				currency = pr.Currency
			}
		} else if pd := mapParam(im, "price_data"); pd != nil {
			unitAmt, _, _ := int64Param(pd, "unit_amount")
			cur := strings.ToLower(strParam(pd, "currency"))
			if cur == "" {
				cur = "usd"
			}
			li.UnitAmount = unitAmt
			li.Currency = cur
			if prodData := mapParam(pd, "product_data"); prodData != nil {
				li.Description = strParam(prodData, "name")
			}
			if currency == "" {
				currency = cur
			}
		}
		li.AmountTotal = li.UnitAmount * li.Quantity
		total += li.AmountTotal
		lineItems = append(lineItems, li)
	}
	if currency == "" {
		currency = "usd"
	}

	id := saasutil.RandomID("cs_test_", 10)
	payStatus := "unpaid"
	if mode == "setup" {
		payStatus = "no_payment_required"
	}

	cs := CheckoutSession{
		ID:                id,
		Object:            "checkout.session",
		AmountSubtotal:    total,
		AmountTotal:       total,
		CancelURL:         strParam(params, "cancel_url"),
		ClientReferenceID: strParam(params, "client_reference_id"),
		Created:           now,
		Currency:          currency,
		Customer:          strParam(params, "customer"),
		CustomerEmail:     strParam(params, "customer_email"),
		ExpiresAt:         expiresAt,
		Livemode:          false,
		Metadata:          mergeMetadata(nil, params),
		Mode:              mode,
		PaymentStatus:     payStatus,
		Status:            "open",
		SuccessURL:        strParam(params, "success_url"),
		URL:               fmt.Sprintf("https://stripe.%s/c/pay/%s", t.tld, id),
		LineItems:         lineItems,
	}

	if err := t.repo.Put(r.Context(), kindCheckoutSession, cs.ID, cs); err != nil {
		writeStripeError(w, http.StatusInternalServerError, "api_error", "Failed to save checkout session.", "", "")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, cs)
}

func (t *Twin) getCheckoutSession(w http.ResponseWriter, r *http.Request, id string) {
	var cs CheckoutSession
	if err := t.repo.Get(r.Context(), kindCheckoutSession, id, &cs); err != nil {
		if isNotFound(err) {
			writeStripeError(w, http.StatusNotFound, "invalid_request_error", fmt.Sprintf("No such checkout session: '%s'", id), "resource_missing", "id")
			return
		}
		writeStripeError(w, http.StatusInternalServerError, "api_error", "Failed to retrieve checkout session.", "", "")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, cs)
}

func (t *Twin) expireCheckoutSession(w http.ResponseWriter, r *http.Request, id string, meta reqMeta) {
	var cs CheckoutSession
	if err := t.repo.Get(r.Context(), kindCheckoutSession, id, &cs); err != nil {
		if isNotFound(err) {
			writeStripeError(w, http.StatusNotFound, "invalid_request_error", fmt.Sprintf("No such checkout session: '%s'", id), "resource_missing", "id")
			return
		}
		writeStripeError(w, http.StatusInternalServerError, "api_error", "Failed to retrieve checkout session.", "", "")
		return
	}
	if cs.Status != "open" {
		writeStripeError(w, http.StatusBadRequest, "invalid_request_error", fmt.Sprintf("This Checkout Session cannot be expired because its status is '%s'.", cs.Status), "", "")
		return
	}
	cs.Status = "expired"
	if err := t.repo.Put(r.Context(), kindCheckoutSession, cs.ID, cs); err != nil {
		writeStripeError(w, http.StatusInternalServerError, "api_error", "Failed to expire checkout session.", "", "")
		return
	}
	t.emitEvent(r.Context(), "checkout.session.expired", cs, nil, meta)
	saasutil.WriteJSON(w, http.StatusOK, cs)
}

func (t *Twin) completeCheckoutSession(w http.ResponseWriter, r *http.Request, id string, meta reqMeta) {
	var cs CheckoutSession
	if err := t.repo.Get(r.Context(), kindCheckoutSession, id, &cs); err != nil {
		if isNotFound(err) {
			writeStripeError(w, http.StatusNotFound, "invalid_request_error", fmt.Sprintf("No such checkout session: '%s'", id), "resource_missing", "id")
			return
		}
		writeStripeError(w, http.StatusInternalServerError, "api_error", "Failed to retrieve checkout session.", "", "")
		return
	}
	if cs.Status != "open" {
		writeStripeError(w, http.StatusBadRequest, "invalid_request_error", fmt.Sprintf("This Checkout Session cannot be completed because its status is '%s'.", cs.Status), "", "")
		return
	}

	now := time.Now().Unix()
	cs.Status = "complete"
	if cs.Mode == "setup" {
		cs.PaymentStatus = "no_payment_required"
	} else {
		cs.PaymentStatus = "paid"
	}

	if cs.Mode == "payment" && cs.AmountTotal > 0 {
		piID := saasutil.RandomID("pi_", 10)
		pi := PaymentIntent{
			ID:                 piID,
			Object:             "payment_intent",
			Amount:             cs.AmountTotal,
			AmountReceived:     cs.AmountTotal,
			CaptureMethod:      "automatic",
			ClientSecret:       piID + "_secret_" + saasutil.RandomID("", 10),
			ConfirmationMethod: "automatic",
			Created:            now,
			Currency:           cs.Currency,
			Customer:           cs.Customer,
			Livemode:           false,
			Metadata:           copyStringMap(cs.Metadata),
			PaymentMethod:      "pm_card_visa",
			PaymentMethodTypes: []string{"card"},
			Status:             "succeeded",
		}
		ch := t.createChargeForPI(r.Context(), pi, true, meta)
		pi.LatestCharge = ch.ID
		_ = t.repo.Put(r.Context(), kindPaymentIntent, pi.ID, pi)
		t.emitEvent(r.Context(), "payment_intent.succeeded", pi, nil, meta)
		cs.PaymentIntent = pi.ID
	} else if cs.Mode == "subscription" {
		custID := cs.Customer
		if custID == "" {
			cust := Customer{
				ID:            saasutil.RandomID("cus_", 8),
				Object:        "customer",
				Created:       now,
				Email:         cs.CustomerEmail,
				InvoicePrefix: strings.ToUpper(saasutil.RandomID("", 4)),
				Metadata:      map[string]string{},
			}
			_ = t.repo.Put(r.Context(), kindCustomer, cust.ID, cust)
			custID = cust.ID
			cs.Customer = custID
		}
		subID := saasutil.RandomID("sub_", 10)
		subItems := make([]SubscriptionItem, 0, len(cs.LineItems))
		for _, li := range cs.LineItems {
			var pr Price
			if li.Price != "" {
				_ = t.repo.Get(r.Context(), kindPrice, li.Price, &pr)
			}
			if pr.ID == "" {
				pr = Price{
					ID:         saasutil.RandomID("price_", 8),
					Object:     "price",
					Active:     true,
					Currency:   cs.Currency,
					UnitAmount: li.UnitAmount,
					Type:       "recurring",
					Metadata:   map[string]string{},
				}
			}
			subItems = append(subItems, SubscriptionItem{
				ID:           saasutil.RandomID("si_", 8),
				Object:       "subscription_item",
				Created:      now,
				Metadata:     map[string]string{},
				Price:        pr,
				Quantity:     li.Quantity,
				Subscription: subID,
			})
		}
		sub := Subscription{
			ID:                 subID,
			Object:             "subscription",
			CollectionMethod:   "charge_automatically",
			Created:            now,
			Currency:           cs.Currency,
			CurrentPeriodStart: now,
			CurrentPeriodEnd:   now + 30*86400,
			Customer:           custID,
			Items: SubscriptionItemsList{
				Object: "list",
				Data:   subItems,
				URL:    "/v1/subscription_items?subscription=" + subID,
			},
			Livemode:  false,
			Metadata:  copyStringMap(cs.Metadata),
			StartDate: now,
			Status:    "active",
		}
		_ = t.repo.Put(r.Context(), kindSubscription, sub.ID, sub)
		t.emitEvent(r.Context(), "customer.subscription.created", sub, nil, meta)
		cs.Subscription = sub.ID
	}

	if err := t.repo.Put(r.Context(), kindCheckoutSession, cs.ID, cs); err != nil {
		writeStripeError(w, http.StatusInternalServerError, "api_error", "Failed to complete checkout session.", "", "")
		return
	}
	t.emitEvent(r.Context(), "checkout.session.completed", cs, nil, meta)
	saasutil.WriteJSON(w, http.StatusOK, cs)
}

// ============================================================================
// 6. Subscriptions (/v1/subscriptions) & Invoices (/v1/invoices)
// ============================================================================

func (t *Twin) routeSubscriptions(w http.ResponseWriter, r *http.Request, tail []string, meta reqMeta) {
	if len(tail) == 0 {
		switch r.Method {
		case http.MethodGet:
			t.listSubscriptions(w, r)
		case http.MethodPost:
			t.createSubscription(w, r, meta)
		default:
			writeStripeError(w, http.StatusMethodNotAllowed, "invalid_request_error", "Method not allowed.", "", "")
		}
		return
	}
	if len(tail) == 1 {
		id := tail[0]
		switch r.Method {
		case http.MethodGet:
			t.getSubscription(w, r, id)
		case http.MethodPost:
			t.updateSubscription(w, r, id, meta)
		case http.MethodDelete:
			t.cancelSubscription(w, r, id, meta)
		default:
			writeStripeError(w, http.StatusMethodNotAllowed, "invalid_request_error", "Method not allowed.", "", "")
		}
		return
	}
	writeStripeError(w, http.StatusNotFound, "invalid_request_error", fmt.Sprintf("Unrecognized request URL (%s: %s).", r.Method, r.URL.Path), "", "")
}

func (t *Twin) listSubscriptions(w http.ResponseWriter, r *http.Request) {
	items, err := loadAll(r.Context(), t.repo, kindSubscription,
		func(v Subscription) string { return v.ID },
		func(v Subscription) int64 { return v.Created },
	)
	if err != nil {
		writeStripeError(w, http.StatusInternalServerError, "api_error", "Failed to list subscriptions.", "", "")
		return
	}

	q := r.URL.Query()
	custFilter := strings.TrimSpace(q.Get("customer"))
	priceFilter := strings.TrimSpace(q.Get("price"))
	statusFilter := strings.TrimSpace(q.Get("status"))
	cf := parseCreatedFilter(q)

	filtered := make([]stripeItem[Subscription], 0, len(items))
	for _, it := range items {
		if custFilter != "" && it.val.Customer != custFilter {
			continue
		}
		if statusFilter != "" && statusFilter != "all" && it.val.Status != statusFilter {
			continue
		}
		if priceFilter != "" {
			matched := false
			for _, si := range it.val.Items.Data {
				if si.Price.ID == priceFilter {
					matched = true
					break
				}
			}
			if !matched {
				continue
			}
		}
		if !cf.matches(it.val.Created) {
			continue
		}
		filtered = append(filtered, it)
	}

	page, hasMore, apiErr := paginateCursor(r, filtered)
	if apiErr != nil {
		writeStripeError(w, http.StatusBadRequest, apiErr.Type, apiErr.Message, apiErr.Code, apiErr.Param)
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, ListResponse{
		Object:  "list",
		Data:    page,
		HasMore: hasMore,
		URL:     "/v1/subscriptions",
	})
}

func (t *Twin) buildSubscriptionItems(ctx context.Context, subID string, rawItems []any, now int64) ([]SubscriptionItem, string, int64, *APIError) {
	subItems := make([]SubscriptionItem, 0, len(rawItems))
	currency := ""
	periodDuration := int64(30 * 86400)

	for _, raw := range rawItems {
		im, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		priceID := strParam(im, "price")
		if priceID == "" {
			priceID = strParam(im, "plan")
		}
		if priceID == "" {
			return nil, "", 0, &APIError{
				Type:    "invalid_request_error",
				Message: "Each subscription item must specify a price.",
				Param:   "items",
			}
		}
		var pr Price
		if err := t.repo.Get(ctx, kindPrice, priceID, &pr); err != nil {
			if isNotFound(err) {
				return nil, "", 0, &APIError{
					Type:    "invalid_request_error",
					Message: fmt.Sprintf("No such price: '%s'", priceID),
					Code:    "resource_missing",
					Param:   "items",
				}
			}
			return nil, "", 0, &APIError{Type: "api_error", Message: "Failed to lookup price."}
		}
		qty, hasQty, _ := int64Param(im, "quantity")
		if !hasQty || qty <= 0 {
			qty = 1
		}
		if currency == "" {
			currency = pr.Currency
		}
		if pr.Recurring != nil {
			mult := pr.Recurring.IntervalCount
			if mult <= 0 {
				mult = 1
			}
			switch pr.Recurring.Interval {
			case "day":
				periodDuration = mult * 86400
			case "week":
				periodDuration = mult * 7 * 86400
			case "month":
				periodDuration = mult * 30 * 86400
			case "year":
				periodDuration = mult * 365 * 86400
			}
		}
		subItems = append(subItems, SubscriptionItem{
			ID:           saasutil.RandomID("si_", 8),
			Object:       "subscription_item",
			Created:      now,
			Metadata:     mergeMetadata(nil, im),
			Price:        pr,
			Quantity:     qty,
			Subscription: subID,
		})
	}
	if currency == "" {
		currency = "usd"
	}
	return subItems, currency, periodDuration, nil
}

func (t *Twin) createSubscription(w http.ResponseWriter, r *http.Request, meta reqMeta) {
	params, _, err := parseStripeBody(r)
	if err != nil {
		writeStripeError(w, http.StatusBadRequest, "invalid_request_error", "Invalid request body: "+err.Error(), "", "")
		return
	}

	customerID := strParam(params, "customer")
	if customerID == "" {
		writeStripeError(w, http.StatusBadRequest, "invalid_request_error", "Missing required param: customer.", "parameter_missing", "customer")
		return
	}
	var cust Customer
	if err := t.repo.Get(r.Context(), kindCustomer, customerID, &cust); err != nil {
		if isNotFound(err) {
			writeStripeError(w, http.StatusBadRequest, "invalid_request_error", fmt.Sprintf("No such customer: '%s'", customerID), "resource_missing", "customer")
			return
		}
		writeStripeError(w, http.StatusInternalServerError, "api_error", "Failed to retrieve customer.", "", "")
		return
	}

	rawItems := sliceParam(params, "items")
	if len(rawItems) == 0 {
		writeStripeError(w, http.StatusBadRequest, "invalid_request_error", "Missing required param: items.", "parameter_missing", "items")
		return
	}

	now := time.Now().Unix()
	subID := saasutil.RandomID("sub_", 10)
	subItems, currency, periodDuration, apiErr := t.buildSubscriptionItems(r.Context(), subID, rawItems, now)
	if apiErr != nil {
		writeStripeError(w, http.StatusBadRequest, apiErr.Type, apiErr.Message, apiErr.Code, apiErr.Param)
		return
	}

	status := "active"
	var trialEndPtr *int64
	if te, has, _ := int64Param(params, "trial_end"); has && te > now {
		trialEndPtr = &te
		status = "trialing"
	} else if days, has, _ := int64Param(params, "trial_period_days"); has && days > 0 {
		te := now + days*86400
		trialEndPtr = &te
		status = "trialing"
	}
	if strParam(params, "payment_behavior") == "default_incomplete" && status == "active" {
		status = "incomplete"
	}

	cancelAtPeriodEnd, _ := boolParam(params, "cancel_at_period_end", false)
	collectionMethod := strParam(params, "collection_method")
	if collectionMethod == "" {
		collectionMethod = "charge_automatically"
	}

	// Automatically generate initial invoice for the subscription.
	invID := saasutil.RandomID("in_", 10)
	invLines := make([]InvoiceLine, 0, len(subItems))
	var invTotal int64
	for _, si := range subItems {
		amt := si.Price.UnitAmount * si.Quantity
		invTotal += amt
		invLines = append(invLines, InvoiceLine{
			ID:          saasutil.RandomID("il_", 8),
			Object:      "line_item",
			Amount:      amt,
			Currency:    si.Price.Currency,
			Description: si.Price.Nickname,
			Metadata:    map[string]string{},
			Price:       si.Price.ID,
			Quantity:    si.Quantity,
			Type:        "subscription",
		})
	}
	if status == "trialing" {
		invTotal = 0
	}

	invStatus := "paid"
	invPaid := true
	amtPaid := invTotal
	amtRem := int64(0)
	var paidAt *int64
	if status == "incomplete" {
		invStatus = "open"
		invPaid = false
		amtPaid = 0
		amtRem = invTotal
	} else {
		pAt := now
		paidAt = &pAt
	}
	finAt := now
	inv := Invoice{
		ID:               invID,
		Object:           "invoice",
		AmountDue:        invTotal,
		AmountPaid:       amtPaid,
		AmountRemaining:  amtRem,
		AutoAdvance:      true,
		CollectionMethod: collectionMethod,
		Created:          now,
		Currency:         currency,
		Customer:         customerID,
		CustomerEmail:    cust.Email,
		HostedInvoiceURL: fmt.Sprintf("https://stripe.%s/i/%s", t.tld, invID),
		InvoicePDF:       fmt.Sprintf("https://stripe.%s/i/%s/pdf", t.tld, invID),
		Lines: InvoiceLinesList{
			Object: "list",
			Data:   invLines,
			URL:    "/v1/invoices/" + invID + "/lines",
		},
		Livemode: false,
		Metadata: map[string]string{},
		Number:   strings.ToUpper(saasutil.RandomID("INV-", 4)),
		Paid:     invPaid,
		Status:   invStatus,
		StatusTransitions: InvoiceStatusTransitions{
			FinalizedAt: &finAt,
			PaidAt:      paidAt,
		},
		Subscription: subID,
		Subtotal:     invTotal,
		Total:        invTotal,
	}
	_ = t.repo.Put(r.Context(), kindInvoice, inv.ID, inv)

	sub := Subscription{
		ID:                   subID,
		Object:               "subscription",
		CancelAtPeriodEnd:    cancelAtPeriodEnd,
		CollectionMethod:     collectionMethod,
		Created:              now,
		Currency:             currency,
		CurrentPeriodStart:   now,
		CurrentPeriodEnd:     now + periodDuration,
		Customer:             customerID,
		DefaultPaymentMethod: strParam(params, "default_payment_method"),
		Items: SubscriptionItemsList{
			Object: "list",
			Data:   subItems,
			URL:    "/v1/subscription_items?subscription=" + subID,
		},
		LatestInvoice: inv.ID,
		Livemode:      false,
		Metadata:      mergeMetadata(nil, params),
		StartDate:     now,
		Status:        status,
		TrialEnd:      trialEndPtr,
	}

	if err := t.repo.Put(r.Context(), kindSubscription, sub.ID, sub); err != nil {
		writeStripeError(w, http.StatusInternalServerError, "api_error", "Failed to save subscription.", "", "")
		return
	}
	t.emitEvent(r.Context(), "invoice.created", inv, nil, meta)
	if invPaid {
		t.emitEvent(r.Context(), "invoice.paid", inv, nil, meta)
	}
	t.emitEvent(r.Context(), "customer.subscription.created", sub, nil, meta)
	saasutil.WriteJSON(w, http.StatusOK, sub)
}

func (t *Twin) getSubscription(w http.ResponseWriter, r *http.Request, id string) {
	var sub Subscription
	if err := t.repo.Get(r.Context(), kindSubscription, id, &sub); err != nil {
		if isNotFound(err) {
			writeStripeError(w, http.StatusNotFound, "invalid_request_error", fmt.Sprintf("No such subscription: '%s'", id), "resource_missing", "id")
			return
		}
		writeStripeError(w, http.StatusInternalServerError, "api_error", "Failed to retrieve subscription.", "", "")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, sub)
}

func (t *Twin) updateSubscription(w http.ResponseWriter, r *http.Request, id string, meta reqMeta) {
	var sub Subscription
	if err := t.repo.Get(r.Context(), kindSubscription, id, &sub); err != nil {
		if isNotFound(err) {
			writeStripeError(w, http.StatusNotFound, "invalid_request_error", fmt.Sprintf("No such subscription: '%s'", id), "resource_missing", "id")
			return
		}
		writeStripeError(w, http.StatusInternalServerError, "api_error", "Failed to retrieve subscription.", "", "")
		return
	}
	if sub.Status == "canceled" {
		writeStripeError(w, http.StatusBadRequest, "invalid_request_error", "Cannot update a canceled subscription.", "", "")
		return
	}

	params, _, err := parseStripeBody(r)
	if err != nil {
		writeStripeError(w, http.StatusBadRequest, "invalid_request_error", "Invalid request body: "+err.Error(), "", "")
		return
	}

	prev := map[string]any{}
	if hasParam(params, "cancel_at_period_end") {
		if v, ok := boolParam(params, "cancel_at_period_end", sub.CancelAtPeriodEnd); ok {
			prev["cancel_at_period_end"] = sub.CancelAtPeriodEnd
			sub.CancelAtPeriodEnd = v
		}
	}
	if hasParam(params, "default_payment_method") {
		sub.DefaultPaymentMethod = strParam(params, "default_payment_method")
	}
	if hasParam(params, "collection_method") {
		sub.CollectionMethod = strParam(params, "collection_method")
	}
	if rawItems := sliceParam(params, "items"); len(rawItems) > 0 {
		newItems, cur, _, apiErr := t.buildSubscriptionItems(r.Context(), sub.ID, rawItems, time.Now().Unix())
		if apiErr != nil {
			writeStripeError(w, http.StatusBadRequest, apiErr.Type, apiErr.Message, apiErr.Code, apiErr.Param)
			return
		}
		sub.Items.Data = newItems
		sub.Currency = cur
	}
	if hasParam(params, "metadata") {
		sub.Metadata = mergeMetadata(sub.Metadata, params)
	}

	if err := t.repo.Put(r.Context(), kindSubscription, sub.ID, sub); err != nil {
		writeStripeError(w, http.StatusInternalServerError, "api_error", "Failed to update subscription.", "", "")
		return
	}
	t.emitEvent(r.Context(), "customer.subscription.updated", sub, prev, meta)
	saasutil.WriteJSON(w, http.StatusOK, sub)
}

func (t *Twin) cancelSubscription(w http.ResponseWriter, r *http.Request, id string, meta reqMeta) {
	var sub Subscription
	if err := t.repo.Get(r.Context(), kindSubscription, id, &sub); err != nil {
		if isNotFound(err) {
			writeStripeError(w, http.StatusNotFound, "invalid_request_error", fmt.Sprintf("No such subscription: '%s'", id), "resource_missing", "id")
			return
		}
		writeStripeError(w, http.StatusInternalServerError, "api_error", "Failed to retrieve subscription.", "", "")
		return
	}
	if sub.Status == "canceled" {
		writeStripeError(w, http.StatusBadRequest, "invalid_request_error", fmt.Sprintf("Subscription %s is already canceled.", id), "", "")
		return
	}

	now := time.Now().Unix()
	sub.Status = "canceled"
	sub.CanceledAt = &now
	sub.EndedAt = &now
	if err := t.repo.Put(r.Context(), kindSubscription, sub.ID, sub); err != nil {
		writeStripeError(w, http.StatusInternalServerError, "api_error", "Failed to cancel subscription.", "", "")
		return
	}
	t.emitEvent(r.Context(), "customer.subscription.deleted", sub, nil, meta)
	saasutil.WriteJSON(w, http.StatusOK, sub)
}

func (t *Twin) routeInvoices(w http.ResponseWriter, r *http.Request, tail []string, meta reqMeta) {
	if len(tail) == 0 {
		switch r.Method {
		case http.MethodGet:
			t.listInvoices(w, r)
		case http.MethodPost:
			t.createInvoice(w, r, meta)
		default:
			writeStripeError(w, http.StatusMethodNotAllowed, "invalid_request_error", "Method not allowed.", "", "")
		}
		return
	}
	id := tail[0]
	if len(tail) == 1 {
		switch r.Method {
		case http.MethodGet:
			t.getInvoice(w, r, id)
		case http.MethodPost:
			t.updateInvoice(w, r, id, meta)
		case http.MethodDelete:
			t.deleteInvoice(w, r, id, meta)
		default:
			writeStripeError(w, http.StatusMethodNotAllowed, "invalid_request_error", "Method not allowed.", "", "")
		}
		return
	}
	if len(tail) == 2 && r.Method == http.MethodPost {
		switch tail[1] {
		case "finalize":
			t.finalizeInvoice(w, r, id, meta)
		case "pay":
			t.payInvoice(w, r, id, meta)
		case "void":
			t.voidInvoice(w, r, id, meta)
		default:
			writeStripeError(w, http.StatusNotFound, "invalid_request_error", fmt.Sprintf("Unrecognized request URL (%s: %s).", r.Method, r.URL.Path), "", "")
		}
		return
	}
	writeStripeError(w, http.StatusNotFound, "invalid_request_error", fmt.Sprintf("Unrecognized request URL (%s: %s).", r.Method, r.URL.Path), "", "")
}

func (t *Twin) listInvoices(w http.ResponseWriter, r *http.Request) {
	items, err := loadAll(r.Context(), t.repo, kindInvoice,
		func(v Invoice) string { return v.ID },
		func(v Invoice) int64 { return v.Created },
	)
	if err != nil {
		writeStripeError(w, http.StatusInternalServerError, "api_error", "Failed to list invoices.", "", "")
		return
	}

	q := r.URL.Query()
	custFilter := strings.TrimSpace(q.Get("customer"))
	subFilter := strings.TrimSpace(q.Get("subscription"))
	statusFilter := strings.TrimSpace(q.Get("status"))
	cf := parseCreatedFilter(q)

	filtered := make([]stripeItem[Invoice], 0, len(items))
	for _, it := range items {
		if custFilter != "" && it.val.Customer != custFilter {
			continue
		}
		if subFilter != "" && it.val.Subscription != subFilter {
			continue
		}
		if statusFilter != "" && it.val.Status != statusFilter {
			continue
		}
		if !cf.matches(it.val.Created) {
			continue
		}
		filtered = append(filtered, it)
	}

	page, hasMore, apiErr := paginateCursor(r, filtered)
	if apiErr != nil {
		writeStripeError(w, http.StatusBadRequest, apiErr.Type, apiErr.Message, apiErr.Code, apiErr.Param)
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, ListResponse{
		Object:  "list",
		Data:    page,
		HasMore: hasMore,
		URL:     "/v1/invoices",
	})
}

func (t *Twin) createInvoice(w http.ResponseWriter, r *http.Request, meta reqMeta) {
	params, _, err := parseStripeBody(r)
	if err != nil {
		writeStripeError(w, http.StatusBadRequest, "invalid_request_error", "Invalid request body: "+err.Error(), "", "")
		return
	}

	customerID := strParam(params, "customer")
	if customerID == "" {
		writeStripeError(w, http.StatusBadRequest, "invalid_request_error", "Missing required param: customer.", "parameter_missing", "customer")
		return
	}
	var cust Customer
	if err := t.repo.Get(r.Context(), kindCustomer, customerID, &cust); err != nil {
		if isNotFound(err) {
			writeStripeError(w, http.StatusBadRequest, "invalid_request_error", fmt.Sprintf("No such customer: '%s'", customerID), "resource_missing", "customer")
			return
		}
		writeStripeError(w, http.StatusInternalServerError, "api_error", "Failed to retrieve customer.", "", "")
		return
	}

	currency := strings.ToLower(strParam(params, "currency"))
	if currency == "" {
		if cust.Currency != "" {
			currency = cust.Currency
		} else {
			currency = "usd"
		}
	}
	collectionMethod := strParam(params, "collection_method")
	if collectionMethod == "" {
		collectionMethod = "charge_automatically"
	}
	autoAdvance, _ := boolParam(params, "auto_advance", true)

	amountDue, _, _ := int64Param(params, "amount_due")
	if amountDue == 0 {
		amountDue, _, _ = int64Param(params, "amount")
	}

	id := saasutil.RandomID("in_", 10)
	lines := make([]InvoiceLine, 0)
	if amountDue > 0 {
		lines = append(lines, InvoiceLine{
			ID:          saasutil.RandomID("il_", 8),
			Object:      "line_item",
			Amount:      amountDue,
			Currency:    currency,
			Description: strParam(params, "description"),
			Metadata:    map[string]string{},
			Quantity:    1,
			Type:        "invoiceitem",
		})
	}

	inv := Invoice{
		ID:               id,
		Object:           "invoice",
		AmountDue:        amountDue,
		AmountPaid:       0,
		AmountRemaining:  amountDue,
		AutoAdvance:      autoAdvance,
		CollectionMethod: collectionMethod,
		Created:          time.Now().Unix(),
		Currency:         currency,
		Customer:         customerID,
		CustomerEmail:    cust.Email,
		Description:      strParam(params, "description"),
		Lines: InvoiceLinesList{
			Object: "list",
			Data:   lines,
			URL:    "/v1/invoices/" + id + "/lines",
		},
		Livemode:     false,
		Metadata:     mergeMetadata(nil, params),
		Paid:         false,
		Status:       "draft",
		Subscription: strParam(params, "subscription"),
		Subtotal:     amountDue,
		Total:        amountDue,
	}

	if err := t.repo.Put(r.Context(), kindInvoice, inv.ID, inv); err != nil {
		writeStripeError(w, http.StatusInternalServerError, "api_error", "Failed to save invoice.", "", "")
		return
	}
	t.emitEvent(r.Context(), "invoice.created", inv, nil, meta)
	saasutil.WriteJSON(w, http.StatusOK, inv)
}

func (t *Twin) getInvoice(w http.ResponseWriter, r *http.Request, id string) {
	var inv Invoice
	if err := t.repo.Get(r.Context(), kindInvoice, id, &inv); err != nil {
		if isNotFound(err) {
			writeStripeError(w, http.StatusNotFound, "invalid_request_error", fmt.Sprintf("No such invoice: '%s'", id), "resource_missing", "id")
			return
		}
		writeStripeError(w, http.StatusInternalServerError, "api_error", "Failed to retrieve invoice.", "", "")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, inv)
}

func (t *Twin) updateInvoice(w http.ResponseWriter, r *http.Request, id string, meta reqMeta) {
	var inv Invoice
	if err := t.repo.Get(r.Context(), kindInvoice, id, &inv); err != nil {
		if isNotFound(err) {
			writeStripeError(w, http.StatusNotFound, "invalid_request_error", fmt.Sprintf("No such invoice: '%s'", id), "resource_missing", "id")
			return
		}
		writeStripeError(w, http.StatusInternalServerError, "api_error", "Failed to retrieve invoice.", "", "")
		return
	}
	params, _, err := parseStripeBody(r)
	if err != nil {
		writeStripeError(w, http.StatusBadRequest, "invalid_request_error", "Invalid request body: "+err.Error(), "", "")
		return
	}
	if hasParam(params, "description") {
		inv.Description = strParam(params, "description")
	}
	if hasParam(params, "auto_advance") {
		if v, ok := boolParam(params, "auto_advance", inv.AutoAdvance); ok {
			inv.AutoAdvance = v
		}
	}
	if hasParam(params, "collection_method") {
		inv.CollectionMethod = strParam(params, "collection_method")
	}
	if hasParam(params, "metadata") {
		inv.Metadata = mergeMetadata(inv.Metadata, params)
	}
	_ = t.repo.Put(r.Context(), kindInvoice, inv.ID, inv)
	t.emitEvent(r.Context(), "invoice.updated", inv, nil, meta)
	saasutil.WriteJSON(w, http.StatusOK, inv)
}

func (t *Twin) deleteInvoice(w http.ResponseWriter, r *http.Request, id string, meta reqMeta) {
	var inv Invoice
	if err := t.repo.Get(r.Context(), kindInvoice, id, &inv); err != nil {
		if isNotFound(err) {
			writeStripeError(w, http.StatusNotFound, "invalid_request_error", fmt.Sprintf("No such invoice: '%s'", id), "resource_missing", "id")
			return
		}
		writeStripeError(w, http.StatusInternalServerError, "api_error", "Failed to retrieve invoice.", "", "")
		return
	}
	if inv.Status != "draft" {
		writeStripeError(w, http.StatusBadRequest, "invalid_request_error", "You can only delete draft invoices.", "", "")
		return
	}
	_, _ = t.repo.Delete(r.Context(), kindInvoice, id)
	t.emitEvent(r.Context(), "invoice.deleted", inv, nil, meta)
	saasutil.WriteJSON(w, http.StatusOK, DeleteResponse{
		ID:      id,
		Object:  "invoice",
		Deleted: true,
	})
}

func (t *Twin) finalizeInvoice(w http.ResponseWriter, r *http.Request, id string, meta reqMeta) {
	var inv Invoice
	if err := t.repo.Get(r.Context(), kindInvoice, id, &inv); err != nil {
		if isNotFound(err) {
			writeStripeError(w, http.StatusNotFound, "invalid_request_error", fmt.Sprintf("No such invoice: '%s'", id), "resource_missing", "id")
			return
		}
		writeStripeError(w, http.StatusInternalServerError, "api_error", "Failed to retrieve invoice.", "", "")
		return
	}
	if inv.Status != "draft" {
		writeStripeError(w, http.StatusBadRequest, "invalid_request_error", fmt.Sprintf("This invoice is already finalized (status: %s).", inv.Status), "", "")
		return
	}

	now := time.Now().Unix()
	inv.Status = "open"
	if inv.Number == "" {
		inv.Number = strings.ToUpper(saasutil.RandomID("INV-", 4))
	}
	inv.HostedInvoiceURL = fmt.Sprintf("https://stripe.%s/i/%s", t.tld, inv.ID)
	inv.InvoicePDF = fmt.Sprintf("https://stripe.%s/i/%s/pdf", t.tld, inv.ID)
	inv.StatusTransitions.FinalizedAt = &now

	if err := t.repo.Put(r.Context(), kindInvoice, inv.ID, inv); err != nil {
		writeStripeError(w, http.StatusInternalServerError, "api_error", "Failed to finalize invoice.", "", "")
		return
	}
	t.emitEvent(r.Context(), "invoice.finalized", inv, nil, meta)
	saasutil.WriteJSON(w, http.StatusOK, inv)
}

func (t *Twin) payInvoice(w http.ResponseWriter, r *http.Request, id string, meta reqMeta) {
	var inv Invoice
	if err := t.repo.Get(r.Context(), kindInvoice, id, &inv); err != nil {
		if isNotFound(err) {
			writeStripeError(w, http.StatusNotFound, "invalid_request_error", fmt.Sprintf("No such invoice: '%s'", id), "resource_missing", "id")
			return
		}
		writeStripeError(w, http.StatusInternalServerError, "api_error", "Failed to retrieve invoice.", "", "")
		return
	}
	if inv.Status == "paid" {
		writeStripeError(w, http.StatusBadRequest, "invalid_request_error", "Invoice is already paid.", "", "")
		return
	}
	if inv.Status == "void" {
		writeStripeError(w, http.StatusBadRequest, "invalid_request_error", "You cannot pay a void invoice.", "", "")
		return
	}

	now := time.Now().Unix()
	if inv.Status == "draft" {
		if inv.Number == "" {
			inv.Number = strings.ToUpper(saasutil.RandomID("INV-", 4))
		}
		inv.HostedInvoiceURL = fmt.Sprintf("https://stripe.%s/i/%s", t.tld, inv.ID)
		inv.InvoicePDF = fmt.Sprintf("https://stripe.%s/i/%s/pdf", t.tld, inv.ID)
		inv.StatusTransitions.FinalizedAt = &now
	}

	inv.Status = "paid"
	inv.Paid = true
	inv.AmountPaid = inv.AmountDue
	inv.AmountRemaining = 0
	inv.StatusTransitions.PaidAt = &now

	if inv.AmountDue > 0 {
		ch := Charge{
			ID:             saasutil.RandomID("ch_", 10),
			Object:         "charge",
			Amount:         inv.AmountDue,
			AmountCaptured: inv.AmountDue,
			Captured:       true,
			Created:        now,
			Currency:       inv.Currency,
			Customer:       inv.Customer,
			Description:    "Invoice " + inv.Number,
			Livemode:       false,
			Metadata:       map[string]string{},
			Paid:           true,
			Status:         "succeeded",
		}
		_ = t.repo.Put(r.Context(), kindCharge, ch.ID, ch)
		inv.Charge = ch.ID
	}

	if err := t.repo.Put(r.Context(), kindInvoice, inv.ID, inv); err != nil {
		writeStripeError(w, http.StatusInternalServerError, "api_error", "Failed to pay invoice.", "", "")
		return
	}
	t.emitEvent(r.Context(), "invoice.paid", inv, nil, meta)
	t.emitEvent(r.Context(), "invoice.payment_succeeded", inv, nil, meta)
	saasutil.WriteJSON(w, http.StatusOK, inv)
}

func (t *Twin) voidInvoice(w http.ResponseWriter, r *http.Request, id string, meta reqMeta) {
	var inv Invoice
	if err := t.repo.Get(r.Context(), kindInvoice, id, &inv); err != nil {
		if isNotFound(err) {
			writeStripeError(w, http.StatusNotFound, "invalid_request_error", fmt.Sprintf("No such invoice: '%s'", id), "resource_missing", "id")
			return
		}
		writeStripeError(w, http.StatusInternalServerError, "api_error", "Failed to retrieve invoice.", "", "")
		return
	}
	if inv.Status != "open" && inv.Status != "uncollectible" {
		writeStripeError(w, http.StatusBadRequest, "invalid_request_error", fmt.Sprintf("You can only void open or uncollectible invoices (current status: %s).", inv.Status), "", "")
		return
	}

	now := time.Now().Unix()
	inv.Status = "void"
	inv.AmountRemaining = 0
	inv.StatusTransitions.VoidedAt = &now

	if err := t.repo.Put(r.Context(), kindInvoice, inv.ID, inv); err != nil {
		writeStripeError(w, http.StatusInternalServerError, "api_error", "Failed to void invoice.", "", "")
		return
	}
	t.emitEvent(r.Context(), "invoice.voided", inv, nil, meta)
	saasutil.WriteJSON(w, http.StatusOK, inv)
}

// ============================================================================
// 7. Events (/v1/events) & Webhook Endpoints (/v1/webhook_endpoints)
// ============================================================================

func (t *Twin) routeEvents(w http.ResponseWriter, r *http.Request, tail []string, _ reqMeta) {
	if len(tail) == 0 && r.Method == http.MethodGet {
		t.listEvents(w, r)
		return
	}
	if len(tail) == 1 && r.Method == http.MethodGet {
		t.getEvent(w, r, tail[0])
		return
	}
	writeStripeError(w, http.StatusNotFound, "invalid_request_error", fmt.Sprintf("Unrecognized request URL (%s: %s).", r.Method, r.URL.Path), "", "")
}

func (t *Twin) listEvents(w http.ResponseWriter, r *http.Request) {
	items, err := loadAll(r.Context(), t.repo, kindEvent,
		func(v Event) string { return v.ID },
		func(v Event) int64 { return v.Created },
	)
	if err != nil {
		writeStripeError(w, http.StatusInternalServerError, "api_error", "Failed to list events.", "", "")
		return
	}

	q := r.URL.Query()
	typeFilter := strings.TrimSpace(q.Get("type"))
	typesFilter := queryStringSlice(q, "types")
	typeSet := map[string]bool{}
	for _, tf := range typesFilter {
		typeSet[tf] = true
	}
	cf := parseCreatedFilter(q)

	filtered := make([]stripeItem[Event], 0, len(items))
	for _, it := range items {
		if typeFilter != "" && it.val.Type != typeFilter {
			continue
		}
		if len(typeSet) > 0 && !typeSet[it.val.Type] {
			continue
		}
		if !cf.matches(it.val.Created) {
			continue
		}
		filtered = append(filtered, it)
	}

	page, hasMore, apiErr := paginateCursor(r, filtered)
	if apiErr != nil {
		writeStripeError(w, http.StatusBadRequest, apiErr.Type, apiErr.Message, apiErr.Code, apiErr.Param)
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, ListResponse{
		Object:  "list",
		Data:    page,
		HasMore: hasMore,
		URL:     "/v1/events",
	})
}

func (t *Twin) getEvent(w http.ResponseWriter, r *http.Request, id string) {
	var ev Event
	if err := t.repo.Get(r.Context(), kindEvent, id, &ev); err != nil {
		if isNotFound(err) {
			writeStripeError(w, http.StatusNotFound, "invalid_request_error", fmt.Sprintf("No such event: '%s'", id), "resource_missing", "id")
			return
		}
		writeStripeError(w, http.StatusInternalServerError, "api_error", "Failed to retrieve event.", "", "")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, ev)
}

func (t *Twin) routeWebhookEndpoints(w http.ResponseWriter, r *http.Request, tail []string, meta reqMeta) {
	if len(tail) == 0 {
		switch r.Method {
		case http.MethodGet:
			t.listWebhookEndpoints(w, r)
		case http.MethodPost:
			t.createWebhookEndpoint(w, r)
		default:
			writeStripeError(w, http.StatusMethodNotAllowed, "invalid_request_error", "Method not allowed.", "", "")
		}
		return
	}
	if len(tail) == 1 {
		id := tail[0]
		switch r.Method {
		case http.MethodGet:
			t.getWebhookEndpoint(w, r, id)
		case http.MethodPost:
			t.updateWebhookEndpoint(w, r, id)
		case http.MethodDelete:
			t.deleteWebhookEndpoint(w, r, id, meta)
		default:
			writeStripeError(w, http.StatusMethodNotAllowed, "invalid_request_error", "Method not allowed.", "", "")
		}
		return
	}
	writeStripeError(w, http.StatusNotFound, "invalid_request_error", fmt.Sprintf("Unrecognized request URL (%s: %s).", r.Method, r.URL.Path), "", "")
}

func (t *Twin) listWebhookEndpoints(w http.ResponseWriter, r *http.Request) {
	items, err := loadAll(r.Context(), t.repo, kindWebhookEndpoint,
		func(v WebhookEndpoint) string { return v.ID },
		func(v WebhookEndpoint) int64 { return v.Created },
	)
	if err != nil {
		writeStripeError(w, http.StatusInternalServerError, "api_error", "Failed to list webhook endpoints.", "", "")
		return
	}
	for i := range items {
		items[i].val = items[i].val.redacted()
	}

	page, hasMore, apiErr := paginateCursor(r, items)
	if apiErr != nil {
		writeStripeError(w, http.StatusBadRequest, apiErr.Type, apiErr.Message, apiErr.Code, apiErr.Param)
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, ListResponse{
		Object:  "list",
		Data:    page,
		HasMore: hasMore,
		URL:     "/v1/webhook_endpoints",
	})
}

func (t *Twin) createWebhookEndpoint(w http.ResponseWriter, r *http.Request) {
	params, _, err := parseStripeBody(r)
	if err != nil {
		writeStripeError(w, http.StatusBadRequest, "invalid_request_error", "Invalid request body: "+err.Error(), "", "")
		return
	}

	targetURL := strParam(params, "url")
	if targetURL == "" {
		writeStripeError(w, http.StatusBadRequest, "invalid_request_error", "Missing required param: url.", "parameter_missing", "url")
		return
	}
	enabledEvents := stringSliceParam(params, "enabled_events")
	if len(enabledEvents) == 0 {
		writeStripeError(w, http.StatusBadRequest, "invalid_request_error", "Missing required param: enabled_events.", "parameter_missing", "enabled_events")
		return
	}

	secret := strParam(params, "secret")
	if secret == "" {
		secret = saasutil.RandomID("whsec_", 16)
	}
	apiVer := strParam(params, "api_version")
	if apiVer == "" {
		apiVer = DefaultAPIVersion
	}
	disabled, _ := boolParam(params, "disabled", false)
	status := "enabled"
	if disabled {
		status = "disabled"
	}

	ep := WebhookEndpoint{
		ID:            saasutil.RandomID("we_", 10),
		Object:        "webhook_endpoint",
		APIVersion:    apiVer,
		Created:       time.Now().Unix(),
		Description:   strParam(params, "description"),
		EnabledEvents: enabledEvents,
		Livemode:      false,
		Metadata:      mergeMetadata(nil, params),
		Secret:        secret,
		Status:        status,
		URL:           targetURL,
	}

	if err := t.repo.Put(r.Context(), kindWebhookEndpoint, ep.ID, ep); err != nil {
		writeStripeError(w, http.StatusInternalServerError, "api_error", "Failed to save webhook endpoint.", "", "")
		return
	}
	// Per Stripe API docs, the signing secret is returned ONLY on creation.
	saasutil.WriteJSON(w, http.StatusOK, ep)
}

func (t *Twin) getWebhookEndpoint(w http.ResponseWriter, r *http.Request, id string) {
	var ep WebhookEndpoint
	if err := t.repo.Get(r.Context(), kindWebhookEndpoint, id, &ep); err != nil {
		if isNotFound(err) {
			writeStripeError(w, http.StatusNotFound, "invalid_request_error", fmt.Sprintf("No such webhook endpoint: '%s'", id), "resource_missing", "id")
			return
		}
		writeStripeError(w, http.StatusInternalServerError, "api_error", "Failed to retrieve webhook endpoint.", "", "")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, ep.redacted())
}

func (t *Twin) updateWebhookEndpoint(w http.ResponseWriter, r *http.Request, id string) {
	var ep WebhookEndpoint
	if err := t.repo.Get(r.Context(), kindWebhookEndpoint, id, &ep); err != nil {
		if isNotFound(err) {
			writeStripeError(w, http.StatusNotFound, "invalid_request_error", fmt.Sprintf("No such webhook endpoint: '%s'", id), "resource_missing", "id")
			return
		}
		writeStripeError(w, http.StatusInternalServerError, "api_error", "Failed to retrieve webhook endpoint.", "", "")
		return
	}
	params, _, err := parseStripeBody(r)
	if err != nil {
		writeStripeError(w, http.StatusBadRequest, "invalid_request_error", "Invalid request body: "+err.Error(), "", "")
		return
	}
	if hasParam(params, "url") {
		ep.URL = strParam(params, "url")
	}
	if hasParam(params, "description") {
		ep.Description = strParam(params, "description")
	}
	if evs := stringSliceParam(params, "enabled_events"); len(evs) > 0 {
		ep.EnabledEvents = evs
	}
	if disabled, ok := boolParam(params, "disabled", ep.Status == "disabled"); ok {
		if disabled {
			ep.Status = "disabled"
		} else {
			ep.Status = "enabled"
		}
	}
	if hasParam(params, "metadata") {
		ep.Metadata = mergeMetadata(ep.Metadata, params)
	}
	if err := t.repo.Put(r.Context(), kindWebhookEndpoint, ep.ID, ep); err != nil {
		writeStripeError(w, http.StatusInternalServerError, "api_error", "Failed to update webhook endpoint.", "", "")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, ep.redacted())
}

func (t *Twin) deleteWebhookEndpoint(w http.ResponseWriter, r *http.Request, id string, _ reqMeta) {
	var ep WebhookEndpoint
	if err := t.repo.Get(r.Context(), kindWebhookEndpoint, id, &ep); err != nil {
		if isNotFound(err) {
			writeStripeError(w, http.StatusNotFound, "invalid_request_error", fmt.Sprintf("No such webhook endpoint: '%s'", id), "resource_missing", "id")
			return
		}
		writeStripeError(w, http.StatusInternalServerError, "api_error", "Failed to retrieve webhook endpoint.", "", "")
		return
	}
	_, _ = t.repo.Delete(r.Context(), kindWebhookEndpoint, id)
	saasutil.WriteJSON(w, http.StatusOK, DeleteResponse{
		ID:      id,
		Object:  "webhook_endpoint",
		Deleted: true,
	})
}

func copyStringMap(src map[string]string) map[string]string {
	out := make(map[string]string, len(src))
	for k, v := range src {
		out[k] = v
	}
	return out
}
