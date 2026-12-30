package shopify

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"

	"github.com/dustinnoe/simverse/internal/store"
	"github.com/dustinnoe/simverse/internal/twins/saas/saasutil"
)

// routeREST dispatches authenticated Shopify Admin REST API requests under /admin/api/{version}/...
func (t *Twin) routeREST(w http.ResponseWriter, r *http.Request, apiVersion, subPath string) {
	// Strip leading "/" and split segments.
	clean := strings.TrimPrefix(subPath, "/")
	parts := strings.Split(clean, "/")

	switch parts[0] {
	case "shop.json":
		if len(parts) == 1 {
			t.handleShop(w, r)
			return
		}
	case "products.json":
		if len(parts) == 1 {
			t.handleProducts(w, r, apiVersion)
			return
		}
	case "products":
		if len(parts) == 2 && parts[1] == "count.json" {
			t.handleProductsCount(w, r)
			return
		}
		if len(parts) == 2 && strings.HasSuffix(parts[1], ".json") {
			id, err := parseJSONID(parts[1])
			if err != nil {
				writeShopifyError(w, http.StatusBadRequest, "Invalid product id")
				return
			}
			t.handleProductByID(w, r, apiVersion, id)
			return
		}
	case "variants":
		if len(parts) == 2 && strings.HasSuffix(parts[1], ".json") {
			id, err := parseJSONID(parts[1])
			if err != nil {
				writeShopifyError(w, http.StatusBadRequest, "Invalid variant id")
				return
			}
			t.handleVariantByID(w, r, apiVersion, id)
			return
		}
	case "locations.json":
		if len(parts) == 1 {
			t.handleLocations(w, r)
			return
		}
	case "locations":
		if len(parts) == 2 && strings.HasSuffix(parts[1], ".json") {
			id, err := parseJSONID(parts[1])
			if err != nil {
				writeShopifyError(w, http.StatusBadRequest, "Invalid location id")
				return
			}
			t.handleLocationByID(w, r, id)
			return
		}
	case "inventory_levels.json":
		if len(parts) == 1 {
			t.handleInventoryLevels(w, r)
			return
		}
	case "inventory_levels":
		if len(parts) == 2 && parts[1] == "set.json" {
			t.handleInventoryLevelSet(w, r, apiVersion)
			return
		}
		if len(parts) == 2 && parts[1] == "adjust.json" {
			t.handleInventoryLevelAdjust(w, r, apiVersion)
			return
		}
	case "customers.json":
		if len(parts) == 1 {
			t.handleCustomers(w, r, apiVersion)
			return
		}
	case "customers":
		if len(parts) == 2 && parts[1] == "search.json" {
			t.handleCustomersSearch(w, r)
			return
		}
		if len(parts) == 2 && strings.HasSuffix(parts[1], ".json") {
			id, err := parseJSONID(parts[1])
			if err != nil {
				writeShopifyError(w, http.StatusBadRequest, "Invalid customer id")
				return
			}
			t.handleCustomerByID(w, r, apiVersion, id)
			return
		}
	case "orders.json":
		if len(parts) == 1 {
			t.handleOrders(w, r, apiVersion)
			return
		}
	case "orders":
		if len(parts) == 2 && strings.HasSuffix(parts[1], ".json") {
			id, err := parseJSONID(parts[1])
			if err != nil {
				writeShopifyError(w, http.StatusBadRequest, "Invalid order id")
				return
			}
			t.handleOrderByID(w, r, apiVersion, id)
			return
		}
		if len(parts) == 3 {
			orderID, err := strconv.ParseInt(parts[1], 10, 64)
			if err != nil {
				writeShopifyError(w, http.StatusBadRequest, "Invalid order id")
				return
			}
			switch parts[2] {
			case "cancel.json":
				t.handleOrderCancel(w, r, apiVersion, orderID)
				return
			case "close.json":
				t.handleOrderClose(w, r, apiVersion, orderID)
				return
			case "fulfillments.json":
				t.handleOrderFulfillments(w, r, apiVersion, orderID)
				return
			case "refunds.json":
				t.handleOrderRefunds(w, r, apiVersion, orderID)
				return
			}
		}
	case "webhooks.json":
		if len(parts) == 1 {
			t.handleWebhooks(w, r, apiVersion)
			return
		}
	case "webhooks":
		if len(parts) == 2 && strings.HasSuffix(parts[1], ".json") {
			id, err := parseJSONID(parts[1])
			if err != nil {
				writeShopifyError(w, http.StatusBadRequest, "Invalid webhook id")
				return
			}
			t.handleWebhookByID(w, r, id)
			return
		}
	}

	writeShopifyError(w, http.StatusNotFound, "Not Found")
}

func parseJSONID(segment string) (int64, error) {
	return strconv.ParseInt(strings.TrimSuffix(segment, ".json"), 10, 64)
}

// --- Shop ---

func (t *Twin) handleShop(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeShopifyError(w, http.StatusMethodNotAllowed, "Method Not Allowed")
		return
	}
	t.mu.Lock()
	shop := t.ensureShopLocked(r.Context())
	t.mu.Unlock()
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{"shop": shop})
}

// --- Products & Variants ---

func (t *Twin) handleProductsCount(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeShopifyError(w, http.StatusMethodNotAllowed, "Method Not Allowed")
		return
	}
	t.mu.Lock()
	products, err := t.listProductsLocked(r.Context())
	t.mu.Unlock()
	if err != nil {
		writeShopifyError(w, http.StatusInternalServerError, err.Error())
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{"count": len(products)})
}

func (t *Twin) handleProducts(w http.ResponseWriter, r *http.Request, apiVersion string) {
	switch r.Method {
	case http.MethodGet:
		t.mu.Lock()
		products, err := t.listProductsLocked(r.Context())
		t.mu.Unlock()
		if err != nil {
			writeShopifyError(w, http.StatusInternalServerError, err.Error())
			return
		}
		q := r.URL.Query()
		idSet := parseIDSet(q.Get("ids"))
		statusFilter := strings.ToLower(strings.TrimSpace(q.Get("status")))
		vendorFilter := strings.ToLower(strings.TrimSpace(q.Get("vendor")))
		typeFilter := strings.ToLower(strings.TrimSpace(q.Get("product_type")))
		handleFilter := strings.ToLower(strings.TrimSpace(q.Get("handle")))
		titleFilter := strings.ToLower(strings.TrimSpace(q.Get("title")))
		sinceID, _ := strconv.ParseInt(strings.TrimSpace(q.Get("since_id")), 10, 64)
		limit := saasutil.IntQuery(r, "limit", 50, 250)

		filtered := make([]Product, 0, len(products))
		for _, p := range products {
			if idSet != nil && !idSet[p.ID] {
				continue
			}
			if sinceID > 0 && p.ID <= sinceID {
				continue
			}
			if statusFilter != "" && strings.ToLower(p.Status) != statusFilter {
				continue
			}
			if vendorFilter != "" && strings.ToLower(p.Vendor) != vendorFilter {
				continue
			}
			if typeFilter != "" && strings.ToLower(p.ProductType) != typeFilter {
				continue
			}
			if handleFilter != "" && strings.ToLower(p.Handle) != handleFilter {
				continue
			}
			if titleFilter != "" && !strings.Contains(strings.ToLower(p.Title), titleFilter) {
				continue
			}
			filtered = append(filtered, p)
		}
		page, _ := saasutil.PaginateSlice(filtered, 0, limit)
		saasutil.WriteJSON(w, http.StatusOK, map[string]any{"products": page})

	case http.MethodPost:
		var env struct {
			Product Product `json:"product"`
		}
		if err := saasutil.DecodeJSON(r, &env); err != nil {
			writeShopifyError(w, http.StatusBadRequest, "Invalid JSON payload")
			return
		}
		if strings.TrimSpace(env.Product.Title) == "" {
			writeShopifyError(w, http.StatusUnprocessableEntity, map[string]any{
				"title": []string{"can't be blank"},
			})
			return
		}
		ctx := r.Context()
		now := store.NowUTC()

		t.mu.Lock()
		shop := t.ensureShopLocked(ctx)
		counters := t.loadCounters(ctx)
		p := t.normalizeProductLocked(env.Product, &counters, now)
		if err := t.repo.Put(ctx, kindProduct, strconv.FormatInt(p.ID, 10), p); err != nil {
			t.mu.Unlock()
			writeShopifyError(w, http.StatusInternalServerError, err.Error())
			return
		}
		for _, v := range p.Variants {
			lvl := InventoryLevel{
				InventoryItemID:   v.InventoryItemID,
				LocationID:        shop.PrimaryLocationID,
				Available:         v.InventoryQuantity,
				UpdatedAt:         now,
				AdminGraphQLAPIID: invLevelGID(v.InventoryItemID, shop.PrimaryLocationID),
			}
			_ = t.repo.Put(ctx, kindInventoryLevel, invLevelKey(lvl.InventoryItemID, lvl.LocationID), lvl)
		}
		_ = t.saveCounters(ctx, counters)
		t.dispatchWebhookLocked(ctx, "products/create", p, apiVersion)
		t.mu.Unlock()

		saasutil.WriteJSON(w, http.StatusCreated, map[string]any{"product": p})

	default:
		writeShopifyError(w, http.StatusMethodNotAllowed, "Method Not Allowed")
	}
}

func (t *Twin) handleProductByID(w http.ResponseWriter, r *http.Request, apiVersion string, id int64) {
	ctx := r.Context()
	switch r.Method {
	case http.MethodGet:
		t.mu.Lock()
		p, err := t.getProductLocked(ctx, id)
		t.mu.Unlock()
		if err != nil {
			if isNotFound(err) {
				writeShopifyError(w, http.StatusNotFound, "Not Found")
				return
			}
			writeShopifyError(w, http.StatusInternalServerError, err.Error())
			return
		}
		saasutil.WriteJSON(w, http.StatusOK, map[string]any{"product": p})

	case http.MethodPut:
		var env struct {
			Product map[string]any `json:"product"`
		}
		if err := saasutil.DecodeJSON(r, &env); err != nil || env.Product == nil {
			writeShopifyError(w, http.StatusBadRequest, "Invalid JSON payload")
			return
		}
		now := store.NowUTC()
		t.mu.Lock()
		p, err := t.getProductLocked(ctx, id)
		if err != nil {
			t.mu.Unlock()
			if isNotFound(err) {
				writeShopifyError(w, http.StatusNotFound, "Not Found")
				return
			}
			writeShopifyError(w, http.StatusInternalServerError, err.Error())
			return
		}
		if v, ok := env.Product["title"].(string); ok {
			if strings.TrimSpace(v) == "" {
				t.mu.Unlock()
				writeShopifyError(w, http.StatusUnprocessableEntity, map[string]any{
					"title": []string{"can't be blank"},
				})
				return
			}
			p.Title = v
		}
		if v, ok := env.Product["body_html"].(string); ok {
			p.BodyHTML = v
		}
		if v, ok := env.Product["vendor"].(string); ok {
			p.Vendor = v
		}
		if v, ok := env.Product["product_type"].(string); ok {
			p.ProductType = v
		}
		if v, ok := env.Product["handle"].(string); ok && strings.TrimSpace(v) != "" {
			p.Handle = strings.TrimSpace(v)
		}
		if v, ok := env.Product["status"].(string); ok && strings.TrimSpace(v) != "" {
			p.Status = strings.ToLower(strings.TrimSpace(v))
		}
		if v, ok := env.Product["tags"].(string); ok {
			p.Tags = v
		}
		if rawVars, ok := env.Product["variants"]; ok {
			if b, err := json.Marshal(rawVars); err == nil {
				var vars []Variant
				if err := json.Unmarshal(b, &vars); err == nil && len(vars) > 0 {
					counters := t.loadCounters(ctx)
					p.Variants = vars
					p = t.normalizeProductLocked(p, &counters, now)
					_ = t.saveCounters(ctx, counters)
				}
			}
		}
		p.UpdatedAt = now
		if err := t.repo.Put(ctx, kindProduct, strconv.FormatInt(p.ID, 10), p); err != nil {
			t.mu.Unlock()
			writeShopifyError(w, http.StatusInternalServerError, err.Error())
			return
		}
		t.dispatchWebhookLocked(ctx, "products/update", p, apiVersion)
		t.mu.Unlock()

		saasutil.WriteJSON(w, http.StatusOK, map[string]any{"product": p})

	case http.MethodDelete:
		t.mu.Lock()
		p, err := t.getProductLocked(ctx, id)
		if err != nil {
			t.mu.Unlock()
			if isNotFound(err) {
				writeShopifyError(w, http.StatusNotFound, "Not Found")
				return
			}
			writeShopifyError(w, http.StatusInternalServerError, err.Error())
			return
		}
		_, _ = t.repo.Delete(ctx, kindProduct, strconv.FormatInt(id, 10))
		// Remove associated inventory levels for deleted product variants.
		if levels, err := t.listInventoryLevelsLocked(ctx); err == nil {
			itemIDs := make(map[int64]bool, len(p.Variants))
			for _, v := range p.Variants {
				itemIDs[v.InventoryItemID] = true
			}
			for _, lvl := range levels {
				if itemIDs[lvl.InventoryItemID] {
					_, _ = t.repo.Delete(ctx, kindInventoryLevel, invLevelKey(lvl.InventoryItemID, lvl.LocationID))
				}
			}
		}
		t.dispatchWebhookLocked(ctx, "products/delete", map[string]any{"id": id}, apiVersion)
		t.mu.Unlock()

		saasutil.WriteJSON(w, http.StatusOK, map[string]any{})

	default:
		writeShopifyError(w, http.StatusMethodNotAllowed, "Method Not Allowed")
	}
}

func (t *Twin) handleVariantByID(w http.ResponseWriter, r *http.Request, apiVersion string, variantID int64) {
	ctx := r.Context()
	switch r.Method {
	case http.MethodGet:
		t.mu.Lock()
		p, idx, found := t.findVariantLocked(ctx, variantID)
		t.mu.Unlock()
		if !found {
			writeShopifyError(w, http.StatusNotFound, "Not Found")
			return
		}
		saasutil.WriteJSON(w, http.StatusOK, map[string]any{"variant": p.Variants[idx]})

	case http.MethodPut:
		var env struct {
			Variant map[string]any `json:"variant"`
		}
		if err := saasutil.DecodeJSON(r, &env); err != nil || env.Variant == nil {
			writeShopifyError(w, http.StatusBadRequest, "Invalid JSON payload")
			return
		}
		now := store.NowUTC()
		t.mu.Lock()
		p, idx, found := t.findVariantLocked(ctx, variantID)
		if !found {
			t.mu.Unlock()
			writeShopifyError(w, http.StatusNotFound, "Not Found")
			return
		}
		v := &p.Variants[idx]
		if s, ok := env.Variant["title"].(string); ok {
			v.Title = s
		}
		if s, ok := env.Variant["price"].(string); ok {
			v.Price = formatMoney(parseMoney(s))
		} else if f, ok := env.Variant["price"].(float64); ok {
			v.Price = formatMoney(f)
		}
		if s, ok := env.Variant["compare_at_price"].(string); ok {
			v.CompareAtPrice = formatMoney(parseMoney(s))
		}
		if s, ok := env.Variant["sku"].(string); ok {
			v.SKU = s
		}
		if s, ok := env.Variant["barcode"].(string); ok {
			v.Barcode = s
		}
		if s, ok := env.Variant["option1"].(string); ok {
			v.Option1 = s
		}
		if s, ok := env.Variant["option2"].(string); ok {
			v.Option2 = s
		}
		if s, ok := env.Variant["option3"].(string); ok {
			v.Option3 = s
		}
		if s, ok := env.Variant["inventory_policy"].(string); ok {
			v.InventoryPolicy = s
		}
		if s, ok := env.Variant["inventory_management"].(string); ok {
			v.InventoryManagement = s
		}
		if b, ok := env.Variant["taxable"].(bool); ok {
			v.Taxable = b
		}
		if b, ok := env.Variant["requires_shipping"].(bool); ok {
			v.RequiresShipping = b
		}
		if f, ok := env.Variant["weight"].(float64); ok {
			v.Weight = f
		}
		if s, ok := env.Variant["weight_unit"].(string); ok {
			v.WeightUnit = s
		}
		if f, ok := env.Variant["inventory_quantity"].(float64); ok {
			v.InventoryQuantity = int(f)
			shop := t.ensureShopLocked(ctx)
			lvl := InventoryLevel{
				InventoryItemID:   v.InventoryItemID,
				LocationID:        shop.PrimaryLocationID,
				Available:         v.InventoryQuantity,
				UpdatedAt:         now,
				AdminGraphQLAPIID: invLevelGID(v.InventoryItemID, shop.PrimaryLocationID),
			}
			_ = t.repo.Put(ctx, kindInventoryLevel, invLevelKey(lvl.InventoryItemID, lvl.LocationID), lvl)
		}
		v.UpdatedAt = now
		p.UpdatedAt = now
		updated := *v
		if err := t.repo.Put(ctx, kindProduct, strconv.FormatInt(p.ID, 10), p); err != nil {
			t.mu.Unlock()
			writeShopifyError(w, http.StatusInternalServerError, err.Error())
			return
		}
		t.dispatchWebhookLocked(ctx, "products/update", p, apiVersion)
		t.mu.Unlock()

		saasutil.WriteJSON(w, http.StatusOK, map[string]any{"variant": updated})

	default:
		writeShopifyError(w, http.StatusMethodNotAllowed, "Method Not Allowed")
	}
}

// --- Locations & Inventory ---

func (t *Twin) handleLocations(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeShopifyError(w, http.StatusMethodNotAllowed, "Method Not Allowed")
		return
	}
	ctx := r.Context()
	t.mu.Lock()
	_ = t.ensureShopLocked(ctx)
	locs, err := t.listLocationsLocked(ctx)
	t.mu.Unlock()
	if err != nil {
		writeShopifyError(w, http.StatusInternalServerError, err.Error())
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{"locations": locs})
}

func (t *Twin) handleLocationByID(w http.ResponseWriter, r *http.Request, id int64) {
	if r.Method != http.MethodGet {
		writeShopifyError(w, http.StatusMethodNotAllowed, "Method Not Allowed")
		return
	}
	ctx := r.Context()
	t.mu.Lock()
	_ = t.ensureShopLocked(ctx)
	loc, err := t.getLocationLocked(ctx, id)
	t.mu.Unlock()
	if err != nil {
		if isNotFound(err) {
			writeShopifyError(w, http.StatusNotFound, "Not Found")
			return
		}
		writeShopifyError(w, http.StatusInternalServerError, err.Error())
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{"location": loc})
}

func (t *Twin) handleInventoryLevels(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeShopifyError(w, http.StatusMethodNotAllowed, "Method Not Allowed")
		return
	}
	t.mu.Lock()
	levels, err := t.listInventoryLevelsLocked(r.Context())
	t.mu.Unlock()
	if err != nil {
		writeShopifyError(w, http.StatusInternalServerError, err.Error())
		return
	}
	q := r.URL.Query()
	itemSet := parseIDSet(q.Get("inventory_item_ids"))
	locSet := parseIDSet(q.Get("location_ids"))
	limit := saasutil.IntQuery(r, "limit", 50, 250)

	filtered := make([]InventoryLevel, 0, len(levels))
	for _, lvl := range levels {
		if itemSet != nil && !itemSet[lvl.InventoryItemID] {
			continue
		}
		if locSet != nil && !locSet[lvl.LocationID] {
			continue
		}
		filtered = append(filtered, lvl)
	}
	page, _ := saasutil.PaginateSlice(filtered, 0, limit)
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{"inventory_levels": page})
}

func (t *Twin) handleInventoryLevelSet(w http.ResponseWriter, r *http.Request, apiVersion string) {
	if r.Method != http.MethodPost {
		writeShopifyError(w, http.StatusMethodNotAllowed, "Method Not Allowed")
		return
	}
	var req struct {
		LocationID      int64 `json:"location_id"`
		InventoryItemID int64 `json:"inventory_item_id"`
		Available       *int  `json:"available"`
	}
	if err := saasutil.DecodeJSON(r, &req); err != nil {
		writeShopifyError(w, http.StatusBadRequest, "Invalid JSON payload")
		return
	}
	if req.LocationID <= 0 || req.InventoryItemID <= 0 || req.Available == nil {
		writeShopifyError(w, http.StatusUnprocessableEntity, "location_id, inventory_item_id, and available are required")
		return
	}

	ctx := r.Context()
	now := store.NowUTC()
	t.mu.Lock()
	_ = t.ensureShopLocked(ctx)
	if _, err := t.getLocationLocked(ctx, req.LocationID); err != nil {
		t.mu.Unlock()
		writeShopifyError(w, http.StatusNotFound, "Location not found")
		return
	}
	lvl := InventoryLevel{
		InventoryItemID:   req.InventoryItemID,
		LocationID:        req.LocationID,
		Available:         *req.Available,
		UpdatedAt:         now,
		AdminGraphQLAPIID: invLevelGID(req.InventoryItemID, req.LocationID),
	}
	if err := t.repo.Put(ctx, kindInventoryLevel, invLevelKey(lvl.InventoryItemID, lvl.LocationID), lvl); err != nil {
		t.mu.Unlock()
		writeShopifyError(w, http.StatusInternalServerError, err.Error())
		return
	}
	t.syncVariantInventoryLocked(ctx, req.InventoryItemID, now)
	t.dispatchWebhookLocked(ctx, "inventory_levels/update", lvl, apiVersion)
	t.mu.Unlock()

	saasutil.WriteJSON(w, http.StatusOK, map[string]any{"inventory_level": lvl})
}

func (t *Twin) handleInventoryLevelAdjust(w http.ResponseWriter, r *http.Request, apiVersion string) {
	if r.Method != http.MethodPost {
		writeShopifyError(w, http.StatusMethodNotAllowed, "Method Not Allowed")
		return
	}
	var req struct {
		LocationID          int64 `json:"location_id"`
		InventoryItemID     int64 `json:"inventory_item_id"`
		AvailableAdjustment *int  `json:"available_adjustment"`
	}
	if err := saasutil.DecodeJSON(r, &req); err != nil {
		writeShopifyError(w, http.StatusBadRequest, "Invalid JSON payload")
		return
	}
	if req.LocationID <= 0 || req.InventoryItemID <= 0 || req.AvailableAdjustment == nil {
		writeShopifyError(w, http.StatusUnprocessableEntity, "location_id, inventory_item_id, and available_adjustment are required")
		return
	}

	ctx := r.Context()
	now := store.NowUTC()
	t.mu.Lock()
	_ = t.ensureShopLocked(ctx)
	if _, err := t.getLocationLocked(ctx, req.LocationID); err != nil {
		t.mu.Unlock()
		writeShopifyError(w, http.StatusNotFound, "Location not found")
		return
	}
	key := invLevelKey(req.InventoryItemID, req.LocationID)
	var lvl InventoryLevel
	if err := t.repo.Get(ctx, kindInventoryLevel, key, &lvl); err != nil {
		lvl = InventoryLevel{
			InventoryItemID:   req.InventoryItemID,
			LocationID:        req.LocationID,
			Available:         0,
			AdminGraphQLAPIID: invLevelGID(req.InventoryItemID, req.LocationID),
		}
	}
	lvl.Available += *req.AvailableAdjustment
	lvl.UpdatedAt = now
	if err := t.repo.Put(ctx, kindInventoryLevel, key, lvl); err != nil {
		t.mu.Unlock()
		writeShopifyError(w, http.StatusInternalServerError, err.Error())
		return
	}
	t.syncVariantInventoryLocked(ctx, req.InventoryItemID, now)
	t.dispatchWebhookLocked(ctx, "inventory_levels/update", lvl, apiVersion)
	t.mu.Unlock()

	saasutil.WriteJSON(w, http.StatusOK, map[string]any{"inventory_level": lvl})
}

// --- Customers ---

func (t *Twin) handleCustomers(w http.ResponseWriter, r *http.Request, apiVersion string) {
	ctx := r.Context()
	switch r.Method {
	case http.MethodGet:
		t.mu.Lock()
		customers, err := t.listCustomersLocked(ctx)
		t.mu.Unlock()
		if err != nil {
			writeShopifyError(w, http.StatusInternalServerError, err.Error())
			return
		}
		q := r.URL.Query()
		idSet := parseIDSet(q.Get("ids"))
		sinceID, _ := strconv.ParseInt(strings.TrimSpace(q.Get("since_id")), 10, 64)
		limit := saasutil.IntQuery(r, "limit", 50, 250)

		filtered := make([]Customer, 0, len(customers))
		for _, c := range customers {
			if idSet != nil && !idSet[c.ID] {
				continue
			}
			if sinceID > 0 && c.ID <= sinceID {
				continue
			}
			filtered = append(filtered, c)
		}
		page, _ := saasutil.PaginateSlice(filtered, 0, limit)
		saasutil.WriteJSON(w, http.StatusOK, map[string]any{"customers": page})

	case http.MethodPost:
		var env struct {
			Customer Customer `json:"customer"`
		}
		if err := saasutil.DecodeJSON(r, &env); err != nil {
			writeShopifyError(w, http.StatusBadRequest, "Invalid JSON payload")
			return
		}
		c := env.Customer
		if strings.TrimSpace(c.Email) == "" && strings.TrimSpace(c.FirstName) == "" &&
			strings.TrimSpace(c.LastName) == "" && strings.TrimSpace(c.Phone) == "" {
			writeShopifyError(w, http.StatusUnprocessableEntity, map[string]any{
				"base": []string{"Customer must have a name, phone number or email address"},
			})
			return
		}

		now := store.NowUTC()
		t.mu.Lock()
		if strings.TrimSpace(c.Email) != "" {
			existing, _ := t.listCustomersLocked(ctx)
			for _, ex := range existing {
				if strings.EqualFold(ex.Email, strings.TrimSpace(c.Email)) {
					t.mu.Unlock()
					writeShopifyError(w, http.StatusUnprocessableEntity, map[string]any{
						"email": []string{"has already been taken"},
					})
					return
				}
			}
		}
		shop := t.ensureShopLocked(ctx)
		counters := t.loadCounters(ctx)
		c = t.normalizeCustomerLocked(c, &counters, shop.Currency, now)
		if err := t.repo.Put(ctx, kindCustomer, strconv.FormatInt(c.ID, 10), c); err != nil {
			t.mu.Unlock()
			writeShopifyError(w, http.StatusInternalServerError, err.Error())
			return
		}
		_ = t.saveCounters(ctx, counters)
		t.dispatchWebhookLocked(ctx, "customers/create", c, apiVersion)
		t.mu.Unlock()

		saasutil.WriteJSON(w, http.StatusCreated, map[string]any{"customer": c})

	default:
		writeShopifyError(w, http.StatusMethodNotAllowed, "Method Not Allowed")
	}
}

func (t *Twin) handleCustomersSearch(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeShopifyError(w, http.StatusMethodNotAllowed, "Method Not Allowed")
		return
	}
	t.mu.Lock()
	customers, err := t.listCustomersLocked(r.Context())
	t.mu.Unlock()
	if err != nil {
		writeShopifyError(w, http.StatusInternalServerError, err.Error())
		return
	}
	query := strings.TrimSpace(r.URL.Query().Get("query"))
	limit := saasutil.IntQuery(r, "limit", 50, 250)

	matched := filterCustomersByQuery(customers, query)
	page, _ := saasutil.PaginateSlice(matched, 0, limit)
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{"customers": page})
}

func filterCustomersByQuery(customers []Customer, query string) []Customer {
	query = strings.TrimSpace(query)
	if query == "" {
		return customers
	}
	terms := strings.Fields(query)
	out := make([]Customer, 0, len(customers))
	for _, c := range customers {
		allMatch := true
		for _, term := range terms {
			if !customerMatchesTerm(c, term) {
				allMatch = false
				break
			}
		}
		if allMatch {
			out = append(out, c)
		}
	}
	return out
}

func customerMatchesTerm(c Customer, term string) bool {
	if idx := strings.IndexByte(term, ':'); idx > 0 {
		field := strings.ToLower(term[:idx])
		val := strings.ToLower(strings.Trim(term[idx+1:], `"'`))
		switch field {
		case "email":
			return strings.Contains(strings.ToLower(c.Email), val)
		case "first_name":
			return strings.Contains(strings.ToLower(c.FirstName), val)
		case "last_name":
			return strings.Contains(strings.ToLower(c.LastName), val)
		case "phone":
			return strings.Contains(strings.ToLower(c.Phone), val)
		case "state":
			return strings.EqualFold(c.State, val)
		case "tag", "tags":
			for _, tag := range splitTags(c.Tags) {
				if strings.EqualFold(tag, val) {
					return true
				}
			}
			return false
		case "country":
			for _, addr := range c.Addresses {
				if strings.EqualFold(addr.Country, val) || strings.EqualFold(addr.CountryCode, val) {
					return true
				}
			}
			return false
		}
	}
	needle := strings.ToLower(strings.Trim(term, `"'`))
	haystack := strings.ToLower(strings.Join([]string{
		c.FirstName, c.LastName, c.Email, c.Phone, c.Tags, c.Note, c.State,
	}, " "))
	return strings.Contains(haystack, needle)
}

func (t *Twin) handleCustomerByID(w http.ResponseWriter, r *http.Request, apiVersion string, id int64) {
	ctx := r.Context()
	switch r.Method {
	case http.MethodGet:
		t.mu.Lock()
		c, err := t.getCustomerLocked(ctx, id)
		t.mu.Unlock()
		if err != nil {
			if isNotFound(err) {
				writeShopifyError(w, http.StatusNotFound, "Not Found")
				return
			}
			writeShopifyError(w, http.StatusInternalServerError, err.Error())
			return
		}
		saasutil.WriteJSON(w, http.StatusOK, map[string]any{"customer": c})

	case http.MethodPut:
		var env struct {
			Customer map[string]any `json:"customer"`
		}
		if err := saasutil.DecodeJSON(r, &env); err != nil || env.Customer == nil {
			writeShopifyError(w, http.StatusBadRequest, "Invalid JSON payload")
			return
		}
		now := store.NowUTC()
		t.mu.Lock()
		c, err := t.getCustomerLocked(ctx, id)
		if err != nil {
			t.mu.Unlock()
			if isNotFound(err) {
				writeShopifyError(w, http.StatusNotFound, "Not Found")
				return
			}
			writeShopifyError(w, http.StatusInternalServerError, err.Error())
			return
		}
		if v, ok := env.Customer["email"].(string); ok {
			v = strings.TrimSpace(v)
			if v != "" && !strings.EqualFold(v, c.Email) {
				existing, _ := t.listCustomersLocked(ctx)
				for _, ex := range existing {
					if ex.ID != c.ID && strings.EqualFold(ex.Email, v) {
						t.mu.Unlock()
						writeShopifyError(w, http.StatusUnprocessableEntity, map[string]any{
							"email": []string{"has already been taken"},
						})
						return
					}
				}
			}
			c.Email = v
		}
		if v, ok := env.Customer["first_name"].(string); ok {
			c.FirstName = v
		}
		if v, ok := env.Customer["last_name"].(string); ok {
			c.LastName = v
		}
		if v, ok := env.Customer["phone"].(string); ok {
			c.Phone = v
		}
		if v, ok := env.Customer["state"].(string); ok && strings.TrimSpace(v) != "" {
			c.State = v
		}
		if v, ok := env.Customer["note"].(string); ok {
			c.Note = v
		}
		if v, ok := env.Customer["tags"].(string); ok {
			c.Tags = v
		}
		if v, ok := env.Customer["verified_email"].(bool); ok {
			c.VerifiedEmail = v
		}
		c.UpdatedAt = now
		if err := t.repo.Put(ctx, kindCustomer, strconv.FormatInt(c.ID, 10), c); err != nil {
			t.mu.Unlock()
			writeShopifyError(w, http.StatusInternalServerError, err.Error())
			return
		}
		t.dispatchWebhookLocked(ctx, "customers/update", c, apiVersion)
		t.mu.Unlock()

		saasutil.WriteJSON(w, http.StatusOK, map[string]any{"customer": c})

	case http.MethodDelete:
		t.mu.Lock()
		if _, err := t.getCustomerLocked(ctx, id); err != nil {
			t.mu.Unlock()
			if isNotFound(err) {
				writeShopifyError(w, http.StatusNotFound, "Not Found")
				return
			}
			writeShopifyError(w, http.StatusInternalServerError, err.Error())
			return
		}
		_, _ = t.repo.Delete(ctx, kindCustomer, strconv.FormatInt(id, 10))
		t.dispatchWebhookLocked(ctx, "customers/delete", map[string]any{"id": id}, apiVersion)
		t.mu.Unlock()

		saasutil.WriteJSON(w, http.StatusOK, map[string]any{})

	default:
		writeShopifyError(w, http.StatusMethodNotAllowed, "Method Not Allowed")
	}
}

// --- Orders, Fulfillments & Refunds ---

func (t *Twin) handleOrders(w http.ResponseWriter, r *http.Request, apiVersion string) {
	ctx := r.Context()
	switch r.Method {
	case http.MethodGet:
		t.mu.Lock()
		orders, err := t.listOrdersLocked(ctx)
		t.mu.Unlock()
		if err != nil {
			writeShopifyError(w, http.StatusInternalServerError, err.Error())
			return
		}
		q := r.URL.Query()
		idSet := parseIDSet(q.Get("ids"))
		statusFilter := strings.ToLower(strings.TrimSpace(q.Get("status")))
		finFilter := strings.ToLower(strings.TrimSpace(q.Get("financial_status")))
		fulFilter := strings.ToLower(strings.TrimSpace(q.Get("fulfillment_status")))
		nameFilter := strings.TrimSpace(q.Get("name"))
		sinceID, _ := strconv.ParseInt(strings.TrimSpace(q.Get("since_id")), 10, 64)
		limit := saasutil.IntQuery(r, "limit", 50, 250)

		filtered := make([]Order, 0, len(orders))
		for _, o := range orders {
			if idSet != nil && !idSet[o.ID] {
				continue
			}
			if sinceID > 0 && o.ID <= sinceID {
				continue
			}
			if nameFilter != "" && !strings.EqualFold(o.Name, nameFilter) {
				continue
			}
			switch statusFilter {
			case "open":
				if o.ClosedAt != nil || o.CancelledAt != nil {
					continue
				}
			case "closed":
				if o.ClosedAt == nil {
					continue
				}
			case "cancelled":
				if o.CancelledAt == nil {
					continue
				}
			}
			if finFilter != "" && finFilter != "any" && !strings.EqualFold(o.FinancialStatus, finFilter) {
				continue
			}
			if fulFilter != "" && fulFilter != "any" {
				cur := "unfulfilled"
				if o.FulfillmentStatus != nil && *o.FulfillmentStatus != "" {
					cur = strings.ToLower(*o.FulfillmentStatus)
				}
				if fulFilter == "shipped" {
					if cur != "fulfilled" {
						continue
					}
				} else if fulFilter == "unshipped" || fulFilter == "unfulfilled" {
					if cur != "unfulfilled" {
						continue
					}
				} else if cur != fulFilter {
					continue
				}
			}
			filtered = append(filtered, o)
		}
		page, _ := saasutil.PaginateSlice(filtered, 0, limit)
		saasutil.WriteJSON(w, http.StatusOK, map[string]any{"orders": page})

	case http.MethodPost:
		var env struct {
			Order Order `json:"order"`
		}
		if err := saasutil.DecodeJSON(r, &env); err != nil {
			writeShopifyError(w, http.StatusBadRequest, "Invalid JSON payload")
			return
		}
		if len(env.Order.LineItems) == 0 {
			writeShopifyError(w, http.StatusUnprocessableEntity, map[string]any{
				"order": []string{"Order must have at least one line item"},
			})
			return
		}

		now := store.NowUTC()
		t.mu.Lock()
		shop := t.ensureShopLocked(ctx)
		counters := t.loadCounters(ctx)
		o := t.normalizeOrderLocked(ctx, env.Order, &counters, shop.Currency, now)
		if err := t.repo.Put(ctx, kindOrder, strconv.FormatInt(o.ID, 10), o); err != nil {
			t.mu.Unlock()
			writeShopifyError(w, http.StatusInternalServerError, err.Error())
			return
		}
		// Update linked customer order stats if present.
		if o.Customer != nil && o.Customer.ID != 0 {
			if cust, err := t.getCustomerLocked(ctx, o.Customer.ID); err == nil {
				cust.OrdersCount++
				cust.TotalSpent = formatMoney(parseMoney(cust.TotalSpent) + parseMoney(o.TotalPrice))
				cust.UpdatedAt = now
				_ = t.repo.Put(ctx, kindCustomer, strconv.FormatInt(cust.ID, 10), cust)
				o.Customer = &cust
				_ = t.repo.Put(ctx, kindOrder, strconv.FormatInt(o.ID, 10), o)
			}
		}
		_ = t.saveCounters(ctx, counters)
		t.dispatchWebhookLocked(ctx, "orders/create", o, apiVersion)
		t.mu.Unlock()

		saasutil.WriteJSON(w, http.StatusCreated, map[string]any{"order": o})

	default:
		writeShopifyError(w, http.StatusMethodNotAllowed, "Method Not Allowed")
	}
}

func (t *Twin) handleOrderByID(w http.ResponseWriter, r *http.Request, apiVersion string, id int64) {
	ctx := r.Context()
	switch r.Method {
	case http.MethodGet:
		t.mu.Lock()
		o, err := t.getOrderLocked(ctx, id)
		t.mu.Unlock()
		if err != nil {
			if isNotFound(err) {
				writeShopifyError(w, http.StatusNotFound, "Not Found")
				return
			}
			writeShopifyError(w, http.StatusInternalServerError, err.Error())
			return
		}
		saasutil.WriteJSON(w, http.StatusOK, map[string]any{"order": o})

	case http.MethodPut:
		var env struct {
			Order map[string]any `json:"order"`
		}
		if err := saasutil.DecodeJSON(r, &env); err != nil || env.Order == nil {
			writeShopifyError(w, http.StatusBadRequest, "Invalid JSON payload")
			return
		}
		now := store.NowUTC()
		t.mu.Lock()
		o, err := t.getOrderLocked(ctx, id)
		if err != nil {
			t.mu.Unlock()
			if isNotFound(err) {
				writeShopifyError(w, http.StatusNotFound, "Not Found")
				return
			}
			writeShopifyError(w, http.StatusInternalServerError, err.Error())
			return
		}
		if v, ok := env.Order["note"].(string); ok {
			o.Note = v
		}
		if v, ok := env.Order["tags"].(string); ok {
			o.Tags = v
		}
		if v, ok := env.Order["email"].(string); ok {
			o.Email = v
		}
		if v, ok := env.Order["phone"].(string); ok {
			o.Phone = v
		}
		if v, ok := env.Order["financial_status"].(string); ok && strings.TrimSpace(v) != "" {
			o.FinancialStatus = strings.ToLower(strings.TrimSpace(v))
		}
		if rawFS, ok := env.Order["fulfillment_status"]; ok {
			if rawFS == nil {
				o.FulfillmentStatus = nil
			} else if s, ok := rawFS.(string); ok {
				if strings.TrimSpace(s) == "" {
					o.FulfillmentStatus = nil
				} else {
					o.FulfillmentStatus = strPtr(strings.ToLower(strings.TrimSpace(s)))
				}
			}
		}
		if v, ok := env.Order["buyer_accepts_marketing"].(bool); ok {
			o.BuyerAcceptsMarketing = v
		}
		if rawAddr, ok := env.Order["shipping_address"]; ok && rawAddr != nil {
			if b, err := json.Marshal(rawAddr); err == nil {
				var addr Address
				if err := json.Unmarshal(b, &addr); err == nil {
					o.ShippingAddress = &addr
				}
			}
		}
		if rawAddr, ok := env.Order["billing_address"]; ok && rawAddr != nil {
			if b, err := json.Marshal(rawAddr); err == nil {
				var addr Address
				if err := json.Unmarshal(b, &addr); err == nil {
					o.BillingAddress = &addr
				}
			}
		}
		o.UpdatedAt = now
		if err := t.repo.Put(ctx, kindOrder, strconv.FormatInt(o.ID, 10), o); err != nil {
			t.mu.Unlock()
			writeShopifyError(w, http.StatusInternalServerError, err.Error())
			return
		}
		t.dispatchWebhookLocked(ctx, "orders/updated", o, apiVersion)
		t.mu.Unlock()

		saasutil.WriteJSON(w, http.StatusOK, map[string]any{"order": o})

	case http.MethodDelete:
		t.mu.Lock()
		if _, err := t.getOrderLocked(ctx, id); err != nil {
			t.mu.Unlock()
			if isNotFound(err) {
				writeShopifyError(w, http.StatusNotFound, "Not Found")
				return
			}
			writeShopifyError(w, http.StatusInternalServerError, err.Error())
			return
		}
		_, _ = t.repo.Delete(ctx, kindOrder, strconv.FormatInt(id, 10))
		t.dispatchWebhookLocked(ctx, "orders/delete", map[string]any{"id": id}, apiVersion)
		t.mu.Unlock()

		saasutil.WriteJSON(w, http.StatusOK, map[string]any{})

	default:
		writeShopifyError(w, http.StatusMethodNotAllowed, "Method Not Allowed")
	}
}

func (t *Twin) handleOrderCancel(w http.ResponseWriter, r *http.Request, apiVersion string, id int64) {
	if r.Method != http.MethodPost {
		writeShopifyError(w, http.StatusMethodNotAllowed, "Method Not Allowed")
		return
	}
	var req struct {
		Reason string `json:"reason"`
	}
	_ = saasutil.DecodeJSON(r, &req)
	reason := strings.TrimSpace(req.Reason)
	if reason == "" {
		reason = "other"
	}

	ctx := r.Context()
	now := store.NowUTC()
	t.mu.Lock()
	o, err := t.getOrderLocked(ctx, id)
	if err != nil {
		t.mu.Unlock()
		if isNotFound(err) {
			writeShopifyError(w, http.StatusNotFound, "Not Found")
			return
		}
		writeShopifyError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if o.CancelledAt != nil {
		t.mu.Unlock()
		writeShopifyError(w, http.StatusUnprocessableEntity, "Order has already been cancelled")
		return
	}
	o.CancelledAt = strPtr(now)
	o.CancelReason = strPtr(reason)
	if o.ClosedAt == nil {
		o.ClosedAt = strPtr(now)
	}
	if strings.EqualFold(o.FinancialStatus, "paid") {
		o.FinancialStatus = "refunded"
	} else if o.FinancialStatus != "refunded" {
		o.FinancialStatus = "voided"
	}
	o.UpdatedAt = now
	if err := t.repo.Put(ctx, kindOrder, strconv.FormatInt(o.ID, 10), o); err != nil {
		t.mu.Unlock()
		writeShopifyError(w, http.StatusInternalServerError, err.Error())
		return
	}
	t.dispatchWebhookLocked(ctx, "orders/cancelled", o, apiVersion)
	t.mu.Unlock()

	saasutil.WriteJSON(w, http.StatusOK, map[string]any{"order": o})
}

func (t *Twin) handleOrderClose(w http.ResponseWriter, r *http.Request, apiVersion string, id int64) {
	if r.Method != http.MethodPost {
		writeShopifyError(w, http.StatusMethodNotAllowed, "Method Not Allowed")
		return
	}
	ctx := r.Context()
	now := store.NowUTC()
	t.mu.Lock()
	o, err := t.getOrderLocked(ctx, id)
	if err != nil {
		t.mu.Unlock()
		if isNotFound(err) {
			writeShopifyError(w, http.StatusNotFound, "Not Found")
			return
		}
		writeShopifyError(w, http.StatusInternalServerError, err.Error())
		return
	}
	o.ClosedAt = strPtr(now)
	o.UpdatedAt = now
	if err := t.repo.Put(ctx, kindOrder, strconv.FormatInt(o.ID, 10), o); err != nil {
		t.mu.Unlock()
		writeShopifyError(w, http.StatusInternalServerError, err.Error())
		return
	}
	t.dispatchWebhookLocked(ctx, "orders/updated", o, apiVersion)
	t.mu.Unlock()

	saasutil.WriteJSON(w, http.StatusOK, map[string]any{"order": o})
}

func (t *Twin) handleOrderFulfillments(w http.ResponseWriter, r *http.Request, apiVersion string, orderID int64) {
	ctx := r.Context()
	switch r.Method {
	case http.MethodGet:
		t.mu.Lock()
		o, err := t.getOrderLocked(ctx, orderID)
		t.mu.Unlock()
		if err != nil {
			if isNotFound(err) {
				writeShopifyError(w, http.StatusNotFound, "Not Found")
				return
			}
			writeShopifyError(w, http.StatusInternalServerError, err.Error())
			return
		}
		fulfillments := o.Fulfillments
		if fulfillments == nil {
			fulfillments = []Fulfillment{}
		}
		saasutil.WriteJSON(w, http.StatusOK, map[string]any{"fulfillments": fulfillments})

	case http.MethodPost:
		var env struct {
			Fulfillment struct {
				LocationID      int64    `json:"location_id"`
				TrackingCompany string   `json:"tracking_company"`
				TrackingNumber  string   `json:"tracking_number"`
				TrackingNumbers []string `json:"tracking_numbers"`
				TrackingURL     string   `json:"tracking_url"`
				TrackingURLs    []string `json:"tracking_urls"`
				NotifyCustomer  bool     `json:"notify_customer"`
				LineItems       []struct {
					ID       int64 `json:"id"`
					Quantity int   `json:"quantity"`
				} `json:"line_items"`
			} `json:"fulfillment"`
		}
		_ = saasutil.DecodeJSON(r, &env)

		now := store.NowUTC()
		t.mu.Lock()
		o, err := t.getOrderLocked(ctx, orderID)
		if err != nil {
			t.mu.Unlock()
			if isNotFound(err) {
				writeShopifyError(w, http.StatusNotFound, "Not Found")
				return
			}
			writeShopifyError(w, http.StatusInternalServerError, err.Error())
			return
		}
		if o.CancelledAt != nil {
			t.mu.Unlock()
			writeShopifyError(w, http.StatusUnprocessableEntity, "Cannot fulfill a cancelled order")
			return
		}
		shop := t.ensureShopLocked(ctx)
		counters := t.loadCounters(ctx)
		fid := counters.NextFulfillmentID
		counters.NextFulfillmentID++

		locID := env.Fulfillment.LocationID
		if locID == 0 {
			locID = shop.PrimaryLocationID
		}

		// Determine fulfilled line items.
		var fulfilledItems []LineItem
		if len(env.Fulfillment.LineItems) == 0 {
			// Fulfill all remaining line items.
			for i := range o.LineItems {
				if o.LineItems[i].FulfillableQuantity > 0 {
					itemCopy := o.LineItems[i]
					itemCopy.Quantity = o.LineItems[i].FulfillableQuantity
					itemCopy.FulfillableQuantity = 0
					itemCopy.FulfillmentStatus = strPtr("fulfilled")
					fulfilledItems = append(fulfilledItems, itemCopy)

					o.LineItems[i].FulfillableQuantity = 0
					o.LineItems[i].FulfillmentStatus = strPtr("fulfilled")
				}
			}
		} else {
			reqQty := make(map[int64]int, len(env.Fulfillment.LineItems))
			for _, reqLI := range env.Fulfillment.LineItems {
				reqQty[reqLI.ID] = reqLI.Quantity
			}
			for i := range o.LineItems {
				q, ok := reqQty[o.LineItems[i].ID]
				if !ok {
					continue
				}
				if q <= 0 || q > o.LineItems[i].FulfillableQuantity {
					q = o.LineItems[i].FulfillableQuantity
				}
				if q <= 0 {
					continue
				}
				itemCopy := o.LineItems[i]
				itemCopy.Quantity = q
				o.LineItems[i].FulfillableQuantity -= q
				if o.LineItems[i].FulfillableQuantity <= 0 {
					o.LineItems[i].FulfillableQuantity = 0
					o.LineItems[i].FulfillmentStatus = strPtr("fulfilled")
					itemCopy.FulfillmentStatus = strPtr("fulfilled")
				} else {
					o.LineItems[i].FulfillmentStatus = strPtr("partial")
					itemCopy.FulfillmentStatus = strPtr("partial")
				}
				fulfilledItems = append(fulfilledItems, itemCopy)
			}
		}

		trackingNums := env.Fulfillment.TrackingNumbers
		if env.Fulfillment.TrackingNumber != "" && len(trackingNums) == 0 {
			trackingNums = []string{env.Fulfillment.TrackingNumber}
		}
		trackingURLs := env.Fulfillment.TrackingURLs
		if env.Fulfillment.TrackingURL != "" && len(trackingURLs) == 0 {
			trackingURLs = []string{env.Fulfillment.TrackingURL}
		}

		f := Fulfillment{
			ID:                fid,
			OrderID:           o.ID,
			Status:            "success",
			LocationID:        locID,
			TrackingCompany:   env.Fulfillment.TrackingCompany,
			TrackingNumber:    env.Fulfillment.TrackingNumber,
			TrackingNumbers:   trackingNums,
			TrackingURL:       env.Fulfillment.TrackingURL,
			TrackingURLs:      trackingURLs,
			NotifyCustomer:    env.Fulfillment.NotifyCustomer,
			LineItems:         fulfilledItems,
			CreatedAt:         now,
			UpdatedAt:         now,
			AdminGraphQLAPIID: fulfillmentGID(fid),
		}
		o.Fulfillments = append(o.Fulfillments, f)

		allFulfilled := true
		for _, li := range o.LineItems {
			if li.FulfillableQuantity > 0 {
				allFulfilled = false
				break
			}
		}
		if allFulfilled {
			o.FulfillmentStatus = strPtr("fulfilled")
		} else {
			o.FulfillmentStatus = strPtr("partial")
		}
		o.UpdatedAt = now

		if err := t.repo.Put(ctx, kindOrder, strconv.FormatInt(o.ID, 10), o); err != nil {
			t.mu.Unlock()
			writeShopifyError(w, http.StatusInternalServerError, err.Error())
			return
		}
		_ = t.saveCounters(ctx, counters)
		t.dispatchWebhookLocked(ctx, "fulfillments/create", f, apiVersion)
		if allFulfilled {
			t.dispatchWebhookLocked(ctx, "orders/fulfilled", o, apiVersion)
		} else {
			t.dispatchWebhookLocked(ctx, "orders/partially_fulfilled", o, apiVersion)
		}
		t.mu.Unlock()

		saasutil.WriteJSON(w, http.StatusCreated, map[string]any{"fulfillment": f})

	default:
		writeShopifyError(w, http.StatusMethodNotAllowed, "Method Not Allowed")
	}
}

func (t *Twin) handleOrderRefunds(w http.ResponseWriter, r *http.Request, apiVersion string, orderID int64) {
	ctx := r.Context()
	switch r.Method {
	case http.MethodGet:
		t.mu.Lock()
		o, err := t.getOrderLocked(ctx, orderID)
		t.mu.Unlock()
		if err != nil {
			if isNotFound(err) {
				writeShopifyError(w, http.StatusNotFound, "Not Found")
				return
			}
			writeShopifyError(w, http.StatusInternalServerError, err.Error())
			return
		}
		refunds := o.Refunds
		if refunds == nil {
			refunds = []Refund{}
		}
		saasutil.WriteJSON(w, http.StatusOK, map[string]any{"refunds": refunds})

	case http.MethodPost:
		var env struct {
			Refund struct {
				Note            string           `json:"note"`
				Restock         bool             `json:"restock"`
				Currency        string           `json:"currency"`
				RefundLineItems []RefundLineItem `json:"refund_line_items"`
				Transactions    []Transaction    `json:"transactions"`
			} `json:"refund"`
		}
		if err := saasutil.DecodeJSON(r, &env); err != nil {
			writeShopifyError(w, http.StatusBadRequest, "Invalid JSON payload")
			return
		}

		now := store.NowUTC()
		t.mu.Lock()
		o, err := t.getOrderLocked(ctx, orderID)
		if err != nil {
			t.mu.Unlock()
			if isNotFound(err) {
				writeShopifyError(w, http.StatusNotFound, "Not Found")
				return
			}
			writeShopifyError(w, http.StatusInternalServerError, err.Error())
			return
		}
		counters := t.loadCounters(ctx)
		rid := counters.NextRefundID
		counters.NextRefundID++

		currency := env.Refund.Currency
		if currency == "" {
			currency = o.Currency
		}

		// Map line items by ID for subtotal calculation.
		lineItemMap := make(map[int64]LineItem, len(o.LineItems))
		for _, li := range o.LineItems {
			lineItemMap[li.ID] = li
		}

		refundLineItems := make([]RefundLineItem, 0, len(env.Refund.RefundLineItems))
		var lineItemRefundTotal float64
		for _, rli := range env.Refund.RefundLineItems {
			if rli.ID == 0 {
				rli.ID = counters.NextLineItemID
				counters.NextLineItemID++
			}
			if rli.Subtotal == "" {
				if li, ok := lineItemMap[rli.LineItemID]; ok {
					qty := rli.Quantity
					if qty <= 0 {
						qty = 1
					}
					rli.Quantity = qty
					rli.Subtotal = formatMoney(parseMoney(li.Price) * float64(qty))
				} else {
					rli.Subtotal = "0.00"
				}
			}
			lineItemRefundTotal += parseMoney(rli.Subtotal)
			refundLineItems = append(refundLineItems, rli)
		}

		// Compute prior refunded amount.
		var alreadyRefunded float64
		for _, existing := range o.Refunds {
			for _, tx := range existing.Transactions {
				alreadyRefunded += parseMoney(tx.Amount)
			}
		}

		transactions := make([]Transaction, 0, len(env.Refund.Transactions))
		var thisRefundAmount float64
		for _, tx := range env.Refund.Transactions {
			if tx.ID == 0 {
				tx.ID = counters.NextTransactionID
				counters.NextTransactionID++
			}
			tx.OrderID = o.ID
			if tx.Kind == "" {
				tx.Kind = "refund"
			}
			if tx.Status == "" {
				tx.Status = "success"
			}
			if tx.Currency == "" {
				tx.Currency = currency
			}
			tx.Amount = formatMoney(parseMoney(tx.Amount))
			thisRefundAmount += parseMoney(tx.Amount)
			transactions = append(transactions, tx)
		}

		if len(transactions) == 0 {
			amt := lineItemRefundTotal
			if amt <= 0 {
				remaining := parseMoney(o.TotalPrice) - alreadyRefunded
				if remaining > 0 {
					amt = remaining
				}
			}
			txID := counters.NextTransactionID
			counters.NextTransactionID++
			thisRefundAmount = amt
			transactions = append(transactions, Transaction{
				ID:       txID,
				OrderID:  o.ID,
				Kind:     "refund",
				Status:   "success",
				Amount:   formatMoney(amt),
				Currency: currency,
				Gateway:  "manual",
			})
		}

		ref := Refund{
			ID:                rid,
			OrderID:           o.ID,
			Note:              env.Refund.Note,
			Restock:           env.Refund.Restock,
			RefundLineItems:   refundLineItems,
			Transactions:      transactions,
			CreatedAt:         now,
			ProcessedAt:       now,
			AdminGraphQLAPIID: refundGID(rid),
		}
		o.Refunds = append(o.Refunds, ref)

		totalRefunded := alreadyRefunded + thisRefundAmount
		orderTotal := parseMoney(o.TotalPrice)
		if totalRefunded+0.005 >= orderTotal && orderTotal > 0 {
			o.FinancialStatus = "refunded"
		} else if totalRefunded > 0 {
			o.FinancialStatus = "partially_refunded"
		}
		o.UpdatedAt = now

		if err := t.repo.Put(ctx, kindOrder, strconv.FormatInt(o.ID, 10), o); err != nil {
			t.mu.Unlock()
			writeShopifyError(w, http.StatusInternalServerError, err.Error())
			return
		}
		_ = t.saveCounters(ctx, counters)
		t.dispatchWebhookLocked(ctx, "refunds/create", ref, apiVersion)
		t.dispatchWebhookLocked(ctx, "orders/updated", o, apiVersion)
		t.mu.Unlock()

		saasutil.WriteJSON(w, http.StatusCreated, map[string]any{"refund": ref})

	default:
		writeShopifyError(w, http.StatusMethodNotAllowed, "Method Not Allowed")
	}
}

// --- Webhooks ---

func (t *Twin) handleWebhooks(w http.ResponseWriter, r *http.Request, apiVersion string) {
	ctx := r.Context()
	switch r.Method {
	case http.MethodGet:
		t.mu.Lock()
		hooks, err := t.listWebhooksLocked(ctx)
		t.mu.Unlock()
		if err != nil {
			writeShopifyError(w, http.StatusInternalServerError, err.Error())
			return
		}
		topicFilter := strings.TrimSpace(r.URL.Query().Get("topic"))
		addrFilter := strings.TrimSpace(r.URL.Query().Get("address"))
		out := make([]webhookAPIResponse, 0, len(hooks))
		for _, wh := range hooks {
			if topicFilter != "" && wh.Topic != topicFilter {
				continue
			}
			if addrFilter != "" && wh.Address != addrFilter {
				continue
			}
			out = append(out, wh.public())
		}
		saasutil.WriteJSON(w, http.StatusOK, map[string]any{"webhooks": out})

	case http.MethodPost:
		var env struct {
			Webhook Webhook `json:"webhook"`
		}
		if err := saasutil.DecodeJSON(r, &env); err != nil {
			writeShopifyError(w, http.StatusBadRequest, "Invalid JSON payload")
			return
		}
		errs := map[string][]string{}
		if strings.TrimSpace(env.Webhook.Topic) == "" {
			errs["topic"] = []string{"can't be blank"}
		}
		if strings.TrimSpace(env.Webhook.Address) == "" {
			errs["address"] = []string{"can't be blank"}
		}
		if len(errs) > 0 {
			writeShopifyError(w, http.StatusUnprocessableEntity, errs)
			return
		}

		now := store.NowUTC()
		t.mu.Lock()
		counters := t.loadCounters(ctx)
		wh := env.Webhook
		wh.ID = counters.NextWebhookID
		counters.NextWebhookID++
		if wh.Format == "" {
			wh.Format = "json"
		}
		if wh.APIVersion == "" {
			wh.APIVersion = apiVersion
		}
		wh.CreatedAt = now
		wh.UpdatedAt = now
		if err := t.repo.Put(ctx, kindWebhook, strconv.FormatInt(wh.ID, 10), wh); err != nil {
			t.mu.Unlock()
			writeShopifyError(w, http.StatusInternalServerError, err.Error())
			return
		}
		_ = t.saveCounters(ctx, counters)
		t.mu.Unlock()

		saasutil.WriteJSON(w, http.StatusCreated, map[string]any{"webhook": wh.public()})

	default:
		writeShopifyError(w, http.StatusMethodNotAllowed, "Method Not Allowed")
	}
}

func (t *Twin) handleWebhookByID(w http.ResponseWriter, r *http.Request, id int64) {
	ctx := r.Context()
	switch r.Method {
	case http.MethodGet:
		t.mu.Lock()
		var wh Webhook
		err := t.repo.Get(ctx, kindWebhook, strconv.FormatInt(id, 10), &wh)
		t.mu.Unlock()
		if err != nil {
			if isNotFound(err) {
				writeShopifyError(w, http.StatusNotFound, "Not Found")
				return
			}
			writeShopifyError(w, http.StatusInternalServerError, err.Error())
			return
		}
		saasutil.WriteJSON(w, http.StatusOK, map[string]any{"webhook": wh.public()})

	case http.MethodDelete:
		t.mu.Lock()
		deleted, err := t.repo.Delete(ctx, kindWebhook, strconv.FormatInt(id, 10))
		t.mu.Unlock()
		if err != nil {
			writeShopifyError(w, http.StatusInternalServerError, err.Error())
			return
		}
		if !deleted {
			writeShopifyError(w, http.StatusNotFound, "Not Found")
			return
		}
		saasutil.WriteJSON(w, http.StatusOK, map[string]any{})

	default:
		writeShopifyError(w, http.StatusMethodNotAllowed, "Method Not Allowed")
	}
}
