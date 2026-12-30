package shopify

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"unicode"

	"github.com/dustinnoe/simverse/internal/store"
	"github.com/dustinnoe/simverse/internal/twins/saas/saasutil"
)

// handleGraphQL executes Shopify Admin GraphQL queries and mutations at POST /admin/api/{version}/graphql.json.
func (t *Twin) handleGraphQL(w http.ResponseWriter, r *http.Request, apiVersion string) {
	if r.Method != http.MethodPost {
		writeShopifyError(w, http.StatusMethodNotAllowed, "Method Not Allowed")
		return
	}

	var req struct {
		Query         string         `json:"query"`
		Variables     map[string]any `json:"variables"`
		OperationName string         `json:"operationName"`
	}
	ct := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type")))
	if strings.Contains(ct, "application/graphql") {
		raw, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
		if err != nil {
			saasutil.WriteJSON(w, http.StatusBadRequest, map[string]any{
				"errors": []map[string]any{{"message": "Failed to read GraphQL body"}},
			})
			return
		}
		req.Query = string(raw)
	} else {
		if err := saasutil.DecodeJSON(r, &req); err != nil {
			saasutil.WriteJSON(w, http.StatusBadRequest, map[string]any{
				"errors": []map[string]any{{"message": "Invalid GraphQL JSON payload"}},
			})
			return
		}
	}
	if strings.TrimSpace(req.Query) == "" {
		saasutil.WriteJSON(w, http.StatusBadRequest, map[string]any{
			"errors": []map[string]any{{"message": "Query string is required"}},
		})
		return
	}

	doc, err := parseGQLDocument(req.Query)
	if err != nil {
		saasutil.WriteJSON(w, http.StatusOK, map[string]any{
			"errors": []map[string]any{{"message": "Parse error: " + err.Error()}},
		})
		return
	}

	op, err := selectGQLOperation(doc, req.OperationName)
	if err != nil {
		saasutil.WriteJSON(w, http.StatusOK, map[string]any{
			"errors": []map[string]any{{"message": err.Error()}},
		})
		return
	}

	ctx := r.Context()
	data := make(map[string]any, len(op.Selections))
	var gqlErrors []map[string]any

	for _, sel := range op.Selections {
		key := sel.Alias
		if key == "" {
			key = sel.Name
		}
		args := resolveGQLArgs(sel.Args, req.Variables)
		var val any
		var execErr error
		if op.Type == "mutation" {
			val, execErr = t.execGQLMutation(ctx, apiVersion, sel, args)
		} else {
			val, execErr = t.execGQLQuery(ctx, sel, args)
		}
		if execErr != nil {
			gqlErrors = append(gqlErrors, map[string]any{"message": execErr.Error()})
			data[key] = nil
		} else {
			data[key] = val
		}
	}

	resp := map[string]any{"data": data}
	if len(gqlErrors) > 0 {
		resp["errors"] = gqlErrors
	}
	saasutil.WriteJSON(w, http.StatusOK, resp)
}

// --- GraphQL Query & Mutation Resolvers ---

func (t *Twin) execGQLQuery(ctx context.Context, sel gqlField, args map[string]any) (any, error) {
	switch sel.Name {
	case "__typename":
		return "QueryRoot", nil
	case "shop":
		t.mu.Lock()
		shop := t.ensureShopLocked(ctx)
		t.mu.Unlock()
		return projectObject(shopToGQL(shop), sel.Selections), nil

	case "products":
		t.mu.Lock()
		products, err := t.listProductsLocked(ctx)
		t.mu.Unlock()
		if err != nil {
			return nil, err
		}
		qStr := strings.ToLower(strings.TrimSpace(asString(args["query"])))
		filtered := make([]map[string]any, 0, len(products))
		for _, p := range products {
			if qStr != "" && !productMatchesGQLQuery(p, qStr) {
				continue
			}
			filtered = append(filtered, productToGQL(p))
		}
		first := asInt(args["first"], 50)
		return projectConnection(filtered, first, sel.Selections), nil

	case "product":
		id, err := parseGIDOrInt(asString(args["id"]))
		if err != nil {
			return nil, fmt.Errorf("invalid product id")
		}
		t.mu.Lock()
		p, err := t.getProductLocked(ctx, id)
		t.mu.Unlock()
		if err != nil {
			if isNotFound(err) {
				return nil, nil
			}
			return nil, err
		}
		return projectObject(productToGQL(p), sel.Selections), nil

	case "orders":
		t.mu.Lock()
		orders, err := t.listOrdersLocked(ctx)
		t.mu.Unlock()
		if err != nil {
			return nil, err
		}
		qStr := strings.ToLower(strings.TrimSpace(asString(args["query"])))
		filtered := make([]map[string]any, 0, len(orders))
		for _, o := range orders {
			if qStr != "" && !orderMatchesGQLQuery(o, qStr) {
				continue
			}
			filtered = append(filtered, orderToGQL(o))
		}
		first := asInt(args["first"], 50)
		return projectConnection(filtered, first, sel.Selections), nil

	case "order":
		id, err := parseGIDOrInt(asString(args["id"]))
		if err != nil {
			return nil, fmt.Errorf("invalid order id")
		}
		t.mu.Lock()
		o, err := t.getOrderLocked(ctx, id)
		t.mu.Unlock()
		if err != nil {
			if isNotFound(err) {
				return nil, nil
			}
			return nil, err
		}
		return projectObject(orderToGQL(o), sel.Selections), nil

	case "customers":
		t.mu.Lock()
		customers, err := t.listCustomersLocked(ctx)
		t.mu.Unlock()
		if err != nil {
			return nil, err
		}
		qStr := strings.TrimSpace(asString(args["query"]))
		matched := filterCustomersByQuery(customers, qStr)
		items := make([]map[string]any, 0, len(matched))
		for _, c := range matched {
			items = append(items, customerToGQL(c))
		}
		first := asInt(args["first"], 50)
		return projectConnection(items, first, sel.Selections), nil

	case "customer":
		id, err := parseGIDOrInt(asString(args["id"]))
		if err != nil {
			return nil, fmt.Errorf("invalid customer id")
		}
		t.mu.Lock()
		c, err := t.getCustomerLocked(ctx, id)
		t.mu.Unlock()
		if err != nil {
			if isNotFound(err) {
				return nil, nil
			}
			return nil, err
		}
		return projectObject(customerToGQL(c), sel.Selections), nil

	default:
		return nil, fmt.Errorf("Field '%s' doesn't exist on type 'QueryRoot'", sel.Name)
	}
}

func (t *Twin) execGQLMutation(ctx context.Context, apiVersion string, sel gqlField, args map[string]any) (any, error) {
	switch sel.Name {
	case "productCreate":
		input, _ := args["input"].(map[string]any)
		if input == nil {
			input, _ = args["product"].(map[string]any)
		}
		title := strings.TrimSpace(asString(input["title"]))
		if title == "" {
			payload := map[string]any{
				"product": nil,
				"userErrors": []map[string]any{
					{"field": []string{"title"}, "message": "Title can't be blank"},
				},
			}
			return projectObject(payload, sel.Selections), nil
		}

		p := Product{
			Title:       title,
			BodyHTML:    firstNonEmpty(asString(input["descriptionHtml"]), asString(input["bodyHtml"])),
			Vendor:      asString(input["vendor"]),
			ProductType: asString(input["productType"]),
			Handle:      asString(input["handle"]),
			Status:      strings.ToLower(asString(input["status"])),
			Tags:        gqlTagsToString(input["tags"]),
		}
		if rawVars, ok := input["variants"].([]any); ok && len(rawVars) > 0 {
			for _, rv := range rawVars {
				vm, ok := rv.(map[string]any)
				if !ok {
					continue
				}
				p.Variants = append(p.Variants, Variant{
					Title:             asString(vm["title"]),
					Price:             asString(vm["price"]),
					SKU:               asString(vm["sku"]),
					InventoryQuantity: asInt(vm["inventoryQuantity"], 0),
				})
			}
		}

		now := store.NowUTC()
		t.mu.Lock()
		shop := t.ensureShopLocked(ctx)
		counters := t.loadCounters(ctx)
		p = t.normalizeProductLocked(p, &counters, now)
		if err := t.repo.Put(ctx, kindProduct, strconv.FormatInt(p.ID, 10), p); err != nil {
			t.mu.Unlock()
			return nil, err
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

		payload := map[string]any{
			"product":    productToGQL(p),
			"userErrors": []map[string]any{},
		}
		return projectObject(payload, sel.Selections), nil

	case "orderUpdate":
		input, _ := args["input"].(map[string]any)
		rawID := asString(input["id"])
		orderID, err := parseGIDOrInt(rawID)
		if err != nil {
			payload := map[string]any{
				"order": nil,
				"userErrors": []map[string]any{
					{"field": []string{"id"}, "message": "Order id is invalid or missing"},
				},
			}
			return projectObject(payload, sel.Selections), nil
		}

		now := store.NowUTC()
		t.mu.Lock()
		o, err := t.getOrderLocked(ctx, orderID)
		if err != nil {
			t.mu.Unlock()
			if isNotFound(err) {
				payload := map[string]any{
					"order": nil,
					"userErrors": []map[string]any{
						{"field": []string{"id"}, "message": "Order does not exist"},
					},
				}
				return projectObject(payload, sel.Selections), nil
			}
			return nil, err
		}
		if _, ok := input["note"]; ok {
			o.Note = asString(input["note"])
		}
		if _, ok := input["email"]; ok {
			o.Email = asString(input["email"])
		}
		if _, ok := input["tags"]; ok {
			o.Tags = gqlTagsToString(input["tags"])
		}
		if rawAddr, ok := input["shippingAddress"].(map[string]any); ok {
			if b, err := json.Marshal(rawAddr); err == nil {
				var addr Address
				if err := json.Unmarshal(b, &addr); err == nil {
					if v := asString(rawAddr["firstName"]); v != "" {
						addr.FirstName = v
					}
					if v := asString(rawAddr["lastName"]); v != "" {
						addr.LastName = v
					}
					o.ShippingAddress = &addr
				}
			}
		}
		o.UpdatedAt = now
		if err := t.repo.Put(ctx, kindOrder, strconv.FormatInt(o.ID, 10), o); err != nil {
			t.mu.Unlock()
			return nil, err
		}
		t.dispatchWebhookLocked(ctx, "orders/updated", o, apiVersion)
		t.mu.Unlock()

		payload := map[string]any{
			"order":      orderToGQL(o),
			"userErrors": []map[string]any{},
		}
		return projectObject(payload, sel.Selections), nil

	default:
		return nil, fmt.Errorf("Field '%s' doesn't exist on type 'Mutation'", sel.Name)
	}
}

// --- Domain -> GraphQL object mappers ---

func shopToGQL(s Shop) map[string]any {
	return map[string]any{
		"__typename":      "Shop",
		"id":              shopGID(s.ID),
		"name":            s.Name,
		"email":           s.Email,
		"myshopifyDomain": s.MyshopifyDomain,
		"currencyCode":    s.Currency,
		"ianaTimezone":    s.IANATimezone,
		"primaryDomain": map[string]any{
			"host": s.Domain,
			"url":  "https://" + s.Domain,
		},
		"plan": map[string]any{
			"displayName":        s.PlanDisplayName,
			"partnerDevelopment": s.PlanName == "developer",
		},
	}
}

func productToGQL(p Product) map[string]any {
	variants := make([]map[string]any, 0, len(p.Variants))
	for _, v := range p.Variants {
		variants = append(variants, map[string]any{
			"__typename":        "ProductVariant",
			"id":                v.AdminGraphQLAPIID,
			"legacyResourceId":  strconv.FormatInt(v.ID, 10),
			"title":             v.Title,
			"price":             v.Price,
			"sku":               v.SKU,
			"inventoryQuantity": v.InventoryQuantity,
			"inventoryItem": map[string]any{
				"id": invItemGID(v.InventoryItemID),
			},
		})
	}
	return map[string]any{
		"__typename":       "Product",
		"id":               p.AdminGraphQLAPIID,
		"legacyResourceId": strconv.FormatInt(p.ID, 10),
		"title":            p.Title,
		"handle":           p.Handle,
		"descriptionHtml":  p.BodyHTML,
		"vendor":           p.Vendor,
		"productType":      p.ProductType,
		"status":           strings.ToUpper(p.Status),
		"tags":             splitTags(p.Tags),
		"createdAt":        p.CreatedAt,
		"updatedAt":        p.UpdatedAt,
		"variants":         makeConnection(variants),
	}
}

func customerToGQL(c Customer) map[string]any {
	displayName := strings.TrimSpace(c.FirstName + " " + c.LastName)
	if displayName == "" {
		displayName = c.Email
	}
	return map[string]any{
		"__typename":       "Customer",
		"id":               c.AdminGraphQLAPIID,
		"legacyResourceId": strconv.FormatInt(c.ID, 10),
		"firstName":        c.FirstName,
		"lastName":         c.LastName,
		"displayName":      displayName,
		"email":            c.Email,
		"phone":            c.Phone,
		"state":            strings.ToUpper(c.State),
		"note":             c.Note,
		"tags":             splitTags(c.Tags),
		"numberOfOrders":   strconv.Itoa(c.OrdersCount),
		"amountSpent": map[string]any{
			"amount":       c.TotalSpent,
			"currencyCode": c.Currency,
		},
		"createdAt": c.CreatedAt,
		"updatedAt": c.UpdatedAt,
	}
}

func orderToGQL(o Order) map[string]any {
	fulStatus := "UNFULFILLED"
	if o.FulfillmentStatus != nil && *o.FulfillmentStatus != "" {
		switch strings.ToLower(*o.FulfillmentStatus) {
		case "fulfilled":
			fulStatus = "FULFILLED"
		case "partial":
			fulStatus = "PARTIALLY_FULFILLED"
		default:
			fulStatus = strings.ToUpper(*o.FulfillmentStatus)
		}
	}
	lineItems := make([]map[string]any, 0, len(o.LineItems))
	for _, li := range o.LineItems {
		lineItems = append(lineItems, map[string]any{
			"__typename": "LineItem",
			"id":         li.AdminGraphQLAPIID,
			"title":      li.Title,
			"quantity":   li.Quantity,
			"sku":        li.SKU,
		})
	}
	var custObj any
	if o.Customer != nil {
		custObj = customerToGQL(*o.Customer)
	}
	return map[string]any{
		"__typename":               "Order",
		"id":                       o.AdminGraphQLAPIID,
		"legacyResourceId":         strconv.FormatInt(o.ID, 10),
		"name":                     o.Name,
		"email":                    o.Email,
		"note":                     o.Note,
		"tags":                     splitTags(o.Tags),
		"displayFinancialStatus":   strings.ToUpper(o.FinancialStatus),
		"displayFulfillmentStatus": fulStatus,
		"cancelledAt":              o.CancelledAt,
		"closedAt":                 o.ClosedAt,
		"createdAt":                o.CreatedAt,
		"updatedAt":                o.UpdatedAt,
		"totalPriceSet": map[string]any{
			"shopMoney": map[string]any{
				"amount":       o.TotalPrice,
				"currencyCode": o.Currency,
			},
		},
		"subtotalPriceSet": map[string]any{
			"shopMoney": map[string]any{
				"amount":       o.SubtotalPrice,
				"currencyCode": o.Currency,
			},
		},
		"customer":  custObj,
		"lineItems": makeConnection(lineItems),
	}
}

func makeConnection(nodes []map[string]any) map[string]any {
	edges := make([]map[string]any, 0, len(nodes))
	for i, n := range nodes {
		cur := base64.StdEncoding.EncodeToString([]byte(fmt.Sprintf("cursor:%d", i)))
		edges = append(edges, map[string]any{
			"cursor": cur,
			"node":   n,
		})
	}
	var startCursor, endCursor any
	if len(edges) > 0 {
		startCursor = edges[0]["cursor"]
		endCursor = edges[len(edges)-1]["cursor"]
	}
	return map[string]any{
		"edges": edges,
		"nodes": nodes,
		"pageInfo": map[string]any{
			"hasNextPage":     false,
			"hasPreviousPage": false,
			"startCursor":     startCursor,
			"endCursor":       endCursor,
		},
	}
}

func projectConnection(allNodes []map[string]any, first int, selections []gqlField) any {
	if first <= 0 {
		first = 50
	}
	hasNext := len(allNodes) > first
	slice := allNodes
	if hasNext {
		slice = allNodes[:first]
	}
	conn := makeConnection(slice)
	conn["pageInfo"].(map[string]any)["hasNextPage"] = hasNext
	return projectObject(conn, selections)
}

func projectObject(obj map[string]any, selections []gqlField) any {
	if obj == nil {
		return nil
	}
	if len(selections) == 0 {
		return obj
	}
	out := make(map[string]any, len(selections))
	for _, sel := range selections {
		key := sel.Alias
		if key == "" {
			key = sel.Name
		}
		val, exists := obj[sel.Name]
		if !exists {
			out[key] = nil
			continue
		}
		out[key] = projectValue(val, sel.Selections)
	}
	return out
}

func projectValue(val any, selections []gqlField) any {
	if val == nil || len(selections) == 0 {
		return val
	}
	switch typed := val.(type) {
	case map[string]any:
		return projectObject(typed, selections)
	case []map[string]any:
		res := make([]any, 0, len(typed))
		for _, item := range typed {
			res = append(res, projectObject(item, selections))
		}
		return res
	case []any:
		res := make([]any, 0, len(typed))
		for _, item := range typed {
			res = append(res, projectValue(item, selections))
		}
		return res
	default:
		return val
	}
}

func productMatchesGQLQuery(p Product, q string) bool {
	if idx := strings.IndexByte(q, ':'); idx > 0 {
		field := q[:idx]
		val := strings.Trim(q[idx+1:], `"'`)
		switch field {
		case "status":
			return strings.EqualFold(p.Status, val)
		case "vendor":
			return strings.Contains(strings.ToLower(p.Vendor), val)
		case "title":
			return strings.Contains(strings.ToLower(p.Title), val)
		case "tag":
			for _, tag := range splitTags(p.Tags) {
				if strings.EqualFold(tag, val) {
					return true
				}
			}
			return false
		}
	}
	hay := strings.ToLower(p.Title + " " + p.Vendor + " " + p.ProductType + " " + p.Tags + " " + p.Handle)
	return strings.Contains(hay, q)
}

func orderMatchesGQLQuery(o Order, q string) bool {
	if idx := strings.IndexByte(q, ':'); idx > 0 {
		field := q[:idx]
		val := strings.Trim(q[idx+1:], `"'`)
		switch field {
		case "financial_status":
			return strings.EqualFold(o.FinancialStatus, val)
		case "fulfillment_status":
			cur := "unfulfilled"
			if o.FulfillmentStatus != nil && *o.FulfillmentStatus != "" {
				cur = *o.FulfillmentStatus
			}
			return strings.EqualFold(cur, val)
		case "name":
			return strings.Contains(strings.ToLower(o.Name), val)
		case "email":
			return strings.Contains(strings.ToLower(o.Email), val)
		case "tag":
			for _, tag := range splitTags(o.Tags) {
				if strings.EqualFold(tag, val) {
					return true
				}
			}
			return false
		}
	}
	hay := strings.ToLower(o.Name + " " + o.Email + " " + o.Tags + " " + o.Note + " " + o.FinancialStatus)
	return strings.Contains(hay, q)
}

func gqlTagsToString(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case []any:
		parts := make([]string, 0, len(x))
		for _, item := range x {
			if s := strings.TrimSpace(asString(item)); s != "" {
				parts = append(parts, s)
			}
		}
		return strings.Join(parts, ", ")
	case []string:
		return strings.Join(x, ", ")
	default:
		return ""
	}
}

func asString(v any) string {
	if v == nil {
		return ""
	}
	switch x := v.(type) {
	case string:
		return x
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	case int:
		return strconv.Itoa(x)
	case int64:
		return strconv.FormatInt(x, 10)
	case bool:
		return strconv.FormatBool(x)
	default:
		return fmt.Sprint(x)
	}
}

func asInt(v any, def int) int {
	switch x := v.(type) {
	case int:
		return x
	case int64:
		return int(x)
	case float64:
		return int(x)
	case string:
		if n, err := strconv.Atoi(x); err == nil {
			return n
		}
	}
	return def
}

func firstNonEmpty(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return a
	}
	return b
}

// --- Minimal Recursive-Descent GraphQL Parser ---

type gqlDocument struct {
	Operations []gqlOperation
}

type gqlOperation struct {
	Type       string // "query" or "mutation"
	Name       string
	Selections []gqlField
}

type gqlField struct {
	Alias      string
	Name       string
	Args       map[string]any
	Selections []gqlField
}

type gqlVarRef string

type gqlTokenKind int

const (
	tokEOF gqlTokenKind = iota
	tokName
	tokString
	tokNumber
	tokPunct
)

type gqlToken struct {
	Kind gqlTokenKind
	Val  string
}

type gqlParser struct {
	tokens []gqlToken
	pos    int
}

func tokenizeGQL(src string) ([]gqlToken, error) {
	var toks []gqlToken
	i := 0
	n := len(src)
	for i < n {
		c := src[i]
		if c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == ',' {
			i++
			continue
		}
		if c == '#' {
			for i < n && src[i] != '\n' {
				i++
			}
			continue
		}
		if strings.ContainsRune("{}()[]:$!=@", rune(c)) {
			toks = append(toks, gqlToken{Kind: tokPunct, Val: string(c)})
			i++
			continue
		}
		if c == '.' && i+2 < n && src[i:i+3] == "..." {
			toks = append(toks, gqlToken{Kind: tokPunct, Val: "..."})
			i += 3
			continue
		}
		if c == '"' {
			i++
			var sb strings.Builder
			for i < n && src[i] != '"' {
				if src[i] == '\\' && i+1 < n {
					i++
					switch src[i] {
					case 'n':
						sb.WriteByte('\n')
					case 'r':
						sb.WriteByte('\r')
					case 't':
						sb.WriteByte('\t')
					default:
						sb.WriteByte(src[i])
					}
					i++
					continue
				}
				sb.WriteByte(src[i])
				i++
			}
			if i >= n {
				return nil, fmt.Errorf("unterminated string literal")
			}
			i++ // consume closing quote
			toks = append(toks, gqlToken{Kind: tokString, Val: sb.String()})
			continue
		}
		if c == '-' || (c >= '0' && c <= '9') {
			start := i
			if c == '-' {
				i++
			}
			for i < n && ((src[i] >= '0' && src[i] <= '9') || src[i] == '.') {
				i++
			}
			toks = append(toks, gqlToken{Kind: tokNumber, Val: src[start:i]})
			continue
		}
		if unicode.IsLetter(rune(c)) || c == '_' {
			start := i
			for i < n && (unicode.IsLetter(rune(src[i])) || unicode.IsDigit(rune(src[i])) || src[i] == '_') {
				i++
			}
			toks = append(toks, gqlToken{Kind: tokName, Val: src[start:i]})
			continue
		}
		return nil, fmt.Errorf("unexpected character %q", c)
	}
	toks = append(toks, gqlToken{Kind: tokEOF})
	return toks, nil
}

func parseGQLDocument(src string) (gqlDocument, error) {
	toks, err := tokenizeGQL(src)
	if err != nil {
		return gqlDocument{}, err
	}
	p := &gqlParser{tokens: toks}
	var doc gqlDocument
	for p.peek().Kind != tokEOF {
		if p.peek().Kind == tokPunct && p.peek().Val == "{" {
			sels, err := p.parseSelectionSet()
			if err != nil {
				return gqlDocument{}, err
			}
			doc.Operations = append(doc.Operations, gqlOperation{
				Type:       "query",
				Selections: sels,
			})
			continue
		}
		if p.peek().Kind == tokName && (p.peek().Val == "query" || p.peek().Val == "mutation") {
			opType := p.next().Val
			opName := ""
			if p.peek().Kind == tokName {
				opName = p.next().Val
			}
			// Skip optional variable definitions: ($var: Type = default, ...)
			if p.peek().Kind == tokPunct && p.peek().Val == "(" {
				if err := p.skipBalanced("(", ")"); err != nil {
					return gqlDocument{}, err
				}
			}
			sels, err := p.parseSelectionSet()
			if err != nil {
				return gqlDocument{}, err
			}
			doc.Operations = append(doc.Operations, gqlOperation{
				Type:       opType,
				Name:       opName,
				Selections: sels,
			})
			continue
		}
		return gqlDocument{}, fmt.Errorf("unexpected token %q", p.peek().Val)
	}
	if len(doc.Operations) == 0 {
		return gqlDocument{}, fmt.Errorf("empty GraphQL document")
	}
	return doc, nil
}

func (p *gqlParser) peek() gqlToken {
	if p.pos >= len(p.tokens) {
		return gqlToken{Kind: tokEOF}
	}
	return p.tokens[p.pos]
}

func (p *gqlParser) next() gqlToken {
	tok := p.peek()
	if p.pos < len(p.tokens) {
		p.pos++
	}
	return tok
}

func (p *gqlParser) expectPunct(val string) error {
	tok := p.next()
	if tok.Kind != tokPunct || tok.Val != val {
		return fmt.Errorf("expected %q, got %q", val, tok.Val)
	}
	return nil
}

func (p *gqlParser) skipBalanced(open, close string) error {
	if err := p.expectPunct(open); err != nil {
		return err
	}
	depth := 1
	for depth > 0 {
		tok := p.next()
		if tok.Kind == tokEOF {
			return fmt.Errorf("unexpected EOF while looking for %q", close)
		}
		if tok.Kind == tokPunct && tok.Val == open {
			depth++
		} else if tok.Kind == tokPunct && tok.Val == close {
			depth--
		}
	}
	return nil
}

func (p *gqlParser) parseSelectionSet() ([]gqlField, error) {
	if err := p.expectPunct("{"); err != nil {
		return nil, err
	}
	var fields []gqlField
	for !(p.peek().Kind == tokPunct && p.peek().Val == "}") {
		if p.peek().Kind == tokEOF {
			return nil, fmt.Errorf("unexpected EOF inside selection set")
		}
		tok := p.next()
		if tok.Kind != tokName {
			return nil, fmt.Errorf("expected field name, got %q", tok.Val)
		}
		f := gqlField{Name: tok.Val}
		if p.peek().Kind == tokPunct && p.peek().Val == ":" {
			p.next()
			nameTok := p.next()
			if nameTok.Kind != tokName {
				return nil, fmt.Errorf("expected field name after alias, got %q", nameTok.Val)
			}
			f.Alias = f.Name
			f.Name = nameTok.Val
		}
		if p.peek().Kind == tokPunct && p.peek().Val == "(" {
			args, err := p.parseArguments()
			if err != nil {
				return nil, err
			}
			f.Args = args
		}
		if p.peek().Kind == tokPunct && p.peek().Val == "{" {
			sub, err := p.parseSelectionSet()
			if err != nil {
				return nil, err
			}
			f.Selections = sub
		}
		fields = append(fields, f)
	}
	_ = p.expectPunct("}")
	return fields, nil
}

func (p *gqlParser) parseArguments() (map[string]any, error) {
	if err := p.expectPunct("("); err != nil {
		return nil, err
	}
	args := make(map[string]any)
	for !(p.peek().Kind == tokPunct && p.peek().Val == ")") {
		nameTok := p.next()
		if nameTok.Kind != tokName {
			return nil, fmt.Errorf("expected argument name, got %q", nameTok.Val)
		}
		if err := p.expectPunct(":"); err != nil {
			return nil, err
		}
		val, err := p.parseValue()
		if err != nil {
			return nil, err
		}
		args[nameTok.Val] = val
	}
	_ = p.expectPunct(")")
	return args, nil
}

func (p *gqlParser) parseValue() (any, error) {
	tok := p.peek()
	switch tok.Kind {
	case tokString:
		p.next()
		return tok.Val, nil
	case tokNumber:
		p.next()
		if strings.Contains(tok.Val, ".") {
			return strconv.ParseFloat(tok.Val, 64)
		}
		return strconv.Atoi(tok.Val)
	case tokName:
		p.next()
		switch tok.Val {
		case "true":
			return true, nil
		case "false":
			return false, nil
		case "null":
			return nil, nil
		default:
			// Enum value
			return tok.Val, nil
		}
	case tokPunct:
		switch tok.Val {
		case "$":
			p.next()
			varTok := p.next()
			if varTok.Kind != tokName {
				return nil, fmt.Errorf("expected variable name after '$'")
			}
			return gqlVarRef(varTok.Val), nil
		case "[":
			p.next()
			list := make([]any, 0)
			for !(p.peek().Kind == tokPunct && p.peek().Val == "]") {
				v, err := p.parseValue()
				if err != nil {
					return nil, err
				}
				list = append(list, v)
			}
			_ = p.expectPunct("]")
			return list, nil
		case "{":
			p.next()
			obj := make(map[string]any)
			for !(p.peek().Kind == tokPunct && p.peek().Val == "}") {
				k := p.next()
				if k.Kind != tokName {
					return nil, fmt.Errorf("expected input object field name, got %q", k.Val)
				}
				if err := p.expectPunct(":"); err != nil {
					return nil, err
				}
				v, err := p.parseValue()
				if err != nil {
					return nil, err
				}
				obj[k.Val] = v
			}
			_ = p.expectPunct("}")
			return obj, nil
		}
	}
	return nil, fmt.Errorf("unexpected value token %q", tok.Val)
}

func selectGQLOperation(doc gqlDocument, opName string) (gqlOperation, error) {
	if opName == "" {
		return doc.Operations[0], nil
	}
	for _, op := range doc.Operations {
		if op.Name == opName {
			return op, nil
		}
	}
	return gqlOperation{}, fmt.Errorf("unknown operation name %q", opName)
}

func resolveGQLArgs(args map[string]any, vars map[string]any) map[string]any {
	if len(args) == 0 {
		return map[string]any{}
	}
	out := make(map[string]any, len(args))
	for k, v := range args {
		out[k] = resolveGQLValue(v, vars)
	}
	return out
}

func resolveGQLValue(v any, vars map[string]any) any {
	switch x := v.(type) {
	case gqlVarRef:
		if vars == nil {
			return nil
		}
		return vars[string(x)]
	case map[string]any:
		res := make(map[string]any, len(x))
		for k, item := range x {
			res[k] = resolveGQLValue(item, vars)
		}
		return res
	case []any:
		res := make([]any, 0, len(x))
		for _, item := range x {
			res = append(res, resolveGQLValue(item, vars))
		}
		return res
	default:
		return v
	}
}
