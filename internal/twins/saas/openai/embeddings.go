package openai

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"strconv"
	"strings"

	"github.com/dustinnoe/simverse/internal/twins/saas/saasutil"
)

func (t *Twin) handleEmbeddings(w http.ResponseWriter, r *http.Request, _ reqMeta) {
	if r.Method != http.MethodPost {
		writeOpenAIError(w, http.StatusMethodNotAllowed, "invalid_request_error", "Method not allowed. Use POST.", nil, nil)
		return
	}

	var req EmbeddingRequest
	if err := saasutil.DecodeJSON(r, &req); err != nil {
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "We could not parse the JSON body of your request.", nil, nil)
		return
	}

	req.Model = strings.TrimSpace(req.Model)
	if req.Model == "" {
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "you must provide a model parameter", strPtr("model"), nil)
		return
	}

	if !t.modelAccessible(r.Context(), req.Model) {
		writeOpenAIError(w, http.StatusNotFound, "invalid_request_error", fmt.Sprintf("The model '%s' does not exist", req.Model), strPtr("model"), strPtr("model_not_found"))
		return
	}

	inputs, err := parseEmbeddingInputs(req.Input)
	if err != nil {
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", err.Error(), strPtr("input"), nil)
		return
	}

	dims := defaultEmbeddingDimensions(req.Model)
	if req.Dimensions != nil {
		if *req.Dimensions <= 0 || *req.Dimensions > 4096 {
			writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "dimensions must be between 1 and 4096", strPtr("dimensions"), nil)
			return
		}
		dims = *req.Dimensions
	}

	encFormat := strings.TrimSpace(req.EncodingFormat)
	if encFormat == "" {
		encFormat = "float"
	}
	if encFormat != "float" && encFormat != "base64" {
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", fmt.Sprintf("Invalid encoding_format '%s'. Expected 'float' or 'base64'.", encFormat), strPtr("encoding_format"), nil)
		return
	}

	data := make([]EmbeddingData, len(inputs))
	totalTokens := 0
	for i, text := range inputs {
		totalTokens += max(1, estimateTokens(text))
		vec := deterministicEmbedding(text, dims)
		var encoded any = vec
		if encFormat == "base64" {
			encoded = encodeFloat32Base64(vec)
		}
		data[i] = EmbeddingData{
			Object:    "embedding",
			Index:     i,
			Embedding: encoded,
		}
	}

	saasutil.WriteJSON(w, http.StatusOK, EmbeddingResponse{
		Object: "list",
		Data:   data,
		Model:  req.Model,
		Usage: EmbeddingUsage{
			PromptTokens: totalTokens,
			TotalTokens:  totalTokens,
		},
	})
}

func defaultEmbeddingDimensions(model string) int {
	if strings.EqualFold(model, "text-embedding-3-large") {
		return 3072
	}
	return 1536
}

func parseEmbeddingInputs(raw json.RawMessage) ([]string, error) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return nil, fmt.Errorf("Missing required parameter: 'input'.")
	}
	var single string
	if json.Unmarshal(raw, &single) == nil {
		if single == "" {
			return nil, fmt.Errorf("'input' must not be empty.")
		}
		return []string{single}, nil
	}
	var strList []string
	if json.Unmarshal(raw, &strList) == nil {
		if len(strList) == 0 {
			return nil, fmt.Errorf("'input' array must not be empty.")
		}
		return strList, nil
	}
	var intList []int
	if json.Unmarshal(raw, &intList) == nil {
		if len(intList) == 0 {
			return nil, fmt.Errorf("'input' token array must not be empty.")
		}
		return []string{intsToString(intList)}, nil
	}
	var intLists [][]int
	if json.Unmarshal(raw, &intLists) == nil {
		if len(intLists) == 0 {
			return nil, fmt.Errorf("'input' array must not be empty.")
		}
		out := make([]string, len(intLists))
		for i, seq := range intLists {
			out[i] = intsToString(seq)
		}
		return out, nil
	}
	return nil, fmt.Errorf("Invalid type for 'input': expected string, array of strings, or token array.")
}

func intsToString(nums []int) string {
	parts := make([]string, len(nums))
	for i, n := range nums {
		parts[i] = strconv.Itoa(n)
	}
	return strings.Join(parts, ",")
}

// deterministicEmbedding generates a deterministic, L2-normalized vector of length dims
// derived from iterated SHA-256 blocks of the input text.
func deterministicEmbedding(text string, dims int) []float64 {
	vec := make([]float64, dims)
	var sumSq float64

	blockIdx := uint32(0)
	var digest [32]byte
	offset := 32

	for i := 0; i < dims; i++ {
		if offset+4 > len(digest) {
			h := sha256.New()
			_, _ = h.Write([]byte(text))
			var ctr [4]byte
			binary.BigEndian.PutUint32(ctr[:], blockIdx)
			_, _ = h.Write(ctr[:])
			copy(digest[:], h.Sum(nil))
			blockIdx++
			offset = 0
		}
		u := binary.BigEndian.Uint32(digest[offset : offset+4])
		offset += 4
		// Map uint32 uniformly into [-1.0, 1.0].
		v := (float64(u)/float64(math.MaxUint32))*2.0 - 1.0
		vec[i] = v
		sumSq += v * v
	}

	norm := math.Sqrt(sumSq)
	if norm == 0 {
		vec[0] = 1.0
		return vec
	}
	for i := range vec {
		vec[i] = vec[i] / norm
	}
	return vec
}

func encodeFloat32Base64(vec []float64) string {
	buf := make([]byte, len(vec)*4)
	for i, v := range vec {
		bits := math.Float32bits(float32(v))
		binary.LittleEndian.PutUint32(buf[i*4:(i+1)*4], bits)
	}
	return base64.StdEncoding.EncodeToString(buf)
}
