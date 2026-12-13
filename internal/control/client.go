package control

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/thiskevinwang/wanghole/internal/crypto"
	"github.com/thiskevinwang/wanghole/internal/types"
)

type Client struct {
	serverURL string
	id        *crypto.Identity
	http      *http.Client
}

func NewClient(serverURL string, id *crypto.Identity) *Client {
	return &Client{
		serverURL: strings.TrimRight(serverURL, "/"),
		id:        id,
		http: &http.Client{
			Timeout: 35 * time.Second,
		},
	}
}

func (c *Client) Register(ctx context.Context, name, authKey string, endpoints []netip.AddrPort) (types.NetMap, error) {
	reqBody := types.RegisterRequest{
		Auth:      c.id.SignAuth("register"),
		Name:      name,
		AuthKey:   authKey,
		Endpoints: endpoints,
	}
	var resp types.RegisterResponse
	if err := c.doJSON(ctx, http.MethodPost, "/api/v1/register", reqBody, nil, &resp); err != nil {
		return types.NetMap{}, err
	}
	return resp.NetMap, nil
}

func (c *Client) UpdateEndpoints(ctx context.Context, endpoints []netip.AddrPort) error {
	reqBody := types.EndpointUpdateRequest{
		Auth:      c.id.SignAuth("endpoints"),
		Endpoints: endpoints,
	}
	return c.doJSON(ctx, http.MethodPost, "/api/v1/endpoints", reqBody, nil, nil)
}

func (c *Client) WatchNetMap(ctx context.Context, afterVersion uint64) (types.NetMap, error) {
	authRaw, err := json.Marshal(c.id.SignAuth("watch"))
	if err != nil {
		return types.NetMap{}, err
	}
	path := fmt.Sprintf("/api/v1/netmap/watch?after=%d", afterVersion)
	var nm types.NetMap
	headers := map[string]string{
		"X-Wanghole-Auth": string(authRaw),
	}
	if err := c.doJSON(ctx, http.MethodGet, path, nil, headers, &nm); err != nil {
		return types.NetMap{}, err
	}
	return nm, nil
}

func CreateAuthKey(ctx context.Context, serverURL, adminToken string, req types.CreateAuthKeyRequest) (types.AuthKeyInfo, error) {
	c := &Client{
		serverURL: strings.TrimRight(serverURL, "/"),
		http:      &http.Client{Timeout: 10 * time.Second},
	}
	var out types.AuthKeyInfo
	err := c.doJSON(ctx, http.MethodPost, "/api/v1/admin/keys", req, map[string]string{
		"Authorization": "Bearer " + adminToken,
	}, &out)
	return out, err
}

func FetchAdminStatus(ctx context.Context, serverURL, adminToken string) (AdminStatusResponse, error) {
	c := &Client{
		serverURL: strings.TrimRight(serverURL, "/"),
		http:      &http.Client{Timeout: 10 * time.Second},
	}
	var out AdminStatusResponse
	err := c.doJSON(ctx, http.MethodGet, "/api/v1/admin/status", nil, map[string]string{
		"Authorization": "Bearer " + adminToken,
	}, &out)
	return out, err
}

func (c *Client) doJSON(ctx context.Context, method, path string, body any, headers map[string]string, dst any) error {
	var bodyReader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return err
		}
		bodyReader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.serverURL+path, bodyReader)
	if err != nil {
		return err
	}
	req.Header.Set("X-Wanghole-Control", "1")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}

	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 300 {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		var errObj struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(raw, &errObj) == nil && errObj.Error != "" {
			return fmt.Errorf("%s %s (%d): %s", method, path, resp.StatusCode, errObj.Error)
		}
		return fmt.Errorf("%s %s (%d): %s", method, path, resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	if dst != nil {
		return json.NewDecoder(resp.Body).Decode(dst)
	}
	return nil
}
