// Command connector-cli bootstraps and runs a connector using persisted identity.
// It supports an init mode that writes identity.bin, then normal runs load tokens
// from disk and rotate access tokens using the refresh token.
package main

import (
	"bytes"
	"encoding/gob"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// BootstrapRequest is sent to the backend for initial connector auth.
type BootstrapRequest struct {
	ConnectorID string `json:"connector_id"`
	AccessToken string `json:"access_token"`
}

// RefreshRequest is sent to rotate the access token when needed.
type RefreshRequest struct {
	ConnectorID  string `json:"connector_id"`
	RefreshToken string `json:"refresh_token"`
}

// BootstrapResponse is the success payload from /connector/bootstrap.
type BootstrapResponse struct {
	Status      string `json:"status"`
	Message     string `json:"message"`
	ConnectorID string `json:"connector_id"`
}

// RefreshResponse is the success payload from /connector/refresh.
type RefreshResponse struct {
	AccessToken string `json:"access_token"`
	Message     string `json:"message"`
}

// Config is loaded from /etc/mini-ztna/connector.conf.
type Config struct {
	ControllerURL string
	LogLevel      string
	ProxyListen   string
}

// Identity is stored on disk and used for future runs.
type Identity struct {
	ConnectorID  string
	AccessToken  string
	RefreshToken string
	IssuedAt     time.Time
}

func main() {
	server := flag.String("server", "", "Backend base URL (overrides config)")
	connectorID := flag.String("connector-id", "", "Connector ID (init only)")
	accessToken := flag.String("access-token", "", "Connector access token (init only)")
	refreshToken := flag.String("refresh-token", "", "Connector refresh token (init only)")
	configPath := flag.String("config", "/etc/mini-ztna/connector.conf", "Connector config file")
	identityPath := flag.String("identity", "/var/lib/mini-ztna/identity.bin", "Connector identity file")
	initMode := flag.Bool("init", false, "Bootstrap and write identity file")
	heartbeatInterval := flag.Duration("heartbeat-interval", 30*time.Second, "Bootstrap heartbeat interval")
	flag.Parse()

	cfg, err := loadConfig(*configPath)
	if err != nil {
		fmt.Printf("Config error: %v\n", err)
		os.Exit(1)
	}

	controllerURL := cfg.ControllerURL
	if *server != "" {
		controllerURL = *server
	}
	if controllerURL == "" {
		fmt.Println("controller_url missing (config or --server)")
		os.Exit(1)
	}

	if *initMode {
		runInit(controllerURL, *identityPath, *connectorID, *accessToken, *refreshToken)
		return
	}

	runWithIdentity(controllerURL, *identityPath, *heartbeatInterval)
}

// runInit writes identity.bin after validating tokens.
func runInit(server, identityPath, connectorID, accessToken, refreshToken string) {
	if connectorID == "" || accessToken == "" || refreshToken == "" {
		fmt.Println("init requires --connector-id, --access-token, and --refresh-token")
		os.Exit(1)
	}

	// Validate tokens before writing to disk.
	if _, err := callBootstrap(server, connectorID, accessToken); err != nil {
		fmt.Printf("Bootstrap failed: %v\n", err)
		os.Exit(1)
	}

	identity := Identity{
		ConnectorID:  connectorID,
		AccessToken:  accessToken,
		RefreshToken: refreshToken,
		IssuedAt:     time.Now(),
	}
	if err := writeIdentity(identityPath, identity); err != nil {
		fmt.Printf("Write identity failed: %v\n", err)
		os.Exit(1)
	}

	fmt.Printf("Identity written to %s\n", identityPath)
}

// runWithIdentity loads identity.bin, bootstraps, and rotates tokens if needed.
func runWithIdentity(server, identityPath string, interval time.Duration) {
	identity, err := readIdentity(identityPath)
	if err != nil {
		fmt.Printf("Read identity failed: %v\n", err)
		os.Exit(1)
	}

	if interval <= 0 {
		interval = 30 * time.Second
	}

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		if err := ensureBootstrap(server, identityPath, &identity); err != nil {
			fmt.Printf("Connector auth failed: %v\n", err)
		}
		<-ticker.C
	}
}

func ensureBootstrap(server, identityPath string, identity *Identity) error {
	resp, err := callBootstrap(server, identity.ConnectorID, identity.AccessToken)
	if err == nil {
		fmt.Printf("Bootstrap success: %s (%s)\n", resp.Message, resp.ConnectorID)
		return nil
	}
	fmt.Printf("Bootstrap failed: %v\n", err)

	newAccessToken, err := callRefresh(server, identity.ConnectorID, identity.RefreshToken)
	if err != nil {
		return fmt.Errorf("refresh failed: %w", err)
	}

	identity.AccessToken = newAccessToken
	identity.IssuedAt = time.Now()
	if err := writeIdentity(identityPath, *identity); err != nil {
		return fmt.Errorf("write identity failed: %w", err)
	}

	fmt.Println("Access token rotated, retrying bootstrap...")
	resp, err = callBootstrap(server, identity.ConnectorID, newAccessToken)
	if err != nil {
		return fmt.Errorf("bootstrap failed after refresh: %w", err)
	}
	fmt.Printf("Bootstrap success: %s (%s)\n", resp.Message, resp.ConnectorID)
	return nil
}

// loadConfig parses key=value lines from the config file.
func loadConfig(path string) (Config, error) {
	cfg := Config{}
	data, err := os.ReadFile(path)
	if err != nil {
		return cfg, err
	}
	lines := strings.Split(string(data), "\n")
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.SplitN(line, "=", 2)
		if len(parts) != 2 {
			continue
		}
		key := strings.TrimSpace(parts[0])
		val := strings.TrimSpace(parts[1])
		switch key {
		case "controller_url":
			cfg.ControllerURL = val
		case "log_level":
			cfg.LogLevel = val
		case "proxy_listen":
			cfg.ProxyListen = val
		}
	}
	return cfg, nil
}

// writeIdentity stores the identity on disk with 0600 permissions.
func writeIdentity(path string, identity Identity) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}

	f, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()

	encoder := gob.NewEncoder(f)
	return encoder.Encode(identity)
}

// readIdentity loads the identity from disk.
func readIdentity(path string) (Identity, error) {
	var identity Identity
	f, err := os.Open(path)
	if err != nil {
		return identity, err
	}
	defer f.Close()

	decoder := gob.NewDecoder(f)
	if err := decoder.Decode(&identity); err != nil {
		return identity, err
	}
	return identity, nil
}

// callBootstrap posts connector credentials to the backend.
func callBootstrap(server, connectorID, accessToken string) (*BootstrapResponse, error) {
	payload := BootstrapRequest{
		ConnectorID: connectorID,
		AccessToken: accessToken,
	}
	body, _ := json.Marshal(payload)

	req, _ := http.NewRequest("POST", server+"/connector/bootstrap", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")

	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		data, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("status %d: %s", resp.StatusCode, string(data))
	}

	var out BootstrapResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, err
	}
	return &out, nil
}

// callRefresh requests a new access token using the refresh token.
func callRefresh(server, connectorID, refreshToken string) (string, error) {
	payload := RefreshRequest{
		ConnectorID:  connectorID,
		RefreshToken: refreshToken,
	}
	body, _ := json.Marshal(payload)

	req, _ := http.NewRequest("POST", server+"/connector/refresh", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")

	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		data, _ := io.ReadAll(resp.Body)
		return "", fmt.Errorf("status %d: %s", resp.StatusCode, string(data))
	}

	var out RefreshResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return "", err
	}
	return out.AccessToken, nil
}
