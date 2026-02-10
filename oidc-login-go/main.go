// Package main provides a minimal OIDC login flow using Google as the provider.
// It demonstrates login, callback verification, profile display, logout,
// refresh token rotation, and a Twingate-style connector registration flow.
package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"strings"
	"text/template"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
	_ "modernc.org/sqlite"
)

// UserStatus represents the account state used for access control.
type UserStatus string

const (
	Active    UserStatus = "active"
	Suspended UserStatus = "suspended"
	Banned    UserStatus = "banned"
)

const connectorActiveWindow = 90 * time.Second

var (
	redirectURL = "http://localhost:9090/callback"
	// db holds the SQLite connection for this prototype.
	db *sql.DB
)

// UserProfile holds the user claims we display in the UI.
type UserProfile struct {
	Name          string
	Email         string
	EmailVerified bool
	Picture       string
	Sub           string
}

// TokenPair represents an access/refresh token set.
type TokenPair struct {
	AccessToken  string
	RefreshToken string
	IssuedAt     time.Time
}

// ConnectorRecord stores connector identity and its tokens.
type ConnectorRecord struct {
	ID              string
	Name            string
	Comment         string
	Tokens          TokenPair
	CreatedAt       time.Time
	TokensDisplayed bool
	LastSeen        time.Time
}

// Resource represents a TCP resource secured by the connector.
type Resource struct {
	ID          int64     `json:"id"`
	Name        string    `json:"name"`
	Host        string    `json:"host"`
	Port        int       `json:"port"`
	AllowedCIDR string    `json:"allowed_cidr"`
	CreatedAt   time.Time `json:"created_at"`
}

// AdminPageData is the view model for the admin page.
type AdminPageData struct {
	AdminTokens   *TokenPair
	LastConnector *ConnectorRecord
	Connectors    []ConnectorStatus
	Resources     []Resource
	Message       string
	ControllerURL string
}

// ConnectorStatus is the view model for connector activity.
type ConnectorStatus struct {
	ID       string
	Name     string
	Comment  string
	Status   string
	LastSeen time.Time
}

// profile holds the last verified ID token claims (demo-only, not per-user safe).
var profile UserProfile

// randString returns a base64 URL-safe random string of length n bytes.
func randString(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return base64.URLEncoding.EncodeToString(b)
}

// generateCodeVerifier creates a PKCE code verifier.
func generateCodeVerifier() string {
	b := make([]byte, 32)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// generateCodeChallenge derives the PKCE S256 code challenge.
func generateCodeChallenge(verifier string) string {
	hash := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(hash[:])
}

// issueTokenPair creates a new access/refresh token pair for demo use.
func issueTokenPair() TokenPair {
	return TokenPair{
		AccessToken:  randString(32),
		RefreshToken: randString(32),
		IssuedAt:     time.Now(),
	}
}

// openDB opens SQLite and creates the tables used by this prototype.
func openDB(path string) (*sql.DB, error) {
	conn, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, err
	}

	// WAL improves concurrent reads/writes for simple demos.
	if _, err := conn.Exec("PRAGMA journal_mode=WAL;"); err != nil {
		return nil, err
	}

	// Schema is intentionally small and denormalized for clarity.
	schema := []string{
		`CREATE TABLE IF NOT EXISTS users (
			sub TEXT PRIMARY KEY,
			status TEXT NOT NULL,
			refresh_token TEXT,
			revoked INTEGER NOT NULL DEFAULT 0
		);`,
		`CREATE TABLE IF NOT EXISTS admin_tokens (
			sub TEXT PRIMARY KEY,
			access_token TEXT NOT NULL,
			refresh_token TEXT NOT NULL,
			issued_at INTEGER NOT NULL,
			displayed INTEGER NOT NULL DEFAULT 0
		);`,
		`CREATE TABLE IF NOT EXISTS connectors (
			id TEXT PRIMARY KEY,
			name TEXT NOT NULL,
			comment TEXT,
			access_token TEXT NOT NULL,
			refresh_token TEXT NOT NULL,
			issued_at INTEGER NOT NULL,
			created_at INTEGER NOT NULL,
			tokens_displayed INTEGER NOT NULL DEFAULT 0
		);`,
		`CREATE TABLE IF NOT EXISTS resources (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			name TEXT NOT NULL,
			host TEXT NOT NULL,
			port INTEGER NOT NULL,
			allowed_cidr TEXT,
			created_at INTEGER NOT NULL
		);`,
	}

	for _, stmt := range schema {
		if _, err := conn.Exec(stmt); err != nil {
			return nil, err
		}
	}

	if err := ensureConnectorLastSeenColumn(conn); err != nil {
		return nil, err
	}

	return conn, nil
}

func ensureConnectorLastSeenColumn(conn *sql.DB) error {
	_, err := conn.Exec(`ALTER TABLE connectors ADD COLUMN last_seen INTEGER NOT NULL DEFAULT 0;`)
	if err == nil {
		return nil
	}
	lower := strings.ToLower(err.Error())
	if strings.Contains(lower, "duplicate") || strings.Contains(lower, "already exists") {
		return nil
	}
	return err
}

// ensureUserRow inserts a user if they do not already exist.
func ensureUserRow(sub string) error {
	_, err := db.Exec(`INSERT OR IGNORE INTO users (sub, status, revoked) VALUES (?, ?, 0);`, sub, Active)
	return err
}

// getUserStatus returns the stored status for the user (default: active).
func getUserStatus(sub string) (UserStatus, error) {
	if err := ensureUserRow(sub); err != nil {
		return Active, err
	}
	var status string
	if err := db.QueryRow(`SELECT status FROM users WHERE sub = ?;`, sub).Scan(&status); err != nil {
		return Active, err
	}
	return UserStatus(status), nil
}

// isRevoked checks whether the user session is revoked.
func isRevoked(sub string) (bool, error) {
	if err := ensureUserRow(sub); err != nil {
		return false, err
	}
	var revoked int
	if err := db.QueryRow(`SELECT revoked FROM users WHERE sub = ?;`, sub).Scan(&revoked); err != nil {
		return false, err
	}
	return revoked == 1, nil
}

// setRevoked updates the revocation flag for the user.
func setRevoked(sub string, revoked bool) error {
	if err := ensureUserRow(sub); err != nil {
		return err
	}
	value := 0
	if revoked {
		value = 1
	}
	_, err := db.Exec(`UPDATE users SET revoked = ? WHERE sub = ?;`, value, sub)
	return err
}

// setRefreshToken saves the user's refresh token in SQLite.
func setRefreshToken(sub, token string) error {
	if err := ensureUserRow(sub); err != nil {
		return err
	}
	_, err := db.Exec(`UPDATE users SET refresh_token = ? WHERE sub = ?;`, token, sub)
	return err
}

// getRefreshToken fetches the stored refresh token for a user.
func getRefreshToken(sub string) (string, error) {
	if err := ensureUserRow(sub); err != nil {
		return "", err
	}
	var token sql.NullString
	if err := db.QueryRow(`SELECT refresh_token FROM users WHERE sub = ?;`, sub).Scan(&token); err != nil {
		return "", err
	}
	if !token.Valid {
		return "", nil
	}
	return token.String, nil
}

// getOrCreateAdminTokens returns admin tokens and whether they were displayed already.
func getOrCreateAdminTokens(sub string) (TokenPair, bool, error) {
	var accessToken, refreshToken string
	var issuedAt int64
	var displayed int
	err := db.QueryRow(`SELECT access_token, refresh_token, issued_at, displayed FROM admin_tokens WHERE sub = ?;`, sub).
		Scan(&accessToken, &refreshToken, &issuedAt, &displayed)
	if err == sql.ErrNoRows {
		issued := issueTokenPair()
		_, err := db.Exec(
			`INSERT INTO admin_tokens (sub, access_token, refresh_token, issued_at, displayed) VALUES (?, ?, ?, ?, 0);`,
			sub,
			issued.AccessToken,
			issued.RefreshToken,
			issued.IssuedAt.Unix(),
		)
		return issued, false, err
	}
	if err != nil {
		return TokenPair{}, false, err
	}

	return TokenPair{
		AccessToken:  accessToken,
		RefreshToken: refreshToken,
		IssuedAt:     time.Unix(issuedAt, 0),
	}, displayed == 1, nil
}

// markAdminTokensDisplayed ensures admin tokens are shown only once.
func markAdminTokensDisplayed(sub string) error {
	_, err := db.Exec(`UPDATE admin_tokens SET displayed = 1 WHERE sub = ?;`, sub)
	return err
}

// createConnector generates a connector identity and persists it.
func createConnector(name, comment string) (*ConnectorRecord, error) {
	connectorID := randString(12)
	tokens := issueTokenPair()
	now := time.Now()
	_, err := db.Exec(
		`INSERT INTO connectors (id, name, comment, access_token, refresh_token, issued_at, created_at, tokens_displayed, last_seen)
		 VALUES (?, ?, ?, ?, ?, ?, ?, 0, 0);`,
		connectorID,
		name,
		comment,
		tokens.AccessToken,
		tokens.RefreshToken,
		tokens.IssuedAt.Unix(),
		now.Unix(),
	)
	if err != nil {
		return nil, err
	}
	return &ConnectorRecord{
		ID:        connectorID,
		Name:      name,
		Comment:   comment,
		Tokens:    tokens,
		CreatedAt: now,
	}, nil
}

// getConnector loads a connector by ID.
func getConnector(id string) (*ConnectorRecord, error) {
	var name, comment, accessToken, refreshToken string
	var issuedAt, createdAt, lastSeen int64
	var displayed int
	row := db.QueryRow(
		`SELECT name, comment, access_token, refresh_token, issued_at, created_at, tokens_displayed, last_seen
		 FROM connectors WHERE id = ?;`,
		id,
	)
	if err := row.Scan(&name, &comment, &accessToken, &refreshToken, &issuedAt, &createdAt, &displayed, &lastSeen); err != nil {
		if err == sql.ErrNoRows {
			return nil, nil
		}
		return nil, err
	}

	return &ConnectorRecord{
		ID:        id,
		Name:      name,
		Comment:   comment,
		Tokens: TokenPair{
			AccessToken:  accessToken,
			RefreshToken: refreshToken,
			IssuedAt:     time.Unix(issuedAt, 0),
		},
		CreatedAt:       time.Unix(createdAt, 0),
		TokensDisplayed: displayed == 1,
		LastSeen:        unixToTime(lastSeen),
	}, nil
}

// markConnectorTokensDisplayed marks connector tokens as already shown.
func markConnectorTokensDisplayed(id string) error {
	_, err := db.Exec(`UPDATE connectors SET tokens_displayed = 1 WHERE id = ?;`, id)
	return err
}

// rotateConnectorAccessToken updates the access token for a connector.
func rotateConnectorAccessToken(id string) (string, error) {
	newToken := randString(32)
	_, err := db.Exec(`UPDATE connectors SET access_token = ?, issued_at = ? WHERE id = ?;`, newToken, time.Now().Unix(), id)
	return newToken, err
}

func updateConnectorLastSeen(id string) error {
	_, err := db.Exec(`UPDATE connectors SET last_seen = ? WHERE id = ?;`, time.Now().Unix(), id)
	return err
}

func listConnectors() ([]ConnectorRecord, error) {
	rows, err := db.Query(
		`SELECT id, name, comment, access_token, refresh_token, issued_at, created_at, tokens_displayed, last_seen
		 FROM connectors ORDER BY created_at DESC;`,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var records []ConnectorRecord
	for rows.Next() {
		var rec ConnectorRecord
		var issuedAt, createdAt, lastSeen int64
		var displayed int
		if err := rows.Scan(
			&rec.ID,
			&rec.Name,
			&rec.Comment,
			&rec.Tokens.AccessToken,
			&rec.Tokens.RefreshToken,
			&issuedAt,
			&createdAt,
			&displayed,
			&lastSeen,
		); err != nil {
			return nil, err
		}
		rec.Tokens.IssuedAt = time.Unix(issuedAt, 0)
		rec.CreatedAt = time.Unix(createdAt, 0)
		rec.TokensDisplayed = displayed == 1
		rec.LastSeen = unixToTime(lastSeen)
		records = append(records, rec)
	}
	return records, nil
}

func unixToTime(value int64) time.Time {
	if value <= 0 {
		return time.Time{}
	}
	return time.Unix(value, 0)
}

func connectorStatusFor(lastSeen time.Time, now time.Time) string {
	if lastSeen.IsZero() {
		return "never"
	}
	if now.Sub(lastSeen) <= connectorActiveWindow {
		return "active"
	}
	return "inactive"
}

// createResource stores a resource record for admin-defined services.
func createResource(name, host string, port int, allowedCIDR string) error {
	_, err := db.Exec(
		`INSERT INTO resources (name, host, port, allowed_cidr, created_at) VALUES (?, ?, ?, ?, ?);`,
		name,
		host,
		port,
		allowedCIDR,
		time.Now().Unix(),
	)
	return err
}

// listResources returns all resources.
func listResources() ([]Resource, error) {
	rows, err := db.Query(`SELECT id, name, host, port, allowed_cidr, created_at FROM resources ORDER BY id DESC;`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []Resource
	for rows.Next() {
		var r Resource
		var created int64
		if err := rows.Scan(&r.ID, &r.Name, &r.Host, &r.Port, &r.AllowedCIDR, &created); err != nil {
			return nil, err
		}
		r.CreatedAt = time.Unix(created, 0)
		out = append(out, r)
	}
	return out, nil
}

// requireAdminSession checks for a logged-in admin session via cookie.
func requireAdminSession(w http.ResponseWriter, r *http.Request) (string, bool) {
	// Require a valid sub cookie to treat the user as an admin.
	subCookie, err := r.Cookie("sub")
	if err != nil || subCookie.Value == "" {
		http.Redirect(w, r, "/", http.StatusFound)
		return "", false
	}

	// Block revoked users from using admin actions.
	revoked, err := isRevoked(subCookie.Value)
	if err != nil || revoked {
		http.Redirect(w, r, "/login", http.StatusFound)
		return "", false
	}
	return subCookie.Value, true
}

// baseURL builds the controller base URL for rendering install commands.
func baseURL(r *http.Request) string {
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	return fmt.Sprintf("%s://%s", scheme, r.Host)
}

// main wires up the OIDC provider, OAuth client, database, and HTTP routes.
func main() {
	ctx := context.Background()

	clientID := os.Getenv("GOOGLE_CLIENT_ID")
	if clientID == "" {
		log.Fatal("Missing GOOGLE_CLIENT_ID environment variable")
	}

	clientSecret := os.Getenv("GOOGLE_CLIENT_SECRET")
	if clientSecret == "" {
		log.Fatal("Missing GOOGLE_CLIENT_SECRET environment variable")
	}

	// Initialize SQLite (default file lives next to the app).
	dbPath := os.Getenv("DB_PATH")
	if dbPath == "" {
		dbPath = "./mini-ztna.db"
	}
	var err error
	db, err = openDB(dbPath)
	if err != nil {
		log.Fatal(err)
	}
	defer db.Close()

	// Discover the provider configuration from Google.
	provider, err := oidc.NewProvider(ctx, "https://accounts.google.com")
	if err != nil {
		log.Fatal(err)
	}

	// Configure the OIDC verifier for ID tokens.
	oidcConfig := &oidc.Config{
		ClientID: clientID,
	}

	verifier := provider.Verifier(oidcConfig)

	// OAuth client configuration used for authorization and token exchange.
	oauthConfig := oauth2.Config{
		ClientID:     clientID,
		ClientSecret: clientSecret,
		Endpoint:     provider.Endpoint(),
		RedirectURL:  redirectURL,
		Scopes:       []string{oidc.ScopeOpenID, "email", "profile"},
	}

	// Login page.
	http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		tmpl := template.Must(template.ParseFiles("templates/login.html"))
		tmpl.Execute(w, nil)
	})

	// Start the login flow and redirect to the provider.
	http.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		// Generate state and nonce for CSRF and replay protection.
		state := randString(16)
		nonce := randString(16)
		http.SetCookie(w, &http.Cookie{
			Name:     "state",
			Value:    state,
			HttpOnly: true,
			MaxAge:   300,
			Path:     "/",
		})

		http.SetCookie(w, &http.Cookie{
			Name:     "nonce",
			Value:    nonce,
			HttpOnly: true,
			MaxAge:   300,
			Path:     "/",
		})

		// Generate PKCE values and store verifier in a cookie.
		codeVerifier := generateCodeVerifier()
		codeChallenge := generateCodeChallenge(codeVerifier)

		http.SetCookie(w, &http.Cookie{
			Name:     "pkce_verifier",
			Value:    codeVerifier,
			HttpOnly: true,
			MaxAge:   300,
			Path:     "/",
		})

		// Build the authorization URL with offline access and PKCE.
		url := oauthConfig.AuthCodeURL(
			state,
			oidc.Nonce(nonce),
			oauth2.AccessTypeOffline,
			oauth2.SetAuthURLParam("prompt", "consent"),
			oauth2.SetAuthURLParam("code_challenge", codeChallenge),
			oauth2.SetAuthURLParam("code_challenge_method", "S256"),
		)
		http.Redirect(w, r, url, http.StatusFound)
	})

	// OAuth callback endpoint.
	http.HandleFunc("/callback", func(w http.ResponseWriter, r *http.Request) {
		// Validate state to prevent CSRF.
		stateCookie, err := r.Cookie("state")
		if err != nil || r.URL.Query().Get("state") != stateCookie.Value {
			http.Error(w, "Invalid state", http.StatusBadRequest)
			return
		}

		// Exchange authorization code for tokens using PKCE.
		code := r.URL.Query().Get("code")
		pkceCookie, err := r.Cookie("pkce_verifier")
		if err != nil {
			http.Error(w, "Missing PKCE verifier", http.StatusBadRequest)
			return
		}
		token, err := oauthConfig.Exchange(
			ctx,
			code,
			oauth2.SetAuthURLParam("code_verifier", pkceCookie.Value),
		)

		// Extract and verify the ID token.
		rawIDToken, ok := token.Extra("id_token").(string)
		if !ok {
			http.Error(w, "No id_token", 500)
			return
		}

		idToken, err := verifier.Verify(ctx, rawIDToken)
		if err != nil {
			http.Error(w, "ID token verification failed", http.StatusInternalServerError)
			return
		}

		// Validate nonce to prevent replay.
		nonceCookie, _ := r.Cookie("nonce")
		if idToken.Nonce != nonceCookie.Value {
			http.Error(w, "Invalid nonce", http.StatusBadRequest)
			return
		}

		// Parse the claims into the profile struct.
		if err := idToken.Claims(&profile); err != nil {
			http.Error(w, "Claims parse failed", http.StatusInternalServerError)
			return
		}

		// Block banned users after claims are known.
		status, err := getUserStatus(profile.Sub)
		if err != nil {
			http.Error(w, "User status lookup failed", http.StatusInternalServerError)
			return
		}
		if status == Banned {
			http.Error(w, "Account permanently disabled", http.StatusForbidden)
			return
		}

		// Store refresh token if provided.
		if token.RefreshToken != "" {
			if err := setRefreshToken(profile.Sub, token.RefreshToken); err != nil {
				http.Error(w, "Refresh token store failed", http.StatusInternalServerError)
				return
			}
		}

		// Store user data in cookies for the profile page.
		http.SetCookie(w, &http.Cookie{
			Name:     "email",
			Value:    profile.Email,
			HttpOnly: true,
			Path:     "/",
			Expires:  time.Now().Add(24 * time.Hour),
		})

		http.SetCookie(w, &http.Cookie{
			Name:     "name",
			Value:    profile.Name,
			HttpOnly: true,
			Path:     "/",
			Expires:  time.Now().Add(24 * time.Hour),
		})

		http.SetCookie(w, &http.Cookie{
			Name:     "picture",
			Value:    profile.Picture,
			HttpOnly: true,
			Path:     "/",
			Expires:  time.Now().Add(24 * time.Hour),
		})

		http.SetCookie(w, &http.Cookie{
			Name:     "sub",
			Value:    profile.Sub,
			HttpOnly: true,
			Path:     "/",
			Expires:  time.Now().Add(24 * time.Hour),
		})
		http.Redirect(w, r, "/profile", http.StatusFound)

	})

	// Profile page, built from cookies.
	http.HandleFunc("/profile", func(w http.ResponseWriter, r *http.Request) {
		// Require an active session (sub cookie).
		subCookie, err := r.Cookie("sub")
		if err != nil {
			http.Redirect(w, r, "/", http.StatusFound)
			return
		}

		// Redirect revoked users to login.
		revoked, err := isRevoked(subCookie.Value)
		if err != nil || revoked {
			http.Redirect(w, r, "/login", http.StatusFound)
			return
		}

		name, err := r.Cookie("name")
		if err != nil {
			http.Redirect(w, r, "/", http.StatusFound)
			return
		}
		email, _ := r.Cookie("email")
		picture, _ := r.Cookie("picture")
		sub, _ := r.Cookie("sub")

		data := UserProfile{
			Name:    name.Value,
			Email:   email.Value,
			Picture: picture.Value,
			Sub:     sub.Value,
		}

		tmpl := template.Must(template.ParseFiles("templates/profile.html"))
		tmpl.Execute(w, data)
	})

	// Logout clears user cookies.
	http.HandleFunc("/logout", func(w http.ResponseWriter, r *http.Request) {
		cookies := []string{"name", "email", "picture", "sub"}
		for _, c := range cookies {
			http.SetCookie(w, &http.Cookie{
				Name:   c,
				Value:  "",
				MaxAge: -1,
				Path:   "/",
			})
		}
		http.Redirect(w, r, "/", http.StatusFound)
	})

	// Refresh endpoint exchanges refresh token for a new access token.
	http.HandleFunc("/refresh", func(w http.ResponseWriter, r *http.Request) {
		subCookie, err := r.Cookie("sub")
		if err != nil {
			http.Error(w, "Not authenticated", http.StatusUnauthorized)
			return
		}

		// Enforce revocation.
		revoked, err := isRevoked(subCookie.Value)
		if err != nil {
			http.Error(w, "Revocation lookup failed", http.StatusInternalServerError)
			return
		}
		if revoked {
			http.Error(w, "Access revoked. Login required.", http.StatusUnauthorized)
			return
		}

		// Fetch existing refresh token for this user.
		oldRefreshToken, err := getRefreshToken(subCookie.Value)
		if err != nil {
			http.Error(w, "Refresh token lookup failed", http.StatusInternalServerError)
			return
		}
		if oldRefreshToken == "" {
			http.Error(w, "No refresh token", http.StatusUnauthorized)
			return
		}

		// Request a new access token using the refresh token.
		tokenSource := oauthConfig.TokenSource(
			ctx,
			&oauth2.Token{
				RefreshToken: oldRefreshToken,
			},
		)

		newToken, err := tokenSource.Token()
		if err != nil {
			http.Error(w, "Refresh failed", http.StatusUnauthorized)
			return
		}

		// ROTATION: replace refresh token if a new one is returned.
		if newToken.RefreshToken != "" {
			if err := setRefreshToken(subCookie.Value, newToken.RefreshToken); err != nil {
				http.Error(w, "Refresh token update failed", http.StatusInternalServerError)
				return
			}
		}

		fmt.Println("New access token issued")
		w.Write([]byte("Token refreshed"))
	})

	// Admin page (any logged-in user is treated as admin in this prototype).
	http.HandleFunc("/admin", func(w http.ResponseWriter, r *http.Request) {
		sub, ok := requireAdminSession(w, r)
		if !ok {
			return
		}

		// Ensure admin tokens exist, but only display them once.
		adminTokens, displayed, err := getOrCreateAdminTokens(sub)
		if err != nil {
			http.Error(w, "Admin token lookup failed", http.StatusInternalServerError)
			return
		}

		resources, err := listResources()
		if err != nil {
			http.Error(w, "Resource list failed", http.StatusInternalServerError)
			return
		}

		connectors, err := listConnectors()
		if err != nil {
			http.Error(w, "Connector list failed", http.StatusInternalServerError)
			return
		}
		now := time.Now()
		statuses := make([]ConnectorStatus, 0, len(connectors))
		for _, connector := range connectors {
			statuses = append(statuses, ConnectorStatus{
				ID:       connector.ID,
				Name:     connector.Name,
				Comment:  connector.Comment,
				Status:   connectorStatusFor(connector.LastSeen, now),
				LastSeen: connector.LastSeen,
			})
		}

		data := AdminPageData{
			Connectors:   statuses,
			Resources:     resources,
			ControllerURL: baseURL(r),
		}
		if !displayed {
			data.AdminTokens = &adminTokens
		}

		tmpl := template.Must(template.ParseFiles("templates/admin.html"))
		tmpl.Execute(w, data)

		// Mark admin tokens as displayed after rendering.
		if !displayed {
			_ = markAdminTokensDisplayed(sub)
		}
	})

	// Register a connector and return its tokens (displayed once).
	http.HandleFunc("/admin/connector/register", func(w http.ResponseWriter, r *http.Request) {
		sub, ok := requireAdminSession(w, r)
		if !ok {
			return
		}
		if r.Method != http.MethodPost {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}

		name := r.FormValue("name")
		comment := r.FormValue("comment")
		if name == "" {
			http.Error(w, "Missing connector name", http.StatusBadRequest)
			return
		}

		// Generate connector identity and tokens.
		record, err := createConnector(name, comment)
		if err != nil {
			http.Error(w, "Connector create failed", http.StatusInternalServerError)
			return
		}

		resources, _ := listResources()
		connectors, _ := listConnectors()
		now := time.Now()
		statuses := make([]ConnectorStatus, 0, len(connectors))
		for _, connector := range connectors {
			statuses = append(statuses, ConnectorStatus{
				ID:       connector.ID,
				Name:     connector.Name,
				Comment:  connector.Comment,
				Status:   connectorStatusFor(connector.LastSeen, now),
				LastSeen: connector.LastSeen,
			})
		}
		data := AdminPageData{
			Resources:     resources,
			Connectors:    statuses,
			ControllerURL: baseURL(r),
		}
		adminTokens, displayed, err := getOrCreateAdminTokens(sub)
		if err == nil && !displayed {
			data.AdminTokens = &adminTokens
		}
		data.LastConnector = record
		data.Message = "Connector registered. Tokens shown once below."

		tmpl := template.Must(template.ParseFiles("templates/admin.html"))
		tmpl.Execute(w, data)

		// Mark both admin and connector tokens as displayed after rendering.
		if !displayed {
			_ = markAdminTokensDisplayed(sub)
		}
		_ = markConnectorTokensDisplayed(record.ID)
	})

	// Add a TCP resource from the admin UI.
	http.HandleFunc("/admin/resource/add", func(w http.ResponseWriter, r *http.Request) {
		_, ok := requireAdminSession(w, r)
		if !ok {
			return
		}
		if r.Method != http.MethodPost {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}

		name := r.FormValue("name")
		host := r.FormValue("host")
		portRaw := r.FormValue("port")
		allowed := r.FormValue("allowed_cidr")
		if name == "" || host == "" || portRaw == "" {
			http.Error(w, "Missing required resource fields", http.StatusBadRequest)
			return
		}
		var port int
		if _, err := fmt.Sscanf(portRaw, "%d", &port); err != nil {
			http.Error(w, "Invalid port", http.StatusBadRequest)
			return
		}

		if err := createResource(name, host, port, allowed); err != nil {
			http.Error(w, "Resource create failed", http.StatusInternalServerError)
			return
		}

		http.Redirect(w, r, "/admin", http.StatusFound)
	})

	// Revoke a user's refresh token and block their access.
	http.HandleFunc("/admin/revoke", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}

		// Only admins can revoke access.
		_, ok := requireAdminSession(w, r)
		if !ok {
			return
		}

		sub := r.FormValue("sub")
		if sub == "" {
			http.Error(w, "Missing user sub", http.StatusBadRequest)
			return
		}

		// Revoke refresh token and mark user as revoked.
		if err := setRefreshToken(sub, ""); err != nil {
			http.Error(w, "Refresh token revoke failed", http.StatusInternalServerError)
			return
		}
		if err := setRevoked(sub, true); err != nil {
			http.Error(w, "Revoke flag update failed", http.StatusInternalServerError)
			return
		}

		fmt.Println("Revoked access for user:", sub)

		// Return a simple status message.
		w.Write([]byte("Access revoked. User must login again."))
	})

	// Connector bootstrap: validates connector_id + access_token and returns status.
	http.HandleFunc("/connector/bootstrap", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}

		var req struct {
			ConnectorID string `json:"connector_id"`
			AccessToken string `json:"access_token"`
		}

		// Support JSON payloads for the CLI.
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			// Fallback to form fields for quick manual tests.
			req.ConnectorID = r.FormValue("connector_id")
			req.AccessToken = r.FormValue("access_token")
		}

		record, err := getConnector(req.ConnectorID)
		if err != nil {
			http.Error(w, "Connector lookup failed", http.StatusInternalServerError)
			return
		}
		if record == nil || req.AccessToken == "" || record.Tokens.AccessToken != req.AccessToken {
			http.Error(w, "Invalid connector credentials", http.StatusUnauthorized)
			return
		}

		_ = updateConnectorLastSeen(record.ID)

		resp := map[string]string{
			"status":       "ok",
			"message":      "connector authenticated",
			"connector_id": record.ID,
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(resp)
	})

	// Connector refresh: rotates access token using refresh token.
	http.HandleFunc("/connector/refresh", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}

		var req struct {
			ConnectorID  string `json:"connector_id"`
			RefreshToken string `json:"refresh_token"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			req.ConnectorID = r.FormValue("connector_id")
			req.RefreshToken = r.FormValue("refresh_token")
		}

		record, err := getConnector(req.ConnectorID)
		if err != nil {
			http.Error(w, "Connector lookup failed", http.StatusInternalServerError)
			return
		}
		if record == nil || req.RefreshToken == "" || record.Tokens.RefreshToken != req.RefreshToken {
			http.Error(w, "Invalid refresh token", http.StatusUnauthorized)
			return
		}

		// Rotate the access token and return it to the connector.
		newAccessToken, err := rotateConnectorAccessToken(record.ID)
		if err != nil {
			http.Error(w, "Access token rotation failed", http.StatusInternalServerError)
			return
		}

		resp := map[string]string{
			"access_token": newAccessToken,
			"message":      "access token rotated",
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(resp)
	})

	// Connector resources: returns admin-defined TCP resources.
	http.HandleFunc("/connector/resources", func(w http.ResponseWriter, r *http.Request) {
		resources, err := listResources()
		if err != nil {
			http.Error(w, "Resource list failed", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(resources)
	})

	// Serve the connector install script (Twingate-style).
	http.HandleFunc("/connector/setup.sh", func(w http.ResponseWriter, r *http.Request) {
		script := `#!/usr/bin/env bash
set -euo pipefail

# Required env vars (passed by admin install command)
: "${MINI_ZTNA_CONNECTOR_ID:?missing}"
: "${MINI_ZTNA_ACCESS_TOKEN:?missing}"
: "${MINI_ZTNA_REFRESH_TOKEN:?missing}"
: "${MINI_ZTNA_CONTROLLER_URL:?missing}"

INSTALL_DIR="/usr/local/bin"
CONFIG_DIR="/etc/mini-ztna"
STATE_DIR="/var/lib/mini-ztna"
RUN_USER="mini-ztna-connector"

DOWNLOAD_URL="${MINI_ZTNA_DOWNLOAD_URL:-${MINI_ZTNA_CONTROLLER_URL}/connector/cli/download}"

if ! id "${RUN_USER}" >/dev/null 2>&1; then
  useradd --system --home "${STATE_DIR}" --shell /usr/sbin/nologin "${RUN_USER}"
fi

echo "Downloading connector CLI..."
curl -fsSL "${DOWNLOAD_URL}" -o "${INSTALL_DIR}/connector-cli"
chmod +x "${INSTALL_DIR}/connector-cli"

echo "Writing config..."
mkdir -p "${CONFIG_DIR}"
cat > "${CONFIG_DIR}/connector.conf" <<EOF_CFG
controller_url=${MINI_ZTNA_CONTROLLER_URL}
log_level=info
proxy_listen=127.0.0.1:8080
EOF_CFG

echo "Bootstrapping identity..."
mkdir -p "${STATE_DIR}"
${INSTALL_DIR}/connector-cli \
  --init \
  --server "${MINI_ZTNA_CONTROLLER_URL}" \
  --connector-id "${MINI_ZTNA_CONNECTOR_ID}" \
  --access-token "${MINI_ZTNA_ACCESS_TOKEN}" \
  --refresh-token "${MINI_ZTNA_REFRESH_TOKEN}" \
  --identity "${STATE_DIR}/identity.bin"
chown "${RUN_USER}:${RUN_USER}" "${STATE_DIR}/identity.bin"

echo "Installing systemd unit..."
cat > /etc/systemd/system/connector.service <<EOF_UNIT
[Unit]
Description=Mini-ZTNA Connector (Prototype)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=${RUN_USER}
Group=${RUN_USER}
ExecStart=/usr/local/bin/connector-cli \
  --config /etc/mini-ztna/connector.conf \
  --identity /var/lib/mini-ztna/identity.bin
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF_UNIT

systemctl daemon-reload
systemctl enable connector.service
systemctl start connector.service
systemctl status connector.service --no-pager
`

		w.Header().Set("Content-Type", "text/x-shellscript")
		_, _ = w.Write([]byte(script))
	})

	// Serve a prebuilt connector CLI binary (optional).
	http.HandleFunc("/connector/cli/download", func(w http.ResponseWriter, r *http.Request) {
		// Allow override to point to a built binary on the controller host.
		path := os.Getenv("CONNECTOR_CLI_PATH")
		if path == "" {
			path = "/tmp/connector-cli"
		}
		file, err := os.Open(path)
		if err != nil {
			http.Error(w, "Connector CLI not found", http.StatusNotFound)
			return
		}
		defer file.Close()

		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Disposition", "attachment; filename=connector-cli")
		_, _ = io.Copy(w, file)
	})

	// Start the HTTP server.
	fmt.Println("Server running at http://localhost:9090")
	http.ListenAndServe(":9090", nil)
}
