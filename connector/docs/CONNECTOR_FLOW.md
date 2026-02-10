# Connector Registration Flow

1. Admin authenticates using OIDC + PKCE
2. Admin session is established
3. Admin registers a connector with:
   - name
   - comment
4. Backend generates:
   - connector_id
   - access_token
   - refresh_token
5. Tokens are displayed once in admin UI
6. Connector uses tokens to bootstrap and authenticate
7. Connector runs as systemd service on Linux

Note:
- Connector identity is separate from user identity
- Tokens are long-lived and refreshable
- Connector never authenticates users directly
