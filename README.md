# Microsoft Entra Tenant Enumeration Agent

A security-focused Python agent that pulls real data from a Microsoft Entra (Azure AD) tenant. Use it for security assessments, red team exercises, or compliance audits.

## What It Retrieves

| Data | Description |
|------|-------------|
| **All users** | Display name, UPN, mail, user type, account status |
| **Directory roles** | Every role and its members |
| **Global Administrators** | High-privilege accounts (primary attack target) |
| **Users without MFA** | Members with no MFA-capable auth methods |
| **Guest users** | External users with tenant access |
| **Conditional Access policies** | Active CA policies and their controls |

## Prerequisites

- Python 3.9+
- A Microsoft Entra app registration with a client secret

## App Registration Setup

### 1. Create the app

1. Go to [Microsoft Entra admin center](https://entra.microsoft.com) → **Applications** → **App registrations** → **New registration**
2. Name it (e.g. `Entra Tenant Enum Agent`)
3. Select **Accounts in this organizational directory only**
4. Click **Register**

### 2. Create a client secret

1. In your app → **Certificates & secrets** → **New client secret**
2. Add a description and expiry, then **Add**
3. **Copy the secret value immediately** (it won’t be shown again)

### 3. Add API permissions

1. Go to **API permissions** → **Add a permission**
2. Choose **Microsoft Graph** → **Application permissions**
3. Add these permissions:

| Permission | Purpose |
|------------|---------|
| `User.Read.All` | List all users |
| `Directory.Read.All` | Read directory data, roles, members |
| `UserAuthenticationMethod.Read.All` | Check MFA status per user |
| `Policy.Read.All` | Read Conditional Access policies |

4. Click **Grant admin consent** for your tenant

### 4. Get IDs

- **Application (client) ID**: Overview → Application (client) ID  
- **Directory (tenant) ID**: Overview → Directory (tenant) ID  
- **Client secret**: From step 2

## Installation

```bash
python -m venv .venv
source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

## Configuration

1. Copy the example env file:
   ```bash
   cp .env.example .env
   ```

2. Edit `.env` with your app details:
   ```
   ENTRA_TENANT_ID=your-tenant-id-guid
   ENTRA_CLIENT_ID=your-app-client-id-guid
   ENTRA_CLIENT_SECRET=your-app-client-secret
   ```

**Security:** Never commit `.env` or share the client secret. `.env` is in `.gitignore`.

## Usage

```bash
# Human-readable report
python entra_tenant_enum.py

# JSON output (for automation/parsing)
python entra_tenant_enum.py --json
```

## Output Example

```
============================================================
MICROSOFT ENTRA TENANT ENUMERATION REPORT
============================================================

  SUMMARY
   Total users: 150
   Member users: 142
   Guest users: 8

  GLOBAL ADMINISTRATORS (3)
   - Admin One (admin@contoso.com)
   - Admin Two (admin2@contoso.com)
   ...

  USERS WITHOUT MFA (12)
   - User Without MFA (user@contoso.com)
   ...

  GUEST USERS (8)
   - External Partner (partner@external.com#EXT#@contoso.onmicrosoft.com)
   ...

  ACTIVE CONDITIONAL ACCESS POLICIES (5)
   - CA001: Require MFA for admins | Controls: ['mfa']
   ...
============================================================
```

## Security Notes

- Use this only in tenants you are authorized to assess
- Store the client secret securely (e.g. Azure Key Vault in production)
- Prefer least-privilege: create a dedicated app for this tool
- Consider PIM for any admin roles used to grant consent

## Troubleshooting

| Error | Likely cause |
|-------|--------------|
| `Failed to acquire token` | Wrong tenant ID, client ID, or secret; or app not consented |
| `403 Forbidden` on users | Missing `User.Read.All` or admin consent |
| `403` on auth methods | Missing `UserAuthenticationMethod.Read.All` |
| `403` on policies | Missing `Policy.Read.All` |

Ensure all permissions have **admin consent** granted in the Entra portal.
