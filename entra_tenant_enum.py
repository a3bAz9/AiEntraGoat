#!/usr/bin/env python3
"""
Microsoft Entra Tenant Enumeration Agent

Security-focused script that pulls real data from a Microsoft Entra tenant:
- All users and their roles
- Active conditional access policies
- Global Administrators
- Users without MFA
- Guest users
- Other attacker-relevant intelligence

Requires: App registration with client secret and appropriate Graph API permissions.
"""

import json
import os
import sys
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

import msal
import requests

# Microsoft Graph API
GRAPH_BASE = "https://graph.microsoft.com/v1.0"
GRAPH_SCOPE = ["https://graph.microsoft.com/.default"]

# Well-known role template IDs (Microsoft Entra built-in roles)
ROLE_TEMPLATE_IDS = {
    "62e90394-69f5-4237-9190-012177145e10": "Global Administrator",
    "194ae4cb-b126-40b2-bd5b-6091b380977d": "Privileged Role Administrator",
    "f28a1f50-f6e7-4571-818b-6a12f2af6b6c": "Security Administrator",
    "29232cdf-9323-42fd-ade2-1d097af3e4de": "Exchange Administrator",
    "b1be1c3e-b65d-4f19-8427-f6fa0d97feb9": "SharePoint Administrator",
    "729827e3-9c14-49f7-bb1b-9608f156bbb8": "User Administrator",
    "b0f54661-2d74-4c50-afa3-1ec803f12efe": "Helpdesk Administrator",
    "fe930be7-5e62-47db-91af-98c3a49a38b1": "Billing Administrator",
    "c4e39bd9-1100-46d3-8c65-fb160da0071f": "Password Administrator",
    "9b895d92-2cd3-44c7-9d02-a6ac2d5ea5c3": "Application Administrator",
    "158c047a-c907-4556-b7ef-446551a6b5f7": "Cloud Application Administrator",
    "966707d0-3269-4727-9be2-8c3a10f19b9d": "Conditional Access Administrator",
    "7be44c8a-adaf-4e2a-84d6-ab2649e08a13": "Intune Administrator",
    "e8611ab8-c189-46e8-94e1-60213ab1f814": "Global Reader",
    "f2ef992c-3afb-46b9-b7cf-a126ee74c451": "Security Reader",
}

# Authentication method types that indicate MFA capability (excludes password-only)
MFA_METHOD_TYPES = {
    "microsoft.graph.microsoftAuthenticatorAuthenticationMethod",
    "microsoft.graph.phoneAuthenticationMethod",
    "microsoft.graph.fido2AuthenticationMethod",
    "microsoft.graph.windowsHelloForBusinessAuthenticationMethod",
    "microsoft.graph.softwareOathAuthenticationMethod",
    "microsoft.graph.hardwareOathAuthenticationMethod",
    "microsoft.graph.temporaryAccessPassAuthenticationMethod",
}


@dataclass
class EnumerationResult:
    """Aggregated results from tenant enumeration."""

    users: List[Dict[str, Any]] = field(default_factory=list)
    users_by_role: Dict[str, List[Dict[str, Any]]] = field(default_factory=dict)
    directory_roles: List[Dict[str, Any]] = field(default_factory=list)
    conditional_access_policies: List[Dict[str, Any]] = field(default_factory=list)
    global_admins: List[Dict[str, Any]] = field(default_factory=list)
    users_without_mfa: List[Dict[str, Any]] = field(default_factory=list)
    guest_users: List[Dict[str, Any]] = field(default_factory=list)
    mfa_status: Dict[str, bool] = field(default_factory=dict)
    errors: List[str] = field(default_factory=list)


def get_access_token(tenant_id: str, client_id: str, client_secret: str) -> str:
    """Acquire access token using client credentials flow."""
    app = msal.ConfidentialClientApplication(
        client_id,
        authority="https://login.microsoftonline.com/{}".format(tenant_id),
        client_credential=client_secret,
    )
    result = app.acquire_token_for_client(scopes=GRAPH_SCOPE)
    if "access_token" not in result:
        raise RuntimeError(
            "Failed to acquire token: {}".format(
                result.get("error_description", result.get("error", "Unknown error"))
            )
        )
    return result["access_token"]


def _graph_403_hint(response: requests.Response) -> str:
    """Build a hint string for 403 from Graph (permissions / admin consent)."""
    try:
        body = response.json()
        err = body.get("error", {})
        msg = err.get("message", response.text or "Forbidden")
        code = err.get("code", "")
    except Exception:
        msg = response.text or "Forbidden"
        code = ""
    hint = (
        "  -> Grant admin consent in Entra: App registrations > Your app > "
        "API permissions > Grant admin consent for <tenant>. "
        "Required application permissions: User.Read.All, Directory.Read.All, "
        "Policy.Read.All, UserAuthenticationMethod.Read.All"
    )
    if code:
        return "{} ({}). {}".format(msg, code, hint)
    return "{}. {}".format(msg, hint)


def graph_get(
    token: str, path: str, params: Optional[Dict[str, Any]] = None
) -> Any:
    """Make a GET request to Microsoft Graph API with pagination handling."""
    url = GRAPH_BASE + path
    headers = {"Authorization": "Bearer " + token, "Content-Type": "application/json"}
    all_values = []  # type: List[Any]
    next_url = url  # type: Optional[str]

    while next_url:
        resp = requests.get(
            next_url,
            headers=headers,
            params=params if next_url == url else None,
            timeout=30,
        )
        if resp.status_code != 200:
            if resp.status_code == 403:
                raise RuntimeError(_graph_403_hint(resp))
            resp.raise_for_status()
        data = resp.json()

        if "value" in data:
            all_values.extend(data["value"])
            next_url = data.get("@odata.nextLink")
        else:
            return data

    return all_values


def fetch_users(token: str) -> List[Dict[str, Any]]:
    """Fetch all users with key properties."""
    users = graph_get(
        token,
        "/users",
        params={
            "$select": "id,displayName,userPrincipalName,mail,userType,accountEnabled,createdDateTime",
            "$top": 999,
        },
    )
    return users if isinstance(users, list) else [users]


def fetch_directory_roles(token: str) -> List[Dict[str, Any]]:
    """Fetch all activated directory roles."""
    roles = graph_get(token, "/directoryRoles")
    return roles if isinstance(roles, list) else [roles]


def fetch_role_members(token: str, role_id: str) -> List[Dict[str, Any]]:
    """Fetch members of a directory role."""
    members = graph_get(token, "/directoryRoles/{}/members".format(role_id))
    return members if isinstance(members, list) else [members]


def fetch_conditional_access_policies(token: str) -> List[Dict[str, Any]]:
    """Fetch all conditional access policies."""
    policies = graph_get(token, "/identity/conditionalAccess/policies")
    return policies if isinstance(policies, list) else [policies]


def fetch_user_auth_methods(token: str, user_id: str) -> List[Dict[str, Any]]:
    """Fetch authentication methods for a user."""
    try:
        methods = graph_get(
            token, "/users/{}/authentication/methods".format(user_id)
        )
        return methods if isinstance(methods, list) else [methods]
    except requests.HTTPError as e:
        if e.response.status_code == 404:
            return []
        raise


def has_mfa(methods: List[Dict[str, Any]]) -> bool:
    """Determine if user has MFA-capable methods registered."""
    for m in methods:
        odata_type = m.get("@odata.type", "")
        if odata_type in MFA_METHOD_TYPES:
            return True
    return False


def run_enumeration(
    tenant_id: str, client_id: str, client_secret: str
) -> EnumerationResult:
    """Run full tenant enumeration."""
    result = EnumerationResult()

    try:
        token = get_access_token(tenant_id, client_id, client_secret)
    except Exception as e:
        result.errors.append("Authentication failed: {}".format(e))
        return result

    # 1. Fetch all users
    try:
        result.users = fetch_users(token)
    except Exception as e:
        result.errors.append("Failed to fetch users: {}".format(e))

    # 2. Fetch directory roles and members
    try:
        result.directory_roles = fetch_directory_roles(token)
        for role in result.directory_roles:
            role_id = role.get("id")
            role_name = role.get("displayName", "Unknown")
            try:
                members = fetch_role_members(token, role_id)
                result.users_by_role[role_name] = members
            except Exception as e:
                result.errors.append(
                    "Failed to fetch members for {}: {}".format(role_name, e)
                )
    except Exception as e:
        result.errors.append("Failed to fetch directory roles: {}".format(e))

    # 3. Identify Global Admins
    result.global_admins = result.users_by_role.get("Global Administrator", [])

    # 4. Identify guests
    result.guest_users = [u for u in result.users if u.get("userType") == "Guest"]

    # 5. Fetch conditional access policies (active only)
    try:
        all_policies = fetch_conditional_access_policies(token)
        result.conditional_access_policies = [
            p for p in all_policies if p.get("state") == "enabled"
        ]
    except Exception as e:
        result.errors.append(
            "Failed to fetch conditional access policies: {}".format(e)
        )

    # 6. MFA status per user (only for Member users)
    member_users = [u for u in result.users if u.get("userType") == "Member"]
    for user in member_users:
        uid = user.get("id")
        if not uid:
            continue
        try:
            methods = fetch_user_auth_methods(token, uid)
            mfa_enabled = has_mfa(methods)
            result.mfa_status[uid] = mfa_enabled
            if not mfa_enabled and user.get("accountEnabled", True):
                result.users_without_mfa.append(user)
        except Exception as e:
            result.errors.append(
                "Failed to get auth methods for {}: {}".format(
                    user.get("userPrincipalName"), e
                )
            )

    return result


def print_report(result: EnumerationResult, output_json: bool = False) -> None:
    """Print enumeration report."""
    if output_json:
        report = {
            "users_count": len(result.users),
            "global_admins": [
                {
                    "displayName": u.get("displayName"),
                    "userPrincipalName": u.get("userPrincipalName"),
                    "mail": u.get("mail"),
                }
                for u in result.global_admins
            ],
            "users_without_mfa": [
                {
                    "displayName": u.get("displayName"),
                    "userPrincipalName": u.get("userPrincipalName"),
                    "mail": u.get("mail"),
                }
                for u in result.users_without_mfa
            ],
            "guest_users": [
                {
                    "displayName": u.get("displayName"),
                    "userPrincipalName": u.get("userPrincipalName"),
                    "mail": u.get("mail"),
                }
                for u in result.guest_users
            ],
            "roles_summary": {
                name: len(members)
                for name, members in result.users_by_role.items()
            },
            "conditional_access_policies": [
                {
                    "displayName": p.get("displayName"),
                    "state": p.get("state"),
                    "grantControls": p.get("grantControls"),
                }
                for p in result.conditional_access_policies
            ],
            "errors": result.errors,
        }
        print(json.dumps(report, indent=2))
        return

    # Human-readable report
    sep = "=" * 60
    print("\n" + sep)
    print("MICROSOFT ENTRA TENANT ENUMERATION REPORT")
    print(sep)

    if result.errors:
        print("\n  ERRORS:")
        for e in result.errors:
            print("   - {}".format(e))

    member_count = len([u for u in result.users if u.get("userType") == "Member"])
    print("\n  SUMMARY")
    print("   Total users: {}".format(len(result.users)))
    print("   Member users: {}".format(member_count))
    print("   Guest users: {}".format(len(result.guest_users)))

    print("\n  GLOBAL ADMINISTRATORS ({})".format(len(result.global_admins)))
    for u in result.global_admins:
        print("   - {} ({})".format(u.get("displayName"), u.get("userPrincipalName")))

    print("\n  USERS WITHOUT MFA ({})".format(len(result.users_without_mfa)))
    for u in result.users_without_mfa[:20]:
        print("   - {} ({})".format(u.get("displayName"), u.get("userPrincipalName")))
    if len(result.users_without_mfa) > 20:
        print("   ... and {} more".format(len(result.users_without_mfa) - 20))

    print("\n  GUEST USERS ({})".format(len(result.guest_users)))
    for u in result.guest_users[:20]:
        print("   - {} ({})".format(u.get("displayName"), u.get("userPrincipalName")))
    if len(result.guest_users) > 20:
        print("   ... and {} more".format(len(result.guest_users) - 20))

    print("\n  DIRECTORY ROLES (member counts)")
    for role_name, members in sorted(
        result.users_by_role.items(), key=lambda x: -len(x[1])
    ):
        print("   - {}: {}".format(role_name, len(members)))

    print(
        "\n  ACTIVE CONDITIONAL ACCESS POLICIES ({})".format(
            len(result.conditional_access_policies)
        )
    )
    for p in result.conditional_access_policies:
        controls = p.get("grantControls", {}).get("builtInControls", [])
        print("   - {} | Controls: {}".format(p.get("displayName"), controls))

    print("\n" + sep)


def main() -> int:
    """Entry point."""
    try:
        from dotenv import load_dotenv
        load_dotenv()
    except ImportError:
        pass

    tenant_id = os.getenv("ENTRA_TENANT_ID")
    client_id = os.getenv("ENTRA_CLIENT_ID")
    client_secret = os.getenv("ENTRA_CLIENT_SECRET")

    if not all([tenant_id, client_id, client_secret]):
        print(
            "Error: Set ENTRA_TENANT_ID, ENTRA_CLIENT_ID, ENTRA_CLIENT_SECRET in .env",
            file=sys.stderr,
        )
        print("See .env.example for format.", file=sys.stderr)
        return 1

    output_json = "--json" in sys.argv
    result = run_enumeration(tenant_id, client_id, client_secret)
    print_report(result, output_json=output_json)
    return 0 if not result.errors else 1


if __name__ == "__main__":
    sys.exit(main())
