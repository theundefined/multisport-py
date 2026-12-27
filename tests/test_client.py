import logging
import re

import httpx
import pytest
from pytest_httpx import HTTPXMock

from multisport_py.client import MultisportClient
from multisport_py.exceptions import APIError, AuthenticationError, InvalidCredentialsError

# Dummy login form HTML containing the action URL
LOGIN_FORM_HTML = """
<html><body>
<form id="kc-form-login" action="https://login.emultisport.pl/realms/sso/login-actions/authenticate?session_code=mock_session_code&amp;execution=mock_execution&amp;client_id=ms-frontend&amp;tab_id=mock_tab_id">
</form>
</body></html>
"""

# Dummy token response
TOKEN_RESPONSE_JSON = {
    "access_token": "mock_access_token",
    "refresh_token": "mock_refresh_token",
    "token_type": "Bearer",
    "expires_in": 300,
}


@pytest.mark.asyncio
async def test_login_success(httpx_mock: HTTPXMock):
    """Test the full successful login flow by mocking API responses."""
    # 1. Mock the initial GET request to the /auth endpoint
    httpx_mock.add_response(
        method="GET",
        url=re.compile(r"https://login.emultisport.pl/realms/sso/protocol/openid-connect/auth\?.*"),
        text=LOGIN_FORM_HTML,
        status_code=200,
    )

    # 2. Mock the POST request to the login action URL
    httpx_mock.add_response(
        method="POST",
        url=re.compile(r"https://login.emultisport.pl/realms/sso/login-actions/authenticate\?.*"),
        status_code=302,
        headers={"Location": "https://app.kartamultisport.pl/#code=mock_auth_code"},
    )
    # 3. Mock the POST request to the /token endpoint
    httpx_mock.add_response(
        method="POST",
        url="https://login.emultisport.pl/realms/sso/protocol/openid-connect/token",
        json=TOKEN_RESPONSE_JSON,
        status_code=200,
    )

    # --- Run the test ---
    client = MultisportClient(username="testuser", password="testpassword")
    await client.login()

    # --- Assertions ---
    assert client.access_token == "mock_access_token"
    assert client.refresh_token == "mock_refresh_token"

    await client.close()


@pytest.mark.asyncio
async def test_login_fails_on_bad_credentials(httpx_mock: HTTPXMock):
    """Test that login fails when the authentication server returns an error."""
    # 1. Mock the initial GET request
    httpx_mock.add_response(
        method="GET",
        url=re.compile(r"https://login.emultisport.pl/realms/sso/protocol/openid-connect/auth\?.*"),
        text=LOGIN_FORM_HTML,
        status_code=200,
    )

    # 2. Mock the POST request to fail (e.g., return 401 or a non-redirect status)
    httpx_mock.add_response(
        method="POST",
        url=re.compile(r"https://login.emultisport.pl/realms/sso/login-actions/authenticate\?.*"),
        status_code=401,
        text="Invalid credentials",
    )

    client = MultisportClient(username="wronguser", password="wrongpassword")
    with pytest.raises(AuthenticationError, match="Authentication failed: Unexpected status code 401"):
        await client.login()

    await client.close()


@pytest.fixture
def authenticated_client() -> MultisportClient:
    """Provide a client that is already 'logged in' by setting the access token."""
    client = MultisportClient(username="test", password="test")
    client.access_token = "fake_access_token"
    return client


USER_INFO_RESPONSE = {
    "sub": "00000000-0000-4000-8000-000000000001",
    "ms_products": [100000000001],
    "name": "Test User",
}

AUTH_USERS_RESPONSE = {
    "products": [
        {
            "id": "100000000001",
            "status": "active",
            "holder": {"firstName": "Test", "lastName": "User"},
        }
    ]
}


@pytest.mark.asyncio
async def test_get_user_info(httpx_mock: HTTPXMock, authenticated_client: MultisportClient):
    """Tests fetching user info from a logged-in client."""
    httpx_mock.add_response(
        method="GET",
        url="https://login.emultisport.pl/realms/sso/protocol/openid-connect/userinfo",
        json=USER_INFO_RESPONSE,
        status_code=200,
    )

    user_info = await authenticated_client.get_user_info()

    assert user_info == USER_INFO_RESPONSE
    await authenticated_client.close()


@pytest.mark.asyncio
async def test_get_authorized_users(httpx_mock: HTTPXMock, authenticated_client: MultisportClient):
    """Tests fetching authorized users from a logged-in client."""
    httpx_mock.add_response(
        method="GET",
        url="https://bam.benefitsystems.online/bam/core/v1/authorized/users",
        json=AUTH_USERS_RESPONSE,
        status_code=200,
    )

    auth_users = await authenticated_client.get_authorized_users()

    assert auth_users == AUTH_USERS_RESPONSE
    await authenticated_client.close()


LIMITS_RESPONSE = {"remainingVisits": 4}
HISTORY_RESPONSE = [{"dateFrom": "01-11-2025", "count": 1}]


@pytest.mark.asyncio
async def test_get_card_limits(httpx_mock: HTTPXMock, authenticated_client: MultisportClient):
    """Tests fetching card limits from a logged-in client."""
    product_id = "12345"
    httpx_mock.add_response(
        method="GET",
        url=f"https://bam.benefitsystems.online/bam/core/v1/authorized/products/{product_id}/limits",
        json=LIMITS_RESPONSE,
        status_code=200,
    )

    limits = await authenticated_client.get_card_limits(product_id)

    assert limits == LIMITS_RESPONSE
    await authenticated_client.close()


@pytest.mark.asyncio
async def test_get_card_history(httpx_mock: HTTPXMock, authenticated_client: MultisportClient):
    """Tests fetching card history from a logged-in client."""
    product_id = "12345"
    httpx_mock.add_response(
        method="GET",
        url=f"https://bam.benefitsystems.online/bam/core/v1/authorized/products/{product_id}/history?dateFrom=2025-01-01&dateTo=2025-01-31",
        json=HISTORY_RESPONSE,
        status_code=200,
    )

    history = await authenticated_client.get_card_history(product_id, date_from="2025-01-01", date_to="2025-01-31")

    assert history == HISTORY_RESPONSE
    await authenticated_client.close()


@pytest.mark.asyncio
async def test_login_clears_stale_session_cookies(httpx_mock: HTTPXMock):
    """Re-login must not send stale Keycloak SSO cookies (they hide the login form)."""
    httpx_mock.add_response(
        method="GET",
        url=re.compile(r"https://login.emultisport.pl/realms/sso/protocol/openid-connect/auth\?.*"),
        text=LOGIN_FORM_HTML,
        status_code=200,
    )
    httpx_mock.add_response(
        method="POST",
        url=re.compile(r"https://login.emultisport.pl/realms/sso/login-actions/authenticate\?.*"),
        status_code=302,
        headers={"Location": "https://app.kartamultisport.pl/#code=mock_auth_code"},
    )
    httpx_mock.add_response(
        method="POST",
        url="https://login.emultisport.pl/realms/sso/protocol/openid-connect/token",
        json=TOKEN_RESPONSE_JSON,
        status_code=200,
    )

    client = MultisportClient(username="testuser", password="testpassword")
    client.http_client.cookies.set("KEYCLOAK_SESSION", "stale", domain="login.emultisport.pl")
    await client.login()

    first_request = httpx_mock.get_requests()[0]
    assert "cookie" not in first_request.headers
    await client.close()


AUTH_URL = re.compile(r"https://login.emultisport.pl/realms/sso/protocol/openid-connect/auth\?.*")
LOGIN_URL = re.compile(r"https://login.emultisport.pl/realms/sso/login-actions/authenticate\?.*")
TOKEN_URL = "https://login.emultisport.pl/realms/sso/protocol/openid-connect/token"
USERINFO_URL = "https://login.emultisport.pl/realms/sso/protocol/openid-connect/userinfo"
LOGIN_REDIRECT = {"Location": "https://app.kartamultisport.pl/#session_state=s&code=secret_auth_code"}


@pytest.fixture
def no_sleep(monkeypatch):
    """Skip the delays between attempts."""

    async def sleep(_delay):
        pass

    monkeypatch.setattr("multisport_py.client.asyncio.sleep", sleep)


def _password_posts(httpx_mock: HTTPXMock) -> int:
    return len(httpx_mock.get_requests(method="POST", url=LOGIN_URL))


@pytest.mark.asyncio
async def test_wrong_password_is_invalid_credentials(httpx_mock: HTTPXMock):
    """Keycloak answers a wrong password with HTTP 200 and the login form again."""
    httpx_mock.add_response(method="GET", url=AUTH_URL, text=LOGIN_FORM_HTML)
    httpx_mock.add_response(method="POST", url=LOGIN_URL, text=LOGIN_FORM_HTML)

    client = MultisportClient("user", "wrong")
    # The message is part of the interface: users of 0.1.4 have nothing else to tell the cause from.
    with pytest.raises(InvalidCredentialsError, match="Unexpected status code 200"):
        await client.login()
    await client.close()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "response",
    [{"status_code": 503}, {"status_code": 429}, {"status_code": 200, "text": "<h1>Maintenance</h1>"}],
)
async def test_server_failure_is_not_an_authentication_error(httpx_mock: HTTPXMock, response):
    """A server failure during login must not look like a wrong password."""
    httpx_mock.add_response(method="GET", url=AUTH_URL, text=LOGIN_FORM_HTML)
    httpx_mock.add_response(method="POST", url=LOGIN_URL, **response)

    client = MultisportClient("user", "password")
    with pytest.raises(APIError):
        await client.login()
    assert _password_posts(httpx_mock) == 1
    await client.close()


@pytest.mark.asyncio
async def test_password_is_not_resent_after_timeout(httpx_mock: HTTPXMock, no_sleep):
    """After a timeout it's unknown whether the server got the password, so it's sent once."""
    httpx_mock.add_response(method="GET", url=AUTH_URL, text=LOGIN_FORM_HTML)
    httpx_mock.add_exception(httpx.ReadTimeout(""), method="POST", url=LOGIN_URL)

    client = MultisportClient("user", "password")
    with pytest.raises(APIError, match="ReadTimeout"):
        await client.login()
    assert _password_posts(httpx_mock) == 1
    await client.close()


@pytest.mark.asyncio
async def test_password_is_not_resent_without_authorization_code(httpx_mock: HTTPXMock, no_sleep):
    """A redirect elsewhere (e.g. to a required action) must not cause more logins."""
    httpx_mock.add_response(method="GET", url=AUTH_URL, text=LOGIN_FORM_HTML)
    httpx_mock.add_response(
        method="POST",
        url=LOGIN_URL,
        status_code=302,
        headers={"Location": "https://login.emultisport.pl/realms/sso/login-actions/required-action"},
    )

    client = MultisportClient("user", "password")
    with pytest.raises(AuthenticationError, match="No authorization code"):
        await client.login()
    assert _password_posts(httpx_mock) == 1
    await client.close()


@pytest.mark.asyncio
async def test_login_form_is_retried(httpx_mock: HTTPXMock, no_sleep):
    """A connection error while fetching the login form is transient."""
    httpx_mock.add_exception(httpx.ConnectError("no route"), method="GET", url=AUTH_URL)
    httpx_mock.add_response(method="GET", url=AUTH_URL, text="<html></html>")
    httpx_mock.add_response(method="GET", url=AUTH_URL, text=LOGIN_FORM_HTML)
    httpx_mock.add_response(method="POST", url=LOGIN_URL, status_code=302, headers=LOGIN_REDIRECT)
    httpx_mock.add_response(method="POST", url=TOKEN_URL, json=TOKEN_RESPONSE_JSON)

    client = MultisportClient("user", "password")
    await client.login()
    assert client.access_token == "mock_access_token"
    await client.close()


@pytest.mark.asyncio
@pytest.mark.parametrize("failure", [{"status_code": 503}, {"exception": httpx.ConnectError("no route")}])
async def test_unavailable_login_page(httpx_mock: HTTPXMock, no_sleep, failure):
    """An unreachable login page is a server failure, not a wrong password."""
    if exception := failure.get("exception"):
        httpx_mock.add_exception(exception, method="GET", url=AUTH_URL, is_reusable=True)
    else:
        httpx_mock.add_response(method="GET", url=AUTH_URL, **failure)

    client = MultisportClient("user", "password")
    with pytest.raises(APIError):
        await client.login()
    await client.close()


@pytest.mark.asyncio
@pytest.mark.parametrize("response", [{"status_code": 502}, {"status_code": 200, "text": "<h1>Maintenance</h1>"}])
async def test_unavailable_token_endpoint(httpx_mock: HTTPXMock, response):
    """A failure to exchange the code is not a wrong password either."""
    httpx_mock.add_response(method="GET", url=AUTH_URL, text=LOGIN_FORM_HTML)
    httpx_mock.add_response(method="POST", url=LOGIN_URL, status_code=302, headers=LOGIN_REDIRECT)
    httpx_mock.add_response(method="POST", url=TOKEN_URL, **response)

    client = MultisportClient("user", "password")
    with pytest.raises(APIError):
        await client.login()
    await client.close()


@pytest.mark.asyncio
async def test_expired_token_is_refreshed(httpx_mock: HTTPXMock, authenticated_client: MultisportClient):
    """An expired access token is refreshed without the password; the old refresh token is kept."""
    authenticated_client.refresh_token = "old_refresh_token"
    httpx_mock.add_response(url=USERINFO_URL, status_code=401)
    httpx_mock.add_response(method="POST", url=TOKEN_URL, json={"access_token": "new_token"})
    httpx_mock.add_response(
        url=USERINFO_URL, match_headers={"Authorization": "Bearer new_token"}, json=USER_INFO_RESPONSE
    )

    assert await authenticated_client.get_user_info() == USER_INFO_RESPONSE
    assert authenticated_client.refresh_token == "old_refresh_token"
    await authenticated_client.close()


@pytest.mark.asyncio
async def test_no_password_login_when_refresh_hits_server_error(
    httpx_mock: HTTPXMock, authenticated_client: MultisportClient
):
    """HTTP 503 says nothing about the refresh token, so the password is not needed."""
    authenticated_client.refresh_token = "refresh_token"
    httpx_mock.add_response(url=USERINFO_URL, status_code=401)
    httpx_mock.add_response(method="POST", url=TOKEN_URL, status_code=503)

    with pytest.raises(APIError):
        await authenticated_client.get_user_info()
    assert authenticated_client.refresh_token == "refresh_token"
    await authenticated_client.close()


@pytest.mark.asyncio
async def test_expired_session_logs_in_again(httpx_mock: HTTPXMock, authenticated_client: MultisportClient):
    """When the refresh token has expired too, the client logs in with the password."""
    authenticated_client.refresh_token = "expired"
    httpx_mock.add_response(url=USERINFO_URL, status_code=401)
    httpx_mock.add_response(method="POST", url=TOKEN_URL, status_code=400, json={"error": "invalid_grant"})
    httpx_mock.add_response(method="GET", url=AUTH_URL, text=LOGIN_FORM_HTML)
    httpx_mock.add_response(method="POST", url=LOGIN_URL, status_code=302, headers=LOGIN_REDIRECT)
    httpx_mock.add_response(method="POST", url=TOKEN_URL, json=TOKEN_RESPONSE_JSON)
    httpx_mock.add_response(
        url=USERINFO_URL, match_headers={"Authorization": "Bearer mock_access_token"}, json=USER_INFO_RESPONSE
    )

    assert await authenticated_client.get_user_info() == USER_INFO_RESPONSE
    await authenticated_client.close()


@pytest.mark.asyncio
async def test_recovers_after_token_response_without_token(
    httpx_mock: HTTPXMock, authenticated_client: MultisportClient
):
    """One useless answer during the re-login must not leave the client logged out for good."""
    authenticated_client.refresh_token = "expired"
    httpx_mock.add_response(url=USERINFO_URL, status_code=401, is_reusable=True)
    httpx_mock.add_response(method="POST", url=TOKEN_URL, status_code=400, json={"error": "invalid_grant"})
    httpx_mock.add_response(method="GET", url=AUTH_URL, text=LOGIN_FORM_HTML, is_reusable=True)
    httpx_mock.add_response(method="POST", url=LOGIN_URL, status_code=302, headers=LOGIN_REDIRECT, is_reusable=True)
    httpx_mock.add_response(method="POST", url=TOKEN_URL, json={"error": "maintenance"})
    with pytest.raises(AuthenticationError):
        await authenticated_client.get_user_info()

    httpx_mock.add_response(method="POST", url=TOKEN_URL, status_code=400, json={"error": "invalid_grant"})
    httpx_mock.add_response(method="POST", url=TOKEN_URL, json=TOKEN_RESPONSE_JSON)
    httpx_mock.add_response(
        url=USERINFO_URL, match_headers={"Authorization": "Bearer mock_access_token"}, json=USER_INFO_RESPONSE
    )
    assert await authenticated_client.get_user_info() == USER_INFO_RESPONSE
    await authenticated_client.close()


@pytest.mark.asyncio
async def test_rejected_password_is_not_resent(httpx_mock: HTTPXMock, authenticated_client: MultisportClient):
    """The automatic re-login must not repeat a password that the server has rejected."""
    httpx_mock.add_response(url=USERINFO_URL, status_code=401, is_reusable=True)
    httpx_mock.add_response(method="GET", url=AUTH_URL, text=LOGIN_FORM_HTML)
    httpx_mock.add_response(method="POST", url=LOGIN_URL, text=LOGIN_FORM_HTML)

    for _ in range(3):
        with pytest.raises(InvalidCredentialsError):
            await authenticated_client.get_user_info()
    assert _password_posts(httpx_mock) == 1

    # A new password is tried
    httpx_mock.add_response(method="GET", url=AUTH_URL, text=LOGIN_FORM_HTML)
    httpx_mock.add_response(method="POST", url=LOGIN_URL, text=LOGIN_FORM_HTML)
    authenticated_client.password = "new"
    with pytest.raises(InvalidCredentialsError):
        await authenticated_client.get_user_info()
    assert _password_posts(httpx_mock) == 2
    await authenticated_client.close()


@pytest.mark.asyncio
async def test_no_secrets_in_logs(httpx_mock: HTTPXMock, caplog: pytest.LogCaptureFixture):
    """The authorization code, session code, password and tokens must not be logged."""
    caplog.set_level(logging.DEBUG, logger="multisport_py")
    httpx_mock.add_response(method="GET", url=AUTH_URL, text=LOGIN_FORM_HTML)
    httpx_mock.add_response(method="POST", url=LOGIN_URL, status_code=302, headers=LOGIN_REDIRECT)
    httpx_mock.add_response(method="POST", url=TOKEN_URL, json={"refresh_token": "secret_refresh"})

    client = MultisportClient("user", "secret_password")
    with pytest.raises(AuthenticationError, match="Access token missing"):
        await client.login()

    logged = "".join(record.getMessage() for record in caplog.records if record.name.startswith("multisport_py"))
    assert logged
    assert "secret" not in logged
    assert "mock_session_code" not in logged
    await client.close()
