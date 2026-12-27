import asyncio
import base64
import hashlib
import logging
import os
import re
from typing import Any, Callable, Coroutine, Dict, List, Optional, Tuple, cast
from urllib.parse import parse_qs, urlparse

import httpx

from .exceptions import APIError, AuthenticationError, InvalidCredentialsError

logger = logging.getLogger(__name__)

LOGIN_FORM_ACTION = re.compile(r'action="([^"]*login-actions/authenticate[^"]*)"')


def _is_server_error(response: httpx.Response) -> bool:
    """Tell whether the response says nothing about the credentials or token sent."""
    return response.status_code == 429 or response.status_code >= 500


def _parse_tokens(response: httpx.Response) -> Dict[str, Any]:
    try:
        tokens = response.json()
    except ValueError as exc:
        raise APIError("The token endpoint did not return JSON.") from exc
    if not isinstance(tokens, dict):
        raise APIError("The token endpoint returned unexpected JSON.")
    return tokens


class MultisportClient:
    """
    A client for interacting with the MultiSport API.

    Handles authentication and provides methods to fetch user information,
    card limits, card history, and related cards.
    """

    AUTH_BASE_URL = "https://login.emultisport.pl/realms/sso/"
    API_BASE_URL = "https://bam.benefitsystems.online/"
    CLIENT_ID = "ms-frontend"  # Observed in curl requests
    REDIRECT_URI = "https://app.kartamultisport.pl/"  # Observed in curl requests

    def __init__(self, username: str, password: str):
        self.username = username
        self.password = password
        self.access_token: Optional[str] = None
        self.refresh_token: Optional[str] = None
        # Credentials rejected by the server; not sent again by the automatic re-login.
        self._rejected_credentials: Optional[Tuple[str, str]] = None
        self.http_client = httpx.AsyncClient()
        self.code_verifier: str = self._generate_code_verifier()
        self.code_challenge: str = self._generate_code_challenge(self.code_verifier)

    def _generate_code_verifier(self, length=96):
        return base64.urlsafe_b64encode(os.urandom(length)).rstrip(b"=").decode("ascii")

    def _generate_code_challenge(self, code_verifier: str):
        sha256 = hashlib.sha256(code_verifier.encode("ascii")).digest()
        return base64.urlsafe_b64encode(sha256).rstrip(b"=").decode("ascii")

    async def _authenticate_step1(self) -> str:
        """
        Perform the initial login flow to obtain an authorization code.

        This involves:
        1. Making a GET request to the OpenID Connect /auth endpoint to get dynamic
           parameters.
        2. Parsing the response URL to extract session_code, execution, etc.
        3. Performing a POST request with username/password and dynamic parameters.
        4. Extracting the authorization code from the redirect location.
        """
        logger.info("Step 1: Initiating authorization request to get dynamic login parameters.")
        login_init_url = (
            f"{self.AUTH_BASE_URL}protocol/openid-connect/auth?"
            f"client_id={self.CLIENT_ID}&"
            f"redirect_uri={self.REDIRECT_URI}&"
            "response_mode=fragment&response_type=code&scope=openid&"
            f"nonce={self._generate_code_verifier(16)}&"
            f"code_challenge={self.code_challenge}&"
            "code_challenge_method=S256"
        )

        # Drop cookies left from the previous login. Keycloak keeps its SSO session in cookies;
        # once that session expires (while the cookies stay in the jar), the /auth endpoint no
        # longer returns the login form and re-login fails with "Could not find login form".
        self.http_client.cookies.clear()

        login_action_url, login_page_url = await self._get_login_form(login_init_url)

        data = {
            "username": self.username,
            "password": self.password,
            "credentialId": "",
        }

        # Never retried: the server may have received the password even if no response came back,
        # and sending a wrong one several times may lock the account.
        logger.info("Performing login POST request with credentials...")
        login_response = await self.http_client.post(
            login_action_url,
            data=data,
            headers={
                "Content-Type": "application/x-www-form-urlencoded",
                "Referer": login_page_url,
                "Origin": urlparse(login_page_url).scheme + "://" + urlparse(login_page_url).netloc,
            },
        )

        # A 302 status is expected on successful login, as it redirects to the next step.
        status_code = login_response.status_code
        if status_code != 302:
            message = f"Authentication failed: Unexpected status code {status_code}."
            # Keycloak answers wrong credentials with HTTP 200 and the login form again.
            if status_code == 401 or (status_code == 200 and LOGIN_FORM_ACTION.search(login_response.text)):
                self._rejected_credentials = (self.username, self.password)
                raise InvalidCredentialsError(message)
            if status_code == 200 or _is_server_error(login_response):
                raise APIError(message)
            raise AuthenticationError(message)

        redirect_location = login_response.headers.get("Location")
        if not redirect_location:
            raise AuthenticationError("Authentication failed: No redirect after login POST.")

        # The address contains the authorization code, so it must not be logged.
        auth_code = parse_qs(urlparse(redirect_location).fragment).get("code", [""])[0]
        if not auth_code:
            raise AuthenticationError("Authentication failed: No authorization code in the redirect after login.")

        logger.info("Successfully obtained authorization code.")
        return cast(str, auth_code)

    async def _get_login_form(self, login_init_url: str) -> Tuple[str, str]:
        """Return the login form's action URL and the URL of the page it is on."""
        error: Optional[Exception] = None
        for attempt in range(3):
            if attempt:
                await asyncio.sleep(2)  # Wait for 2 seconds before retrying
            try:
                # Follow redirects to get to the actual login form URL
                response = await self.http_client.get(login_init_url, follow_redirects=True)
            except httpx.RequestError as exc:
                error = exc
                logger.warning("Could not fetch the login form. Attempt %d/3. Error: %r", attempt + 1, exc)
                continue

            if response.is_error:
                raise APIError(f"Could not fetch the login form: HTTP {response.status_code}.")

            # Search for the form action URL in the HTML content
            match = LOGIN_FORM_ACTION.search(response.text)
            if match:
                logger.info("Found the login form.")
                return match.group(1).replace("&amp;", "&"), str(response.url)

            error = None
            logger.warning(
                "Could not find login action URL in the HTML response (status %s, final URL %s). Attempt %d/3",
                response.status_code,
                str(response.url).split("?")[0],
                attempt + 1,
            )

        raise APIError("Could not fetch the login form after multiple retries.") from error

    async def _exchange_code_for_tokens(self, auth_code: str) -> None:
        """Exchanges the authorization code for access and refresh tokens."""
        token_url = f"{self.AUTH_BASE_URL}protocol/openid-connect/token"

        data = {
            "grant_type": "authorization_code",
            "client_id": self.CLIENT_ID,
            "redirect_uri": self.REDIRECT_URI,
            "code": auth_code,
            "code_verifier": self.code_verifier,  # Use the generated code_verifier
        }

        logger.info("Exchanging authorization code for tokens...")
        token_response = await self.http_client.post(
            token_url,
            data=data,
            headers={
                "Content-Type": "application/x-www-form-urlencoded",
                "Referer": self.REDIRECT_URI,
                "Origin": urlparse(self.REDIRECT_URI).scheme + "://" + urlparse(self.REDIRECT_URI).netloc,
            },
        )
        if _is_server_error(token_response):
            raise APIError(f"Exchanging the authorization code failed: HTTP {token_response.status_code}.")
        if not token_response.is_success:
            raise AuthenticationError(f"Exchanging the authorization code failed: HTTP {token_response.status_code}.")
        tokens = _parse_tokens(token_response)

        # Checked before the old token is replaced: without any token the client would never log in again.
        if not tokens.get("access_token"):
            raise AuthenticationError("Authentication failed: Access token missing.")
        self.access_token = tokens["access_token"]
        self.refresh_token = tokens.get("refresh_token")

        logger.info("Successfully obtained access and refresh tokens.")

    async def _refresh_access_token(self) -> None:
        """Refresh the access token using the refresh token."""
        if not self.refresh_token:
            raise AuthenticationError("No refresh token available.")

        token_url = f"{self.AUTH_BASE_URL}protocol/openid-connect/token"
        data = {
            "grant_type": "refresh_token",
            "client_id": self.CLIENT_ID,
            "refresh_token": self.refresh_token,
        }

        logger.info("Refreshing access token...")
        try:
            token_response = await self.http_client.post(
                token_url,
                data=data,
                headers={"Content-Type": "application/x-www-form-urlencoded"},
            )
        except httpx.RequestError as exc:
            raise APIError(f"Network error during token refresh: {exc!r}") from exc

        if _is_server_error(token_response):
            # The refresh token may still be good, so don't fall back to logging in with the password.
            raise APIError(f"Token refresh failed: HTTP {token_response.status_code}.")
        if not token_response.is_success:
            raise AuthenticationError(f"Token refresh failed: HTTP {token_response.status_code}.")

        tokens = _parse_tokens(token_response)
        if not tokens.get("access_token"):
            raise AuthenticationError("Token refresh failed: Access token missing.")
        self.access_token = tokens["access_token"]
        # The server sends a new refresh token only if the old one is no longer to be used.
        self.refresh_token = tokens.get("refresh_token") or self.refresh_token
        logger.info("Access token refreshed successfully.")

    async def _request_with_retry(
        self, method: Callable[..., Coroutine[Any, Any, httpx.Response]], url: str, **kwargs: Any
    ) -> httpx.Response:
        """
        Perform an HTTP request.

        Retries with token refresh if a 401 Unauthorized status is received.
        If token refresh fails, it will attempt a full re-login.
        """
        try:
            response = await method(url, **kwargs)
            if response.status_code == 401:
                # The token might have been valid when sent, but expired before the check.
                # Force the refresh flow.
                raise httpx.HTTPStatusError(
                    "Simulating 401 for expired token", request=response.request, response=response
                )
            response.raise_for_status()
            return response
        except httpx.HTTPStatusError as exc:
            if exc.response.status_code == 401:
                logger.warning("Access token expired (401 Unauthorized). Attempting to refresh or re-login.")
                try:
                    await self._refresh_access_token()
                    logger.info("Token refreshed successfully. Retrying request.")
                except AuthenticationError:
                    if self._rejected_credentials == (self.username, self.password):
                        raise InvalidCredentialsError(
                            "The server has already rejected these credentials. Set a new password or call login()."
                        ) from None
                    logger.warning("Token refresh failed. Attempting full re-login.")
                    await self.login()
                    logger.info("Re-login successful. Retrying request.")

                # Update Authorization header for the retry
                if "headers" not in kwargs:
                    kwargs["headers"] = {}
                kwargs["headers"]["Authorization"] = f"Bearer {self.access_token}"
                response = await method(url, **kwargs)
                response.raise_for_status()
                return response
            raise  # Re-raise if not a 401

    async def login(self):
        """
        Perform the full login process.

        Raises InvalidCredentialsError if the username or password is wrong, and another
        MultisportError if the login could not be completed for a different reason.
        """
        logger.info("Starting MultiSport login process...")
        try:
            auth_code = await self._authenticate_step1()
            await self._exchange_code_for_tokens(auth_code)
            self._rejected_credentials = None
            logger.info("MultiSport login successful.")
        except httpx.RequestError as exc:
            raise APIError(f"An error occurred while requesting MultiSport API: {exc!r}") from exc
        except AuthenticationError:
            logger.exception("MultiSport login failed:")
            raise

    async def get_user_info(self) -> Dict[str, Any]:
        """Fetch user information from the Keycloak userinfo endpoint."""
        if not self.access_token:
            raise ValueError("Not logged in. Call client.login() first.")

        headers = {"Authorization": f"Bearer {self.access_token}"}
        response = await self._request_with_retry(
            self.http_client.get, f"{self.AUTH_BASE_URL}protocol/openid-connect/userinfo", headers=headers
        )
        return cast(Dict[str, Any], response.json())

    async def get_authorized_users(self) -> Dict[str, Any]:
        """Fetch authorized users from the BAM API; this should contain product IDs."""
        if not self.access_token:
            raise ValueError("Not logged in. Call client.login() first.")

        headers = {
            "Authorization": f"Bearer {self.access_token}",
            "Accept-Language": "pl",
        }  # Added Accept-Language from curl
        response = await self._request_with_retry(
            self.http_client.get, f"{self.API_BASE_URL}bam/core/v1/authorized/users", headers=headers
        )
        response.raise_for_status()
        return cast(Dict[str, Any], response.json())

    async def get_card_limits(self, product_id: str) -> Dict[str, Any]:
        """Fetch card limits for a given product ID."""
        if not self.access_token:
            raise ValueError("Not logged in. Call client.login() first.")

        headers = {
            "Authorization": f"Bearer {self.access_token}",
            "Accept-Language": "pl",
        }
        response = await self._request_with_retry(
            self.http_client.get,
            f"{self.API_BASE_URL}bam/core/v1/authorized/products/{product_id}/limits",
            headers=headers,
        )
        response.raise_for_status()
        return cast(Dict[str, Any], response.json())

    async def get_card_history(
        self,
        product_id: str,
        date_from: Optional[str] = None,
        date_to: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """
        Fetch card entry history for a given product ID.

        Optionally filters by date (YYYY-MM-DD).
        """
        if not self.access_token:
            raise ValueError("Not logged in. Call client.login() first.")

        headers = {
            "Authorization": f"Bearer {self.access_token}",
            "Accept-Language": "pl",
        }

        params = {}
        if date_from:
            params["dateFrom"] = date_from
        if date_to:
            params["dateTo"] = date_to

        response = await self._request_with_retry(
            self.http_client.get,
            f"{self.API_BASE_URL}bam/core/v1/authorized/products/{product_id}/history",
            headers=headers,
            params=params,
        )
        response.raise_for_status()
        return cast(List[Dict[str, Any]], response.json())

    async def get_relations(self) -> Dict[str, Any]:
        """Fetch related cards and users."""
        if not self.access_token:
            raise ValueError("Not logged in. Call client.login() first.")

        headers = {
            "Authorization": f"Bearer {self.access_token}",
            "Accept-Language": "pl",
        }
        response = await self._request_with_retry(
            self.http_client.get, f"{self.API_BASE_URL}bam/relations/v1/authorized/relations", headers=headers
        )
        response.raise_for_status()
        return cast(Dict[str, Any], response.json())

    async def close(self):
        """Close the HTTP client session."""
        await self.http_client.aclose()
