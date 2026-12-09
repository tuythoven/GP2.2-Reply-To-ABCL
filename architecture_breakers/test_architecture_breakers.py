
import requests

BASE_URL = "http://localhost:8000"


def test_ab01_cookie_flags():
    response = requests.get(
        f"{BASE_URL}/login",
        timeout=10
    )

    cookie_header = response.headers.get("Set-Cookie", "")
    attributes = cookie_header.split(";")[1:]
    flags = {
        attribute.strip().lower()
        for attribute in attributes
    }

    http_only = "httponly" in flags
    secure = "secure" in flags
    same_site = "samesite=lax" in flags
    path = "path=/" in flags
    session_cookie = not any(
        flag.startswith(("expires=", "max-age="))
        for flag in flags
    )

    print("\n--- AB-01: Session Cookie Security ---")
    print(f"HTTP Status: {response.status_code}")
    print(f"Cookie received: {bool(cookie_header)}")
    print(f"HttpOnly: {http_only}")
    print(f"Secure: {secure}")
    print(f"SameSite=Lax: {same_site}")
    print(f"Path=/: {path}")
    print(f"Session cookie: {session_cookie}")

    assert response.status_code == 200
    assert cookie_header, "No cookie returned"
    assert http_only, "Missing HttpOnly flag"
    assert same_site, "Missing SameSite=Lax flag"
    assert path, "Unexpected cookie path"

    if not secure:
        print("WARNING: Secure flag is disabled.")
