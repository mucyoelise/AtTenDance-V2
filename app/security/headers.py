"""HTTP security headers added to every response.

Inline <script> blocks run only if they carry this response's random nonce
({{ csp_nonce() }} in templates), so a script injected into a page is refused
by the browser. Inline styles are still allowed (the templates set a few).
"""
import secrets

from flask import g, request


def csp_nonce():
    """A random value for this response, put on each inline <script nonce="...">."""
    nonce = getattr(g, "csp_nonce", None)
    if nonce is None:
        nonce = g.csp_nonce = secrets.token_urlsafe(16)
    return nonce


def security_headers(response):
    headers = response.headers
    headers.setdefault("X-Content-Type-Options", "nosniff")
    headers.setdefault("X-Frame-Options", "DENY")
    headers.setdefault("Referrer-Policy", "same-origin")
    headers.setdefault("Permissions-Policy", "camera=(self), microphone=(), geolocation=()")
    headers.setdefault("Content-Security-Policy",
                       "default-src 'self'; img-src 'self' data: blob:; media-src 'self' blob:; "
                       "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
                       f"script-src 'self' 'nonce-{csp_nonce()}' https://cdn.jsdelivr.net; "
                       "object-src 'none'; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; "
                       "form-action 'self'")
    if request.is_secure:
        headers.setdefault("Strict-Transport-Security", "max-age=31536000")
    return response
