"""Blueprints: read the request, call services, render templates.

Routes take the organization from app.security.auth.current_org_id() and
pass it to services; they contain no SQL.
"""
from app.routes import (auth, kiosk, members, organizations, people, platform, privacy, public, reports, schedule,
                        passkeys, setup)

BLUEPRINTS = [public.bp, auth.bp, reports.bp, people.bp, schedule.bp, privacy.bp, kiosk.bp, platform.bp,
              organizations.bp, members.bp, setup.bp, passkeys.bp]
