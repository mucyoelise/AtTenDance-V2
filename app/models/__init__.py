"""Database access. Every SQL statement in the app lives in this package.

Functions for per-organization data take org_id as their first argument and
always filter by it, so callers cannot forget the organization.
"""
