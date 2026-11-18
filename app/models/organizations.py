"""Organizations."""
from app.models.db import get_db


def get(org_id):
    rows = get_db().execute("SELECT * FROM organizations WHERE id = ?", org_id)
    return rows[0] if rows else None


def get_by_slug(slug):
    rows = get_db().execute("SELECT * FROM organizations WHERE slug = ?", slug)
    return rows[0] if rows else None


def set_timezone(org_id, zone):
    get_db().execute("UPDATE organizations SET timezone = ? WHERE id = ?", zone, org_id)


def with_counts():
    """Every organization with its numbers of admins, members and registered people."""
    return get_db().execute(
        "SELECT organizations.*, "
        # Admins who can sign in: an organization without any can get one by invitation.
        "(SELECT COUNT(*) FROM memberships JOIN users ON users.id = memberships.user_id "
        "WHERE org_id = organizations.id AND role = 'admin' AND memberships.status = 'active' "
        "AND users.disabled_at IS NULL) AS admins, "
        "(SELECT COUNT(*) FROM memberships WHERE org_id = organizations.id AND role = 'member') AS members, "
        "(SELECT COUNT(*) FROM people WHERE org_id = organizations.id) AS people "
        "FROM organizations ORDER BY organizations.id")


def slug_taken(slug):
    return bool(get_db().execute("SELECT 1 FROM organizations WHERE slug = ?", slug))


def create_request(name, slug, timezone, requested_by, created_at):
    """A new organization awaiting the platform owner's approval. Returns its id."""
    return get_db().execute(
        "INSERT INTO organizations (name, slug, status, timezone, created_at, requested_by) "
        "VALUES (?, ?, 'pending', ?, ?, ?)", name, slug, timezone, created_at, requested_by)


def latest_request_by(user_id):
    """The most recent organization this account asked for, or None."""
    rows = get_db().execute("SELECT * FROM organizations WHERE requested_by = ? ORDER BY id DESC LIMIT 1", user_id)
    return rows[0] if rows else None


def pending_requests():
    """Requests awaiting review, oldest first, with the requester's name and email."""
    return get_db().execute(
        "SELECT organizations.*, users.name AS requester_name, users.email AS requester_email "
        "FROM organizations LEFT JOIN users ON users.id = organizations.requested_by "
        # A request is shown only once the requester's email address is verified.
        "WHERE organizations.status = 'pending' AND users.email_verified_at IS NOT NULL "
        "ORDER BY organizations.id")


def change_status(org_id, from_status, to_status, reviewed_by, at, note=None):
    """Move an organization from one status to another, only if it is still in from_status.

    Returns True if it changed (so two owners acting at once cannot both succeed).
    """
    approved = ", approved_at = ?" if to_status == "active" and from_status == "pending" else ""
    params = [to_status, reviewed_by, at, note] + ([at] if approved else []) + [org_id, from_status]
    return get_db().execute(
        f"UPDATE organizations SET status = ?, reviewed_by = ?, reviewed_at = ?, review_note = ?{approved} "
        "WHERE id = ? AND status = ?", *params) == 1


def set_invite_code(org_id, code, at):
    """Store a new invite code (or None to disable joining)."""
    get_db().execute("UPDATE organizations SET invite_code = ?, invite_code_created_at = ? WHERE id = ?",
                     code, at if code else None, org_id)


def find_by_invite_code(code):
    """The organization whose current invite code this is, or None."""
    rows = get_db().execute("SELECT * FROM organizations WHERE invite_code = ?", code) if code else []
    return rows[0] if rows else None


def set_join_approval(org_id, required):
    get_db().execute("UPDATE organizations SET join_requires_approval = ? WHERE id = ?", 1 if required else 0, org_id)


def invite_code_taken(code):
    return bool(get_db().execute("SELECT 1 FROM organizations WHERE invite_code = ?", code))
