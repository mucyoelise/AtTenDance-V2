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
        "(SELECT COUNT(*) FROM memberships WHERE org_id = organizations.id AND role = 'admin') AS admins, "
        "(SELECT COUNT(*) FROM memberships WHERE org_id = organizations.id AND role = 'member') AS members, "
        "(SELECT COUNT(*) FROM people WHERE org_id = organizations.id) AS people "
        "FROM organizations ORDER BY organizations.id")
